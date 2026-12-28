#!/usr/bin/env python3
"""Cross-version local regtest chain continuity, on-disk datadir handoff, and boundary experiment.

Track A:
  Builds a genesis-anchored legacy regtest chain from bitcoind_v0_7_2 and successively
  hands it off across every historical era up to bitcoind_v29_0 and libbitcoinkernel:
    v0.7.2 -> v0.8.0 -> v0.9.3 -> v0.10.4 -> v0.16.2 -> v0.16.3 -> v29.0 -> libbitcoinkernel
  Each historical node validates the inherited chain from genesis, constructs & mines a
  new era block spending an inherited UTXO, submits it via submitblock, and forwards the
  extended chain. Concludes with libbitcoinkernel validating the entire multi-era chain.

Direct On-Disk Datadir Handoff Probe:
  Copies a populated bitcoind_v0_16_2 regtest datadir (blocks/ + chainstate/) directly to
  bitcoind_v0_16_3, bitcoind_v29_0, and libbitcoinkernel (passing <root>/regtest) without
  submitblock replay, and contrasts it with a pre-v0.15 bitcoind_v0_10_4 datadir handoff.

Track B:
  Replays legacy-accepted rule-boundary payloads forward across engines to record exact
  invalidation version and consensus error reason:
    1. Non-strict BER signature Block #752 (BIP-66)
    2. Premature CLTV spend Block #1,352 (BIP-65)
    3. Duplicate-input inflation Block #102 (CVE-2018-17144)
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from functools import lru_cache
import gc
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
from typing import Any

import pbk

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from engines.base import EngineStatus, ExecutionRequest, dsha256, internal_hash_to_display
from engines.historical_engine import (
    HISTORICAL_REGISTRY,
    REGTEST_GENESIS_HASH,
    HistoricalEngine,
    _allocate_local_port,
    _close_pipes,
    _read_forensic_logs,
    _RPCClient,
    _terminate_process_group,
)
from engines.kernel_engine import KernelEngine

WORK_DATADIR_ROOT = WORKSPACE_ROOT / ".work_datadir"
FORBIDDEN_PATH_PREFIXES = ("/tmp", "/dev/shm")

REGTEST_GENESIS_TIME = 1296688602
REGTEST_BITS = 0x207FFFFF

# Deterministic secp256k1 generator point G (test privkey d = 1 -> pubkey = G)
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G_UNCOMPRESSED = b"\x04" + _SECP_GX.to_bytes(32, "big") + _SECP_GY.to_bytes(32, "big")
P2PK_G_SPK = bytes([len(G_UNCOMPRESSED)]) + G_UNCOMPRESSED + b"\xac"

OP_TRUE_REDEEM = b"\x51"
CLTV_LOCK_HEIGHT = 5000
CLTV_REDEEM = b"\x02\x88\x13\xb1\x75\x51"  # <5000> OP_CHECKLOCKTIMEVERIFY OP_DROP OP_TRUE

CHRONOLOGICAL_ENGINES: tuple[tuple[str, str], ...] = (
    ("bitcoind_v0_7_2", "2012 (BDB 4.8, pre-LevelDB)"),
    ("bitcoind_v0_8_0", "2013 (LevelDB, pre-BIP66)"),
    ("bitcoind_v0_9_3", "2014 (OpenSSL 1.0.1j, pre-BIP66)"),
    ("bitcoind_v0_10_4", "2015 (BIP-66 Strict DER)"),
    ("bitcoind_v0_16_2", "2018 (SegWit, CVE-2018-17144)"),
    ("bitcoind_v0_16_3", "2018 (Patched CVE-2018-17144)"),
    ("bitcoind_v29_0", "2025 (CMake C++20, Taproot)"),
    ("libbitcoinkernel", "2026 (C++20 Consensus Kernel)"),
)


def _validate_report_path(raw_path: str) -> Path:
    if not raw_path or not raw_path.strip():
        raise ValueError("Report path must be non-empty")
    text = raw_path.strip()
    for prefix in FORBIDDEN_PATH_PREFIXES:
        if text == prefix or text.startswith(f"{prefix}/") or f"{prefix}/" in text:
            raise ValueError(f"Forbidden temporary path ({prefix}/): {raw_path!r}")
    candidate = Path(text)
    if not candidate.is_absolute():
        candidate = WORKSPACE_ROOT / candidate
    resolved = candidate.resolve()
    for prefix in FORBIDDEN_PATH_PREFIXES:
        root = Path(prefix)
        if resolved == root or root in resolved.parents:
            raise ValueError(f"Report path resolves under forbidden root {prefix}/: {resolved}")
    return resolved


def _hash160(data: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(hashlib.sha256(data).digest())
    return h.digest()


def _p2sh_spk(redeem_script: bytes) -> bytes:
    return b"\xa9\x14" + _hash160(redeem_script) + b"\x87"


P2SH_OP_TRUE_SPK = _p2sh_spk(OP_TRUE_REDEEM)
P2SH_CLTV_SPK = _p2sh_spk(CLTV_REDEEM)


def _encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def _encode_bip34_height(height: int) -> bytes:
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    out: list[int] = []
    n = height
    while n > 0:
        out.append(n & 0xFF)
        n >>= 8
    if out[-1] & 0x80:
        out.append(0x00)
    return bytes([len(out)]) + bytes(out)


def _bits_to_target(bits: int) -> int:
    exp = bits >> 24
    mant = bits & 0x007FFFFF
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def _merkle_root(tx_hashes: list[bytes]) -> bytes:
    level = list(tx_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def _ec_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _SECP_P == 0:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _ec_mul(k: int, pt: tuple[int, int] = (_SECP_GX, _SECP_GY)) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k > 0:
        if k & 1:
            res = _ec_add(res, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return res


def _sign_ecdsa_d1(z_bytes: bytes) -> tuple[int, int]:
    z = int.from_bytes(z_bytes, "big")
    for k_seed in range(2, 1000):
        k = (
            int.from_bytes(
                hashlib.sha256(z_bytes + k_seed.to_bytes(4, "big")).digest(), "big"
            )
            % _SECP_N
        )
        if k == 0:
            continue
        r_pt = _ec_mul(k)
        assert r_pt is not None
        r = r_pt[0] % _SECP_N
        if r == 0 or (r >> 255) != 0:
            continue
        s = (pow(k, _SECP_N - 2, _SECP_N) * (z + r)) % _SECP_N
        if s == 0:
            continue
        if s > _SECP_N // 2:
            s = _SECP_N - s
        return r, s
    raise RuntimeError("Failed to find deterministic ECDSA nonce")


def _encode_der_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _encode_ecdsa_sig(r: int, s: int, non_strict_ber: bool = False) -> bytes:
    body = _encode_der_int(r) + _encode_der_int(s)
    if non_strict_ber:
        der = b"\x30\x81" + bytes([len(body)]) + body
    else:
        der = b"\x30" + bytes([len(body)]) + body
    return der + b"\x01"


def make_coinbase_tx(
    height: int,
    spk: bytes,
    tag: bytes = b"CVC!",
    fee_sats: int = 0,
    tx_version: int = 1,
) -> tuple[bytes, bytes]:
    subsidy = 50_0000_0000 >> (height // 150)
    value_sats = subsidy + fee_sats
    ssig = _encode_bip34_height(height) + bytes([len(tag)]) + tag
    tx = (
        struct.pack("<I", tx_version)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + _encode_varint(len(ssig))
        + ssig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", value_sats)
        + _encode_varint(len(spk))
        + spk
        + struct.pack("<I", 0)
    )
    return tx, dsha256(tx)


def mine_block(
    prev_hash_le: bytes,
    blk_time: int,
    txs: list[tuple[bytes, bytes]],
    block_version: int = 4,
) -> tuple[bytes, bytes]:
    mroot = _merkle_root([h for _, h in txs])
    target = _bits_to_target(REGTEST_BITS)
    nonce = 0
    while True:
        header = (
            struct.pack("<I", block_version)
            + prev_hash_le
            + mroot
            + struct.pack("<III", blk_time, REGTEST_BITS, nonce)
        )
        bh = dsha256(header)
        if int.from_bytes(bh, "little") <= target:
            raw = header + _encode_varint(len(txs)) + b"".join(t for t, _ in txs)
            return raw, bh
        nonce += 1


def build_p2pk_spend_tx(
    prev_txid_le: bytes,
    out_spk: bytes,
    out_sats: int,
    non_strict_ber: bool = False,
) -> tuple[bytes, bytes]:
    preimage = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + _encode_varint(len(P2PK_G_SPK))
        + P2PK_G_SPK
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + _encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", 0)
        + struct.pack("<I", 1)
    )
    r, s = _sign_ecdsa_d1(dsha256(preimage))
    sig = _encode_ecdsa_sig(r, s, non_strict_ber=non_strict_ber)
    scriptsig = bytes([len(sig)]) + sig
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + _encode_varint(len(scriptsig))
        + scriptsig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + _encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", 0)
    )
    return tx, dsha256(tx)


def build_p2sh_op_true_spend_tx(
    prev_txid_le: bytes,
    out_spk: bytes,
    out_sats: int,
    vout: int = 0,
) -> tuple[bytes, bytes]:
    scriptsig = bytes([len(OP_TRUE_REDEEM)]) + OP_TRUE_REDEEM
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", vout)
        + _encode_varint(len(scriptsig))
        + scriptsig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + _encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", 0)
    )
    return tx, dsha256(tx)


@lru_cache(maxsize=4)
def build_legacy_seed_chain(seed_len: int = 101, block_version: int = 4) -> dict[str, Any]:
    """Build a deterministic legacy regtest chain (P2PK coinbase #1 + P2SH(OP_TRUE) #2..#101)."""
    blocks: list[bytes] = []
    prev_hash = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    blk_time = REGTEST_GENESIS_TIME
    cb1_txid_le = b""

    for h in range(1, seed_len + 1):
        blk_time += 10
        spk = P2PK_G_SPK if h == 1 else P2SH_OP_TRUE_SPK
        cb_raw, cb_txid = make_coinbase_tx(h, spk, tag=b"CVC0")
        if h == 1:
            cb1_txid_le = cb_txid
        raw_blk, prev_hash = mine_block(
            prev_hash, blk_time, [(cb_raw, cb_txid)], block_version=block_version
        )
        blocks.append(raw_blk)

    return {
        "blocks": tuple(blocks),
        "tip_hash_le": prev_hash,
        "tip_hash": internal_hash_to_display(prev_hash),
        "last_time": blk_time,
        "cb1_txid_le": cb1_txid_le,
    }


@lru_cache(maxsize=2)
def build_full_track_a_snapshot() -> tuple[tuple[bytes, ...], bytes]:
    """Deterministically precompute the 107-block legacy chain + Block #108 for fixture use."""
    seed = build_legacy_seed_chain(101, block_version=4)
    blocks = list(seed["blocks"])
    prev_hash = seed["tip_hash_le"]
    blk_time = int(seed["last_time"])
    prev_utxo_txid = seed["cb1_txid_le"]
    current_sats = 50_0000_0000
    fee = 1_0000

    for idx, (engine_name, _era) in enumerate(CHRONOLOGICAL_ENGINES[:-1]):
        height = 102 + idx
        blk_time += 10
        out_sats = current_sats - fee
        if idx == 0:
            spend_raw, spend_txid = build_p2pk_spend_tx(
                prev_utxo_txid, P2SH_OP_TRUE_SPK, out_sats, non_strict_ber=False
            )
        else:
            spend_raw, spend_txid = build_p2sh_op_true_spend_tx(
                prev_utxo_txid, P2SH_OP_TRUE_SPK, out_sats
            )
        tag = f"E{idx}_{engine_name[-5:]}".encode()[:12]
        cb_raw, cb_txid = make_coinbase_tx(height, P2SH_OP_TRUE_SPK, tag=tag, fee_sats=fee)
        blk_raw, prev_hash = mine_block(
            prev_hash, blk_time, [(cb_raw, cb_txid), (spend_raw, spend_txid)], block_version=4
        )
        blocks.append(blk_raw)
        prev_utxo_txid = spend_txid
        current_sats = out_sats

    return tuple(blocks[:-1]), blocks[-1]


def _start_isolated_bitcoind(
    engine_name: str,
    work_dir: Path,
    timeout_sec: float = 30.0,
) -> tuple[subprocess.Popen[bytes], _RPCClient, str]:
    eng = HistoricalEngine(engine_name, repo_root=WORKSPACE_ROOT)
    binary = eng._resolve_binary("regtest")
    if binary is None:
        raise RuntimeError(f"Binary not available for {engine_name}")
    spec = HISTORICAL_REGISTRY[engine_name]
    flags = eng._supported_cli_flags(binary)
    version_str = eng._binary_version(binary)
    rpc_port = _allocate_local_port()
    rpc_user = "cvc_user"
    rpc_pass = "cvc_pass_local"
    cmd = eng._build_command(
        binary=binary,
        network="regtest",
        work_dir=work_dir,
        rpc_user=rpc_user,
        rpc_pass=rpc_pass,
        rpc_port=rpc_port,
        engine_args=(),
        spec=spec,
        supported_flags=flags,
    )
    work_dir.mkdir(parents=True, exist_ok=True)
    # Use stdout=DEVNULL so v29.0 default console logging never fills a 64 KiB pipe buffer.
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    rpc = _RPCClient(rpc_port, rpc_user, rpc_pass)
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr_text = ""
            if proc.stderr is not None:
                stderr_text = proc.stderr.read().decode("utf-8", errors="replace").strip()
            line, tail = _read_forensic_logs(work_dir)
            _close_pipes(proc)
            raise RuntimeError(
                f"{engine_name} exited early (code={proc.returncode}): {stderr_text or line or tail[-400:]}"
            )
        try:
            if rpc.call("getblockhash", [0], timeout=1.0) == REGTEST_GENESIS_HASH:
                return proc, rpc, version_str
        except Exception:
            time.sleep(0.05)
    _terminate_process_group(proc)
    _close_pipes(proc)
    raise TimeoutError(f"Timed out waiting for {engine_name} RPC readiness")


def _stop_isolated_bitcoind(proc: subprocess.Popen[bytes] | None, rpc: _RPCClient | None) -> None:
    if proc is None:
        return
    if proc.poll() is None and rpc is not None:
        try:
            rpc.call("stop", [], timeout=5.0)
            proc.wait(timeout=10.0)
        except Exception:
            pass
    if proc.poll() is None:
        _terminate_process_group(proc)
    _close_pipes(proc)


def run_track_a_continuity(work_root: Path) -> dict[str, Any]:
    """Run Track A successive chain handoff from v0.7.2 through v29.0 and libbitcoinkernel."""
    seed = build_legacy_seed_chain(101, block_version=4)
    accumulated_blocks: list[bytes] = list(seed["blocks"])
    prev_hash_le: bytes = seed["tip_hash_le"]
    blk_time: int = int(seed["last_time"])
    prev_utxo_txid: bytes = seed["cb1_txid_le"]
    current_sats = 50_0000_0000
    fee = 1_0000

    records: list[dict[str, Any]] = []
    track_dir = work_root / "track_a"
    track_dir.mkdir(parents=True, exist_ok=True)

    # First check why nVersion >= 4 is required for modern regtest (BIP65Height = 1 on v29.0 / kernel)
    nver2_blocks = build_legacy_seed_chain(3, block_version=2)["blocks"]
    nver2_v072 = HistoricalEngine("bitcoind_v0_7_2", repo_root=WORKSPACE_ROOT).run(
        ExecutionRequest(
            fixture_id="nver2_probe",
            mode="block_chainstate",
            network="regtest",
            payload_bytes=nver2_blocks[-1],
            work_dir=track_dir / "nver2_v072",
            timeout_sec=30,
            chainstate_context={"seed_blocks": list(nver2_blocks[:-1])},
        )
    )
    nver2_v290 = HistoricalEngine("bitcoind_v29_0", repo_root=WORKSPACE_ROOT).run(
        ExecutionRequest(
            fixture_id="nver2_probe",
            mode="block_chainstate",
            network="regtest",
            payload_bytes=nver2_blocks[-1],
            work_dir=track_dir / "nver2_v290",
            timeout_sec=30,
            chainstate_context={"seed_blocks": list(nver2_blocks[:-1])},
        )
    )
    nver2_kern = KernelEngine().run(
        ExecutionRequest(
            fixture_id="nver2_probe",
            mode="block_chainstate",
            network="regtest",
            payload_bytes=nver2_blocks[-1],
            work_dir=track_dir / "nver2_kern",
            timeout_sec=30,
            chainstate_context={"seed_blocks": list(nver2_blocks[:-1])},
        )
    )

    for idx, (engine_name, era) in enumerate(CHRONOLOGICAL_ENGINES):
        t0 = time.perf_counter()
        eng_dir = track_dir / f"{idx:02d}_{engine_name}"
        eng_dir.mkdir(parents=True, exist_ok=True)

        if engine_name == "libbitcoinkernel":
            chainman: Any = None
            pre_height = 0
            post_height = 0
            tip_hash = ""
            error_reason = ""
            accepted = False
            try:
                chainman = pbk.load_chainman(eng_dir, chain_type=pbk.ChainType.REGTEST)
                pre_height = chainman.best_entry.height
                for blk_bytes in accumulated_blocks:
                    chainman.process_block(pbk.Block(blk_bytes))
                post_height = chainman.best_entry.height
                tip_hash = internal_hash_to_display(bytes(chainman.best_entry.block_hash))
                expected_tip = internal_hash_to_display(prev_hash_le)
                accepted = post_height == len(accumulated_blocks) and tip_hash == expected_tip
                if not accepted:
                    error_reason = f"height={post_height}/{len(accumulated_blocks)}, tip={tip_hash}"
            except Exception as exc:
                error_reason = f"{type(exc).__name__}: {exc}"
            finally:
                del chainman
                gc.collect()

            records.append(
                {
                    "track": "track_a_continuity",
                    "engine": engine_name,
                    "era": era,
                    "accepted": accepted,
                    "pre_height": pre_height,
                    "post_height": post_height,
                    "tip_hash": tip_hash,
                    "spent_txid": None,
                    "appended_block_height": None,
                    "error_reason": error_reason,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )
            continue

        proc: subprocess.Popen[bytes] | None = None
        rpc: _RPCClient | None = None
        pre_height = 0
        post_height = 0
        tip_hash = ""
        error_reason = ""
        accepted = False
        spend_txid_display = ""
        new_height = len(accumulated_blocks) + 1

        try:
            proc, rpc, _ver = _start_isolated_bitcoind(engine_name, eng_dir)
            for blk_idx, blk_bytes in enumerate(accumulated_blocks, start=1):
                res = rpc.call("submitblock", [blk_bytes.hex()], timeout=15.0)
                if res is not None:
                    raise RuntimeError(f"Inherited block #{blk_idx} rejected: {res}")

            pre_height = int(rpc.call("getblockcount", [], timeout=5.0))
            if pre_height != len(accumulated_blocks):
                raise RuntimeError(
                    f"Inherited height mismatch: expected {len(accumulated_blocks)}, got {pre_height}"
                )

            # Construct and mine the next era block spending the inherited UTXO
            blk_time += 10
            out_sats = current_sats - fee
            if idx == 0:
                spend_raw, spend_txid = build_p2pk_spend_tx(
                    prev_utxo_txid, P2SH_OP_TRUE_SPK, out_sats, non_strict_ber=False
                )
            else:
                spend_raw, spend_txid = build_p2sh_op_true_spend_tx(
                    prev_utxo_txid, P2SH_OP_TRUE_SPK, out_sats
                )
            spend_txid_display = internal_hash_to_display(spend_txid)
            tag = f"E{idx}_{engine_name[-5:]}".encode()[:12]
            cb_raw, cb_txid = make_coinbase_tx(
                new_height, P2SH_OP_TRUE_SPK, tag=tag, fee_sats=fee
            )
            new_blk_raw, new_blk_hash_le = mine_block(
                prev_hash_le,
                blk_time,
                [(cb_raw, cb_txid), (spend_raw, spend_txid)],
                block_version=4,
            )

            sub_res = rpc.call("submitblock", [new_blk_raw.hex()], timeout=15.0)
            post_height = int(rpc.call("getblockcount", [], timeout=5.0))
            tip_hash = str(rpc.call("getblockhash", [post_height], timeout=5.0))
            expected_tip = internal_hash_to_display(new_blk_hash_le)

            if sub_res is None and post_height == pre_height + 1 and tip_hash == expected_tip:
                accepted = True
                accumulated_blocks.append(new_blk_raw)
                prev_hash_le = new_blk_hash_le
                prev_utxo_txid = spend_txid
                current_sats = out_sats
            else:
                error_reason = f"submitblock={sub_res}, post_height={post_height}, tip={tip_hash}"
        except Exception as exc:
            error_reason = str(exc)
        finally:
            _stop_isolated_bitcoind(proc, rpc)

        records.append(
            {
                "track": "track_a_continuity",
                "engine": engine_name,
                "era": era,
                "accepted": accepted,
                "pre_height": pre_height,
                "post_height": post_height,
                "tip_hash": tip_hash,
                "spent_txid": spend_txid_display,
                "appended_block_height": new_height,
                "error_reason": error_reason,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        )

    return {
        "initial_seed_height": 101,
        "final_chain_height": len(accumulated_blocks),
        "final_tip_hash": internal_hash_to_display(prev_hash_le),
        "nversion2_compatibility_probe": {
            "bitcoind_v0_7_2": {"status": nver2_v072.status.value, "reason": nver2_v072.reason},
            "bitcoind_v29_0": {"status": nver2_v290.status.value, "reason": nver2_v290.reason},
            "libbitcoinkernel": {"status": nver2_kern.status.value, "reason": nver2_kern.reason},
        },
        "records": records,
    }


def run_datadir_handoff_probe(work_root: Path) -> dict[str, Any]:
    """Copy populated v0.16.2 (and v0.10.4 baseline) datadirs directly without submitblock replay."""
    handoff_dir = work_root / "datadir_handoff"
    handoff_dir.mkdir(parents=True, exist_ok=True)
    seed10 = list(build_legacy_seed_chain(10, block_version=4)["blocks"])

    def _populate_source(source_engine: str) -> tuple[Path, int, str]:
        src_dir = handoff_dir / f"src_{source_engine}"
        proc: subprocess.Popen[bytes] | None = None
        rpc: _RPCClient | None = None
        try:
            proc, rpc, _ = _start_isolated_bitcoind(source_engine, src_dir)
            for blk in seed10:
                res = rpc.call("submitblock", [blk.hex()], timeout=10.0)
                if res is not None:
                    raise RuntimeError(f"{source_engine} seed rejected: {res}")
            h = int(rpc.call("getblockcount", [], timeout=5.0))
            tip = str(rpc.call("getblockhash", [h], timeout=5.0))
            return src_dir, h, tip
        finally:
            _stop_isolated_bitcoind(proc, rpc)

    def _probe_targets(
        source_engine: str, src_dir: Path, src_height: int, src_tip: str
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for target_engine, era in (
            ("bitcoind_v0_16_3", "2018 (Patched CVE-2018-17144)"),
            ("bitcoind_v29_0", "2025 (CMake C++20)"),
            ("libbitcoinkernel", "2026 (C++20 Consensus Kernel)"),
        ):
            t0 = time.perf_counter()
            dst_dir = handoff_dir / f"{source_engine}_to_{target_engine}"
            shutil.copytree(src_dir, dst_dir)
            accepted = False
            post_height = 0
            tip_hash = ""
            error_reason = ""

            if target_engine == "libbitcoinkernel":
                chainman: Any = None
                try:
                    # CRITICAL: bitcoind -regtest -datadir=<root> stores blocks/ and chainstate/
                    # under <root>/regtest/, whereas pbk.load_chainman reads <dir>/blocks directly.
                    chainman = pbk.load_chainman(
                        dst_dir / "regtest", chain_type=pbk.ChainType.REGTEST
                    )
                    post_height = chainman.best_entry.height
                    tip_hash = internal_hash_to_display(bytes(chainman.best_entry.block_hash))
                    accepted = post_height == src_height and tip_hash == src_tip
                    if not accepted:
                        error_reason = (
                            f"CHAINSTATE_MISMATCH: expected height={src_height}, got {post_height}"
                        )
                except Exception as exc:
                    error_reason = f"{type(exc).__name__}: {exc}"
                finally:
                    del chainman
                    gc.collect()
            else:
                proc: subprocess.Popen[bytes] | None = None
                rpc: _RPCClient | None = None
                try:
                    proc, rpc, _ = _start_isolated_bitcoind(target_engine, dst_dir)
                    post_height = int(rpc.call("getblockcount", [], timeout=5.0))
                    tip_hash = str(rpc.call("getblockhash", [post_height], timeout=5.0))
                    accepted = post_height == src_height and tip_hash == src_tip
                    if not accepted:
                        error_reason = (
                            f"CHAINSTATE_NOT_REUSED: expected height={src_height}, got {post_height}"
                        )
                except Exception as exc:
                    error_reason = str(exc)
                finally:
                    _stop_isolated_bitcoind(proc, rpc)

            results.append(
                {
                    "track": "datadir_handoff",
                    "source_engine": source_engine,
                    "engine": target_engine,
                    "era": era,
                    "accepted": accepted,
                    "pre_height": src_height,
                    "post_height": post_height,
                    "tip_hash": tip_hash,
                    "error_reason": error_reason,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )
        return results

    src162_dir, h162, tip162 = _populate_source("bitcoind_v0_16_2")
    src104_dir, h104, tip104 = _populate_source("bitcoind_v0_10_4")

    return {
        "v0_16_2_source": {"height": h162, "tip_hash": tip162},
        "v0_16_2_handoffs": _probe_targets("bitcoind_v0_16_2", src162_dir, h162, tip162),
        "v0_10_4_source": {"height": h104, "tip_hash": tip104},
        "v0_10_4_handoffs": _probe_targets("bitcoind_v0_10_4", src104_dir, h104, tip104),
    }


@lru_cache(maxsize=2)
def _build_track_b_payloads() -> dict[str, tuple[list[bytes], bytes, int]]:
    """Build self-contained boundary chains for Track B without mutating M3 files."""
    # 1. BIP-66 non-strict BER Block #752
    blocks66: list[bytes] = []
    prev = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = REGTEST_GENESIS_TIME
    cb1_66 = b""
    for h in range(1, 752):
        t += 10
        cb_raw, cb_hash = make_coinbase_tx(h, P2PK_G_SPK, tag=b"B66")
        if h == 1:
            cb1_66 = cb_hash
        blk_raw, prev = mine_block(prev, t, [(cb_raw, cb_hash)], block_version=4)
        blocks66.append(blk_raw)
    cb752_raw, cb752_hash = make_coinbase_tx(752, P2PK_G_SPK, tag=b"B66", fee_sats=1_0000)
    tx_ber_raw, tx_ber_hash = build_p2pk_spend_tx(
        cb1_66, P2PK_G_SPK, 49_9999_0000, non_strict_ber=True
    )
    blk752_ber, _ = mine_block(
        prev, t + 10, [(cb752_raw, cb752_hash), (tx_ber_raw, tx_ber_hash)], block_version=4
    )

    # 2. BIP-65 premature CLTV Block #1,352 (nLockTime=0 < 5000)
    blocks65: list[bytes] = []
    prev = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = REGTEST_GENESIS_TIME
    cb1_65 = b""
    for h in range(1, 1352):
        t += 10
        cb_raw, cb_hash = make_coinbase_tx(h, P2SH_CLTV_SPK, tag=b"B65")
        if h == 1:
            cb1_65 = cb_hash
        blk_raw, prev = mine_block(prev, t, [(cb_raw, cb_hash)], block_version=4)
        blocks65.append(blk_raw)
    cb1352_raw, cb1352_hash = make_coinbase_tx(1352, P2SH_CLTV_SPK, tag=b"B65", fee_sats=1_0000)
    ssig_cltv = bytes([len(CLTV_REDEEM)]) + CLTV_REDEEM
    tx_cltv_raw = (
        struct.pack("<I", 1)
        + b"\x01"
        + cb1_65
        + struct.pack("<I", 0)
        + _encode_varint(len(ssig_cltv))
        + ssig_cltv
        + struct.pack("<I", 0xFFFFFFFE)
        + b"\x01"
        + struct.pack("<Q", 49_9999_0000)
        + _encode_varint(len(P2SH_CLTV_SPK))
        + P2SH_CLTV_SPK
        + struct.pack("<I", 0)
    )
    blk1352_cltv, _ = mine_block(
        prev,
        t + 10,
        [(cb1352_raw, cb1352_hash), (tx_cltv_raw, dsha256(tx_cltv_raw))],
        block_version=4,
    )

    # 3. CVE-2018-17144 duplicate-input Block #102
    blocks102: list[bytes] = []
    prev = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = REGTEST_GENESIS_TIME
    cb1_102 = b""
    for h in range(1, 102):
        t += 10
        cb_raw, cb_hash = make_coinbase_tx(h, P2SH_OP_TRUE_SPK, tag=b"CVE102", tx_version=2)
        if h == 1:
            cb1_102 = cb_hash
        blk_raw, prev = mine_block(prev, t, [(cb_raw, cb_hash)], block_version=0x20000000)
        blocks102.append(blk_raw)
    cb102_raw, cb102_hash = make_coinbase_tx(
        102, P2SH_OP_TRUE_SPK, tag=b"CVE102", fee_sats=1_0000, tx_version=2
    )
    ssig_optrue = bytes([len(OP_TRUE_REDEEM)]) + OP_TRUE_REDEEM
    dup_input = (
        cb1_102
        + struct.pack("<I", 0)
        + _encode_varint(len(ssig_optrue))
        + ssig_optrue
        + struct.pack("<I", 0xFFFFFFFF)
    )
    tx_dup = (
        struct.pack("<I", 2)
        + b"\x02"
        + dup_input
        + dup_input
        + b"\x01"
        + struct.pack("<Q", 99_9999_0000)
        + _encode_varint(len(P2SH_OP_TRUE_SPK))
        + P2SH_OP_TRUE_SPK
        + struct.pack("<I", 0)
    )
    blk102_dup, _ = mine_block(
        prev,
        t + 10,
        [(cb102_raw, cb102_hash), (tx_dup, dsha256(tx_dup))],
        block_version=0x20000000,
    )

    return {
        "bip66_non_strict_ber": (blocks66, blk752_ber, 751),
        "bip65_premature_cltv": (blocks65, blk1352_cltv, 1351),
        "cve_2018_17144_duplicate_inputs": (blocks102, blk102_dup, 101),
    }


def _evaluate_boundary_engine(
    scenario: str,
    engine_name: str,
    era: str,
    seed_blocks: list[bytes],
    target_block: bytes,
    seed_height: int,
    work_dir: Path,
) -> dict[str, Any]:
    req = ExecutionRequest(
        fixture_id=f"track_b_{scenario}",
        mode="block_chainstate",
        network="regtest",
        payload_bytes=target_block,
        work_dir=work_dir,
        timeout_sec=120,
        chainstate_context={"seed_blocks": seed_blocks},
    )
    engine = (
        KernelEngine()
        if engine_name == "libbitcoinkernel"
        else HistoricalEngine(engine_name, repo_root=WORKSPACE_ROOT)
    )
    res = engine.run(req)
    return {
        "track": f"track_b_{scenario}",
        "scenario": scenario,
        "engine": engine_name,
        "era": era,
        "accepted": res.status == EngineStatus.PASS,
        "status": res.status.value,
        "pre_height": res.metadata.get("pre_height", seed_height),
        "post_height": res.metadata.get("post_height", seed_height),
        "tip_hash": res.metadata.get("post_tip") or res.metadata.get("block_hash", ""),
        "error_reason": "" if res.status == EngineStatus.PASS else res.reason,
        "duration_ms": res.duration_ms,
    }


def run_track_b_boundaries(work_root: Path) -> dict[str, list[dict[str, Any]]]:
    """Replay legacy-valid boundary blocks across chronological engines."""
    payloads = _build_track_b_payloads()
    track_dir = work_root / "track_b"
    track_dir.mkdir(parents=True, exist_ok=True)
    era_map = dict(CHRONOLOGICAL_ENGINES)

    scenarios_engines: dict[str, tuple[str, ...]] = {
        "bip66_non_strict_ber": (
            "bitcoind_v0_9_3",
            "bitcoind_v0_10_4",
            "bitcoind_v0_16_2",
            "bitcoind_v0_16_3",
            "bitcoind_v29_0",
            "libbitcoinkernel",
        ),
        "bip65_premature_cltv": (
            "bitcoind_v0_10_4",
            "bitcoind_v0_16_2",
            "bitcoind_v0_16_3",
            "bitcoind_v29_0",
            "libbitcoinkernel",
        ),
        "cve_2018_17144_duplicate_inputs": (
            "bitcoind_v0_7_2",
            "bitcoind_v0_8_0",
            "bitcoind_v0_9_3",
            "bitcoind_v0_10_4",
            "bitcoind_v0_16_2",
            "bitcoind_v0_16_3",
            "bitcoind_v29_0",
            "libbitcoinkernel",
        ),
    }

    results: dict[str, list[dict[str, Any]]] = {}
    for scenario, engines in scenarios_engines.items():
        seed_blocks, target_block, seed_height = payloads[scenario]
        rows: list[dict[str, Any]] = []
        for eng in engines:
            rows.append(
                _evaluate_boundary_engine(
                    scenario=scenario,
                    engine_name=eng,
                    era=era_map[eng],
                    seed_blocks=seed_blocks,
                    target_block=target_block,
                    seed_height=seed_height,
                    work_dir=track_dir / f"{scenario}_{eng}",
                )
            )
        results[scenario] = rows
    return results


def run_experiment(work_root: Path | None = None) -> dict[str, Any]:
    created_root = False
    if work_root is None:
        WORK_DATADIR_ROOT.mkdir(parents=True, exist_ok=True)
        work_root = WORK_DATADIR_ROOT / f"cvc_exp_{os.getpid()}_{int(time.time() * 1000)}"
        work_root.mkdir(parents=True, exist_ok=True)
        created_root = True

    try:
        track_a = run_track_a_continuity(work_root)
        handoff = run_datadir_handoff_probe(work_root)
        track_b = run_track_b_boundaries(work_root)
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "network": "regtest",
            "track_a_continuity": track_a,
            "datadir_handoff_probe": handoff,
            "track_b_invalidation_boundaries": track_b,
        }
    finally:
        if created_root:
            shutil.rmtree(work_root, ignore_errors=True)
            try:
                WORK_DATADIR_ROOT.rmdir()
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the cross-version local chain continuity, datadir handoff, and boundary experiment."
    )
    parser.add_argument(
        "--report",
        default=None,
        help="Path to write JSON report (never /tmp/ or /dev/shm/; defaults to .work_datadir/cross_version_chain_report.json).",
    )
    args = parser.parse_args(argv)

    default_used = args.report is None
    raw_report = args.report or str(WORK_DATADIR_ROOT / "cross_version_chain_report.json")
    try:
        report_path = _validate_report_path(raw_report)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    report = run_experiment()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("=" * 88)
    print("CROSS-VERSION LOCAL REGTEST CHAIN EXPERIMENT")
    print("=" * 88)
    print("Track A (Successive Continuity):")
    for rec in report["track_a_continuity"]["records"]:
        print(
            f"  {rec['engine']:<18s} | accepted={str(rec['accepted']):<5s} | "
            f"{rec['pre_height']} -> {rec['post_height']} | {rec['duration_ms']:>7.1f} ms | {rec['tip_hash'][:18]}..."
        )
    print("\nDatadir Handoff Probe (v0.16.2 source -> targets):")
    for rec in report["datadir_handoff_probe"]["v0_16_2_handoffs"]:
        print(
            f"  {rec['engine']:<18s} | accepted={str(rec['accepted']):<5s} | "
            f"{rec['pre_height']} -> {rec['post_height']} | {rec['error_reason'] or 'OK'}"
        )
    print("\nTrack B (Legacy-Valid Boundary Invalidation):")
    for scenario, rows in report["track_b_invalidation_boundaries"].items():
        print(f"  [{scenario}]")
        for rec in rows:
            print(
                f"    {rec['engine']:<18s} | accepted={str(rec['accepted']):<5s} | "
                f"{rec['pre_height']} -> {rec['post_height']} | {rec['error_reason'][:72] or 'OK'}"
            )
    print(f"\nReport written to: {report_path}")
    if default_used:
        print("Note: default report is inside .work_datadir/ (clean up when finished inspecting).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
