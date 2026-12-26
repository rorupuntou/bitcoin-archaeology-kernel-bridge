#!/usr/bin/env python3
"""
================================================================================
LIVE DIFFERENTIAL CONSENSUS LAB: BIP-65 OP_CHECKLOCKTIMEVERIFY (DECEMBER 2015)
================================================================================
Pits four real Bitcoin consensus engines against the EXACT SAME regtest chain
(1,351 version-4 blocks, activating BIP-65 at height 1,351 on regtest) and the
EXACT SAME Block #1,352 attempting a premature spend of a CLTV-locked P2SH UTXO:

  Redeem Script : <5000> OP_CHECKLOCKTIMEVERIFY (0xb1) OP_DROP OP_TRUE
  Spending TX   : nLockTime = 0, nSequence = 0xFFFFFFFE (violates lock height 5000!)

Expected live consensus split across 11 years of Bitcoin Core:
  1. bitcoind v0.10.4       (Pre-BIP-65: 0xb1 is OP_NOP2 -> ACCEPTS premature spend!)
  2. bitcoind v0.16.3       (BIP-65 active               -> REJECTS!)
  3. bitcoind v29.0         (BIP-65 active, CMake C++20  -> REJECTS!)
  4. libbitcoinkernel C++20 (BIP-65 active               -> REJECTS block;
                             ScriptPubkey.verify: P2SH=True, P2SH|CLTV=False!)

Zero real keys needed (pure P2SH timelock script), isolated in .tmp_lab/.
================================================================================
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import pbk
from pbk import (
    Block,
    ChainType,
    ScriptPubkey,
    ScriptVerificationFlags,
    Transaction,
    load_chainman,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

REGTEST_GENESIS_HASH = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
REGTEST_GENESIS_TIME = 1296688602
REGTEST_BITS = 0x207FFFFF
BIP65_REGTEST_HEIGHT = 1351

# P2SH redeemScript: <5000> (0x02 0x88 0x13) OP_CHECKLOCKTIMEVERIFY (0xb1) OP_DROP (0x75) OP_TRUE (0x51)
LOCK_HEIGHT = 5000
CLTV_REDEEM_SCRIPT = b"\x02\x88\x13\xb1\x75\x51"


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def hash160(b: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(hashlib.sha256(b).digest())
    return h.digest()


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def encode_bip34_height(height: int) -> bytes:
    if height == 0:
        return b"\x00"
    if 1 <= height <= 16:
        return bytes([0x50 + height])
    b = []
    n = height
    while n > 0:
        b.append(n & 0xFF)
        n >>= 8
    if b[-1] & 0x80:
        b.append(0x00)
    return bytes([len(b)]) + bytes(b)


def bits_to_target(bits: int) -> int:
    exp = bits >> 24
    mant = bits & 0x007FFFFF
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def merkle_root(tx_hashes: list[bytes]) -> bytes:
    level = list(tx_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def resolve_nix_bitcoind(flake_attr: str) -> str:
    out = subprocess.check_output(
        [
            "nix",
            "--extra-experimental-features",
            "nix-command flakes",
            "build",
            f"{BASE_DIR}#{flake_attr}",
            "--no-link",
            "--print-out-paths",
        ],
        text=True,
    ).strip()
    binary = os.path.join(out.splitlines()[-1], "bin", "bitcoind")
    if not os.path.isfile(binary):
        raise FileNotFoundError(f"bitcoind not found at {binary}")
    return binary


class RPCClient:
    def __init__(self, port: int):
        self.url = f"http://127.0.0.1:{port}/"
        token = base64.b64encode(b"bip65_user:bip65_pass_2015").decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }

    def call(self, method: str, params=None):
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": "bip65", "method": method, "params": params or []}
        ).encode()
        req = urllib.request.Request(self.url, data=payload, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode())
                if data.get("error") is not None:
                    raise RuntimeError(f"RPC error ({method}): {data['error']}")
                return data["result"]
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            raise RuntimeError(f"RPC HTTP {e.code} ({method}): {body}")


class RegtestBitcoind:
    def __init__(self, name: str, binary: str, datadir: str, rpcport: int, legacy_connect: bool = False):
        self.name = name
        self.binary = binary
        self.datadir = datadir
        self.rpcport = rpcport
        self.legacy_connect = legacy_connect
        self.proc = None
        self.rpc = RPCClient(rpcport)

    def start(self):
        os.makedirs(self.datadir, exist_ok=True)
        cmd = [
            self.binary,
            "-regtest",
            f"-datadir={self.datadir}",
            "-server=1",
            "-listen=0",
            "-dnsseed=0",
            "-rpcuser=bip65_user",
            "-rpcpassword=bip65_pass_2015",
            f"-rpcport={self.rpcport}",
        ]
        cmd.append("-connect=0" if self.legacy_connect else "-noconnect")
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 25.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode(errors="replace")
                raise RuntimeError(f"{self.name} exited early ({self.proc.returncode}): {err}")
            try:
                if self.rpc.call("getblockhash", [0]) == REGTEST_GENESIS_HASH:
                    return
            except Exception:
                time.sleep(0.05)
        raise TimeoutError(f"Timed out starting {self.name}")

    def submit_block(self, raw_hex: str) -> tuple[str | None, float]:
        t0 = time.perf_counter()
        try:
            res = self.rpc.call("submitblock", [raw_hex])
        except Exception as e:
            res = f"ERR: {e}"
        return res, (time.perf_counter() - t0) * 1000.0

    def height(self) -> int:
        return self.rpc.call("getblockcount")

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            try:
                self.rpc.call("stop")
                self.proc.wait(timeout=10)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=5)


def make_coinbase_tx(height: int, spk: bytes, fee_sats: int = 0) -> tuple[bytes, bytes]:
    subsidy = 50_0000_0000 >> (height // 150)
    value_sats = subsidy + fee_sats
    ssig = encode_bip34_height(height) + b"\x04b65!"
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + encode_varint(len(ssig))
        + ssig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", value_sats)
        + encode_varint(len(spk))
        + spk
        + struct.pack("<I", 0)
    )
    return tx, dsha256(tx)


def mine_v4_block(prev_hash_le: bytes, blk_time: int, txs: list[tuple[bytes, bytes]]) -> tuple[bytes, bytes]:
    mroot = merkle_root([h for _, h in txs])
    target = bits_to_target(REGTEST_BITS)
    nonce = 0
    while True:
        header = (
            struct.pack("<I", 4)  # nVersion = 4 (BIP-65 enforcement version)
            + prev_hash_le
            + mroot
            + struct.pack("<III", blk_time, REGTEST_BITS, nonce)
        )
        h = dsha256(header)
        if int.from_bytes(h, "little") <= target:
            raw = header + encode_varint(len(txs)) + b"".join(t for t, _ in txs)
            return raw, h
        nonce += 1


def build_cltv_spend_tx(prev_txid_le: bytes, out_spk: bytes, out_sats: int, nlocktime: int) -> tuple[bytes, bytes]:
    # scriptSig pushes CLTV_REDEEM_SCRIPT: <len=6><02 88 13 b1 75 51>
    ssig = bytes([len(CLTV_REDEEM_SCRIPT)]) + CLTV_REDEEM_SCRIPT
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + encode_varint(len(ssig))
        + ssig
        + struct.pack("<I", 0xFFFFFFFE)  # non-final sequence so nLockTime is active
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", nlocktime)
    )
    return tx, dsha256(tx)


def run_bip65_lab(report_path: str | None):
    print("=" * 88)
    print("LIVE DIFFERENTIAL LAB: BIP-65 CLTV (v0.10.4 vs v0.16.3 vs v29.0 vs libbitcoinkernel)")
    print("=" * 88)

    bin_104 = resolve_nix_bitcoind("bitcoind-v0_10_4")
    bin_163 = resolve_nix_bitcoind("bitcoind-v0_16_3")
    bin_290 = resolve_nix_bitcoind("bitcoind-v29_0")

    p2sh_cltv_spk = b"\xa9\x14" + hash160(CLTV_REDEEM_SCRIPT) + b"\x87"

    print(f"[1/4] Pre-mining {BIP65_REGTEST_HEIGHT} version-4 regtest blocks (BIP-65 active at #{BIP65_REGTEST_HEIGHT})...")
    blocks = []
    prev_hash = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = REGTEST_GENESIS_TIME
    cb1_hash = None
    for h in range(1, BIP65_REGTEST_HEIGHT + 1):
        t += 10
        cb_raw, cb_hash = make_coinbase_tx(h, p2sh_cltv_spk)
        if h == 1:
            cb1_hash = cb_hash
        blk_raw, prev_hash = mine_v4_block(prev_hash, t, [(cb_raw, cb_hash)])
        blocks.append(blk_raw)
    tip_1351 = prev_hash

    # Build Block #1,352 with PREMATURE CLTV spend (nLockTime=0 < required lock height 5000!)
    cb_next_raw, cb_next_hash = make_coinbase_tx(BIP65_REGTEST_HEIGHT + 1, p2sh_cltv_spk, fee_sats=1_0000)
    tx_premature_raw, tx_premature_hash = build_cltv_spend_tx(cb1_hash, p2sh_cltv_spk, 49_9999_0000, nlocktime=0)
    blk_premature, blk_premature_hash = mine_v4_block(
        tip_1351, t + 10, [(cb_next_raw, cb_next_hash), (tx_premature_raw, tx_premature_hash)]
    )

    # Control TX with nLockTime=5000 (satisfies CLTV script check in libbitcoinkernel)
    tx_valid_cltv_raw, _ = build_cltv_spend_tx(cb1_hash, p2sh_cltv_spk, 49_9999_0000, nlocktime=LOCK_HEIGHT)

    tmp_root = os.path.join(BASE_DIR, ".tmp_lab")
    os.makedirs(tmp_root, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="bip65_lab_", dir=tmp_root)
    n104 = RegtestBitcoind("bitcoind v0.10.4", bin_104, os.path.join(workdir, "n104"), 19504, legacy_connect=True)
    n163 = RegtestBitcoind("bitcoind v0.16.3", bin_163, os.path.join(workdir, "n163"), 19563, legacy_connect=False)
    n290 = RegtestBitcoind("bitcoind v29.0", bin_290, os.path.join(workdir, "n290"), 19590, legacy_connect=False)
    kdir = os.path.join(workdir, "kernel")
    os.makedirs(kdir, exist_ok=True)

    try:
        print(f"[2/4] Syncing all 4 engines to identical tip #{BIP65_REGTEST_HEIGHT}...")
        n104.start()
        n163.start()
        n290.start()
        chainman = load_chainman(kdir, chain_type=ChainType.REGTEST)

        for blk in blocks:
            h_hex = blk.hex()
            n104.submit_block(h_hex)
            n163.submit_block(h_hex)
            n290.submit_block(h_hex)
            chainman.process_block(Block(blk))

        assert n104.height() == n163.height() == n290.height() == chainman.best_entry.height == BIP65_REGTEST_HEIGHT
        print(f"      [OK] All 4 engines synchronized at identical tip #{BIP65_REGTEST_HEIGHT} ({tip_1351[::-1].hex()[:20]}...)")

        print(f"[3/4] Submitting IDENTICAL premature-CLTV Block #{BIP65_REGTEST_HEIGHT + 1} (nLockTime=0 < {LOCK_HEIGHT})...")
        blk_hex = blk_premature.hex()
        r104, t104 = n104.submit_block(blk_hex)
        r163, t163 = n163.submit_block(blk_hex)
        r290, t290 = n290.submit_block(blk_hex)

        h104 = n104.height()
        h163 = n163.height()
        h290 = n290.height()

        t0 = time.perf_counter()
        kern_blk_rejected = False
        try:
            chainman.process_block(Block(blk_premature))
        except Exception:
            kern_blk_rejected = True
        tkern = (time.perf_counter() - t0) * 1000.0
        hkern = chainman.best_entry.height

        print("[4/4] Verifying ScriptVerificationFlags differential in libbitcoinkernel...")
        spk_k = ScriptPubkey(p2sh_cltv_spk)
        tx_prem_k = Transaction(tx_premature_raw)
        tx_ok_k = Transaction(tx_valid_cltv_raw)
        td_prem = pbk.script.PrecomputedTransactionData(tx_prem_k, [pbk.TransactionOutput(spk_k, 50_0000_0000)])
        td_ok = pbk.script.PrecomputedTransactionData(tx_ok_k, [pbk.TransactionOutput(spk_k, 50_0000_0000)])

        k_prem_nop2 = bool(spk_k.verify(50_0000_0000, tx_prem_k, td_prem, 0, ScriptVerificationFlags.P2SH))
        k_prem_cltv = bool(spk_k.verify(50_0000_0000, tx_prem_k, td_prem, 0, ScriptVerificationFlags.P2SH | ScriptVerificationFlags.CHECKLOCKTIMEVERIFY))
        k_ok_cltv = bool(spk_k.verify(50_0000_0000, tx_ok_k, td_ok, 0, ScriptVerificationFlags.P2SH | ScriptVerificationFlags.CHECKLOCKTIMEVERIFY))

        print("\n" + "=" * 88)
        print(f"DIFFERENTIAL CONSENSUS VERDICT (BLOCK #{BIP65_REGTEST_HEIGHT + 1} - BIP-65 CLTV TIMELOCK)")
        print("=" * 88)
        print(f"  * bitcoind v0.10.4 (pre-CLTV) : accepted={h104 == BIP65_REGTEST_HEIGHT + 1} | height={h104} | result={r104} ({t104:.2f} ms)")
        print(f"  * bitcoind v0.16.3 (BIP-65)   : accepted={h163 == BIP65_REGTEST_HEIGHT + 1} | height={h163} | result={r163} ({t163:.2f} ms)")
        print(f"  * bitcoind v29.0   (CMake)    : accepted={h290 == BIP65_REGTEST_HEIGHT + 1} | height={h290} | result={r290} ({t290:.2f} ms)")
        print(f"  * libbitcoinkernel (C++20)    : accepted={hkern == BIP65_REGTEST_HEIGHT + 1} | height={hkern} | P2SH={k_prem_nop2}, P2SH|CLTV={k_prem_cltv}, Control(nLockTime=5000)={k_ok_cltv} ({tkern:.2f} ms)")
        print("=" * 88)

        assert h104 == BIP65_REGTEST_HEIGHT + 1 and r104 is None, "Expected v0.10.4 (pre-CLTV) to ACCEPT!"
        assert h163 == BIP65_REGTEST_HEIGHT and r163 is not None, "Expected v0.16.3 to REJECT!"
        assert h290 == BIP65_REGTEST_HEIGHT and r290 is not None, "Expected v29.0 to REJECT!"
        assert hkern == BIP65_REGTEST_HEIGHT, "Expected libbitcoinkernel to REJECT premature CLTV block!"
        assert k_prem_nop2 is True and k_prem_cltv is False and k_ok_cltv is True

        report = {
            "incident": "BIP-65 OP_CHECKLOCKTIMEVERIFY (December 2015)",
            "activation_height_regtest": BIP65_REGTEST_HEIGHT,
            "lock_height_required": LOCK_HEIGHT,
            "premature_tx_nlocktime": 0,
            "premature_txid": tx_premature_hash[::-1].hex(),
            "verdicts": {
                "bitcoind_v0_10_4": {"accepted": True, "height": h104, "result": r104, "ms": round(t104, 3)},
                "bitcoind_v0_16_3": {"accepted": False, "height": h163, "result": r163, "ms": round(t163, 3)},
                "bitcoind_v29_0": {"accepted": False, "height": h290, "result": r290, "ms": round(t290, 3)},
                "libbitcoinkernel": {
                    "accepted_block": False,
                    "height": hkern,
                    "script_verify_p2sh_only": k_prem_nop2,
                    "script_verify_p2sh_cltv": k_prem_cltv,
                    "script_verify_control_nlocktime_5000": k_ok_cltv,
                    "ms": round(tkern, 3),
                },
            },
        }
        if report_path:
            with open(report_path, "w") as f:
                json.dump(report, f, indent=2)
            print(f"\nReport saved to: {report_path}")
        return report
    finally:
        n104.stop()
        n163.stop()
        n290.stop()
        shutil.rmtree(workdir, ignore_errors=True)
        try:
            os.rmdir(tmp_root)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description="Live BIP-65 CLTV differential consensus lab.")
    parser.add_argument(
        "--report",
        default=os.path.join(BASE_DIR, "bip65_cltv_report.json"),
        help="Output JSON report path.",
    )
    args = parser.parse_args()
    run_bip65_lab(args.report)


if __name__ == "__main__":
    main()
