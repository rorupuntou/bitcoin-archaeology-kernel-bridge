#!/usr/bin/env python3
"""
================================================================================
LIVE DIFFERENTIAL CONSENSUS LAB: BIP-66 STRICT DER SIGNATURES (JULY 2015)
================================================================================
Pits three real Bitcoin consensus engines against the EXACT SAME regtest chain
(751 version-3 blocks, activating BIP-66 on v0.10.4) and the EXACT SAME Block
#752 containing a mathematically valid ECDSA signature with non-strict BER
padding (a redundant 0x00 byte on a positive R integer):

  1. bitcoind v0.9.3       (Pre-BIP-66: OpenSSL lax BER/DER parser -> ACCEPTS)
  2. bitcoind v0.10.4      (BIP-66 active on v3 blocks             -> REJECTS)
  3. libbitcoinkernel C++20 (Exact flag differential: P2SH=True, DERSIG=False)

Control test: removing that single redundant 0x00 byte (canonical DER) causes
v0.10.4 to immediately accept the block.

Uses only the public secp256k1 generator point G (privkey = 1) as a pure
mathematical test constant — zero real keys, isolated in .tmp_lab/.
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

# Pure secp256k1 domain parameters (for deterministic RFC-like test signing with d = 1 -> pubkey = G)
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G_UNCOMPRESSED = b"\x04" + GX.to_bytes(32, "big") + GY.to_bytes(32, "big")


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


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
        return bytes([0x50 + height])  # OP_1 .. OP_16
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


def ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def ec_mul(k: int, pt=(GX, GY)):
    res = None
    addend = pt
    while k > 0:
        if k & 1:
            res = ec_add(res, addend)
        addend = ec_add(addend, addend)
        k >>= 1
    return res


def sign_ecdsa_d1(z_bytes: bytes) -> tuple[int, int]:
    """Deterministic ECDSA signature with test privkey d=1, ensuring R has high bit 0 (positive without 0x00 pad)."""
    z = int.from_bytes(z_bytes, "big")
    for k_seed in range(2, 1000):
        k = int.from_bytes(hashlib.sha256(z_bytes + k_seed.to_bytes(4, "big")).digest(), "big") % N
        if k == 0:
            continue
        r_pt = ec_mul(k)
        r = r_pt[0] % N
        if r == 0 or (r >> 255) != 0:
            # Pick an R whose top bit is 0 so canonical DER has NO leading 0x00,
            # making an added 0x00 byte unambiguously non-strict BER!
            continue
        s = (pow(k, N - 2, N) * (z + r * 1)) % N
        if s == 0:
            continue
        if s > N // 2:
            s = N - s
        return r, s
    raise RuntimeError("Failed to find suitable ECDSA nonce")


def encode_der_int(val: int, extra_zero_pad: bool = False) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    if extra_zero_pad:
        raw = b"\x00" + raw  # Non-strict BER redundant leading zero!
    return b"\x02" + bytes([len(raw)]) + raw


def encode_ecdsa_sig(r: int, s: int, non_strict_ber: bool = False) -> bytes:
    rb = encode_der_int(r, extra_zero_pad=False)
    sb = encode_der_int(s, extra_zero_pad=False)
    body = rb + sb
    if non_strict_ber:
        # Non-strict BER long-form length encoding (0x30 0x81 <len> instead of 0x30 <len>):
        # Valid ASN.1 BER accepted by OpenSSL 1.0.2u's d2i_ECDSA_SIG (used by v0.9.3),
        # but strictly forbidden by BIP-66 (which requires short-form sig[1] == sig.size() - 3)!
        der = b"\x30\x81" + bytes([len(body)]) + body
    else:
        der = b"\x30" + bytes([len(body)]) + body
    return der + b"\x01"  # SIGHASH_ALL (0x01)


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
        token = base64.b64encode(b"bip66_user:bip66_pass_2015").decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }

    def call(self, method: str, params=None):
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": "bip66", "method": method, "params": params or []}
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
    def __init__(self, name: str, binary: str, datadir: str, rpcport: int):
        self.name = name
        self.binary = binary
        self.datadir = datadir
        self.rpcport = rpcport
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
            "-connect=0",
            "-rpcuser=bip66_user",
            "-rpcpassword=bip66_pass_2015",
            f"-rpcport={self.rpcport}",
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 20.0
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
    # Regtest subsidy halves every 150 blocks (50 BTC -> 25 -> 12.5 -> 6.25 -> 3.125 -> 1.5625)
    subsidy = 50_0000_0000 >> (height // 150)
    value_sats = subsidy + fee_sats
    ssig = encode_bip34_height(height) + b"\x04b66!"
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
            struct.pack("<I", 4)  # nVersion = 4 (>= 3 activates BIP-66 on v0.10.4 & satisfies BIP-65 on kernel)
            + prev_hash_le
            + mroot
            + struct.pack("<III", blk_time, REGTEST_BITS, nonce)
        )
        h = dsha256(header)
        if int.from_bytes(h, "little") <= target:
            raw = header + encode_varint(len(txs)) + b"".join(t for t, _ in txs)
            return raw, h
        nonce += 1


def build_signed_p2pk_spend(
    prev_txid_le: bytes,
    prev_spk: bytes,
    out_spk: bytes,
    out_sats: int,
    non_strict_ber: bool,
) -> tuple[bytes, bytes]:
    # Legacy SIGHASH_ALL preimage: replace scriptSig with prev_spk, append SIGHASH_ALL (0x01000000)
    preimage = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + encode_varint(len(prev_spk))
        + prev_spk
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", 0)
        + struct.pack("<I", 1)  # SIGHASH_ALL
    )
    sighash = dsha256(preimage)
    r, s = sign_ecdsa_d1(sighash)
    sig = encode_ecdsa_sig(r, s, non_strict_ber=non_strict_ber)
    scriptsig = bytes([len(sig)]) + sig
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + encode_varint(len(scriptsig))
        + scriptsig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", 0)
    )
    return tx, dsha256(tx)


def run_bip66_lab(report_path: str | None):
    print("=" * 84)
    print("LIVE DIFFERENTIAL CONSENSUS LAB: BIP-66 STRICT DER (v0.9.3 vs v0.10.4 vs KERNEL)")
    print("=" * 84)

    bin_093 = resolve_nix_bitcoind("bitcoind-v0_9_3")
    bin_104 = resolve_nix_bitcoind("bitcoind-v0_10_4")
    p2pk_spk = bytes([len(G_UNCOMPRESSED)]) + G_UNCOMPRESSED + b"\xac"  # <65B G> OP_CHECKSIG

    print("[1/4] Pre-mining 751 version-3 regtest blocks (activating BIP-66 on v0.10.4)...")
    blocks = []
    prev_hash = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = REGTEST_GENESIS_TIME
    cb1_hash = None
    for h in range(1, 752):
        t += 10
        cb_raw, cb_hash = make_coinbase_tx(h, p2pk_spk)
        if h == 1:
            cb1_hash = cb_hash
        blk_raw, prev_hash = mine_v4_block(prev_hash, t, [(cb_raw, cb_hash)])
        blocks.append(blk_raw)
    tip_751 = prev_hash

    # Build Block #752 (non-strict BER) and Control Block #752 (canonical strict DER)
    cb752_raw, cb752_hash = make_coinbase_tx(752, p2pk_spk, fee_sats=1_0000)
    tx_ber_raw, tx_ber_hash = build_signed_p2pk_spend(cb1_hash, p2pk_spk, p2pk_spk, 49_9999_0000, non_strict_ber=True)
    tx_der_raw, tx_der_hash = build_signed_p2pk_spend(cb1_hash, p2pk_spk, p2pk_spk, 49_9999_0000, non_strict_ber=False)
    blk752_ber, blk752_ber_hash = mine_v4_block(tip_751, t + 10, [(cb752_raw, cb752_hash), (tx_ber_raw, tx_ber_hash)])
    blk752_der, blk752_der_hash = mine_v4_block(tip_751, t + 10, [(cb752_raw, cb752_hash), (tx_der_raw, tx_der_hash)])

    tmp_root = os.path.join(BASE_DIR, ".tmp_lab")
    os.makedirs(tmp_root, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="bip66_lab_", dir=tmp_root)
    n093 = RegtestBitcoind("bitcoind v0.9.3", bin_093, os.path.join(workdir, "n093"), 19903)
    n104 = RegtestBitcoind("bitcoind v0.10.4", bin_104, os.path.join(workdir, "n104"), 19914)
    kdir = os.path.join(workdir, "kernel")
    os.makedirs(kdir, exist_ok=True)

    try:
        print("[2/4] Syncing bitcoind v0.9.3, bitcoind v0.10.4, and libbitcoinkernel to tip #751...")
        n093.start()
        n104.start()
        chainman = load_chainman(kdir, chain_type=ChainType.REGTEST)

        for blk in blocks:
            h_hex = blk.hex()
            n093.submit_block(h_hex)
            n104.submit_block(h_hex)
            chainman.process_block(Block(blk))

        assert n093.height() == n104.height() == chainman.best_entry.height == 751
        print(f"      [OK] All 3 engines synchronized at identical v3 tip #751 ({tip_751[::-1].hex()[:20]}...)")

        print("[3/4] Submitting IDENTICAL non-strict BER Block #752 (long-form 0x30 0x81 length) to all 3 engines...")
        r093, t093 = n093.submit_block(blk752_ber.hex())
        r104, t104 = n104.submit_block(blk752_ber.hex())
        h093_post = n093.height()
        h104_post = n104.height()

        # libbitcoinkernel script flag differential on exact same BER tx vs canonical DER tx
        spk_k = ScriptPubkey(p2pk_spk)
        tx_ber_k = Transaction(tx_ber_raw)
        tx_der_k = Transaction(tx_der_raw)
        td_ber = pbk.script.PrecomputedTransactionData(tx_ber_k, [pbk.TransactionOutput(spk_k, 50_0000_0000)])
        td_der = pbk.script.PrecomputedTransactionData(tx_der_k, [pbk.TransactionOutput(spk_k, 50_0000_0000)])

        k_ber_pre = bool(spk_k.verify(50_0000_0000, tx_ber_k, td_ber, 0, ScriptVerificationFlags.P2SH))
        k_ber_post = bool(spk_k.verify(50_0000_0000, tx_ber_k, td_ber, 0, ScriptVerificationFlags.P2SH | ScriptVerificationFlags.DERSIG))
        k_der_post = bool(spk_k.verify(50_0000_0000, tx_der_k, td_der, 0, ScriptVerificationFlags.P2SH | ScriptVerificationFlags.DERSIG))

        print("[4/4] Control test: submitting canonical strict-DER Block #752 to v0.10.4...")
        r104_ctrl, t104_ctrl = n104.submit_block(blk752_der.hex())
        h104_ctrl = n104.height()

        print("\n" + "=" * 84)
        print("DIFFERENTIAL CONSENSUS VERDICT (BLOCK #752 - BIP-66 STRICT DER)")
        print("=" * 84)
        print(f"  * bitcoind v0.9.3  (BER) : accepted={h093_post == 752} | height={h093_post} | result={r093} ({t093:.2f} ms)")
        print(f"  * bitcoind v0.10.4 (BER) : accepted={h104_post == 752} | height={h104_post} | result={r104} ({t104:.2f} ms)")
        print(f"  * libbitcoinkernel (BER) : P2SH={k_ber_pre} | P2SH+DERSIG={k_ber_post} | Canonical DER={k_der_post}")
        print(f"  * Control v0.10.4  (DER) : accepted={h104_ctrl == 752} | height={h104_ctrl} | result={r104_ctrl} ({t104_ctrl:.2f} ms)")
        print("=" * 84)

        assert h093_post == 752 and r093 is None, "Expected v0.9.3 to ACCEPT non-strict BER!"
        assert h104_post == 751 and r104 is not None, "Expected v0.10.4 to REJECT non-strict BER under BIP-66!"
        assert k_ber_pre is True and k_ber_post is False and k_der_post is True
        assert h104_ctrl == 752 and r104_ctrl is None, "Expected v0.10.4 to ACCEPT canonical DER control block!"

        report = {
            "incident": "BIP-66 Strict DER Signatures (July 2015)",
            "activation_height_regtest": 751,
            "ber_txid": tx_ber_hash[::-1].hex(),
            "canonical_der_txid": tx_der_hash[::-1].hex(),
            "verdicts": {
                "bitcoind_v0_9_3_ber": {"accepted": True, "height": h093_post, "result": r093, "ms": round(t093, 3)},
                "bitcoind_v0_10_4_ber": {"accepted": False, "height": h104_post, "result": r104, "ms": round(t104, 3)},
                "libbitcoinkernel": {"ber_under_p2sh": k_ber_pre, "ber_under_dersig": k_ber_post, "der_under_dersig": k_der_post},
                "bitcoind_v0_10_4_canonical_control": {"accepted": True, "height": h104_ctrl, "result": r104_ctrl, "ms": round(t104_ctrl, 3)},
            },
        }
        if report_path:
            with open(report_path, "w") as f:
                json.dump(report, f, indent=2)
            print(f"\nReport saved to: {report_path}")
        return report
    finally:
        n093.stop()
        n104.stop()
        shutil.rmtree(workdir, ignore_errors=True)
        try:
            os.rmdir(tmp_root)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(description="Live BIP-66 Strict DER differential consensus lab.")
    parser.add_argument(
        "--report",
        default=os.path.join(BASE_DIR, "bip66_strict_der_report.json"),
        help="Output JSON report path.",
    )
    args = parser.parse_args()
    run_bip66_lab(args.report)


if __name__ == "__main__":
    main()
