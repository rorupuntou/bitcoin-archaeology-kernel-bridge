"""Deterministic CVE-2010-5141 ('1 OP_RETURN' script concatenation bug) fixture generator.

Generates:
  - Script-mode transaction spending a P2PK UTXO with scriptSig = 0x51 0x6a (OP_1 OP_RETURN).
  - 101 version-4 regtest blocks anchored on regtest genesis (using >20-minute
    timestamp spacing for v0.7.2/v0.8.0 testnet3 min-difficulty rule), paying
    Block #1's coinbase to P2PK.
  - Block #102 spending Block #1's P2PK coinbase with scriptSig = 0x51 0x6a
    (rejected by v0.3.1+, including v0.7.2, v0.8.0, v0.16.3, v29.0, and libbitcoinkernel).
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import struct

REGTEST_GENESIS_HASH = (
    "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
)
START_TIME = 1296688602
REGTEST_BITS = 0x207FFFFF

# Real Satoshi-era P2PK pubkey script (matching consensus_divergence_lab.py)
P2PK_SPK_HEX = (
    "41048b48e109f432a490522f8d0e9e833443809f65b8aa2558b94c1c15eb0fd3e24f"
    "32d58a088a2b0e5e694d05e7b981e5c9750827646eb81debc816c3c667eea5fdac"
)
P2PK_SPK = bytes.fromhex(P2PK_SPK_HEX)
OP_RETURN_SCRIPTSIG = b"\x51\x6a"  # OP_1 OP_RETURN


def _dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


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
        level = [_dsha256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def _make_coinbase_tx(
    height: int, tag: bytes, spk: bytes, value_sats: int = 50_0000_0000
) -> tuple[bytes, bytes]:
    cb_scriptsig = _encode_bip34_height(height) + tag
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + _encode_varint(len(cb_scriptsig))
        + cb_scriptsig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", value_sats)
        + _encode_varint(len(spk))
        + spk
        + struct.pack("<I", 0)
    )
    return tx, _dsha256(tx)


def _mine_block(
    prev_hash_le: bytes, blk_time: int, txs: list[tuple[bytes, bytes]]
) -> tuple[bytes, bytes]:
    mroot = _merkle_root([h for _, h in txs])
    target = _bits_to_target(REGTEST_BITS)
    nonce = 0
    while True:
        header = (
            struct.pack("<I", 4)
            + prev_hash_le
            + mroot
            + struct.pack("<III", blk_time, REGTEST_BITS, nonce)
        )
        h = _dsha256(header)
        if int.from_bytes(h, "little") <= target:
            raw = header + _encode_varint(len(txs)) + b"".join(t for t, _ in txs)
            return raw, h
        nonce += 1


def _make_op_return_spend(prev_txid_le: bytes, out_sats: int) -> tuple[bytes, bytes]:
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + _encode_varint(len(OP_RETURN_SCRIPTSIG))
        + OP_RETURN_SCRIPTSIG
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + b"\x01\x51"  # OP_TRUE output
        + struct.pack("<I", 0)
    )
    return tx, _dsha256(tx)


@lru_cache(maxsize=4)
def _generate_bundle(seed: int = 5141) -> tuple[tuple[bytes, ...], bytes]:
    tag = b"CVE5141" + struct.pack("<I", seed)
    blocks: list[bytes] = []
    prev_hash = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = START_TIME
    cb1_txid_le = b""

    for h in range(1, 102):
        t += 1201
        cb_raw, cb_hash = _make_coinbase_tx(h, tag, P2PK_SPK)
        if h == 1:
            cb1_txid_le = cb_hash
        blk_raw, prev_hash = _mine_block(prev_hash, t, [(cb_raw, cb_hash)])
        blocks.append(blk_raw)

    cb102_raw, cb102_hash = _make_coinbase_tx(102, tag, P2PK_SPK, value_sats=51_0000_0000)
    exploit_tx, exploit_hash = _make_op_return_spend(cb1_txid_le, 49_0000_0000)
    blk102_raw, _ = _mine_block(
        prev_hash, t + 1201, [(cb102_raw, cb102_hash), (exploit_tx, exploit_hash)]
    )
    return tuple(blocks), blk102_raw


def build_seed_chain(seed: int = 5141) -> list[bytes]:
    """Return deterministic 101-block regtest seed chain with P2PK coinbase #1."""
    blocks, _blk102 = _generate_bundle(seed)
    return list(blocks)


def build_op_return_spend_block(seed: int = 5141) -> bytes:
    """Return deterministic Block #102 spending P2PK coinbase #1 with OP_1 OP_RETURN."""
    _blocks, blk102 = _generate_bundle(seed)
    return blk102


def build_op_return_spend_tx(seed: int = 5141) -> bytes:
    """Return deterministic script-mode transaction spending a P2PK UTXO with OP_1 OP_RETURN."""
    prev_txid_le = hashlib.sha256(b"cve_2010_5141:" + struct.pack("<I", seed)).digest()
    tx_raw, _ = _make_op_return_spend(prev_txid_le, 49_0000_0000)
    return tx_raw
