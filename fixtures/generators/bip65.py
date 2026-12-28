"""Deterministic BIP-65 OP_CHECKLOCKTIMEVERIFY differential fixture generator.

Generates:
  - 1,351 version-4 regtest blocks (activating BIP-65 at height 1,351 on regtest),
    paying Block #1's coinbase to P2SH(<5000> OP_CHECKLOCKTIMEVERIFY OP_DROP OP_TRUE).
  - Block #1,352 spending Block #1's CLTV-locked coinbase prematurely with
    nLockTime = 0 and nSequence = 0xFFFFFFFE (accepted by pre-BIP-65 bitcoind v0.10.4
    where 0xb1 is OP_NOP2, rejected by v0.16.3, v29.0, and libbitcoinkernel).
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import struct

REGTEST_GENESIS_HASH = (
    "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
)
REGTEST_GENESIS_TIME = 1296688602
REGTEST_BITS = 0x207FFFFF
BIP65_REGTEST_HEIGHT = 1351

# <5000> (0x02 0x88 0x13) OP_CHECKLOCKTIMEVERIFY (0xb1) OP_DROP (0x75) OP_TRUE (0x51)
CLTV_REDEEM_SCRIPT = b"\x02\x88\x13\xb1\x75\x51"


def _dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def _hash160(b: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(hashlib.sha256(b).digest())
    return h.digest()


P2SH_CLTV_SPK = b"\xa9\x14" + _hash160(CLTV_REDEEM_SCRIPT) + b"\x87"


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
    height: int, tag: bytes, spk: bytes, fee_sats: int = 0
) -> tuple[bytes, bytes]:
    subsidy = 50_0000_0000 >> (height // 150)
    value_sats = subsidy + fee_sats
    ssig = _encode_bip34_height(height) + tag
    tx = (
        struct.pack("<I", 1)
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
    return tx, _dsha256(tx)


def _mine_v4_block(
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


def _build_cltv_spend_tx(
    prev_txid_le: bytes, out_spk: bytes, out_sats: int, nlocktime: int
) -> tuple[bytes, bytes]:
    ssig = bytes([len(CLTV_REDEEM_SCRIPT)]) + CLTV_REDEEM_SCRIPT
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + _encode_varint(len(ssig))
        + ssig
        + struct.pack("<I", 0xFFFFFFFE)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + _encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", nlocktime)
    )
    return tx, _dsha256(tx)


@lru_cache(maxsize=4)
def _generate_bundle(seed: int = 65) -> tuple[tuple[bytes, ...], bytes, bytes]:
    tag = struct.pack("<I", seed) + b"b65!"
    blocks: list[bytes] = []
    prev_hash = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = REGTEST_GENESIS_TIME
    cb1_hash = b""

    for h in range(1, BIP65_REGTEST_HEIGHT + 1):
        t += 10
        cb_raw, cb_hash = _make_coinbase_tx(h, tag, P2SH_CLTV_SPK)
        if h == 1:
            cb1_hash = cb_hash
        blk_raw, prev_hash = _mine_v4_block(prev_hash, t, [(cb_raw, cb_hash)])
        blocks.append(blk_raw)

    cb_next_raw, cb_next_hash = _make_coinbase_tx(
        BIP65_REGTEST_HEIGHT + 1, tag, P2SH_CLTV_SPK, fee_sats=1_0000
    )
    tx_premature_raw, tx_premature_hash = _build_cltv_spend_tx(
        cb1_hash, P2SH_CLTV_SPK, 49_9999_0000, nlocktime=0
    )
    blk_premature, _ = _mine_v4_block(
        prev_hash,
        t + 10,
        [(cb_next_raw, cb_next_hash), (tx_premature_raw, tx_premature_hash)],
    )
    return tuple(blocks), blk_premature, tx_premature_raw


def build_seed_chain(seed: int = 65) -> list[bytes]:
    """Return the deterministic 1,351-block v4 regtest seed chain for BIP-65."""
    blocks, _blk, _tx = _generate_bundle(seed)
    return list(blocks)


def build_premature_cltv_block(seed: int = 65) -> bytes:
    """Return deterministic Block #1,352 attempting premature CLTV spend (nLockTime=0)."""
    _blocks, blk, _tx = _generate_bundle(seed)
    return blk


def build_premature_cltv_tx(seed: int = 65) -> bytes:
    """Return deterministic premature CLTV spend transaction for script-mode testing."""
    _blocks, _blk, tx = _generate_bundle(seed)
    return tx
