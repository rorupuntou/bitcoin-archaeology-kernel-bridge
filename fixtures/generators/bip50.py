"""Deterministic BIP-50 / BDB 4.8 lock-exhaustion fixture generator.

Generates a self-contained 159-block regtest-anchored seed chain creating
16,000 distinct prev_txids whose CTxIndex records sit inline (~950 bytes each)
on ~5,500 4 KB Berkeley DB leaf pages, followed by Block #160 spending all
16,000 distinct prev_txids across 320 x 50-input transactions (~700 KB, < 1 MB).

Compatible with:
  - libbitcoinkernel (ChainType.REGTEST)
  - bitcoind-v0_7_2-regtest (BDB 4.8, unmodified set_lk_max_locks(10000))
  - bitcoind-v0_8_0-regtest (LevelDB)
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import struct

REGTEST_GENESIS_HASH = (
    "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
)
START_TIME = 1296688602
EASY_BITS = 0x207FFFFF
REDEEM_SCRIPT = b"\x51"  # OP_TRUE


def _dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def _hash160(b: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(hashlib.sha256(b).digest())
    return h.digest()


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
        return bytes([0x50 + height])  # OP_1..OP_16 (CScript::operator<<(int))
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


def _make_coinbase_tx(height: int, tag: bytes, spk: bytes) -> tuple[bytes, bytes]:
    subsidy = 50_0000_0000 >> (height // 150)
    scriptsig = _encode_bip34_height(height) + tag
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + _encode_varint(len(scriptsig))
        + scriptsig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", subsidy)
        + _encode_varint(len(spk))
        + spk
        + struct.pack("<I", 0)
    )
    return tx, _dsha256(tx)


def _make_p2sh_tx(
    inputs: list[tuple[bytes, int]], outputs: list[tuple[int, bytes]]
) -> tuple[bytes, bytes]:
    ssig = b"\x01\x51"
    parts = [struct.pack("<I", 1), _encode_varint(len(inputs))]
    for prev_hash_le, vout in inputs:
        parts.append(
            prev_hash_le
            + struct.pack("<I", vout)
            + _encode_varint(len(ssig))
            + ssig
            + struct.pack("<I", 0xFFFFFFFF)
        )
    parts.append(_encode_varint(len(outputs)))
    for val, spk in outputs:
        parts.append(struct.pack("<Q", val) + _encode_varint(len(spk)) + spk)
    parts.append(struct.pack("<I", 0))
    raw = b"".join(parts)
    return raw, _dsha256(raw)


def _mine_block(
    prev_hash_le: bytes, blk_time: int, txs: list[tuple[bytes, bytes]]
) -> tuple[bytes, bytes]:
    mroot = _merkle_root([h for _, h in txs])
    target = _bits_to_target(EASY_BITS)
    nonce = 0
    while True:
        header = (
            struct.pack("<I", 4)  # nVersion >= 4 satisfies BIP-34/66/65 on regtest
            + prev_hash_le
            + mroot
            + struct.pack("<III", blk_time, EASY_BITS, nonce)
        )
        h = _dsha256(header)
        if int.from_bytes(h, "little") <= target:
            raw = header + _encode_varint(len(txs)) + b"".join(t for t, _ in txs)
            return raw, h
        nonce += 1


def _build_fanin_block(
    prev_hash: bytes,
    blk_time: int,
    utxos: tuple[tuple[bytes, int, int], ...] | list[tuple[bytes, int, int]],
    p2sh_spk: bytes,
    tag: bytes,
    height: int = 160,
) -> bytes:
    cb_raw, cb_hash = _make_coinbase_tx(height, tag, p2sh_spk)
    fanin_txs = [(cb_raw, cb_hash)]
    chunk = 50
    for i in range(0, len(utxos), chunk):
        grp = utxos[i : i + chunk]
        total_in = sum(v for _, _, v in grp)
        tx_raw, tx_hash = _make_p2sh_tx(
            [(h, vout) for h, vout, _ in grp],
            [(total_in - 50_000, p2sh_spk)],
        )
        fanin_txs.append((tx_raw, tx_hash))
    target_block, _ = _mine_block(prev_hash, blk_time, fanin_txs)
    return target_block


@lru_cache(maxsize=4)
def _generate_chain_state(
    seed: int = 225430,
) -> tuple[tuple[bytes, ...], bytes, int, tuple[tuple[bytes, int, int], ...], bytes]:
    num_utxos = 16000
    pad_outputs_per_tx = 75
    p2sh_spk = b"\xa9\x14" + _hash160(REDEEM_SCRIPT) + b"\x87"
    seed_tag = struct.pack("<I", seed)

    blocks: list[bytes] = []
    prev_hash = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = START_TIME
    mature_coinbases: list[tuple[bytes, int, int]] = []
    height = 0

    # 1. Mine 125 coinbase blocks (25 mature coinbases available at height 125).
    for h in range(1, 126):
        height = h
        t += 1201  # > 20 min satisfies testnet3 min-difficulty rule on v0.7.2/v0.8.0
        cb_raw, cb_hash = _make_coinbase_tx(height, seed_tag + b"cb", p2sh_spk)
        blk_raw, prev_hash = _mine_block(prev_hash, t, [(cb_raw, cb_hash)])
        blocks.append(blk_raw)
        if h <= 25:
            mature_coinbases.append((cb_hash, 0, 50_0000_0000))

    # 2. Fan out 16 mature coinbases into 16,000 intermediate outputs (2 blocks).
    per_cb = 1000
    needed_cbs = (num_utxos + per_cb - 1) // per_cb
    intermediate_utxos: list[tuple[bytes, int, int]] = []
    out_val = 400_0000  # 0.04 BTC each

    for cb_start in range(0, needed_cbs, 10):
        height += 1
        t += 1201
        cb_raw, cb_hash = _make_coinbase_tx(height, seed_tag + b"fo", p2sh_spk)
        blk_txs = [(cb_raw, cb_hash)]
        for i in range(cb_start, min(cb_start + 10, needed_cbs)):
            cb_txid, vout, _ = mature_coinbases[i]
            cnt = min(per_cb, num_utxos - len(intermediate_utxos))
            tx_raw, tx_hash = _make_p2sh_tx(
                [(cb_txid, vout)], [(out_val, p2sh_spk)] * cnt
            )
            blk_txs.append((tx_raw, tx_hash))
            for j in range(cnt):
                intermediate_utxos.append((tx_hash, j, out_val))
        blk_raw, prev_hash = _mine_block(prev_hash, t, blk_txs)
        blocks.append(blk_raw)

    # 3. Create 16,000 distinct prev_txids with 75 outputs (~950 B inline CTxIndex in BDB).
    distinct_utxos: list[tuple[bytes, int, int]] = []
    pad_outs = [(1, b"\x51")] * (pad_outputs_per_tx - 1)
    batch_size = 500
    for start in range(0, len(intermediate_utxos), batch_size):
        height += 1
        t += 1201
        cb_raw, cb_hash = _make_coinbase_tx(height, seed_tag + b"pd", p2sh_spk)
        blk_txs = [(cb_raw, cb_hash)]
        for txid_le, vout, val in intermediate_utxos[start : start + batch_size]:
            main_val = val - 10_000 - (pad_outputs_per_tx - 1)
            tx_raw, tx_hash = _make_p2sh_tx(
                [(txid_le, vout)], [(main_val, p2sh_spk)] + pad_outs
            )
            blk_txs.append((tx_raw, tx_hash))
            distinct_utxos.append((tx_hash, 0, main_val))
        blk_raw, prev_hash = _mine_block(prev_hash, t, blk_txs)
        blocks.append(blk_raw)

    return tuple(blocks), prev_hash, t, tuple(distinct_utxos), p2sh_spk


@lru_cache(maxsize=4)
def _generate_bundle(seed: int = 225430) -> tuple[tuple[bytes, ...], bytes]:
    blocks, prev_hash, t, distinct_utxos, p2sh_spk = _generate_chain_state(seed)
    seed_tag = struct.pack("<I", seed)
    target_block = _build_fanin_block(
        prev_hash, t + 1201, distinct_utxos, p2sh_spk, seed_tag + b"target", height=160
    )
    return blocks, target_block


def build_seed_chain(seed: int = 225430) -> list[bytes]:
    """Return the deterministic 159-block seed chain anchored on regtest genesis."""
    blocks, _target = _generate_bundle(seed)
    return list(blocks)


def build_lock_exhaustion_block(seed: int = 225430) -> bytes:
    """Return deterministic target Block #160 exhausting BDB 4.8's 10,000-lock table."""
    _blocks, target = _generate_bundle(seed)
    return target


@lru_cache(maxsize=4)
def build_intra_v07_lock_block(seed: int = 225430) -> bytes:
    """Return deterministic Block #160 (~9,000 distinct prev_txids) reproducing intra-v0.7.2 divergence."""
    _blocks, prev_hash, t, distinct_utxos, p2sh_spk = _generate_chain_state(seed)
    seed_tag = struct.pack("<I", seed)
    return _build_fanin_block(
        prev_hash,
        t + 1201,
        distinct_utxos[:9000],
        p2sh_spk,
        seed_tag + b"target9k",
        height=160,
    )
