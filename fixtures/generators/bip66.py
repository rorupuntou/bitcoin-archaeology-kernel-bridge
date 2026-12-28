"""Deterministic BIP-66 Strict DER differential fixture generator.

Generates:
  - 751 version-4 regtest blocks (activating BIP-66 on bitcoind v0.10.4 via
    IsSuperMajority(3, 750/1000) and already active on v29.0 / libbitcoinkernel).
  - Block #752 spending Block #1's P2PK coinbase with a mathematically valid
    ECDSA signature encoded using non-strict ASN.1 BER long-form length
    (0x30 0x81 <len>), accepted by OpenSSL 1.0.1j in bitcoind v0.9.3 and
    rejected by BIP-66 in v0.10.4+, v29.0, and libbitcoinkernel.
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

# secp256k1 domain parameters for deterministic test signing (d = 1 -> pubkey = G)
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_G_UNCOMPRESSED = b"\x04" + _GX.to_bytes(32, "big") + _GY.to_bytes(32, "big")
P2PK_SPK = bytes([len(_G_UNCOMPRESSED)]) + _G_UNCOMPRESSED + b"\xac"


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


def _ec_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _P - 2, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P - 2, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _ec_mul(k: int, pt: tuple[int, int] = (_GX, _GY)) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k > 0:
        if k & 1:
            res = _ec_add(res, addend)
        assert addend is not None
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
            % _N
        )
        if k == 0:
            continue
        r_pt = _ec_mul(k)
        assert r_pt is not None
        r = r_pt[0] % _N
        if r == 0 or (r >> 255) != 0:
            continue
        s = (pow(k, _N - 2, _N) * (z + r)) % _N
        if s == 0:
            continue
        if s > _N // 2:
            s = _N - s
        return r, s
    raise RuntimeError("Failed to find suitable ECDSA nonce")


def _encode_der_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _encode_ecdsa_sig(r: int, s: int, non_strict_ber: bool = True) -> bytes:
    body = _encode_der_int(r) + _encode_der_int(s)
    if non_strict_ber:
        der = b"\x30\x81" + bytes([len(body)]) + body
    else:
        der = b"\x30" + bytes([len(body)]) + body
    return der + b"\x01"  # SIGHASH_ALL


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


def _build_signed_p2pk_spend(
    prev_txid_le: bytes,
    prev_spk: bytes,
    out_spk: bytes,
    out_sats: int,
    non_strict_ber: bool,
) -> tuple[bytes, bytes]:
    preimage = (
        struct.pack("<I", 1)
        + b"\x01"
        + prev_txid_le
        + struct.pack("<I", 0)
        + _encode_varint(len(prev_spk))
        + prev_spk
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", out_sats)
        + _encode_varint(len(out_spk))
        + out_spk
        + struct.pack("<I", 0)
        + struct.pack("<I", 1)
    )
    sighash = _dsha256(preimage)
    r, s = _sign_ecdsa_d1(sighash)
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
    return tx, _dsha256(tx)


@lru_cache(maxsize=4)
def _generate_bundle(seed: int = 66) -> tuple[tuple[bytes, ...], bytes]:
    tag = struct.pack("<I", seed) + b"b66!"
    blocks: list[bytes] = []
    prev_hash = bytes.fromhex(REGTEST_GENESIS_HASH)[::-1]
    t = REGTEST_GENESIS_TIME
    cb1_hash = b""

    for h in range(1, 752):
        t += 10
        cb_raw, cb_hash = _make_coinbase_tx(h, tag, P2PK_SPK)
        if h == 1:
            cb1_hash = cb_hash
        blk_raw, prev_hash = _mine_v4_block(prev_hash, t, [(cb_raw, cb_hash)])
        blocks.append(blk_raw)

    cb752_raw, cb752_hash = _make_coinbase_tx(752, tag, P2PK_SPK, fee_sats=1_0000)
    tx_ber_raw, tx_ber_hash = _build_signed_p2pk_spend(
        cb1_hash, P2PK_SPK, P2PK_SPK, 49_9999_0000, non_strict_ber=True
    )
    blk752_ber, _ = _mine_v4_block(
        prev_hash, t + 10, [(cb752_raw, cb752_hash), (tx_ber_raw, tx_ber_hash)]
    )
    return tuple(blocks), blk752_ber


def build_seed_chain(seed: int = 66) -> list[bytes]:
    """Return the deterministic 751-block v4 regtest seed chain for BIP-66."""
    blocks, _target = _generate_bundle(seed)
    return list(blocks)


def build_non_strict_ber_block(seed: int = 66) -> bytes:
    """Return deterministic Block #752 containing a non-strict BER signature (0x30 0x81)."""
    _blocks, target = _generate_bundle(seed)
    return target
