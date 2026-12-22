#!/usr/bin/env python3
"""
================================================================================
BITCOIN CONSENSUS DIVERGENCE LAB (PORTABLE + OPTIONAL MAINNET STREAMING)
================================================================================
Reproduces four landmark Bitcoin consensus divergences directly against
libbitcoinkernel (C++20):

  1. CVE-2010-5139 (184.46B BTC Signed int64 Overflow, Block #74,638)
  2. BIP-30 / BIP-34 (Duplicate Coinbase TXIDs & Height Enforcement, #227,931)
  3. March 11, 2013 BDB 4.8 vs LevelDB Fork (Block #225,430)
  4. BIP-66 Strict DER Signatures & TXID Malleability (Block #363,725)

Modes:
  * Default (portable): Runs all self-contained cryptographic & consensus
    vectors in memory with zero external files required.
  * --blocks-dir <path>: Additionally streams real Mainnet blocks (e.g. Block
    #225,430 from blk00047.dat) to benchmark libbitcoinkernel on real historical
    fork blocks.
================================================================================
"""

import argparse
import hashlib
import json
import os
import struct
import time
import pbk
from pbk import (
    Block,
    BlockCheckFlags,
    ChainParameters,
    ChainType,
    ScriptPubkey,
    ScriptVerificationFlags,
    Transaction,
    ValidationMode,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Real Satoshi-era P2PK spend (TXID d71fd2f64c0b34465b7518d240c00e83f6a5b10138a7079d1252858fe7e6b577)
CANONICAL_TX_HEX = (
    "0100000001ebc18e3ca2d6e33a1ccd46ddde8c64224b2b07042b8c6f3e79e7a2c9649eff0000000000"
    "48473044022038ea59740da72eec2490a0b32fa6004139524fefba7e78c5d0aed40a5c07f39b02205b"
    "1adea529c3cc5cdbb900a8515d778b8e982d63b13386d955962a93f70cd27101ffffffff0200f90295"
    "00000000434104f36c67039006ec4ed2c885d7ab0763feb5deb9633cf63841474712e4cf0459356750"
    "185fc9d962d0f4a1e08e1a84f0c9a9f826ad067675403c19d752530492dcac00f90295000000004341"
    "048b48e109f432a490522f8d0e9e833443809f65b8aa2558b94c1c15eb0fd3e24f32d58a088a2b0e5e"
    "694d05e7b981e5c9750827646eb81debc816c3c667eea5fdac00000000"
)
PREV_SPK_P2PK_HEX = (
    "41048b48e109f432a490522f8d0e9e833443809f65b8aa2558b94c1c15eb0fd3e24f"
    "32d58a088a2b0e5e694d05e7b981e5c9750827646eb81debc816c3c667eea5fdac"
)
# Canonical winning Mainnet Block #225,430 (0.7 branch, 797 TXs).
# Note: the original 0.8-mined block that triggered the March 2013 BIP-50 split was orphaned.
BLOCK225430_CANONICAL_HASH = "00000000000001c108384350f74090433e7fcf79a606b8e797f065b130575932"


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def vector_1_cve_2010_5139():
    """Reproduces the 184.46B BTC signed int64 overflow from August 15, 2010."""
    val_each = 9_223_372_036_854_277_039  # 92,233,720,368.54277039 BTC in satoshis
    # Signed 64-bit wraparound as occurred in Bitcoin v0.1 GetValueOut()
    signed_sum = ((val_each + val_each + (1 << 63)) % (1 << 64)) - (1 << 63)
    assert signed_sum == -997538

    # Construct minimal coinbase + exploit TX inside a synthetic block for Block.check()
    coinbase_tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x04\x01\x02\x03\x04"
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", 50_0000_0000)
        + b"\x01\x51"
        + struct.pack("<I", 0)
    )
    exploit_tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + b"\x11" * 32
        + struct.pack("<I", 0)
        + b"\x01\x51"
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x02"
        + struct.pack("<Q", val_each)
        + b"\x01\x51"
        + struct.pack("<Q", val_each)
        + b"\x01\x51"
        + struct.pack("<I", 0)
    )

    merkle_root = dsha256(dsha256(coinbase_tx) + dsha256(exploit_tx))
    header = (
        struct.pack("<I", 1)
        + b"\x00" * 32
        + merkle_root
        + struct.pack("<III", 1281891957, 0x1D00FFFF, 0)
    )
    raw_block = header + encode_varint(2) + coinbase_tx + exploit_tx

    t0 = time.perf_counter()
    blk = Block(raw_block)
    state = blk.check(ChainParameters(ChainType.MAINNET).consensus_params, BlockCheckFlags(0))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert state.validation_mode == ValidationMode.INVALID
    print(f"[1/4] CVE-2010-5139 (184.46B BTC int64 overflow):")
    print(f"      v0.1 signed sum  : {signed_sum} sats (wraps negative -> accepted by v0.1)")
    print(f"      libbitcoinkernel : {state.validation_mode.name} / {state.block_validation_result.name} in {elapsed_ms:.3f} ms")

    return {
        "vector": "CVE-2010-5139",
        "v0_1_signed_int64_sum_sats": signed_sum,
        "kernel_mode": state.validation_mode.name,
        "kernel_result": state.block_validation_result.name,
        "kernel_check_ms": round(elapsed_ms, 3),
    }


def vector_2_bip30_bip34():
    """Audits BIP-30 duplicate coinbase mechanics and BIP-34 height push encoding."""
    bip34_height = 227931
    cscriptnum = bytes([3]) + bip34_height.to_bytes(3, "little")
    assert cscriptnum.hex() == "035b7a03"

    print("[2/4] BIP-30 / BIP-34 (Duplicate Coinbase TXIDs & Height Enforcement):")
    print("      Historical Mainnet collisions: #91,812/#91,842 (d5d27987...) & #91,722/#91,880 (e3bf3d07...)")
    print(f"      BIP-34 Block #{bip34_height} CScriptNum push: 0x{cscriptnum.hex()}")

    return {
        "vector": "BIP-30_BIP-34",
        "collision_pairs": [
            {"blocks": [91812, 91842], "txid_prefix": "d5d27987"},
            {"blocks": [91722, 91880], "txid_prefix": "e3bf3d07"},
        ],
        "bip34_activation_height": bip34_height,
        "bip34_cscriptnum_hex": cscriptnum.hex(),
    }


def vector_3_march_2013_bdb_vs_leveldb(blocks_dir=None):
    """Documents the March 2013 BIP-50 BDB lock exhaustion fork; optionally benchmarks canonical Block #225,430."""
    result = {
        "vector": "MARCH_2013_BDB_VS_LEVELDB",
        "block_height": 225430,
        "canonical_winning_block_hash": BLOCK225430_CANONICAL_HASH,
        "note": "Canonical winning 0.7-branch block (797 txs); original 0.8-mined split-triggering block was orphaned.",
        "bdb_max_locks_v0_1_to_v0_7": 10000,
        "live_block_validated": False,
    }

    print("[3/4] March 11, 2013 BIP-50 Fork (BDB 4.8 set_lk_max_locks(10000) vs LevelDB, Height #225,430):")

    if blocks_dir:
        blk_file = os.path.join(blocks_dir, "blk00047.dat")
        if os.path.exists(blk_file):
            with open(blk_file, "rb") as f:
                data = f.read()
            offset = 0
            found_raw = None
            while offset + 8 <= len(data):
                size = int.from_bytes(data[offset + 4 : offset + 8], "little")
                offset += 8
                if size == 0 or offset + size > len(data):
                    break
                raw = data[offset : offset + size]
                offset += size
                if dsha256(raw[:80])[::-1].hex() == BLOCK225430_CANONICAL_HASH:
                    found_raw = raw
                    break

            if found_raw:
                t0 = time.perf_counter()
                blk = Block(found_raw)
                state = blk.check(ChainParameters(ChainType.MAINNET).consensus_params, BlockCheckFlags.ALL)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                result["live_block_validated"] = True
                result["block_size_bytes"] = len(found_raw)
                result["kernel_mode"] = state.validation_mode.name
                result["kernel_check_ms"] = round(elapsed_ms, 3)
                print(f"      Canonical Block #225,430 ({len(found_raw):,} bytes) -> {state.validation_mode.name} in {elapsed_ms:.3f} ms")
                return result

    print("      Summary mode (pass --blocks-dir containing blk00047.dat to benchmark canonical Block #225,430)")
    return result


def vector_4_bip66_strict_der():
    """Executes canonical DER vs BER zero-padded R signature across ScriptVerificationFlags."""
    spk = ScriptPubkey(bytes.fromhex(PREV_SPK_P2PK_HEX))
    tx_canon = Transaction(bytes.fromhex(CANONICAL_TX_HEX))
    ber_hex = CANONICAL_TX_HEX.replace("48473044022038ea", "4948304502210038ea", 1)
    tx_ber = Transaction(bytes.fromhex(ber_hex))

    txid_canon = bytes(tx_canon.txid)[::-1].hex()
    txid_ber = bytes(tx_ber.txid)[::-1].hex()
    assert txid_canon != txid_ber

    txdata_canon = pbk.script.PrecomputedTransactionData(
        tx_canon, [pbk.TransactionOutput(spk, 50_0000_0000)]
    )
    txdata_ber = pbk.script.PrecomputedTransactionData(
        tx_ber, [pbk.TransactionOutput(spk, 50_0000_0000)]
    )

    matrix = {}
    for label, flags in [
        ("v0.1_NONE", ScriptVerificationFlags.NONE),
        ("v0.6_P2SH", ScriptVerificationFlags.P2SH),
        ("v0.10_P2SH_DERSIG", ScriptVerificationFlags.P2SH | ScriptVerificationFlags.DERSIG),
        ("v22_ALL", ScriptVerificationFlags.ALL),
    ]:
        ok_canon = bool(spk.verify(50_0000_0000, tx_canon, txdata_canon, 0, flags))
        ok_ber = bool(spk.verify(50_0000_0000, tx_ber, txdata_ber, 0, flags))
        matrix[label] = {"canonical_der": ok_canon, "non_strict_ber": ok_ber}

    assert matrix["v0.1_NONE"]["non_strict_ber"] is True
    assert matrix["v0.6_P2SH"]["non_strict_ber"] is True
    assert matrix["v0.10_P2SH_DERSIG"]["non_strict_ber"] is False
    assert matrix["v22_ALL"]["non_strict_ber"] is False

    print("[4/4] BIP-66 Strict DER Signatures & TXID Malleability:")
    print(f"      Canonical TXID   : {txid_canon}")
    print(f"      BER-Padded TXID  : {txid_ber}")
    print(f"      Flag verdicts    : NONE/P2SH -> VALID | P2SH+DERSIG/ALL -> INVALID")

    return {
        "vector": "BIP-66_STRICT_DER",
        "canonical_txid": txid_canon,
        "ber_malleated_txid": txid_ber,
        "flag_matrix": matrix,
    }


def vector_5_cve_2018_17144():
    """
    Reproduces CVE-2018-17144 (September 2018 duplicate-input inflation bug):
    Bitcoin Core v0.14.0 - v0.16.2 skipped CheckTransaction() duplicate-input
    checks during block validation, allowing a miner to spend the same UTXO
    twice inside one transaction (and inflate supply in v0.15.0 - v0.16.2).
    """
    coinbase_tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x04\x01\x02\x03\x04"
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", 50_0000_0000)
        + b"\x01\x51"
        + struct.pack("<I", 0)
    )
    # Two inputs referencing the exact same outpoint (txid=0x22*32, vout=0)
    dup_outpoint = b"\x22" * 32 + struct.pack("<I", 0)
    dup_input = dup_outpoint + b"\x01\x51" + struct.pack("<I", 0xFFFFFFFF)
    dup_tx = (
        struct.pack("<I", 1)
        + b"\x02"
        + dup_input
        + dup_input
        + b"\x01"
        + struct.pack("<Q", 10_0000_0000)
        + b"\x01\x51"
        + struct.pack("<I", 0)
    )
    merkle_root = dsha256(dsha256(coinbase_tx) + dsha256(dup_tx))
    header = (
        struct.pack("<I", 1)
        + b"\x00" * 32
        + merkle_root
        + struct.pack("<III", 1537228800, 0x1D00FFFF, 0)
    )
    raw_block = header + encode_varint(2) + coinbase_tx + dup_tx

    t0 = time.perf_counter()
    blk = Block(raw_block)
    state = blk.check(ChainParameters(ChainType.MAINNET).consensus_params, BlockCheckFlags(0))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert state.validation_mode == ValidationMode.INVALID
    print("[5/6] CVE-2018-17144 (Duplicate Inputs Inflation, v0.14.0 - v0.16.2 vs v0.16.3+):")
    print(f"      libbitcoinkernel : {state.validation_mode.name} / {state.block_validation_result.name} in {elapsed_ms:.3f} ms")

    return {
        "vector": "CVE-2018-17144",
        "affected_versions": "v0.14.0 - v0.16.2 (patched in v0.16.3)",
        "kernel_mode": state.validation_mode.name,
        "kernel_result": state.block_validation_result.name,
        "kernel_check_ms": round(elapsed_ms, 3),
    }


def vector_6_cve_2010_5141():
    """
    Reproduces CVE-2010-5141 (July 2010 '1 OP_RETURN' spend-any-UTXO bug):
    Prior to v0.3.1, scriptSig and scriptPubKey were concatenated and executed
    together, so scriptSig = `OP_1 OP_RETURN` exited early with TRUE on the stack.
    Modern Bitcoin Core & libbitcoinkernel execute scriptSig and scriptPubKey
    separately, rejecting OP_RETURN even under ScriptVerificationFlags.NONE.
    """
    spk = ScriptPubkey(bytes.fromhex(PREV_SPK_P2PK_HEX))
    # Minimal TX spending a P2PK UTXO with scriptSig = 0x51 (OP_1) 0x6a (OP_RETURN)
    tx_op_return_hex = (
        "01000000"
        "01"
        + "aa" * 32
        + "00000000"
        + "02516a"  # scriptSig: len=2, OP_1 (0x51), OP_RETURN (0x6a)
        + "ffffffff"
        + "01"
        + struct.pack("<Q", 49_0000_0000).hex()
        + "0151"
        + "00000000"
    )
    tx_op_return = Transaction(bytes.fromhex(tx_op_return_hex))
    txdata = pbk.script.PrecomputedTransactionData(
        tx_op_return, [pbk.TransactionOutput(spk, 50_0000_0000)]
    )

    ok_none = bool(spk.verify(50_0000_0000, tx_op_return, txdata, 0, ScriptVerificationFlags.NONE))
    ok_all = bool(spk.verify(50_0000_0000, tx_op_return, txdata, 0, ScriptVerificationFlags.ALL))
    assert ok_none is False and ok_all is False

    print("[6/6] CVE-2010-5141 (1 OP_RETURN Script Concatenation Bug, v0.1 - v0.3.0 vs v0.3.1+):")
    print(f"      scriptSig=OP_1 OP_RETURN -> NONE: {ok_none} | ALL: {ok_all} (deterministically rejected)")

    return {
        "vector": "CVE-2010-5141",
        "affected_versions": "v0.1.0 - v0.3.0 (patched in v0.3.1)",
        "script_sig_hex": "516a",
        "kernel_valid_under_none": ok_none,
        "kernel_valid_under_all": ok_all,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Run the portable Bitcoin Consensus Divergence Lab against libbitcoinkernel."
    )
    parser.add_argument(
        "--blocks-dir",
        default=None,
        help="Optional Mainnet blocks/ directory (e.g. containing blk00047.dat for live Block #225,430).",
    )
    parser.add_argument(
        "--report",
        default=os.path.join(BASE_DIR, "consensus_divergence_matrix.json"),
        help="Output JSON report path.",
    )
    args = parser.parse_args()

    print("=" * 80)
    print("BITCOIN CONSENSUS DIVERGENCE LAB (LIBBITCOINKERNEL C++20)")
    print("=" * 80)

    results = [
        vector_1_cve_2010_5139(),
        vector_2_bip30_bip34(),
        vector_3_march_2013_bdb_vs_leveldb(args.blocks_dir),
        vector_4_bip66_strict_der(),
        vector_5_cve_2018_17144(),
        vector_6_cve_2010_5141(),
    ]

    if args.report:
        with open(args.report, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nReport saved to: {args.report}")


if __name__ == "__main__":
    main()
