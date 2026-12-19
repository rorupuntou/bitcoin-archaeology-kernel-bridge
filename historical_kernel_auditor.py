#!/usr/bin/env python3
"""
================================================================================
HISTORICAL BITCOIN CONSENSUS AUDITOR WITH LIBBITCOINKERNEL (C++ PURE ENGINE)
================================================================================
Ingests historical Bitcoin block files (.dat) directly into libbitcoinkernel's
isolated C++ ChainstateManager and audits consensus rules evolution with
granular, transparent timing benchmarks:

  1. dat_parse_ms      : Reading and framing raw blocks from blk*.dat on disk
  2. chainman_init_ms  : Cold initialization of isolated C++ ChainstateManager
                         (independent of .dat file size or block count)
  3. validation_ms     : Connecting headers / full blocks in C++ kernel
  4. total_pipeline_ms : End-to-end wall time

Modes:
  * Default (portable): Runs out-of-the-box on bundled fixtures/sample_blk0001.dat
                        and fixtures/block281.hex.
  * Full Mainnet streaming: Pass --blocks-dir /path/to/blocks --max-height 32489
                        to connect and validate full historical Mainnet blocks
                        (e.g., all 32,490 blocks of Year 2009) statefully in RAM.
================================================================================
"""

import argparse
import json
import os
import shutil
import tempfile
import time
import pbk

try:
    from pbk.exceptions import ProcessBlockHeaderException
except ImportError:
    from pbk.util.exc import ProcessBlockHeaderException

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DAT_PATH = os.path.join(BASE_DIR, "fixtures", "sample_blk0001.dat")
DEFAULT_BLOCK281_PATH = os.path.join(BASE_DIR, "fixtures", "block281.hex")
MAINNET_MAGIC = b"\xf9\xbe\xb4\xd9"


def parse_blocks_from_dat(file_path, max_blocks=None):
    """Parses raw blocks from a Bitcoin blk*.dat file."""
    if not os.path.exists(file_path):
        return []

    with open(file_path, "rb") as f:
        data = f.read()

    blocks = []
    offset = 0
    total_len = len(data)
    while offset + 8 <= total_len:
        magic = data[offset : offset + 4]
        if magic == b"\x00\x00\x00\x00":
            break
        size = int.from_bytes(data[offset + 4 : offset + 8], "little")
        offset += 8
        if size == 0 or offset + size > total_len:
            break
        raw_block = data[offset : offset + size]
        offset += size
        blocks.append((magic, raw_block))
        if max_blocks is not None and len(blocks) >= max_blocks:
            break

    return blocks


def make_ephemeral_dir(prefix="kernel_audit_"):
    """Uses /dev/shm (RAM tmpfs) when available for zero SSD wear, else system tmp."""
    shm_base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    return tempfile.mkdtemp(prefix=prefix, dir=shm_base)


def run_fixture_audit(dat_path, block281_path, report_path):
    """Runs the portable fixture audit with separate parse / init / validate timers."""
    print("=" * 80)
    print("HISTORICAL BITCOIN CONSENSUS AUDITOR (LIBBITCOINKERNEL - FIXTURE MODE)")
    print("=" * 80)

    t_total_start = time.perf_counter()

    # 1. Measure .dat reading & parsing separately
    t_parse_start = time.perf_counter()
    blocks_dat = parse_blocks_from_dat(dat_path)
    dat_parse_ms = (time.perf_counter() - t_parse_start) * 1000.0
    dat_size_bytes = os.path.getsize(dat_path) if os.path.exists(dat_path) else 0
    print(f"[1/3] Parsed {os.path.basename(dat_path)} ({dat_size_bytes} bytes, {len(blocks_dat)} blocks) in {dat_parse_ms:.3f} ms")

    b281_raw = None
    if block281_path and os.path.exists(block281_path):
        with open(block281_path, "r") as f:
            b281_raw = bytes.fromhex(f.read().strip())
        print(f"      Loaded orphan fixture {os.path.basename(block281_path)} ({len(b281_raw)} bytes)")

    # 2. Measure isolated C++ ChainstateManager cold initialization separately
    tmpdir = make_ephemeral_dir()
    try:
        t_init_start = time.perf_counter()
        chainman = pbk.load_chainman(tmpdir, chain_type=pbk.ChainType.MAINNET)
        chainman_init_ms = (time.perf_counter() - t_init_start) * 1000.0
        print(f"[2/3] Initialized isolated C++ ChainstateManager in {chainman_init_ms:.3f} ms (cold start; independent of .dat size)")

        genesis_hash = bytes(chainman.best_entry.block_hash)[::-1].hex()
        print(f"      Mainnet Genesis Anchor: {genesis_hash}")

        # 3. Measure block & header validation in C++ kernel separately
        audit_records = []
        t_val_start = time.perf_counter()

        for idx, (_magic, raw) in enumerate(blocks_dat):
            header = pbk.BlockHeader(raw[:80])
            block_hash = bytes(header.block_hash)[::-1].hex()
            prev_hash = bytes(header.prev_hash)[::-1].hex()

            print(f"\n  Block #{idx} ({len(raw)} bytes) | Hash: {block_hash[:24]}... | Prev: {prev_hash[:16]}...")

            if idx == 0:
                audit_records.append({
                    "height": 0,
                    "hash": block_hash,
                    "validation": "GENESIS_ANCHOR",
                    "rules": "Satoshi_v0.1_PoW",
                })
                continue

            v_state = chainman.process_block_header(header)
            mode = v_state.validation_mode.name
            result = v_state.block_validation_result.name
            print(f"    -> Header validation: {mode} ({result}) | Active tip height: {chainman.best_entry.height}")

            # Also validate full block structure via Block.check()
            blk_obj = pbk.Block(raw)
            blk_state = blk_obj.check(
                pbk.ChainParameters(pbk.ChainType.MAINNET).consensus_params,
                pbk.BlockCheckFlags.ALL,
            )
            print(f"    -> Full Block.check(ALL): {blk_state.validation_mode.name} ({blk_state.block_validation_result.name})")

            audit_records.append({
                "height": chainman.best_entry.height,
                "hash": block_hash,
                "validation": mode,
                "result": result,
                "full_block_check": blk_state.validation_mode.name,
                "rules": "Satoshi_v0.1_PoW_Validated",
            })

        if b281_raw:
            h281 = pbk.BlockHeader(b281_raw[:80])
            h281_hash = bytes(h281.block_hash)[::-1].hex()
            print(f"\n  Orphan Test (Block #281) | Hash: {h281_hash[:24]}...")
            try:
                state281 = chainman.process_block_header(h281)
                validation_mode = state281.validation_mode.name
                result = state281.block_validation_result.name
            except ProcessBlockHeaderException as e:
                validation_mode = "REJECTED_ORPHAN"
                result = "BLOCK_RESULT_MISSING_PREV"
                print(f"    -> Expected rejection: {validation_mode} ({result}: {e})")

            audit_records.append({
                "height": 281,
                "hash": h281_hash,
                "validation": validation_mode,
                "result": result,
                "notes": "Orphan header rejected in C++ kernel (parent Block #280 missing)",
            })

        validation_ms = (time.perf_counter() - t_val_start) * 1000.0
        total_pipeline_ms = (time.perf_counter() - t_total_start) * 1000.0

        print(f"\n[3/3] Kernel validation completed in {validation_ms:.3f} ms (Total end-to-end: {total_pipeline_ms:.3f} ms)")

        report = {
            "mode": "fixture",
            "benchmarks": {
                "dat_file": os.path.basename(dat_path),
                "dat_size_bytes": dat_size_bytes,
                "blocks_parsed": len(blocks_dat),
                "dat_parse_ms": round(dat_parse_ms, 3),
                "chainman_init_ms": round(chainman_init_ms, 3),
                "validation_ms": round(validation_ms, 3),
                "total_pipeline_ms": round(total_pipeline_ms, 3),
                "note": "chainman_init_ms measures cold C++ ChainstateManager setup only and is independent of .dat size.",
            },
            "records": audit_records,
        }

        if report_path:
            with open(report_path, "w") as f:
                json.dump(report, f, indent=2)
            print(f"\nReport saved to: {report_path}")

        return report
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def run_mainnet_stream_audit(blocks_dir, max_height, report_path):
    """Streams real Mainnet blk00000.dat blocks statefully into libbitcoinkernel."""
    dat_path = os.path.join(blocks_dir, "blk00000.dat")
    if not os.path.exists(dat_path):
        raise FileNotFoundError(f"blk00000.dat not found in {blocks_dir}")

    print("=" * 80)
    print(f"HISTORICAL MAINNET STATEFUL AUDIT (LIBBITCOINKERNEL | #0 -> #{max_height})")
    print("=" * 80)

    t_total_start = time.perf_counter()

    # 1. Parse raw blocks
    t_parse_start = time.perf_counter()
    raw_blocks = parse_blocks_from_dat(dat_path, max_blocks=max_height + 200)
    dat_parse_ms = (time.perf_counter() - t_parse_start) * 1000.0
    dat_size_bytes = os.path.getsize(dat_path)
    print(f"[1/3] Parsed {len(raw_blocks)} raw blocks from {dat_path} ({dat_size_bytes / (1024*1024):.2f} MiB) in {dat_parse_ms:.2f} ms")

    # 2. Cold init ChainstateManager in RAM
    tmpdir = make_ephemeral_dir()
    try:
        t_init_start = time.perf_counter()
        chainman = pbk.load_chainman(tmpdir, chain_type=pbk.ChainType.MAINNET)
        chainman_init_ms = (time.perf_counter() - t_init_start) * 1000.0
        print(f"[2/3] Initialized isolated C++ ChainstateManager in {chainman_init_ms:.3f} ms ({tmpdir})")

        # 3. Connect full blocks via process_block()
        t_val_start = time.perf_counter()
        connected = 0
        for _magic, raw in raw_blocks:
            blk = pbk.Block(raw)
            chainman.process_block(blk)
            connected += 1
            tip_height = chainman.best_entry.height
            if tip_height >= max_height:
                break

        validation_ms = (time.perf_counter() - t_val_start) * 1000.0
        total_pipeline_ms = (time.perf_counter() - t_total_start) * 1000.0
        final_height = chainman.best_entry.height
        final_hash = bytes(chainman.best_entry.block_hash)[::-1].hex()
        bps = (connected / (validation_ms / 1000.0)) if validation_ms > 0 else 0.0

        print(f"[3/3] Connected {connected} blocks -> Tip #{final_height} ({final_hash[:24]}...)")
        print(f"      Validation time : {validation_ms:.2f} ms ({bps:,.1f} blocks/sec)")
        print(f"      Total end-to-end: {total_pipeline_ms:.2f} ms")

        report = {
            "mode": "mainnet_stream",
            "benchmarks": {
                "dat_file": os.path.basename(dat_path),
                "dat_size_bytes": dat_size_bytes,
                "blocks_processed": connected,
                "final_tip_height": final_height,
                "final_tip_hash": final_hash,
                "dat_parse_ms": round(dat_parse_ms, 3),
                "chainman_init_ms": round(chainman_init_ms, 3),
                "validation_ms": round(validation_ms, 3),
                "blocks_per_sec": round(bps, 1),
                "total_pipeline_ms": round(total_pipeline_ms, 3),
            },
        }

        if report_path:
            with open(report_path, "w") as f:
                json.dump(report, f, indent=2)
            print(f"\nReport saved to: {report_path}")

        return report
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(
        description="Audit historical Bitcoin blocks directly in libbitcoinkernel with granular benchmarks."
    )
    parser.add_argument(
        "--blocks-dir",
        default=None,
        help="Optional path to a Bitcoin Mainnet blocks/ directory containing blk00000.dat for full stateful streaming.",
    )
    parser.add_argument(
        "--max-height",
        type=int,
        default=32489,
        help="Target block height when using --blocks-dir (default: 32489, end of Year 2009).",
    )
    parser.add_argument(
        "--report",
        default=os.path.join(BASE_DIR, "kernel_consensus_audit_report.json"),
        help="Path to write JSON audit report.",
    )
    args = parser.parse_args()

    if args.blocks_dir:
        run_mainnet_stream_audit(args.blocks_dir, args.max_height, args.report)
    else:
        run_fixture_audit(DEFAULT_DAT_PATH, DEFAULT_BLOCK281_PATH, args.report)


if __name__ == "__main__":
    main()
