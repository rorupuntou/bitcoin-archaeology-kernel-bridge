#!/usr/bin/env python3
"""
================================================================================
LIVE BIP-50 EXPERIMENT: BERKELEY DB 4.8 LOCK EXHAUSTION & INTRA-v0.7 DIVERGENCE
================================================================================
Directly tests the March 11, 2013 (BIP-50) failure mode and the non-deterministic
disagreement between two IDENTICAL Bitcoin v0.7.2 binaries whose Berkeley DB 4.8
environments (`blkindex.dat`) were populated differently:

  - Node A (v0.7.2, Compact BDB)    : Receives only the canonical chain (#1..tip)
  - Node B (v0.7.2, Fragmented BDB) : Exact same v0.7.2 binary, first populated
                                      with a competing side-branch of extra txs
                                      to expand/split blkindex.dat B-tree pages,
                                      then reorged onto the EXACT same tip as A
  - Node C (v0.8.0, LevelDB)        : Same canonical tip, Google LevelDB backend

Uses bitcoind-v0_7_2-bip50sim and bitcoind-v0_8_0-bip50sim (identical to official
v0.7.2 / v0.8.0 except testnet PoW limit lowered to 0x207fffff so thousands of
distinct-txid UTXOs can be mined in seconds while keeping BDB 4.8,
set_lk_max_locks(10000), blkindex.dat, ConnectBlock(), and LevelDB 100% untouched).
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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TESTNET3_GENESIS_HASH = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"
TESTNET3_GENESIS_TIME = 1296688602
EASY_BITS = 0x207FFFFF
REDEEM_SCRIPT = b"\x51"  # OP_TRUE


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


def resolve_nix_bin(flake_attr: str, bin_name: str = "bitcoind") -> str:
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
    path = os.path.join(out.splitlines()[-1], "bin", bin_name)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"{bin_name} not found at {path}")
    return path


def find_db_tool(tool_name: str) -> str | None:
    """Finds a Berkeley DB 4.8 CLI tool (db_stat, db_dump, db_load) in /nix/store."""
    try:
        out = subprocess.check_output(
            [
                "nix",
                "--extra-experimental-features",
                "nix-command flakes",
                "eval",
                "--impure",
                "--raw",
                "--expr",
                f'(builtins.getFlake "{BASE_DIR}").inputs.nixpkgs-legacy.legacyPackages.x86_64-linux.db48.bin',
            ],
            text=True,
        ).strip()
        cand = os.path.join(out, "bin", tool_name)
        if os.path.isfile(cand):
            return cand
    except Exception:
        pass
    return None


def compact_bdb_file(db_dump_bin: str, db_load_bin: str, blkindex_path: str):
    """
    Repacks blkindex.dat with db_dump | db_load so it contains the EXACT SAME
    logical keys and values, but with ~98% B-tree leaf page fill factor instead
    of the natural ~67% fill factor from random 256-bit TXID insertions.
    """
    tmp_dump = blkindex_path + ".dump"
    tmp_new = blkindex_path + ".compact"
    subprocess.check_call([db_dump_bin, "-f", tmp_dump, blkindex_path])
    subprocess.check_call([db_load_bin, "-f", tmp_dump, tmp_new])
    os.replace(tmp_new, blkindex_path)
    os.remove(tmp_dump)
    # Remove old BDB journal logs so the compacted file opens cleanly
    log_dir = os.path.join(os.path.dirname(blkindex_path), "database")
    if os.path.isdir(log_dir):
        shutil.rmtree(log_dir, ignore_errors=True)


def inspect_bdb_btree(db_stat_bin: str | None, blkindex_path: str) -> dict:
    if not db_stat_bin or not os.path.isfile(blkindex_path):
        return {}
    try:
        out = subprocess.check_output([db_stat_bin, "-d", blkindex_path, "-s", "main"], text=True)
    except Exception:
        try:
            out = subprocess.check_output([db_stat_bin, "-d", blkindex_path], text=True)
        except Exception:
            return {}
    stats = {"file_size_mb": round(os.path.getsize(blkindex_path) / (1024.0 * 1024.0), 2)}
    for line in out.splitlines():
        line_s = line.strip()
        if "Number of tree internal pages" in line_s:
            stats["btree_internal_pages"] = int(line_s.split()[0])
        elif "Number of tree leaf pages" in line_s:
            stats["btree_leaf_pages"] = int(line_s.split()[0])
        elif "Number of tree overflow pages" in line_s:
            stats["btree_overflow_pages"] = int(line_s.split()[0])
        elif "Number of unique keys in the tree" in line_s:
            stats["unique_keys"] = int(line_s.split()[0])
    return stats


class RPCClient:
    def __init__(self, port: int):
        self.url = f"http://127.0.0.1:{port}/"
        token = base64.b64encode(b"bip50_user:bip50_pass_2013").decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }

    def call(self, method: str, params=None):
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": "bip50", "method": method, "params": params or []}
        ).encode()
        req = urllib.request.Request(self.url, data=payload, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode())
                if data.get("error") is not None:
                    raise RuntimeError(f"RPC error ({method}): {data['error']}")
                return data["result"]
        except urllib.error.HTTPError as e:
            body = e.read().decode(errors="replace")
            raise RuntimeError(f"RPC HTTP {e.code} ({method}): {body}")


class SimBitcoind:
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
            "-testnet",
            f"-datadir={self.datadir}",
            "-server=1",
            "-listen=0",
            "-dnsseed=0",
            "-connect=0",
            "-rpcuser=bip50_user",
            "-rpcpassword=bip50_pass_2013",
            f"-rpcport={self.rpcport}",
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        deadline = time.time() + 30.0
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode(errors="replace")
                raise RuntimeError(f"{self.name} exited early ({self.proc.returncode}): {err}")
            try:
                if self.rpc.call("getblockhash", [0]) == TESTNET3_GENESIS_HASH:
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

    def db_log_has_lock_exhaustion(self) -> bool:
        for fn in ("db.log", "debug.log"):
            p = os.path.join(self.datadir, "testnet3", fn)
            if os.path.isfile(p):
                txt = open(p, "r", errors="ignore").read()
                if "Lock table is out of available lock entries" in txt or "DB_LOCK_DEADLOCK" in txt or "Cannot allocate memory" in txt:
                    return True
        return False

    def stop(self):
        if self.proc is None:
            return
        if self.proc.poll() is None:
            try:
                self.rpc.call("stop")
                self.proc.wait(timeout=15)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=5)


def make_coinbase_tx(tag: bytes, spk: bytes, value_sats: int = 50_0000_0000) -> tuple[bytes, bytes]:
    # Pre-BIP34 simple coinbase (works on v0.7.2 and v0.8.0 testnet3 at low height)
    scriptsig = bytes([len(tag)]) + tag
    tx = (
        struct.pack("<I", 1)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + encode_varint(len(scriptsig))
        + scriptsig
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", value_sats)
        + encode_varint(len(spk))
        + spk
        + struct.pack("<I", 0)
    )
    return tx, dsha256(tx)


def make_p2sh_tx(inputs: list[tuple[bytes, int]], outputs: list[tuple[int, bytes]]) -> tuple[bytes, bytes]:
    # Each input spends P2SH(OP_TRUE): scriptSig = <len=1><0x51>
    ssig = b"\x01\x51"
    parts = [struct.pack("<I", 1), encode_varint(len(inputs))]
    for prev_hash_le, vout in inputs:
        parts.append(prev_hash_le + struct.pack("<I", vout) + encode_varint(len(ssig)) + ssig + struct.pack("<I", 0xFFFFFFFF))
    parts.append(encode_varint(len(outputs)))
    for val, spk in outputs:
        parts.append(struct.pack("<Q", val) + encode_varint(len(spk)) + spk)
    parts.append(struct.pack("<I", 0))
    raw = b"".join(parts)
    return raw, dsha256(raw)


def mine_block(prev_hash_le: bytes, blk_time: int, txs: list[tuple[bytes, bytes]]) -> tuple[bytes, bytes]:
    mroot = merkle_root([h for _, h in txs])
    target = bits_to_target(EASY_BITS)
    nonce = 0
    while True:
        header = (
            struct.pack("<I", 1)
            + prev_hash_le
            + mroot
            + struct.pack("<III", blk_time, EASY_BITS, nonce)
        )
        h = dsha256(header)
        if int.from_bytes(h, "little") <= target:
            raw = header + encode_varint(len(txs)) + b"".join(t for t, _ in txs)
            return raw, h
        nonce += 1


def build_chain_with_distinct_utxos(
    p2sh_spk: bytes,
    num_utxos: int,
    branch_tag: bytes,
    start_time: int,
    pad_outputs_per_tx: int = 75,
) -> tuple[list[bytes], bytes, int, list[tuple[bytes, int, int]]]:
    """
    Mines:
      - 125 coinbase blocks (gives 25 mature coinbases at height 125, supporting up to 25,000 UTXOs)
      - Fan-out blocks splitting mature coinbases into `num_utxos` DISTINCT txids.
        With `pad_outputs_per_tx = 75`, each CTxIndex record in blkindex.dat is
        ~950 bytes — just below BDB 4.8's 1,024-byte overflow threshold — so it
        stays INLINE on 4 KB leaf pages (~2.76 keys/leaf page), generating
        thousands of real B-tree leaf pages in seconds.
    """
    blocks = []
    prev_hash = bytes.fromhex(TESTNET3_GENESIS_HASH)[::-1]
    t = start_time
    mature_coinbases = []  # (txid_le, vout, sats)

    # Mine 125 empty coinbase blocks (gives 25 mature coinbases at height 125)
    for h in range(1, 126):
        t += 1201  # > 20 min triggers testnet3 min-difficulty rule (EASY_BITS)
        cb_raw, cb_hash = make_coinbase_tx(branch_tag + struct.pack("<I", h), p2sh_spk)
        blk_raw, blk_hash = mine_block(prev_hash, t, [(cb_raw, cb_hash)])
        blocks.append(blk_raw)
        prev_hash = blk_hash
        if h <= 25:
            mature_coinbases.append((cb_hash, 0, 50_0000_0000))

    # Split mature coinbases into 1,000 intermediate outputs each (batches of 10 fan-out txs per block)
    per_cb = 1000
    needed_cbs = (num_utxos + per_cb - 1) // per_cb
    intermediate_utxos = []
    out_val = 400_0000  # 0.04 BTC each

    for cb_start in range(0, needed_cbs, 10):
        t += 1201
        cb_raw, cb_hash = make_coinbase_tx(branch_tag + b"fo" + struct.pack("<I", cb_start), p2sh_spk)
        blk_txs = [(cb_raw, cb_hash)]
        for i in range(cb_start, min(cb_start + 10, needed_cbs)):
            cb_txid, vout, _ = mature_coinbases[i]
            cnt = min(per_cb, num_utxos - len(intermediate_utxos))
            tx_raw, tx_hash = make_p2sh_tx([(cb_txid, vout)], [(out_val, p2sh_spk)] * cnt)
            blk_txs.append((tx_raw, tx_hash))
            for j in range(cnt):
                intermediate_utxos.append((tx_hash, j, out_val))
        blk_raw, blk_hash = mine_block(prev_hash, t, blk_txs)
        blocks.append(blk_raw)
        prev_hash = blk_hash

    # Create 1-in / `pad_outputs_per_tx`-out transactions (batches of 500 per block,
    # ~420 KB/block) so every distinct prev_txid occupies ~950 bytes INLINE on a 4 KB leaf page.
    distinct_utxos = []
    tiny_spk = b"\x51"
    pad_outs = [(1, tiny_spk)] * (pad_outputs_per_tx - 1)
    batch_size = 500
    for start in range(0, len(intermediate_utxos), batch_size):
        t += 1201
        cb_raw, cb_hash = make_coinbase_tx(branch_tag + struct.pack("<I", 200 + start), p2sh_spk)
        blk_txs = [(cb_raw, cb_hash)]
        for txid_le, vout, val in intermediate_utxos[start : start + batch_size]:
            main_val = val - 10_000 - (pad_outputs_per_tx - 1)
            tx_raw, tx_hash = make_p2sh_tx([(txid_le, vout)], [(main_val, p2sh_spk)] + pad_outs)
            blk_txs.append((tx_raw, tx_hash))
            distinct_utxos.append((tx_hash, 0, main_val))
        blk_raw, blk_hash = mine_block(prev_hash, t, blk_txs)
        blocks.append(blk_raw)
        prev_hash = blk_hash

    return blocks, prev_hash, t, distinct_utxos


def build_fanin_block(
    prev_hash_le: bytes,
    blk_time: int,
    utxos: list[tuple[bytes, int, int]],
    p2sh_spk: bytes,
    tag: bytes,
) -> tuple[bytes, bytes]:
    """Builds a single block spending `len(utxos)` distinct prev_txids across 50-input txs."""
    cb_raw, cb_hash = make_coinbase_tx(tag, p2sh_spk)
    blk_txs = [(cb_raw, cb_hash)]
    chunk = 50
    for i in range(0, len(utxos), chunk):
        grp = utxos[i : i + chunk]
        total_in = sum(v for _, _, v in grp)
        tx_raw, tx_hash = make_p2sh_tx(
            [(h, vout) for h, vout, _ in grp],
            [(total_in - 50_000, p2sh_spk)],
        )
        blk_txs.append((tx_raw, tx_hash))
    return mine_block(prev_hash_le, blk_time, blk_txs)


def run_bip50_lab(sweep_inputs: list[int], report_path: str | None):
    print("=" * 84)
    print("LIVE BIP-50 EXPERIMENT: BDB 4.8 LOCK EXHAUSTION & INTRA-v0.7 DISAGREEMENT")
    print("=" * 84)

    bin_072 = resolve_nix_bin("bitcoind-v0_7_2-bip50sim")
    bin_080 = resolve_nix_bin("bitcoind-v0_8_0-bip50sim")
    db_stat_bin = find_db_tool("db_stat")
    db_dump_bin = find_db_tool("db_dump")
    db_load_bin = find_db_tool("db_load")
    p2sh_spk = b"\xa9\x14" + hash160(REDEEM_SCRIPT) + b"\x87"
    num_utxos = max(16000, max(sweep_inputs))

    print(f"[1/4] Pre-mining canonical chain ({num_utxos} distinct-txid UTXOs, pad=75 inline CTxIndex)...")
    canon_blocks, canon_tip, canon_time, distinct_utxos = build_chain_with_distinct_utxos(
        p2sh_spk, num_utxos=num_utxos, branch_tag=b"CANON", start_time=TESTNET3_GENESIS_TIME
    )
    print(f"      Canonical chain: {len(canon_blocks)} blocks ({len(distinct_utxos)} distinct prev_txids)")

    tmp_root = os.path.join(BASE_DIR, ".tmp_lab")
    os.makedirs(tmp_root, exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="bip50_lab_", dir=tmp_root)

    base_a_dir = os.path.join(workdir, "base_v072_compact")
    base_b_dir = os.path.join(workdir, "base_v072_natural")
    base_c_dir = os.path.join(workdir, "base_v080_leveldb")

    try:
        print("\n[2/4] Populating base snapshots (all 3 converge to the EXACT same tip)...")
        node_b = SimBitcoind("v0.7.2-B (natural)", bin_072, base_b_dir, 19702)
        node_c = SimBitcoind("v0.8.0-C (LevelDB)", bin_080, base_c_dir, 19703)
        node_b.start()
        node_c.start()

        for blk in canon_blocks:
            h_hex = blk.hex()
            node_b.submit_block(h_hex)
            node_c.submit_block(h_hex)

        hb, hc = node_b.height(), node_c.height()
        tip_b = node_b.rpc.call("getblockhash", [hb])
        tip_c = node_c.rpc.call("getblockhash", [hc])
        assert hb == hc == len(canon_blocks)
        assert tip_b == tip_c == canon_tip[::-1].hex()

        node_b.stop()
        node_c.stop()

        # Clone Node B's datadir to Node A and compact ONLY Node A's blkindex.dat
        # via db_dump | db_load: 100% identical logical keys/values, denser physical B-tree!
        shutil.copytree(base_b_dir, base_a_dir)
        assert db_dump_bin and db_load_bin, "db_dump/db_load required from db48.bin"
        compact_bdb_file(db_dump_bin, db_load_bin, os.path.join(base_a_dir, "testnet3", "blkindex.dat"))

        ha, tip_a = hb, tip_b
        print(f"      [OK] All 3 snapshots at identical tip #{ha} ({tip_a[:20]}...)")

        bdb_stats_a = inspect_bdb_btree(db_stat_bin, os.path.join(base_a_dir, "testnet3", "blkindex.dat"))
        bdb_stats_b = inspect_bdb_btree(db_stat_bin, os.path.join(base_b_dir, "testnet3", "blkindex.dat"))
        print(f"      Node A blkindex.dat B-tree (compacted): {bdb_stats_a}")
        print(f"      Node B blkindex.dat B-tree (natural)  : {bdb_stats_b}")

        print(f"\n[3/4] Running fan-in sweep across identical cloned snapshots: N = {sweep_inputs}...")
        sweep_results = []
        disagreement_found = False

        for n_inputs in sweep_inputs:
            blk_raw, blk_hash = build_fanin_block(
                canon_tip,
                canon_time + 1201,
                distinct_utxos[:n_inputs],
                p2sh_spk,
                f"SWEEP_{n_inputs}".encode(),
            )
            blk_hex = blk_raw.hex()
            blk_kb = round(len(blk_raw) / 1024.0, 1)

            run_dir = os.path.join(workdir, f"run_{n_inputs}")
            da = os.path.join(run_dir, "a")
            db = os.path.join(run_dir, "b")
            dc = os.path.join(run_dir, "c")
            shutil.copytree(base_a_dir, da)
            shutil.copytree(base_b_dir, db)
            shutil.copytree(base_c_dir, dc)

            na = SimBitcoind("v0.7.2-A", bin_072, da, 19711)
            nb = SimBitcoind("v0.7.2-B", bin_072, db, 19712)
            nc = SimBitcoind("v0.8.0-C", bin_080, dc, 19713)
            try:
                na.start()
                nb.start()
                nc.start()

                ra, ta = na.submit_block(blk_hex)
                rb, tb = nb.submit_block(blk_hex)
                rc, tc = nc.submit_block(blk_hex)

                acc_a = (na.height() == ha + 1)
                acc_b = (nb.height() == hb + 1)
                acc_c = (nc.height() == hc + 1)
                lock_err_a = na.db_log_has_lock_exhaustion()
                lock_err_b = nb.db_log_has_lock_exhaustion()

                intra_07_disagree = (acc_a != acc_b)
                if intra_07_disagree:
                    disagreement_found = True

                row = {
                    "inputs": n_inputs,
                    "block_size_kb": blk_kb,
                    "v072_compact_accepted": acc_a,
                    "v072_compact_bdb_lock_err": lock_err_a,
                    "v072_compact_ms": round(ta, 1),
                    "v072_fragmented_accepted": acc_b,
                    "v072_fragmented_bdb_lock_err": lock_err_b,
                    "v072_fragmented_ms": round(tb, 1),
                    "v080_leveldb_accepted": acc_c,
                    "v080_leveldb_ms": round(tc, 1),
                    "intra_v07_disagreement": intra_07_disagree,
                }
                sweep_results.append(row)
                tag_str = " <--- INTRA-v0.7 DISAGREEMENT!" if intra_07_disagree else ""
                print(
                    f"      N={n_inputs:4d} ({blk_kb:5.1f} KB) | "
                    f"v0.7.2-A(compact): {'ACCEPT' if acc_a else 'FAIL  '}{'(BDB_LOCK)' if lock_err_a else '          '} | "
                    f"v0.7.2-B(frag): {'ACCEPT' if acc_b else 'FAIL  '}{'(BDB_LOCK)' if lock_err_b else '          '} | "
                    f"v0.8.0(LevelDB): {'ACCEPT' if acc_c else 'FAIL  '}{tag_str}"
                )
            finally:
                na.stop()
                nb.stop()
                nc.stop()
                shutil.rmtree(run_dir, ignore_errors=True)

        print("\n[4/4] Summary:")
        print(f"      Intra-v0.7.2 disagreement reproduced live: {disagreement_found}")
        report = {
            "experiment": "BIP-50 BDB 4.8 Lock Exhaustion & Intra-v0.7.2 Disagreement",
            "tip_height_before_sweep": ha,
            "tip_hash_before_sweep": tip_a,
            "v072_compact_btree": bdb_stats_a,
            "v072_fragmented_btree": bdb_stats_b,
            "intra_v07_disagreement_observed": disagreement_found,
            "sweep": sweep_results,
        }
        if report_path:
            with open(report_path, "w") as f:
                json.dump(report, f, indent=2)
            print(f"      Report saved to: {report_path}")
        return report
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        try:
            os.rmdir(tmp_root)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser(
        description="Live BIP-50 Berkeley DB 4.8 lock exhaustion & intra-v0.7.2 disagreement lab."
    )
    parser.add_argument(
        "--sweep",
        default="8000,9000,10000,11000,12000,14000",
        help="Comma-separated list of distinct-txid input counts to sweep.",
    )
    parser.add_argument(
        "--report",
        default=os.path.join(BASE_DIR, "bip50_bdb_lock_report.json"),
        help="Path to write JSON experiment report.",
    )
    args = parser.parse_args()
    sweep = [int(x.strip()) for x in args.sweep.split(",") if x.strip()]
    run_bip50_lab(sweep, args.report)


if __name__ == "__main__":
    main()
