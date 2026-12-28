# 🏛️ Bitcoin Archaeological Suite & libbitcoinkernel Consensus Bridge

An open-source, reproducible research environment to compile and run historical Bitcoin nodes (**v0.01/v0.1**, **v0.7.2**, **v0.8.0**, **v0.9.3**, **v0.10.4**, **v0.16.2/v0.16.3**, and **v29.0**) natively on modern Linux systems (bare-metal, no VMs, no containers) using **Nix Flakes**, and to audit historical consensus evolution directly against Bitcoin Core's next-generation consensus engine: **`libbitcoinkernel`**.

---

## 📂 Repository Structure

```text
├── flake.nix                          # Unified Nix Flake (pinned packages & devShells: v0_1..v29_0, db48-bin, kernel)
├── flake.lock                         # Pinned nixpkgs revision for reproducible environments
├── pyproject.toml                     # uv / pytest configuration (`tests/`, `test/`, `kernel` & `historical` markers)
├── shell.nix                          # Legacy Nix shell for Bitcoin v0.01 / v0.1 ALPHA
├── nix/
│   ├── v0.1/makefile.unix             # Dedicated Linux Makefile for Bitcoin v0.1 (wxWidgets 3.2 GUI + bitcoind)
│   ├── v0.8/shell.nix                 # Bitcoin Core v0.8.0 (Boost 1.77, BDB 4.8, OpenSSL, Qt5)
│   ├── v0.9/shell.nix                 # Bitcoin Core v0.9.3 (OpenSSL 1.1.1w, BDB 4.8, Qt5 Wayland)
│   ├── v0.10/shell.nix                # Bitcoin Core v0.10.4 (OpenSSL 1.1.1w, BDB 4.8, Qt5 Wayland)
│   └── v0.16/shell.nix                # Bitcoin Core v0.16.3 (SegWit / Bech32, OpenSSL 1.1.1w, Qt5 XCB/Wayland)
├── docs/
│   ├── v0.1-linux-port.md             # Technical breakdown of v0.1 Win32 -> Linux portability patches
│   ├── mainnet-viability-report.md    # Strict offline mainnet viability evaluation (6 engines + blockers)
│   └── cross-version-chain-report.md  # Track A continuity, direct datadir handoff, and Track B boundaries
├── engines/
│   ├── base.py                        # ConsensusEngine protocol, ExecutionRequest / EngineResult schemas
│   ├── kernel_engine.py               # libbitcoinkernel (py-bitcoinkernel) script & block_chainstate adapter
│   └── historical_engine.py           # Version-aware isolated subprocess adapter for Nix-built bitcoind
├── fixtures/
│   ├── loader.py                      # Strict TOML manifest loader, SHA-256 & path validator, UTXO seed loader
│   ├── generators/                    # Deterministic payload & seed-chain generators (bip50, bip65, bip66, block102, cves)
│   ├── bip50/                         # `bip50_block_225430_bdb_locks`, `natural_9000/`, `compacted_9000/`
│   ├── bip65_cltv/ & bip65_cltv_script/
│   ├── bip66_strict_der/
│   ├── block_102_v0162/               # `cve_2018_17144_block_102_v0_16_2`
│   ├── cross_version_legacy_chain/    # 107-block seed + Block #108 spanning 8 engines
│   ├── cve_2010_5139/
│   ├── cve_2010_5141/ & cve_2010_5141_block/
│   ├── zombie_coinbase_script_flags/
│   ├── sample_blk0001.dat             # Minimal Satoshi mainnet fixture
│   └── block281.hex                   # Orphaned block #281 fixture
├── scripts/
│   ├── check_nix_store_paths.py       # Read-only pre-check for pbk, db48-bin, and historical Nix binaries
│   └── ...                            # Portable GUI & node launchers (gui_01..16.sh, node_072..290.sh)
├── tools/
│   ├── detect_toolchain.py            # Automated build-file & Nix toolchain detector prototype
│   └── cross_version_chain_experiment.py # Track A continuity, datadir handoff, and Track B boundary runner
├── tests/
│   ├── conftest.py                    # Isolated .work_datadir/ lifecycle & --diff-report (JSON + Markdown)
│   ├── test_differential_suite.py     # Parametrized runner over all fixtures/*/fixture.toml manifests
│   ├── test_loader_and_isolation.py   # Schema, path, SHA-256, BDB compaction, and --diff-report unit tests
│   ├── test_mainnet_viability.py      # Strict offline mainnet tests (kernel + historical)
│   └── test_cross_version_chain.py    # Track A, datadir handoff, and Track B verification tests
├── test/
│   ├── test_historical_consensus.py   # Core libbitcoinkernel consensus regression suite
│   └── test_toolchain_detector.py     # Toolchain detector unit tests
├── historical_kernel_auditor.py       # Dual-mode libbitcoinkernel auditor with granular parse / init / validate timers
├── consensus_divergence_lab.py        # Reproduces CVE-2010-5139, BIP-30/34, Mar 2013 BDB fork & BIP-66 Strict DER
├── test_bip_consensus_rules.py        # Live C++ ScriptVerificationFlags matrix (v0.1 NONE -> Taproot ALL)
├── test_kernel_dat_pipeline.py        # Pipeline verification for raw .dat block ingestion
└── SATOSHI_README.txt                 # Original Bitcoin v0.01 ALPHA README by Satoshi Nakamoto (2009)
```

---

## ⚡ The Challenge: Solving 15+ Years of "Bitrot"

Compiling software written between 2009 and 2018 on modern Linux (GCC 13+, glibc 2.38+, OpenSSL 3.x) typically fails due to:
1. **OpenSSL 1.1+ / 3.0+ API Breaches:** Early Bitcoin relied on non-opaque `BIGNUM` structs and OpenSSL ECDSA/hashing internals deprecated or removed in modern distributions.
2. **Berkeley DB (BDB 4.8) Bitrot:** Critical for wallet and pre-v0.8 block index serialization; incompatible with modern glibc POSIX mutexes and strict C++ compiler flags without explicit configuration.
3. **C++98 to C++20 Drift:** Deprecated idioms, non-narrowing conversions, and raw pointer semantics that cause build aborts in modern compilers.
4. **Desktop GUI Migration (X11 to Wayland / Hyprland):** Legacy wxWidgets 2.8 and Qt4/Qt5 interfaces failing to locate rendering platform plugins.

> **Note on Bitcoin v0.1 on Linux:** Bitcoin v0.1.0 (January 2009) was strictly a **Windows (`WIN32`)** codebase. Compiling it natively on Linux required targeted OS/OpenSSL/wxWidgets portability patches while keeping all consensus logic untouched. See [`docs/v0.1-linux-port.md`](docs/v0.1-linux-port.md) for the exact file-by-file breakdown.

---

## 🛠️ Quick Start with Pinned Nix Flakes

All historical environments and declarative headless daemons are pinned in [`flake.nix`](flake.nix) + [`flake.lock`](flake.lock) using a **dual-input** Nix design (`nixpkgs` for modern tools and `nixpkgs-legacy` pinned to `nixos-24.05` so OpenSSL 1.1.1w, Boost 1.77, BDB 4.8, and Qt5 remain reproducibly cached even after `nixos-unstable` drops them):

```bash
# Declarative historical packages (built from official source with verified SHA-256)
nix build .#db48-bin           # Berkeley DB 4.8 utilities (db_dump, db_load) for BIP-50 compaction
nix build .#bitcoind-v0_7_2    # Pre-LevelDB BDB 4.8 era (March 2013 fork) with OpenSSL 1.0.2u
nix build .#bitcoind-v0_7_2-regtest # v0.7.2 anchored on regtest genesis (0f9188f1...) with unmodified BDB 4.8
nix build .#bitcoind-v0_8_0    # LevelDB milestone (March 2013 fork) with OpenSSL 1.0.2u
nix build .#bitcoind-v0_8_0-regtest # v0.8.0 anchored on regtest genesis (0f9188f1...) with unmodified LevelDB
nix build .#bitcoind-v0_9_3    # Pre-BIP-66 lax BER era with authentic Oct 2014 OpenSSL 1.0.1j
nix build .#bitcoind-v0_10_4   # BIP-66 Strict DER era with OpenSSL 1.0.2u
nix build .#bitcoind-v0_16_2   # Vulnerable to CVE-2018-17144 (for differential testing)
nix build .#bitcoind-v0_16_3   # Patched against CVE-2018-17144
nix build .#bitcoin-qt-v0_16_2 # Qt5 GUI + BDB 4.8 wallet (v0.16.2)
nix build .#bitcoin-qt-v0_16_3 # Qt5 GUI + BDB 4.8 wallet (v0.16.3)
nix build .#bitcoind-v29_0     # Modern Bitcoin Core v29.0 (CMake + Ninja + C++20, zero OpenSSL/BDB)

# Historical interactive devShells
nix develop .#v0_1             # Bitcoin v0.01 / v0.1 ALPHA (Satoshi Era Linux port)
nix develop .#v0_7             # Bitcoin Core v0.7.2 (Pre-LevelDB BDB 4.8 era)
nix develop .#v0_8             # Bitcoin Core v0.8.0 (LevelDB Milestone)
nix develop .#v0_9             # Bitcoin Core v0.9.3 (Autotools Transition)
nix develop .#v0_10            # Bitcoin Core v0.10.4 (BIP-66 Strict DER Era)
nix develop .#v0_16            # Bitcoin Core v0.16.3 (SegWit & Bech32 Milestone)
nix develop .#kernel           # libbitcoinkernel Python/uv audit environment

# Automated build-file & Nix toolchain detector prototype
python3 tools/detect_toolchain.py /path/to/bitcoin-source --emit-nix
```

Pre-checking flake outputs and verifying all Nix store paths (`pbk`, `db48-bin`, and historical `bitcoind` binaries) in Fish shell:

```fish
nix flake check --no-build
uv run python scripts/check_nix_store_paths.py
uv run python scripts/check_nix_store_paths.py --require-all --network regtest
```

*(Legacy `nix-shell nix/<version>/shell.nix` files remain available for non-flake setups.)*

---

## 🚀 The Bridge to 2026: `libbitcoinkernel`

This repository connects historical Bitcoin block data directly to Bitcoin Core's C++20 consensus library (**`libbitcoinkernel`**) via `py-bitcoinkernel` (`pbk`).

```bash
# Run the historical consensus auditor (portable fixture mode, granular timers)
uv run --with py-bitcoinkernel python3 historical_kernel_auditor.py

# Stream a real Mainnet blocks/ directory (e.g., all 32,490 blocks of Year 2009)
uv run --with py-bitcoinkernel python3 historical_kernel_auditor.py \
  --blocks-dir /path/to/bitcoin/blocks --max-height 32489

# Run the live ScriptVerificationFlags matrix (canonical DER vs non-strict BER)
uv run --with py-bitcoinkernel python3 test_bip_consensus_rules.py

# Run the Consensus Divergence Lab (CVE-2010-5139, BIP-30/34, Mar 2013 BDB fork, BIP-66, CVE-2018-17144, CVE-2010-5141)
uv run --with py-bitcoinkernel python3 consensus_divergence_lab.py

# Run the LIVE CVE-2018-17144 Differential Lab (bitcoind v0.16.2 vs v0.16.3 vs libbitcoinkernel)
uv run --with py-bitcoinkernel python3 cve_2018_17144_differential_lab.py

# Run the LIVE BIP-50 BDB 4.8 Lock Exhaustion & Intra-v0.7.2 Disagreement Lab
python3 bip50_bdb_lock_lab.py

# Run the LIVE BIP-66 Strict DER Differential Lab (v0.9.3 OpenSSL 1.0.1j vs v0.10.4 vs libbitcoinkernel)
uv run --with py-bitcoinkernel python3 bip66_strict_der_differential_lab.py

# Run the LIVE BIP-65 CLTV Timelock Differential Lab (v0.10.4 vs v0.16.3 vs v29.0 vs libbitcoinkernel)
uv run --with py-bitcoinkernel python3 bip65_cltv_differential_lab.py

# Run the 6-Engine Strict Mainnet Differential Auditor (v0.7.2 | v0.8.0 | v0.16.2 | v0.16.3 | v29.0 | libbitcoinkernel)
uv run --with py-bitcoinkernel python3 mainnet_differential_auditor.py

# Run the full pytest differential & regression suite (110 tests across tests/ and test/)
uv run pytest
```

### Pytest Ergonomics, Markers & `--diff-report` Telemetry

[`pyproject.toml`](pyproject.toml) configures `pytest` across [`tests/`](tests/) and [`test/`](test/) with explicit markers so you can iterate quickly on `libbitcoinkernel` without spawning historical `bitcoind` subprocesses, or run the full cross-era differential matrix:

```fish
# Fast libbitcoinkernel-only suite (33 tests; zero bitcoind subprocesses)
uv run pytest -m kernel

# Fast kernel + unit/loader/toolchain suite (62 tests; excludes historical daemons)
uv run pytest -m "not historical"

# Historical daemon differential & experiment tests only (48 tests)
uv run pytest -m historical

# Full 110-test suite with paired JSON & Markdown telemetry reports
uv run pytest --diff-report=.work_datadir/diff_report
```

- **Telemetry Schema (`--diff-report=<path>`):** [`tests/conftest.py`](tests/conftest.py) writes paired `.json` and `.md` reports containing `payload_sha256`, `engine_version`, `binary_path`, `duration_ms`, `chainman_load_ms`, `validation_ms`, `startup_ms`, `seed_load_ms`, and `bdb_compaction_ms`. Paths under system temp or shared-memory directories are rejected fail-fast, and all temporary execution state is isolated under `.work_datadir/` and removed on teardown.

### Transparent Benchmark Breakdown

In an earlier revision of this README, we summarized `ChainstateManager` cold initialization as *"loading `blk0001.dat` in 44 ms"*. To be strictly accurate, [`historical_kernel_auditor.py`](historical_kernel_auditor.py) now separates all three stages with `time.perf_counter()`:

1. **`.dat` Read & Framing (`dat_parse_ms`):** Reads raw blocks from disk (`~0.015 ms` for the 519-byte fixture).
2. **`ChainstateManager` Cold Start (`chainman_init_ms`):** Calls `pbk.load_chainman(tmpdir, ChainType.MAINNET)` (`~26–44 ms`). **This is fixed C++ initialization overhead and is independent of `.dat` file size or block count.**
3. **Kernel Validation (`validation_ms`):** Connects headers/full blocks into `ChainstateManager`:
   * **Fixture mode (`sample_blk0001.dat` + orphan `#281`):** `~0.25 ms`.
   * **Full Year 2009 Mainnet (`#0` → `#32,489`, `32,490` blocks via `--blocks-dir` in `/dev/shm`):** `~1.12 seconds` (`~29,000 blocks/sec`).
   * **Canonical Mainnet Block `#225,430` (`00000000000001c1...`, winning 0.7-branch block, `249 KB`, `797 TXs`):** `~16.5 ms`. *(Note: the original 0.8-mined block that triggered the March 11, 2013 split was orphaned and is not present in standard synced `blk00047.dat` files.)*

---

## 🧪 Consensus Divergence Matrix & Script Verification Flags

[`consensus_divergence_lab.py`](consensus_divergence_lab.py) and [`test_bip_consensus_rules.py`](test_bip_consensus_rules.py) evaluate real historical consensus boundaries directly in `libbitcoinkernel`:

| Incident / Soft Fork | Block / Era | Pre-Fork Behavior | Post-Fork / `libbitcoinkernel` Verdict |
| :--- | :--- | :--- | :--- |
| **CVE-2010-5139** (`int64` overflow, 184.46B BTC) | `#74,638` (Aug 2010) | `v0.1` `GetValueOut()` wraps to `-997,538 sats` | `INVALID / CONSENSUS` in `~0.1 ms` |
| **BIP-30 / BIP-34** (Duplicate coinbase TXIDs) | `#91,812`/`#91,842`, `#227,931` | Arbitrary coinbase `scriptSig` allowed UTXO overwrite | Enforces `CScriptNum(height)` (`0x035b7a03` at `#227,931`) |
| **March 2013 BDB vs. LevelDB Fork (BIP-50)** | `#225,430` (Mar 2013) | Pre-v0.8 exhausts `set_lk_max_locks(10000)` in BDB 4.8 (depends on physical B-tree page layout) | `v0.8+` (LevelDB) & `libbitcoinkernel`: no BDB lock cap (benchmark on canonical `#225,430`: `~16.5 ms`) |
| **BIP-66 Strict DER (`DERSIG`)** | `#363,725` (Jul 2015) | `NONE` / `P2SH` (`v0.1`–`v0.9`): non-strict BER `VALID` | `P2SH \| DERSIG` / `ALL` (`v0.10+`): `INVALID` |
| **CVE-2018-17144** (Duplicate inputs inflation) | Sep 2018 (`v0.14.0`–`v0.16.2`) | Skipped duplicate-input check during block connect | `v0.16.3+` & `libbitcoinkernel`: `INVALID / CONSENSUS` (`~0.04 ms`) |
| **CVE-2010-5141** (`1 OP_RETURN` bug) | Jul 2010 (`v0.1`–`v0.3.0`) | Concatenated `scriptSig`+`scriptPubKey` exited `TRUE` | `v0.3.1+` & `libbitcoinkernel`: `INVALID` under `NONE` & `ALL` |

### How the `ScriptVerificationFlags` Matrix Works

`libbitcoinkernel` exposes Bitcoin's script interpreter as a parameterized C ABI call:

```python
txdata = pbk.script.PrecomputedTransactionData(tx, [pbk.TransactionOutput(spk, amount)])
valid = spk.verify(amount, tx, txdata, input_index=0, flags=flags)
```

Passing different bitmask combinations lets us run the **exact same transaction** under every historical soft-fork era:
* `0x000000` (`NONE`) — Satoshi v0.1 (2009)
* `0x000001` (`P2SH`) — BIP-16 (2012)
* `0x000005` (`P2SH | DERSIG`) — BIP-66 (2015)
* `0x000605` (`+ CHECKLOCKTIMEVERIFY | CHECKSEQUENCEVERIFY`) — BIP-65 / BIP-112 (2016)
* `0x000805` (`+ WITNESS`) — BIP-141 SegWit (2017)
* `0x020e15` (`ALL`, including Taproot — requires `PrecomputedTransactionData` spent outputs) — BIP-341 (2021+)

---

## 📦 Declarative Differential Fixture Catalog & `HistoricalEngine`

[`fixtures/loader.py`](fixtures/loader.py) enforces a strict `schema_version = 1` TOML manifest format (`fixtures/**/fixture.toml`) with raw-byte SHA-256 verification before any engine runs, strict separation between `script` and `block_chainstate` modes, workspace-relative path validation (rejecting external temp/shared-memory roots and `..`), and verified `utxo_seed.toml` chains. [`tests/test_differential_suite.py`](tests/test_differential_suite.py) executes all **12 manifests** across `libbitcoinkernel` and the Nix-pinned historical binaries (`110/110` tests passing when all Nix store outputs are realized via `uv run python scripts/check_nix_store_paths.py --build-missing`; use `-m kernel` or `-m "not historical"` when running without historical daemons):

| Fixture ID | Manifest | Mode / Network | Engines Compared & Outcome |
| :--- | :--- | :--- | :--- |
| `zombie_coinbase_script_flags` | [`fixtures/zombie_coinbase_script_flags/fixture.toml`](fixtures/zombie_coinbase_script_flags/fixture.toml) | `script` / `mainnet` | `libbitcoinkernel`: non-strict BER `pass` under `NONE`/`P2SH`, `fail` under `DERSIG`/`P2SH\|DERSIG`/`ALL` |
| `cve_2018_17144_block_102_v0_16_2` | [`fixtures/block_102_v0162/fixture.toml`](fixtures/block_102_v0162/fixture.toml) | `block_chainstate` / `regtest` | `v0.16.2` (`pass`) vs `v0.16.3`, `v29.0`, `libbitcoinkernel` (`fail`: duplicate inputs) |
| `bip50_block_225430_bdb_locks` | [`fixtures/bip50/fixture.toml`](fixtures/bip50/fixture.toml) | `block_chainstate` / `regtest` | `v0.7.2` (`fail`: BDB lock exhaustion) vs `v0.8.0`, `v29.0`, `libbitcoinkernel` (`pass`) |
| `bip50_natural_9000` | [`fixtures/bip50/natural_9000/fixture.toml`](fixtures/bip50/natural_9000/fixture.toml) | `block_chainstate` / `regtest` | Intra-`v0.7.2` ~9,000-input block with natural `blkindex.dat`: `v0.7.2` (`fail`: BDB lock exhaustion) vs `v0.8.0`, `v29.0`, `libbitcoinkernel` (`pass`) |
| `bip50_compacted_9000` | [`fixtures/bip50/compacted_9000/fixture.toml`](fixtures/bip50/compacted_9000/fixture.toml) | `block_chainstate` / `regtest` | Same ~9,000-input block after `bdb_compaction = "db_dump_load"` (`db48-bin` `db_dump \| db_load` on `blkindex.dat`): `v0.7.2` (`pass`) |
| `bip66_strict_der` | [`fixtures/bip66_strict_der/fixture.toml`](fixtures/bip66_strict_der/fixture.toml) | `block_chainstate` / `regtest` | Non-strict BER at `#752`: `v0.9.3` (OpenSSL 1.0.1j, `pass`) vs `v0.10.4`, `v29.0`, `libbitcoinkernel` (`fail`) |
| `bip65_cltv` | [`fixtures/bip65_cltv/fixture.toml`](fixtures/bip65_cltv/fixture.toml) | `block_chainstate` / `regtest` | Premature CLTV (`nLockTime=0 < 5000`) at `#1,352`: `v0.10.4` (`pass`) vs `v0.16.3`, `v29.0`, `libbitcoinkernel` (`fail`) |
| `bip65_cltv_script` | [`fixtures/bip65_cltv_script/fixture.toml`](fixtures/bip65_cltv_script/fixture.toml) | `script` / `mainnet` | `libbitcoinkernel`: `P2SH` (`OP_NOP2`, `pass`) vs `P2SH\|CHECKLOCKTIMEVERIFY` (`fail`) |
| `cve_2010_5139` | [`fixtures/cve_2010_5139/fixture.toml`](fixtures/cve_2010_5139/fixture.toml) | `block_chainstate` / `regtest` | `int64` wraparound output (`9,223,372,036,854,277,039` sats x2): `v0.7.2`, `v0.8.0`, `v0.16.3`, `v29.0`, `libbitcoinkernel` (`fail`) |
| `cve_2010_5141` | [`fixtures/cve_2010_5141/fixture.toml`](fixtures/cve_2010_5141/fixture.toml) | `script` / `mainnet` | `1 OP_RETURN` (`0x51 0x6a`) spend: `libbitcoinkernel` (`fail` under `NONE`, `P2SH`, `ALL`) |
| `cve_2010_5141_block` | [`fixtures/cve_2010_5141_block/fixture.toml`](fixtures/cve_2010_5141_block/fixture.toml) | `block_chainstate` / `regtest` | Block `#102` `1 OP_RETURN`: `v0.8.0` (`-checkpoints=0`), `v0.9.3`, `v0.16.3`, `v29.0`, `libbitcoinkernel` (`fail`); `v0.7.2` `-testnet` skips script checks below checkpoint `#546` (`pass`) |
| `cross_version_legacy_chain` | [`fixtures/cross_version_legacy_chain/fixture.toml`](fixtures/cross_version_legacy_chain/fixture.toml) | `block_chainstate` / `regtest` | 107-block seed + Block `#108`: `pass` across all 8 engines (`v0.7.2` through `libbitcoinkernel`) |

### Version-Aware `HistoricalEngine` (`engines/historical_engine.py`)

[`engines/historical_engine.py`](engines/historical_engine.py) executes Nix-built `bitcoind` binaries (`v0.7.2` through `v29.0`) as isolated foreground subprocesses inside `.work_datadir/` (never daemonized and without live P2P networking):
* **CLI Flag Probing & Modern `v29.0` Isolation:** Probes `bitcoind -?` once per binary to emit only supported flags (`connect_flag`: `-connect=0` on `v0.7.2`–`v0.10.4`, `-noconnect` on `v0.16.2`/`v0.16.3`/`v29.0`; `supports_upnp=False` for `bitcoind_v29_0`; `supports_natpmp` gated by `-?` output; `regtest_uses_testnet_flag=True` with `-regtest` Nix derivations for `v0.7.2`/`v0.8.0`).
* **Pipe Deadlock Prevention:** Redirects `stdout` to `DEVNULL` and inspects `stderr` + `debug.log`/`db.log` directly so `bitcoind_v29_0`'s default console logging cannot stall a 64 KiB pipe buffer.
* **BDB Compaction Hook (`bdb_compaction = "db_dump_load"`):** Cleanly stops the seeded `v0.7.2` node, compacts `blkindex.dat` via `db48-bin` (`db_dump | db_load`), clears the BDB environment directory, restarts the node, and records `bdb_compaction_ms` before submitting the ~9,000-input block.

---

## 🌐 Mainnet Viability & Cross-Version Local Chain Experiments

### 1. Strict Offline `mainnet` Viability ([`docs/mainnet-viability-report.md`](docs/mainnet-viability-report.md), [`tests/test_mainnet_viability.py`](tests/test_mainnet_viability.py))

Evaluated offline (`-listen=0 -dnsseed=0` + `-connect=0` / `-noconnect`) across all six engines (`bitcoind_v0_7_2`, `bitcoind_v0_8_0`, `bitcoind_v0_16_2`, `bitcoind_v0_16_3`, `bitcoind_v29_0`, and `libbitcoinkernel`; `105.38 MiB` peak disk footprint at `#2`):
* **Viable in strict `mainnet`:** Canonical Satoshi Blocks `#1` and `#2`, negative PoW (`0x207fffff` regtest difficulty rejected with `high-hash` / `CheckBlock FAILED` / `INVALID_HEADER`), orphan `#281`, mutated Merkle checks, stateless `Block.check()`, and `script`-mode fixtures (`zombie_coinbase_script_flags`, `cve_2010_5141`, `bip65_cltv_script`).
* **Blocked for multi-block stateful labs:** Real `mainnet` PoW (`0x1d00ffff`), hardcoded checkpoints up to `#295,000`, high soft-fork activation heights (`#227,931` BIP-34 to `#709,632` Taproot), `nMinimumChainWork` keeping offline nodes in `initialblockdownload: true` (verified on `v29.0` at `#2` with `verificationprogress: 2.10e-9`), and orphaned split blocks absent from canonical `blk*.dat`.

### 2. Cross-Version Local Regtest Chain Continuity & Invalidation ([`tools/cross_version_chain_experiment.py`](tools/cross_version_chain_experiment.py), [`docs/cross-version-chain-report.md`](docs/cross-version-chain-report.md), [`tests/test_cross_version_chain.py`](tests/test_cross_version_chain.py))

* **Track A — 8-Engine Continuity (`101 -> 108`):** Hands off a genesis-anchored chain sequentially through `v0.7.2` -> `v0.8.0` -> `v0.9.3` -> `v0.10.4` -> `v0.16.2` -> `v0.16.3` -> `v29.0` -> `libbitcoinkernel`, with each historical node validating from genesis and mining a UTXO-spending block up to tip `0a415387843605c9e4112e5221aa1107c5253e5977e16c3b12dcd1b5fcc0a535`. Because modern regtest enforces `BIP65Height = 1`, `nVersion = 2` blocks fail on `v29.0` (`bad-version(0x00000002)`) and `libbitcoinkernel`, whereas `nVersion = 4` with BIP-34 coinbase height pushes validates across all 8 eras.
* **Direct On-Disk LevelDB Datadir Handoff:** Copying a populated `v0.16.2` datadir (height `10`, tip `570fc378...`) boots directly without replay on `v0.16.3`, `v29.0`, and `libbitcoinkernel` (passing `<root>/regtest` to `pbk.load_chainman`), whereas a pre-v0.15 `v0.10.4` per-txid `chainstate/` fails/resets (`v0.16.3` resets to genesis, `v29.0` exits with `Unsupported chainstate database format ... -reindex-chainstate`, `libbitcoinkernel` raises `Failed to create ChainstateManager`).
* **Track B — Legacy-Valid Invalidation Boundaries:**
  * **BIP-66 Non-Strict BER (`#752`):** Accepted by `v0.9.3` (OpenSSL 1.0.1j), rejected by `v0.10.4`, `v29.0`, and `libbitcoinkernel`; accepted by `v0.16.2`/`v0.16.3` due to `v0.16.x` regtest setting `BIP66Height = 1251`.
  * **BIP-65 Premature CLTV (`#1,352`):** Accepted by `v0.10.4`, rejected by `v0.16.2`, `v0.16.3`, `v29.0`, and `libbitcoinkernel`.
  * **CVE-2018-17144 Duplicate Inputs (`#102`):** Rejected by `v0.7.2`–`v0.10.4`, accepted by `v0.16.2`, and rejected by `v0.16.3`, `v29.0`, and `libbitcoinkernel`.

```fish
# Run the Track A + Datadir Handoff + Track B experiment CLI
uv run python tools/cross_version_chain_experiment.py --report .work_datadir/chain_rep.json

# Run mainnet viability and cross-version continuity tests
uv run pytest tests/test_mainnet_viability.py tests/test_cross_version_chain.py
```

---

## 🗺️ Roadmap (Phase 2)

Informed by community feedback on Bitcointalk:
* **Automated Toolchain Discovery:** Parse historical build files (`makefile.unix`, `configure.ac`, `CMakeLists.txt`, `depends/`) to generate Nix derivations automatically instead of hand-pinning each release.
* **Later Bitcoin Core Releases on Nix:** Extend pinned Nix coverage across v0.17–v28+ (where Boost, Qt5/Qt6, BDB, and CMake transitions introduce similar bitrot).

---

## 📜 License
Distributed under the MIT License. See [`LICENSE`](LICENSE) for details.
