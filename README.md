# 🏛️ Bitcoin Archaeological Suite & libbitcoinkernel Consensus Bridge

An open-source, reproducible research environment to compile and run historical Bitcoin nodes (**v0.01/v0.1**, **v0.8.0**, **v0.9.3**, **v0.10.4**, and **v0.16.3**) natively on modern Linux systems (bare-metal, no VMs, no containers) using **Nix Flakes**, and to audit historical consensus evolution directly against Bitcoin Core's next-generation consensus engine: **`libbitcoinkernel`**.

---

## 📂 Repository Structure

```text
├── flake.nix                          # Unified Nix Flake (pinned devShells: v0_1, v0_8, v0_9, v0_10, v0_16, kernel)
├── flake.lock                         # Pinned nixpkgs revision for reproducible environments
├── shell.nix                          # Legacy Nix shell for Bitcoin v0.01 / v0.1 ALPHA
├── nix/
│   ├── v0.1/makefile.unix             # Dedicated Linux Makefile for Bitcoin v0.1 (wxWidgets 3.2 GUI + bitcoind)
│   ├── v0.8/shell.nix                 # Bitcoin Core v0.8.0 (Boost 1.77, BDB 4.8, OpenSSL, Qt5)
│   ├── v0.9/shell.nix                 # Bitcoin Core v0.9.3 (OpenSSL 1.1.1w, BDB 4.8, Qt5 Wayland)
│   ├── v0.10/shell.nix                # Bitcoin Core v0.10.4 (OpenSSL 1.1.1w, BDB 4.8, Qt5 Wayland)
│   └── v0.16/shell.nix                # Bitcoin Core v0.16.3 (SegWit / Bech32, OpenSSL 1.1.1w, Qt5 XCB/Wayland)
├── docs/
│   └── v0.1-linux-port.md             # Technical breakdown of v0.1 Win32 -> Linux portability patches
├── scripts/                           # Portable GUI launchers (gui_01.sh, gui_08.sh, gui_09.sh, gui_010.sh, gui_16.sh)
├── fixtures/                          # Minimal self-contained historical fixtures (sample_blk0001.dat, block281.hex)
├── historical_kernel_auditor.py       # Dual-mode libbitcoinkernel auditor with granular parse / init / validate timers
├── consensus_divergence_lab.py        # Reproduces CVE-2010-5139, BIP-30/34, Mar 2013 BDB fork & BIP-66 Strict DER
├── test_bip_consensus_rules.py        # Live C++ ScriptVerificationFlags matrix (v0.1 NONE -> Taproot ALL)
├── test_kernel_dat_pipeline.py        # Pipeline verification for raw .dat block ingestion
├── test/test_historical_consensus.py  # Pytest regression suite (10 passing tests)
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
nix build .#bitcoind-v0_7_2    # Pre-LevelDB BDB 4.8 era (March 2013 fork) with OpenSSL 1.0.2u
nix build .#bitcoind-v0_8_0    # LevelDB milestone (March 2013 fork) with OpenSSL 1.0.2u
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

# Run the full pytest regression suite
uv run --with py-bitcoinkernel --with pytest pytest -v
```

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

## 🗺️ Roadmap (Phase 2)

Informed by community feedback on Bitcointalk:
* **Automated Toolchain Discovery:** Parse historical build files (`makefile.unix`, `configure.ac`, `CMakeLists.txt`, `depends/`) to generate Nix derivations automatically instead of hand-pinning each release.
* **Later Bitcoin Core Releases on Nix:** Extend pinned Nix coverage across v0.17–v28+ (where Boost, Qt5/Qt6, BDB, and CMake transitions introduce similar bitrot).

---

## 📜 License
Distributed under the MIT License. See [`LICENSE`](LICENSE) for details.
