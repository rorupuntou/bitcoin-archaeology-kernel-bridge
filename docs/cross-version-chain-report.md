# Cross-Version Local Regtest Chain Continuity & Invalidation Report

## 1. Overview

This report documents the empirical cross-version local `regtest` chain experiment implemented in `tools/cross_version_chain_experiment.py`, tested in `tests/test_cross_version_chain.py`, and cataloged in `fixtures/cross_version_legacy_chain/fixture.toml`.

Three tracks were executed offline inside isolated `.work_datadir/` workspaces across eight consensus engines spanning 2012–2026:

1. **Track A — Successive Local Chain Continuity:** A genesis-anchored legacy chain mined from `bitcoind_v0_7_2` and handed off sequentially through `bitcoind_v0_8_0`, `bitcoind_v0_9_3`, `bitcoind_v0_10_4`, `bitcoind_v0_16_2`, `bitcoind_v0_16_3`, `bitcoind_v29_0`, and `libbitcoinkernel`, with each historical engine validating from genesis and appending a new UTXO-spending era block.
2. **Direct On-Disk Datadir Handoff Probe:** Direct directory copies (`blocks/` + `chainstate/`) without `submitblock` replay, comparing `bitcoind_v0_16_2` (per-output LevelDB chainstate) against `bitcoind_v0_10_4` (pre-v0.15 per-txid chainstate).
3. **Track B — Legacy-Valid Block Invalidation Boundaries:** Forward replay of legacy-accepted blocks (`BIP-66` non-strict BER, `BIP-65` premature CLTV, and `CVE-2018-17144` duplicate inputs) to pinpoint the exact version and reason where validation diverges.

---

## 2. Track A: Successive Local Chain Continuity (`v0.7.2` -> `libbitcoinkernel`)

### 2.1 Regtest Block Version Constraint (`nVersion = 2` vs `nVersion = 4`)

A critical compatibility boundary was measured before running Track A:

| Probe Engine | `nVersion = 2` + BIP-34 Height Push | `nVersion = 4` + BIP-34 Height Push | Reason |
| :--- | :--- | :--- | :--- |
| `bitcoind_v0_7_2` | `pass` (`BLOCK_ACCEPTED`) | `pass` (`BLOCK_ACCEPTED`) | Pre-BIP65/66; accepts `nVersion >= 2` |
| `bitcoind_v29_0` | `infra_error` (`bad-version(0x00000002)`) | `pass` (`BLOCK_ACCEPTED`) | Modern regtest enforces `BIP34Height = 1`, `BIP66Height = 1`, `BIP65Height = 1` |
| `libbitcoinkernel` | `infra_error` (`Block processing failed with error code -1`) | `pass` (`BLOCK_ACCEPTED`) | Same modern regtest `BIP65Height = 1` check (`nVersion >= 4` required from `#1`) |

Using `nVersion = 4` with BIP-34 coinbase height push, P2PK (`d=1 -> G`) coinbase `#1`, and P2SH(`OP_TRUE`) outputs produces a legacy-compatible chain that validates continuously across all eight eras.

### 2.2 Sequential 8-Engine Handoff Results (`101 -> 108`)

Starting from a 101-block genesis-anchored seed chain, each historical engine replayed all prior blocks from genesis, spent the previous era's UTXO into a newly mined block (`#102`..`#108`), and forwarded the extended chain:

| Step | Engine | Era | Accepted | Height Transition | Tip Hash (prefix) | Spent TXID (prefix) | Duration (ms) |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | ---: |
| 1 | `bitcoind_v0_7_2` | 2012 (BDB 4.8, pre-LevelDB) | `true` | `101 -> 102` | `2a52674250d7d6d96a...` | `3903ea9cd4a67ac9f6...` | 1449.79 |
| 2 | `bitcoind_v0_8_0` | 2013 (LevelDB, pre-BIP66) | `true` | `102 -> 103` | `0351cc0861481d51fd...` | `0be77efebb6074814d...` | 1811.49 |
| 3 | `bitcoind_v0_9_3` | 2014 (OpenSSL 1.0.1j, pre-BIP66) | `true` | `103 -> 104` | `5f469ce27cafe68a87...` | `c4cab4351b612ffca0...` | 1314.14 |
| 4 | `bitcoind_v0_10_4` | 2015 (BIP-66 Strict DER) | `true` | `104 -> 105` | `648b90ad236d270a16...` | `042b65bc03a68ec00b...` | 1341.08 |
| 5 | `bitcoind_v0_16_2` | 2018 (SegWit, CVE-2018-17144) | `true` | `105 -> 106` | `30de3c477792227546...` | `d0da79e4f48548d836...` | 1530.82 |
| 6 | `bitcoind_v0_16_3` | 2018 (Patched CVE-2018-17144) | `true` | `106 -> 107` | `0624a06be69786f116...` | `f9f78c01078806fd87...` | 1552.79 |
| 7 | `bitcoind_v29_0` | 2025 (CMake C++20, Taproot) | `true` | `107 -> 108` | `0a415387843605c9e4...` | `450c7aa94a11016a9d...` | 432.11 |
| 8 | `libbitcoinkernel` | 2026 (C++20 Consensus Kernel) | `true` | `0 -> 108` | `0a415387843605c9e4...` | `-` (full replay) | 55.83 |

Final tip hash across both `bitcoind_v29_0` and `libbitcoinkernel`: `0a415387843605c9e4112e5221aa1107c5253e5977e16c3b12dcd1b5fcc0a535`.

The deterministic snapshot of this multi-era chain (`107` seed blocks + Block `#108`) is cataloged in `fixtures/cross_version_legacy_chain/fixture.toml` (`id = "cross_version_legacy_chain"`) and passes across all 8 engines.

---

## 3. Direct On-Disk Datadir Handoff Probe (No `submitblock` Replay)

Note on directory layout: `bitcoind -regtest -datadir=<root>` writes `blocks/` and `chainstate/` under `<root>/regtest/`, whereas `pbk.load_chainman(dir, ChainType.REGTEST)` reads `<dir>/blocks` directly. The probe passes `<root>/regtest` to `pbk.load_chainman()`.

### 3.1 `bitcoind_v0_16_2` Source Datadir (Height `10`, Tip `570fc378...`)

| Target Engine | Direct Load Accepted | Pre -> Post Height | Duration (ms) | Outcome / Technical Explanation |
| :--- | :--- | :--- | ---: | :--- |
| `bitcoind_v0_16_3` | `true` | `10 -> 10` | 430.59 | Compatible LevelDB per-output `chainstate/` + `blocks/`; boots directly at tip `570fc378...` |
| `bitcoind_v29_0` | `true` | `10 -> 10` | 334.51 | Forward-compatible with v0.16.2 LevelDB per-output `chainstate/` (no `-reindex` needed) |
| `libbitcoinkernel` | `true` | `10 -> 10` | 60.96 | `pbk.load_chainman(<root>/regtest, ChainType.REGTEST)` loads tip `570fc378...` directly |

### 3.2 Contrast: Pre-v0.15 `bitcoind_v0_10_4` Source Datadir (Height `10`, Legacy Per-Txid Chainstate)

| Target Engine | Direct Load Accepted | Pre -> Post Height | Duration (ms) | Outcome / Technical Explanation |
| :--- | :--- | :--- | ---: | :--- |
| `bitcoind_v0_16_3` | `false` | `10 -> 0` | 386.43 | Does not reuse v0.10.4 per-txid `chainstate/`; resets active tip to regtest genesis `0f9188f1...` |
| `bitcoind_v29_0` | `false` | `10 -> 0` | 216.13 | Exits early (`code=1`): `Unsupported chainstate database format found. Please restart with -reindex-chainstate.` |
| `libbitcoinkernel` | `false` | `10 -> 0` | 34.82 | Fails immediately: `RuntimeError: Failed to create ChainstateManager` |

**Finding:** Direct on-disk `chainstate/` binary compatibility across major versions begins at the v0.15+ per-output UTXO schema (`v0.16.2` -> `v0.16.3` -> `v29.0` -> `libbitcoinkernel`), whereas pre-v0.15 LevelDB chainstates require block replay (`submitblock`) or `-reindex-chainstate`.

---

## 4. Track B: Legacy-Valid Block Invalidation Boundaries

### 4.1 BIP-66 Non-Strict BER Signature (Block `#752`, Long-Form `0x30 0x81 <len>`)

| Engine | Accepted | Height | Error Reason / Observation |
| :--- | :--- | :--- | :--- |
| `bitcoind_v0_9_3` | `true` | `751 -> 752` | OpenSSL 1.0.1j `d2i_ECDSA_SIG` accepts non-strict BER |
| `bitcoind_v0_10_4` | `false` | `751 -> 751` | `rejected \| InvalidChainFound` (BIP-66 active at `#751` via `IsSuperMajority(3, 750/1000)`) |
| `bitcoind_v0_16_2` | `true` | `751 -> 752` | Regtest parameter quirk: `v0.16.x` hardcoded `BIP66Height = 1251` on `regtest`, so `DERSIG` is inactive at `#752` |
| `bitcoind_v0_16_3` | `true` | `751 -> 752` | Same `v0.16.x` regtest `BIP66Height = 1251` threshold |
| `bitcoind_v29_0` | `false` | `751 -> 751` | `mandatory-script-verify-flag-failed (Non-canonical DER signature)` (`BIP66Height = 1`) |
| `libbitcoinkernel` | `false` | `751 -> 751` | `INVALID/CONSENSUS` (`BIP66Height = 1`) |

### 4.2 BIP-65 Premature CLTV Spend (Block `#1,352`, `nLockTime = 0 < 5000`)

| Engine | Accepted | Height | Error Reason |
| :--- | :--- | :--- | :--- |
| `bitcoind_v0_10_4` | `true` | `1351 -> 1352` | Pre-BIP-65 (`0xb1` evaluated as `OP_NOP2`) |
| `bitcoind_v0_16_2` | `false` | `1351 -> 1351` | `block-validation-failed \| InvalidChainFound` (`BIP65Height = 1351`) |
| `bitcoind_v0_16_3` | `false` | `1351 -> 1351` | `block-validation-failed \| InvalidChainFound` |
| `bitcoind_v29_0` | `false` | `1351 -> 1351` | `mandatory-script-verify-flag-failed (Locktime requirement not satisfied)` |
| `libbitcoinkernel` | `false` | `1351 -> 1351` | `INVALID/CONSENSUS` |

### 4.3 CVE-2018-17144 Duplicate-Input Block `#102` (50 BTC -> 99.9999 BTC)

| Engine | Accepted | Height | Error Reason |
| :--- | :--- | :--- | :--- |
| `bitcoind_v0_7_2` | `false` | `101 -> 101` | `rejected \| ERROR: ProcessBlock() : CheckBlock FAILED` |
| `bitcoind_v0_8_0` | `false` | `101 -> 101` | `rejected \| ERROR: ProcessBlock() : CheckBlock FAILED` |
| `bitcoind_v0_9_3` | `false` | `101 -> 101` | `rejected \| ERROR: ProcessBlock() : CheckBlock FAILED` |
| `bitcoind_v0_10_4` | `false` | `101 -> 101` | `bad-txns-inputs-duplicate \| ERROR: ProcessNewBlock : CheckBlock FAILED` |
| `bitcoind_v0_16_2` | `true` | `101 -> 102` | Regression: skipped `CheckTransaction()` duplicate-input check during `ConnectBlock()` |
| `bitcoind_v0_16_3` | `false` | `101 -> 101` | `bad-txns-inputs-duplicate \| AcceptBlock FAILED (Transaction check failed ...)` |
| `bitcoind_v29_0` | `false` | `101 -> 101` | `bad-txns-inputs-duplicate \| AcceptBlock FAILED (bad-txns-inputs-duplicate, ...)` |
| `libbitcoinkernel` | `false` | `101 -> 101` | `INVALID/CONSENSUS` |

---

## 5. Reproducible Commands (Fish Shell)

```fish
# Run the full Track A + Datadir Handoff + Track B experiment CLI
uv run python tools/cross_version_chain_experiment.py --report .work_datadir/chain_rep.json

# Run pytest verification (historical + kernel)
uv run pytest tests/test_cross_version_chain.py

# Run kernel-only checks (launches zero bitcoind subprocesses)
uv run pytest -m "not historical" tests/test_mainnet_viability.py tests/test_cross_version_chain.py
```
