# Strict `mainnet` Mode Viability Evaluation

## 1. Executive Summary

Strict offline `mainnet` mode (`-listen=0 -dnsseed=0` plus `-connect=0` / `-noconnect`, zero P2P synchronization) is **viable for single-block genesis-anchored validation, stateless header/Merkle checks, and `script`-mode verification**, and succeeds identically across all six evaluated consensus engines (`bitcoind_v0_7_2`, `bitcoind_v0_8_0`, `bitcoind_v0_16_2`, `bitcoind_v0_16_3`, `bitcoind_v29_0`, and `libbitcoinkernel`).

However, strict `mainnet` mode **cannot execute the multi-block stateful consensus labs** (`BIP-50`, `CVE-2018-17144`, `BIP-66`, `BIP-65`, and `CVE-2010-5139`) in an isolated offline workspace without downloading the full live `mainnet` chain. Five hard consensus and chain-parameter constraints block local `mainnet` multi-block synthesis: real difficulty (`0x1d00ffff`), hardcoded checkpoints up to height `#295,000`, high soft-fork activation heights (`#227,931`–`#709,632`), `nMinimumChainWork` keeping offline nodes in `initialblockdownload: true`, and the historical absence of orphaned split blocks from canonical `blk*.dat`.

## 2. Empirical `mainnet` Baseline (`mainnet_differential_auditor.py` & `tests/test_mainnet_viability.py`)

Source evidence inspected from `mainnet_differential_auditor.py`, `mainnet_differential_audit_report.json`, and live isolated `work_datadir` probes across all six engines:

| Engine | Era / Backend | Cold Start (ms) | Canonical `#1` & `#2` (`mainnet`) | Orphan `#281` | Corrupted Merkle | Regtest PoW (`0x207fffff`) on `mainnet` |
| :--- | :--- | ---: | :--- | :--- | :--- | :--- |
| `bitcoind_v0_7_2` | 2012 (BDB 4.8) | 323.00 | `pass` (tip `#2`, `0.95` / `0.61` ms) | `tip=2` (`None`) | `fail` (`rejected`) | `fail` (`rejected \| ERROR: ProcessBlock() : CheckBlock FAILED`) |
| `bitcoind_v0_8_0` | 2013 (LevelDB) | 302.47 | `pass` (tip `#2`, `0.76` / `0.42` ms) | `tip=2` (`None`) | `fail` (`rejected`) | `fail` (`rejected \| ERROR: ProcessBlock() : CheckBlock FAILED`) |
| `bitcoind_v0_16_2` | 2018 (SegWit) | 101.58 | `pass` (tip `#2`, `1.01` / `0.94` ms) | `prev-blk-not-found` | `fail` (`duplicate`) | `fail` (`high-hash \| AcceptBlock FAILED (proof of work failed)`) |
| `bitcoind_v0_16_3` | 2018 (Patched) | 101.44 | `pass` (tip `#2`, `0.90` / `0.80` ms) | `prev-blk-not-found` | `fail` (`duplicate`) | `fail` (`high-hash \| AcceptBlock FAILED (proof of work failed)`) |
| `bitcoind_v29_0` | 2025 (CMake C++20) | 202.29 | `pass` (tip `#2`, `0.84` / `0.59` ms) | `prev-blk-not-found` | `fail` (`bad-txnmrklroot`) | `fail` (`high-hash \| AcceptBlock FAILED (high-hash, proof of work failed)`) |
| `libbitcoinkernel` | 2026 (C++20 ABI) | 21.72 | `pass` (tip `#2`, `1.02` / `0.12` ms) | `ProcessBlockHeaderException` (`-1`) | `INVALID/MUTATED` | `fail` (`INVALID/INVALID_HEADER`) |

Total peak temporary disk footprint across all six simultaneous offline `mainnet` nodes at height `#2` was **105.38 MiB** (`mainnet_differential_audit_report.json`).

### 2.1 `bitcoind_v29_0` Offline `mainnet` IBD State Probe

Querying `getblockchaininfo` on an isolated offline `bitcoind_v29_0` `mainnet` node with canonical genesis + Satoshi Blocks `#1` and `#2` returns:

- `chain`: `"main"`
- `blocks`: `2`, `headers`: `2`
- `bestblockhash`: `"000000006a625f06636b8bb6ac7b960a8d03705d1ace08b1a19da3fdcc99ddbd"`
- `bits`: `"1d00ffff"`, `difficulty`: `1`
- `verificationprogress`: `2.102101166425915e-09`
- `initialblockdownload`: `true`
- `chainwork`: `"0000000000000000000000000000000000000000000000000000000300030003"`

Even with valid canonical blocks connected, the node remains permanently in `initialblockdownload: true` because accumulated `chainwork` is orders of magnitude below `nMinimumChainWork`.

## 3. Capabilities Supported in Strict `mainnet` Mode

1. **Canonical Satoshi Block Replay (`block_chainstate`, `network = "mainnet"`):**
   - Any canonical prefix of real `mainnet` blocks (`blk*.dat` from genesis `000000000019d668...`) can be replayed via `submitblock` or `ChainstateManager.process_block` without P2P networking.
2. **Negative Header / PoW / Merkle / Orphan Validation (`mainnet`):**
   - Blocks mined at `regtest` difficulty (`0x207fffff`) are deterministically rejected (`high-hash` / `CheckBlock FAILED` / `INVALID_HEADER`).
   - Disconnected blocks (e.g., `fixtures/block281.hex`) and mutated Merkle trees (`INVALID/MUTATED` / `bad-txnmrklroot`) are deterministically rejected.
3. **Stateless `Block.check()` (`ChainType.MAINNET`):**
   - `pbk.Block.check(ChainParameters(ChainType.MAINNET).consensus_params, BlockCheckFlags.ALL)` validates block structure, Merkle root, output value bounds (`CVE-2010-5139`), and duplicate inputs (`CVE-2018-17144`) in `< 0.1 ms` without a `chainstate` UTXO set, though `BlockCheckFlags.POW` still requires real `0x1d00ffff` (or lower) target compliance.
4. **Script-Mode Consensus Verification (`mode = "script"`, `network = "mainnet"`):**
   - `ScriptPubkey.verify()` does not depend on PoW, checkpoints, or chain height, so `mainnet` script-mode fixtures work directly:
     - `zombie_coinbase_script_flags`: non-strict BER passes under `NONE` / `P2SH` and fails (`SCRIPT_VERIFY_FAILED`) under `DERSIG` / `P2SH|DERSIG` / `ALL`.
     - `cve_2010_5141`: `scriptSig = OP_1 OP_RETURN` (`0x516a`) fails under `NONE` and `ALL`.
     - `bip65_cltv_script`: `<5000> OP_CHECKLOCKTIMEVERIFY OP_DROP OP_TRUE` with `nLockTime=0` passes `P2SH` (`OP_NOP2`) and fails `P2SH|CHECKLOCKTIMEVERIFY`; control `nLockTime=5000` passes `P2SH|CHECKLOCKTIMEVERIFY`.

## 4. Technical Blockers Preventing Multi-Block Consensus Labs in Strict `mainnet`

| Blocker | Concrete Parameters / Values | Affected Multi-Block Labs | Impact in Strict `mainnet` |
| :--- | :--- | :--- | :--- |
| **1. Real PoW Difficulty** | `nBits = 0x1d00ffff` (`~2^32` hashes/block minimum, scaling upward via retargets) | `BIP-50` (`159` blocks), `CVE-2018-17144` (`102`), `BIP-66` (`752`), `BIP-65` (`1,352`), `CVE-2010-5139` (`102`), `CVE-2010-5141` block (`102`) | Local CPU synthesis of `102`–`1,352` blocks at difficulty `>= 1` requires `~4.4e11` to `~5.8e12` hashes, making deterministic CI/pytest reproduction infeasible; `regtest` PoW (`0x207fffff`) fails immediately with `high-hash` / `INVALID_HEADER`. |
| **2. Hardcoded Checkpoints** | `Checkpoints::CheckBlock` in legacy nodes (`v0.7.2`–`v0.16.3`) up to `#295,000` (`#11111`, `#33333`, `#74000`, ..., `#225430`, ..., `#295000`) | Any synthetic chain reaching checkpoint heights (`BIP-50` `#225,430`, `BIP-66` `#363,725`, `BIP-65` `#388,381`) | Even if PoW were solved, any synthetic chain differing from canonical `mainnet` hashes at a checkpoint height is unconditionally rejected. |
| **3. High Soft-Fork Activation Heights** | `BIP-34 = 227,931`, `BIP-66 = 363,725`, `BIP-65 = 388,381`, `SegWit = 481,824`, `Taproot = 709,632` | `BIP-66` (`752` vs `363,725`), `BIP-65` (`1,352` vs `388,381`) | Reproducing `BIP-66` or `BIP-65` activation on `mainnet` requires hundreds of thousands of blocks (and gigabytes of UTXO state) before consensus rules activate, whereas `regtest` activates `BIP-66` at `#751` (`v0.10.4`) / `#1` (`v29.0`/`kernel`) and `BIP-65` at `#1,351` / `#1`. |
| **4. `nMinimumChainWork` / IBD** | `v29.0` offline `mainnet` at height `#2`: `initialblockdownload = true`, `verificationprogress = 2.10e-9` | All stateful `mainnet` `bitcoind` nodes without full chain | Nodes remain locked in IBD state unless supplied with hundreds of gigabytes of real `mainnet` headers/blocks exceeding `nMinimumChainWork`. |
| **5. Orphaned Split Blocks Absent from `blk*.dat`** | `BIP-50` original `v0.8`-mined `#225,430`; `CVE-2010-5139` overflow `#74,638` | `BIP-50`, `CVE-2010-5139` | The consensus-triggering blocks were orphaned during network resolution and are not present in canonical `blk*.dat` archives; `blk00047.dat` contains only the winning `v0.7`-branch `#225,430` (`00000000000001c1...`). |

## 5. Strict `mainnet` vs. Reproducible Local `regtest` Chaining

| Dimension | Strict `mainnet` Mode | Local `regtest` Mode (`bitcoind-*-regtest` / `ChainType.REGTEST`) |
| :--- | :--- | :--- |
| **Consensus Execution (`ConnectBlock`, BDB/LevelDB, `ScriptPubkey`)** | Identical C++ validation paths | Identical C++ validation paths (except difficulty & activation heights) |
| **PoW Target (`nBits`)** | `0x1d00ffff` (`~2^32` hashes/block) | `0x207fffff` (`~2` hashes/block) |
| **Pre-v0.9 Node Compatibility** | Native `-connect=0` | `bitcoind-v0_7_2-regtest` / `bitcoind-v0_8_0-regtest` anchor `-testnet` on regtest genesis `0f9188f1...` with unmodified BDB 4.8 & `ConnectBlock` |
| **Multi-Block Lab Determinism** | Blocked without full chain archive | 100% deterministic, offline, zero P2P, `< 10 MiB` temporary `.work_datadir/` |
| **Appropriate Scope** | Canonical Satoshi `#1`/`#2`, negative PoW/Merkle/orphan checks, `script` mode | Full stateful multi-block differential labs (`BIP-50`, `CVE-2018-17144`, `BIP-66`, `BIP-65`, `CVE-2010-5139`, `CVE-2010-5141`) & cross-version chains |

## 6. Reproducible Verification Commands (Fish Shell)

```fish
# Fast kernel-only mainnet checks (no bitcoind subprocesses)
uv run pytest -m kernel tests/test_mainnet_viability.py

# Full mainnet viability suite (historical + kernel)
uv run pytest tests/test_mainnet_viability.py

# Standalone 6-engine mainnet differential auditor (clean report after inspection)
uv run python mainnet_differential_auditor.py --report .work_datadir/mainnet_rep.json
```
