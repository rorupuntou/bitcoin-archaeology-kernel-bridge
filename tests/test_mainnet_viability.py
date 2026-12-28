"""Deterministic tests evaluating strict mainnet mode viability across engines."""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import subprocess
import time
from typing import Any

import pbk
import pytest

from engines.base import EngineStatus, ExecutionRequest
from engines.historical_engine import (
    HISTORICAL_REGISTRY,
    MAINNET_GENESIS_HASH,
    HistoricalEngine,
    _allocate_local_port,
    _close_pipes,
    _RPCClient,
    _terminate_process_group,
)
from engines.kernel_engine import KernelEngine

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

# Canonical Satoshi Mainnet Block #1 (Jan 9, 2009, 215 bytes)
MAINNET_BLOCK1_HASH = (
    "00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048"
)
MAINNET_BLOCK1_HEX = (
    "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000"
    "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649"
    "ffff001d01e3629901010000000100000000000000000000000000000000000000000000"
    "00000000000000000000ffffffff0704ffff001d0104ffffffff0100f2052a0100000043"
    "410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da75"
    "89379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000"
)

# Canonical Satoshi Mainnet Block #2 (Jan 9, 2009, 215 bytes)
MAINNET_BLOCK2_HASH = (
    "000000006a625f06636b8bb6ac7b960a8d03705d1ace08b1a19da3fdcc99ddbd"
)
MAINNET_BLOCK2_HEX = (
    "010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000"
    "d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649"
    "ffff001d08d2bd6101010000000100000000000000000000000000000000000000000000"
    "00000000000000000000ffffffff0704ffff001d010bffffffff0100f2052a0100000043"
    "41047211a824f55b505228e4c3d5194c1fcfaa15a456abdf37f9b9d97a4040afc073dee6"
    "c89064984f03385237d92167c13e236446b417ab79a0fcae412ae3316b77ac00000000"
)

# Zombie coinbase non-strict BER spend (Mainnet script-mode test vector)
ZOMBIE_BER_TX_HEX = (
    "0100000001ebc18e3ca2d6e33a1ccd46ddde8c64224b2b07042b8c6f3e79e7a2c9649eff"
    "00000000004948304502210038ea59740da72eec2490a0b32fa6004139524fefba7e78c5"
    "d0aed40a5c07f39b02205b1adea529c3cc5cdbb900a8515d778b8e982d63b13386d95596"
    "2a93f70cd27101ffffffff0200f9029500000000434104f36c67039006ec4ed2c885d7ab"
    "0763feb5deb9633cf63841474712e4cf0459356750185fc9d962d0f4a1e08e1a84f0c9a9"
    "f826ad067675403c19d752530492dcac00f90295000000004341048b48e109f432a49052"
    "2f8d0e9e833443809f65b8aa2558b94c1c15eb0fd3e24f32d58a088a2b0e5e694d05e7b9"
    "81e5c9750827646eb81debc816c3c667eea5fdac00000000"
)
ZOMBIE_P2PK_SPK_HEX = (
    "41048b48e109f432a490522f8d0e9e833443809f65b8aa2558b94c1c15eb0fd3e24f"
    "32d58a088a2b0e5e694d05e7b981e5c9750827646eb81debc816c3c667eea5fdac"
)


def _dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _hash160(data: bytes) -> bytes:
    h = hashlib.new("ripemd160")
    h.update(hashlib.sha256(data).digest())
    return h.digest()


def _build_regtest_difficulty_block() -> bytes:
    """Build a syntactically valid regtest-PoW (0x207fffff) block failing mainnet PoW."""
    coinbase = (
        struct.pack("<I", 2)
        + b"\x01"
        + b"\x00" * 32
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x05\x51\x4d\x41\x49\x4e"
        + struct.pack("<I", 0xFFFFFFFF)
        + b"\x01"
        + struct.pack("<Q", 50_0000_0000)
        + b"\x01\x51"
        + struct.pack("<I", 0)
    )
    merkle = _dsha256(coinbase)
    prev_hash_le = bytes.fromhex(MAINNET_GENESIS_HASH)[::-1]
    bits = 0x207FFFFF
    exp = bits >> 24
    mant = bits & 0x007FFFFF
    target = mant << (8 * (exp - 3))
    nonce = 0
    while True:
        header = (
            struct.pack("<I", 4)
            + prev_hash_le
            + merkle
            + struct.pack("<III", 1231469665, bits, nonce)
        )
        if int.from_bytes(_dsha256(header), "little") <= target:
            return header + b"\x01" + coinbase
        nonce += 1


@pytest.mark.kernel
def test_mainnet_canonical_satoshi_blocks_1_and_2_kernel(work_datadir: Any) -> None:
    engine = KernelEngine()
    assert engine.check_available()
    b1 = bytes.fromhex(MAINNET_BLOCK1_HEX)
    b2 = bytes.fromhex(MAINNET_BLOCK2_HEX)

    with work_datadir("mainnet_satoshi_1_2", "libbitcoinkernel") as work_dir:
        res = engine.run(
            ExecutionRequest(
                fixture_id="mainnet_satoshi_1_2",
                mode="block_chainstate",
                network="mainnet",
                payload_bytes=b2,
                work_dir=work_dir,
                timeout_sec=30,
                chainstate_context={"seed_blocks": [b1], "parent_hash": MAINNET_BLOCK1_HASH},
            )
        )

    assert res.status == EngineStatus.PASS, res.reason
    assert res.metadata["post_height"] == 2
    assert res.metadata["post_tip"] == MAINNET_BLOCK2_HASH


@pytest.mark.historical
@pytest.mark.parametrize(
    "engine_name",
    [
        "bitcoind_v0_7_2",
        "bitcoind_v0_8_0",
        "bitcoind_v0_16_2",
        "bitcoind_v0_16_3",
        "bitcoind_v29_0",
    ],
)
def test_mainnet_canonical_satoshi_blocks_1_and_2_historical(
    engine_name: str, work_datadir: Any
) -> None:
    engine = HistoricalEngine(engine_name, repo_root=WORKSPACE_ROOT)
    assert engine.check_available("mainnet"), f"{engine_name} mainnet binary missing"
    b1 = bytes.fromhex(MAINNET_BLOCK1_HEX)
    b2 = bytes.fromhex(MAINNET_BLOCK2_HEX)

    with work_datadir("mainnet_satoshi_1_2", engine_name) as work_dir:
        res = engine.run(
            ExecutionRequest(
                fixture_id="mainnet_satoshi_1_2",
                mode="block_chainstate",
                network="mainnet",
                payload_bytes=b2,
                work_dir=work_dir,
                timeout_sec=45,
                chainstate_context={"seed_blocks": [b1], "parent_hash": MAINNET_BLOCK1_HASH},
            )
        )

    assert res.status == EngineStatus.PASS, f"{engine_name}: {res.reason}\n{res.raw_output}"
    assert res.metadata["block_hash"] == MAINNET_BLOCK2_HASH


@pytest.mark.historical
def test_mainnet_v29_offline_reports_initialblockdownload_true(work_datadir: Any) -> None:
    engine = HistoricalEngine("bitcoind_v29_0", repo_root=WORKSPACE_ROOT)
    binary = engine._resolve_binary("mainnet")
    assert binary is not None

    with work_datadir("mainnet_ibd_probe", "bitcoind_v29_0") as work_dir:
        rpc_port = _allocate_local_port()
        cmd = engine._build_command(
            binary=binary,
            network="mainnet",
            work_dir=work_dir,
            rpc_user="ibd_user",
            rpc_pass="ibd_pass",
            rpc_port=rpc_port,
            engine_args=(),
            spec=HISTORICAL_REGISTRY["bitcoind_v29_0"],
            supported_flags=engine._supported_cli_flags(binary),
        )
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        rpc = _RPCClient(rpc_port, "ibd_user", "ibd_pass")
        try:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                assert proc.poll() is None, f"bitcoind_v29_0 exited early: {proc.returncode}"
                try:
                    if rpc.call("getblockhash", [0], 1.0) == MAINNET_GENESIS_HASH:
                        break
                except Exception:
                    time.sleep(0.05)
            else:
                pytest.fail("Timed out waiting for bitcoind_v29_0 mainnet RPC")

            assert rpc.call("submitblock", [MAINNET_BLOCK1_HEX], 5.0) is None
            assert rpc.call("submitblock", [MAINNET_BLOCK2_HEX], 5.0) is None
            info = rpc.call("getblockchaininfo", [], 5.0)

            assert info["chain"] == "main"
            assert info["blocks"] == 2
            assert info["bestblockhash"] == MAINNET_BLOCK2_HASH
            assert info["bits"] == "1d00ffff"
            assert info["initialblockdownload"] is True
            assert info["verificationprogress"] < 1e-6

            rpc.call("stop", [], 5.0)
            proc.wait(timeout=10)
        finally:
            _terminate_process_group(proc)
            _close_pipes(proc)


@pytest.mark.kernel
def test_mainnet_rejects_regtest_pow_block_kernel(work_datadir: Any) -> None:
    engine = KernelEngine()
    reg_blk = _build_regtest_difficulty_block()

    with work_datadir("mainnet_regtest_pow", "libbitcoinkernel") as work_dir:
        res = engine.run(
            ExecutionRequest(
                fixture_id="mainnet_regtest_pow",
                mode="block_chainstate",
                network="mainnet",
                payload_bytes=reg_blk,
                work_dir=work_dir,
                timeout_sec=30,
            )
        )

    assert res.status == EngineStatus.FAIL
    assert "INVALID_HEADER" in res.reason


@pytest.mark.historical
@pytest.mark.parametrize(
    "engine_name,expected_substrings",
    [
        ("bitcoind_v0_7_2", ("rejected", "CheckBlock FAILED")),
        ("bitcoind_v0_8_0", ("rejected", "CheckBlock FAILED")),
        ("bitcoind_v0_16_2", ("high-hash",)),
        ("bitcoind_v0_16_3", ("high-hash",)),
        ("bitcoind_v29_0", ("high-hash",)),
    ],
)
def test_mainnet_rejects_regtest_pow_block_historical(
    engine_name: str, expected_substrings: tuple[str, ...], work_datadir: Any
) -> None:
    engine = HistoricalEngine(engine_name, repo_root=WORKSPACE_ROOT)
    assert engine.check_available("mainnet")
    reg_blk = _build_regtest_difficulty_block()

    with work_datadir("mainnet_regtest_pow", engine_name) as work_dir:
        res = engine.run(
            ExecutionRequest(
                fixture_id="mainnet_regtest_pow",
                mode="block_chainstate",
                network="mainnet",
                payload_bytes=reg_blk,
                work_dir=work_dir,
                timeout_sec=30,
            )
        )

    assert res.status == EngineStatus.FAIL
    assert all(sub in res.reason for sub in expected_substrings), (
        f"{engine_name}: expected {expected_substrings} in {res.reason!r}"
    )


@pytest.mark.kernel
def test_mainnet_orphan_and_stateless_block_check(work_datadir: Any) -> None:
    orphan_path = WORKSPACE_ROOT / "fixtures" / "block281.hex"
    orphan_bytes = bytes.fromhex(orphan_path.read_text(encoding="utf-8").strip())
    b1_bytes = bytes.fromhex(MAINNET_BLOCK1_HEX)

    cp = pbk.ChainParameters(pbk.ChainType.MAINNET).consensus_params
    st_valid = pbk.Block(b1_bytes).check(cp, pbk.BlockCheckFlags.ALL)
    assert st_valid.validation_mode == pbk.ValidationMode.VALID

    mutated = bytearray(b1_bytes)
    mutated[-10] ^= 0xFF
    st_mutated = pbk.Block(bytes(mutated)).check(cp, pbk.BlockCheckFlags.ALL)
    assert st_mutated.validation_mode == pbk.ValidationMode.INVALID
    assert st_mutated.block_validation_result == pbk.BlockValidationResult.MUTATED

    engine = KernelEngine()
    with work_datadir("mainnet_orphan_281", "libbitcoinkernel") as work_dir:
        res = engine.run(
            ExecutionRequest(
                fixture_id="mainnet_orphan_281",
                mode="block_chainstate",
                network="mainnet",
                payload_bytes=orphan_bytes,
                work_dir=work_dir,
                timeout_sec=30,
                chainstate_context={"seed_blocks": [b1_bytes]},
            )
        )
    assert res.status == EngineStatus.FAIL
    assert res.metadata["post_height"] == 1


@pytest.mark.kernel
def test_mainnet_script_mode_execution(work_datadir: Any) -> None:
    engine = KernelEngine()

    # 1. Non-strict BER zombie spend: passes NONE/P2SH, fails DERSIG/ALL
    for flags, expected in (
        (("NONE",), EngineStatus.PASS),
        (("P2SH",), EngineStatus.PASS),
        (("P2SH", "DERSIG"), EngineStatus.FAIL),
        (("ALL",), EngineStatus.FAIL),
    ):
        with work_datadir("mainnet_script_ber", "_".join(flags)) as work_dir:
            res = engine.run(
                ExecutionRequest(
                    fixture_id="mainnet_script_ber",
                    mode="script",
                    network="mainnet",
                    payload_bytes=bytes.fromhex(ZOMBIE_BER_TX_HEX),
                    work_dir=work_dir,
                    timeout_sec=10,
                    flags=flags,
                    script_context={
                        "input_index": 0,
                        "amount_sats": 50_0000_0000,
                        "script_pubkey_hex": ZOMBIE_P2PK_SPK_HEX,
                    },
                )
            )
        assert res.status == expected, f"BER {flags}: {res.reason}"

    # 2. CVE-2010-5141 (OP_1 OP_RETURN): fails even under NONE
    cve_tx = (
        bytes.fromhex("0100000001")
        + b"\xaa" * 32
        + bytes.fromhex("0000000002516affffffff01")
        + struct.pack("<Q", 49_0000_0000)
        + bytes.fromhex("015100000000")
    )
    for flags in (("NONE",), ("ALL",)):
        with work_datadir("mainnet_script_5141", "_".join(flags)) as work_dir:
            res = engine.run(
                ExecutionRequest(
                    fixture_id="mainnet_script_5141",
                    mode="script",
                    network="mainnet",
                    payload_bytes=cve_tx,
                    work_dir=work_dir,
                    timeout_sec=10,
                    flags=flags,
                    script_context={
                        "input_index": 0,
                        "amount_sats": 50_0000_0000,
                        "script_pubkey_hex": ZOMBIE_P2PK_SPK_HEX,
                    },
                )
            )
        assert res.status == EngineStatus.FAIL
        assert "SCRIPT_VERIFY_FAILED" in res.reason

    # 3. BIP-65 CLTV script mode: premature nLockTime=0 passes P2SH, fails P2SH|CLTV; nLockTime=5000 passes
    cltv_redeem = b"\x02\x88\x13\xb1\x75\x51"
    cltv_spk_hex = (b"\xa9\x14" + _hash160(cltv_redeem) + b"\x87").hex()
    ssig = bytes([len(cltv_redeem)]) + cltv_redeem

    def _cltv_tx(nlocktime: int) -> bytes:
        return (
            struct.pack("<I", 1)
            + b"\x01"
            + b"\x11" * 32
            + struct.pack("<I", 0)
            + bytes([len(ssig)])
            + ssig
            + struct.pack("<I", 0xFFFFFFFE)
            + b"\x01"
            + struct.pack("<Q", 49_9999_0000)
            + bytes([len(bytes.fromhex(cltv_spk_hex))])
            + bytes.fromhex(cltv_spk_hex)
            + struct.pack("<I", nlocktime)
        )

    for nlocktime, flags, expected in (
        (0, ("P2SH",), EngineStatus.PASS),
        (0, ("P2SH", "CHECKLOCKTIMEVERIFY"), EngineStatus.FAIL),
        (5000, ("P2SH", "CHECKLOCKTIMEVERIFY"), EngineStatus.PASS),
    ):
        with work_datadir("mainnet_script_cltv", f"{nlocktime}_{'_'.join(flags)}") as work_dir:
            res = engine.run(
                ExecutionRequest(
                    fixture_id="mainnet_script_cltv",
                    mode="script",
                    network="mainnet",
                    payload_bytes=_cltv_tx(nlocktime),
                    work_dir=work_dir,
                    timeout_sec=10,
                    flags=flags,
                    script_context={
                        "input_index": 0,
                        "amount_sats": 50_0000_0000,
                        "script_pubkey_hex": cltv_spk_hex,
                    },
                )
            )
        assert res.status == expected, f"CLTV {nlocktime}/{flags}: {res.reason}"
