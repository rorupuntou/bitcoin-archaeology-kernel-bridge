"""Tests for cross-version local regtest continuity, on-disk datadir handoff, and boundaries."""

from __future__ import annotations

from typing import Any

import pytest

from engines.base import EngineStatus, ExecutionRequest, dsha256, internal_hash_to_display
from engines.kernel_engine import KernelEngine
from tools.cross_version_chain_experiment import (
    CHRONOLOGICAL_ENGINES,
    _build_track_b_payloads,
    _evaluate_boundary_engine,
    _validate_report_path,
    build_full_track_a_snapshot,
    build_legacy_seed_chain,
    run_datadir_handoff_probe,
    run_track_a_continuity,
)


@pytest.mark.kernel
def test_cross_version_report_path_rejects_tmp_and_dev_shm() -> None:
    with pytest.raises(ValueError, match="Forbidden temporary path"):
        _validate_report_path("/tmp/chain_rep.json")
    with pytest.raises(ValueError, match="Forbidden temporary path"):
        _validate_report_path("/dev/shm/chain_rep.json")
    ok = _validate_report_path(".work_datadir/chain_rep.json")
    assert ok.name == "chain_rep.json"


@pytest.mark.kernel
def test_cross_version_legacy_snapshot_kernel(work_datadir: Any) -> None:
    seed_blocks, target_block = build_full_track_a_snapshot()
    expected_tip = internal_hash_to_display(dsha256(target_block[:80]))

    with work_datadir("cvc_snapshot", "libbitcoinkernel") as work_dir:
        res = KernelEngine().run(
            ExecutionRequest(
                fixture_id="cvc_snapshot",
                mode="block_chainstate",
                network="regtest",
                payload_bytes=target_block,
                work_dir=work_dir,
                timeout_sec=30,
                chainstate_context={"seed_blocks": list(seed_blocks)},
            )
        )

    assert res.status == EngineStatus.PASS, res.reason
    assert res.metadata["post_height"] == 108
    assert res.metadata["post_tip"] == expected_tip


@pytest.mark.kernel
def test_cross_version_nversion2_rejected_by_kernel_regtest(work_datadir: Any) -> None:
    nver2_blocks = list(build_legacy_seed_chain(3, block_version=2)["blocks"])
    with work_datadir("cvc_nver2", "libbitcoinkernel") as work_dir:
        res = KernelEngine().run(
            ExecutionRequest(
                fixture_id="cvc_nver2",
                mode="block_chainstate",
                network="regtest",
                payload_bytes=nver2_blocks[-1],
                work_dir=work_dir,
                timeout_sec=30,
                chainstate_context={"seed_blocks": nver2_blocks[:-1]},
            )
        )

    assert res.status == EngineStatus.INFRA_ERROR
    assert "KERNEL_EXCEPTION" in res.reason


@pytest.mark.kernel
def test_track_b_boundaries_kernel(work_datadir: Any) -> None:
    payloads = _build_track_b_payloads()
    for scenario in (
        "bip66_non_strict_ber",
        "bip65_premature_cltv",
        "cve_2018_17144_duplicate_inputs",
    ):
        seed_blocks, target_block, seed_height = payloads[scenario]
        with work_datadir(f"track_b_{scenario}", "libbitcoinkernel") as work_dir:
            rec = _evaluate_boundary_engine(
                scenario=scenario,
                engine_name="libbitcoinkernel",
                era="2026 (C++20 Consensus Kernel)",
                seed_blocks=seed_blocks,
                target_block=target_block,
                seed_height=seed_height,
                work_dir=work_dir,
            )
        assert rec["accepted"] is False
        assert rec["post_height"] == seed_height
        assert "CONSENSUS" in rec["error_reason"]


@pytest.mark.historical
def test_track_a_successive_continuity_all_8_engines(work_datadir: Any) -> None:
    with work_datadir("track_a_continuity", "all_8_engines") as work_dir:
        summary = run_track_a_continuity(work_dir)

    records = summary["records"]
    assert [r["engine"] for r in records] == [e for e, _ in CHRONOLOGICAL_ENGINES]
    assert summary["final_chain_height"] == 108
    assert summary["nversion2_compatibility_probe"]["bitcoind_v0_7_2"]["status"] == "pass"
    assert summary["nversion2_compatibility_probe"]["bitcoind_v29_0"]["status"] == "infra_error"
    assert "bad-version" in summary["nversion2_compatibility_probe"]["bitcoind_v29_0"]["reason"]

    for rec in records:
        assert rec["accepted"] is True, f"{rec['engine']} failed: {rec['error_reason']}"
        assert rec["post_height"] == 108 if rec["engine"] == "libbitcoinkernel" else True
        assert rec["tip_hash"]

    assert records[-1]["tip_hash"] == summary["final_tip_hash"]
    assert records[-2]["tip_hash"] == summary["final_tip_hash"]


@pytest.mark.historical
def test_direct_on_disk_datadir_handoff_probe(work_datadir: Any) -> None:
    with work_datadir("datadir_handoff", "probe") as work_dir:
        report = run_datadir_handoff_probe(work_dir)

    v162_rows = {r["engine"]: r for r in report["v0_16_2_handoffs"]}
    for target in ("bitcoind_v0_16_3", "bitcoind_v29_0", "libbitcoinkernel"):
        assert v162_rows[target]["accepted"] is True, (
            f"v0.16.2 -> {target} failed: {v162_rows[target]['error_reason']}"
        )
        assert v162_rows[target]["post_height"] == 10
        assert v162_rows[target]["tip_hash"] == report["v0_16_2_source"]["tip_hash"]

    v104_rows = {r["engine"]: r for r in report["v0_10_4_handoffs"]}
    assert v104_rows["bitcoind_v29_0"]["accepted"] is False
    assert "Unsupported chainstate database format" in v104_rows["bitcoind_v29_0"]["error_reason"]
    assert v104_rows["libbitcoinkernel"]["accepted"] is False
    assert "Failed to create ChainstateManager" in v104_rows["libbitcoinkernel"]["error_reason"]


@pytest.mark.historical
def test_track_b_boundary_bip66_strict_der(work_datadir: Any) -> None:
    seed_blocks, target_block, seed_height = _build_track_b_payloads()["bip66_non_strict_ber"]
    expectations = (
        ("bitcoind_v0_9_3", True),
        ("bitcoind_v0_10_4", False),
        ("bitcoind_v0_16_2", True),  # v0.16.x regtest sets BIP66Height = 1251
        ("bitcoind_v0_16_3", True),  # v0.16.x regtest sets BIP66Height = 1251
        ("bitcoind_v29_0", False),
    )
    for eng, expected in expectations:
        with work_datadir("track_b_bip66", eng) as work_dir:
            rec = _evaluate_boundary_engine(
                scenario="bip66_non_strict_ber",
                engine_name=eng,
                era="",
                seed_blocks=seed_blocks,
                target_block=target_block,
                seed_height=seed_height,
                work_dir=work_dir,
            )
        assert rec["accepted"] is expected, f"{eng}: {rec}"


@pytest.mark.historical
def test_track_b_boundary_bip65_cltv(work_datadir: Any) -> None:
    seed_blocks, target_block, seed_height = _build_track_b_payloads()["bip65_premature_cltv"]
    expectations = (
        ("bitcoind_v0_10_4", True),
        ("bitcoind_v0_16_2", False),
        ("bitcoind_v0_16_3", False),
        ("bitcoind_v29_0", False),
    )
    for eng, expected in expectations:
        with work_datadir("track_b_bip65", eng) as work_dir:
            rec = _evaluate_boundary_engine(
                scenario="bip65_premature_cltv",
                engine_name=eng,
                era="",
                seed_blocks=seed_blocks,
                target_block=target_block,
                seed_height=seed_height,
                work_dir=work_dir,
            )
        assert rec["accepted"] is expected, f"{eng}: {rec}"


@pytest.mark.historical
def test_track_b_boundary_cve_2018_17144(work_datadir: Any) -> None:
    seed_blocks, target_block, seed_height = _build_track_b_payloads()[
        "cve_2018_17144_duplicate_inputs"
    ]
    expectations = (
        ("bitcoind_v0_10_4", False),
        ("bitcoind_v0_16_2", True),
        ("bitcoind_v0_16_3", False),
        ("bitcoind_v29_0", False),
    )
    for eng, expected in expectations:
        with work_datadir("track_b_17144", eng) as work_dir:
            rec = _evaluate_boundary_engine(
                scenario="cve_2018_17144_duplicate_inputs",
                engine_name=eng,
                era="",
                seed_blocks=seed_blocks,
                target_block=target_block,
                seed_height=seed_height,
                work_dir=work_dir,
            )
        assert rec["accepted"] is expected, f"{eng}: {rec}"
