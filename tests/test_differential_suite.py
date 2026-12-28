"""Parametrized differential consensus runner driven by fixtures/*/fixture.toml."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from engines.base import EngineStatus, ExecutionRequest
from engines.historical_engine import HistoricalEngine
from fixtures.loader import (
    FixtureExpectation,
    LoadedFixture,
    discover_fixture_manifests,
    load_fixture,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _collect_cases() -> list[Any]:
    cases: list[Any] = []
    for manifest_path in discover_fixture_manifests(WORKSPACE_ROOT / "fixtures"):
        fixture = load_fixture(manifest_path, workspace_root=WORKSPACE_ROOT)
        for expectation in fixture.expectations:
            flags_label = ",".join(expectation.flags) if expectation.flags else "default"
            test_id = f"{fixture.id}[{expectation.engine}:{flags_label}]"
            marker = (
                pytest.mark.kernel
                if expectation.engine == "libbitcoinkernel"
                else pytest.mark.historical
            )
            cases.append(pytest.param(fixture, expectation, id=test_id, marks=marker))
    return cases


DIFFERENTIAL_CASES = _collect_cases()


@pytest.mark.parametrize("fixture,expectation", DIFFERENTIAL_CASES)
def test_differential_consensus_fixture(
    fixture: LoadedFixture,
    expectation: FixtureExpectation,
    get_engine: Any,
    work_datadir: Any,
    differential_records: list[dict[str, Any]],
) -> None:
    engine = get_engine(expectation.engine)

    if fixture.mode not in engine.supported_modes:
        pytest.skip(
            f"Engine {engine.name!r} does not support mode {fixture.mode!r} "
            f"(supported={sorted(engine.supported_modes)})"
        )

    if isinstance(engine, HistoricalEngine):
        available = engine.check_available(fixture.network)
    else:
        available = engine.check_available()

    if not available:
        pytest.fail(
            f"INFRA_ERROR: engine {engine.name!r} is not available for network={fixture.network!r}"
        )

    extra_args = fixture.engine_args_by_engine.get(expectation.engine, ())
    flags_label = ",".join(expectation.flags) if expectation.flags else "default"

    with work_datadir(fixture.id, f"{expectation.engine}_{flags_label}") as work_dir:
        request = ExecutionRequest(
            fixture_id=fixture.id,
            mode=fixture.mode,
            network=fixture.network,
            payload_bytes=fixture.payload_bytes,
            work_dir=work_dir,
            timeout_sec=fixture.timeout_sec,
            flags=expectation.flags,
            script_context=fixture.script_context,
            chainstate_context=fixture.chainstate_context,
            engine_args=extra_args,
        )
        result = engine.run(request)

    differential_records.append(
        {
            "fixture_id": fixture.id,
            "mode": fixture.mode,
            "network": fixture.network,
            "payload_sha256": fixture.payload_sha256,
            "engine": result.engine_name,
            "engine_version": result.metadata.get("engine_version", "unknown"),
            "binary_path": result.metadata.get("binary_path"),
            "flags": flags_label,
            "expected": expectation.expected,
            "obtained": result.status.value,
            "duration_ms": result.duration_ms,
            "chainman_load_ms": result.metadata.get("chainman_load_ms"),
            "validation_ms": result.metadata.get("validation_ms"),
            "startup_ms": result.metadata.get("startup_ms"),
            "seed_load_ms": result.metadata.get("seed_load_ms"),
            "bdb_compaction_ms": result.metadata.get("bdb_compaction_ms"),
            "reason": result.reason,
        }
    )

    if result.status in (EngineStatus.TIMEOUT, EngineStatus.INFRA_ERROR):
        pytest.fail(
            f"INFRASTRUCTURE FAILURE [{result.status.value}] for "
            f"{fixture.id}/{engine.name}: {result.reason}\n{result.raw_output}"
        )

    if result.status.value != expectation.expected:
        pytest.fail(
            f"CONSENSUS DIVERGENCE for {fixture.id}/{engine.name} (flags={flags_label}): "
            f"expected={expectation.expected}, obtained={result.status.value}, "
            f"reason={result.reason!r}, metadata={result.metadata}"
        )

    if expectation.error_match:
        assert expectation.error_match in result.reason, (
            f"Error mismatch for {fixture.id}/{engine.name}: "
            f"expected substring {expectation.error_match!r} in reason {result.reason!r}"
        )
