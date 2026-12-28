"""Shared fixtures, isolated .work_datadir lifecycle, and timing summary reporting."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
import re
import shutil
from typing import Any

import pytest

from engines.base import ConsensusEngine
from engines.historical_engine import HistoricalEngine
from engines.kernel_engine import KernelEngine

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
WORK_DATADIR_ROOT = WORKSPACE_ROOT / ".work_datadir"

_DIFFERENTIAL_RECORDS: list[dict[str, Any]] = []


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", value).strip("_")


@pytest.fixture(scope="session", autouse=True)
def _cleanup_work_datadir_root() -> Iterator[None]:
    """Ensure .work_datadir/ is removed if empty when the session ends."""
    yield
    if WORK_DATADIR_ROOT.is_dir():
        try:
            WORK_DATADIR_ROOT.rmdir()
        except OSError:
            pass


@pytest.fixture
def work_datadir() -> Callable[[str, str], Any]:
    """Factory creating and unconditionally tearing down .work_datadir/<fixture_id>_<engine>/."""

    @contextmanager
    def _allocate(fixture_id: str, engine_name: str) -> Iterator[Path]:
        target = WORK_DATADIR_ROOT / f"{_slug(fixture_id)}_{_slug(engine_name)}"
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        target.mkdir(parents=True, exist_ok=True)
        try:
            yield target
        finally:
            shutil.rmtree(target, ignore_errors=True)

    return _allocate


@pytest.fixture(scope="session")
def get_engine() -> Callable[[str], ConsensusEngine]:
    """Return a ConsensusEngine adapter instance for the given manifest engine name."""
    cache: dict[str, ConsensusEngine] = {}

    def _lookup(engine_name: str) -> ConsensusEngine:
        if engine_name not in cache:
            if engine_name == "libbitcoinkernel":
                cache[engine_name] = KernelEngine()
            else:
                cache[engine_name] = HistoricalEngine(name=engine_name, repo_root=WORKSPACE_ROOT)
        return cache[engine_name]

    return _lookup


@pytest.fixture(scope="session")
def differential_records() -> list[dict[str, Any]]:
    return _DIFFERENTIAL_RECORDS


def pytest_sessionstart(session: pytest.Session) -> None:  # noqa: ARG001
    _DIFFERENTIAL_RECORDS.clear()


def pytest_terminal_summary(terminalreporter: Any, exitstatus: int, config: pytest.Config) -> None:  # noqa: ARG001
    if not _DIFFERENTIAL_RECORDS:
        return

    terminalreporter.section("Differential Consensus Matrix Summary")
    header = (
        f"{'FIXTURE':<34} {'ENGINE':<18} {'FLAGS':<14} "
        f"{'EXP':<5} {'GOT':<11} {'TOTAL_MS':>9} {'LOAD_MS':>8} {'VAL_MS':>8}  REASON"
    )
    terminalreporter.write_line(header)
    terminalreporter.write_line("-" * len(header))
    for rec in _DIFFERENTIAL_RECORDS:
        load_ms = rec["chainman_load_ms"]
        val_ms = rec["validation_ms"]
        load_str = f"{load_ms:8.2f}" if load_ms is not None else f"{'-':>8}"
        val_str = f"{val_ms:8.2f}" if val_ms is not None else f"{'-':>8}"
        reason = rec["reason"].replace("\n", " ")
        if len(reason) > 64:
            reason = reason[:61] + "..."
        terminalreporter.write_line(
            f"{rec['fixture_id']:<34} {rec['engine']:<18} {rec['flags']:<14} "
            f"{rec['expected']:<5} {rec['obtained']:<11} {rec['duration_ms']:>9.2f} "
            f"{load_str} {val_str}  {reason}"
        )
