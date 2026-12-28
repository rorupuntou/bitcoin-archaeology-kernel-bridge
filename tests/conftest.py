"""Shared fixtures, isolated .work_datadir lifecycle, and --diff-report exporting."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
import json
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
FORBIDDEN_REPORT_ROOTS: tuple[Path, ...] = (Path("/tmp"), Path("/dev/shm"))

DIFF_REPORT_REQUIRED_KEYS: tuple[str, ...] = (
    "fixture_id",
    "mode",
    "network",
    "payload_sha256",
    "engine",
    "engine_version",
    "binary_path",
    "flags",
    "expected",
    "obtained",
    "duration_ms",
    "chainman_load_ms",
    "validation_ms",
    "startup_ms",
    "seed_load_ms",
    "bdb_compaction_ms",
    "reason",
)

_DIFFERENTIAL_RECORDS: list[dict[str, Any]] = []


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", value).strip("_")


def _is_under_forbidden_root(path: Path) -> Path | None:
    for root in FORBIDDEN_REPORT_ROOTS:
        if path == root or root in path.parents:
            return root
    return None


def validate_diff_report_target(raw_value: str) -> str:
    """Validate --diff-report target, rejecting /tmp/ and /dev/shm/ fail-fast."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        raise pytest.UsageError("--diff-report must be a non-empty path")

    text = raw_value.strip()
    for root in FORBIDDEN_REPORT_ROOTS:
        root_str = str(root)
        if (
            text == root_str
            or text.rstrip("/") == root_str
            or text.startswith(f"{root_str}/")
            or f"{root_str}/" in text
        ):
            raise pytest.UsageError(
                f"--diff-report path cannot reference forbidden temporary root {root_str}/: {raw_value!r}"
            )

    candidate = Path(text)
    for check_path in (candidate, candidate.resolve()):
        forbidden = _is_under_forbidden_root(check_path)
        if forbidden is not None:
            raise pytest.UsageError(
                f"--diff-report path resolves under forbidden temporary root {forbidden}/: "
                f"{raw_value!r} -> {check_path}"
            )

    return text


def resolve_diff_report_paths(raw_value: str) -> tuple[Path, Path]:
    """Resolve --diff-report argument into (json_path, markdown_path)."""
    validated = validate_diff_report_target(raw_value)
    target = Path(validated)
    lowered = validated.lower()

    if lowered.endswith(".json"):
        json_path = target
        md_path = target.with_suffix(".md")
    elif lowered.endswith(".md"):
        md_path = target
        json_path = target.with_suffix(".json")
    elif validated.endswith("/") or (target.exists() and target.is_dir()):
        json_path = target / "diff_report.json"
        md_path = target / "diff_report.md"
    else:
        json_path = Path(f"{target}.json")
        md_path = Path(f"{target}.md")

    for out_path in (json_path, md_path):
        for check_path in (out_path, out_path.resolve()):
            forbidden = _is_under_forbidden_root(check_path)
            if forbidden is not None:
                raise pytest.UsageError(
                    f"--diff-report output resolves under forbidden root {forbidden}/: {out_path}"
                )

    return json_path, md_path


def normalize_diff_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Ensure every differential report record carries the complete schema."""
    normalized: dict[str, Any] = {
        "fixture_id": str(rec.get("fixture_id", "")),
        "mode": str(rec.get("mode", "")),
        "network": str(rec.get("network", "")),
        "payload_sha256": str(rec.get("payload_sha256", "")),
        "engine": str(rec.get("engine", "")),
        "engine_version": str(rec.get("engine_version", "unknown")),
        "binary_path": rec.get("binary_path"),
        "flags": str(rec.get("flags", "default")),
        "expected": str(rec.get("expected", "")),
        "obtained": str(rec.get("obtained", "")),
        "duration_ms": float(rec.get("duration_ms", 0.0)),
        "chainman_load_ms": rec.get("chainman_load_ms"),
        "validation_ms": rec.get("validation_ms"),
        "startup_ms": rec.get("startup_ms"),
        "seed_load_ms": rec.get("seed_load_ms"),
        "bdb_compaction_ms": rec.get("bdb_compaction_ms"),
        "reason": str(rec.get("reason", "")),
    }
    return normalized


def build_diff_report_payload(records: list[dict[str, Any]]) -> dict[str, Any]:
    normalized = [normalize_diff_record(r) for r in records]
    matched = sum(1 for r in normalized if r["expected"] == r["obtained"])
    mismatched = len(normalized) - matched
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total": len(normalized),
            "matched": matched,
            "mismatched": mismatched,
            "engines": sorted({r["engine"] for r in normalized}),
            "fixtures": sorted({r["fixture_id"] for r in normalized}),
        },
        "records": normalized,
    }


def _md_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value).replace("\n", " ").replace("|", "\\|")


def render_diff_report_markdown(records: list[dict[str, Any]]) -> str:
    payload = build_diff_report_payload(records)
    summary = payload["summary"]
    norm_records = payload["records"]

    lines: list[str] = [
        "# Differential Consensus Report",
        "",
        "## Summary",
        "",
        f"- **Generated (UTC):** `{payload['generated_at']}`",
        f"- **Total cases:** {summary['total']}",
        f"- **Matched expectations:** {summary['matched']}",
        f"- **Mismatched / infra failures:** {summary['mismatched']}",
        f"- **Engines:** {', '.join(summary['engines']) if summary['engines'] else 'none'}",
        "",
        "## Results",
        "",
        "| fixture_id | payload_sha256 | engine | engine_version | flags | expected | obtained | duration_ms | chainman_load_ms | validation_ms | reason |",
        "| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | ---: | --- |",
    ]

    for rec in norm_records:
        lines.append(
            "| "
            + " | ".join(
                [
                    _md_cell(rec["fixture_id"]),
                    f"`{_md_cell(rec['payload_sha256'])}`",
                    _md_cell(rec["engine"]),
                    _md_cell(rec["engine_version"]),
                    _md_cell(rec["flags"]),
                    _md_cell(rec["expected"]),
                    _md_cell(rec["obtained"]),
                    _md_cell(rec["duration_ms"]),
                    _md_cell(rec["chainman_load_ms"]),
                    _md_cell(rec["validation_ms"]),
                    _md_cell(rec["reason"]),
                ]
            )
            + " |"
        )

    if not norm_records:
        lines.append("")
        lines.append("_No differential consensus cases were executed._")

    lines.append("")
    return "\n".join(lines)


def write_diff_report(raw_target: str, records: list[dict[str, Any]]) -> tuple[Path, Path]:
    """Write structured JSON and Markdown differential reports to disk."""
    json_path, md_path = resolve_diff_report_paths(raw_target)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)

    payload = build_diff_report_payload(records)
    markdown = render_diff_report_markdown(records)

    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(markdown, encoding="utf-8")
    return json_path, md_path


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--diff-report",
        action="store",
        default=None,
        help=(
            "Write structured JSON and Markdown differential reports to the given "
            "path prefix, .json/.md file, or directory (never under /tmp/ or /dev/shm/)."
        ),
    )


def pytest_configure(config: pytest.Config) -> None:
    raw_target = config.getoption("--diff-report")
    if raw_target is not None:
        validate_diff_report_target(raw_target)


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
    if _DIFFERENTIAL_RECORDS:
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
            reason = str(rec["reason"]).replace("\n", " ")
            if len(reason) > 64:
                reason = reason[:61] + "..."
            terminalreporter.write_line(
                f"{rec['fixture_id']:<34} {rec['engine']:<18} {rec['flags']:<14} "
                f"{rec['expected']:<5} {rec['obtained']:<11} {rec['duration_ms']:>9.2f} "
                f"{load_str} {val_str}  {reason}"
            )

    raw_target = config.getoption("--diff-report")
    if raw_target is not None:
        json_path, md_path = write_diff_report(raw_target, _DIFFERENTIAL_RECORDS)
        terminalreporter.section("Differential Report Files")
        terminalreporter.write_line(f"JSON:     {json_path}")
        terminalreporter.write_line(f"Markdown: {md_path}")
