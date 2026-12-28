"""Tests for strict loader rules, endianness conversion, kernel flags, and subprocess isolation."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import sys
import textwrap
from typing import Any

import pytest

from engines.base import (
    EngineStatus,
    ExecutionRequest,
    display_hash_to_internal,
    internal_hash_to_display,
)
from engines.historical_engine import HistoricalEngine
from engines.kernel_engine import KernelEngine
from fixtures.loader import (
    FixtureIntegrityError,
    FixturePathError,
    FixtureSchemaError,
    discover_fixture_manifests,
    load_fixture,
    validate_workspace_relative_path,
)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _write_manifest(base: Path, content: str) -> Path:
    path = base / "fixture.toml"
    path.write_text(textwrap.dedent(content).lstrip(), encoding="utf-8")
    return path


def _write_mock_executable(path: Path, body: str) -> Path:
    script = f"#!{sys.executable}\n" + textwrap.dedent(body).lstrip()
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def test_all_catalog_fixtures_pass_raw_sha256_integrity() -> None:
    manifests = discover_fixture_manifests(WORKSPACE_ROOT / "fixtures")
    assert len(manifests) >= 3
    loaded = [load_fixture(m, workspace_root=WORKSPACE_ROOT) for m in manifests]
    ids = {f.id for f in loaded}
    assert {
        "bip50_block_225430_bdb_locks",
        "cve_2018_17144_block_102_v0_16_2",
        "zombie_coinbase_script_flags",
    }.issubset(ids)


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.hex",
        "fixtures/../../etc/passwd",
        "/etc/passwd",
        "/tmp/evil.hex",
        "fixtures//tmp/evil.hex",
        "/dev/shm/evil.hex",
        "~/secret.hex",
        "",
    ],
)
def test_loader_rejects_unsafe_paths(bad_path: str, work_datadir: Any) -> None:
    with work_datadir("loader", "bad_path") as root:
        with pytest.raises(FixturePathError):
            validate_workspace_relative_path(bad_path, workspace_root=root)


def test_loader_rejects_escaping_symlink(work_datadir: Any) -> None:
    with work_datadir("loader", "symlink_escape") as root:
        escape = root / "escape.hex"
        escape.symlink_to("/etc/hostname")
        with pytest.raises(FixturePathError):
            validate_workspace_relative_path("escape.hex", workspace_root=root)


def test_loader_rejects_bad_payload_and_utxo_seed_paths(work_datadir: Any) -> None:
    with work_datadir("loader", "manifest_paths") as root:
        m_payload = _write_manifest(
            root,
            """
            schema_version = 1
            id = "bad_payload_path"
            title = "Bad payload path"
            mode = "script"
            network = "mainnet"

            [payload]
            kind = "file_hex"
            path = "../outside.hex"
            sha256 = "0000000000000000000000000000000000000000000000000000000000000000"

            [script_context]
            input_index = 0
            amount_sats = 1
            script_pubkey_hex = "51"

            [[expectations]]
            engine = "libbitcoinkernel"
            expected = "pass"
            """,
        )
        with pytest.raises(FixturePathError):
            load_fixture(m_payload, workspace_root=root)

        m_seed = _write_manifest(
            root,
            """
            schema_version = 1
            id = "bad_seed_path"
            title = "Bad seed path"
            mode = "block_chainstate"
            network = "regtest"

            [payload]
            kind = "inline_hex"
            data = "00"
            sha256 = "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"

            [chainstate_context]
            height = 1
            utxo_seed = "/tmp/utxo_seed.toml"

            [[expectations]]
            engine = "libbitcoinkernel"
            expected = "pass"
            """,
        )
        with pytest.raises(FixturePathError):
            load_fixture(m_seed, workspace_root=root)


def test_loader_enforces_strict_mode_separation(work_datadir: Any) -> None:
    with work_datadir("loader", "mode_sep") as root:
        dummy_sha = hashlib.sha256(b"\x00").hexdigest()

        m_hybrid_script = _write_manifest(
            root,
            f"""
            schema_version = 1
            id = "hybrid_script"
            title = "Hybrid script"
            mode = "script"
            network = "mainnet"

            [payload]
            kind = "inline_hex"
            data = "00"
            sha256 = "{dummy_sha}"

            [script_context]
            input_index = 0
            amount_sats = 1
            script_pubkey_hex = "51"

            [chainstate_context]
            height = 1

            [[expectations]]
            engine = "libbitcoinkernel"
            expected = "pass"
            """,
        )
        with pytest.raises(FixtureSchemaError):
            load_fixture(m_hybrid_script, workspace_root=root)

        m_hybrid_block = _write_manifest(
            root,
            f"""
            schema_version = 1
            id = "hybrid_block"
            title = "Hybrid block"
            mode = "block_chainstate"
            network = "regtest"

            [payload]
            kind = "inline_hex"
            data = "00"
            sha256 = "{dummy_sha}"

            [chainstate_context]
            height = 1

            [script_context]
            input_index = 0
            amount_sats = 1
            script_pubkey_hex = "51"

            [[expectations]]
            engine = "libbitcoinkernel"
            expected = "pass"
            """,
        )
        with pytest.raises(FixtureSchemaError):
            load_fixture(m_hybrid_block, workspace_root=root)


def test_loader_rejects_sha256_mismatch(work_datadir: Any) -> None:
    with work_datadir("loader", "sha_mismatch") as root:
        bad_sha = "0" * 64
        m_inline = _write_manifest(
            root,
            f"""
            schema_version = 1
            id = "bad_sha_inline"
            title = "Bad inline sha"
            mode = "script"
            network = "mainnet"

            [payload]
            kind = "inline_hex"
            data = "deadbeef"
            sha256 = "{bad_sha}"

            [script_context]
            input_index = 0
            amount_sats = 1
            script_pubkey_hex = "51"

            [[expectations]]
            engine = "libbitcoinkernel"
            expected = "pass"
            """,
        )
        with pytest.raises(FixtureIntegrityError):
            load_fixture(m_inline, workspace_root=root)

        hex_file = root / "payload.hex"
        hex_file.write_text("deadbeef\n", encoding="utf-8")
        m_file = _write_manifest(
            root,
            f"""
            schema_version = 1
            id = "bad_sha_file"
            title = "Bad file sha"
            mode = "script"
            network = "mainnet"

            [payload]
            kind = "file_hex"
            path = "payload.hex"
            sha256 = "{bad_sha}"

            [script_context]
            input_index = 0
            amount_sats = 1
            script_pubkey_hex = "51"

            [[expectations]]
            engine = "libbitcoinkernel"
            expected = "pass"
            """,
        )
        with pytest.raises(FixtureIntegrityError):
            load_fixture(m_file, workspace_root=root)

        m_gen = _write_manifest(
            root,
            f"""
            schema_version = 1
            id = "bad_sha_gen"
            title = "Bad generator sha"
            mode = "block_chainstate"
            network = "regtest"

            [payload]
            kind = "generator"
            generator = "fixtures.generators.block102:build_exploit_block_102"
            seed = 102
            sha256 = "{bad_sha}"

            [chainstate_context]
            height = 102

            [[expectations]]
            engine = "libbitcoinkernel"
            expected = "fail"
            """,
        )
        with pytest.raises(FixtureIntegrityError):
            load_fixture(m_gen, workspace_root=root)


def test_parent_hash_endianness_conversion() -> None:
    display = "000000000000015aab28064a4c521d6a5325f6e6b05024c38c7f3305948d53a1"
    internal = display_hash_to_internal(display)
    assert internal.hex().startswith("a1538d94")
    assert internal.hex().endswith("00000000")
    assert internal_hash_to_display(internal) == display


def test_kernel_engine_unknown_flag_returns_infra_error(work_datadir: Any) -> None:
    engine = KernelEngine()
    with work_datadir("kernel", "unknown_flag") as work_dir:
        req = ExecutionRequest(
            fixture_id="unknown_flag",
            mode="script",
            network="mainnet",
            payload_bytes=b"\x00",
            work_dir=work_dir,
            timeout_sec=5,
            flags=("DEFINITELY_NOT_A_FLAG",),
            script_context={
                "input_index": 0,
                "amount_sats": 100,
                "script_pubkey_hex": "51",
            },
        )
        result = engine.run(req)
    assert result.status == EngineStatus.INFRA_ERROR
    assert "UNKNOWN_SCRIPT_FLAG" in result.reason
    assert result.exit_code is None
    assert "chainman_load_ms" in result.metadata
    assert "validation_ms" in result.metadata


def test_historical_engine_rejects_daemon_flag(work_datadir: Any) -> None:
    engine = HistoricalEngine(name="bitcoind_v0_16_3")
    with work_datadir("hist", "daemon_arg") as work_dir:
        req = ExecutionRequest(
            fixture_id="daemon_arg",
            mode="block_chainstate",
            network="regtest",
            payload_bytes=b"\x00" * 80,
            work_dir=work_dir,
            timeout_sec=5,
            engine_args=("-daemon",),
        )
        result = engine.run(req)
    assert result.status == EngineStatus.INFRA_ERROR
    assert "FORBIDDEN_ARG" in result.reason
    assert "script" not in engine.supported_modes


def _pid_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # Check zombie state on Linux /proc/<pid>/stat
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.is_file():
        content = stat_path.read_text(encoding="utf-8", errors="replace")
        parts = content.rsplit(")", 1)
        if len(parts) == 2 and parts[1].lstrip().startswith("Z"):
            return False
    return True


def test_historical_engine_timeout_kills_process_group_and_cleans_datadir(
    work_datadir: Any,
) -> None:
    pids: list[int] = []
    with work_datadir("isolation", "mock_timeout") as mock_dir:
        pid_file = mock_dir / "pids.txt"
        mock_bin = _write_mock_executable(
            mock_dir / "mock_hang.py",
            f"""
            import os, subprocess, sys, time
            if "-?" in sys.argv or "-version" in sys.argv:
                print("MockBitcoind v0.0.0")
                sys.exit(0)
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            with open({str(pid_file)!r}, "w", encoding="utf-8") as f:
                f.write(f"{{os.getpid()}}\\n{{child.pid}}\\n")
            time.sleep(60)
            """,
        )
        engine = HistoricalEngine(name="mock_hang", binary_path=mock_bin)
        with work_datadir("isolation", "timeout_run") as run_dir:
            run_dir_ref = run_dir
            req = ExecutionRequest(
                fixture_id="timeout_test",
                mode="block_chainstate",
                network="regtest",
                payload_bytes=b"\x00" * 80,
                work_dir=run_dir,
                timeout_sec=2,
            )
            result = engine.run(req)

        assert result.status == EngineStatus.TIMEOUT
        assert not run_dir_ref.exists()
        assert pid_file.is_file()
        pids = [int(line.strip()) for line in pid_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(pids) == 2
        for pid in pids:
            assert not _pid_is_alive(pid), f"Process {pid} leaked after TIMEOUT!"


def test_historical_engine_crash_reports_infra_error_and_cleans_datadir(
    work_datadir: Any,
) -> None:
    with work_datadir("isolation", "mock_crash") as mock_dir:
        mock_bin = _write_mock_executable(
            mock_dir / "mock_crash.py",
            """
            import sys
            if "-?" in sys.argv or "-version" in sys.argv:
                print("MockBitcoind v0.0.0")
                sys.exit(0)
            sys.stderr.write("simulated crash\\n")
            sys.exit(42)
            """,
        )
        engine = HistoricalEngine(name="mock_crash", binary_path=mock_bin)
        with work_datadir("isolation", "crash_run") as run_dir:
            run_dir_ref = run_dir
            req = ExecutionRequest(
                fixture_id="crash_test",
                mode="block_chainstate",
                network="regtest",
                payload_bytes=b"\x00" * 80,
                work_dir=run_dir,
                timeout_sec=5,
            )
            result = engine.run(req)

        assert result.status == EngineStatus.INFRA_ERROR
        assert result.exit_code == 42
        assert "simulated crash" in result.raw_output
        assert not run_dir_ref.exists()
