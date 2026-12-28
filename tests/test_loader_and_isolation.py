"""Tests for strict loader rules, endianness conversion, kernel flags, and subprocess isolation."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import textwrap
from typing import Any

import pytest

from engines.base import (
    EngineStatus,
    ExecutionRequest,
    display_hash_to_internal,
    dsha256,
    internal_hash_to_display,
)
from engines.historical_engine import REGTEST_GENESIS_HASH, HistoricalEngine
from engines.kernel_engine import KernelEngine
from fixtures.loader import (
    FixtureIntegrityError,
    FixturePathError,
    FixtureSchemaError,
    discover_fixture_manifests,
    load_fixture,
    validate_workspace_relative_path,
)
from tests.conftest import (
    DIFF_REPORT_REQUIRED_KEYS,
    resolve_diff_report_paths,
    validate_diff_report_target,
    write_diff_report,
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


def _build_dummy_block(height_seed: int) -> bytes:
    header = height_seed.to_bytes(4, "little") + b"\x00" * 76
    return header + b"\x00"


def test_loader_utxo_seed_bdb_compaction_and_nested_discovery(work_datadir: Any) -> None:
    with work_datadir("loader", "bdb_compaction_nested") as root:
        (root / "fixtures" / "generators").mkdir(parents=True)
        seed_block = _build_dummy_block(1)
        seed_blocks_sha = hashlib.sha256(seed_block).hexdigest()
        seed_tip = internal_hash_to_display(dsha256(seed_block[:80]))

        target_block = _build_dummy_block(2)
        target_sha = hashlib.sha256(target_block).hexdigest()

        nested_dir = root / "fixtures" / "bip50" / "compacted_9000"
        nested_dir.mkdir(parents=True)
        top_dir = root / "fixtures" / "simple"
        top_dir.mkdir(parents=True)

        # 1. Valid bdb_compaction = "db_dump_load" and nested discovery
        seed_compact = nested_dir / "utxo_seed.toml"
        seed_compact.write_text(
            textwrap.dedent(
                f"""
                kind = "inline_hex_blocks"
                blocks = ["{seed_block.hex()}"]
                expected_height = 1
                blocks_sha256 = "{seed_blocks_sha}"
                expected_tip_hash = "{seed_tip}"
                bdb_compaction = "db_dump_load"
                """
            ).lstrip(),
            encoding="utf-8",
        )
        m_nested = _write_manifest(
            nested_dir,
            f"""
            schema_version = 1
            id = "nested_compacted"
            title = "Nested compacted"
            mode = "block_chainstate"
            network = "regtest"

            [payload]
            kind = "inline_hex"
            data = "{target_block.hex()}"
            sha256 = "{target_sha}"

            [chainstate_context]
            height = 2
            parent_hash = "{seed_tip}"
            utxo_seed = "fixtures/bip50/compacted_9000/utxo_seed.toml"

            [[expectations]]
            engine = "bitcoind_v0_7_2"
            expected = "pass"
            """,
        )

        # 2. Default omitted bdb_compaction -> "none"
        seed_default = top_dir / "utxo_seed.toml"
        seed_default.write_text(
            textwrap.dedent(
                f"""
                kind = "inline_hex_blocks"
                blocks = ["{seed_block.hex()}"]
                expected_height = 1
                blocks_sha256 = "{seed_blocks_sha}"
                expected_tip_hash = "{seed_tip}"
                """
            ).lstrip(),
            encoding="utf-8",
        )
        m_top = _write_manifest(
            top_dir,
            f"""
            schema_version = 1
            id = "top_default"
            title = "Top default"
            mode = "block_chainstate"
            network = "regtest"

            [payload]
            kind = "inline_hex"
            data = "{target_block.hex()}"
            sha256 = "{target_sha}"

            [chainstate_context]
            height = 2
            parent_hash = "{seed_tip}"
            utxo_seed = "fixtures/simple/utxo_seed.toml"

            [[expectations]]
            engine = "bitcoind_v0_7_2"
            expected = "pass"
            """,
        )

        discovered = discover_fixture_manifests(root / "fixtures")
        assert discovered == sorted([m_nested, m_top])

        loaded_nested = load_fixture(m_nested, workspace_root=root)
        assert loaded_nested.chainstate_context is not None
        assert loaded_nested.chainstate_context["bdb_compaction"] == "db_dump_load"

        loaded_top = load_fixture(m_top, workspace_root=root)
        assert loaded_top.chainstate_context is not None
        assert loaded_top.chainstate_context["bdb_compaction"] == "none"

        # 3. Invalid bdb_compaction string and non-string type -> FixtureSchemaError
        for bad_line in ('bdb_compaction = "vacuum"', "bdb_compaction = 123", "bdb_compaction = true"):
            seed_default.write_text(
                textwrap.dedent(
                    f"""
                    kind = "inline_hex_blocks"
                    blocks = ["{seed_block.hex()}"]
                    expected_height = 1
                    blocks_sha256 = "{seed_blocks_sha}"
                    expected_tip_hash = "{seed_tip}"
                    {bad_line}
                    """
                ).lstrip(),
                encoding="utf-8",
            )
            with pytest.raises(FixtureSchemaError):
                load_fixture(m_top, workspace_root=root)


def _write_mock_rpc_bitcoind(
    path: Path,
    *,
    help_text: str,
    argv_log_path: Path,
    blkindex_subdir: str | None = None,
) -> Path:
    return _write_mock_executable(
        path,
        f"""
        import hashlib
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import json
        from pathlib import Path
        import sys
        import threading

        if "-?" in sys.argv or "-version" in sys.argv:
            print({help_text!r})
            sys.exit(0)

        with open({str(argv_log_path)!r}, "a", encoding="utf-8") as f:
            f.write(json.dumps(sys.argv[1:]) + "\\n")

        datadir = None
        rpcport = None
        for arg in sys.argv[1:]:
            if arg.startswith("-datadir="):
                datadir = Path(arg.split("=", 1)[1])
            elif arg.startswith("-rpcport="):
                rpcport = int(arg.split("=", 1)[1])

        state_file = datadir / "mock_chain.json"
        if state_file.is_file():
            state = json.loads(state_file.read_text(encoding="utf-8"))
        else:
            state = {{"hashes": [{REGTEST_GENESIS_HASH!r}]}}
            state_file.write_text(json.dumps(state), encoding="utf-8")

        should_stop = threading.Event()

        def block_hash_from_hex(raw_hex: str) -> str:
            raw = bytes.fromhex(raw_hex)[:80]
            digest = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
            return digest[::-1].hex()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req.get("method")
                params = req.get("params") or []
                result = None
                if method == "getblockhash":
                    idx = int(params[0])
                    result = state["hashes"][idx]
                elif method == "getblockcount":
                    result = len(state["hashes"]) - 1
                elif method == "submitblock":
                    bhash = block_hash_from_hex(params[0])
                    state["hashes"].append(bhash)
                    state_file.write_text(json.dumps(state), encoding="utf-8")
                    subdir = {blkindex_subdir!r}
                    if subdir is not None:
                        db_dir = datadir / subdir
                        db_dir.mkdir(parents=True, exist_ok=True)
                        blkindex_file = db_dir / "blkindex.dat"
                        if not blkindex_file.exists():
                            blkindex_file.write_text("RAW_BDB_INDEX", encoding="utf-8")
                            journal_dir = db_dir / "database"
                            journal_dir.mkdir(exist_ok=True)
                            (journal_dir / "log.0000000001").write_text("log", encoding="utf-8")
                    result = None
                elif method == "stop":
                    result = "Bitcoin server stopping"
                    should_stop.set()
                body = json.dumps({{"result": result, "error": None, "id": req.get("id")}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", rpcport), Handler)
        server.timeout = 0.05
        while not should_stop.is_set():
            server.handle_request()
        server.server_close()
        """,
    )


@pytest.mark.parametrize(
    ("case_slug", "engine_name", "help_text", "expected_present", "expected_absent"),
    [
        (
            "v29_help",
            "bitcoind_v29_0",
            "Bitcoin Core version v29.0.0\nOptions:\n  -listen\n  -noconnect\n  -dnsseed\n  -datadir=<dir>\n",
            ("-regtest", "-listen=0", "-noconnect", "-dnsseed=0"),
            ("-upnp=0", "-natpmp=0", "-connect=0"),
        ),
        (
            "v29_minimal_mock",
            "bitcoind_v29_0",
            "MockBitcoind v0.0.0",
            ("-regtest", "-listen=0", "-noconnect", "-dnsseed=0", "-natpmp=0"),
            ("-upnp=0", "-connect=0"),
        ),
        (
            "v0163_help",
            "bitcoind_v0_16_3",
            "Bitcoin Core version v0.16.3\nOptions:\n  -listen\n  -noconnect\n  -upnp\n  -natpmp\n  -datadir=<dir>\n",
            ("-regtest", "-listen=0", "-noconnect", "-upnp=0", "-natpmp=0"),
            ("-connect=0", "-testnet"),
        ),
        (
            "v072_help",
            "bitcoind_v0_7_2",
            "bitcoind version v0.7.2\nOptions:\n  -listen\n  -connect\n  -upnp\n  -datadir=<dir>\n",
            ("-testnet", "-listen=0", "-connect=0", "-upnp=0"),
            ("-regtest", "-noconnect", "-natpmp=0"),
        ),
    ],
)
def test_historical_engine_version_aware_isolation_flags(
    work_datadir: Any,
    case_slug: str,
    engine_name: str,
    help_text: str,
    expected_present: tuple[str, ...],
    expected_absent: tuple[str, ...],
) -> None:
    with work_datadir("isolation", f"flags_{case_slug}") as mock_dir:
        argv_log = mock_dir / "argv.jsonl"
        mock_bin = _write_mock_rpc_bitcoind(
            mock_dir / f"mock_{case_slug}.py",
            help_text=help_text,
            argv_log_path=argv_log,
        )
        engine = HistoricalEngine(name=engine_name, binary_path=mock_bin)
        with work_datadir("isolation", f"run_{case_slug}") as run_dir:
            req = ExecutionRequest(
                fixture_id=f"flags_{engine_name}",
                mode="block_chainstate",
                network="regtest",
                payload_bytes=_build_dummy_block(99),
                work_dir=run_dir,
                timeout_sec=10,
            )
            result = engine.run(req)

        assert result.status == EngineStatus.PASS, result.reason
        assert result.metadata["engine_version"] == help_text.strip().splitlines()[0]
        recorded_argv = json.loads(argv_log.read_text(encoding="utf-8").splitlines()[0])
        for flag in expected_present:
            assert flag in recorded_argv, f"{flag} missing from {recorded_argv}"
        for flag in expected_absent:
            assert flag not in recorded_argv, f"{flag} unexpectedly present in {recorded_argv}"


def test_historical_engine_bdb_compaction_and_kernel_unsupported(
    work_datadir: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seed_block = _build_dummy_block(1)
    target_block = _build_dummy_block(2)

    # 1. KernelEngine rejects bdb_compaction = "db_dump_load" cleanly.
    kernel = KernelEngine()
    with work_datadir("kernel", "bdb_unsupported") as k_dir:
        k_req = ExecutionRequest(
            fixture_id="bdb_unsupported",
            mode="block_chainstate",
            network="regtest",
            payload_bytes=target_block,
            work_dir=k_dir,
            timeout_sec=10,
            chainstate_context={
                "seed_blocks": [seed_block],
                "bdb_compaction": "db_dump_load",
            },
        )
        k_res = kernel.run(k_req)
    assert k_res.status == EngineStatus.INFRA_ERROR
    assert "BDB_COMPACTION_UNSUPPORTED" in k_res.reason

    # 2. HistoricalEngine executes mock db_dump/db_load, restarts on fresh port, preserves engine_args.
    with work_datadir("isolation", "mock_bdb_compaction") as mock_dir:
        db_bin_dir = mock_dir / "db48_bin"
        db_bin_dir.mkdir()
        db_log = mock_dir / "db_ops.log"

        _write_mock_executable(
            db_bin_dir / "db_dump",
            f"""
            from pathlib import Path
            import sys
            assert sys.argv[1] == "-f", sys.argv
            dump_path = Path(sys.argv[2])
            src_path = Path(sys.argv[3])
            assert src_path.is_file(), f"missing {{src_path}}"
            dump_path.write_text("DUMPED:" + src_path.read_text(encoding="utf-8"), encoding="utf-8")
            with open({str(db_log)!r}, "a", encoding="utf-8") as f:
                f.write(f"db_dump:{{src_path.name}}\\n")
            """,
        )
        _write_mock_executable(
            db_bin_dir / "db_load",
            f"""
            from pathlib import Path
            import sys
            assert sys.argv[1] == "-f", sys.argv
            dump_path = Path(sys.argv[2])
            out_path = Path(sys.argv[3])
            assert dump_path.is_file(), f"missing {{dump_path}}"
            out_path.write_text("COMPACTED:" + dump_path.read_text(encoding="utf-8"), encoding="utf-8")
            with open({str(db_log)!r}, "a", encoding="utf-8") as f:
                f.write(f"db_load:{{out_path.name}}\\n")
            """,
        )
        monkeypatch.setenv("DB48_BIN_DIR", str(db_bin_dir))

        argv_log = mock_dir / "argv.jsonl"
        mock_bin = _write_mock_rpc_bitcoind(
            mock_dir / "mock_v072.py",
            help_text="bitcoind version v0.7.2\nOptions:\n  -listen\n  -connect\n  -upnp\n  -datadir=<dir>\n",
            argv_log_path=argv_log,
            blkindex_subdir="testnet3",
        )
        engine = HistoricalEngine(name="bitcoind_v0_7_2", binary_path=mock_bin)

        with work_datadir("isolation", "bdb_run") as run_dir:
            req = ExecutionRequest(
                fixture_id="bdb_compact_mock",
                mode="block_chainstate",
                network="regtest",
                payload_bytes=target_block,
                work_dir=run_dir,
                timeout_sec=15,
                chainstate_context={
                    "seed_blocks": [seed_block],
                    "bdb_compaction": "db_dump_load",
                },
                engine_args=("-txindex=1",),
            )
            result = engine.run(req)
            compacted_text = (run_dir / "testnet3" / "blkindex.dat").read_text(encoding="utf-8")
            database_dir_exists = (run_dir / "testnet3" / "database").exists()

        assert result.status == EngineStatus.PASS, result.reason
        assert result.metadata["bdb_compaction"] == "db_dump_load"
        assert isinstance(result.metadata["bdb_compaction_ms"], float)
        assert result.metadata["bdb_compaction_ms"] >= 0.0
        assert compacted_text == "COMPACTED:DUMPED:RAW_BDB_INDEX"
        assert not database_dir_exists

        ops = db_log.read_text(encoding="utf-8").splitlines()
        assert ops == ["db_dump:blkindex.dat", "db_load:blkindex.dat.compact"]

        runs = [json.loads(line) for line in argv_log.read_text(encoding="utf-8").splitlines()]
        assert len(runs) == 2
        ports = [
            next(a.split("=", 1)[1] for a in r if a.startswith("-rpcport="))
            for r in runs
        ]
        assert ports[0] != ports[1], "Restart after compaction must allocate a fresh RPC port"
        assert "-txindex=1" in runs[0]
        assert "-txindex=1" in runs[1]


def test_diff_report_path_resolution_schema_and_tmp_rejection(work_datadir: Any) -> None:
    # 1. Path rejection for /tmp/ and /dev/shm/ (raw and symlink-resolved)
    for bad in ("/tmp/report", "/tmp/report.json", "/tmp", "/dev/shm/report.md", "/dev/shm"):
        with pytest.raises(pytest.UsageError):
            validate_diff_report_target(bad)

    with work_datadir("report", "paths_and_output") as root:
        tmp_link = root / "link_to_tmp"
        tmp_link.symlink_to("/tmp")
        with pytest.raises(pytest.UsageError):
            validate_diff_report_target(str(tmp_link / "evil.json"))

        # 2. All 4 path resolution rules
        j1, m1 = resolve_diff_report_paths(str(root / "explicit.json"))
        assert (j1, m1) == (root / "explicit.json", root / "explicit.md")

        j2, m2 = resolve_diff_report_paths(str(root / "explicit_md.md"))
        assert (j2, m2) == (root / "explicit_md.json", root / "explicit_md.md")

        existing_dir = root / "out_dir"
        existing_dir.mkdir()
        j3, m3 = resolve_diff_report_paths(str(existing_dir))
        assert (j3, m3) == (existing_dir / "diff_report.json", existing_dir / "diff_report.md")

        j3_slash, m3_slash = resolve_diff_report_paths(str(root / "new_dir") + "/")
        assert (j3_slash, m3_slash) == (
            root / "new_dir" / "diff_report.json",
            root / "new_dir" / "diff_report.md",
        )

        j4, m4 = resolve_diff_report_paths(str(root / "stem_prefix"))
        assert (j4, m4) == (root / "stem_prefix.json", root / "stem_prefix.md")

        # 3. Empty report emission
        empty_json_p, empty_md_p = write_diff_report(str(root / "empty_rep"), [])
        empty_payload = json.loads(empty_json_p.read_text(encoding="utf-8"))
        assert empty_payload["records"] == []
        assert empty_payload["summary"]["total"] == 0
        empty_md = empty_md_p.read_text(encoding="utf-8")
        assert "## Summary" in empty_md
        assert "_No differential consensus cases were executed._" in empty_md

        # 4. Full schema report emission
        sample_record = {
            "fixture_id": "sample_fixture",
            "mode": "block_chainstate",
            "network": "regtest",
            "payload_sha256": "a" * 64,
            "engine": "bitcoind_v29_0",
            "engine_version": "Bitcoin Core version v29.0.0",
            "binary_path": "/nix/store/dummy-bitcoind/bin/bitcoind",
            "flags": "default",
            "expected": "pass",
            "obtained": "pass",
            "duration_ms": 123.45,
            "chainman_load_ms": None,
            "validation_ms": 12.34,
            "startup_ms": 45.67,
            "seed_load_ms": 10.0,
            "bdb_compaction_ms": None,
            "reason": "BLOCK_ACCEPTED",
        }
        full_json_p, full_md_p = write_diff_report(str(root / "full_rep.json"), [sample_record])
        full_payload = json.loads(full_json_p.read_text(encoding="utf-8"))
        assert len(full_payload["records"]) == 1
        rec = full_payload["records"][0]
        assert set(DIFF_REPORT_REQUIRED_KEYS).issubset(rec.keys())
        assert rec["payload_sha256"] == "a" * 64
        assert rec["engine_version"] == "Bitcoin Core version v29.0.0"

        full_md = full_md_p.read_text(encoding="utf-8")
        for required_col in (
            "fixture_id",
            "payload_sha256",
            "engine",
            "engine_version",
            "flags",
            "expected",
            "obtained",
            "duration_ms",
            "chainman_load_ms",
            "validation_ms",
            "reason",
            "sample_fixture",
            "a" * 64,
            "Bitcoin Core version v29.0.0",
            "BLOCK_ACCEPTED",
        ):
            assert required_col in full_md

        # 5. End-to-end pytest CLI hook test (without touching /tmp)
        dummy_test = root / "test_dummy_cli.py"
        dummy_test.write_text("def test_noop():\n    assert True\n", encoding="utf-8")
        basetemp = root / "pytest_basetemp"

        bad_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-o",
                "addopts=",
                "--basetemp",
                str(basetemp),
                "-p",
                "tests.conftest",
                "--diff-report=/tmp/forbidden_cli_report",
                str(dummy_test),
            ],
            cwd=WORKSPACE_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_proc.returncode != 0
        assert "forbidden" in (bad_proc.stderr + bad_proc.stdout).lower()

        cli_target = root / "cli_empty_report"
        ok_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-o",
                "addopts=",
                "--basetemp",
                str(basetemp),
                f"--diff-report={cli_target}",
                "-p",
                "tests.conftest",
                str(dummy_test),
            ],
            cwd=WORKSPACE_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
        assert (root / "cli_empty_report.json").is_file()
        assert (root / "cli_empty_report.md").is_file()
        cli_json = json.loads((root / "cli_empty_report.json").read_text(encoding="utf-8"))
        assert cli_json["records"] == []
