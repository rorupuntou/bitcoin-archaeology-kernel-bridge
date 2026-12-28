"""Isolated subprocess adapter for historical Bitcoin Core binaries built via Nix."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import time
from typing import Any
import urllib.error
import urllib.request

from .base import (
    EngineResult,
    EngineStatus,
    ExecutionRequest,
    Mode,
    Network,
    display_hash_to_internal,
    dsha256,
    internal_hash_to_display,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

MAINNET_GENESIS_HASH = (
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
)
REGTEST_GENESIS_HASH = (
    "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
)

FAILURE_LOG_MARKERS = (
    "Lock table is out of available",
    "DB_LOCK_",
    "Cannot allocate memory",
    "bad-",
    "InvalidChainFound",
    "ERROR:",
    "ConnectBlock",
    "AcceptBlock",
    "EXCEPTION:",
)

BENIGN_LOG_SUBSTRINGS = (
    "CAddrman::Read()",
)

MAX_RAW_OUTPUT_CHARS = 8192


@dataclass(frozen=True)
class HistoricalBinarySpec:
    flake_attrs: dict[Network, str]
    regtest_uses_testnet_flag: bool = False
    connect_flag: str = "-connect=0"
    supports_upnp: bool = True
    supports_natpmp: bool = True


HISTORICAL_REGISTRY: dict[str, HistoricalBinarySpec] = {
    "bitcoind_v0_7_2": HistoricalBinarySpec(
        flake_attrs={
            "mainnet": "bitcoind-v0_7_2",
            "regtest": "bitcoind-v0_7_2-regtest",
        },
        regtest_uses_testnet_flag=True,
    ),
    "bitcoind_v0_8_0": HistoricalBinarySpec(
        flake_attrs={
            "mainnet": "bitcoind-v0_8_0",
            "regtest": "bitcoind-v0_8_0-regtest",
        },
        regtest_uses_testnet_flag=True,
    ),
    "bitcoind_v0_9_3": HistoricalBinarySpec(
        flake_attrs={"mainnet": "bitcoind-v0_9_3", "regtest": "bitcoind-v0_9_3"},
    ),
    "bitcoind_v0_10_4": HistoricalBinarySpec(
        flake_attrs={"mainnet": "bitcoind-v0_10_4", "regtest": "bitcoind-v0_10_4"},
    ),
    "bitcoind_v0_16_2": HistoricalBinarySpec(
        flake_attrs={"mainnet": "bitcoind-v0_16_2", "regtest": "bitcoind-v0_16_2"},
        connect_flag="-noconnect",
    ),
    "bitcoind_v0_16_3": HistoricalBinarySpec(
        flake_attrs={"mainnet": "bitcoind-v0_16_3", "regtest": "bitcoind-v0_16_3"},
        connect_flag="-noconnect",
    ),
    "bitcoind_v29_0": HistoricalBinarySpec(
        flake_attrs={"mainnet": "bitcoind-v29_0", "regtest": "bitcoind-v29_0"},
        connect_flag="-noconnect",
        supports_upnp=False,
    ),
}

_NIX_OUTPATH_CACHE: dict[str, Path | None] = {}
_VERSION_CACHE: dict[Path, str] = {}
_CLI_FLAGS_CACHE: dict[Path, frozenset[str] | None] = {}


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(
        exc.reason, (TimeoutError, socket.timeout)
    ):
        return True
    return False


def _allocate_local_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    """Terminate the full process group (SIGTERM -> SIGKILL) and reap proc."""
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        proc.wait()
        return

    try:
        proc.wait(timeout=2.0)
        return
    except subprocess.TimeoutExpired:
        pass

    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _read_stderr_nonblocking(proc: subprocess.Popen[bytes]) -> str:
    if proc.stderr is None:
        return ""
    if proc.poll() is None:
        return ""
    try:
        return proc.stderr.read().decode("utf-8", errors="replace")
    except Exception:
        return ""


def _read_forensic_logs(work_dir: Path) -> tuple[str, str]:
    """Scan db.log and debug.log across datadir layouts and return (error_line, bounded_tail)."""
    candidate_dirs = (
        work_dir / "regtest",
        work_dir / "testnet3",
        work_dir,
    )
    chunks: list[str] = []
    matched_line = ""

    for directory in candidate_dirs:
        for filename in ("db.log", "debug.log"):
            log_path = directory / filename
            if not log_path.is_file():
                continue
            try:
                text = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not text:
                continue
            rel = log_path.relative_to(work_dir)
            chunks.append(f"=== {rel} ===\n{text[-4096:]}")
            if not matched_line:
                for line in reversed(text.splitlines()):
                    if any(b in line for b in BENIGN_LOG_SUBSTRINGS):
                        continue
                    if any(marker in line for marker in FAILURE_LOG_MARKERS):
                        matched_line = line.strip()
                        break

    combined = "\n".join(chunks)
    if len(combined) > MAX_RAW_OUTPUT_CHARS:
        combined = combined[-MAX_RAW_OUTPUT_CHARS:]
    return matched_line, combined


class _RPCClient:
    def __init__(self, port: int, user: str, password: str) -> None:
        self.url = f"http://127.0.0.1:{port}/"
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {
            "Authorization": f"Basic {token}",
            "Content-Type": "application/json",
        }

    def call(self, method: str, params: list[Any] | None, timeout: float) -> Any:
        eff_timeout = max(0.1, timeout)
        payload = json.dumps(
            {"jsonrpc": "1.0", "id": "diff", "method": method, "params": params or []}
        ).encode()
        req = urllib.request.Request(self.url, data=payload, headers=self.headers)
        try:
            with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(body).get("error")
            except Exception:
                err_obj = body
            raise RuntimeError(f"RPC HTTP {exc.code} ({method}): {err_obj}") from exc

        if data.get("error") is not None:
            raise RuntimeError(f"RPC error ({method}): {data['error']}")
        return data["result"]


class HistoricalEngine:
    """Adapter executing a historical Nix-built bitcoind in an isolated foreground subprocess."""

    _SUPPORTED_MODES: frozenset[Mode] = frozenset({"block_chainstate"})

    def __init__(
        self,
        name: str,
        binary_path: Path | None = None,
        repo_root: Path = REPO_ROOT,
    ) -> None:
        self._name = name
        self._binary_override = binary_path
        self._repo_root = repo_root

    @property
    def name(self) -> str:
        return self._name

    @property
    def supported_modes(self) -> frozenset[Mode]:
        return self._SUPPORTED_MODES

    def _resolve_binary(self, network: Network = "regtest") -> Path | None:
        """Resolve the binary path read-only (never triggers a Nix build)."""
        if self._binary_override is not None:
            cand = self._binary_override
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
            return None

        env_key = f"BITCOIND_{self._name.removeprefix('bitcoind_').upper()}_BIN"
        env_val = os.environ.get(env_key)
        if env_val:
            cand = Path(env_val)
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
            return None

        spec = HISTORICAL_REGISTRY.get(self._name)
        if spec is None:
            return None
        flake_attr = spec.flake_attrs.get(network)
        if flake_attr is None:
            return None

        cache_key = f"{self._repo_root}#{flake_attr}"
        if cache_key in _NIX_OUTPATH_CACHE:
            cached = _NIX_OUTPATH_CACHE[cache_key]
            if cached is not None and cached.is_file() and os.access(cached, os.X_OK):
                return cached
            return None

        try:
            proc = subprocess.run(
                [
                    "nix",
                    "--extra-experimental-features",
                    "nix-command flakes",
                    "eval",
                    "--raw",
                    f"{self._repo_root}#{flake_attr}.outPath",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                _NIX_OUTPATH_CACHE[cache_key] = None
                return None
            out_path = proc.stdout.strip()
            if not out_path:
                _NIX_OUTPATH_CACHE[cache_key] = None
                return None
            binary = Path(out_path) / "bin" / "bitcoind"
            if binary.is_file() and os.access(binary, os.X_OK):
                _NIX_OUTPATH_CACHE[cache_key] = binary
                return binary
            _NIX_OUTPATH_CACHE[cache_key] = None
            return None
        except Exception:
            _NIX_OUTPATH_CACHE[cache_key] = None
            return None

    def _probe_help(self, binary: Path) -> tuple[str, frozenset[str] | None]:
        if binary in _VERSION_CACHE and binary in _CLI_FLAGS_CACHE:
            return _VERSION_CACHE[binary], _CLI_FLAGS_CACHE[binary]
        try:
            proc = subprocess.run(
                [str(binary), "-?"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            help_text = (proc.stdout or "") + (
                "\n" + proc.stderr if proc.stderr and proc.stdout else proc.stderr or ""
            )
            lines = help_text.strip().splitlines()
            first_line = lines[0] if lines else "unknown"
            if (
                "-listen" in help_text
                or "-connect" in help_text
                or "-datadir" in help_text
            ):
                flags: frozenset[str] | None = frozenset(
                    re.findall(r"(?<![A-Za-z0-9_-])(-[A-Za-z0-9_-]+)", help_text)
                )
            else:
                flags = None
        except Exception as exc:
            first_line = f"unknown ({exc})"
            flags = None
        _VERSION_CACHE[binary] = first_line
        _CLI_FLAGS_CACHE[binary] = flags
        return first_line, flags

    def _binary_version(self, binary: Path) -> str:
        version, _ = self._probe_help(binary)
        return version

    def _supported_cli_flags(self, binary: Path) -> frozenset[str] | None:
        _, flags = self._probe_help(binary)
        return flags

    def _resolve_db_tool(self, tool_name: str) -> Path | None:
        """Resolve db_dump/db_load via DB48_BIN_DIR, PATH, or read-only nix eval."""
        env_dir = os.environ.get("DB48_BIN_DIR")
        if env_dir:
            cand = Path(env_dir) / tool_name
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
            return None

        which_hit = shutil.which(tool_name)
        if which_hit:
            cand = Path(which_hit)
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand

        cache_key = f"{self._repo_root}#db48-bin"
        if cache_key in _NIX_OUTPATH_CACHE:
            out_dir = _NIX_OUTPATH_CACHE[cache_key]
            if out_dir is not None:
                cand = out_dir / tool_name
                if cand.is_file() and os.access(cand, os.X_OK):
                    return cand
            return None

        try:
            proc = subprocess.run(
                [
                    "nix",
                    "--extra-experimental-features",
                    "nix-command flakes",
                    "eval",
                    "--raw",
                    f"{self._repo_root}#db48-bin.outPath",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                _NIX_OUTPATH_CACHE[cache_key] = None
                return None
            out_path = proc.stdout.strip()
            if not out_path:
                _NIX_OUTPATH_CACHE[cache_key] = None
                return None
            bin_dir = Path(out_path) / "bin"
            _NIX_OUTPATH_CACHE[cache_key] = bin_dir
            cand = bin_dir / tool_name
            if cand.is_file() and os.access(cand, os.X_OK):
                return cand
            return None
        except Exception:
            _NIX_OUTPATH_CACHE[cache_key] = None
            return None

    def _build_command(
        self,
        *,
        binary: Path,
        network: Network,
        work_dir: Path,
        rpc_user: str,
        rpc_pass: str,
        rpc_port: int,
        engine_args: tuple[str, ...],
        spec: HistoricalBinarySpec | None,
        supported_flags: frozenset[str] | None,
    ) -> list[str]:
        cmd = [str(binary)]
        if network == "regtest":
            if spec is not None and spec.regtest_uses_testnet_flag:
                cmd.append("-testnet")
            else:
                cmd.append("-regtest")

        connect_flag = spec.connect_flag if spec is not None else "-connect=0"
        allow_upnp = spec.supports_upnp if spec is not None else True
        allow_natpmp = spec.supports_natpmp if spec is not None else True

        cmd.extend(["-listen=0", connect_flag, "-dnsseed=0"])
        if supported_flags is not None:
            if allow_upnp and "-upnp" in supported_flags:
                cmd.append("-upnp=0")
            if allow_natpmp and "-natpmp" in supported_flags:
                cmd.append("-natpmp=0")
            if "-printtoconsole" in supported_flags:
                cmd.append("-printtoconsole=0")
        else:
            if allow_upnp:
                cmd.append("-upnp=0")
            if allow_natpmp:
                cmd.append("-natpmp=0")

        cmd.extend(
            [
                f"-datadir={work_dir}",
                "-server=1",
                f"-rpcuser={rpc_user}",
                f"-rpcpassword={rpc_pass}",
                f"-rpcport={rpc_port}",
                *engine_args,
            ]
        )
        return cmd

    def check_available(self, network: Network = "regtest") -> bool:
        """Verify binary exists and is executable without building or side effects."""
        return self._resolve_binary(network) is not None

    @staticmethod
    def _validate_extra_args(engine_args: tuple[str, ...]) -> str | None:
        for arg in engine_args:
            lowered = arg.strip().lower()
            if lowered in ("-daemon", "-daemonwait") or lowered.startswith("-daemon="):
                return f"FORBIDDEN_ARG: {arg}"
            if lowered == "-datadir" or lowered.startswith("-datadir="):
                return f"FORBIDDEN_ARG: {arg} (adapter controls -datadir)"
        return None

    def run(self, request: ExecutionRequest) -> EngineResult:
        t_total = time.perf_counter()

        if request.mode not in self.supported_modes:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"UNSUPPORTED_MODE: {request.mode}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
            )

        forbidden = self._validate_extra_args(request.engine_args)
        if forbidden is not None:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=forbidden,
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
            )

        binary = self._resolve_binary(request.network)
        if binary is None:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"BINARY_NOT_AVAILABLE: {self.name} (network={request.network})",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
            )

        if len(request.payload_bytes) < 80:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"INVALID_BLOCK_PAYLOAD: expected >= 80 bytes, got {len(request.payload_bytes)}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={"binary_path": str(binary)},
            )

        ctx = request.chainstate_context or {}
        bdb_compaction = ctx.get("bdb_compaction", "none")
        if bdb_compaction not in ("none", "db_dump_load"):
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"INVALID_BDB_COMPACTION: {bdb_compaction}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={"binary_path": str(binary)},
            )

        db_dump_bin: Path | None = None
        db_load_bin: Path | None = None
        if bdb_compaction == "db_dump_load":
            db_dump_bin = self._resolve_db_tool("db_dump")
            db_load_bin = self._resolve_db_tool("db_load")
            if db_dump_bin is None or db_load_bin is None:
                return EngineResult(
                    engine_name=self.name,
                    status=EngineStatus.INFRA_ERROR,
                    reason="BDB_COMPACTION_TOOLS_MISSING: db_dump/db_load not found",
                    duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                    exit_code=None,
                    metadata={"binary_path": str(binary)},
                )

        parent_hash_internal_hex: str | None = None
        parent_hash_display = ctx.get("parent_hash")
        if isinstance(parent_hash_display, str) and parent_hash_display:
            try:
                parent_hash_internal_hex = display_hash_to_internal(
                    parent_hash_display
                ).hex()
            except ValueError as exc:
                return EngineResult(
                    engine_name=self.name,
                    status=EngineStatus.INFRA_ERROR,
                    reason=f"INVALID_PARENT_HASH: {exc}",
                    duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                    exit_code=None,
                    metadata={"binary_path": str(binary)},
                )

        request.work_dir.mkdir(parents=True, exist_ok=True)
        binary_version, supported_flags = self._probe_help(binary)
        spec = HISTORICAL_REGISTRY.get(self._name)
        expected_genesis = (
            REGTEST_GENESIS_HASH if request.network == "regtest" else MAINNET_GENESIS_HASH
        )
        payload_block_hash = internal_hash_to_display(
            dsha256(request.payload_bytes[:80])
        )

        rpc_port = _allocate_local_port()
        rpc_user = "diff_harness"
        rpc_pass = "diff_harness_local_only"

        cmd = self._build_command(
            binary=binary,
            network=request.network,
            work_dir=request.work_dir,
            rpc_user=rpc_user,
            rpc_pass=rpc_pass,
            rpc_port=rpc_port,
            engine_args=request.engine_args,
            spec=spec,
            supported_flags=supported_flags,
        )

        metadata: dict[str, Any] = {
            "binary_path": str(binary),
            "binary_version": binary_version,
            "engine_version": binary_version,
            "rpc_port": rpc_port,
            "parent_hash_internal_hex": parent_hash_internal_hex,
            "block_hash": payload_block_hash,
            "startup_ms": 0.0,
            "seed_load_ms": 0.0,
            "validation_ms": 0.0,
            "bdb_compaction": bdb_compaction,
            "bdb_compaction_ms": None,
            "debug_log_line": "",
        }

        rpc = _RPCClient(rpc_port, rpc_user, rpc_pass)
        deadline = time.monotonic() + float(request.timeout_sec)
        proc: subprocess.Popen[bytes] | None = None
        timed_out = False

        try:
            t_start = time.perf_counter()
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )

            # 1. Wait for RPC readiness & matching genesis block.
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    _terminate_process_group(proc)
                    debug_line, log_tail = _read_forensic_logs(request.work_dir)
                    metadata["debug_log_line"] = debug_line
                    metadata["startup_ms"] = round((time.perf_counter() - t_start) * 1000.0, 3)
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.TIMEOUT,
                        reason=f"TIMEOUT waiting for startup ({request.timeout_sec}s)",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        raw_output=log_tail,
                        exit_code=proc.returncode,
                        metadata=metadata,
                    )

                if proc.poll() is not None:
                    stderr_text = _read_stderr_nonblocking(proc)
                    debug_line, log_tail = _read_forensic_logs(request.work_dir)
                    metadata["debug_log_line"] = debug_line
                    combined = "\n".join(x for x in (stderr_text.strip(), log_tail) if x)
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.INFRA_ERROR,
                        reason=f"EXITED_EARLY (code={proc.returncode}): {debug_line or stderr_text.strip() or 'no output'}",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        raw_output=combined[:MAX_RAW_OUTPUT_CHARS],
                        exit_code=proc.returncode,
                        metadata=metadata,
                    )

                try:
                    genesis = rpc.call("getblockhash", [0], timeout=min(1.0, remaining))
                    if genesis == expected_genesis:
                        metadata["startup_ms"] = round(
                            (time.perf_counter() - t_start) * 1000.0, 3
                        )
                        break
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.INFRA_ERROR,
                        reason=f"GENESIS_MISMATCH: expected {expected_genesis}, got {genesis}",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        exit_code=None,
                        metadata=metadata,
                    )
                except Exception:
                    time.sleep(min(0.05, max(0.01, remaining)))

            # 2. Load deterministic seed chain blocks (if specified).
            seed_blocks: list[bytes] = list(ctx.get("seed_blocks") or [])
            if seed_blocks:
                t_seed = time.perf_counter()
                for idx, raw in enumerate(seed_blocks, start=1):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        _terminate_process_group(proc)
                        debug_line, log_tail = _read_forensic_logs(request.work_dir)
                        metadata["debug_log_line"] = debug_line
                        metadata["seed_load_ms"] = round(
                            (time.perf_counter() - t_seed) * 1000.0, 3
                        )
                        return EngineResult(
                            engine_name=self.name,
                            status=EngineStatus.TIMEOUT,
                            reason=f"TIMEOUT while seeding block #{idx} ({request.timeout_sec}s)",
                            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                            raw_output=log_tail,
                            exit_code=proc.returncode,
                            metadata=metadata,
                        )
                    if proc.poll() is not None:
                        stderr_text = _read_stderr_nonblocking(proc)
                        debug_line, log_tail = _read_forensic_logs(request.work_dir)
                        metadata["debug_log_line"] = debug_line
                        return EngineResult(
                            engine_name=self.name,
                            status=EngineStatus.INFRA_ERROR,
                            reason=f"CRASHED_DURING_SEED (code={proc.returncode}, block={idx})",
                            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                            raw_output=(stderr_text + "\n" + log_tail)[:MAX_RAW_OUTPUT_CHARS],
                            exit_code=proc.returncode,
                            metadata=metadata,
                        )
                    try:
                        seed_res = rpc.call("submitblock", [raw.hex()], timeout=remaining)
                    except Exception as exc:
                        if _is_timeout_error(exc):
                            timed_out = True
                            _terminate_process_group(proc)
                            debug_line, log_tail = _read_forensic_logs(request.work_dir)
                            metadata["debug_log_line"] = debug_line
                            metadata["seed_load_ms"] = round(
                                (time.perf_counter() - t_seed) * 1000.0, 3
                            )
                            return EngineResult(
                                engine_name=self.name,
                                status=EngineStatus.TIMEOUT,
                                reason=f"TIMEOUT while seeding block #{idx} ({request.timeout_sec}s): {exc}",
                                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                                raw_output=log_tail,
                                exit_code=proc.returncode,
                                metadata=metadata,
                            )
                        debug_line, log_tail = _read_forensic_logs(request.work_dir)
                        metadata["debug_log_line"] = debug_line
                        return EngineResult(
                            engine_name=self.name,
                            status=EngineStatus.INFRA_ERROR,
                            reason=f"SEED_RPC_ERROR (block={idx}): {exc}",
                            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                            raw_output=log_tail,
                            exit_code=proc.returncode,
                            metadata=metadata,
                        )
                    if seed_res is not None:
                        debug_line, log_tail = _read_forensic_logs(request.work_dir)
                        metadata["debug_log_line"] = debug_line
                        return EngineResult(
                            engine_name=self.name,
                            status=EngineStatus.INFRA_ERROR,
                            reason=f"SEED_BLOCK_REJECTED (block={idx}): {seed_res}",
                            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                            raw_output=log_tail,
                            exit_code=proc.returncode,
                            metadata=metadata,
                        )
                metadata["seed_load_ms"] = round(
                    (time.perf_counter() - t_seed) * 1000.0, 3
                )

            # 2b. Optional Berkeley DB compaction hook (db_dump | db_load).
            if bdb_compaction == "db_dump_load":
                assert db_dump_bin is not None and db_load_bin is not None
                t_compact = time.perf_counter()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    _terminate_process_group(proc)
                    debug_line, log_tail = _read_forensic_logs(request.work_dir)
                    metadata["debug_log_line"] = debug_line
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.TIMEOUT,
                        reason=f"TIMEOUT before BDB compaction ({request.timeout_sec}s)",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        raw_output=log_tail,
                        exit_code=proc.returncode,
                        metadata=metadata,
                    )

                try:
                    rpc.call("stop", [], timeout=min(10.0, remaining))
                    wait_rem = max(1.0, min(15.0, deadline - time.monotonic()))
                    proc.wait(timeout=wait_rem)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    _terminate_process_group(proc)
                    _close_pipes(proc)
                    proc = None
                    debug_line, log_tail = _read_forensic_logs(request.work_dir)
                    metadata["debug_log_line"] = debug_line
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.TIMEOUT,
                        reason=f"TIMEOUT stopping bitcoind for BDB compaction ({request.timeout_sec}s)",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        raw_output=log_tail,
                        exit_code=None,
                        metadata=metadata,
                    )
                except Exception as exc:
                    _terminate_process_group(proc)
                    _close_pipes(proc)
                    proc = None
                    debug_line, log_tail = _read_forensic_logs(request.work_dir)
                    metadata["debug_log_line"] = debug_line
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.INFRA_ERROR,
                        reason=f"BDB_COMPACTION_STOP_FAILED: {exc}",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        raw_output=log_tail,
                        exit_code=None,
                        metadata=metadata,
                    )

                _close_pipes(proc)
                proc = None

                blkindex_candidates = (
                    request.work_dir / "testnet3" / "blkindex.dat",
                    request.work_dir / "regtest" / "blkindex.dat",
                    request.work_dir / "blkindex.dat",
                )
                blkindex_path = next((p for p in blkindex_candidates if p.is_file()), None)
                if blkindex_path is None:
                    debug_line, log_tail = _read_forensic_logs(request.work_dir)
                    metadata["debug_log_line"] = debug_line
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.INFRA_ERROR,
                        reason="BDB_COMPACTION_TARGET_MISSING: blkindex.dat not found",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        raw_output=log_tail,
                        exit_code=None,
                        metadata=metadata,
                    )

                dump_path = blkindex_path.with_name(f"{blkindex_path.name}.dump")
                compact_path = blkindex_path.with_name(f"{blkindex_path.name}.compact")
                try:
                    for tool_bin, tool_args, label in (
                        (db_dump_bin, ["-f", str(dump_path), str(blkindex_path)], "db_dump"),
                        (db_load_bin, ["-f", str(dump_path), str(compact_path)], "db_load"),
                    ):
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            return EngineResult(
                                engine_name=self.name,
                                status=EngineStatus.TIMEOUT,
                                reason=f"TIMEOUT during {label} ({request.timeout_sec}s)",
                                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                                exit_code=None,
                                metadata=metadata,
                            )
                        try:
                            tool_proc = subprocess.run(
                                [str(tool_bin), *tool_args],
                                capture_output=True,
                                text=True,
                                timeout=remaining,
                                check=False,
                            )
                        except subprocess.TimeoutExpired:
                            return EngineResult(
                                engine_name=self.name,
                                status=EngineStatus.TIMEOUT,
                                reason=f"TIMEOUT during {label} ({request.timeout_sec}s)",
                                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                                exit_code=None,
                                metadata=metadata,
                            )
                        if tool_proc.returncode != 0:
                            err_out = (tool_proc.stderr or tool_proc.stdout).strip()
                            return EngineResult(
                                engine_name=self.name,
                                status=EngineStatus.INFRA_ERROR,
                                reason=f"BDB_COMPACTION_FAILED ({label}, code={tool_proc.returncode}): {err_out}",
                                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                                raw_output=err_out[:MAX_RAW_OUTPUT_CHARS],
                                exit_code=tool_proc.returncode,
                                metadata=metadata,
                            )

                    os.replace(compact_path, blkindex_path)
                    shutil.rmtree(blkindex_path.parent / "database", ignore_errors=True)
                finally:
                    dump_path.unlink(missing_ok=True)
                    compact_path.unlink(missing_ok=True)

                rpc_port = _allocate_local_port()
                metadata["rpc_port"] = rpc_port
                rpc = _RPCClient(rpc_port, rpc_user, rpc_pass)
                cmd = self._build_command(
                    binary=binary,
                    network=request.network,
                    work_dir=request.work_dir,
                    rpc_user=rpc_user,
                    rpc_pass=rpc_pass,
                    rpc_port=rpc_port,
                    engine_args=request.engine_args,
                    spec=spec,
                    supported_flags=supported_flags,
                )
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                )

                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        _terminate_process_group(proc)
                        debug_line, log_tail = _read_forensic_logs(request.work_dir)
                        metadata["debug_log_line"] = debug_line
                        return EngineResult(
                            engine_name=self.name,
                            status=EngineStatus.TIMEOUT,
                            reason=f"TIMEOUT waiting for restart after BDB compaction ({request.timeout_sec}s)",
                            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                            raw_output=log_tail,
                            exit_code=proc.returncode,
                            metadata=metadata,
                        )

                    if proc.poll() is not None:
                        stderr_text = _read_stderr_nonblocking(proc)
                        debug_line, log_tail = _read_forensic_logs(request.work_dir)
                        metadata["debug_log_line"] = debug_line
                        combined = "\n".join(x for x in (stderr_text.strip(), log_tail) if x)
                        return EngineResult(
                            engine_name=self.name,
                            status=EngineStatus.INFRA_ERROR,
                            reason=f"EXITED_EARLY_AFTER_COMPACTION (code={proc.returncode}): {debug_line or stderr_text.strip() or 'no output'}",
                            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                            raw_output=combined[:MAX_RAW_OUTPUT_CHARS],
                            exit_code=proc.returncode,
                            metadata=metadata,
                        )

                    try:
                        genesis = rpc.call("getblockhash", [0], timeout=min(1.0, remaining))
                        if genesis != expected_genesis:
                            return EngineResult(
                                engine_name=self.name,
                                status=EngineStatus.INFRA_ERROR,
                                reason=f"GENESIS_MISMATCH_AFTER_COMPACTION: expected {expected_genesis}, got {genesis}",
                                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                                exit_code=None,
                                metadata=metadata,
                            )
                        post_compact_height = int(
                            rpc.call("getblockcount", [], timeout=min(1.0, remaining))
                        )
                        if post_compact_height != len(seed_blocks):
                            return EngineResult(
                                engine_name=self.name,
                                status=EngineStatus.INFRA_ERROR,
                                reason=(
                                    "BDB_COMPACTION_HEIGHT_MISMATCH: "
                                    f"expected {len(seed_blocks)}, got {post_compact_height}"
                                ),
                                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                                exit_code=None,
                                metadata=metadata,
                            )
                        break
                    except Exception:
                        time.sleep(min(0.05, max(0.01, remaining)))

                metadata["bdb_compaction_ms"] = round(
                    (time.perf_counter() - t_compact) * 1000.0, 3
                )

            # 3. Record pre-state and submit target fixture block.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _terminate_process_group(proc)
                debug_line, log_tail = _read_forensic_logs(request.work_dir)
                metadata["debug_log_line"] = debug_line
                return EngineResult(
                    engine_name=self.name,
                    status=EngineStatus.TIMEOUT,
                    reason=f"TIMEOUT before target block submission ({request.timeout_sec}s)",
                    duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                    raw_output=log_tail,
                    exit_code=proc.returncode,
                    metadata=metadata,
                )

            pre_height = int(rpc.call("getblockcount", [], timeout=remaining))
            metadata["pre_height"] = pre_height

            t_val = time.perf_counter()
            submit_result: Any = None
            submit_error = ""
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("deadline expired before submitblock")
                submit_result = rpc.call(
                    "submitblock", [request.payload_bytes.hex()], timeout=remaining
                )
            except Exception as exc:
                if _is_timeout_error(exc):
                    timed_out = True
                    _terminate_process_group(proc)
                    debug_line, log_tail = _read_forensic_logs(request.work_dir)
                    metadata["debug_log_line"] = debug_line
                    metadata["validation_ms"] = round(
                        (time.perf_counter() - t_val) * 1000.0, 3
                    )
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.TIMEOUT,
                        reason=f"TIMEOUT during submitblock ({request.timeout_sec}s): {exc}",
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        raw_output=log_tail,
                        exit_code=proc.returncode,
                        metadata=metadata,
                    )
                submit_error = str(exc)

            validation_ms = (time.perf_counter() - t_val) * 1000.0
            metadata["validation_ms"] = round(validation_ms, 3)
            metadata["submitblock_result"] = submit_result if not submit_error else submit_error

            post_height = pre_height
            post_tip = ""
            if proc.poll() is None:
                try:
                    rem = max(0.5, deadline - time.monotonic())
                    post_height = int(rpc.call("getblockcount", [], timeout=rem))
                    post_tip = str(rpc.call("getblockhash", [post_height], timeout=rem))
                except Exception:
                    pass

            metadata["post_height"] = post_height
            metadata["post_tip"] = post_tip

            debug_line, log_tail = _read_forensic_logs(request.work_dir)
            metadata["debug_log_line"] = debug_line
            stderr_text = _read_stderr_nonblocking(proc)
            raw_output = "\n".join(x for x in (submit_error, stderr_text.strip(), log_tail) if x)
            if len(raw_output) > MAX_RAW_OUTPUT_CHARS:
                raw_output = raw_output[-MAX_RAW_OUTPUT_CHARS:]

            if (
                not submit_error
                and submit_result is None
                and post_height == pre_height + 1
                and post_tip == payload_block_hash
            ):
                metadata["debug_log_line"] = ""
                return EngineResult(
                    engine_name=self.name,
                    status=EngineStatus.PASS,
                    reason="BLOCK_ACCEPTED",
                    duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                    raw_output=raw_output,
                    exit_code=proc.returncode,
                    metadata=metadata,
                )

            if submit_error and proc.poll() is not None and not debug_line:
                return EngineResult(
                    engine_name=self.name,
                    status=EngineStatus.INFRA_ERROR,
                    reason=f"CRASHED_DURING_SUBMIT (code={proc.returncode}): {submit_error}",
                    duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                    raw_output=raw_output,
                    exit_code=proc.returncode,
                    metadata=metadata,
                )

            reason_parts = []
            if isinstance(submit_result, str) and submit_result:
                reason_parts.append(submit_result)
            elif submit_error:
                reason_parts.append(submit_error)
            if debug_line and debug_line not in " | ".join(reason_parts):
                reason_parts.append(debug_line)
            reason = " | ".join(reason_parts) or f"BLOCK_REJECTED (pre={pre_height}, post={post_height})"

            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.FAIL,
                reason=reason,
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                raw_output=raw_output,
                exit_code=proc.returncode,
                metadata=metadata,
            )
        finally:
            if proc is not None:
                if proc.poll() is None and not timed_out:
                    try:
                        rpc.call("stop", [], timeout=3.0)
                        proc.wait(timeout=5.0)
                    except Exception:
                        pass
                if proc.poll() is None:
                    _terminate_process_group(proc)
                _close_pipes(proc)
