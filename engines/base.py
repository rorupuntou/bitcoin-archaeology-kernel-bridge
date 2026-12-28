"""Common protocol and data types for differential consensus engines."""

from dataclasses import dataclass, field
from enum import StrEnum
import hashlib
from pathlib import Path
from typing import Any, Literal, Protocol

Mode = Literal["script", "block_chainstate"]
Network = Literal["mainnet", "regtest"]


class EngineStatus(StrEnum):
    PASS = "pass"               # Valid consensus outcome
    FAIL = "fail"               # Consensus or storage rejection (e.g. DERSIG, BDB locks)
    TIMEOUT = "timeout"         # Engine exceeded timeout_sec and was terminated
    INFRA_ERROR = "infra_error" # Unexpected crash, missing binary, or unknown flag


@dataclass(frozen=True)
class ExecutionRequest:
    fixture_id: str
    mode: Mode
    network: Network
    payload_bytes: bytes                 # Already validated against sha256 by loader
    work_dir: Path                       # Ephemeral path inside workspace (never /tmp)
    timeout_sec: int
    flags: tuple[str, ...] = ()          # Script mode only
    script_context: dict[str, Any] | None = None
    chainstate_context: dict[str, Any] | None = None
    engine_args: tuple[str, ...] = ()    # Extra manifest args for this engine


@dataclass(frozen=True)
class EngineResult:
    engine_name: str
    status: EngineStatus
    reason: str                          # Normalized message matched by error_match
    duration_ms: float                   # Measured with time.perf_counter()
    raw_output: str = ""                 # Bounded stderr/log excerpt for forensics
    exit_code: int | None = None         # Historical subprocesses only (None for kernel)
    metadata: dict[str, Any] = field(default_factory=dict)


class ConsensusEngine(Protocol):
    @property
    def name(self) -> str: ...

    @property
    def supported_modes(self) -> frozenset[Mode]: ...

    def check_available(self) -> bool:
        """Check that the module or binary exists without side effects."""
        ...

    def run(self, request: ExecutionRequest) -> EngineResult:
        """Execute the fixture in isolation and guarantee process cleanup."""
        ...


def dsha256(data: bytes) -> bytes:
    """Compute Bitcoin double-SHA256."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def display_hash_to_internal(hex_hash: str) -> bytes:
    """Convert a 64-char RPC/explorer display hash (big-endian) to internal little-endian bytes."""
    cleaned = hex_hash.strip()
    if len(cleaned) != 64:
        raise ValueError(f"Expected 64-character hex hash, got length {len(cleaned)}")
    return bytes.fromhex(cleaned)[::-1]


def internal_hash_to_display(raw_hash: bytes) -> str:
    """Convert internal little-endian 32-byte hash to display big-endian hex."""
    if len(raw_hash) != 32:
        raise ValueError(f"Expected 32-byte hash, got length {len(raw_hash)}")
    return raw_hash[::-1].hex()
