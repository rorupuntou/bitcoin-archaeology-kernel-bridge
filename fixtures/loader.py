"""Strict TOML manifest loader and integrity validator for consensus fixtures."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import importlib
from pathlib import Path
import tomllib
from typing import Any, Callable, Literal

from engines.base import Mode, Network, dsha256, internal_hash_to_display

REPO_ROOT = Path(__file__).resolve().parent.parent
SUPPORTED_SCHEMA_VERSION = 1
ALLOWED_MODES: frozenset[str] = frozenset({"script", "block_chainstate"})
ALLOWED_NETWORKS: frozenset[str] = frozenset({"mainnet", "regtest"})
ALLOWED_PAYLOAD_KINDS: frozenset[str] = frozenset({"inline_hex", "file_hex", "generator"})
ALLOWED_EXPECTEDS: frozenset[str] = frozenset({"pass", "fail"})
ALLOWED_BDB_COMPACTIONS: frozenset[str] = frozenset({"none", "db_dump_load"})
ALLOWED_GENERATOR_PREFIX = "fixtures.generators."
FORBIDDEN_PATH_TOKENS = ("/tmp/", "/dev/shm/")


class FixtureLoadError(Exception):
    """Base error for fixture manifest loading failures."""


class FixturePathError(FixtureLoadError):
    """Raised when a manifest path escapes the workspace or references forbidden roots."""


class FixtureSchemaError(FixtureLoadError):
    """Raised when a manifest violates schema or mode-separation rules."""


class FixtureIntegrityError(FixtureLoadError):
    """Raised when decoded raw payload or seed bytes fail SHA-256 verification."""


@dataclass(frozen=True)
class FixtureExpectation:
    engine: str
    expected: Literal["pass", "fail"]
    flags: tuple[str, ...] = ()
    error_match: str | None = None


@dataclass(frozen=True)
class LoadedFixture:
    id: str
    title: str
    mode: Mode
    network: Network
    payload_bytes: bytes
    payload_sha256: str
    script_context: dict[str, Any] | None
    chainstate_context: dict[str, Any] | None
    expectations: tuple[FixtureExpectation, ...]
    manifest_path: Path
    timeout_sec: int
    engine_args_by_engine: dict[str, tuple[str, ...]] = field(default_factory=dict)


def validate_workspace_relative_path(raw_path: str, workspace_root: Path = REPO_ROOT) -> Path:
    """Resolve a manifest-declared path, rejecting escapes, absolute paths, and /tmp/."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise FixturePathError("Manifest path must be a non-empty string")

    text = raw_path.strip()
    if text.startswith("/") or text.startswith("~"):
        raise FixturePathError(f"Absolute or home-relative path forbidden: {text!r}")

    for token in FORBIDDEN_PATH_TOKENS:
        if token in text or text == token.rstrip("/"):
            raise FixturePathError(f"Forbidden temporary path reference ({token}): {text!r}")

    rel = Path(text)
    if rel.is_absolute():
        raise FixturePathError(f"Absolute path forbidden: {text!r}")

    if ".." in rel.parts:
        raise FixturePathError(f"Parent-directory traversal ('..') forbidden: {text!r}")

    root_resolved = workspace_root.resolve()
    candidate = (root_resolved / rel).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise FixturePathError(
            f"Path escapes workspace root ({root_resolved}): {text!r} -> {candidate}"
        ) from exc

    return candidate


def _resolve_generator(ref: str) -> Callable[..., Any]:
    if not isinstance(ref, str) or ":" not in ref:
        raise FixtureSchemaError(f"Generator reference must be 'module:func', got {ref!r}")
    module_name, func_name = ref.split(":", 1)
    if not module_name.startswith(ALLOWED_GENERATOR_PREFIX) or not func_name.isidentifier():
        raise FixtureSchemaError(
            f"Generator must live under '{ALLOWED_GENERATOR_PREFIX}*', got {ref!r}"
        )
    mod = importlib.import_module(module_name)
    fn = getattr(mod, func_name, None)
    if not callable(fn):
        raise FixtureSchemaError(f"Generator callable not found: {ref!r}")
    return fn


def _decode_hex_strict(hex_str: str, label: str) -> bytes:
    cleaned = "".join(hex_str.split())
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise FixtureSchemaError(f"Invalid hex in {label}: {exc}") from exc


def _validate_sha256_field(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise FixtureSchemaError(f"{label} must be a 64-character hex SHA-256 string")
    cleaned = value.strip().lower()
    if len(cleaned) != 64:
        raise FixtureSchemaError(f"{label} must be 64 hex chars, got {len(cleaned)}")
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise FixtureSchemaError(f"{label} is not valid hex: {exc}") from exc
    return cleaned


def _verify_raw_sha256(raw: bytes, expected_sha256: str, label: str) -> str:
    actual = hashlib.sha256(raw).hexdigest().lower()
    if actual != expected_sha256.lower():
        raise FixtureIntegrityError(
            f"SHA-256 integrity mismatch for {label}: "
            f"expected={expected_sha256.lower()}, actual={actual}"
        )
    return actual


def _load_utxo_seed(seed_path: Path) -> tuple[list[bytes], str, int, str]:
    """Load and verify a utxo_seed.toml file returning (seed_blocks, tip_hash, height, bdb_compaction)."""
    try:
        with seed_path.open("rb") as f:
            seed_data = tomllib.load(f)
    except Exception as exc:
        raise FixtureSchemaError(f"Failed to parse utxo_seed {seed_path}: {exc}") from exc

    bdb_compaction = seed_data.get("bdb_compaction", "none")
    if not isinstance(bdb_compaction, str) or bdb_compaction not in ALLOWED_BDB_COMPACTIONS:
        raise FixtureSchemaError(
            f"utxo_seed {seed_path}: bdb_compaction must be one of "
            f"{sorted(ALLOWED_BDB_COMPACTIONS)}, got {bdb_compaction!r}"
        )

    kind = seed_data.get("kind")
    if kind == "generator":
        fn = _resolve_generator(seed_data.get("generator", ""))
        seed_val = seed_data.get("seed")
        if seed_val is not None:
            raw_blocks = list(fn(seed=int(seed_val)))
        else:
            raw_blocks = list(fn())
    elif kind == "inline_hex_blocks":
        hex_list = seed_data.get("blocks")
        if not isinstance(hex_list, list) or not all(isinstance(x, str) for x in hex_list):
            raise FixtureSchemaError(f"utxo_seed {seed_path}: 'blocks' must be a list of hex strings")
        raw_blocks = [_decode_hex_strict(h, f"{seed_path}:blocks") for h in hex_list]
    else:
        raise FixtureSchemaError(f"utxo_seed {seed_path}: unsupported kind {kind!r}")

    if not raw_blocks or not all(isinstance(b, (bytes, bytearray)) for b in raw_blocks):
        raise FixtureSchemaError(f"utxo_seed {seed_path}: produced empty or invalid blocks")
    blocks = [bytes(b) for b in raw_blocks]

    expected_height = seed_data.get("expected_height")
    if not isinstance(expected_height, int) or expected_height != len(blocks):
        raise FixtureIntegrityError(
            f"utxo_seed {seed_path}: expected_height={expected_height}, got {len(blocks)} blocks"
        )

    expected_sha = _validate_sha256_field(
        seed_data.get("blocks_sha256"), f"{seed_path}:blocks_sha256"
    )
    hasher = hashlib.sha256()
    for blk in blocks:
        hasher.update(blk)
    actual_sha = hasher.hexdigest().lower()
    if actual_sha != expected_sha:
        raise FixtureIntegrityError(
            f"utxo_seed {seed_path}: blocks_sha256 mismatch: expected={expected_sha}, actual={actual_sha}"
        )

    expected_tip = _validate_sha256_field(
        seed_data.get("expected_tip_hash"), f"{seed_path}:expected_tip_hash"
    )
    actual_tip = internal_hash_to_display(dsha256(blocks[-1][:80])).lower()
    if actual_tip != expected_tip:
        raise FixtureIntegrityError(
            f"utxo_seed {seed_path}: tip hash mismatch: expected={expected_tip}, actual={actual_tip}"
        )

    return blocks, actual_tip, len(blocks), bdb_compaction


def load_fixture(manifest_path: Path, workspace_root: Path = REPO_ROOT) -> LoadedFixture:
    """Parse, validate schema/paths/integrity, and return a LoadedFixture."""
    try:
        with manifest_path.open("rb") as f:
            data = tomllib.load(f)
    except Exception as exc:
        raise FixtureSchemaError(f"Failed to parse manifest {manifest_path}: {exc}") from exc

    schema_version = data.get("schema_version")
    if schema_version != SUPPORTED_SCHEMA_VERSION:
        raise FixtureSchemaError(
            f"{manifest_path}: unsupported schema_version={schema_version!r} "
            f"(expected {SUPPORTED_SCHEMA_VERSION})"
        )

    fixture_id = data.get("id")
    title = data.get("title")
    mode = data.get("mode")
    network = data.get("network")

    if not isinstance(fixture_id, str) or not fixture_id.strip():
        raise FixtureSchemaError(f"{manifest_path}: missing or invalid 'id'")
    if not isinstance(title, str) or not title.strip():
        raise FixtureSchemaError(f"{manifest_path}: missing or invalid 'title'")
    if mode not in ALLOWED_MODES:
        raise FixtureSchemaError(f"{manifest_path}: invalid mode {mode!r}")
    if network not in ALLOWED_NETWORKS:
        raise FixtureSchemaError(f"{manifest_path}: invalid network {network!r}")

    has_script_ctx = "script_context" in data
    has_chainstate_ctx = "chainstate_context" in data

    # Hard Rule 3: strict mode separation.
    if mode == "script":
        if has_chainstate_ctx:
            raise FixtureSchemaError(
                f"{manifest_path}: mode='script' must not contain [chainstate_context]"
            )
        if not has_script_ctx or not isinstance(data["script_context"], dict):
            raise FixtureSchemaError(
                f"{manifest_path}: mode='script' requires [script_context]"
            )
    else:
        if has_script_ctx:
            raise FixtureSchemaError(
                f"{manifest_path}: mode='block_chainstate' must not contain [script_context]"
            )
        if not has_chainstate_ctx or not isinstance(data["chainstate_context"], dict):
            raise FixtureSchemaError(
                f"{manifest_path}: mode='block_chainstate' requires [chainstate_context]"
            )

    payload = data.get("payload")
    if not isinstance(payload, dict):
        raise FixtureSchemaError(f"{manifest_path}: missing [payload] section")

    kind = payload.get("kind")
    if kind not in ALLOWED_PAYLOAD_KINDS:
        raise FixtureSchemaError(f"{manifest_path}: invalid payload.kind {kind!r}")

    expected_sha256 = _validate_sha256_field(payload.get("sha256"), f"{manifest_path}:payload.sha256")

    if kind == "inline_hex":
        raw_hex = payload.get("data")
        if not isinstance(raw_hex, str) or not raw_hex.strip():
            raise FixtureSchemaError(f"{manifest_path}: payload.kind='inline_hex' requires 'data'")
        payload_bytes = _decode_hex_strict(raw_hex, f"{manifest_path}:payload.data")
    elif kind == "file_hex":
        raw_path = payload.get("path")
        resolved = validate_workspace_relative_path(raw_path, workspace_root=workspace_root)
        if not resolved.is_file():
            raise FixtureLoadError(f"{manifest_path}: payload file not found: {resolved}")
        payload_bytes = _decode_hex_strict(
            resolved.read_text(encoding="utf-8"), str(resolved)
        )
    else:
        gen_fn = _resolve_generator(payload.get("generator", ""))
        seed_val = payload.get("seed")
        if seed_val is not None:
            generated = gen_fn(seed=int(seed_val))
        else:
            generated = gen_fn()
        if not isinstance(generated, (bytes, bytearray)):
            raise FixtureSchemaError(
                f"{manifest_path}: generator returned {type(generated).__name__}, expected bytes"
            )
        payload_bytes = bytes(generated)

    # Hard Rule 2: validate SHA-256 over decoded raw bytes BEFORE touching any engine.
    actual_sha256 = _verify_raw_sha256(
        payload_bytes, expected_sha256, f"{fixture_id} ({kind})"
    )

    script_context: dict[str, Any] | None = None
    chainstate_context: dict[str, Any] | None = None
    timeout_sec = 30
    engine_args_by_engine: dict[str, tuple[str, ...]] = {}

    if mode == "script":
        raw_sc = dict(data["script_context"])
        for req_key in ("input_index", "amount_sats", "script_pubkey_hex"):
            if req_key not in raw_sc:
                raise FixtureSchemaError(
                    f"{manifest_path}: [script_context] missing required field {req_key!r}"
                )
        script_context = raw_sc
    else:
        raw_cc = dict(data["chainstate_context"])
        timeout_val = raw_cc.get("timeout_sec", 30)
        if not isinstance(timeout_val, int) or timeout_val <= 0:
            raise FixtureSchemaError(
                f"{manifest_path}: chainstate_context.timeout_sec must be a positive int"
            )
        timeout_sec = timeout_val

        # Hard Rule 4: parent_hash must be a 64-char display-order (big-endian) hex string.
        if "parent_hash" in raw_cc:
            parent_hash = _validate_sha256_field(
                raw_cc["parent_hash"], f"{manifest_path}:chainstate_context.parent_hash"
            )
            raw_cc["parent_hash"] = parent_hash

        raw_engine_args = raw_cc.get("engine_args", {})
        if not isinstance(raw_engine_args, dict):
            raise FixtureSchemaError(
                f"{manifest_path}: chainstate_context.engine_args must be a table"
            )
        for eng_name, args_list in raw_engine_args.items():
            if not isinstance(args_list, list) or not all(isinstance(a, str) for a in args_list):
                raise FixtureSchemaError(
                    f"{manifest_path}: engine_args.{eng_name} must be a list of strings"
                )
            engine_args_by_engine[str(eng_name)] = tuple(args_list)

        utxo_seed_rel = raw_cc.get("utxo_seed")
        if utxo_seed_rel is not None:
            seed_path = validate_workspace_relative_path(
                utxo_seed_rel, workspace_root=workspace_root
            )
            if not seed_path.is_file():
                raise FixtureLoadError(f"{manifest_path}: utxo_seed file not found: {seed_path}")
            seed_blocks, seed_tip, seed_height, bdb_compaction = _load_utxo_seed(seed_path)
            if "parent_hash" in raw_cc and raw_cc["parent_hash"] != seed_tip:
                raise FixtureIntegrityError(
                    f"{manifest_path}: parent_hash ({raw_cc['parent_hash']}) != "
                    f"utxo_seed tip ({seed_tip})"
                )
            if "height" in raw_cc and int(raw_cc["height"]) != seed_height + 1:
                raise FixtureIntegrityError(
                    f"{manifest_path}: height ({raw_cc['height']}) != seed_height + 1 ({seed_height + 1})"
                )
            raw_cc["seed_blocks"] = seed_blocks
            raw_cc["bdb_compaction"] = bdb_compaction

        chainstate_context = raw_cc

    raw_expectations = data.get("expectations")
    if not isinstance(raw_expectations, list) or not raw_expectations:
        raise FixtureSchemaError(f"{manifest_path}: requires at least one [[expectations]] entry")

    expectations: list[FixtureExpectation] = []
    for idx, entry in enumerate(raw_expectations):
        if not isinstance(entry, dict):
            raise FixtureSchemaError(f"{manifest_path}: expectations[{idx}] must be a table")
        eng = entry.get("engine")
        expected = entry.get("expected")
        if not isinstance(eng, str) or not eng.strip():
            raise FixtureSchemaError(f"{manifest_path}: expectations[{idx}].engine invalid")
        if expected not in ALLOWED_EXPECTEDS:
            raise FixtureSchemaError(
                f"{manifest_path}: expectations[{idx}].expected must be 'pass' or 'fail', got {expected!r}"
            )
        raw_flags = entry.get("flags", [])
        if not isinstance(raw_flags, list) or not all(isinstance(f, str) for f in raw_flags):
            raise FixtureSchemaError(
                f"{manifest_path}: expectations[{idx}].flags must be a list of strings"
            )
        error_match = entry.get("error_match")
        if error_match is not None and not isinstance(error_match, str):
            raise FixtureSchemaError(
                f"{manifest_path}: expectations[{idx}].error_match must be a string"
            )
        expectations.append(
            FixtureExpectation(
                engine=eng.strip(),
                expected=expected,
                flags=tuple(raw_flags),
                error_match=error_match,
            )
        )

    return LoadedFixture(
        id=fixture_id.strip(),
        title=title.strip(),
        mode=mode,
        network=network,
        payload_bytes=payload_bytes,
        payload_sha256=actual_sha256,
        script_context=script_context,
        chainstate_context=chainstate_context,
        expectations=tuple(expectations),
        manifest_path=manifest_path,
        timeout_sec=timeout_sec,
        engine_args_by_engine=engine_args_by_engine,
    )


def discover_fixture_manifests(fixtures_dir: Path | None = None) -> list[Path]:
    """Return sorted list of fixture.toml manifests under fixtures/ (recursively)."""
    base = fixtures_dir or (REPO_ROOT / "fixtures")
    return sorted(base.rglob("fixture.toml"))
