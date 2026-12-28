"""libbitcoinkernel adapter built on py-bitcoinkernel (pbk)."""

from __future__ import annotations

import gc
import importlib.metadata
import importlib.util
import time
from typing import Any

from .base import (
    EngineResult,
    EngineStatus,
    ExecutionRequest,
    Mode,
    display_hash_to_internal,
    dsha256,
    internal_hash_to_display,
)


class KernelEngine:
    """Consensus engine adapter for Bitcoin Core's libbitcoinkernel via pbk."""

    _SUPPORTED_MODES: frozenset[Mode] = frozenset({"script", "block_chainstate"})

    def __init__(self, name: str = "libbitcoinkernel") -> None:
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    @property
    def supported_modes(self) -> frozenset[Mode]:
        return self._SUPPORTED_MODES

    def check_available(self) -> bool:
        """Verify pbk is importable without side effects."""
        return importlib.util.find_spec("pbk") is not None

    @staticmethod
    def _engine_version() -> str:
        try:
            return f"py-bitcoinkernel {importlib.metadata.version('py-bitcoinkernel')}"
        except Exception:
            return "py-bitcoinkernel unknown"

    def run(self, request: ExecutionRequest) -> EngineResult:
        t_total = time.perf_counter()
        engine_version = self._engine_version()

        if not self.check_available():
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason="MISSING_MODULE: py-bitcoinkernel (pbk) is not installed",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": 0.0,
                    "validation_ms": 0.0,
                },
            )

        if request.mode == "script":
            return self._run_script(request, t_total, engine_version)
        if request.mode == "block_chainstate":
            return self._run_block_chainstate(request, t_total, engine_version)

        return EngineResult(
            engine_name=self.name,
            status=EngineStatus.INFRA_ERROR,
            reason=f"UNSUPPORTED_MODE: {request.mode}",
            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
            exit_code=None,
            metadata={
                "engine_version": engine_version,
                "chainman_load_ms": 0.0,
                "validation_ms": 0.0,
            },
        )

    def _run_script(
        self, request: ExecutionRequest, t_total: float, engine_version: str
    ) -> EngineResult:
        import pbk

        ctx = request.script_context
        if not ctx:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason="MISSING_SCRIPT_CONTEXT",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": 0.0,
                    "validation_ms": 0.0,
                },
            )

        members = pbk.ScriptVerificationFlags.__members__
        mask = pbk.ScriptVerificationFlags.NONE
        for flag_name in request.flags:
            if flag_name not in members:
                return EngineResult(
                    engine_name=self.name,
                    status=EngineStatus.INFRA_ERROR,
                    reason=f"UNKNOWN_SCRIPT_FLAG: {flag_name}",
                    duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                    exit_code=None,
                    metadata={
                        "engine_version": engine_version,
                        "invalid_flag": flag_name,
                        "valid_flags": sorted(members.keys()),
                        "chainman_load_ms": 0.0,
                        "validation_ms": 0.0,
                    },
                )
            mask |= members[flag_name]

        try:
            input_index = int(ctx["input_index"])
            amount_sats = int(ctx["amount_sats"])
            script_pubkey_hex = str(ctx["script_pubkey_hex"])
            spk = pbk.ScriptPubkey(bytes.fromhex(script_pubkey_hex))
            tx = pbk.Transaction(request.payload_bytes)
        except Exception as exc:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"SCRIPT_SETUP_ERROR: {exc}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": 0.0,
                    "validation_ms": 0.0,
                },
            )

        txdata: Any = None
        spent_outputs_cfg = ctx.get("spent_outputs")
        if spent_outputs_cfg:
            spent_outputs = [
                pbk.TransactionOutput(
                    pbk.ScriptPubkey(bytes.fromhex(item["script_pubkey_hex"])),
                    int(item["amount_sats"]),
                )
                for item in spent_outputs_cfg
            ]
            txdata = pbk.script.PrecomputedTransactionData(tx, spent_outputs)
        elif len(tx.inputs) == 1:
            txdata = pbk.script.PrecomputedTransactionData(
                tx, [pbk.TransactionOutput(spk, amount_sats)]
            )

        t_val = time.perf_counter()
        try:
            ok = spk.verify(amount_sats, tx, txdata, input_index, mask)
        except pbk.ScriptVerifyException as exc:
            validation_ms = (time.perf_counter() - t_val) * 1000.0
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"SCRIPT_VERIFY_STATUS_{exc.status.name}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                raw_output=str(exc),
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": 0.0,
                    "validation_ms": round(validation_ms, 3),
                    "flags_mask": hex(mask.value),
                    "flags": list(request.flags),
                },
            )
        validation_ms = (time.perf_counter() - t_val) * 1000.0

        flags_label = "|".join(request.flags) if request.flags else "NONE"
        metadata: dict[str, Any] = {
            "engine_version": engine_version,
            "chainman_load_ms": 0.0,
            "validation_ms": round(validation_ms, 3),
            "flags_mask": hex(mask.value),
            "flags": list(request.flags),
            "txid": internal_hash_to_display(bytes(tx.txid)),
        }

        if bool(ok):
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.PASS,
                reason="SCRIPT_VERIFY_OK",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata=metadata,
            )

        # Note: btck_script_pubkey_verify returns bool 0 with ScriptVerifyStatus.OK
        # and does not expose granular C++ ScriptError strings over the C ABI.
        return EngineResult(
            engine_name=self.name,
            status=EngineStatus.FAIL,
            reason=f"SCRIPT_VERIFY_FAILED (flags={flags_label}, mask={hex(mask.value)})",
            duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
            exit_code=None,
            metadata=metadata,
        )

    def _run_block_chainstate(
        self, request: ExecutionRequest, t_total: float, engine_version: str
    ) -> EngineResult:
        import pbk

        chain_type_map = {
            "mainnet": pbk.ChainType.MAINNET,
            "regtest": pbk.ChainType.REGTEST,
        }
        chain_type = chain_type_map.get(request.network)
        if chain_type is None:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"UNSUPPORTED_NETWORK: {request.network}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": 0.0,
                    "validation_ms": 0.0,
                },
            )

        ctx = request.chainstate_context or {}
        if ctx.get("bdb_compaction") == "db_dump_load":
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason="BDB_COMPACTION_UNSUPPORTED: libbitcoinkernel uses LevelDB, not Berkeley DB",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": 0.0,
                    "validation_ms": 0.0,
                },
            )

        request.work_dir.mkdir(parents=True, exist_ok=True)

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
                    metadata={
                        "engine_version": engine_version,
                        "chainman_load_ms": 0.0,
                        "validation_ms": 0.0,
                    },
                )

        if len(request.payload_bytes) < 80:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"INVALID_BLOCK_PAYLOAD: expected >= 80 bytes, got {len(request.payload_bytes)}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": 0.0,
                    "validation_ms": 0.0,
                },
            )

        payload_block_hash = internal_hash_to_display(
            dsha256(request.payload_bytes[:80])
        )

        events: list[tuple[str, str]] = []

        def _on_block_checked(_user_data: Any, _block: Any, state: Any) -> None:
            events.append(
                (state.validation_mode.name, state.block_validation_result.name)
            )

        callbacks: Any = pbk.ValidationInterfaceCallbacks(block_checked=_on_block_checked)
        chainman: Any = None
        chainman_load_ms = 0.0
        seed_load_ms = 0.0
        validation_ms = 0.0

        try:
            t_load = time.perf_counter()
            chainman = pbk.load_chainman(
                request.work_dir,
                chain_type=chain_type,
                validation_callbacks=callbacks,
            )
            chainman_load_ms = (time.perf_counter() - t_load) * 1000.0

            seed_blocks: list[bytes] = list(ctx.get("seed_blocks") or [])
            if seed_blocks:
                t_seed = time.perf_counter()
                for idx, raw in enumerate(seed_blocks, start=1):
                    chainman.process_block(pbk.Block(raw))
                seed_load_ms = (time.perf_counter() - t_seed) * 1000.0
                if chainman.best_entry.height != len(seed_blocks):
                    return EngineResult(
                        engine_name=self.name,
                        status=EngineStatus.INFRA_ERROR,
                        reason=(
                            f"SEED_CHAIN_HEIGHT_MISMATCH: expected {len(seed_blocks)}, "
                            f"got {chainman.best_entry.height}"
                        ),
                        duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                        exit_code=None,
                        metadata={
                            "engine_version": engine_version,
                            "chainman_load_ms": round(chainman_load_ms, 3),
                            "seed_load_ms": round(seed_load_ms, 3),
                            "validation_ms": 0.0,
                            "parent_hash_internal_hex": parent_hash_internal_hex,
                        },
                    )

            pre_height = chainman.best_entry.height
            pre_tip = internal_hash_to_display(bytes(chainman.best_entry.block_hash))
            events.clear()

            exc_msg = ""
            t_val = time.perf_counter()
            blk = pbk.Block(request.payload_bytes)
            consensus_params = pbk.ChainParameters(chain_type).consensus_params
            check_state = blk.check(consensus_params, pbk.BlockCheckFlags.ALL)
            check_mode = check_state.validation_mode.name
            check_result = check_state.block_validation_result.name
            try:
                chainman.process_block(blk)
            except (pbk.ProcessBlockException, pbk.KernelException) as exc:
                exc_msg = str(exc)
            validation_ms = (time.perf_counter() - t_val) * 1000.0

            post_height = chainman.best_entry.height
            post_tip = internal_hash_to_display(bytes(chainman.best_entry.block_hash))

            metadata: dict[str, Any] = {
                "engine_version": engine_version,
                "chainman_load_ms": round(chainman_load_ms, 3),
                "seed_load_ms": round(seed_load_ms, 3),
                "validation_ms": round(validation_ms, 3),
                "pre_height": pre_height,
                "post_height": post_height,
                "pre_tip": pre_tip,
                "post_tip": post_tip,
                "block_hash": payload_block_hash,
                "parent_hash_internal_hex": parent_hash_internal_hex,
                "block_check": f"{check_mode}/{check_result}",
                "validation_events": [f"{m}/{r}" for m, r in events],
            }

            if post_height == pre_height + 1 and post_tip == payload_block_hash:
                return EngineResult(
                    engine_name=self.name,
                    status=EngineStatus.PASS,
                    reason="BLOCK_ACCEPTED",
                    duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                    exit_code=None,
                    metadata=metadata,
                )

            non_valid_events = [
                f"{m}/{r}" for m, r in events if m != "VALID"
            ]
            if non_valid_events:
                reason = non_valid_events[-1]
            elif check_mode != "VALID":
                reason = f"{check_mode}/{check_result}"
            elif exc_msg:
                reason = exc_msg
            else:
                reason = f"BLOCK_NOT_CONNECTED (pre={pre_height}, post={post_height})"

            raw_output = exc_msg or f"check={check_mode}/{check_result} events={events}"
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.FAIL,
                reason=reason,
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                raw_output=raw_output[:4096],
                exit_code=None,
                metadata=metadata,
            )
        except Exception as exc:
            return EngineResult(
                engine_name=self.name,
                status=EngineStatus.INFRA_ERROR,
                reason=f"KERNEL_EXCEPTION: {exc}",
                duration_ms=round((time.perf_counter() - t_total) * 1000.0, 3),
                raw_output=str(exc)[:4096],
                exit_code=None,
                metadata={
                    "engine_version": engine_version,
                    "chainman_load_ms": round(chainman_load_ms, 3),
                    "seed_load_ms": round(seed_load_ms, 3),
                    "validation_ms": round(validation_ms, 3),
                    "parent_hash_internal_hex": parent_hash_internal_hex,
                },
            )
        finally:
            # Release LevelDB file locks before pytest tears down request.work_dir.
            del chainman
            del callbacks
            gc.collect()
