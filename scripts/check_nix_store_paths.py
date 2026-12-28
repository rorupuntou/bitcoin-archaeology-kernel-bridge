#!/usr/bin/env python3
"""Read-only Nix store path & consensus engine availability pre-checker (Fish-compatible)."""

from __future__ import annotations

import argparse
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engines.historical_engine import HISTORICAL_REGISTRY  # noqa: E402


def _nix_eval_outpath(repo_root: Path, flake_attr: str) -> tuple[Path | None, str | None]:
    try:
        proc = subprocess.run(
            [
                "nix",
                "--extra-experimental-features",
                "nix-command flakes",
                "eval",
                "--raw",
                f"{repo_root}#{flake_attr}.outPath",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except Exception as exc:
        return None, str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip() or f"nix eval failed ({proc.returncode})"
        return None, err
    raw = proc.stdout.strip()
    if not raw:
        return None, "empty outPath"
    return Path(raw), None


def _nix_build_no_link(repo_root: Path, flake_attr: str) -> tuple[bool, str | None]:
    try:
        proc = subprocess.run(
            [
                "nix",
                "--extra-experimental-features",
                "nix-command flakes",
                "build",
                "--no-link",
                f"{repo_root}#{flake_attr}",
            ],
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
    except Exception as exc:
        return False, str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip() or f"nix build failed ({proc.returncode})"
        return False, err
    return True, None


def _check_pbk() -> dict[str, Any]:
    available = importlib.util.find_spec("pbk") is not None
    version = "missing"
    if available:
        try:
            version = importlib.metadata.version("py-bitcoinkernel")
        except Exception:
            version = "unknown"
    return {
        "name": "pbk",
        "available": available,
        "version": version,
    }


def _check_db48(repo_root: Path) -> dict[str, Any]:
    out_path, eval_error = _nix_eval_outpath(repo_root, "db48-bin")
    tools: dict[str, dict[str, Any]] = {}
    all_present = out_path is not None and out_path.exists()
    for tool_name in ("db_dump", "db_load"):
        tool_path = (out_path / "bin" / tool_name) if out_path is not None else None
        exists = bool(
            tool_path is not None and tool_path.is_file() and os.access(tool_path, os.X_OK)
        )
        if not exists:
            all_present = False
        tools[tool_name] = {
            "path": str(tool_path) if tool_path is not None else None,
            "available": exists,
        }
    return {
        "flake_attr": "db48-bin",
        "out_path": str(out_path) if out_path is not None else None,
        "available": all_present,
        "eval_error": eval_error,
        "tools": tools,
    }


def _collect_historical_attrs(network: str) -> list[dict[str, Any]]:
    networks = ("regtest", "mainnet") if network == "all" else (network,)
    by_attr: dict[str, dict[str, Any]] = {}
    for engine_name, spec in HISTORICAL_REGISTRY.items():
        for net in networks:
            flake_attr = spec.flake_attrs.get(net)  # type: ignore[arg-type]
            if flake_attr is None:
                continue
            entry = by_attr.setdefault(
                flake_attr,
                {
                    "flake_attr": flake_attr,
                    "engines": [],
                    "networks": [],
                },
            )
            if engine_name not in entry["engines"]:
                entry["engines"].append(engine_name)
            if net not in entry["networks"]:
                entry["networks"].append(net)
    return list(by_attr.values())


def _check_historical(repo_root: Path, network: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for item in _collect_historical_attrs(network):
        flake_attr = item["flake_attr"]
        out_path, eval_error = _nix_eval_outpath(repo_root, flake_attr)
        bin_path = (out_path / "bin" / "bitcoind") if out_path is not None else None
        available = bool(
            bin_path is not None and bin_path.is_file() and os.access(bin_path, os.X_OK)
        )
        results.append(
            {
                "flake_attr": flake_attr,
                "engines": item["engines"],
                "networks": item["networks"],
                "out_path": str(out_path) if out_path is not None else None,
                "binary_path": str(bin_path) if bin_path is not None else None,
                "available": available,
                "eval_error": eval_error,
            }
        )
    return results


def _print_human(report: dict[str, Any]) -> None:
    pbk = report["pbk"]
    db48 = report["db48_bin"]
    print(f"pbk (py-bitcoinkernel): {'OK' if pbk['available'] else 'MISSING'} ({pbk['version']})")
    db48_status = "OK" if db48["available"] else "MISSING"
    print(f"db48-bin (db_dump, db_load): {db48_status} -> {db48['out_path'] or db48['eval_error']}")
    print("")
    print(f"{'FLAKE_ATTR':<26} {'STATUS':<8} {'NETWORKS':<16} {'ENGINES':<20} OUT_PATH")
    print("-" * 100)
    for row in report["historical"]:
        status = "OK" if row["available"] else "MISSING"
        nets = ",".join(row["networks"])
        engines = ",".join(row["engines"])
        loc = row["out_path"] or row["eval_error"] or "-"
        print(f"{row['flake_attr']:<26} {status:<8} {nets:<16} {engines:<20} {loc}")
    if report["build_attempts"]:
        print("")
        print("Build attempts (--build-missing):")
        for attempt in report["build_attempts"]:
            status = "BUILT" if attempt["ok"] else f"FAILED ({attempt['error']})"
            print(f"  {attempt['flake_attr']}: {status}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check availability of pbk, db48-bin, and historical bitcoind Nix store paths.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary.",
    )
    parser.add_argument(
        "--network",
        choices=("all", "regtest", "mainnet"),
        default="all",
        help="Filter historical derivations by network (default: all).",
    )
    parser.add_argument(
        "--require-all",
        action="store_true",
        help="Exit with code 1 if pbk, db48-bin, or any selected historical binary is missing.",
    )
    parser.add_argument(
        "--build-missing",
        action="store_true",
        help="Opt-in to building missing Nix derivations via `nix build --no-link`.",
    )
    args = parser.parse_args(argv)

    pbk_info = _check_pbk()
    db48_info = _check_db48(REPO_ROOT)
    historical_info = _check_historical(REPO_ROOT, args.network)
    build_attempts: list[dict[str, Any]] = []

    if args.build_missing:
        missing_attrs: list[str] = []
        if not db48_info["available"]:
            missing_attrs.append("db48-bin")
        for row in historical_info:
            if not row["available"]:
                missing_attrs.append(row["flake_attr"])

        for attr in missing_attrs:
            ok, err = _nix_build_no_link(REPO_ROOT, attr)
            build_attempts.append({"flake_attr": attr, "ok": ok, "error": err})

        if missing_attrs:
            db48_info = _check_db48(REPO_ROOT)
            historical_info = _check_historical(REPO_ROOT, args.network)

    all_historical_ok = all(row["available"] for row in historical_info)
    all_ok = bool(pbk_info["available"] and db48_info["available"] and all_historical_ok)
    any_build_failed = any(not a["ok"] for a in build_attempts)

    report = {
        "repo_root": str(REPO_ROOT),
        "network_filter": args.network,
        "pbk": pbk_info,
        "db48_bin": db48_info,
        "historical": historical_info,
        "build_attempts": build_attempts,
        "all_available": all_ok,
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_human(report)

    if not pbk_info["available"] or any_build_failed:
        return 1
    if args.require_all and not all_ok:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
