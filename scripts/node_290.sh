#!/usr/bin/env bash
# ==============================================================================
# Bitcoin Core v29.0 Headless Node Launcher (Declarative Nix Flake, CMake/C++20)
# Isolated datadir inside repo (never touches ~/.bitcoin or system files)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DATADIR="${REPO_ROOT}/node_290"

mkdir -p "${DATADIR}"

echo "Launching Bitcoin Core v29.0 (CMake / C++20) with datadir=${DATADIR}..."
exec nix --extra-experimental-features "nix-command flakes" \
    run "${REPO_ROOT}#bitcoind-v29_0" -- \
    -datadir="${DATADIR}" "$@"
