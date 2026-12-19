#!/usr/bin/env bash
# ==============================================================================
# Bitcoin Core v0.16.2 Headless Node Launcher (Declarative Nix Flake)
# Isolated datadir inside repo (never touches ~/.bitcoin or system files)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DATADIR="${REPO_ROOT}/node_0162"

mkdir -p "${DATADIR}"

echo "Launching Bitcoin Core v0.16.2 (bitcoind) with datadir=${DATADIR}..."
exec nix --extra-experimental-features "nix-command flakes" \
    run "${REPO_ROOT}#bitcoind-v0_16_2" -- \
    -datadir="${DATADIR}" "$@"
