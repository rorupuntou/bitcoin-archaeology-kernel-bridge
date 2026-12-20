#!/usr/bin/env bash
# ==============================================================================
# Bitcoin v0.7.2 Headless Node Launcher (Declarative Nix Flake, BDB 4.8 era)
# Isolated datadir inside repo (never touches ~/.bitcoin or system files)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DATADIR="${REPO_ROOT}/node_072"

mkdir -p "${DATADIR}"

echo "Launching Bitcoin v0.7.2 (BDB 4.8 pre-LevelDB) with datadir=${DATADIR}..."
exec nix --extra-experimental-features "nix-command flakes" \
    run "${REPO_ROOT}#bitcoind-v0_7_2" -- \
    -datadir="${DATADIR}" "$@"
