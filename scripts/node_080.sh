#!/usr/bin/env bash
# ==============================================================================
# Bitcoin v0.8.0 Headless Node Launcher (Declarative Nix Flake, LevelDB era)
# Isolated datadir inside repo (never touches ~/.bitcoin or system files)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DATADIR="${REPO_ROOT}/node_080"

mkdir -p "${DATADIR}"

echo "Launching Bitcoin v0.8.0 (LevelDB milestone) with datadir=${DATADIR}..."
exec nix --extra-experimental-features "nix-command flakes" \
    run "${REPO_ROOT}#bitcoind-v0_8_0" -- \
    -datadir="${DATADIR}" "$@"
