#!/usr/bin/env bash
# ==============================================================================
# Bitcoin Core v0.16.3 GUI Launcher (Mainnet by default, isolated datadir)
# Declarative Nix Flake build with Qt5 + Berkeley DB 4.8 wallet
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DATADIR="${REPO_ROOT}/node_0163"

mkdir -p "${DATADIR}"

echo "Launching Bitcoin Core v0.16.3 GUI (Mainnet default) with datadir=${DATADIR}..."
export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-xcb}"
exec nix --extra-experimental-features "nix-command flakes" \
    run "${REPO_ROOT}#bitcoin-qt-v0_16_3" -- \
    -datadir="${DATADIR}" "$@"
