#!/usr/bin/env bash
# ==============================================================================
# Bitcoin Core v0.16.3 GUI Launcher (Wayland / Hyprland compatible)
# ==============================================================================
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BITCOIN_QT="${REPO_ROOT}/bitcoin-0.16.3/bin/bitcoin-qt"
DATADIR="${REPO_ROOT}/node_016"

mkdir -p "${DATADIR}"

if [ ! -f "${BITCOIN_QT}" ]; then
    echo "[-] Binary not found: ${BITCOIN_QT}"
    echo "    Place or build Bitcoin Core v0.16.3 under ${REPO_ROOT}/bitcoin-0.16.3/"
    exit 1
fi

echo "Launching Bitcoin Core v0.16.3 GUI with datadir=${DATADIR}..."
export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-xcb}"
exec nix-shell "${REPO_ROOT}/nix/v0.16/shell.nix" --run "${BITCOIN_QT} -datadir=${DATADIR} \"$@\""
