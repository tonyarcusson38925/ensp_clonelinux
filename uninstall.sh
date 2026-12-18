#!/usr/bin/env bash
set -euo pipefail

PREFIX="${HOME}/.local/share/ensp-linux"
BIN_PATH="${HOME}/.local/bin/ensp"
DESKTOP_PATH="${HOME}/.local/share/applications/com.ensp.linux.desktop"
ICON_PATH="${HOME}/.local/share/icons/hicolor/scalable/apps/com.ensp.linux.svg"

rm -f "${BIN_PATH}" "${DESKTOP_PATH}" "${ICON_PATH}"
rm -rf "${PREFIX}"

echo "Uninstalled eNSP Linux from ${PREFIX}"
