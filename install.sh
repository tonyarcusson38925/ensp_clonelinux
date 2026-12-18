#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${HOME}/.local/share/ensp-linux"
BIN_DIR="${HOME}/.local/bin"

mkdir -p "${PREFIX}" "${BIN_DIR}"

rsync -a --delete \
  --exclude '.git' \
  --exclude 'projects' \
  --exclude 'dist' \
  --exclude '*.pyc' \
  --exclude '__pycache__' \
  "${ROOT}/ensp_linux" "${ROOT}/ensp" "${ROOT}/pyproject.toml" "${ROOT}/README.md" \
  "${PREFIX}/"

if [ -d "${ROOT}/assets" ]; then
  rsync -a "${ROOT}/assets" "${PREFIX}/"
fi

chmod +x "${PREFIX}/ensp"
ln -sf "${PREFIX}/ensp" "${BIN_DIR}/ensp"
"${PREFIX}/ensp" install-desktop

echo "Installed eNSP Linux to ${PREFIX}"
echo "Launcher: ${BIN_DIR}/ensp"
