#!/usr/bin/env bash
# Install the hooks' Python dependencies (hooks/requirements.txt) into <prefix>/hooks/_vendor.
# The hooks run with the system python3, so they cannot rely on a virtualenv.
#
#   ./scripts/install-hook-deps.sh [/opt/claude-governance]
#
# Without these dependencies the hooks still run: SQL statements then require a confirmation
# instead of being analysed (never silently allowed).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${1:-/opt/claude-governance}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! python3 -m pip --version >/dev/null 2>&1; then
  echo "[governance] pip not found for python3: SQL analysis disabled (install python3-pip, then make hooks)" >&2
  exit 0
fi
python3 -m pip install --quiet --disable-pip-version-check --no-deps --no-compile \
  --target "$TMP/_vendor" -r "$REPO/hooks/requirements.txt"
sudo rm -rf "$PREFIX/hooks/_vendor"
sudo cp -r "$TMP/_vendor" "$PREFIX/hooks/_vendor"
sudo chown -R root:root "$PREFIX/hooks/_vendor"
sudo chmod -R a+rX,go-w "$PREFIX/hooks/_vendor"
echo "[governance] hook dependencies installed in $PREFIX/hooks/_vendor"
