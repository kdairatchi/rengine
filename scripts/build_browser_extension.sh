#!/usr/bin/env bash
# Build the reNgine browser extension release zip.
#
# Output: binaries/rengine-browser-ext-<version>.zip, discovered by the
# BrowserExtensionConnector client_pattern and served via
# GET /api/v1/connectors/client/browser_extension.

set -euo pipefail

ROOT="$(cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT="$ROOT/extension"
OUT_DIR="$ROOT/binaries"
VERSION="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$EXT/manifest.json" | head -1)"
OUT="$OUT_DIR/rengine-browser-ext-${VERSION}.zip"

if [[ -z "${VERSION:-}" ]]; then
    echo "error: could not read version from $EXT/manifest.json" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
rm -f "$OUT"

cd "$EXT"
zip -r "$OUT" . \
    -x "*.DS_Store" \
    -x "*.swp" \
    -x "__pycache__/*" \
    -x ".git/*" \
    >/dev/null

echo "built: $OUT ($(du -h "$OUT" | cut -f1))"
