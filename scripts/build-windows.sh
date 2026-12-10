#!/bin/bash
# Builds dist/sator-gate-windows-{amd64,arm64}.exe and packaged ZIPs with LICENSE/NOTICE/OFL.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.3.3}"
VERSION="${VERSION#v}"
mkdir -p dist
go run ./tools/mkicons build/icons --sync-assets

for arch in amd64 arm64; do
  exe="dist/sator-gate-windows-$arch.exe"
  zipfile="dist/sator-gate-windows-$arch.zip"
  rm -f "$exe" "$zipfile"
  CGO_ENABLED=0 GOOS=windows GOARCH=$arch \
    go build -trimpath -ldflags "-s -w -H windowsgui -X main.version=$VERSION" \
    -o "$exe" ./cmd/sator-gate
  zip -q -j "$zipfile" "$exe" LICENSE NOTICE internal/ui/panel/fonts/OFL-*.txt
done
echo "built dist/sator-gate-windows-{amd64,arm64}.{exe,zip} ($VERSION)"
