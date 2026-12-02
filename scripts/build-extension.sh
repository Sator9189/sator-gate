#!/bin/bash
# Packs extension/ together with LICENSE and NOTICE into dist/sator-gate-extension.zip.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p dist
rm -f dist/sator-gate-extension.zip
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp -R extension/. "$STAGE/"
cp LICENSE NOTICE "$STAGE/"
(cd "$STAGE" && zip -rq "$OLDPWD/dist/sator-gate-extension.zip" .)
echo "built dist/sator-gate-extension.zip"
