#!/bin/bash
# Prints the release notes for a version: its CHANGELOG.md section, then the install block.
#   scripts/release-notes.sh 1.2.0
set -euo pipefail
cd "$(dirname "$0")/.."
v="${1#v}"

section="$(awk -v v="$v" '
  /^## / { inside = ($2 == v) ; next }
  inside { print }
' CHANGELOG.md)"
if [ -z "$(echo "$section" | tr -d '[:space:]')" ]; then
  echo "CHANGELOG.md has no section for $v" >&2
  exit 1
fi

printf '%s\n\n---\n\n' "$section"
cat <<'EOF'
### Install & Verify

1. Download the archive for your platform:
   - macOS (Apple Silicon + Intel): `SATOR-Gate-macos.zip`
   - Windows: `sator-gate-windows-amd64.zip` or `sator-gate-windows-arm64.zip`
   - Linux: `sator-gate-linux-amd64.tar.gz` or `sator-gate-linux-arm64.tar.gz`
   - Chrome extension: `sator-gate-extension.zip`
2. Verify checksums against `SHA256SUMS.txt`:
   ```bash
   shasum -a 256 -c SHA256SUMS.txt --ignore-missing
   ```
3. macOS: unzip `SATOR-Gate-macos.zip`, move `SATOR Gate.app` into `/Applications`, and open it.
4. Chrome extension: unzip `sator-gate-extension.zip`, open `chrome://extensions`, enable Developer mode, and load unpacked.
EOF
