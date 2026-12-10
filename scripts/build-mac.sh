#!/bin/bash
# Builds dist/SATOR Gate.app (Apple Silicon + Intel) and dist/SATOR-Gate-macos.zip.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${VERSION:-0.3.2}"
VERSION="${VERSION#v}"
APP="dist/SATOR Gate.app"
rm -rf "$APP" dist/SATOR-Gate-macos.zip build/mac build/icons
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/licenses" build/mac

go run ./tools/mkicons build/icons --sync-assets
iconutil -c icns build/icons/SatorGate.iconset -o "$APP/Contents/Resources/SatorGate.icns"

# Include GPL-3.0, NOTICE and bundled font SIL OFL licenses inside the app bundle.
cp LICENSE NOTICE internal/ui/panel/fonts/OFL-*.txt "$APP/Contents/Resources/licenses/"

for arch in arm64 amd64; do
  carch=$([ $arch = amd64 ] && echo x86_64 || echo arm64)
  CC="clang -arch $carch" CXX="clang++ -arch $carch" CGO_CXXFLAGS="-Wno-deprecated-literal-operator" \
  CGO_ENABLED=1 GOOS=darwin GOARCH=$arch MACOSX_DEPLOYMENT_TARGET=13.0 \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o build/mac/sator-gate-$arch ./cmd/sator-gate
done
lipo -create build/mac/sator-gate-arm64 build/mac/sator-gate-amd64 -output "$APP/Contents/MacOS/sator-gate"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>SATOR Gate</string>
  <key>CFBundleDisplayName</key><string>SATOR Gate</string>
  <key>CFBundleIdentifier</key><string>dev.sator.gate</string>
  <key>CFBundleExecutable</key><string>sator-gate</string>
  <key>CFBundleIconFile</key><string>SatorGate</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>© 2026 SATOR (GPL-3.0)</string>
</dict>
</plist>
EOF

codesign --force --deep --sign - "$APP"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
ditto "$APP" "$STAGE/SATOR Gate.app"
cp LICENSE NOTICE "$STAGE/"
(cd "$STAGE" && ditto -c -k --norsrc . "$OLDPWD/dist/SATOR-Gate-macos.zip")
echo "built $APP ($VERSION)"
