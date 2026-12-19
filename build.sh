#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_NAME="ClaudeGuard.app"
mkdir -p "$ROOT_DIR/dist"
STAGE=$(mktemp -d "$ROOT_DIR/dist/build.XXXXXXXX")
BUILD_APP="$STAGE/$APP_NAME"

APP_VERSION=$(cd "$ROOT_DIR" && node --input-type=module -e 'import {APP_VERSION} from "./engine/version.mjs";process.stdout.write(APP_VERSION)')
MIN_MACOS="13.0"
TARGET_ARCH="${TARGET_ARCH:-$(uname -m)}"
case "$TARGET_ARCH" in
  arm64|x86_64) ;;
  *)
    echo "Unsupported TARGET_ARCH: $TARGET_ARCH (expected arm64 or x86_64)" >&2
    exit 1
    ;;
esac

mkdir -p "$BUILD_APP/Contents/MacOS"
mkdir -p "$BUILD_APP/Contents/Resources/engine/data"
mkdir -p "$BUILD_APP/Contents/Resources/ui"

# Only ship runtime assets. Local proxy profiles, snapshots and logs stay outside the app.
cp -X "$ROOT_DIR/engine/"*.mjs "$BUILD_APP/Contents/Resources/engine/"
cp -X "$ROOT_DIR/engine/data/mainland-ipv4.txt" "$BUILD_APP/Contents/Resources/engine/data/"
cp -X "$ROOT_DIR/engine/data/LICENSE" "$BUILD_APP/Contents/Resources/engine/data/"
cp -X "$ROOT_DIR/ui/"{index.html,static-messages.js,dynamic-messages.js,engine-messages.js,locale.js,app.js,styles.css} "$BUILD_APP/Contents/Resources/ui/"
cp -X "$ROOT_DIR/macos/ClaudeGuard.icns" "$BUILD_APP/Contents/Resources/ClaudeGuard.icns"

cat > "$BUILD_APP/Contents/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleExecutable</key>
  <string>ClaudeGuard</string>
  <key>CFBundleIconFile</key>
  <string>ClaudeGuard.icns</string>
  <key>CFBundleIdentifier</key>
  <string>local.claudeguard.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>ClaudeGuard</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${APP_VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${APP_VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>${MIN_MACOS}</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
</dict>
</plist>
EOF

swiftc \
  -O \
  -target "${TARGET_ARCH}-apple-macos${MIN_MACOS}" \
  -framework Cocoa \
  -framework WebKit \
  "$ROOT_DIR/macos/main.swift" \
  -o "$BUILD_APP/Contents/MacOS/ClaudeGuard"

codesign --force --deep --sign - "$BUILD_APP"

echo "Built: $BUILD_APP"
