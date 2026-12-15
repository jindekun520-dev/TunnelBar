#!/bin/bash
# 编译并安装「隧道」启动台快捷方式 App。
# 主 TunnelBar 是菜单栏程序（LSUIElement），进不了启动台；这个普通 App 用同款图标，
# 点击后拉起主程序。产出安装到 /Applications/隧道.app。
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
TUNNEL="$(cd "$HERE/.." && pwd)"
OUT="${1:-/Applications/私有隧道.app}"
APP="$OUT"
BUILD="$TUNNEL/app/.build"

echo "▸ 编译启动器 ..."
mkdir -p "$BUILD"
swiftc -O -swift-version 5 \
  -target "$(uname -m)-apple-macosx12.0" \
  -o "$BUILD/tunnel-launcher" \
  "$HERE/TunnelBar/launcher.swift"

echo "▸ 组装 $APP ..."
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BUILD/tunnel-launcher" "$APP/Contents/MacOS/tunnel-launcher"
cp "$HERE/app.icns" "$APP/Contents/Resources/app.icns"

cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="0.0">
<dict>
    <key>CFBundleName</key>
    <string>私有隧道</string>
    <key>CFBundleDisplayName</key>
    <string>私有隧道</string>
    <key>CFBundleIdentifier</key>
    <string>com.jindekun.tunnelbar.launcher</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleExecutable</key>
    <string>tunnel-launcher</string>
    <key>CFBundleIconFile</key>
    <string>app.icns</string>
    <key>CFBundleIconName</key>
    <string>app</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true
echo "▸ 完成：$APP"
