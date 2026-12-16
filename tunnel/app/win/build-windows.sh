#!/bin/bash
# 打包 Windows 客户端（管理面板版）：
#   私有隧道.exe    管理程序（WebView2 管理窗口 + 托盘常驻）
#   client.exe      隧道转发核心（含 WinTUN 支持）
#   tunnelctl.exe   账号登录 / 账号管理控制客户端
#   wintun.dll      WinTUN 驱动库（TUN 全局直连用）
# 产出：
#   dist/私有隧道-Windows-x64-v<版本>/…            绿色版目录
#   dist/私有隧道-Windows-x64-v<版本>.zip          绿色版压缩包
#   dist/私有隧道-安装程序-v<版本>.exe              NSIS 安装程序（桌面快捷方式 + 开始菜单 + 卸载）
#
# 依赖：Go 1.25+、Python3、makensis（brew install nsis）
set -euo pipefail

WIN_DIR="$(cd "$(dirname "$0")" && pwd)"
TUNNEL="$(cd "$WIN_DIR/../.." && pwd)"
DIST="$WIN_DIR/dist"
VER="$(cat "$TUNNEL/VERSION" 2>/dev/null || echo 0.0.0)"
PKG="私有隧道-Windows-x64-v${VER}"
ROOT="$DIST/$PKG"
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

rm -rf "$ROOT"
mkdir -p "$ROOT"

echo "▸ 生成图标（与 mac 同源）..."
python3 "$TUNNEL/make_windows_icon.py" >/dev/null 2>&1 || true

echo "▸ 编译 client.exe（隧道核心，含 WinTUN）..."
(
  cd "$TUNNEL"
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" -o "$ROOT/client.exe" ./cmd/client/
)

echo "▸ 编译 tunnelctl.exe（登录/账号管理控制端）..."
(
  cd "$TUNNEL"
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" -o "$ROOT/tunnelctl.exe" ./cmd/tunnelctl/
)

echo "▸ 生成 exe 图标资源（rsrc → rsrc_windows_amd64.syso）..."
(
  cd "$WIN_DIR"
  RSRC=""
  if command -v rsrc >/dev/null 2>&1; then RSRC="rsrc"; elif [ -x "$HOME/go/bin/rsrc" ]; then RSRC="$HOME/go/bin/rsrc"; fi
  if [ -n "$RSRC" ]; then
    "$RSRC" -arch amd64 -ico app.ico -o rsrc_windows_amd64.syso -manifest app.manifest >/dev/null 2>&1 || echo "  ⚠️ rsrc 生成失败（exe 图标可能仍为默认）"
  else
    echo "  ⚠️ 未找到 rsrc（go install github.com/akavel/rsrc@v0.10.2），exe 图标可能仍为默认"
  fi
)

echo "▸ 编译 私有隧道.exe（管理面板 + 托盘，内嵌图标资源）..."
(
  cd "$WIN_DIR"
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w -H=windowsgui -X main.versionTag=v${VER}" -o "$ROOT/私有隧道.exe" .
)

echo "▸ 放入 wintun.dll..."
cp "$WIN_DIR/wintun-amd64.dll" "$ROOT/wintun.dll"

echo "▸ 写默认配置..."
cat > "$ROOT/config.json" <<'JSON'
{
  "relay": "223.112.238.68:7100",
  "key": "tunnel-secret-key-2026-jindekun!!",
  "socksPort": 1080,
  "pool": 6,
  "statusPort": 9908,
  "autoConnect": true,
  "tunEnabled": false,
  "tunRoutes": ["10.10.1.0/24"],
  "tunMTU": 1400,
  "activeSite": "家里",
  "sites": [
    { "name": "家里", "relay": "223.112.238.68:7100", "siteID": "", "note": "10.10.1.0/24", "tunRoutes": ["10.10.1.0/24"] },
    { "name": "办公网", "relay": "223.112.238.68:7100", "siteID": "office", "note": "192.168.112.0/24", "tunRoutes": ["192.168.112.0/24"] }
  ]
}
JSON

echo "▸ 写使用说明..."
cat > "$ROOT/使用说明.txt" <<TXT
私有隧道 Windows 客户端 v${VER}
========================================

【安装】
双击「私有隧道-安装程序-v${VER}.exe」，按向导安装。装完桌面会出现「私有隧道」快捷方式。
（绿色版：解压后双击 私有隧道.exe，四个文件须在同一目录）

【登录与连接】
1. 打开「私有隧道」→ 先出现登录页：输入管理员分配的账号密码，
   登录成功后才能看到其他功能页面（未登录时其他功能在服务端锁死）。
2. 登录即自动建立隧道，并切到该账号有权限的网络环境。
3. 「连接状态」页可随时 连接 / 断开 / 测试连通性 / 刷新，并可在「环境切换」卡片里
   一键切换有权限的网络（切换即自动重连）。

【主要页面】
- 连接状态：隧道状态、连接池、活跃流、流量、延迟一览。
- 内网资产：添加内网机器（地址 / 端口 / 协议），点「打开」用系统默认程序连；
  配了 MAC 的资产可点「唤醒」（WOL）。
- 端口转发：浏览器等不认 SOCKS 的程序，加一条 本地端口:目标主机:目标端口。
- 高级设置：TUN 全局直连、开机自启、连接池重建、账号管理（管理密码解锁）。
- 运行日志：client.exe 运行日志，可自动刷新。

【代理与全局直连】
- 本机 SOCKS5：127.0.0.1:1080（浏览器等配 SOCKS5 代理即可）
- 全局直连（TUN）：在「高级设置」开启，网段跟随当前环境（不串台），
  需以管理员身份运行本程序（用 WinTUN 驱动接管路由）。

【退出即退出登录】
- 点主窗口右上角 X、托盘菜单「退出」、或界面里的「退出登录」，
  都会清除登录态与凭据并断开隧道——下次打开必须重新登录。
- 托盘：右下角蓝色盾牌图标常驻，左键唤起主窗口，右键「打开主窗口 / 退出」。
关闭主窗口不会退出程序（转托盘常驻）。

【界面说明】
界面基于系统自带 WebView2 渲染（Win10/11 一般自带）。如提示缺 WebView2 运行时，
到 https://developer.microsoft.com/microsoft-edge/webview2 下载安装即可。
TXT

echo "▸ 打 zip（UTF-8 文件名）..."
rm -f "$DIST/${PKG}.zip"
python3 - "$DIST" "$PKG" <<'PY'
import os, sys, zipfile
dist, pkg = sys.argv[1], sys.argv[2]
root = os.path.join(dist, pkg)
with zipfile.ZipFile(os.path.join(dist, pkg + ".zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for dirpath, dirs, files in os.walk(root):
        dirs.sort(); files.sort()
        for f in files:
            full = os.path.join(dirpath, f)
            arc = os.path.relpath(full, dist)
            zi = zipfile.ZipInfo(arc)
            zi.flag_bits |= 0x800
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, open(full, "rb").read())
PY

echo "▸ 生成 NSIS 安装程序..."
if command -v makensis >/dev/null 2>&1; then
  NSIS_OUT="$DIST/私有隧道-安装程序-v${VER}.exe"
  makensis -V2 -DVERSION="$VER" -DSRCDIR="$ROOT" -DOUTFILE="$NSIS_OUT" -DICON="$WIN_DIR/app.ico" "$WIN_DIR/installer.nsi"
  echo "  安装程序：$NSIS_OUT"
else
  echo "⚠️  未找到 makensis（brew install nsis），跳过 EXE 安装程序，仅保留 zip"
fi

echo "▸ 完成："
ls -lh "$DIST/${PKG}.zip" 2>/dev/null || true
[ -f "$DIST/私有隧道-安装程序-v${VER}.exe" ] && ls -lh "$DIST/私有隧道-安装程序-v${VER}.exe"
echo "  绿色版目录：$ROOT"
