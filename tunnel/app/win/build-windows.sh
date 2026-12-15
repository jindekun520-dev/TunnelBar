#!/bin/bash
# 打包 Windows 客户端：托盘程序 + client + 默认配置 + 说明，产出 zip。
#
# 产物：tunnel/app/win/dist/私有隧道-Windows-x64-v<版本>.zip
# 依赖：Go 1.25+、Python3+Pillow（生成图标）、图标源 app/win/app.ico
set -euo pipefail

WIN_DIR="$(cd "$(dirname "$0")" && pwd)"
TUNNEL="$(cd "$WIN_DIR/../.." && pwd)"
DIST="$WIN_DIR/dist"
VER="$(cat "$TUNNEL/VERSION" 2>/dev/null || echo 0.0.0)"
PKG="私有隧道-Windows-x64-v${VER}"
ROOT="$DIST/$PKG"

rm -rf "$ROOT"
mkdir -p "$ROOT"

echo "▸ 生成图标（与 mac 同源）..."
python3 "$TUNNEL/make_windows_icon.py"

echo "▸ 编译 client.exe（隧道核心）..."
(
  cd "$TUNNEL"
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" -o "$ROOT/client.exe" ./cmd/client/
)

echo "▸ 编译托盘程序..."
(
  cd "$WIN_DIR"
  # -H=windowsgui：GUI 子系统，双击不弹黑色控制台窗口
  GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w -H=windowsgui" -o "$ROOT/私有隧道.exe" .
)

echo "▸ 写默认配置..."
cat > "$ROOT/config.json" <<'JSON'
{
  "relay": "223.112.238.68:7100",
  "key": "tunnel-secret-key-2026-jindekun!!",
  "socksPort": 1080,
  "pool": 4,
  "statusPort": 9908,
  "activeSite": "家里",
  "sites": [
    { "name": "家里", "siteID": "", "note": "10.10.1.0/24" },
    { "name": "办公网", "siteID": "office", "note": "192.168.112.0/24" }
  ]
}
JSON

echo "▸ 写使用说明..."
cat > "$ROOT/使用说明.txt" <<'TXT'
私有隧道 Windows 客户端 vVER
========================================

【怎么用】
1. 把整个文件夹解压到任意目录（建议 C:\Users\你的用户名\私有隧道），
   不要只把 exe 单独拿出来——client.exe 和 config.json 必须和主程序在同一目录。
2. 双击「私有隧道.exe」。右下角系统托盘会出现蓝色盾牌图标（与 Mac 版同款）。
3. 托盘图标右键菜单：
   - 顶部一行：当前连接状态 / 池连接数
   - 家里 / 办公网：点一下切换环境，隧道自动重连
   - 查看状态：浏览器打开本机状态接口
   - 查看日志：打开 client.log（排障用）
   - 开机自启：登录 Windows 后自动启动
   - 退出：断开隧道并退出

【代理设置】
本程序在本机 127.0.0.1:1080 开 SOCKS5 代理。需要访问内网的程序要配置走这个代理：
- 浏览器：设置 SOCKS5 代理 127.0.0.1:1080
- 远程桌面 mstsc：不支持 SOCKS，请用网关 Web 页面（已内置转发）或后续 TUN 版
- 命令行：curl --socks5-hostname 127.0.0.1:1080 http://内网地址

【改配置】
编辑 config.json：relay 是中继地址，key 是密钥，socksPort 是本地代理端口。
改完保存后，托盘右键切换一次站点（或退出重开）即生效。

【首次运行】
Windows 可能弹「Windows 保护了你的电脑」——点「更多信息」→「仍要运行」。
这是自签名/未购买代码签名证书导致的，不影响功能。

【文件说明】
私有隧道.exe   托盘主程序
client.exe     隧道转发核心
config.json    配置
client.log     运行日志（生成后才有）
TXT
sed -i "s/VER/$VER/" "$ROOT/使用说明.txt"

echo "▸ 打 zip（UTF-8 文件名，Windows 资源管理器不乱码）..."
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
            zi.flag_bits |= 0x800  # UTF-8 文件名标志
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, open(full, "rb").read())
PY

echo "▸ 完成："
ls -lh "$DIST/${PKG}.zip"
echo "  解压后目录：$ROOT"
