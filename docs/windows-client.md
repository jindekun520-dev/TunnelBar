# Windows 托盘客户端

macOS 上是菜单栏 App（TunnelBar.app），Windows 上对应的是**托盘客户端**：
右下角一个蓝色盾牌图标（与 Mac 版同款），右键菜单切换内网环境、看状态、设开机自启。

## 产物

```
私有隧道-Windows-x64-v<版本>.zip
└── 私有隧道-Windows-x64-v<版本>/
    ├── 私有隧道.exe    托盘主程序（GUI 子系统，双击不弹黑框）
    ├── client.exe      隧道转发核心（纯 Go，零外部依赖）
    ├── config.json     配置
    └── 使用说明.txt
```

解压后双击 `私有隧道.exe`。**四个文件要在同一目录**——托盘会按 exe 所在目录找 client 和配置。

## 托盘菜单

| 菜单项 | 作用 |
|---|---|
| 顶部状态行 | 当前站点 + 连接状态 + 池连接数（`[家里] 已连接 · 池 4/4`），只读 |
| 家里 / 办公网 | 单选切换。点一下：保存配置 → 用对应 `-site` 重启 client → 状态栏更新 |
| 查看状态 | 浏览器打开 `http://127.0.0.1:<statusPort>/status` |
| 查看日志 | 打开 `client.log`（SOCKS 建连、失败原因都在里面） |
| 开机自启 | 写/删注册表 `HKCU\...\Run`，不需要管理员权限 |
| 退出 | 杀掉 client 子进程，退出托盘 |

启动后自动连接 `config.json` 里 `activeSite` 指定的站点。

## 配置

```json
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
```

- `siteID` 为空 = 默认站点（家里）；`office` 对应办公网。要加新站点，在 `sites` 里加一项、home 端用同样的 `-site` 连 relay 即可。
- 改完配置后，托盘里切一次站点（或退出重开）生效。

## 代理怎么用

托盘在本机开 **SOCKS5：127.0.0.1:1080**：

```bat
curl --socks5-hostname 127.0.0.1:1080 http://10.10.1.91:18099/
ssh -o ProxyCommand="nc -X 5 -x 127.0.0.1:1080 %h %p" root@10.10.1.91
```

浏览器要手动设 SOCKS5 代理。`mstsc` 不支持 SOCKS，Windows 上远程桌面请用 Web 网关入口（浏览器里开，不受此限制）。

## 重新打包

在 Mac 上执行：

```bash
cd tunnel
python3 make_windows_icon.py          # 从 mac 图标源生成 .ico（同源，保证一致）
bash app/win/build-windows.sh         # 编译 + 配置 + 说明 + zip
```

产物在 `tunnel/app/win/dist/`。

- `client.exe` 由 `cmd/client` 交叉编译（`GOOS=windows GOARCH=amd64 CGO_ENABLED=0`）。
- 托盘程序在 `app/win/`（独立 Go 模块，`getlantern/systray` + `golang.org/x/sys`）。构建脚本用 `GOPROXY=off` 走本地模块缓存，离线可打。
- 图标 ico 由 `make_windows_icon.py` 复用 `make_app_icon.py` 的绘制函数生成，与 Mac 版是同一份像素；托盘运行时用 `go:embed` 把它编进 exe，不依赖外部文件。

已知限制：exe 文件本身在资源管理器里仍显示系统默认图标（Go 交叉编译不带 PE 资源，本机无 windres/rcedit 无法注入）。**托盘和菜单里显示的是正确同款图标**，这是用户实际看到的部分。要改 exe 文件图标，在 Windows 上用 Resource Hacker 之类的工具换即可。

## 为什么这样设计

托盘只管生命周期，隧道逻辑全在独立的 `client.exe`：

- client 是经过验证的二进制（站点、连接池、SOCKS、超时处理都在里面），不改它就不会引入回归。
- 托盘切站点 = 换 `-site` 参数重启子进程，逻辑简单、故障面小。
- 子进程以 `HideWindow` 启动，托盘本身是 GUI 子系统，全程不弹控制台。
- 两个 exe 只依赖 `kernel32.dll` + 系统自带 DLL，解压即用，不用装运行时。
