# Windows 客户端（管理面板）

Windows 版与 Mac 版功能对齐，界面是**原生 Win32 控件窗口**（lxn/walk）：装完桌面有快捷方式，打开先弹**原生登录窗口**（未登录不显示主界面），登录成功进入管理窗口；右下角另有原生托盘图标常驻。

## 产物

```
private-tunnel/
├── 私有隧道-安装程序-v<版本>.exe    ← 双击安装（桌面快捷方式 + 开始菜单 + 卸载）
└── 私有隧道-Windows-x64-v<版本>.zip  ← 绿色版，解压即用
```

安装程序（NSIS）会装到 `C:\Program Files\私有隧道\`，创建桌面快捷方式、开始菜单项和卸载入口，卸载可从「设置 → 应用」里做。

两种方式目录里都包含：

| 文件 | 作用 |
|---|---|
| `私有隧道.exe` | 管理程序：原生 Win32 管理窗口 + 登录窗口 + 托盘（GUI 子系统，不弹黑框；图标已嵌入 exe 资源） |
| `client.exe` | 隧道转发核心（含 SOCKS、连接池、站点、WinTUN） |
| `tunnelctl.exe` | 登录 / 账号管理控制客户端 |
| `wintun.dll` | WinTUN 驱动库（TUN 全局直连用） |
| `config.json` | 配置（首次运行后落到 `%APPDATA%\私有隧道\`） |

配置与凭据存在 **`%APPDATA%\私有隧道\`**，不在安装目录（免管理员写权限）：

- `config.json` 配置
- `creds.dat` 用 Windows DPAPI 加密的账号/管理密码（等价 Mac 钥匙串，仅当前 Windows 用户可解）
- `client.log` 隧道日志

## 管理窗口能做什么

打开「私有隧道」→ 原生登录窗口 → 登录成功进入原生管理窗口（Tab 页）：

| 区域 | 功能 |
|---|---|
| 连接状态 | 状态灯、当前环境、连接池、活跃流、流量 收/发、延迟；**连接 / 断开 / 测试连通性** |
| 账号与登录 | 登录（relay + 账号 + 密码）、退出登录、**管理账号…**（账号列表 / 新建带「随机」初始密码 / 改密 / 改网络 / 删除 / 创建后一键复制「账号+密码+可访问网络」） |
| 环境 | 家里 / 办公网 等站点芯片，点一下切换（自动用新 `-site` 重启 client） |
| 内网资产 | 卡片列表（名称、地址、协议）；**打开**（https/http/ssh/smb/rdp/vnc）、**唤醒**（配了 MAC 的资产，WOL）、添加/编辑/删除 |
| 端口转发 | 添加/删除临时转发规则（`本地端口:目标主机:目标端口`），改完自动重启 client |
| 高级 | **全局直连（TUN，WinTUN）**开关、重建连接池、开机自启 |
| 日志 | 查看 `client.log`、重载配置 |

托盘（右下角蓝色盾牌）常驻：右键可「打开管理窗口 / 连接 / 断开 / 退出」。关掉管理窗口程序仍在托盘运行。

## 登录与账号（与 Mac 一致）

- relay 开了账号认证（`-auth-file`）后，客户端必须用账号登录。管理窗口「账号」区 → 登录 → 输入管理员发的账号密码 → 登录成功后自动建隧道；「环境」里只列出该账号有权限的网络。
- 管理员在「管理账号…」里输管理密码（首次输入后存 DPAPI）后即可远程建号/改密/绑网络/删除，不用改配置文件。
- 退出登录会清掉本机保存的账号凭据并断开隧道。

## 代理与全局直连

- **SOCKS5**：本机 `127.0.0.1:1080`。浏览器等不认 SOCKS 的程序配一下代理即可，或加端口转发。
- **全局直连（TUN）**：管理窗口「高级」区开启。用 WinTUN 驱动建虚拟网卡并接管 `tunRoutes` 里的网段，程序不用配代理。**需要以管理员身份运行程序**（否则 client 会报权限错误，管理窗口会显示）。
  - `wintun.dll` 必须与 `client.exe` 同目录（安装包/zip 已带）。
- `mstsc`（远程桌面）不支持 SOCKS，开 TUN 后可直接 `mstsc /v:内网IP`。

## 重新打包

在 Mac 上执行（需先 `brew install nsis` 生成 EXE 安装程序）：

```bash
cd tunnel
bash app/win/build-windows.sh
```

产物在 `tunnel/app/win/dist/`：绿色 zip + NSIS 安装程序 exe。

构建要点：
- `client.exe`、`tunnelctl.exe` 由 `cmd/` 交叉编译（`GOOS=windows GOARCH=amd64 CGO_ENABLED=0`）
- `私有隧道.exe` 在 `app/win/`（独立 Go 模块：`lxn/walk` 原生 Win32 控件，无 CGO）；exe 图标由 `rsrc` 生成 `rsrc_windows_amd64.syso` 嵌入（`go install github.com/akavel/rsrc@v0.10.2`）
- `wintun.dll` 来源：`tunnel/app/win/wintun-amd64.dll`（wintun.net 0.14.1 的 amd64 版）
- 安装脚本：`app/win/installer.nsi`（NSIS，Unicode，中文）
