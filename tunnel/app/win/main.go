// 私有隧道 Windows 客户端（原生 Win32 界面，lxn/walk）。
//
// 主程序职责：
//   - 启动时先弹登录窗口（未登录不显示主界面），登录成功进入管理窗口
//   - 管理窗口：连接状态 / 环境切换 / 资产 / 端口转发 / 账号管理 / TUN / 开机自启 / 日志
//   - 右下角原生托盘图标（NotifyIcon）：打开管理窗口 / 退出
//   - 管理 client.exe 子进程（连接、切环境、账号凭据）
//
// 内置一个只监听 127.0.0.1 的 HTTP 管理服务（UI 走它读写状态）。
// 配置与凭据保存在 %APPDATA%\私有隧道\（config.json / creds.dat）。
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

const appName = "私有隧道"

var instanceMutex windows.Handle

func main() {
	// 单实例：命名互斥锁。已在运行时直接退出（第二个实例不重复起 client）。
	if h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("Local\\TunnelBarPrivateTunnel")); err == nil {
		if windows.GetLastError() == windows.ERROR_ALREADY_EXISTS {
			os.Exit(0)
		}
		instanceMutex = h
	}

	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Dir(exe)

	a := newApp(dir)

	// 本地管理 HTTP 服务（随机端口，仅 127.0.0.1）
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("管理服务监听失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	apiBase := fmt.Sprintf("http://127.0.0.1:%d/", port)
	srv := &http.Server{Handler: a.handler()}
	go func() { _ = srv.Serve(ln) }()

	api := newAPIClient(apiBase)

	// 启动阶段：已登录（且当前环境有权限、有凭据）就自动连接
	if a.cfg.AutoConnect && a.cfg.LoggedIn != "" {
		go func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			p := a.cfg.activeSiteProfile()
			if !a.siteAllowedLocked(p) {
				return
			}
			user, pass := a.creds.authCred(p.Relay, p.SiteID)
			if user != "" && pass != "" {
				_ = a.runner.start(startOptions{cfg: a.cfg, site: p, user: user, pass: pass})
			}
		}()
	}

	// 原生界面必须在主线程跑消息循环
	runtime.LockOSThread()
	runNativeUI(a, api)
}

// runNativeUI 创建主窗口（隐藏）、托盘，走「登录 → 主界面」流程。
func runNativeUI(a *app, api *apiClient) {
	walk.App().SetOrganizationName("TunnelBar")
	walk.App().SetProductName("私有隧道")

	ui := &nativeUI{api: api}
	ui.build() // 创建主窗口（先隐藏，登录后才显示）

	// 托盘图标
	setupTray(ui.main, ui, a)

	// 启动时若未登录，先弹登录窗口（未登录不显示主界面）
	if !ui.isLoggedIn() {
		if !runLoginNative(api) {
			os.Exit(0)
		}
	}
	ui.showAndRun()
}

// setupTray 右下角原生托盘图标。
func setupTray(mw *walk.MainWindow, ui *nativeUI, a *app) {
	ni, err := walk.NewNotifyIcon(mw)
	if err != nil {
		return
	}
	if icon, err := walk.NewIconFromResourceId(2); err == nil {
		_ = ni.SetIcon(icon)
	}
	_ = ni.SetToolTip(appName)

	// 左键单击：显示管理窗口
	ni.MouseDown().Attach(func(x, y int, button walk.MouseButton) {
		if button == walk.LeftButton {
			ui.showWindow()
		}
	})

	openAction := walk.NewAction()
	_ = openAction.SetText("打开管理窗口")
	openAction.Triggered().Attach(ui.showWindow)
	_ = ni.ContextMenu().Actions().Add(openAction)

	exitAction := walk.NewAction()
	_ = exitAction.SetText("退出")
	exitAction.Triggered().Attach(func() {
		a.runner.stop()
		walk.App().Exit(0)
	})
	_ = ni.ContextMenu().Actions().Add(exitAction)

	_ = ni.SetVisible(true)
	ui.tray = ni
}
