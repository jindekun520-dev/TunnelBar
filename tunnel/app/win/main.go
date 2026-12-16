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
	"unsafe"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

const appName = "私有隧道"

// focusExistingWindow 找到已运行实例的窗口并前置显示；找不到返回 false。
func focusExistingWindow() bool {
	for _, title := range []string{"私有隧道 · 管理", "私有隧道 · 登录"} {
		hwnd, _, _ := procFindWindow.Call(0, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(title))))
		if hwnd != 0 {
			_, _, _ = procShowWindow.Call(hwnd, 9)   // SW_RESTORE
			_, _, _ = procSetForeground.Call(hwnd)
			return true
		}
	}
	return false
}

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	procFindWindow        = user32.NewProc("FindWindowW")
	procShowWindow        = user32.NewProc("ShowWindow")
	procSetForeground     = user32.NewProc("SetForegroundWindow")
)

// versionTag 由构建脚本通过 -ldflags "-X main.versionTag=vX.Y.Z" 注入。
var versionTag = "dev"

var instanceMutex windows.Handle

func main() {
	logDir := configDir()
	initAppLog(logDir)
	alog("启动：私有隧道 %s", versionTag)
	defer recoverAndLog("main")

	// 单实例：命名互斥锁。已在运行时直接退出（第二个实例不重复起 client）。
	if h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("Local\\TunnelBarPrivateTunnel")); err == nil {
		if windows.GetLastError() == windows.ERROR_ALREADY_EXISTS {
			alog("已有实例在运行，尝试唤起它的窗口")
			if !focusExistingWindow() {
				walk.MsgBox(nil, "私有隧道", "私有隧道已在运行，请查看右下角托盘图标。", walk.MsgBoxIconInformation)
			}
			os.Exit(0)
		}
		instanceMutex = h
	}

	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Dir(exe)

	alog("程序目录：%s", dir)
	a := newApp(dir)
	alog("配置目录：%s；已登录=%q 环境=%q", a.cfg.dir, a.cfg.LoggedIn, a.cfg.ActiveSite)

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
	alog("管理服务：%s", apiBase)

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
	alog("准备进入原生界面")
	runtime.LockOSThread()
	runNativeUI(a, api)
	alog("界面已退出")
}

// runNativeUI 创建主窗口（隐藏）、托盘，走「登录 → 主界面」流程。
func runNativeUI(a *app, api *apiClient) {
	msgBox = func(title, text string) { walk.MsgBox(nil, title, text, walk.MsgBoxIconError) }
	alog("runNativeUI: 开始创建主窗口")
	walk.App().SetOrganizationName("TunnelBar")
	walk.App().SetProductName("私有隧道")

	// 启动时若未登录，先弹登录窗口（此时主窗口还没创建，不会露在弹窗后面）
	if !a.cfgLoggedIn(api) {
		alog("未登录，弹出登录窗口")
		if !runLoginNative(api) {
			alog("用户取消登录，退出")
			os.Exit(0)
		}
		alog("登录成功")
	}

	// 登录后才创建主窗口 + 托盘
	ui := &nativeUI{api: api}
	ui.build()
	alog("主窗口已创建")
	setupTray(ui.main, ui, a)
	alog("托盘已创建")

	alog("进入消息循环")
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
		// 退出程序 = 退出登录：清登录态/凭据并断开隧道（下次打开需重新登录，与 Mac 版一致）
		_, _ = ui.api.post("api/account/logout", nil)
		a.runner.stop()
		walk.App().Exit(0)
	})
	_ = ni.ContextMenu().Actions().Add(exitAction)

	_ = ni.SetVisible(true)
	ui.tray = ni
}

// cfgLoggedIn 判断当前是否已登录（读配置里的 loggedInUser）。
func (a *app) cfgLoggedIn(_ *apiClient) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.LoggedIn != ""
}
