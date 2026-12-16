// 私有隧道 Windows 客户端（WebView2 界面 + 手绘托盘）。
//
// 主程序职责：
//   - 启动本地管理 HTTP 服务（127.0.0.1 随机端口），UI 是嵌入页面，走它读写状态
//   - WebView2 主窗口：未登录先显示登录页，登录成功才能看到其他页面与功能（服务端 authGate 双保险）
//   - 手绘 Win32 托盘：左键打开主窗口，右键「打开主窗口 / 退出」；退出 = 退出登录
//   - 管理 client.exe 子进程（连接、切环境、账号凭据）
//
// 配置与凭据保存在 %APPDATA%\私有隧道\（config.json / creds.dat）。
package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const appName = "私有隧道"

var (
	user32         = windows.NewLazySystemDLL("user32.dll")
	procFindWindow = user32.NewProc("FindWindowW")
	procShowWindow = user32.NewProc("ShowWindow")
	procSetFg      = user32.NewProc("SetForegroundWindow")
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
				t, _ := windows.UTF16FromString(appName)
				c, _ := windows.UTF16FromString("私有隧道已在运行，请查看右下角托盘图标。")
				procMessageBox.Call(0, uintptr(unsafe.Pointer(&c[0])), uintptr(unsafe.Pointer(&t[0])),
					uintptr(mbOk|mbIconInfo|mbSetForegnd))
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

	// WebView2 界面必须在主线程跑消息循环
	alog("准备进入 WebView2 界面")
	runWebUI(a, apiBase)
	alog("界面已退出")
}
