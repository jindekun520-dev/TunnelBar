// 私有隧道 Windows 客户端。
//
// 主程序职责：
//   - 内置一个只监听 127.0.0.1 的 HTTP 管理服务（管理页面 + API）
//   - 打开一个 WebView2 独立窗口显示管理页面（现代卡片式仪表盘）
//   - 系统托盘常驻图标：打开管理窗口 / 退出
//   - 管理 client.exe 子进程（连接、切环境、账号凭据）
//
// 配置与凭据保存在 %APPDATA%\私有隧道\（config.json / creds.dat）。
package main

import (
	_ "embed"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/getlantern/systray"
	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

//go:embed app.ico
var iconBytes []byte

const appName = "私有隧道"

// webviewHandle 保存当前管理窗口句柄（用于托盘里再次打开）。
var (
	wvOnce  sync.Once
	wvMu    sync.Mutex
	wvWin   webview2.WebView
	authURL string

	instanceMutex windows.Handle
)

// openWindow 打开（或聚焦）管理窗口。窗口关闭后再次调用会新建一个。
func openWindow() {
	if authURL == "" {
		return
	}
	wvMu.Lock()
	if wvWin != nil {
		w := wvWin
		wvMu.Unlock()
		// 已有窗口：回到管理首页（在 WebView 线程上执行）
		w.Dispatch(func() { w.Navigate(authURL) })
		return
	}
	wvMu.Unlock()

	go func() {
		runtime.LockOSThread()
		// WebView2 需要独立线程的消息循环
		defer runtime.UnlockOSThread()
		w := webview2.NewWithOptions(webview2.WebViewOptions{
			Debug: false,
			WindowOptions: webview2.WindowOptions{
				Title:  "私有隧道 · 管理",
				Width:  1120,
				Height: 820,
				Center: true,
			},
			DataPath: filepath.Join(configDir(), "webview2"),
		})
		if w == nil {
			// 没装 WebView2 运行时：降级用系统浏览器打开管理页
			openBrowser(authURL)
			return
		}
		wvMu.Lock()
		wvWin = w
		wvMu.Unlock()
		w.Navigate(authURL)
		w.Run()
		wvMu.Lock()
		if wvWin == w {
			wvWin = nil
		}
		wvMu.Unlock()
	}()
}

func openBrowser(url string) {
	// 用系统默认浏览器打开
	_ = runCmd("rundll32", "url.dll,FileProtocolHandler", url)
}

func main() {
	// 单实例：命名互斥锁。已在运行时直接退出（第二个实例不重复起 client）。
	if h, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("Local\\TunnelBarPrivateTunnel")); err == nil {
		if windows.GetLastError() == windows.ERROR_ALREADY_EXISTS {
			// 已有实例在运行：安静退出
			os.Exit(0)
		}
		instanceMutex = h // 包级变量，保持句柄存活到进程结束
	}

	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Dir(exe)

	a := newApp(dir)

	// 启动本地管理 HTTP 服务（随机端口）
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatalf("管理服务监听失败: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	authURL = fmt.Sprintf("http://127.0.0.1:%d/", port)
	srv := &http.Server{Handler: a.handler()}
	go func() {
		_ = srv.Serve(ln)
	}()

	// 启动阶段：已登录（且当前环境有权限、有凭据）才自动连接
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

	// 托盘 + 管理窗口
	systray.Run(func() { onReady(a) }, func() {})
}

func onReady(a *app) {
	systray.SetIcon(iconBytes)
	systray.SetTitle(appName)
	systray.SetTooltip(appName)

	openItem := systray.AddMenuItem("打开管理窗口", "显示私有隧道管理面板")
	systray.AddSeparator()
	connectItem := systray.AddMenuItem("连接", "启动隧道")
	disconnectItem := systray.AddMenuItem("断开", "停止隧道")
	systray.AddSeparator()
	quitItem := systray.AddMenuItem("退出", "断开隧道并退出")

	// 默认打开管理窗口（用户双击/启动时看到仪表盘）
	openWindow()

	go func() {
		for range openItem.ClickedCh {
			openWindow()
		}
	}()
	go func() {
		for range connectItem.ClickedCh {
			a.mu.Lock()
			if a.cfg.LoggedIn != "" {
				p := a.cfg.activeSiteProfile()
				if a.siteAllowedLocked(p) {
					user, pass := a.creds.authCred(p.Relay, p.SiteID)
					if user != "" && pass != "" {
						_ = a.runner.start(startOptions{cfg: a.cfg, site: p, user: user, pass: pass})
					}
				}
			}
			a.mu.Unlock()
		}
	}()
	go func() {
		for range disconnectItem.ClickedCh {
			a.runner.stop()
		}
	}()
	go func() {
		for range quitItem.ClickedCh {
			a.runner.stop()
			systray.Quit()
		}
	}()
}

// ── 小工具 ─────────────────────────────────────────────────

func runCmd(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}
