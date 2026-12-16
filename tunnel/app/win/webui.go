package main

// WebView2 主窗口：加载本地管理服务（127.0.0.1）里的嵌入页面。
//
// 退出模型（简单可靠，保证不留登录会话）：
//   - 用户点主窗口右上角 X，或托盘菜单「退出」（对主窗口发 WM_CLOSE），
//     都会让 w.Run() 返回 → 统一走 a.doLogout()（清登录态/凭据）+ 停隧道 + 进程退出。
//   - 托盘左键/「打开主窗口」：唤起已有主窗口（窗口存在时才会用到）。
//   - 托盘图标随进程退出自动消失。

import (
	"runtime"

	"github.com/jchv/go-webview2"
)

// runWebUI 在主线程跑 WebView2 窗口循环（阻塞，直到窗口关闭 → 登出退出）。
func runWebUI(a *app, apiBase string) {
	runtime.LockOSThread()

	// 托盘：左键/打开=唤起主窗口；退出=给主窗口发 WM_CLOSE（等效点 X）
	startTray(func() { focusExistingWindow() }, func() { closeMainWindow() })
	alog("托盘已启动")

	if w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  "私有隧道",
			Width:  1160,
			Height: 780,
			Center: true,
			IconId: 2,
		},
	}); w != nil {
		w.Navigate(apiBase)
		w.Run() // 阻塞：点 X 或托盘「退出」都会走到这里
	} else {
		alog("WebView2 初始化失败（缺 WebView2 Runtime）")
		msgBox(appName, "未检测到 WebView2 运行时。\n\n请安装 Microsoft Edge WebView2 Runtime 后重试（Win10/11 一般自带，可到 https://developer.microsoft.com/microsoft-edge/webview2 下载）。")
	}

	// 关闭主窗口 / 托盘退出 / 界面退出登录 → 统一：清登录态 + 停隧道
	alog("主窗口已关闭：退出登录并停止隧道")
	a.doLogout()
	a.runner.stop()
}
