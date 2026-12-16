package main

// WebView2 主窗口：加载本地管理服务（127.0.0.1）里的嵌入页面。
// 窗口被用户关闭后不退出进程，转为托盘常驻；托盘「打开」重新创建窗口，
// 「退出」先 logout + 停隧道再结束进程。

import (
	"runtime"

	"github.com/jchv/go-webview2"
)

// runWebUI 在主线程跑 WebView2 窗口循环（阻塞，直到托盘请求退出）。
func runWebUI(a *app, apiBase string) {
	runtime.LockOSThread()

	reopen := make(chan struct{}, 1)
	quit := make(chan struct{}, 1)
	startTray(
		func() { select { case reopen <- struct{}{}: default: } },
		func() {
			select { case quit <- struct{}{}: default: }
			// 若主窗口还开着，先关掉它让 Run 返回，主循环才能看到 quit
			closeMainWindow()
		},
	)
	alog("托盘已启动")

	for {
		w := webview2.NewWithOptions(webview2.WebViewOptions{
			Debug:     false,
			AutoFocus: true,
			WindowOptions: webview2.WindowOptions{
				Title:  "私有隧道",
				Width:  1160,
				Height: 780,
				Center: true,
				IconId: 2,
			},
		})
		if w == nil {
			alog("WebView2 初始化失败（缺 WebView2 Runtime）")
			msgBox(appName, "未检测到 WebView2 运行时。\n\n请安装 Microsoft Edge WebView2 Runtime 后重试（Win10/11 一般自带，可到 https://developer.microsoft.com/microsoft-edge/webview2 下载）。")
			// 没有界面就只留托盘，等退出指令
			<-quit
			a.doLogout()
			a.runner.stop()
			return
		}
		w.Navigate(apiBase)
		w.Run() // 阻塞直到窗口被关闭
		alog("主窗口已关闭，转入托盘常驻")

		select {
		case <-reopen:
			alog("托盘请求重新打开主窗口")
		case <-quit:
			alog("托盘请求退出")
			a.doLogout()
			a.runner.stop()
			return
		}
	}
}
