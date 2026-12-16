package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"
)

// appLog 是 Windows 客户端自身的启动/运行日志（与 client.log 分开）。
// 程序是 GUI 子系统，没有控制台，出问题只能靠它排查。
var (
	appLogMu   sync.Mutex
	appLogPath string
)

// initAppLog 打开/创建 %APPDATA%\私有隧道\app.log，并把 log 输出重定向过去。
func initAppLog(dir string) {
	appLogPath = filepath.Join(dir, "app.log")
	_ = os.MkdirAll(dir, 0o755)
	f, err := os.OpenFile(appLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		// 限制日志大小：超过 512KB 就清空重来
		if st, err2 := f.Stat(); err2 == nil && st.Size() > 512*1024 {
			_ = f.Truncate(0)
			_, _ = f.Seek(0, 0)
		}
		_ = f.Close()
	}
}

// alog 写一行日志（带时间）。
func alog(format string, args ...interface{}) {
	if appLogPath == "" {
		return
	}
	appLogMu.Lock()
	defer appLogMu.Unlock()
	f, err := os.OpenFile(appLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	msg := fmt.Sprintf(format, args...)
	_, _ = fmt.Fprintf(f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
}

// recoverAndLog 兜住 panic：写日志并（可选）弹消息框，然后退出，避免静默崩溃。
func recoverAndLog(where string) {
	if r := recover(); r != nil {
		alog("PANIC at %s: %v\n%s", where, r, string(debug.Stack()))
		if msgBoxFn != nil {
			msgBoxFn("私有隧道出错", fmt.Sprintf("%s: %v\n\n详情已写入 %s", where, r, appLogPath))
		}
	}
}

// msgBoxFn 由 tray.go 注入实现（避免 logging.go 依赖 UI 细节）。
var msgBoxFn func(title, text string)
