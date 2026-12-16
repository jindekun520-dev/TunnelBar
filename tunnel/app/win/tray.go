package main

// 手绘托盘（Shell_NotifyIcon）：不依赖 walk，在独立 goroutine + 锁定线程里
// 跑自己的消息循环。左键单击打开主窗口，右键弹出「打开主窗口 / 退出」菜单。
// 退出前由调用方负责 logout + 停止隧道。

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ── Win32 常量 ──────────────────────────────────────────────

const (
	nimAdd       = 0
	nimDelete    = 2
	nifMessage   = 1
	nifIcon      = 2
	nifTip       = 4
	imageIcon    = 1
	lrDefaulting = 0x40 | 0x8000 // LR_DEFAULTSIZE | LR_SHARED

	wmTray        = 0x0500 + 777 // WM_APP + 777，托盘回调消息
	wmDestroy     = 0x0002
	wmClose       = 0x0010
	wmCommand     = 0x0111
	wmLButtonUp   = 0x0202
	wmRButtonUp   = 0x0205
	wmNull        = 0x0000
	wmUser        = 0x0400
	tpmReturnCmd  = 0x0100
	tpmRightBtn   = 0x0002
	mfString      = 0x0000
	mfSeparator   = 0x0800
	menuOpen      = 1
	menuQuit      = 2
	swShow        = 5
	csHredraw     = 0x0002
	csVredraw     = 0x0001
	colorWindow   = 5
	idcArrow      = 32512
	swHide        = 0
	swRestore     = 9
	mbOk          = 0x0
	mbIconError   = 0x10
	mbIconInfo    = 0x40
	mbSetForegnd  = 0x10000
)

// ── Win32 结构体 ────────────────────────────────────────────

type wPoint struct {
	X, Y int32
}

type wMsg struct {
	HWnd     windows.Handle
	Message  uint32
	WParam   uintptr
	LParam   uintptr
	Time     uint32
	Pt       wPoint
	LPrivate uint32
}

type wWndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     windows.Handle
	HIcon         windows.Handle
	HCursor       windows.Handle
	HbrBackground windows.Handle
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       windows.Handle
}

// NOTIFYICONDATAW（Vista+，含 GUID 字段，x64 下 584 字节）
type wNotifyIconData struct {
	CbSize           uint32
	HWnd             windows.Handle
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            windows.Handle
	SzTip            [128]uint16
	UState           uint32
	UStateVersion    uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     windows.Handle
}

// ── DLL ─────────────────────────────────────────────────────

var (
	dllShell32            = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIcon   = dllShell32.NewProc("Shell_NotifyIconW")
	dllUser32             = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassEx   = dllUser32.NewProc("RegisterClassExW")
	procCreateWindowEx    = dllUser32.NewProc("CreateWindowExW")
	procDefWindowProc     = dllUser32.NewProc("DefWindowProcW")
	procGetMessage        = dllUser32.NewProc("GetMessageW")
	procTranslateMessage  = dllUser32.NewProc("TranslateMessage")
	procDispatchMessage   = dllUser32.NewProc("DispatchMessageW")
	procPostQuitMessage   = dllUser32.NewProc("PostQuitMessage")
	procPostMessage       = dllUser32.NewProc("PostMessageW")
	procSendMessage       = dllUser32.NewProc("SendMessageW")
	procLoadImage         = dllUser32.NewProc("LoadImageW")
	procCreatePopupMenu   = dllUser32.NewProc("CreatePopupMenu")
	procAppendMenu        = dllUser32.NewProc("AppendMenuW")
	procTrackPopupMenu    = dllUser32.NewProc("TrackPopupMenu")
	procDestroyMenu       = dllUser32.NewProc("DestroyMenu")
	procGetCursorPos      = dllUser32.NewProc("GetCursorPos")
	procSetForeground     = dllUser32.NewProc("SetForegroundWindow")
	procLoadCursor        = dllUser32.NewProc("LoadCursorW")
	procShowWindowTray    = dllUser32.NewProc("ShowWindow")
	procSetWindowPosUser  = dllUser32.NewProc("SetWindowPos")
)

// ── 托盘状态 ────────────────────────────────────────────────

var (
	trayOnOpen  func()
	trayOnQuit  func()
	trayHwnd    windows.Handle
	trayWndProc = windows.NewCallback(trayWindowProc)
)

// startTray 启动托盘（非阻塞）。onOpen：打开主窗口；onQuit：退出程序。
func startTray(onOpen, onQuit func()) {
	trayOnOpen, trayOnQuit = onOpen, onQuit
	go trayLoop()
}

func trayLoop() {
	runtime.LockOSThread()

	var hinstance windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &hinstance)

	className, _ := windows.UTF16PtrFromString("TunnelTrayWnd")
	hcursor, _, _ := procLoadCursor.Call(0, uintptr(idcArrow))
	hicon, _, _ := procLoadImage.Call(
		uintptr(hinstance), 2, uintptr(imageIcon), 0, 0,
		uintptr(lrDefaulting)) // 资源 id=2：打包进 exe 的图标组
	wc := wWndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wWndClassEx{})),
		Style:         csHredraw | csVredraw,
		LpfnWndProc:   trayWndProc,
		HInstance:     hinstance,
		HIcon:         windows.Handle(hicon),
		HCursor:       windows.Handle(hcursor),
		HbrBackground: windows.Handle(colorWindow + 1),
		LpszClassName: className,
	}
	procRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))

	wndName, _ := windows.UTF16PtrFromString("私有隧道托盘")
	hwnd, _, _ := procCreateWindowEx.Call(
		0, uintptr(unsafe.Pointer(className)), uintptr(unsafe.Pointer(wndName)),
		0, // WS_OVERLAPPED，不显示
		0, 0, 0, 0, 0, 0, uintptr(hinstance), 0)
	trayHwnd = windows.Handle(hwnd)
	if hwnd == 0 {
		return
	}

	var nid wNotifyIconData
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = windows.Handle(hwnd)
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmTray
	nid.HIcon = windows.Handle(hicon)
	copyTip(nid.SzTip[:], appName)
	procShellNotifyIcon.Call(uintptr(nimAdd), uintptr(unsafe.Pointer(&nid)))

	// 消息循环
	var msg wMsg
	for {
		r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}

	// 清理托盘图标
	procShellNotifyIcon.Call(uintptr(nimDelete), uintptr(unsafe.Pointer(&nid)))
}

func trayWindowProc(hwnd, msg, wp, lp uintptr) uintptr {
	switch msg {
	case wmTray:
		switch lp & 0xffff {
		case wmLButtonUp:
			if trayOnOpen != nil {
				trayOnOpen()
			}
		case wmRButtonUp:
			trayShowMenu(hwnd)
		}
		return 0
	case wmCommand:
		switch wp & 0xffff {
		case menuOpen:
			if trayOnOpen != nil {
				trayOnOpen()
			}
		case menuQuit:
			if trayOnQuit != nil {
				trayOnQuit()
			}
		}
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProc.Call(hwnd, msg, wp, lp)
	return r
}

func trayShowMenu(hwnd uintptr) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	tOpen, _ := windows.UTF16PtrFromString("打开主窗口")
	tQuit, _ := windows.UTF16PtrFromString("退出")
	procAppendMenu.Call(menu, uintptr(mfString), menuOpen, uintptr(unsafe.Pointer(tOpen)))
	procAppendMenu.Call(menu, uintptr(mfSeparator), 0, 0)
	procAppendMenu.Call(menu, uintptr(mfString), menuQuit, uintptr(unsafe.Pointer(tQuit)))

	// TrackPopupMenu 前必须 SetForegroundWindow，否则点别处菜单不消失
	procSetForeground.Call(hwnd)
	var pt wPoint
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	r, _, _ := procTrackPopupMenu.Call(
		menu, uintptr(tpmReturnCmd|tpmRightBtn),
		uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
	procDestroyMenu.Call(menu)
	procPostMessage.Call(hwnd, uintptr(wmNull), 0, 0)

	switch int(r) {
	case menuOpen:
		if trayOnOpen != nil {
			trayOnOpen()
		}
	case menuQuit:
		if trayOnQuit != nil {
			trayOnQuit()
		}
	}
}

func copyTip(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		u = []uint16{0}
	}
	copy(dst, u)
}

// closeMainWindow 给 WebView2 主窗口发 WM_CLOSE（托盘退出时用，让 Run 返回）。
func closeMainWindow() {
	title, _ := windows.UTF16PtrFromString("私有隧道")
	hwnd, _, _ := procFindWindowGlobal.Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd != 0 {
		procSendMessage.Call(hwnd, uintptr(wmClose), 0, 0)
	}
}

// focusExistingWindow 唤起已运行实例的主窗口（单实例互斥用）。
func focusExistingWindow() bool {
	title, _ := windows.UTF16PtrFromString("私有隧道")
	hwnd, _, _ := procFindWindowGlobal.Call(0, uintptr(unsafe.Pointer(title)))
	if hwnd == 0 {
		return false
	}
	procShowWindowTray.Call(hwnd, uintptr(swRestore))
	procSetForeground.Call(hwnd)
	return true
}

var procFindWindowGlobal = dllUser32.NewProc("FindWindowW")

// msgBox 轻量弹窗（替代 walk.MsgBox；注入到 logging.go 的变量供 panic 兜底用）。
func msgBox(title, text string) {
	t, _ := windows.UTF16FromString(title)
	c, _ := windows.UTF16FromString(text)
	procMessageBox.Call(0, uintptr(unsafe.Pointer(&c[0])), uintptr(unsafe.Pointer(&t[0])),
		uintptr(mbOk|mbIconError|mbSetForegnd))
}

// msgBoxFn 由 logging.go 声明，这里在包初始化时注入实现。
func init() { msgBoxFn = msgBox }

var procMessageBox = dllUser32.NewProc("MessageBoxW")
