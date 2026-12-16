package main

// 管理员权限检测：TUN（WinTUN 驱动）必须有管理员权限才能创建虚拟网卡。
// 界面用它给出明确提示，避免「开了 TUN 却没反应」的困惑。

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// isAdmin 当前进程令牌是否带管理员（提权）标记。
func isAdmin() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()

	var elevation uint32
	var retLen uint32
	err := windows.GetTokenInformation(
		token,
		windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevation)),
		uint32(unsafe.Sizeof(elevation)),
		&retLen,
	)
	return err == nil && elevation != 0
}
