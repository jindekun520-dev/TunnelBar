//go:build windows

package internal

import (
	"net"
	"syscall"
)

// enableBroadcast Windows 版。client 在 Windows 下用不到 WOL，
// 这里只保证 internal 包能交叉编译通过；home（Linux）才是真正发魔术包的一端。
func enableBroadcast(c *net.UDPConn) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	})
}
