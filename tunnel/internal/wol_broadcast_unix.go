//go:build !windows

package internal

import (
	"net"
	"syscall"
)

// enableBroadcast 给 UDP socket 打开 SO_BROADCAST。
//
// Go 的 net 包在多数平台已经替我们开了，但这是**实现细节**，不是契约；
// 万一哪天没开，sendto 会直接 EACCES，现象是「静默失败」——所以这里自己来。
func enableBroadcast(c *net.UDPConn) {
	rc, err := c.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	})
}
