//go:build windows

// Package internal: Windows WinTUN 设备封装。
//
// 与 macOS 的 utun 不同，WinTUN 通过驱动 + 会话读写 IP 包（ReceivePacket /
// SendPacket），不是文件描述符，因此这里封装成 TUN/Session 结构供上层使用。
// 需要管理员权限，且 wintun.dll 必须与可执行文件同目录（或系统搜索路径）。
package internal

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

// adapterName 是虚拟网卡在系统里的显示名（也是 netsh 里用的接口名）。
const adapterName = "私有隧道"

// TUN 是一个已打开的 WinTUN 适配器与会话。
type TUN struct {
	adapter *wintun.Adapter
	session wintun.Session
	name    string
	mu      sync.Mutex
	closed  bool
}

// OpenTUN 创建（或打开）一个 WinTUN 适配器并启动会话。需要管理员权限。
func OpenTUN(unit int) (*TUN, error) {
	adapter, err := wintun.CreateAdapter(adapterName, "Wintun", nil)
	if err != nil {
		// 已经存在时尝试打开
		if a2, err2 := wintun.OpenAdapter(adapterName); err2 == nil {
			adapter, err = a2, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("创建 WinTUN 适配器失败（需要管理员权限，且 wintun.dll 应在程序目录）: %w", err)
	}
	session, err := adapter.StartSession(wintun.RingCapacityMin)
	if err != nil {
		_ = adapter.Close()
		return nil, fmt.Errorf("启动 WinTUN 会话失败: %w", err)
	}
	return &TUN{adapter: adapter, session: session, name: adapterName}, nil
}

// Name 返回适配器名。
func (t *TUN) Name() string { return t.name }

// ReceivePacket 阻塞读取一个进入网卡的 IP 包。
func (t *TUN) ReceivePacket() ([]byte, error) {
	for {
		pkt, err := t.session.ReceivePacket()
		if err == nil {
			return pkt, nil
		}
		var we windows.Errno
		if errors.As(err, &we) && we == windows.ERROR_NO_MORE_ITEMS {
			// 缓冲区暂时为空：等可读事件，避免忙等占满 CPU
			ev := t.session.ReadWaitEvent()
			_, _ = windows.WaitForSingleObject(ev, windows.INFINITE)
			continue
		}
		return nil, err
	}
}

// ReleasePacket 释放一个已读取的包。
func (t *TUN) ReleasePacket(pkt []byte) { t.session.ReleaseReceivePacket(pkt) }

// SendPacket 把一个 IP 包写回网卡（即发给本机应用）。
func (t *TUN) SendPacket(pkt []byte) error {
	_, err := func() (int, error) {
		buf, err := t.session.AllocateSendPacket(len(pkt))
		if err != nil {
			return 0, err
		}
		copy(buf, pkt)
		t.session.SendPacket(buf)
		return 0, nil
	}()
	return err
}

// Close 关闭会话与适配器。接口随之消失，系统会回收其路由。
func (t *TUN) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	t.session.End()
	return t.adapter.Close()
}

// InterfaceNameForAddr 返回静态 IP 配置里要用的接口名（同 Name）。
// Windows 的 netsh 用接口显示名即可。

// ConfigureIface 设置接口 MTU（网卡在适配器创建后即存在，不需要 up 操作）。
func ConfigureIface(name string, mtu int) error {
	out, err := exec.Command("netsh", "interface", "ipv4", "set", "subinterface",
		name, fmt.Sprintf("mtu=%d", mtu), "store=active").CombinedOutput()
	if err != nil {
		// 先忽略 mtu 失败（有的 Windows 版本语法不同），不阻断后续流程
		return fmt.Errorf("设置 MTU 失败: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// AssignIPv4 给接口配置地址（点对点网段，用 32 位掩码）。
func AssignIPv4(name, addr string) error {
	// 先清掉可能残留的旧地址，避免“已存在”错误
	_, _ = exec.Command("netsh", "interface", "ipv4", "set", "address",
		name, "source=static", "address="+addr, "mask=255.255.255.255", "gateway=none", "store=active").CombinedOutput()
	out, err := exec.Command("netsh", "interface", "ipv4", "add", "address",
		name, addr, "255.255.255.255", "store=active").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "already exists") || strings.Contains(msg, "已存在") {
			return nil
		}
		// 回退：用 set address 强制配置
		out2, err2 := exec.Command("netsh", "interface", "ipv4", "set", "address",
			name, "static", addr, "255.255.255.255", "store=active").CombinedOutput()
		if err2 == nil {
			return nil
		}
		return fmt.Errorf("配置接口地址 %s 失败: %v: %s / %s", addr, err, msg, strings.TrimSpace(string(out2)))
	}
	return nil
}

// AddRoute 增加一条走指定接口的路由。dst 形如 10.0.0.0/24。
func AddRoute(dst, iface string) error {
	prefix, mask, err := splitCIDR(dst)
	if err != nil {
		return err
	}
	// netsh interface ipv4 add route <prefix>/<bits> "<iface>" <next-hop>
	// 用一个无路由意义的下一跳（0.0.0.0 在某些版本会被拒），这里用接口网关地址的写法：
	// netsh interface ipv4 add route 10.0.0.0/24 "私有隧道" 0.0.0.0 metric=1
	bits := maskBits(mask)
	out, err := exec.Command("netsh", "interface", "ipv4", "add", "route",
		fmt.Sprintf("%s/%d", prefix, bits), iface, "0.0.0.0", "metric=1", "store=active").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "already exists") || strings.Contains(msg, "已存在") || strings.Contains(msg, "exists") {
			return nil
		}
		return fmt.Errorf("添加路由 %s 失败: %v: %s", dst, err, msg)
	}
	return nil
}

// DelRoute 删除一条路由，忽略不存在的错误。
func DelRoute(dst string) error {
	prefix, mask, err := splitCIDR(dst)
	if err != nil {
		return err
	}
	bits := maskBits(mask)
	out, err := exec.Command("netsh", "interface", "ipv4", "delete", "route",
		fmt.Sprintf("%s/%d", prefix, bits), adapterName, "store=active").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "not found") || strings.Contains(msg, "找不到") || strings.Contains(msg, "不存在") {
			return nil
		}
		return fmt.Errorf("删除路由 %s 失败: %v: %s", dst, err, msg)
	}
	return nil
}

// HasRoute 判断某条路由当前是否指向指定接口。
func HasRoute(dst, iface string) bool {
	prefix, mask, err := splitCIDR(dst)
	if err != nil {
		return false
	}
	bits := maskBits(mask)
	out, err := exec.Command("netsh", "interface", "ipv4", "show", "route").Output()
	if err != nil {
		return false
	}
	want := fmt.Sprintf("%s/%d", prefix, bits)
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, want) && strings.Contains(line, iface) {
			return true
		}
	}
	return false
}

func maskBits(mask string) int {
	bits := 0
	ip := net.ParseIP(mask).To4()
	if ip == nil {
		return 0
	}
	for _, b := range ip {
		for i := 0; i < 8; i++ {
			if b&(0x80>>i) == 0 {
				return bits
			}
			bits++
		}
	}
	return bits
}

// splitCIDR 把 10.0.0.0/24 拆成 10.0.0.0 与 255.255.255.0。
func splitCIDR(dst string) (string, string, error) {
	parts := strings.SplitN(dst, "/", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("路由格式应为 网段/前缀，实际 %q", dst)
	}
	_, ipnet, err := net.ParseCIDR(dst)
	if err != nil {
		return "", "", fmt.Errorf("解析路由 %q 失败: %v", dst, err)
	}
	mask := fmt.Sprintf("%d.%d.%d.%d", ipnet.Mask[0], ipnet.Mask[1], ipnet.Mask[2], ipnet.Mask[3])
	return parts[0], mask, nil
}
