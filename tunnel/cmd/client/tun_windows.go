//go:build windows

// TUN 全局直连模式（Windows）。
//
// 用 WinTUN 创建虚拟网卡，把指定网段的路由指进去，再用内嵌的用户态协议栈
// （gvisor netstack）解析其中的 TCP/UDP 流量，逐条转成隧道流。
// 需要管理员权限，且 wintun.dll 与可执行文件同目录。
package main

import (
	"fmt"
	"log"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"tunnel/internal"
)

const hostTunAddr = "198.18.0.1"

// tunManager 持有 WinTUN 设备与协议栈的生命周期。
type tunManager struct {
	tun    *internal.TUN
	nat    *internal.NAT
	dev    string
	mtu    int
	routes []string

	mu     sync.Mutex
	closed bool
	errMsg string
}

// isElevated 判断当前进程是否以管理员身份运行。
func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// startTUN 创建 WinTUN 设备、配置路由，并启动收发循环。需要管理员权限。
func startTUN(t *tunnel, routeSpec string, mtu int) (*tunManager, error) {
	if !isElevated() {
		return nil, fmt.Errorf("TUN 模式需要管理员权限（请以管理员身份运行）")
	}

	tun, err := internal.OpenTUN(0)
	if err != nil {
		return nil, err
	}
	dev := tun.Name()

	if err := internal.ConfigureIface(dev, mtu); err != nil {
		log.Printf("[tun] 设置 MTU 失败（继续）: %v", err)
	}
	// 给接口配本端地址
	if err := internal.AssignIPv4(dev, hostTunAddr); err != nil {
		tun.Close()
		return nil, err
	}
	log.Printf("[tun] 设备 %s 已就绪（MTU %d）", dev, mtu)

	nat, err := internal.NewNAT(func(target internal.Target, timeout time.Duration) (internal.TunnelStream, error) {
		return t.openTarget(target)
	}, mtu, openTO, lingerTO)
	if err != nil {
		tun.Close()
		return nil, err
	}

	m := &tunManager{tun: tun, nat: nat, dev: dev, mtu: mtu}

	for _, r := range strings.Split(routeSpec, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if err := internal.AddRoute(r, dev); err != nil {
			log.Printf("[tun] 路由 %s 添加失败: %v", r, err)
			continue
		}
		m.routes = append(m.routes, r)
		log.Printf("[tun] 路由 %s -> %s", r, dev)
	}
	if len(m.routes) == 0 {
		log.Printf("[tun] 警告：没有任何路由被接管，TUN 实际上不会承载流量")
	}

	tunSnapshot = func() *tunPayload {
		m.mu.Lock()
		defer m.mu.Unlock()
		st := m.nat.Stats()
		return &tunPayload{
			Enabled:    !m.closed,
			Device:     m.dev,
			MTU:        m.mtu,
			Routes:     m.routes,
			TCPTotal:   st.TCPTotal,
			UDPTotal:   st.UDPTotal,
			TCPActive:  st.TCPActive,
			UDPActive:  st.UDPActive,
			ICMPEchoes: st.ICMPEchoes,
			OutDrops:   st.OutDrops,
			Error:      m.errMsg,
		}
	}

	go m.pumpInbound()
	go m.pumpOutbound()
	return m, nil
}

// pumpInbound 从 WinTUN 读 IP 包送进协议栈。
func (m *tunManager) pumpInbound() {
	for {
		pkt, err := m.tun.ReceivePacket()
		if err != nil {
			if m.isClosed() {
				return
			}
			// 单个读错误不致命，稍等重试
			time.Sleep(50 * time.Millisecond)
			continue
		}
		m.nat.InjectInbound(pkt)
		m.tun.ReleasePacket(pkt)
	}
}

// pumpOutbound 把协议栈产出的 IP 包写回 WinTUN。
func (m *tunManager) pumpOutbound() {
	for pkt := range m.nat.Outbound() {
		if err := m.tun.SendPacket(pkt); err != nil {
			// 发送失败（如缓冲区满）不致命，丢包由上层协议自愈
			continue
		}
	}
}

func (m *tunManager) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

func (m *tunManager) setError(s string) {
	m.mu.Lock()
	m.errMsg = s
	m.mu.Unlock()
	log.Printf("[tun] %s", s)
}

// Close 关闭协议栈、删除路由并关闭设备。
func (m *tunManager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.mu.Unlock()

	m.nat.Close()
	m.tun.Close()
	for _, r := range m.routes {
		if err := internal.DelRoute(r); err != nil {
			log.Printf("[tun] 删除路由 %s 失败: %v", r, err)
		}
	}
	log.Printf("[tun] 已关闭，路由已清理")
}

// keep exec import used across builds
var _ = exec.Command
