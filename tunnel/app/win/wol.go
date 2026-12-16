package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// ── WOL 网络唤醒（Windows） ──────────────────────────────────
//
// 与 Mac 版等价：
//  1. 本机对各网卡的定向广播地址发魔术包（6×FF + MAC×16）
//  2. 经隧道请 home 端代发：通过本机 SOCKS5 连到 home 的 WOL HTTP 接口 POST /wake

func parseMAC(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(":", "", "-", "", ".", "", " ", "", "\t", "").Replace(s)
	if len(cleaned) != 12 {
		return nil, errors.New("MAC 应为 12 位十六进制")
	}
	out := make([]byte, 6)
	for i := 0; i < 6; i++ {
		var b byte
		if _, err := fmt.Sscanf(cleaned[i*2:i*2+2], "%02x", &b); err != nil {
			return nil, err
		}
		out[i] = b
	}
	allZero := true
	for _, b := range out {
		if b != 0 {
			allZero = false
		}
	}
	if allZero {
		return nil, errors.New("MAC 不能全 0")
	}
	if out[0]&0x01 != 0 {
		return nil, errors.New("MAC 是组播/广播地址")
	}
	return out, nil
}

func macString(b []byte) string {
	p := make([]string, len(b))
	for i, x := range b {
		p[i] = fmt.Sprintf("%02x", x)
	}
	return strings.Join(p, ":")
}

func magicPacket(mac []byte) []byte {
	pkt := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		pkt = append(pkt, 0xFF)
	}
	for i := 0; i < 16; i++ {
		pkt = append(pkt, mac...)
	}
	return pkt
}

// localBroadcasts 计算本机各网卡的定向广播地址（10.0.0.1/24 -> 10.0.0.255）。
func localBroadcasts() []string {
	var out []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || ipnet.IP.IsLoopback() {
			continue
		}
		mask := ipnet.Mask
		if len(mask) < 4 {
			continue
		}
		b := make(net.IP, 4)
		for i := 0; i < 4; i++ {
			b[i] = ip[i] | ^mask[i]
		}
		s := b.String()
		if s == "255.255.255.255" {
			continue
		}
		if !containsStr(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// sendWOL 往广播地址发送魔术包（每地址 3 份）。
func sendWOL(mac []byte, hosts []string, port int) (sent int, used []string, errs []string) {
	pkt := magicPacket(mac)
	for _, host := range hosts {
		c, derr := net.DialTimeout("udp4", net.JoinHostPort(host, fmt.Sprint(port)), 2*time.Second)
		if derr != nil {
			errs = append(errs, host+"："+derr.Error())
			continue
		}
		ok := 0
		for i := 0; i < 3; i++ {
			if _, werr := c.Write(pkt); werr == nil {
				ok++
			}
			time.Sleep(120 * time.Millisecond)
		}
		c.Close()
		if ok > 0 {
			sent += ok
			used = append(used, host)
		} else {
			errs = append(errs, host+"：发送失败")
		}
	}
	return
}

// wakeViaTunnel 经隧道（本机 SOCKS5）请 home 端代发。
func wakeViaTunnel(socksPort int, endpoint string, mac []byte, port int) error {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("WOL 接口地址写法不对（应形如 127.0.0.1:9912）")
	}
	d := net.Dialer{Timeout: 8 * time.Second}
	raw, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort))
	if err != nil {
		return fmt.Errorf("隧道没通（client 的 SOCKS %d 没起来？）", socksPort)
	}
	defer raw.Close()
	c := raw
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))

	if err := socksConnect(c, host, portStr); err != nil {
		return err
	}
	body := fmt.Sprintf(`{"mac":%q,"port":%d}`, macString(mac), port)
	req := fmt.Sprintf("POST /wake HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		host, portStr, len(body), body)
	if _, err := c.Write([]byte(req)); err != nil {
		return fmt.Errorf("请求写不出去，隧道可能断了")
	}
	buf := make([]byte, 4096)
	n, _ := c.Read(buf)
	text := string(buf[:n])
	if !strings.Contains(text, " 200 ") {
		line := strings.SplitN(text, "\r\n", 2)[0]
		return fmt.Errorf("家里主机回了 %s", strings.TrimPrefix(line, "HTTP/1.1 "))
	}
	return nil
}

// socksConnect 在已连接的 TCP 上完成 SOCKS5 CONNECT 握手。
func socksConnect(c net.Conn, host, portStr string) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return errors.New("SOCKS5 协商失败")
	}
	var portNum int
	fmt.Sscanf(portStr, "%d", &portNum)

	req := []byte{5, 1, 0}
	if ip4 := net.ParseIP(host).To4(); ip4 != nil {
		req = append(req, 1)
		req = append(req, ip4...)
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(portNum))
	req = append(req, pb[:]...)
	if _, err := c.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return err
	}
	if hdr[0] != 5 || hdr[1] != 0 {
		return fmt.Errorf("SOCKS5 建连失败（码 %d）", hdr[1])
	}
	var addrLen int
	switch hdr[3] {
	case 1:
		addrLen = 4
	case 4:
		addrLen = 16
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		addrLen = int(l[0])
	default:
		return errors.New("SOCKS5 应答地址类型非法")
	}
	skip := make([]byte, addrLen+2)
	if _, err := io.ReadFull(c, skip); err != nil {
		return err
	}
	return nil
}
