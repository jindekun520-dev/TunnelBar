package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ── client.exe 子进程管理 ──────────────────────────────────

type runner struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	logFile *os.File
	dir     string // 程序目录（client.exe / tunnelctl.exe 所在）
	status  string
}

func newRunner(dir string) *runner {
	return &runner{dir: dir, status: "未连接"}
}

func (r *runner) clientPath() string {
	return filepath.Join(r.dir, "client.exe")
}

func (r *runner) tunnelctlPath() string {
	return filepath.Join(r.dir, "tunnelctl.exe")
}

func (r *runner) running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cmd != nil && r.cmd.Process != nil
}

func (r *runner) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
		_, _ = r.cmd.Process.Wait()
		r.cmd = nil
	}
	if r.logFile != nil {
		_ = r.logFile.Close()
		r.logFile = nil
	}
	r.status = "未连接"
}

type startOptions struct {
	cfg      *Config
	site     SiteProfile
	user     string
	pass     string
	labMode  bool
	debugLog bool
}

// start 启动 client.exe（带该环境的参数与凭据环境变量）。
func (r *runner) start(opt startOptions) error {
	r.stop()
	r.mu.Lock()
	defer r.mu.Unlock()

	clientPath := r.clientPath()
	if _, err := os.Stat(clientPath); err != nil {
		r.status = "缺少 client.exe"
		return fmt.Errorf("找不到 %s", clientPath)
	}

	cfg := opt.cfg
	relay := opt.site.Relay
	if relay == "" {
		relay = cfg.Relay
	}
	key := opt.site.Key
	if key == "" {
		key = cfg.effectiveKey()
	}
	args := []string{
		"-relay", relay,
		"-key", key,
		"-socks", strconv.Itoa(cfg.SocksPort),
		"-status", fmt.Sprintf("127.0.0.1:%d", cfg.StatusPort),
		"-pool", strconv.Itoa(cfg.Pool),
	}
	if len(cfg.Forwards) > 0 {
		args = append(args, "-forward", strings.Join(cfg.Forwards, ","))
	}
	if site := opt.site; site.SiteID != "" {
		args = append(args, "-site", site.SiteID)
	}
	if cfg.TunEnabled {
		routes := cfg.activeTunRoutes()
		if len(routes) == 0 {
			routes = opt.site.TunRoutes
		}
		args = append(args, "-tun",
			"-tun-routes", strings.Join(routes, ","),
			"-tun-mtu", strconv.Itoa(cfg.TunMTU))
	}
	args = append(args, "-v")

	// 日志文件
	logPath := filepath.Join(cfg.dir, "client.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		r.status = "打不开日志: " + err.Error()
		return err
	}

	cmd := exec.Command(clientPath, args...)
	cmd.Dir = cfg.dir
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdout = lf
	cmd.Stderr = lf

	// 凭据：与 Mac 版一致，走环境变量，不进命令行。
	env := os.Environ()
	if opt.user != "" {
		env = append(env, "TUNNEL_AUTH_USER="+opt.user)
	}
	if opt.pass != "" {
		env = append(env, "TUNNEL_AUTH_PASS="+opt.pass)
	}
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		r.status = "启动失败: " + err.Error()
		return err
	}
	r.cmd = cmd
	r.logFile = lf
	r.status = "连接中… " + opt.site.Name

	go func(c *exec.Cmd, f *os.File, name string) {
		err := c.Wait()
		_ = f.Close()
		r.mu.Lock()
		if r.cmd == c {
			r.cmd = nil
			if err != nil {
				r.status = "已断开 · " + name
			} else {
				r.status = "已停止 · " + name
			}
		}
		r.mu.Unlock()
	}(cmd, lf, opt.site.Name)

	return nil
}

func (r *runner) getStatus() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

// ── client status 查询 ────────────────────────────────────

type clientStatus struct {
	Protocol    int    `json:"protocol"`
	Relay       string `json:"relay"`
	Socks       string `json:"socks"`
	Ready       bool   `json:"ready"`
	PoolAlive   int    `json:"pool_alive"`
	PoolTotal   int    `json:"pool_total"`
	Active      int64  `json:"active"`
	Opened      uint64 `json:"opened"`
	TxBytes     uint64 `json:"tx_bytes"`
	RxBytes     uint64 `json:"rx_bytes"`
	Resets      uint64 `json:"resets"`
	Stalled     uint64 `json:"stalled"`
	Forwards    []string
	UptimeSec   int64  `json:"uptime_s"`
	PID         int    `json:"pid"`
	LastError   string `json:"last_error"`
	LastErrorAt int64  `json:"last_error_age_s"`
	FailCount   uint64 `json:"fail_count"`
	OKCount     uint64 `json:"ok_count"`
	AuthReq     bool   `json:"auth_required"`
	AuthUser    string `json:"auth_user"`
	AuthError   string `json:"auth_error"`
	Tun         *tunInfo `json:"tun"`
	Pool        []poolConn `json:"pool"`
}

type tunInfo struct {
	Enabled    bool     `json:"enabled"`
	Device     string   `json:"device"`
	MTU        int      `json:"mtu"`
	Routes     []string `json:"routes"`
	TCPTotal   int64    `json:"tcp_total"`
	UDPTotal   int64    `json:"udp_total"`
	TCPActive  int64    `json:"tcp_active"`
	UDPActive  int64    `json:"udp_active"`
	ICMPEchoes int64    `json:"icmp_replies"`
	OutDrops   uint64   `json:"outbound_drops"`
	Error      string   `json:"error"`
}

type poolConn struct {
	Index     int     `json:"i"`
	Alive     bool    `json:"alive"`
	Suspect   bool    `json:"suspect"`
	AgeS      int64   `json:"age_s"`
	IdleMs    int64   `json:"idle_ms"`
	RTTMs     float64 `json:"rtt_ms"`
	RTTAgeMs  int64   `json:"rtt_age_ms"`
	Active    int64   `json:"active"`
	Opened    uint64  `json:"opened"`
	TxBytes   uint64  `json:"tx_bytes"`
	RxBytes   uint64  `json:"rx_bytes"`
	Resets    uint64  `json:"resets"`
	Stalled   uint64  `json:"stalled"`
	Err       string  `json:"err"`
}

func fetchClientStatus(port int) *clientStatus {
	c := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/status", port))
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var st clientStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil
	}
	return &st
}

// ── tunnelctl 调用（登录 / 账号管理） ───────────────────────

type ctlAccount struct {
	User  string   `json:"user"`
	Sites []string `json:"sites"`
	Note  string   `json:"note,omitempty"`
}

type ctlResult struct {
	OK       bool         `json:"ok"`
	Error    string       `json:"error,omitempty"`
	Accounts []ctlAccount `json:"accounts,omitempty"`
	Login    *ctlAccount  `json:"login,omitempty"`
	Version  int          `json:"version,omitempty"`
}

type tunnelctl struct {
	dir string
}

// run 调 tunnelctl，env 里传密码（不进命令行）。
func (t *tunnelctl) run(args []string, env map[string]string) ctlResult {
	path := filepath.Join(t.dir, "tunnelctl.exe")
	if _, err := os.Stat(path); err != nil {
		return ctlResult{Error: "找不到 tunnelctl.exe"}
	}
	cmd := exec.Command(path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = append(os.Environ(), "PATH="+os.Getenv("PATH"))
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.Output()
	if err != nil {
		return ctlResult{Error: "tunnelctl 执行失败: " + err.Error()}
	}
	var r ctlResult
	if err := json.Unmarshal(out, &r); err != nil {
		return ctlResult{Error: "解析 tunnelctl 输出失败: " + err.Error()}
	}
	return r
}

func (t *tunnelctl) base(relay, key string) []string {
	return []string{"-relay", relay, "-key", key, "-timeout", "10s"}
}

func (t *tunnelctl) login(relay, key, user, pass string) ctlResult {
	args := append(t.base(relay, key), "login")
	return t.run(args, map[string]string{"TUNNEL_USER": user, "TUNNEL_PASS": pass})
}

func (t *tunnelctl) admin(relay, key, adminPass, op, user, pass string, sites []string, note string) ctlResult {
	args := append(t.base(relay, key), "admin", "-P", adminPass, op)
	if user != "" {
		args = append(args, "-u", user)
	}
	if len(sites) > 0 {
		args = append(args, "-s", strings.Join(sites, ","))
	}
	if note != "" {
		args = append(args, "-n", note)
	}
	if pass != "" {
		args = append(args, "-p", pass)
	}
	return t.run(args, nil)
}

// adminList 列出所有账号。
func (t *tunnelctl) adminList(relay, key, adminPass string) ctlResult {
	return t.admin(relay, key, adminPass, "list", "", "", nil, "")
}

// 结束时标记文件定位
var _ = filepath.Separator
