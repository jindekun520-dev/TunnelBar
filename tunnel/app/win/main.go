// TunnelBar Windows 托盘客户端。
//
// 这是 mac 菜单栏工具在 Windows 上的对应物：一个系统托盘图标 + 菜单，
// 管理一个 client.exe 子进程（真正的隧道转发）。菜单可切换站点（家里/办公网）、
// 断开、查看状态、开机自启、退出。配置从 exe 同目录 config.json 读取。
//
// 为什么用子进程而不是把 client 逻辑链进来：client 已经是独立的、经过验证的
// 二进制（SOCKS/TUN/连接池/站点全在里面），托盘只负责生命周期管理，职责清晰，
// 也避免把 client 的 main 改成库引入回归风险。

package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/getlantern/systray"
	"golang.org/x/sys/windows/registry"
)

//go:embed app.ico
var iconBytes []byte

const appName = "私有隧道"

type site struct {
	Name   string `json:"name"`
	SiteID string `json:"siteID"` // 空 = 默认站点（家里）
	// 每个站点可有独立的 TUN 路由段；Windows 默认不启用 TUN，保留字段以便将来扩展
	Note string `json:"note,omitempty"`
}

type config struct {
	Relay      string `json:"relay"`
	Key        string `json:"key"`
	SocksPort  int    `json:"socksPort"`
	Pool       int    `json:"pool"`
	StatusPort int    `json:"statusPort"`
	SiteActive string `json:"activeSite"`
	Sites      []site `json:"sites"`

	dir string // exe 所在目录（运行时填充，不序列化）
}

func defaultConfig() config {
	return config{
		Relay:      "223.112.238.68:7100",
		Key:        "tunnel-secret-key-2026-jindekun!!",
		SocksPort:  1080,
		Pool:       4,
		StatusPort: 9908,
		SiteActive: "家里",
		Sites: []site{
			{Name: "家里", SiteID: "", Note: "10.10.1.0/24"},
			{Name: "办公网", SiteID: "office", Note: "192.168.112.0/24"},
		},
	}
}

func loadConfig(dir string) config {
	cfg := defaultConfig()
	cfg.dir = dir
	path := filepath.Join(dir, "config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		_ = os.WriteFile(path, mustJSON(cfg), 0o600)
		return cfg
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		log.Printf("config.json 解析失败，使用默认配置: %v", err)
		cfg = defaultConfig()
		cfg.dir = dir
	}
	if cfg.SocksPort == 0 {
		cfg.SocksPort = 1080
	}
	if cfg.Pool == 0 {
		cfg.Pool = 4
	}
	if cfg.StatusPort == 0 {
		cfg.StatusPort = 9908
	}
	cfg.dir = dir
	return cfg
}

func (c config) activeSite() site {
	for _, s := range c.Sites {
		if s.Name == c.SiteActive {
			return s
		}
	}
	return c.Sites[0]
}

func (c config) save() {
	_ = os.WriteFile(filepath.Join(c.dir, "config.json"), mustJSON(c), 0o600)
}

func mustJSON(v interface{}) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

// ── client 子进程管理 ────────────────────────────────────────────

type runner struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	logFile *os.File
	cfg     *config // 与菜单共享同一份配置，切站点后状态显示同步更新
	status  string
}

func newRunner(cfg *config) *runner {
	return &runner{cfg: cfg, status: "未连接"}
}

func (r *runner) clientPath() string {
	// client.exe 与托盘 exe 同目录
	return filepath.Join(r.cfg.dir, "client.exe")
}

func (r *runner) start(s site) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
		_, _ = r.cmd.Process.Wait()
		r.cmd = nil
	}

	clientPath := r.clientPath()
	if _, err := os.Stat(clientPath); err != nil {
		r.status = "缺少 client.exe"
		return fmt.Errorf("找不到 %s", clientPath)
	}

	logPath := filepath.Join(r.cfg.dir, "client.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}

	args := []string{
		"-relay", r.cfg.Relay,
		"-key", r.cfg.Key,
		"-socks", strconv.Itoa(r.cfg.SocksPort),
		"-status", fmt.Sprintf("127.0.0.1:%d", r.cfg.StatusPort),
		"-pool", strconv.Itoa(r.cfg.Pool),
	}
	if s.SiteID != "" {
		args = append(args, "-site", s.SiteID)
	}
	args = append(args, "-v")

	cmd := exec.Command(clientPath, args...)
	// 隐藏子进程窗口，否则每次启动都会闪一个黑框
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.Dir = r.cfg.dir

	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		r.status = "启动失败: " + err.Error()
		return err
	}

	r.cmd = cmd
	r.logFile = lf
	r.status = "连接中… " + s.Name

	// 等待子进程退出后更新状态（不影响主 goroutine）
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
	}(cmd, lf, s.Name)

	return nil
}

func (r *runner) stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
		_, _ = r.cmd.Process.Wait()
		r.cmd = nil
	}
	r.status = "未连接"
}

func (r *runner) running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cmd != nil && r.cmd.Process != nil
}

func (r *runner) getStatus() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

// pollStatus 周期查 client 的 status 接口，更新托盘标题和状态菜单。
func pollStatus(r *runner, title *systray.MenuItem, refresh func()) {
	client := &http.Client{Timeout: 2 * time.Second}
	url := fmt.Sprintf("http://127.0.0.1:%d/status", r.cfg.StatusPort)
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if !r.running() {
			continue
		}
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		var st struct {
			Ready     bool `json:"ready"`
			PoolAlive int  `json:"pool_alive"`
			PoolTotal int  `json:"pool_total"`
			Opened    int  `json:"opened"`
		}
		err = json.NewDecoder(resp.Body).Decode(&st)
		_ = resp.Body.Close()
		if err != nil {
			continue
		}
		site := r.cfg.activeSite().Name
		if st.Ready {
			msg := fmt.Sprintf("[%s] 已连接 · 池 %d/%d", site, st.PoolAlive, st.PoolTotal)
			r.mu.Lock()
			r.status = msg
			r.mu.Unlock()
			systray.SetTooltip(appName + " · " + msg)
			title.SetTitle(msg)
			refresh()
		}
	}
}

// ── 开机自启（注册表 HKCU Run）──────────────────────────────────

const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

func isAutostart() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(appName)
	return err == nil && v != ""
}

func toggleAutostart(item *systray.MenuItem) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	if isAutostart() {
		_ = k.DeleteValue(appName)
		item.SetTitle("开机自启：关")
	} else {
		_ = k.SetStringValue(appName, `"`+exe+`"`)
		item.SetTitle("开机自启：开")
	}
}

// ── 托盘菜单 ────────────────────────────────────────────────────

func onReady() {
	systray.SetIcon(iconBytes)
	systray.SetTitle(appName)
	systray.SetTooltip(appName)

	exePath, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	cfg := loadConfig(filepath.Dir(exePath))
	r := newRunner(&cfg)

	title := systray.AddMenuItem("未连接", "当前状态")
	title.Disable()
	systray.AddSeparator()

	// 站点单选菜单
	siteItems := make([]*systray.MenuItem, len(cfg.Sites))
	for i, s := range cfg.Sites {
		label := s.Name
		if s.Note != "" {
			label += " — " + s.Note
		}
		siteItems[i] = systray.AddMenuItemCheckbox(label, "切换到 "+s.Name, s.Name == cfg.SiteActive)
	}
	systray.AddSeparator()

	statusItem := systray.AddMenuItem("查看状态", "打开本机状态接口")
	openLogItem := systray.AddMenuItem("查看日志", "打开 client.log")
	autostartItem := systray.AddMenuItem(
		func() string {
			if isAutostart() {
				return "开机自启：开"
			}
			return "开机自启：关"
		}(),
		"登录 Windows 后自动启动",
	)
	systray.AddSeparator()
	quitItem := systray.AddMenuItem("退出", "断开隧道并退出托盘")

	// 刷新标题与勾选
	refresh := func() {
		st := r.getStatus()
		title.SetTitle(st)
		for i, it := range siteItems {
			if cfg.Sites[i].Name == cfg.SiteActive {
				it.Check()
			} else {
				it.Uncheck()
			}
		}
	}

	// 每 3 秒轮询 client 状态
	go pollStatus(r, title, refresh)

	// 启动后自动连接上次站点
	if err := r.start(cfg.activeSite()); err != nil {
		title.SetTitle("启动失败：" + err.Error())
	}

	// 每个菜单项独立 goroutine 监听（systray 的 ClickedCh 是单向通知，
	// 逐项监听比单个 select 更适合数量可变的站点列表）。
	for i, item := range siteItems {
		go func(idx int, it *systray.MenuItem) {
			for range it.ClickedCh {
				switchSite(r, &cfg, cfg.Sites[idx], siteItems)
			}
		}(i, item)
	}
	go func() {
		for range statusItem.ClickedCh {
			_ = exec.Command("rundll32", "url.dll,FileProtocolHandler",
				fmt.Sprintf("http://127.0.0.1:%d/status", cfg.StatusPort)).Start()
		}
	}()
	go func() {
		for range openLogItem.ClickedCh {
			logPath := filepath.Join(cfg.dir, "client.log")
			if _, err := os.Stat(logPath); err == nil {
				_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", logPath).Start()
			}
		}
	}()
	go func() {
		for range autostartItem.ClickedCh {
			toggleAutostart(autostartItem)
		}
	}()
	go func() {
		for range quitItem.ClickedCh {
			r.stop()
			systray.Quit()
		}
	}()

	// onReady 返回后 systray 的消息循环继续跑；退出由上面的 goroutine 调 Quit 触发。
}

// switchSite 切换站点：保存配置、重启 client、更新勾选。
func switchSite(r *runner, cfg *config, target site, items []*systray.MenuItem) {
	cfg.SiteActive = target.Name
	cfg.save()
	for i, it := range items {
		if cfg.Sites[i].Name == target.Name {
			it.Check()
		} else {
			it.Uncheck()
		}
	}
	_ = r.start(target)
}

func main() {
	// 所有菜单项的 ClickedCh 统一收集，避免站点数变化时的分支地狱
	systray.Run(onReady, onExit)
}

func onExit() {}
