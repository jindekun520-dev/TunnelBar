package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// ── 配置模型（字段名与 Mac 版 config.json 保持一致，便于两边共享/迁移） ──

type Asset struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Scheme    string `json:"scheme"` // https / http / ssh / smb / rdp / vnc
	User      string `json:"user,omitempty"`
	LocalPort int    `json:"localPort,omitempty"`
	Note      string `json:"note,omitempty"`
	Enabled   bool   `json:"enabled"`
	MAC       string `json:"mac,omitempty"`
}

type ForwardMeta struct {
	Scheme string `json:"scheme,omitempty"`
	User   string `json:"user,omitempty"`
}

type SiteProfile struct {
	Name      string   `json:"name"`
	Relay     string   `json:"relay"`
	SiteID    string   `json:"siteID,omitempty"`
	Key       string   `json:"key,omitempty"`
	AuthUser  string   `json:"authUser,omitempty"`
	TunRoutes []string `json:"tunRoutes,omitempty"`
	Assets    []Asset  `json:"assets,omitempty"`
	Note      string   `json:"note,omitempty"`
}

type Config struct {
	Relay       string                 `json:"relay"`
	Key         string                 `json:"key"`
	SocksPort   int                    `json:"socksPort"`
	Pool        int                    `json:"pool"`
	StatusPort  int                    `json:"statusPort"`
	Forwards    []string               `json:"forwards,omitempty"`
	ForwardMeta map[string]ForwardMeta `json:"forwardMeta,omitempty"`
	Assets      []Asset                `json:"assets,omitempty"`
	AutoConnect bool                   `json:"autoConnect"`
	TunEnabled  bool                   `json:"tunEnabled"`
	TunRoutes   []string               `json:"tunRoutes,omitempty"`
	TunMTU      int                    `json:"tunMTU,omitempty"`
	Sites       []SiteProfile          `json:"sites,omitempty"`
	ActiveSite  string                 `json:"activeSite,omitempty"`
	AdminRelay  string                 `json:"adminRelay,omitempty"`
	LoggedIn    string                 `json:"loggedInUser,omitempty"`
	AuthSites   []string               `json:"authorizedSites,omitempty"`
	WolPort     int                    `json:"wolPort,omitempty"`
	WolBroad    []string               `json:"wolBroadcast,omitempty"`
	WolEndpoint string                 `json:"wolEndpoint,omitempty"`
	WolVia      bool                   `json:"wolViaTunnel"`
	// 本机自测（lab）用的端口，先保留
	LabRelayHome   int `json:"labRelayHome,omitempty"`
	LabRelayClient int `json:"labRelayClient,omitempty"`
	LabSocksPort   int `json:"labSocksPort,omitempty"`
	LabStatusPort  int `json:"labStatusPort,omitempty"`
	LabSitePort    int `json:"labSitePort,omitempty"`

	// 运行时：配置目录（不序列化）
	dir string `json:"-"`
}

func defaultConfig() Config {
	return Config{
		Relay:       "223.112.238.68:7100",
		Key:         "tunnel-secret-key-2026-jindekun!!",
		SocksPort:   1080,
		Pool:        6,
		StatusPort:  9908,
		AutoConnect: true,
		TunEnabled:  false,
		TunMTU:      1400,
		ActiveSite: "",
	}
}

// configDir 返回配置目录：%APPDATA%\私有隧道
func configDir() string {
	if d, err := os.UserConfigDir(); err == nil && d != "" {
		return filepath.Join(d, "私有隧道")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "AppData", "Roaming", "私有隧道")
}

func loadConfig(dir string) Config {
	cfg := defaultConfig()
	cfg.dir = dir
	_ = os.MkdirAll(dir, 0o755)
	path := filepath.Join(dir, "config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		// 兼容历史：exe 同目录的 config.json
		if exe, e := os.Executable(); e == nil {
			alt := filepath.Join(filepath.Dir(exe), "config.json")
			if d2, e2 := os.ReadFile(alt); e2 == nil {
				data = d2
			}
		}
	}
	if len(data) > 0 {
		if err := json.Unmarshal(data, &cfg); err != nil {
			cfg = defaultConfig()
		}
	}
	cfg.dir = dir
	// 补齐默认值
	if cfg.SocksPort == 0 {
		cfg.SocksPort = 1080
	}
	if cfg.Pool == 0 {
		cfg.Pool = 6
	}
	if cfg.StatusPort == 0 {
		cfg.StatusPort = 9908
	}
	if cfg.TunMTU == 0 {
		cfg.TunMTU = 1400
	}
	if cfg.WolPort == 0 {
		cfg.WolPort = 9
	}
	if cfg.WolEndpoint == "" {
		cfg.WolEndpoint = "127.0.0.1:9912"
	}
	// 兼容旧结构：sites 缺失或全无 siteID 时补默认站点
	if len(cfg.Sites) == 0 {
		cfg.Sites = []SiteProfile{{Name: "家里", Relay: cfg.Relay, SiteID: "", Note: "10.10.1.0/24"}}
	}
	for i := range cfg.Sites {
		if cfg.Sites[i].Relay == "" {
			cfg.Sites[i].Relay = cfg.Relay
		}
		// 旧配置里站点没写 tunRoutes：从 note 里的 CIDR 推断（Mac 的 note 就是 "10.10.1.0/24 · N 个资产"）
		if len(cfg.Sites[i].TunRoutes) == 0 {
			if rs := cidrsFromText(cfg.Sites[i].Note); len(rs) > 0 {
				cfg.Sites[i].TunRoutes = rs
			}
		}
	}
	if cfg.ActiveSite == "" {
		cfg.ActiveSite = cfg.Sites[0].Name
	}
	_ = os.WriteFile(path, mustJSON(cfg), 0o600)
	return cfg
}

func (c Config) activeSiteProfile() SiteProfile {
	for _, s := range c.Sites {
		if s.Name == c.ActiveSite {
			return s
		}
	}
	return c.Sites[0]
}

func (c Config) effectiveSiteID() string {
	if p := c.activeSiteProfile(); strings.TrimSpace(p.SiteID) != "" {
		return p.SiteID
	}
	return ""
}

// activeTunRoutes 返回当前环境应接管的网段。
// 以站点自己的 tunRoutes 为准；站点没配就没有（不再退回家里的默认段，避免串台）。
func (c Config) activeTunRoutes() []string {
	if p := c.activeSiteProfile(); len(p.TunRoutes) > 0 {
		return p.TunRoutes
	}
	return nil
}

func (c Config) effectiveKey() string {
	if p := c.activeSiteProfile(); strings.TrimSpace(p.Key) != "" {
		return p.Key
	}
	return c.Key
}

func (c Config) save() error {
	_ = os.MkdirAll(c.dir, 0o755)
	return os.WriteFile(filepath.Join(c.dir, "config.json"), mustJSON(c), 0o600)
}

func mustJSON(v interface{}) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return b
}

// cidrsFromText 从一段文字里抠出所有 IPv4 CIDR（用于兼容老配置的 note 字段）。
func cidrsFromText(text string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return r == ' ' || r == ',' || r == '，' || r == '、' || r == ';' || r == '\t' || r == '\n'
	}) {
		if strings.Contains(f, "/") {
			if _, _, err := net.ParseCIDR(f); err == nil {
				out = append(out, f)
			}
		}
	}
	return out
}
