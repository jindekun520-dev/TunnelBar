package main

import (
	"crypto/rand"
	_ "embed" // //go:embed 嵌入 []byte 时按规范需空导入
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// indexHTML 嵌入式管理页面（WebView2 加载它）。
//
//go:embed web/index.html
var indexHTML []byte

// app 是 Windows 管理后端的核心状态。
type app struct {
	dir    string // 程序目录（client.exe / tunnelctl.exe 所在）
	cfgDir string // 配置目录（config.json / creds.dat / client.log）

	mu     sync.Mutex
	cfg    *Config
	creds  *credStore
	runner *runner
	ctl    *tunnelctl

	lastStatus *clientStatus
}

func newApp(dir string) *app {
	cfgDir := configDir()
	cfg := loadConfig(cfgDir)
	a := &app{
		dir:    dir,
		cfgDir: cfgDir,
		cfg:    &cfg,
		creds:  loadCreds(cfgDir),
		runner: newRunner(dir),
		ctl:    &tunnelctl{dir: dir},
	}
	return a
}

// ── HTTP 路由 ────────────────────────────────────────────────

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexHTML)
	})
	mux.HandleFunc("/api/state", a.apiState)
	mux.HandleFunc("/api/connect", a.apiConnect)
	mux.HandleFunc("/api/disconnect", a.apiDisconnect)
	mux.HandleFunc("/api/site", a.apiSite)
	mux.HandleFunc("/api/account/login", a.apiLogin)
	mux.HandleFunc("/api/account/logout", a.apiLogout)
	mux.HandleFunc("/api/account/list", a.apiAcctList)
	mux.HandleFunc("/api/account/add", a.apiAcctAdd)
	mux.HandleFunc("/api/account/pass", a.apiAcctPass)
	mux.HandleFunc("/api/account/sites", a.apiAcctSites)
	mux.HandleFunc("/api/account/del", a.apiAcctDel)
	mux.HandleFunc("/api/asset/save", a.apiAssetSave)
	mux.HandleFunc("/api/asset/del", a.apiAssetDel)
	mux.HandleFunc("/api/asset/open", a.apiAssetOpen)
	mux.HandleFunc("/api/asset/wake", a.apiAssetWake)
	mux.HandleFunc("/api/forward/add", a.apiForwardAdd)
	mux.HandleFunc("/api/forward/del", a.apiForwardDel)
	mux.HandleFunc("/api/tun", a.apiTun)
	mux.HandleFunc("/api/autostart", a.apiAutostart)
	mux.HandleFunc("/api/test", a.apiTest)
	mux.HandleFunc("/api/pool/rebuild", a.apiPoolRebuild)
	mux.HandleFunc("/api/config/reload", a.apiConfigReload)
	mux.HandleFunc("/api/log", a.apiLog)
	mux.HandleFunc("/api/quit", a.apiQuit)
	return a.authGate(mux)
}

// authGate 是接口级门禁：未登录时只放行登录相关接口和状态查询，其余一律 401。
// 这样即使绕过前端，「登录成功后才能使用其他功能」也在服务端成立。
func (a *app) authGate(next http.Handler) http.Handler {
	open := map[string]bool{
		"/":                   true,
		"/api/state":          true,
		"/api/account/login":  true,
		"/api/account/logout": true,
		"/api/quit":           true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if open[r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}
		a.mu.Lock()
		loggedIn := a.cfg.LoggedIn != ""
		a.mu.Unlock()
		if !loggedIn {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"请先登录账号"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(r.Body).Decode(v)
}

// ── 状态 ─────────────────────────────────────────────────────

type stateResp struct {
	Config     *Config       `json:"config"`
	Status     *clientStatus `json:"status"`
	Running    bool          `json:"running"`
	ActiveName string        `json:"activeName"`
	AuthCred   bool          `json:"authCred"` // 当前环境是否有已存凭据
	AutoStart  bool          `json:"autoStart"`
	ConfigPath string        `json:"configPath"`
	HasAdmin   bool          `json:"hasAdmin"` // 是否已存管理密码
	TunError   string        `json:"tunError,omitempty"`
	Version    string        `json:"version"`
	IsAdmin    bool          `json:"isAdmin"` // 当前进程是否管理员权限（TUN 必需）
}

func (a *app) apiState(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	cfg := a.cfg
	running := a.runner.running()
	a.mu.Unlock()

	st := fetchClientStatus(cfg.StatusPort)
	if st != nil {
		a.mu.Lock()
		a.lastStatus = st
		a.mu.Unlock()
	}
	p := cfg.activeSiteProfile()
	user, pass := a.creds.authCred(p.Relay, p.SiteID)
	resp := stateResp{
		Config:     cfg,
		Status:     st,
		Running:    running,
		ActiveName: cfg.ActiveSite,
		AuthCred:   user != "" && pass != "",
		AutoStart:  isAutostart(),
		ConfigPath: filepath.Join(cfg.dir, "config.json"),
		HasAdmin:   a.creds.get("admin-password") != "",
		Version:    versionTag,
		IsAdmin:    isAdmin(),
	}
	if cfg.TunEnabled && (st == nil || st.Tun == nil) {
		resp.TunError = lastTunError(cfg.dir)
	}
	writeJSON(w, resp)
}

// siteAllowed 判断已登录账号是否有权访问某站点。
// 授权列表为空 = 全权限（与 relay 语义一致）；未登录时不允许连接。
func (a *app) siteAllowedLocked(p SiteProfile) bool {
	if a.cfg.LoggedIn == "" {
		return false
	}
	if len(a.cfg.AuthSites) == 0 {
		return true
	}
	for _, id := range a.cfg.AuthSites {
		if id == p.SiteID {
			return true
		}
	}
	return false
}

func (a *app) apiConnect(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg := a.cfg
	p := cfg.activeSiteProfile()
	if !a.siteAllowedLocked(p) {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "请先登录账号，并选择有权限的网络"})
		return
	}
	user, pass := a.creds.authCred(p.Relay, p.SiteID)
	if user == "" || pass == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "当前环境没有可用凭据，请重新登录"})
		return
	}
	err := a.runner.start(startOptions{cfg: cfg, site: p, user: user, pass: pass})
	if err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *app) apiDisconnect(w http.ResponseWriter, r *http.Request) {
	a.runner.stop()
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *app) apiSite(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	found := false
	for _, s := range a.cfg.Sites {
		if s.Name == body.Name {
			found = true
			break
		}
	}
	if !found {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "没有这个环境"})
		return
	}
	// 只能切换到已登录账号有权限的网络
	for _, s := range a.cfg.Sites {
		if s.Name == body.Name && !a.siteAllowedLocked(s) {
			writeJSON(w, map[string]interface{}{"ok": false, "error": "该账号没有访问「" + s.Name + "」的权限"})
			return
		}
	}
	wasRunning := a.runner.running()
	a.cfg.ActiveSite = body.Name
	// 顶层 tunRoutes 同步为当前生效站点的网段（保持「顶层=生效值」一致）
	for _, s := range a.cfg.Sites {
		if s.Name == body.Name {
			a.cfg.TunRoutes = append([]string(nil), s.TunRoutes...)
			break
		}
	}
	_ = a.cfg.save()
	if wasRunning {
		p := a.cfg.activeSiteProfile()
		user, pass := a.creds.authCred(p.Relay, p.SiteID)
		_ = a.runner.start(startOptions{cfg: a.cfg, site: p, user: user, pass: pass})
	}
	writeJSON(w, map[string]interface{}{"ok": true})
}

// ── 账号 ─────────────────────────────────────────────────────

func (a *app) apiLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Relay string `json:"relay"`
		User  string `json:"user"`
		Pass  string `json:"pass"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	if body.Relay == "" {
		body.Relay = a.accountRelayLocked()
	}
	key := a.cfg.effectiveKey()
	a.mu.Unlock()
	res := a.ctl.login(body.Relay, key, body.User, body.Pass)
	if !res.OK || res.Login == nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": res.Error})
		return
	}
	a.mu.Lock()
	a.cfg.LoggedIn = res.Login.User
	a.cfg.AuthSites = res.Login.Sites
	if a.cfg.AdminRelay == "" {
		a.cfg.AdminRelay = body.Relay
	}
	allowed := map[string]bool{}
	if len(res.Login.Sites) == 0 {
		allowed[""] = true
		for i := range a.cfg.Sites {
			allowed[a.cfg.Sites[i].SiteID] = true
		}
	} else {
		for _, id := range res.Login.Sites {
			allowed[id] = true
		}
	}
	for i := range a.cfg.Sites {
		if a.cfg.Sites[i].Relay == body.Relay && allowed[a.cfg.Sites[i].SiteID] {
			a.cfg.Sites[i].AuthUser = res.Login.User
			a.creds.saveAuth(a.cfg.Sites[i].Relay, a.cfg.Sites[i].SiteID, res.Login.User, body.Pass)
		}
	}
	if allowed[""] && len(res.Login.Sites) == 0 {
		a.creds.saveAuth(body.Relay, "", res.Login.User, body.Pass)
	}
	// 若当前站点不在授权范围（如 shaoyg 只允许 office），切到第一个有权限的站点
	cur := a.cfg.activeSiteProfile()
	if !a.siteAllowedLocked(cur) {
		for _, s := range a.cfg.Sites {
			if a.siteAllowedLocked(s) {
				a.cfg.ActiveSite = s.Name
				a.cfg.TunRoutes = append([]string(nil), s.TunRoutes...)
				break
			}
		}
	}
	// 顶层 tunRoutes 始终跟随当前生效站点，避免顶层的家里网段串到办公网
	for _, s := range a.cfg.Sites {
		if s.Name == a.cfg.ActiveSite {
			a.cfg.TunRoutes = append([]string(nil), s.TunRoutes...)
			break
		}
	}
	_ = a.cfg.save()
	a.mu.Unlock()
	// 登录成功即建立隧道（不等用户再点连接）
	a.mu.Lock()
	if ctxSite := a.cfg.activeSiteProfile(); a.siteAllowedLocked(ctxSite) {
		u, pw := a.creds.authCred(ctxSite.Relay, ctxSite.SiteID)
		if u != "" && pw != "" {
			_ = a.runner.start(startOptions{cfg: a.cfg, site: ctxSite, user: u, pass: pw})
		}
	}
	a.mu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true, "login": res.Login})
}

func (a *app) apiLogout(w http.ResponseWriter, r *http.Request) {
	a.doLogout()
	writeJSON(w, map[string]interface{}{"ok": true})
}

// doLogout 退出登录：清登录态/凭据并断开隧道。
// 界面退出登录和托盘「退出」共用（退出程序 = 退出登录，与 Mac 版一致）。
func (a *app) doLogout() {
	a.mu.Lock()
	a.cfg.LoggedIn = ""
	a.cfg.AuthSites = nil
	for i := range a.cfg.Sites {
		a.cfg.Sites[i].AuthUser = ""
		a.creds.deleteAuth(a.cfg.Sites[i].Relay, a.cfg.Sites[i].SiteID)
	}
	if a.cfg.AdminRelay != "" {
		a.creds.deleteAuth(a.cfg.AdminRelay, "")
	}
	_ = a.cfg.save()
	a.mu.Unlock()
	// 断开当前隧道
	a.runner.stop()
}

func funcAdminList(a *app, adminPass string) ctlResult {
	key, relay := a.cfgKeyRelay()
	return a.ctl.adminList(relay, key, adminPass)
}

func funcAdmin(a *app, adminPass, op, user, pass string, sites []string, note string) ctlResult {
	key, relay := a.cfgKeyRelay()
	return a.ctl.admin(relay, key, adminPass, op, user, pass, sites, note)
}

// cfgKeyRelay 在一次锁内取「当前 key 与账号管理 relay」，避免多次解锁读带来竞态。
func (a *app) cfgKeyRelay() (key, relay string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key = a.cfg.effectiveKey()
	relay = a.accountRelayLocked()
	return
}

func (a *app) accountRelay() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.accountRelayLocked()
}

func (a *app) accountRelayLocked() string {
	if a.cfg.AdminRelay != "" {
		return a.cfg.AdminRelay
	}
	if p := a.cfg.activeSiteProfile(); p.Relay != "" {
		return p.Relay
	}
	return a.cfg.Relay
}

func (a *app) adminPass() string {
	return a.creds.get("admin-password")
}

func (a *app) apiAcctList(w http.ResponseWriter, r *http.Request) {
	ap := a.adminPass()
	if ap == "" {
		ap = r.URL.Query().Get("adminPass")
	}
	if ap == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "未设置管理密码"})
		return
	}
	// 如果提供了 adminPass 且校验通过，记住它
	if p := r.URL.Query().Get("adminPass"); p != "" {
		res := funcAdminList(a, p)
		if res.OK {
			a.creds.set("admin-password", p)
		}
		writeJSON(w, res)
		return
	}
	writeJSON(w, funcAdminList(a, ap))
}

func (a *app) apiAcctAdd(w http.ResponseWriter, r *http.Request) {
	var b struct {
		AdminPass string   `json:"adminPass"`
		User      string   `json:"user"`
		Pass      string   `json:"pass"`
		Sites     []string `json:"sites"`
		Note      string   `json:"note"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, funcAdmin(a, b.AdminPass, "add", b.User, b.Pass, b.Sites, b.Note))
}

func (a *app) apiAcctPass(w http.ResponseWriter, r *http.Request) {
	var b struct {
		AdminPass string `json:"adminPass"`
		User      string `json:"user"`
		Pass      string `json:"pass"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, funcAdmin(a, b.AdminPass, "pass", b.User, b.Pass, nil, ""))
}

func (a *app) apiAcctSites(w http.ResponseWriter, r *http.Request) {
	var b struct {
		AdminPass string   `json:"adminPass"`
		User      string   `json:"user"`
		Sites     []string `json:"sites"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, funcAdmin(a, b.AdminPass, "sites", b.User, "", b.Sites, ""))
}

func (a *app) apiAcctDel(w http.ResponseWriter, r *http.Request) {
	var b struct {
		AdminPass string `json:"adminPass"`
		User      string `json:"user"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, funcAdmin(a, b.AdminPass, "del", b.User, "", nil, ""))
}

// ── 资产 ─────────────────────────────────────────────────────

func (a *app) apiAssetSave(w http.ResponseWriter, r *http.Request) {
	var a2 Asset
	if err := readJSON(r, &a2); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a2.Enabled = true
	idx := -1
	for i := range a.cfg.Assets {
		if a.cfg.Assets[i].ID == a2.ID {
			idx = i
			break
		}
	}
	if idx >= 0 {
		a.cfg.Assets[idx] = a2
	} else {
		a.cfg.Assets = append(a.cfg.Assets, a2)
	}
	_ = a.cfg.save()
	writeJSON(w, map[string]interface{}{"ok": true, "asset": a2})
}

func (a *app) apiAssetDel(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.cfg.Assets[:0]
	for _, x := range a.cfg.Assets {
		if x.ID != b.ID {
			out = append(out, x)
		}
	}
	a.cfg.Assets = out
	_ = a.cfg.save()
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *app) apiAssetOpen(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	var target *Asset
	for i := range a.cfg.Assets {
		if a.cfg.Assets[i].ID == b.ID {
			cp := a.cfg.Assets[i]
			target = &cp
			break
		}
	}
	a.mu.Unlock()
	if target == nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "资产不存在"})
		return
	}
	openAsset(*target)
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *app) apiAssetWake(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	var target *Asset
	for i := range a.cfg.Assets {
		if a.cfg.Assets[i].ID == b.ID {
			cp := a.cfg.Assets[i]
			target = &cp
			break
		}
	}
	cfg := a.cfg
	a.mu.Unlock()
	if target == nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "资产不存在"})
		return
	}
	res := wakeAsset(cfg, *target)
	writeJSON(w, res)
}

type wakeResult struct {
	OK    bool     `json:"ok"`
	Lines []string `json:"lines"`
}

func wakeAsset(cfg *Config, a Asset) wakeResult {
	mac, err := parseMAC(a.MAC)
	if err != nil {
		return wakeResult{OK: false, Lines: []string{"MAC 不对：" + err.Error()}}
	}
	var lines []string
	ok := false
	hosts := cfg.WolBroad
	if len(hosts) == 0 {
		hosts = localBroadcasts()
	}
	sent, used, errs := sendWOL(mac, hosts, cfg.WolPort)
	if sent > 0 {
		ok = true
		lines = append(lines, fmt.Sprintf("本机广播：已发出 %d 个包 → %s", sent, strings.Join(used, "、")))
	} else {
		lines = append(lines, "本机广播：没发出去（"+strings.Join(errs, "；")+"）")
	}
	if cfg.WolVia {
		if err := wakeViaTunnel(cfg.SocksPort, cfg.WolEndpoint, mac, cfg.WolPort); err != nil {
			lines = append(lines, "经隧道："+err.Error())
		} else {
			ok = true
			lines = append(lines, "经隧道：家里主机已代发（"+cfg.WolEndpoint+"）")
		}
	}
	return wakeResult{OK: ok, Lines: lines}
}

// ── 端口转发 ────────────────────────────────────────────────

func (a *app) apiForwardAdd(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Rule string `json:"rule"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	rule := strings.TrimSpace(b.Rule)
	if _, _, _, ok := parseForwardRule(rule); !ok {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "规则格式应为 本地端口:目标主机:目标端口"})
		return
	}
	a.mu.Lock()
	a.cfg.Forwards = append(a.cfg.Forwards, rule)
	_ = a.cfg.save()
	a.mu.Unlock()
	if a.runner.running() {
		a.mu.Lock()
		a.restartLocked()
		a.mu.Unlock()
	}
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *app) apiForwardDel(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Rule string `json:"rule"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	out := a.cfg.Forwards[:0]
	for _, x := range a.cfg.Forwards {
		if x != b.Rule {
			out = append(out, x)
		}
	}
	a.cfg.Forwards = out
	_ = a.cfg.save()
	a.mu.Unlock()
	if a.runner.running() {
		a.mu.Lock()
		a.restartLocked()
		a.mu.Unlock()
	}
	writeJSON(w, map[string]interface{}{"ok": true})
}

func parseForwardRule(s string) (int, string, int, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return 0, "", 0, false
	}
	var lp, rp int
	if _, err := fmt.Sscanf(parts[0], "%d", &lp); err != nil || lp <= 0 || lp > 65535 {
		return 0, "", 0, false
	}
	if _, err := fmt.Sscanf(parts[2], "%d", &rp); err != nil || rp <= 0 || rp > 65535 {
		return 0, "", 0, false
	}
	if parts[1] == "" {
		return 0, "", 0, false
	}
	return lp, parts[1], rp, true
}

// ── TUN / 自启 / 测试 / 池 ──────────────────────────────────

func (a *app) apiTun(w http.ResponseWriter, r *http.Request) {
	var b struct {
		On bool `json:"on"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	a.cfg.TunEnabled = b.On
	_ = a.cfg.save()
	if a.runner.running() {
		a.restartLocked()
	}
	a.mu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *app) apiAutostart(w http.ResponseWriter, r *http.Request) {
	var b struct {
		On bool `json:"on"`
	}
	if err := readJSON(r, &b); err != nil {
		writeJSON(w, map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}
	setAutostart(b.On)
	writeJSON(w, map[string]interface{}{"ok": true, "on": isAutostart()})
}

func (a *app) apiTest(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	cfg := a.cfg
	a.mu.Unlock()
	if !a.runner.running() {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "隧道未启动"})
		return
	}
	// 选一台可见的在线资产做探测目标
	target := ""
	for _, as := range cfg.Assets {
		if as.Enabled && as.Port > 0 {
			target = fmt.Sprintf("%s:%d", as.Host, as.Port)
			break
		}
	}
	if target == "" {
		writeJSON(w, map[string]interface{}{"ok": false, "error": "没有可用资产"})
		return
	}
	start := time.Now()
	ok, errMsg := socksProbe(cfg.SocksPort, target)
	ms := time.Since(start).Milliseconds()
	if ok {
		writeJSON(w, map[string]interface{}{"ok": true, "ms": ms, "target": target})
	} else {
		writeJSON(w, map[string]interface{}{"ok": false, "error": errMsg, "target": target})
	}
}

func (a *app) apiPoolRebuild(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runner.running() {
		a.restartLocked()
		writeJSON(w, map[string]interface{}{"ok": true})
		return
	}
	writeJSON(w, map[string]interface{}{"ok": false, "error": "隧道未启动"})
}

func (a *app) apiConfigReload(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	cfg := loadConfig(a.cfg.dir)
	a.cfg = &cfg
	a.mu.Unlock()
	writeJSON(w, map[string]interface{}{"ok": true})
}

func (a *app) apiLog(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(a.cfg.dir, "client.log")
	data, err := os.ReadFile(path)
	if err != nil {
		writeJSON(w, map[string]interface{}{"log": ""})
		return
	}
	if len(data) > 64*1024 {
		data = data[len(data)-64*1024:]
	}
	writeJSON(w, map[string]interface{}{"log": string(data)})
}

func (a *app) apiQuit(w http.ResponseWriter, r *http.Request) {
	a.doLogout()
	writeJSON(w, map[string]interface{}{"ok": true})
	go func() {
		time.Sleep(200 * time.Millisecond)
		os.Exit(0)
	}()
}

// ── 内部工具 ────────────────────────────────────────────────

// restartLocked 用当前配置重启 client（调用方需持有 a.mu）。
func (a *app) restartLocked() {
	p := a.cfg.activeSiteProfile()
	user, pass := a.creds.authCred(p.Relay, p.SiteID)
	_ = a.runner.start(startOptions{cfg: a.cfg, site: p, user: user, pass: pass})
}

// socksProbe 通过本机 SOCKS5 建立一条到 target 的 TCP 连接。
func socksProbe(socksPort int, target string) (bool, string) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return false, "目标格式不对"
	}
	raw, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		return false, "SOCKS 端口未监听"
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if err := socksConnect(raw, host, portStr); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// genPassword 生成 12 位随机密码（大小写字母+数字，去掉易混淆字符）。
func genPassword() string {
	const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
	var sb strings.Builder
	for i := 0; i < 12; i++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		sb.WriteByte(chars[n.Int64()])
	}
	return sb.String()
}

// openAsset 打开一条资产（交给系统默认程序）。
func openAsset(a Asset) {
	host := a.Host
	port := a.Port
	if a.LocalPort != 0 {
		host = "127.0.0.1"
		port = a.LocalPort
	}
	scheme := strings.ToLower(a.Scheme)
	switch scheme {
	case "rdp":
		// Windows 自带 mstsc
		cmd := exec.Command("cmd", "/c", "start", "", "mstsc.exe", "/v:"+fmt.Sprintf("%s:%d", host, port))
		_ = cmd.Start()
	case "ssh":
		// 用 Windows 自带 OpenSSH（cmd 窗口）
		user := a.User
		if user == "" {
			user = "root"
		}
		arg := fmt.Sprintf("ssh -p %d %s@%s", port, user, host)
		_ = exec.Command("cmd", "/c", "start", "cmd", "/k", arg).Start()
	default:
		url := fmt.Sprintf("%s://%s:%d", scheme, host, port)
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

// lastTunError 从 client.log 末尾找 TUN 启动失败的原因（没找到返回空）。
func lastTunError(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "client.log"))
	if err != nil {
		return ""
	}
	text := string(data)
	if len(text) > 4096 {
		text = text[len(text)-4096:]
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "TUN 模式启动失败") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}
