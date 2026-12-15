// relay 运行在有公网 IP 的服务器上，是 client 与 home 之间的中继。
//
// 相比 v1 的改动：
//   - 用 generation 号防止「旧 home 连接断开把新 home 覆盖成 nil」导致的隧道假死。
//   - 转发表与流生命周期严格配对，消除 v1 的 close 竞态（double close panic）。
//   - 去掉了数据面的逐帧日志与 channel 中转，直接转发，吞吐和延迟都更稳。
//   - 未知/失效路由明确回 RST，不再让对端无限等待。
package main

import (
	"crypto/subtle"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tunnel/internal"
)

var (
	homePort    int
	clientPort  int
	key         string
	statusAddr  string
	verbose     bool
	homeTimeout time.Duration
	authFile    string
	adminPass   string
	authDB      *internal.AuthDB
)

// helloTimeout 是「握手完等 home 报站点名」的上限。
// 老 home 不会报，超时就按默认站点注册——不能让升级过渡期卡住连接。
const helloTimeout = 3 * time.Second

func init() {
	flag.IntVar(&homePort, "home", 7000, "home 侧监听端口")
	flag.IntVar(&clientPort, "client", 7100, "client 侧监听端口")
	flag.StringVar(&key, "key", "", "预共享密钥（三端必须一致）")
	flag.StringVar(&statusAddr, "status", "", "状态 HTTP 监听地址，如 127.0.0.1:9911（留空则不启用）")
	flag.BoolVar(&verbose, "v", false, "输出详细日志")
	flag.DurationVar(&homeTimeout, "home-timeout", 90*time.Second, "home 无响应多久判定掉线")
	// 账号认证。留空 = 完全关闭，行为与改造前一致（家里那台老部署不用动）。
	flag.StringVar(&authFile, "auth-file", "", "客户端账号库 JSON 路径（留空则不要求认证）")
	// 管理员密码：App 远程建号/改密/绑网络的凭证，走 PSK 加密通道传输，独立 PSK 分发。
	flag.StringVar(&adminPass, "admin-pass", "", "管理员密码（App 远程管理账号用；留空则禁用管理）")
}

// route 描述一条「relay 流 ID → 目标客户端流」的映射。
type route struct {
	sess      *clientSess
	clientSID uint32
	createdAt time.Time
	// site 记下这条流属于哪个站点。home 掉线时只清它自己站点下的流，
	// 不能像以前那样「一断就清空全部」——否则办公网抽一下会把家里的流也砍掉。
	site string
}

// clientSess 是一条客户端连接及其流映射。
type clientSess struct {
	sec    *internal.SecureConn
	mu     sync.Mutex
	bySID  map[uint32]uint32 // clientSID -> relayRID
	id     uint64
	closed bool
	// 认证通过后绑定的站点与账号。authSite 非空时，本连接只能建到该站点的流；
	// 未启用认证（老部署）时为空，行为与从前完全一致。
	authSite string
	authUser string
}

type homeConn struct {
	sec      *internal.SecureConn
	gen      uint64
	site     string
	since    time.Time
	lastRecv atomic.Int64 // unix nano
}

// defaultSite 是不带站点的连接（老 client、202 上的 carweb-client）落到的站点。
const defaultSite = "default"

// normalizeSite 统一站点名的大小写与空白，空串归到默认站点。
func normalizeSite(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return defaultSite
	}
	return s
}

type relay struct {
	mu      sync.RWMutex
	homes   map[string]*homeConn
	homeGen uint64

	rmu     sync.Mutex
	routes  map[uint32]*route
	nextRID uint32

	clientsMu sync.RWMutex
	clients   map[*clientSess]struct{}

	totalHome  atomic.Uint64
	totalConn  atomic.Uint64
	activeFlow atomic.Int64
}

var rl = &relay{
	homes:   make(map[string]*homeConn),
	routes:  make(map[uint32]*route),
	clients: make(map[*clientSess]struct{}),
}

// ─── home 侧 ────────────────────────────────────────────────────

// currentHome 取某个站点的 home。空站点名按默认站点处理。
//
// 兜底规则只对默认站点生效：**只挂了一台 home 时，它就是默认站点**。
// 这样「老 client 不带站点」在同城单站点部署下永远不会失配。
func (r *relay) currentHome(site string) *homeConn {
	site = normalizeSite(site)
	r.mu.RLock()
	defer r.mu.RUnlock()
	if h := r.homes[site]; h != nil {
		return h
	}
	if site == defaultSite && len(r.homes) == 1 {
		for _, h := range r.homes {
			return h
		}
	}
	return nil
}

func (r *relay) registerHome(site string, h *homeConn) *homeConn {
	r.mu.Lock()
	old := r.homes[site]
	r.homeGen++
	h.gen = r.homeGen
	h.site = site
	h.since = time.Now()
	r.homes[site] = h
	r.mu.Unlock()
	r.totalHome.Add(1)
	return old
}

// unregisterHome 只在 generation 匹配时清理，避免旧连接退出时误清新连接。
func (r *relay) unregisterHome(site string, gen uint64) {
	r.mu.Lock()
	if h := r.homes[site]; h != nil && h.gen == gen {
		delete(r.homes, site)
	}
	r.mu.Unlock()
}

func (r *relay) serveHome() {
	ln, err := net.Listen("tcp", listenAddr(homePort))
	if err != nil {
		log.Fatalf("[relay] home 端口监听失败: %v", err)
	}
	log.Printf("[relay] home 端口就绪 :%d", homePort)

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("[relay] home accept 失败: %v", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		go r.handleHomeConn(c)
	}
}

func (r *relay) handleHomeConn(c net.Conn) {
	sec, err := internal.ServerSecure(c, []byte(key))
	if err != nil {
		log.Printf("[relay] home 握手失败(%s): %v", c.RemoteAddr(), err)
		return
	}
	h := &homeConn{sec: sec}
	h.lastRecv.Store(time.Now().UnixNano())

	// 站点声明：新 home 握手完立刻发一帧（sid=0 + OPEN，payload=站点名）。
	// 老 home 不发，等 helloTimeout 超时后按默认站点注册——与改造前完全一致。
	site := defaultSite
	_ = c.SetReadDeadline(time.Now().Add(helloTimeout))
	for {
		f, err := sec.ReadFrame()
		if err != nil {
			break // 超时/对端直接关：按默认站点继续
		}
		if f.StreamID == internal.CtrlStreamID && f.Flags&internal.FlagOpen != 0 {
			site = normalizeSite(string(f.Payload))
			_ = sec.WriteFrame(internal.Frame{
				StreamID: internal.CtrlStreamID,
				Flags:    internal.FlagOpenOK,
				Payload:  []byte(site),
			})
			break
		}
		if f.StreamID == internal.CtrlStreamID && f.Flags&internal.FlagPing != 0 {
			_ = sec.WriteFrame(internal.Frame{StreamID: internal.CtrlStreamID, Flags: internal.FlagPong})
			continue
		}
		break // 其它帧不吞：按默认站点继续
	}
	_ = c.SetReadDeadline(time.Time{})

	old := r.registerHome(site, h)
	if old != nil {
		log.Printf("[relay] 站点 %s 的新 home 上线，主动断开旧连接 gen=%d", site, old.gen)
		old.sec.Close()
	}
	log.Printf("[relay] home 已注册 site=%s gen=%d from %s", site, h.gen, c.RemoteAddr())

	stop := make(chan struct{})
	// 心跳：保持 NAT 映射，同时探测对端存活。
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if err := h.sec.WriteFrame(internal.Frame{StreamID: internal.CtrlStreamID, Flags: internal.FlagPing}); err != nil {
					return
				}
				if time.Since(time.Unix(0, h.lastRecv.Load())) > homeTimeout {
					log.Printf("[relay] home gen=%d 心跳超时，断开", h.gen)
					h.sec.Close()
					return
				}
			}
		}
	}()

	r.homeReadLoop(h)
	close(stop)
	r.unregisterHome(h.site, h.gen)
	log.Printf("[relay] home 已断开 site=%s gen=%d", h.site, h.gen)
}

func (r *relay) homeReadLoop(h *homeConn) {
	for {
		f, err := h.sec.ReadFrame()
		if err != nil {
			if verbose {
				log.Printf("[relay] home 读帧结束: %v", err)
			}
			r.dropSiteRoutes(h.site)
			return
		}
		h.lastRecv.Store(time.Now().UnixNano())

		if f.StreamID == internal.CtrlStreamID {
			if f.Flags&internal.FlagPing != 0 {
				_ = h.sec.WriteFrame(internal.Frame{StreamID: internal.CtrlStreamID, Flags: internal.FlagPong})
			}
			continue
		}

		rt := r.lookupRoute(f.StreamID)
		if rt == nil {
			if f.Flags&internal.FlagRST == 0 {
				_ = h.sec.WriteFrame(internal.Frame{StreamID: f.StreamID, Flags: internal.FlagRST})
			}
			continue
		}
		// 路由 ID 全局唯一，但要防一条 home 误发别人的流 ID：
		// 站点对不上就回 RST，绝不跨站点串数据。
		if rt.site != h.site {
			_ = h.sec.WriteFrame(internal.Frame{StreamID: f.StreamID, Flags: internal.FlagRST})
			continue
		}

		fwd := internal.Frame{StreamID: rt.clientSID, Flags: f.Flags, Payload: f.Payload}
		if err := rt.sess.sec.WriteFrame(fwd); err != nil {
			r.dropRouteByRID(f.StreamID)
			continue
		}
		if f.Flags&(internal.FlagFIN|internal.FlagRST) != 0 {
			r.dropRouteByRID(f.StreamID)
		}
	}
}

// ─── client 侧 ──────────────────────────────────────────────────

func (r *relay) serveClient() {
	ln, err := net.Listen("tcp", listenAddr(clientPort))
	if err != nil {
		log.Fatalf("[relay] client 端口监听失败: %v", err)
	}
	log.Printf("[relay] client 端口就绪 :%d", clientPort)

	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("[relay] client accept 失败: %v", err)
			time.Sleep(200 * time.Millisecond)
			continue
		}
		go r.handleClientConn(c)
	}
}

func (r *relay) handleClientConn(c net.Conn) {
	sec, err := internal.ServerSecure(c, []byte(key))
	if err != nil {
		log.Printf("[relay] client 握手失败(%s): %v", c.RemoteAddr(), err)
		return
	}

	// 账号认证（可选）：只在配置了 -auth-file 时要求。认证在 Mux 启动前完成，
	// 家里那套没配账号文件的部署走不到这里，行为一字不变。
	//
	// 控制协议 v2：同一条连接先发一帧控制请求，op 决定后续动作——
	//   connect 建隧道（老 client 的 v1 帧自动识别为 connect）、
	//   login   只校验密码并返回该账号有权访问的网络列表，
	//   admin   校验管理密码后执行账号增删改查。
	// login/admin 是一次性操作，回完响应即关闭连接。
	var authSite, authUser string
	if authDB != nil {
		req, cerr := internal.ServerControl(sec, func(q internal.AuthRequest, ip string) (byte, []byte) {
			switch q.Op {
			case internal.AuthOpLogin:
				res, code := authDB.Login(q.User, q.Pass, ip)
				if code != 0 {
					return code, nil
				}
				b, _ := internal.EncodeAdminResponse(internal.AdminResponse{OK: true, Login: res, Version: internal.ProtocolVersion})
				return 0, b

			case internal.AuthOpAdmin:
				if adminPass == "" {
					return internal.AuthErrDisabled, nil
				}
				if subtle.ConstantTimeCompare([]byte(q.Pass), []byte(adminPass)) != 1 {
					return internal.AuthErrAdminPass, nil
				}
				cmd, err := internal.DecodeAdminCommand(q.Data)
				if err != nil {
					return internal.AuthErrAdminCmd, nil
				}
				resp := authDB.ExecAdmin(cmd)
				resp.Version = internal.ProtocolVersion
				b, _ := internal.EncodeAdminResponse(resp)
				log.Printf("[relay] 管理操作 %s user=%s ok=%v", cmd.Op, cmd.User, resp.OK)
				return 0, b

			case internal.AuthOpConnect:
				// v1 老帧（无 op）也走这里，User/Pass/Site 由解码层还原。
				code := authDB.Check(q.User, q.Pass, q.Site, ip)
				if code == 0 {
					authUser = strings.ToLower(strings.TrimSpace(q.User))
					authSite = q.Site
				}
				return code, nil

			default:
				return internal.AuthErrBadCmd, nil
			}
		}, 10*time.Second)
		if cerr != nil {
			log.Printf("[relay] client 控制请求失败(%s): %v", c.RemoteAddr(), cerr)
			sec.Close()
			return
		}
		// login/admin 是一次性查询/管理，回完就断开，不进入 Mux/隧道数据面。
		if req.Op != internal.AuthOpConnect {
			sec.Close()
			return
		}
	}

	sess := &clientSess{
		sec: sec, bySID: make(map[uint32]uint32), id: uint64(time.Now().UnixNano()),
		authSite: authSite, authUser: authUser,
	}
	r.clientsMu.Lock()
	r.clients[sess] = struct{}{}
	r.clientsMu.Unlock()
	r.totalConn.Add(1)
	if authUser != "" {
		log.Printf("[relay] client 已接入 %s · 账号 %s · 站点 %s", c.RemoteAddr(), authUser, blankSite(authSite))
	} else {
		log.Printf("[relay] client 已接入 %s", c.RemoteAddr())
	}

	r.clientReadLoop(sess)

	r.clientsMu.Lock()
	delete(r.clients, sess)
	r.clientsMu.Unlock()
	sess.cleanup(r)
	log.Printf("[relay] client 断开 %s", c.RemoteAddr())
}

func (r *relay) clientReadLoop(sess *clientSess) {
	for {
		f, err := sess.sec.ReadFrame()
		if err != nil {
			return
		}

		if f.StreamID == internal.CtrlStreamID {
			if f.Flags&internal.FlagPing != 0 {
				_ = sess.sec.WriteFrame(internal.Frame{StreamID: internal.CtrlStreamID, Flags: internal.FlagPong})
			}
			continue
		}

		if f.Flags&internal.FlagOpen != 0 {
			// 先剥站点前缀：没有前缀就是老客户端的请求，归默认站点。
			site, target, serr := internal.SplitSiteTarget(f.Payload)
			if serr != nil {
				_ = sess.sec.WriteFrame(internal.Frame{
					StreamID: f.StreamID,
					Flags:    internal.FlagOpenErr,
					Payload:  []byte{internal.ErrCodeBad},
				})
				continue
			}
			site = normalizeSite(site)
			// 已认证的客户端只能访问它认证时声明的站点。客户端本地改 -site 没用：
			// 连接级绑定在这里强制覆盖，越权直接拒绝而不静默改道。
			if sess.authSite != "" {
				want := normalizeSite(sess.authSite)
				if site != want {
					if verbose {
						log.Printf("[relay] 账号 %s 越权访问站点 %s（已绑定 %s），拒绝", sess.authUser, site, want)
					}
					_ = sess.sec.WriteFrame(internal.Frame{
						StreamID: f.StreamID,
						Flags:    internal.FlagOpenErr,
						Payload:  []byte{internal.AuthErrSiteDenied},
					})
					continue
				}
				site = want
			}
			if verbose {
				log.Printf("[relay] 建流 site=%s payload=%x", site, target)
			}

			h := r.currentHome(site)
			if h == nil {
				if verbose {
					log.Printf("[relay] 站点 %s 没有 home 在线，拒绝建流", site)
				}
				_ = sess.sec.WriteFrame(internal.Frame{
					StreamID: f.StreamID,
					Flags:    internal.FlagOpenErr,
					Payload:  []byte{internal.ErrCodeRefuse},
				})
				continue
			}
			rid, ok := r.allocRID()
			if !ok {
				_ = sess.sec.WriteFrame(internal.Frame{
					StreamID: f.StreamID,
					Flags:    internal.FlagOpenErr,
					Payload:  []byte{internal.ErrCodeRefuse},
				})
				continue
			}
			if err := r.bindRoute(rid, sess, f.StreamID, site); err != nil {
				_ = sess.sec.WriteFrame(internal.Frame{
					StreamID: f.StreamID,
					Flags:    internal.FlagOpenErr,
					Payload:  []byte{internal.ErrCodeRefuse},
				})
				continue
			}
			// 转发给 home 的是**剥掉站点层**的内层目标。
			if err := h.sec.WriteFrame(internal.Frame{StreamID: rid, Flags: internal.FlagOpen, Payload: target}); err != nil {
				r.dropRouteByRID(rid)
				_ = sess.sec.WriteFrame(internal.Frame{
					StreamID: f.StreamID,
					Flags:    internal.FlagOpenErr,
					Payload:  []byte{internal.ErrCodeRefuse},
				})
			}
			continue
		}

		h := r.currentHome("")
		if h == nil {
			// 无 home 在线：立即明确拒绝，而不是让客户端干等。
			_ = sess.sec.WriteFrame(internal.Frame{
				StreamID: f.StreamID,
				Flags:    internal.FlagOpenErr,
				Payload:  []byte{internal.ErrCodeRefuse},
			})
			continue
		}

		rid, ok := sess.ridOf(f.StreamID)
		if !ok {
			if f.Flags&internal.FlagRST == 0 {
				_ = sess.sec.WriteFrame(internal.Frame{StreamID: f.StreamID, Flags: internal.FlagRST})
			}
			continue
		}
		// 数据帧必须走它自己那条流所属站点的 home。
		if rt := r.lookupRoute(rid); rt != nil {
			if hs := r.currentHome(rt.site); hs != nil {
				h = hs
			}
		}
		if err := h.sec.WriteFrame(internal.Frame{StreamID: rid, Flags: f.Flags, Payload: f.Payload}); err != nil {
			r.dropRouteByRID(rid)
			continue
		}
		if f.Flags&(internal.FlagFIN|internal.FlagRST) != 0 {
			r.dropRouteByRID(rid)
		}
	}
}

// ─── 路由表 ─────────────────────────────────────────────────────

// allocRID 分配一个路由 ID。
// 必须单调递增、**绝不复用刚释放的 ID**：home 侧还在收尾的旧流可能仍有几个
// 帧在途（尤其是 FIN 之后紧跟的 RST / 尾部 DATA），这些帧会按 rid 查路由。
// 若 rid 已被下一个新流拿走，残留帧就会被转发给新流，新连接刚发出
// ClientHello 就被打断（浏览器表现为白屏、curl 报 SSL_ERROR_SYSCALL）。
// 32 位空间足够大，绕回前不会耗尽，不做回收池。
func (r *relay) allocRID() (uint32, bool) {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	for i := 0; i < 1<<20; i++ {
		r.nextRID++
		if r.nextRID == internal.CtrlStreamID {
			r.nextRID = 1
		}
		if _, used := r.routes[r.nextRID]; !used {
			return r.nextRID, true
		}
	}
	return 0, false
}

func (r *relay) bindRoute(rid uint32, sess *clientSess, clientSID uint32, site string) error {
	r.rmu.Lock()
	if _, used := r.routes[rid]; used {
		r.rmu.Unlock()
		return internal.ErrBadFrame
	}
	r.routes[rid] = &route{sess: sess, clientSID: clientSID, createdAt: time.Now(), site: site}
	r.rmu.Unlock()

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		r.dropRouteByRID(rid)
		return internal.ErrMuxClosed
	}
	sess.bySID[clientSID] = rid
	sess.mu.Unlock()

	r.activeFlow.Add(1)
	return nil
}

func (r *relay) lookupRoute(rid uint32) *route {
	r.rmu.Lock()
	defer r.rmu.Unlock()
	return r.routes[rid]
}

func (r *relay) dropRouteByRID(rid uint32) {
	r.rmu.Lock()
	rt, ok := r.routes[rid]
	if ok {
		// 不回收 rid，见 allocRID 注释。
		delete(r.routes, rid)
	}
	r.rmu.Unlock()
	if !ok {
		return
	}
	rt.sess.mu.Lock()
	delete(rt.sess.bySID, rt.clientSID)
	rt.sess.mu.Unlock()
	r.activeFlow.Add(-1)
}

// dropSiteRoutes 在某个站点的 home 掉线时，只清理这个站点的路由。
//
// 以前是「一断就清空全部」：现在一个 relay 挂多个 home，办公网那边抽一下
// 不能把家里的流一起砍掉，否则表现就是「用着用着全断了」。
func (r *relay) dropSiteRoutes(site string) {
	r.rmu.Lock()
	victims := make([]*route, 0, 16)
	for rid, rt := range r.routes {
		if rt.site == site {
			victims = append(victims, rt)
			delete(r.routes, rid) // 不回收 rid，见 allocRID 注释
		}
	}
	r.rmu.Unlock()

	for _, rt := range victims {
		rt.sess.mu.Lock()
		delete(rt.sess.bySID, rt.clientSID)
		rt.sess.mu.Unlock()
		r.activeFlow.Add(-1)
		_ = rt.sess.sec.WriteFrame(internal.Frame{StreamID: rt.clientSID, Flags: internal.FlagRST})
	}
	if len(victims) > 0 {
		log.Printf("[relay] 站点 %s 的 home 掉线，已重置 %d 条流", site, len(victims))
	}
}

func (sess *clientSess) ridOf(sid uint32) (uint32, bool) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	rid, ok := sess.bySID[sid]
	return rid, ok
}

// cleanup 在客户端断开后回收其全部路由。
func (sess *clientSess) cleanup(r *relay) {
	sess.mu.Lock()
	sess.closed = true
	rids := make([]uint32, 0, len(sess.bySID))
	for _, rid := range sess.bySID {
		rids = append(rids, rid)
	}
	sess.bySID = make(map[uint32]uint32)
	sess.mu.Unlock()

	// 每条流按它自己的站点找 home，把 RST 发回正确的内网侧。
	for _, rid := range rids {
		r.rmu.Lock()
		rt, ok := r.routes[rid]
		delete(r.routes, rid)
		r.rmu.Unlock()
		if !ok {
			continue
		}
		r.activeFlow.Add(-1)
		if h := r.currentHome(rt.site); h != nil {
			_ = h.sec.WriteFrame(internal.Frame{StreamID: rid, Flags: internal.FlagRST})
		}
	}
	sess.sec.Close()
}

// ─── 状态端点 ───────────────────────────────────────────────────

func (r *relay) serveStatus() {
	if statusAddr == "" {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, req *http.Request) {
		type siteSnap struct {
			Gen      uint64 `json:"gen"`
			Since    int64  `json:"since_unix"`
			IdleSecs int64  `json:"idle_s"`
		}
		r.mu.RLock()
		sites := make(map[string]siteSnap, len(r.homes))
		var anySince time.Time
		var maxGen uint64
		for name, h := range r.homes {
			sites[name] = siteSnap{
				Gen:      h.gen,
				Since:    h.since.Unix(),
				IdleSecs: int64(time.Since(time.Unix(0, h.lastRecv.Load())).Seconds()),
			}
			if anySince.IsZero() || h.since.Before(anySince) {
				anySince = h.since
			}
			if h.gen > maxGen {
				maxGen = h.gen
			}
		}
		homeUp := len(r.homes) > 0
		since := anySince
		gen := maxGen
		r.mu.RUnlock()

		r.clientsMu.RLock()
		nClients := len(r.clients)
		r.clientsMu.RUnlock()

		type snapshot struct {
			Home       bool                `json:"home_online"`
			HomeGen    uint64              `json:"home_gen"`
			HomeSince  int64               `json:"home_since_unix"`
			Sites      map[string]siteSnap `json:"sites"`
			Clients    int                 `json:"clients"`
			ActiveFlow int64               `json:"active_flows"`
			TotalConns uint64              `json:"total_clients"`
			TotalHomes uint64              `json:"total_home_connects"`
			Version    int                 `json:"protocol"`
			AuthOn     bool                `json:"auth_enabled"`
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snapshot{
			Home:       homeUp,
			HomeGen:    gen,
			HomeSince:  since.Unix(),
			Sites:      sites,
			Clients:    nClients,
			ActiveFlow: r.activeFlow.Load(),
			TotalConns: r.totalConn.Load(),
			TotalHomes: r.totalHome.Load(),
			Version:    internal.ProtocolVersion,
			AuthOn:     authDB != nil,
		})
	})
	go func() {
		srv := &http.Server{Addr: statusAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		if err := srv.ListenAndServe(); err != nil {
			log.Printf("[relay] 状态端点启动失败: %v", err)
		}
	}()
	log.Printf("[relay] 状态端点 http://%s/status", statusAddr)
}

func listenAddr(port int) string {
	return net.JoinHostPort("", strconv.Itoa(port))
}

func blankSite(s string) string {
	if s == "" {
		return "默认"
	}
	return s
}

func main() {
	flag.Parse()
	if key == "" {
		log.Fatal("[relay] 必须通过 -key 指定预共享密钥")
	}
	if authFile != "" {
		db, err := internal.NewAuthDB(authFile)
		if err != nil {
			log.Fatalf("[relay] 加载账号文件失败: %v", err)
		}
		authDB = db
		log.Printf("[relay] 客户端账号认证已启用，账号文件 %s（热重载）", authFile)
	} else {
		log.Printf("[relay] 未启用账号认证（仅 PSK），如需给同事使用请配 -auth-file")
	}
	log.Printf("[relay] 协议 v%d 启动 (home=:%d client=:%d)", internal.ProtocolVersion, homePort, clientPort)
	rl.serveStatus()
	go rl.serveHome()
	rl.serveClient()
}
