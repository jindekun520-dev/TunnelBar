// 隧道客户端账号认证。
//
// 设计要点：
//   - 认证发生在 SecureConn（PSK 加密通道）建立之后、Mux 启动之前，
//     因此不占用流 ID、不干扰现有复用逻辑，老代码路径一行都不用改。
//   - 密码在已加密的帧里传输，不会以明文出现在网络上；relay 日志只记账号名。
//   - 认证请求同时声明要访问的站点，relay 校验通过后把该站点绑到连接上，
//     之后这条连接上的所有流只能去这个站点——同事改本地 -site 也越不过去。
//   - 账号文件支持热重载：改密码/删账号不用重启 relay。
package internal

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 认证帧：sid=0 + FlagOpen（home 端口也用这个组合，但端口不同，互不干扰）。
// 响应：FlagOpenOK 成功；FlagOpenErr + payload[0]=错误码 失败。
const (
	authMagic   = 0x41 // 'A'
	authVersion = 1
)

// 认证失败码，随 FlagOpenErr 的 payload 下发给客户端。
const (
	AuthErrBadCred    = 1 // 账号或密码错误
	AuthErrSiteDenied = 2 // 账号无权访问该站点
	AuthErrRequired   = 3 // relay 要求认证但客户端没提供
	AuthErrBusy       = 4 // 尝试过多，稍后再试
)

var (
	ErrAuthBadCred    = errors.New("账号或密码错误")
	ErrAuthSiteDenied = errors.New("账号无权访问该站点")
	ErrAuthRequired   = errors.New("relay 要求账号认证")
	ErrAuthBusy       = errors.New("尝试过多，请稍后再试")
	ErrAuthProto      = errors.New("认证帧格式非法")
)

// AuthCodeErr 把 relay 下发的认证错误码还原成 error（Mux 建流失败时透传给上层）。
func AuthCodeErr(code byte) error {
	return authCodeErr(code)
}

func authCodeErr(code byte) error {
	switch code {
	case AuthErrBadCred:
		return ErrAuthBadCred
	case AuthErrSiteDenied:
		return ErrAuthSiteDenied
	case AuthErrRequired:
		return ErrAuthRequired
	case AuthErrBusy:
		return ErrAuthBusy
	case AuthErrAdminPass:
		return ErrAdminPass
	case AuthErrAdminCmd:
		return ErrAdminCmd
	case AuthErrDisabled:
		return ErrDisabled
	case AuthErrNoUser:
		return ErrNoUser
	case AuthErrBadCmd:
		return ErrBadCmd
	default:
		return fmt.Errorf("认证失败（错误码 %d）", code)
	}
}

// ─── 认证帧编解码 ────────────────────────────────────────────────
//
//	[magic][ver][1B userLen][user][1B passLen][pass][1B siteLen][site]
//	长度上限 255，足够用户名/密码/站点名；单帧远小于 MaxPayload。

func EncodeAuthRequest(user, pass, site string) ([]byte, error) {
	if len(user) == 0 || len(user) > 255 || len(pass) > 255 || len(site) > 255 {
		return nil, errors.New("tunnel: 认证字段长度非法（上限 255 字节）")
	}
	buf := make([]byte, 0, 6+len(user)+len(pass)+len(site))
	buf = append(buf, authMagic, authVersion, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	buf = append(buf, byte(len(site)))
	buf = append(buf, site...)
	return buf, nil
}

func DecodeAuthRequest(b []byte) (user, pass, site string, err error) {
	if len(b) < 4 || b[0] != authMagic || b[1] != authVersion {
		return "", "", "", ErrAuthProto
	}
	off := 2
	n := int(b[off])
	off++
	if off+n+1 > len(b) {
		return "", "", "", ErrAuthProto
	}
	user = string(b[off : off+n])
	off += n
	n = int(b[off])
	off++
	if off+n+1 > len(b) {
		return "", "", "", ErrAuthProto
	}
	pass = string(b[off : off+n])
	off += n
	n = int(b[off])
	off++
	if off+n != len(b) {
		return "", "", "", ErrAuthProto
	}
	site = string(b[off:])
	return user, pass, site, nil
}

// ClientAuth 在握手完成后发起认证。成功返回 nil；失败返回对应 error。
// 必须在 Mux 已经开始读帧之前调用——这里独占 sec 的读写。
func ClientAuth(sec *SecureConn, user, pass, site string, timeout time.Duration) error {
	payload, err := EncodeAuthRequest(user, pass, site)
	if err != nil {
		return err
	}
	conn := sec.Conn()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	defer conn.SetDeadline(time.Time{})

	if err := sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpen, Payload: payload}); err != nil {
		return err
	}
	f, err := sec.ReadFrame()
	if err != nil {
		return err
	}
	if f.StreamID != CtrlStreamID {
		return ErrAuthProto
	}
	switch {
	case f.Flags&FlagOpenOK != 0:
		return nil
	case f.Flags&FlagOpenErr != 0:
		if len(f.Payload) == 0 {
			return ErrAuthProto
		}
		return authCodeErr(f.Payload[0])
	default:
		return ErrAuthProto
	}
}

// ServerAuth 在握手完成后等待认证请求。verify(user, pass, site) 返回 0 表示通过。
// 返回通过时声明的站点名，供上层绑定到连接。
func ServerAuth(sec *SecureConn, verify func(user, pass, site string) byte, timeout time.Duration) (string, error) {
	conn := sec.Conn()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	defer conn.SetDeadline(time.Time{})

	f, err := sec.ReadFrame()
	if err != nil {
		return "", err
	}
	if f.StreamID != CtrlStreamID || f.Flags&FlagOpen == 0 {
		// 老客户端没发认证帧，明确告知需要认证。
		_ = sec.WriteFrame(Frame{
			StreamID: CtrlStreamID,
			Flags:    FlagOpenErr,
			Payload:  []byte{AuthErrRequired},
		})
		return "", ErrAuthRequired
	}
	user, pass, site, err := DecodeAuthRequest(f.Payload)
	if err != nil {
		_ = sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpenErr, Payload: []byte{AuthErrBadCred}})
		return "", err
	}
	if code := verify(user, pass, site); code != 0 {
		_ = sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpenErr, Payload: []byte{code}})
		return "", authCodeErr(code)
	}
	if err := sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpenOK}); err != nil {
		return "", err
	}
	return site, nil
}

// ─── 密码哈希（与 gateway 的 passwd 完全一致的算法） ──────────────

const (
	pwAlgo   = "pbkdf2-sha256"
	pwIter   = 120000
	pwKeyLen = 32
)

// HashPassword 生成 "pbkdf2-sha256$迭代$盐$哈希"，盐每次随机。
func HashPassword(plain string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := PBKDF2SHA256([]byte(plain), salt, pwIter, pwKeyLen)
	return fmt.Sprintf("%s$%d$%s$%s", pwAlgo, pwIter,
		hex.EncodeToString(salt), hex.EncodeToString(dk)), nil
}

// VerifyPassword 按存储记录里的迭代次数校验，方便以后调高强度不影响老账号。
func VerifyPassword(plain, stored string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != pwAlgo {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	if err != nil || iter < 1000 || iter > 5000000 {
		return false
	}
	salt, err := hex.DecodeString(f[2])
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(f[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got := PBKDF2SHA256([]byte(plain), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// PBKDF2SHA256 是 PBKDF2-HMAC-SHA256（RFC 8018），手写以免引入外部依赖。
func PBKDF2SHA256(password, salt []byte, iter, keyLen int) []byte {
	if iter < 1 {
		iter = 1
	}
	hLen := sha256.Size
	blocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	var idx [4]byte
	for b := 1; b <= blocks; b++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		binary.BigEndian.PutUint32(idx[:], uint32(b))
		mac.Write(idx[:])
		u := mac.Sum(nil)
		t := make([]byte, hLen)
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// ─── 账号库 ─────────────────────────────────────────────────────

// AuthUser 一条账号记录。
// Sites 为空 = 允许所有站点；否则只能访问列出的站点（"" 代表默认站点）。
type AuthUser struct {
	User  string   `json:"user"`
	Hash  string   `json:"hash"`
	Sites []string `json:"sites,omitempty"`
	Note  string   `json:"note,omitempty"`
}

type authFile struct {
	Users []AuthUser `json:"users"`
}

// AuthDB 是账号库的内存快照，支持按文件修改时间热重载。
type AuthDB struct {
	path string

	mu      sync.RWMutex
	users   map[string]AuthUser
	modTime time.Time
	size    int64

	// 失败计数：按「IP|账号」限流，防在线爆破。成功即清零。
	failMu sync.Mutex
	fails  map[string]int
	until  map[string]time.Time
}

func NewAuthDB(path string) (*AuthDB, error) {
	db := &AuthDB{path: path, users: make(map[string]AuthUser), fails: make(map[string]int), until: make(map[string]time.Time)}
	// 账号文件还不存在（全新部署、第一个账号都没建）时先建空库，
	// 否则管理员无法通过 App 建第一个号——会形成死锁。
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := WriteAuthFile(path, nil); err != nil {
			return nil, err
		}
	}
	if err := db.Reload(); err != nil {
		return nil, err
	}
	return db, nil
}

// Reload 读取账号文件。用 mtime+size 判断是否需要重载，避免每次认证都读盘。
func (db *AuthDB) Reload() error {
	st, err := os.Stat(db.path)
	if err != nil {
		return err
	}
	db.mu.RLock()
	unchanged := st.ModTime().Equal(db.modTime) && st.Size() == db.size
	db.mu.RUnlock()
	if unchanged {
		return nil
	}

	b, err := os.ReadFile(db.path)
	if err != nil {
		return err
	}
	var af authFile
	if err := json.Unmarshal(b, &af); err != nil {
		return fmt.Errorf("账号文件格式错误: %w", err)
	}
	users := make(map[string]AuthUser, len(af.Users))
	for _, u := range af.Users {
		name := strings.ToLower(strings.TrimSpace(u.User))
		if name == "" {
			continue
		}
		if _, dup := users[name]; dup {
			return fmt.Errorf("账号文件存在重复账号: %s", name)
		}
		if !VerifyHashFormat(u.Hash) {
			return fmt.Errorf("账号 %s 的哈希格式不对", name)
		}
		users[name] = u
	}
	// 允许空账号库：全新部署时一个账号都没有，等管理员用 App 建第一个号。
	// 空库下所有登录校验都会因找不到账号而拒绝，不会有安全问题。

	db.mu.Lock()
	db.users = users
	db.modTime = st.ModTime()
	db.size = st.Size()
	db.mu.Unlock()
	return nil
}

// VerifyHashFormat 只校验结构，不做 PBKDF2 计算。
func VerifyHashFormat(stored string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != pwAlgo {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	if err != nil || iter < 1000 || iter > 5000000 {
		return false
	}
	salt, err := hex.DecodeString(f[2])
	if err != nil || len(salt) != 16 {
		return false
	}
	want, err := hex.DecodeString(f[3])
	return err == nil && len(want) > 0
}

const (
	maxAuthFails  = 8
	authBanWindow = 2 * time.Minute
)

// Check 校验账号密码与站点权限，返回认证错误码（0=通过）。
// key 用于失败限流，传客户端 IP 即可。
func (db *AuthDB) Check(user, pass, site, key string) byte {
	// 限流：连续失败太多就短暂封禁，防止对同事账号在线爆破。
	db.failMu.Lock()
	if until, ok := db.until[key]; ok && time.Now().Before(until) {
		db.failMu.Unlock()
		return AuthErrBusy
	}
	delete(db.until, key)
	db.failMu.Unlock()

	if err := db.Reload(); err != nil {
		return AuthErrBadCred
	}

	name := strings.ToLower(strings.TrimSpace(user))
	db.mu.RLock()
	u, ok := db.users[name]
	db.mu.RUnlock()

	passOK := ok && VerifyPassword(pass, u.Hash)
	siteOK := true
	if passOK && len(u.Sites) > 0 {
		want := strings.ToLower(strings.TrimSpace(site))
		siteOK = false
		for _, s := range u.Sites {
			s = strings.ToLower(strings.TrimSpace(s))
			if s == want || (s == "default" && want == "") {
				siteOK = true
				break
			}
		}
	}
	good := passOK && siteOK

	db.failMu.Lock()
	if good {
		delete(db.fails, key)
	} else {
		db.fails[key]++
		if db.fails[key] >= maxAuthFails {
			db.until[key] = time.Now().Add(authBanWindow)
			db.fails[key] = 0
		}
	}
	db.failMu.Unlock()

	if !passOK {
		return AuthErrBadCred
	}
	if !siteOK {
		return AuthErrSiteDenied
	}
	return 0
}

// WriteAuthFile 原子写账号文件（权限 0600），供 authctl 使用。
func WriteAuthFile(path string, users []AuthUser) error {
	b, err := json.MarshalIndent(authFile{Users: users}, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dirOf(path), ".auth-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ReadAuthFile 读取账号文件，不存在时返回空列表。
func ReadAuthFile(path string) ([]AuthUser, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var af authFile
	if err := json.Unmarshal(b, &af); err != nil {
		return nil, err
	}
	return af.Users, nil
}

func dirOf(path string) string {
	i := strings.LastIndexByte(path, '/')
	if i <= 0 {
		return "."
	}
	return path[:i]
}
