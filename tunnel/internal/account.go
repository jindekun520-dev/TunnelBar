// 账号管理：relay 侧账号库的增删改查，以及登录查询。
// 所有操作改的是同一个账号文件，WriteAuthFile 原子写 + AuthDB 热重载即时生效。
package internal

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
)

// AccountView 给前端展示的账号（不含密码哈希）。
type AccountView struct {
	User  string   `json:"user"`
	Sites []string `json:"sites"`
	Note  string   `json:"note,omitempty"`
}

// LoginResult 登录成功后返回给客户端的授权信息。
// Sites 是账号被授权的网络（站点）列表；空数组表示"全部网络"。
type LoginResult struct {
	User  string   `json:"user"`
	Sites []string `json:"sites"`
}

// 管理命令。
const (
	AdminOpList  = "list"
	AdminOpAdd   = "add"
	AdminOpDel   = "del"
	AdminOpPass  = "pass"
	AdminOpSites = "sites"
	AdminOpInfo  = "info"
)

type AdminCommand struct {
	Op    string   `json:"op"`
	User  string   `json:"user,omitempty"`
	Pass  string   `json:"pass,omitempty"`
	Sites []string `json:"sites,omitempty"`
	Note  string   `json:"note,omitempty"`
}

type AdminResponse struct {
	OK       bool          `json:"ok"`
	Error    string        `json:"error,omitempty"`
	Accounts []AccountView `json:"accounts,omitempty"`
	Login    *LoginResult  `json:"login,omitempty"`
	Version  int           `json:"version,omitempty"`
}

func EncodeAdminCommand(c AdminCommand) ([]byte, error) { return json.Marshal(c) }
func DecodeAdminCommand(b []byte) (AdminCommand, error) {
	var c AdminCommand
	err := json.Unmarshal(b, &c)
	return c, err
}
func EncodeAdminResponse(r AdminResponse) ([]byte, error) { return json.Marshal(r) }
func DecodeAdminResponse(b []byte) (AdminResponse, error) {
	var r AdminResponse
	err := json.Unmarshal(b, &r)
	return r, err
}

func normUser(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func normSites(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func viewOf(u AuthUser) AccountView {
	sites := append([]string{}, u.Sites...)
	return AccountView{User: u.User, Sites: sites, Note: u.Note}
}

// mutate 在锁内读快照、改、原子写回、更新内存。串行化所有管理写操作。
func (db *AuthDB) mutate(fn func(users map[string]AuthUser) error) error {
	db.mu.Lock()
	defer db.mu.Unlock()

	clone := make(map[string]AuthUser, len(db.users))
	for k, v := range db.users {
		v.Sites = append([]string{}, v.Sites...)
		clone[k] = v
	}
	if err := fn(clone); err != nil {
		return err
	}
	list := make([]AuthUser, 0, len(clone))
	for _, u := range clone {
		list = append(list, u)
	}
	if err := WriteAuthFile(db.path, list); err != nil {
		return err
	}
	db.users = clone
	if st, err := os.Stat(db.path); err == nil {
		db.modTime = st.ModTime()
		db.size = st.Size()
	}
	return nil
}

// Accounts 返回账号列表（不含哈希）。
func (db *AuthDB) Accounts() ([]AccountView, error) {
	if err := db.Reload(); err != nil {
		return nil, err
	}
	db.mu.RLock()
	defer db.mu.RUnlock()
	out := make([]AccountView, 0, len(db.users))
	for _, u := range db.users {
		out = append(out, viewOf(u))
	}
	return out, nil
}

// AddAccount 新建账号。已存在则拒绝。
func (db *AuthDB) AddAccount(user, pass string, sites []string, note string) error {
	name := normUser(user)
	if name == "" || len(pass) < 8 {
		return errors.New("账号名不能为空，密码至少 8 位")
	}
	hash, err := HashPassword(pass)
	if err != nil {
		return err
	}
	return db.mutate(func(users map[string]AuthUser) error {
		if _, exists := users[name]; exists {
			return errors.New("账号已存在")
		}
		users[name] = AuthUser{User: name, Hash: hash, Sites: normSites(sites), Note: strings.TrimSpace(note)}
		return nil
	})
}

// DelAccount 删除账号。
func (db *AuthDB) DelAccount(user string) error {
	name := normUser(user)
	return db.mutate(func(users map[string]AuthUser) error {
		if _, exists := users[name]; !exists {
			return errors.New("账号不存在")
		}
		delete(users, name)
		return nil
	})
}

// ChangePassword 改密码。
func (db *AuthDB) ChangePassword(user, pass string) error {
	name := normUser(user)
	if len(pass) < 8 {
		return errors.New("密码至少 8 位")
	}
	hash, err := HashPassword(pass)
	if err != nil {
		return err
	}
	return db.mutate(func(users map[string]AuthUser) error {
		u, exists := users[name]
		if !exists {
			return errors.New("账号不存在")
		}
		u.Hash = hash
		users[name] = u
		return nil
	})
}

// SetAccountSites 改绑定网络。
func (db *AuthDB) SetAccountSites(user string, sites []string) error {
	name := normUser(user)
	return db.mutate(func(users map[string]AuthUser) error {
		u, exists := users[name]
		if !exists {
			return errors.New("账号不存在")
		}
		u.Sites = normSites(sites)
		users[name] = u
		return nil
	})
}

// Login 校验账号密码，返回该账号有权访问的网络列表（不限制站点，站点的具体校验在 connect 阶段）。
func (db *AuthDB) Login(user, pass, ip string) (*LoginResult, byte) {
	db.failMu.Lock()
	if until, ok := db.until[ip]; ok && time.Now().Before(until) {
		db.failMu.Unlock()
		return nil, AuthErrBusy
	}
	delete(db.until, ip)
	db.failMu.Unlock()

	if err := db.Reload(); err != nil {
		return nil, AuthErrBadCred
	}
	name := normUser(user)
	db.mu.RLock()
	u, ok := db.users[name]
	db.mu.RUnlock()

	passOK := ok && VerifyPassword(pass, u.Hash)
	db.failMu.Lock()
	if passOK {
		delete(db.fails, ip)
	} else {
		db.fails[ip]++
		if db.fails[ip] >= maxAuthFails {
			db.until[ip] = time.Now().Add(authBanWindow)
			db.fails[ip] = 0
		}
	}
	db.failMu.Unlock()

	if !passOK {
		return nil, AuthErrBadCred
	}
	return &LoginResult{User: name, Sites: append([]string{}, u.Sites...)}, 0
}

// ExecAdmin 执行一条管理命令，返回响应。管理密码由调用方（relay）校验。
func (db *AuthDB) ExecAdmin(cmd AdminCommand) AdminResponse {
	switch cmd.Op {
	case AdminOpList:
		list, err := db.Accounts()
		if err != nil {
			return AdminResponse{Error: err.Error()}
		}
		return AdminResponse{OK: true, Accounts: list}
	case AdminOpAdd:
		if err := db.AddAccount(cmd.User, cmd.Pass, cmd.Sites, cmd.Note); err != nil {
			return AdminResponse{Error: err.Error()}
		}
		return AdminResponse{OK: true}
	case AdminOpDel:
		if err := db.DelAccount(cmd.User); err != nil {
			return AdminResponse{Error: err.Error()}
		}
		return AdminResponse{OK: true}
	case AdminOpPass:
		if err := db.ChangePassword(cmd.User, cmd.Pass); err != nil {
			return AdminResponse{Error: err.Error()}
		}
		return AdminResponse{OK: true}
	case AdminOpSites:
		if err := db.SetAccountSites(cmd.User, cmd.Sites); err != nil {
			return AdminResponse{Error: err.Error()}
		}
		return AdminResponse{OK: true}
	case AdminOpInfo:
		return AdminResponse{OK: true, Version: ProtocolVersion}
	default:
		return AdminResponse{Error: "未知管理命令"}
	}
}
