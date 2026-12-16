package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// credStore 是持久化的凭据集合，用 DPAPI 加密后存到 %APPDATA%\私有隧道\creds.dat。
// 等价于 Mac 版的系统钥匙串：只有当前 Windows 用户能解开，明文不落盘。
//
// 键的约定与 Mac 版一致：
//   auth|<relay>|<siteID>  -> "user\npass"   隧道登录凭据
//   admin-password         -> "adminpass"    管理密码
//   asset|<assetID>        -> "password"     资产（ssh 等）的登录密码
type credStore struct {
	path string
	mu   sync.Mutex
	vals map[string]string
}

func loadCreds(dir string) *credStore {
	cs := &credStore{path: filepath.Join(dir, "creds.dat"), vals: map[string]string{}}
	data, err := os.ReadFile(cs.path)
	if err != nil || len(data) == 0 {
		return cs
	}
	plain, err := dpapiDecrypt(data)
	if err != nil {
		return cs // 解密失败（换了用户/机器）就当空
	}
	_ = json.Unmarshal(plain, &cs.vals)
	if cs.vals == nil {
		cs.vals = map[string]string{}
	}
	return cs
}

func (cs *credStore) save() {
	b, _ := json.Marshal(cs.vals)
	if enc, err := dpapiEncrypt(b); err == nil {
		_ = os.WriteFile(cs.path, enc, 0o600)
	}
}

func (cs *credStore) set(key, val string) {
	cs.mu.Lock()
	cs.vals[key] = val
	cs.save()
	cs.mu.Unlock()
}

func (cs *credStore) get(key string) string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.vals[key]
}

func (cs *credStore) del(key string) {
	cs.mu.Lock()
	delete(cs.vals, key)
	cs.save()
	cs.mu.Unlock()
}

// ── DPAPI ────────────────────────────────────────────────

func dpapiEncrypt(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	in := windows.DataBlob{Size: uint32(len(plain)), Data: &plain[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return unsafeBytes(out), nil
}

func dpapiDecrypt(data []byte) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return unsafeBytes(out), nil
}

func unsafeBytes(b windows.DataBlob) []byte {
	if b.Size == 0 || b.Data == nil {
		return nil
	}
	res := make([]byte, b.Size)
	copy(res, unsafe.Slice(b.Data, int(b.Size)))
	return res
}

// authKey 构造与 Mac 一致的凭据键。
func authKey(relay, site string) string {
	return "auth|" + strings.TrimSpace(relay) + "|" + strings.TrimSpace(site)
}

// authCred 取某 relay+站点的登录账号密码（与 Mac 的 blob 格式一致："user\npass"）。
func (cs *credStore) authCred(relay, site string) (user, pass string) {
	blob := cs.get(authKey(relay, site))
	if blob == "" {
		return "", ""
	}
	i := strings.IndexByte(blob, '\n')
	if i < 0 {
		return "", ""
	}
	return blob[:i], blob[i+1:]
}

func (cs *credStore) saveAuth(relay, site, user, pass string) {
	cs.set(authKey(relay, site), user+"\n"+pass)
}

func (cs *credStore) deleteAuth(relay, site string) {
	cs.del(authKey(relay, site))
}
