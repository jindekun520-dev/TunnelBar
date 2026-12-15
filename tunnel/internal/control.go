// 控制协议 v2：登录查询与账号管理，跑在现有 client 端口的 PSK 加密通道上。
// 不新增任何公网端口；v1 认证帧（老 client）自动识别为 connect，完全兼容。
package internal

import (
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

const (
	authMagicCtl = 0x41
	authVerCtl   = 2
)

// 操作码。
const (
	AuthOpConnect = 1 // 建隧道：校验账号密码+站点，成功后绑站点（等价 v1 认证）
	AuthOpLogin   = 2 // 登录：校验账号密码，返回该账号有权访问的站点列表
	AuthOpAdmin   = 3 // 管理：校验管理密码，执行账号 CRUD
)

// 扩展错误码（接在 v1 的 1~4 之后）。
const (
	AuthErrAdminPass = 5 // 管理密码错误
	AuthErrAdminCmd  = 6 // 管理命令非法
	AuthErrDisabled  = 7 // 账号认证/管理未启用
	AuthErrNoUser    = 8 // 账号不存在
	AuthErrBadCmd    = 9 // 未知操作
)

var (
	ErrAdminPass = errors.New("管理密码错误")
	ErrAdminCmd  = errors.New("管理命令非法")
	ErrDisabled  = errors.New("账号认证未启用")
	ErrNoUser    = errors.New("账号不存在")
	ErrBadCmd    = errors.New("未知操作")
)

// AuthRequest 是一条控制请求。
// connect/login：User/Pass/Site；admin：Pass=管理密码，Data=管理命令 JSON。
type AuthRequest struct {
	Op   byte
	User string
	Pass string
	Site string
	Data []byte
}

// EncodeControlRequest 编码 v2 控制请求。
//
//	[magic][ver=2][op][1B userLen][user][1B passLen][pass][1B siteLen][site][2B dataLen][data]
func EncodeControlRequest(r AuthRequest) ([]byte, error) {
	if len(r.User) > 255 || len(r.Pass) > 255 || len(r.Site) > 255 || len(r.Data) > 65535 {
		return nil, errors.New("tunnel: 控制请求字段过长")
	}
	buf := make([]byte, 0, 10+len(r.User)+len(r.Pass)+len(r.Site)+len(r.Data))
	buf = append(buf, authMagicCtl, authVerCtl, r.Op)
	buf = append(buf, byte(len(r.User)))
	buf = append(buf, r.User...)
	buf = append(buf, byte(len(r.Pass)))
	buf = append(buf, r.Pass...)
	buf = append(buf, byte(len(r.Site)))
	buf = append(buf, r.Site...)
	var dl [2]byte
	binary.BigEndian.PutUint16(dl[:], uint16(len(r.Data)))
	buf = append(buf, dl[:]...)
	buf = append(buf, r.Data...)
	return buf, nil
}

// decodeControlPayload 解析控制帧。v1 帧（ver=1）转成 connect 请求。
func decodeControlPayload(b []byte) (AuthRequest, byte, error) {
	var r AuthRequest
	if len(b) < 2 || b[0] != authMagicCtl {
		return r, 0, ErrAuthProto
	}
	ver := b[1]
	if ver == 1 {
		u, p, s, err := DecodeAuthRequest(b)
		if err != nil {
			return r, ver, err
		}
		return AuthRequest{Op: AuthOpConnect, User: u, Pass: p, Site: s}, ver, nil
	}
	if ver != authVerCtl || len(b) < 4 {
		return r, ver, ErrAuthProto
	}
	r.Op = b[2]
	off := 3
	readStr := func() (string, bool) {
		if off >= len(b) {
			return "", false
		}
		n := int(b[off])
		off++
		if off+n > len(b) {
			return "", false
		}
		s := string(b[off : off+n])
		off += n
		return s, true
	}
	var ok bool
	if r.User, ok = readStr(); !ok {
		return r, ver, ErrAuthProto
	}
	if r.Pass, ok = readStr(); !ok {
		return r, ver, ErrAuthProto
	}
	if r.Site, ok = readStr(); !ok {
		return r, ver, ErrAuthProto
	}
	if off+2 > len(b) {
		return r, ver, ErrAuthProto
	}
	dl := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+dl != len(b) {
		return r, ver, ErrAuthProto
	}
	r.Data = b[off:]
	return r, ver, nil
}

// AuthHandler 处理一条控制请求，返回错误码与响应 payload（JSON）。
type AuthHandler func(req AuthRequest, ip string) (code byte, resp []byte)

// ServerControl 在握手完成后处理一帧控制/认证请求。
// connect 成功返回后，底层的 sec 交给调用方启动 Mux；login/admin 是一次性操作。
func ServerControl(sec *SecureConn, h AuthHandler, timeout time.Duration) (AuthRequest, error) {
	c := sec.Conn()
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})

	f, err := sec.ReadFrame()
	if err != nil {
		return AuthRequest{}, err
	}
	if f.StreamID != CtrlStreamID || f.Flags&FlagOpen == 0 {
		_ = sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpenErr, Payload: []byte{AuthErrRequired}})
		return AuthRequest{}, ErrAuthRequired
	}
	req, ver, err := decodeControlPayload(f.Payload)
	if err != nil {
		_ = sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpenErr, Payload: []byte{AuthErrBadCred}})
		return AuthRequest{}, err
	}

	ip := c.RemoteAddr().String()
	if i := strings.LastIndexByte(ip, ':'); i > 0 {
		ip = ip[:i]
	}
	code, resp := h(req, ip)
	if code != 0 {
		_ = sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpenErr, Payload: []byte{code}})
		return req, authCodeErr(code)
	}
	out := Frame{StreamID: CtrlStreamID, Flags: FlagOpenOK}
	// 只有 v2 的非 connect 操作才回 JSON；v1 客户端不读 payload，行为不变。
	if ver == authVerCtl && req.Op != AuthOpConnect {
		out.Payload = resp
	}
	if err := sec.WriteFrame(out); err != nil {
		return req, err
	}
	return req, nil
}

// ClientControl 发起控制请求，成功返回响应 payload（JSON）。
func ClientControl(sec *SecureConn, req AuthRequest, timeout time.Duration) ([]byte, error) {
	p, err := EncodeControlRequest(req)
	if err != nil {
		return nil, err
	}
	c := sec.Conn()
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})

	if err := sec.WriteFrame(Frame{StreamID: CtrlStreamID, Flags: FlagOpen, Payload: p}); err != nil {
		return nil, err
	}
	f, err := sec.ReadFrame()
	if err != nil {
		return nil, err
	}
	if f.StreamID != CtrlStreamID {
		return nil, ErrAuthProto
	}
	if f.Flags&FlagOpenErr != 0 {
		if len(f.Payload) == 0 {
			return nil, ErrAuthProto
		}
		return nil, authCodeErr(f.Payload[0])
	}
	if f.Flags&FlagOpenOK == 0 {
		return nil, ErrAuthProto
	}
	return f.Payload, nil
}
