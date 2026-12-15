// tunnelctl 是 Mac App 与 relay 之间的控制客户端。
//
// 它走 relay 的 client 端口（默认 7100），用 PSK 建立加密通道后发 v2 控制帧，
// 完成登录查询与账号管理。所有结果以 JSON 输出到 stdout，供 App 解析；
// 诊断信息走 stderr，绝不污染 JSON。
//
//	tunnelctl -relay host:7100 -key PSK login -u alice -p secret
//	tunnelctl -relay host:7100 -key PSK admin -P adminpass list
//	tunnelctl -relay host:7100 -key PSK admin -P adminpass add -u bob -p pass123 -s office -n "张三"
//	tunnelctl -relay host:7100 -key PSK admin -P adminpass del -u bob
//	tunnelctl -relay host:7100 -key PSK admin -P adminpass pass -u bob -p newpass
//	tunnelctl -relay host:7100 -key PSK admin -P adminpass sites -u bob -s home -s office
//
// 密码可通过环境变量传入，避免出现在命令行历史/进程列表：
//
//	TUNNEL_USER / TUNNEL_PASS / TUNNEL_ADMIN_PASS
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"tunnel/internal"
)

var (
	relayAddr string
	key       string
	timeout   time.Duration
)

func init() {
	flag.StringVar(&relayAddr, "relay", "127.0.0.1:7100", "relay 的 client 地址 host:port")
	flag.StringVar(&key, "key", "", "预共享密钥（与 relay 一致）")
	flag.DurationVar(&timeout, "timeout", 8*time.Second, "单次请求超时")
}

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}

func dial() *internal.SecureConn {
	if key == "" {
		fatalf("必须通过 -key 指定预共享密钥")
	}
	sec, err := internal.DialSecure(relayAddr, []byte(key), timeout)
	if err != nil {
		fatalf("连接 relay 失败: %v", err)
	}
	sec.SetNoDelay()
	return sec
}

func emit(resp internal.AdminResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		fatalf("编码响应失败: %v", err)
	}
	fmt.Println(string(b))
}

func main() {
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, `用法:
  tunnelctl -relay host:7100 -key PSK login -u USER -p PASS
  tunnelctl -relay host:7100 -key PSK admin -P ADMINPASS <命令>

管理命令:
  list                              列出所有账号
  add   -u USER -p PASS [-s SITE ...] [-n NOTE]   新建账号
  del   -u USER                      删除账号
  pass  -u USER -p PASS              改密码
  sites -u USER [-s SITE ...]        改绑定网络（不带 -s = 清空=全部网络）

环境变量: TUNNEL_USER / TUNNEL_PASS / TUNNEL_ADMIN_PASS 可替代 -u/-p/-P。`)
	}
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	switch args[0] {
	case "login":
		doLogin(args[1:])
	case "admin":
		doAdmin(args[1:])
	default:
		fatalf("未知子命令 %q（只支持 login / admin）", args[0])
	}
}

func envOr(flagVal, envName string) string {
	if flagVal != "" {
		return flagVal
	}
	return os.Getenv(envName)
}

func doLogin(args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	user := fs.String("u", "", "账号")
	pass := fs.String("p", "", "密码")
	_ = fs.Parse(args)

	u := envOr(*user, "TUNNEL_USER")
	p := envOr(*pass, "TUNNEL_PASS")
	if u == "" || p == "" {
		fatalf("login 需要 -u 和 -p（或 TUNNEL_USER / TUNNEL_PASS）")
	}

	sec := dial()
	defer sec.Close()
	respBytes, err := internal.ClientControl(sec, internal.AuthRequest{
		Op: internal.AuthOpLogin, User: u, Pass: p,
	}, timeout)
	if err != nil {
		emit(internal.AdminResponse{Error: err.Error()})
		return
	}
	resp, err := internal.DecodeAdminResponse(respBytes)
	if err != nil {
		fatalf("解析 relay 响应失败: %v", err)
	}
	emit(resp)
}

func doAdmin(args []string) {
	if len(args) == 0 {
		fatalf("admin 需要子命令（list/add/del/pass/sites）")
	}
	adminPass := envOr("", "TUNNEL_ADMIN_PASS")
	// -P 可能出现在任意位置，手工摘出来，剩下的交给子 FlagSet。
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-P" && i+1 < len(args) {
			adminPass = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(args[i], "-P=") {
			adminPass = strings.TrimPrefix(args[i], "-P=")
			continue
		}
		rest = append(rest, args[i])
	}
	if adminPass == "" {
		fatalf("admin 需要 -P 管理密码（或 TUNNEL_ADMIN_PASS）")
	}

	sub := rest[0]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	user := fs.String("u", "", "账号")
	pass := fs.String("p", "", "密码")
	var siteList multiFlag
	fs.Var(&siteList, "s", "绑定网络（可多次 -s，或逗号分隔）")
	fs.Var(&siteList, "site", "绑定网络（可多次）")
	note := fs.String("n", "", "备注")
	_ = fs.Parse(rest[1:])

	cmd := internal.AdminCommand{Op: sub, User: *user, Pass: *pass, Note: *note}
	// 支持 -s home,office 一次多个，也支持 -s home -s office。
	var allSites []string
	for _, v := range siteList {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				allSites = append(allSites, part)
			}
		}
	}
	cmd.Sites = allSites
	if envU := os.Getenv("TUNNEL_USER"); cmd.User == "" {
		cmd.User = envU
	}
	if envP := os.Getenv("TUNNEL_PASS"); cmd.Pass == "" {
		cmd.Pass = envP
	}

	cmdBytes, err := internal.EncodeAdminCommand(cmd)
	if err != nil {
		fatalf("编码管理命令失败: %v", err)
	}

	sec := dial()
	defer sec.Close()
	respBytes, err := internal.ClientControl(sec, internal.AuthRequest{
		Op: internal.AuthOpAdmin, Pass: adminPass, Data: cmdBytes,
	}, timeout)
	if err != nil {
		emit(internal.AdminResponse{Error: err.Error()})
		return
	}
	resp, err := internal.DecodeAdminResponse(respBytes)
	if err != nil {
		fatalf("解析 relay 响应失败: %v", err)
	}
	emit(resp)
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
