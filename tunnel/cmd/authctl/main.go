// authctl 管理 relay 的客户端账号文件（Model 2 多用户）。
//
// 账号文件只存 PBKDF2 哈希，不存明文密码；权限 0600。
//
//	authctl -file /etc/tunnel/users.json add alice -s office -s default -n "张三"
//	authctl -file ... list
//	authctl -file ... passwd alice
//	authctl -file ... sites alice office default
//	authctl -file ... del alice
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"tunnel/internal"
)

func main() {
	var file string
	flag.StringVar(&file, "file", "/etc/tunnel/users.json", "账号文件路径")
	flag.Usage = usage
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	users, err := internal.ReadAuthFile(file)
	if err != nil {
		fatalf("读账号文件失败: %v", err)
	}

	switch args[0] {
	case "add":
		if len(args) < 2 {
			fatalf("用法: authctl add <账号> [-s 站点]... [-n 备注]")
		}
		name := normalize(args[1])
		if name == "" {
			fatalf("账号不能为空")
		}
		for _, u := range users {
			if normalize(u.User) == name {
				fatalf("账号 %s 已存在，改密码用 passwd", name)
			}
		}
		var sites []string
		var note string
		for i := 2; i < len(args); i++ {
			switch args[i] {
			case "-s":
				if i+1 >= len(args) {
					fatalf("-s 后面要跟站点名")
				}
				i++
				sites = append(sites, normalize(args[i]))
			case "-n":
				if i+1 >= len(args) {
					fatalf("-n 后面要跟备注")
				}
				i++
				note = args[i]
			default:
				fatalf("未知参数: %s", args[i])
			}
		}
		pw := readNewPass()
		hash, err := internal.HashPassword(pw)
		if err != nil {
			fatalf("生成密码哈希失败: %v", err)
		}
		users = append(users, internal.AuthUser{User: name, Hash: hash, Sites: sites, Note: note})
		if err := internal.WriteAuthFile(file, users); err != nil {
			fatalf("写账号文件失败: %v", err)
		}
		fmt.Printf("已添加账号 %s（站点: %s）→ %s\n", name, siteList(sites), file)

	case "passwd":
		if len(args) != 2 {
			fatalf("用法: authctl passwd <账号>")
		}
		name := normalize(args[1])
		idx := findUser(users, name)
		if idx < 0 {
			fatalf("账号 %s 不存在", name)
		}
		pw := readNewPass()
		hash, err := internal.HashPassword(pw)
		if err != nil {
			fatalf("生成密码哈希失败: %v", err)
		}
		users[idx].Hash = hash
		if err := internal.WriteAuthFile(file, users); err != nil {
			fatalf("写账号文件失败: %v", err)
		}
		fmt.Printf("已更新账号 %s 的密码；该账号的连接会在下次建流时校验新凭据。\n", name)

	case "sites":
		if len(args) < 2 {
			fatalf("用法: authctl sites <账号> [站点]...（不给站点=允许所有）")
		}
		name := normalize(args[1])
		idx := findUser(users, name)
		if idx < 0 {
			fatalf("账号 %s 不存在", name)
		}
		var sites []string
		for _, s := range args[2:] {
			sites = append(sites, normalize(s))
		}
		users[idx].Sites = sites
		if err := internal.WriteAuthFile(file, users); err != nil {
			fatalf("写账号文件失败: %v", err)
		}
		fmt.Printf("账号 %s 的站点权限: %s\n", name, siteList(sites))

	case "del":
		if len(args) != 2 {
			fatalf("用法: authctl del <账号>")
		}
		name := normalize(args[1])
		idx := findUser(users, name)
		if idx < 0 {
			fatalf("账号 %s 不存在", name)
		}
		users = append(users[:idx], users[idx+1:]...)
		if err := internal.WriteAuthFile(file, users); err != nil {
			fatalf("写账号文件失败: %v", err)
		}
		fmt.Printf("已删除账号 %s；relay 检测到文件变化后自动生效，无需重启。\n", name)

	case "list":
		sort.Slice(users, func(i, j int) bool { return users[i].User < users[j].User })
		if len(users) == 0 {
			fmt.Println("（没有账号）")
			return
		}
		fmt.Printf("%-16s %-24s %s\n", "账号", "站点", "备注")
		for _, u := range users {
			fmt.Printf("%-16s %-24s %s\n", u.User, siteList(u.Sites), u.Note)
		}

	default:
		usage()
		os.Exit(2)
	}
}

func normalize(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func siteList(sites []string) string {
	if len(sites) == 0 {
		return "所有站点"
	}
	return strings.Join(sites, ",")
}

func findUser(users []internal.AuthUser, name string) int {
	for i, u := range users {
		if normalize(u.User) == name {
			return i
		}
	}
	return -1
}

func readNewPass() string {
	in := bufio.NewReader(os.Stdin)
	fmt.Print("新密码（至少 8 位）: ")
	b, err := in.ReadString('\n')
	if err != nil && len(b) == 0 {
		fatalf("读密码失败: %v", err)
	}
	pw := strings.TrimRight(b, "\r\n")
	if len([]rune(pw)) < 8 {
		fatalf("密码至少 8 位")
	}
	fmt.Print("再输一次: ")
	b2, err := in.ReadString('\n')
	if err != nil && len(b2) == 0 {
		fatalf("读密码失败: %v", err)
	}
	if strings.TrimRight(b2, "\r\n") != pw {
		fatalf("两次输入不一致")
	}
	return pw
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "authctl: "+format+"\n", args...)
	os.Exit(1)
}

func usage() {
	fmt.Fprintln(os.Stderr, `用法:
  authctl -file <账号文件> add <账号> [-s 站点]... [-n 备注]
  authctl -file <账号文件> passwd <账号>
  authctl -file <账号文件> sites <账号> [站点]...
  authctl -file <账号文件> del <账号>
  authctl -file <账号文件> list

站点名：留空=默认站点（家里），办公网填 office。
add 时不带 -s 表示该账号可访问所有站点。`)
}
