# 客户端账号认证（给同事用）

2.9.0 起，relay 可以要求在 PSK 之上再验一层**账号密码**，用于把办公网隧道分给同事。每个同事一人一号、可绑定站点、可随时撤销，不用改 PSK、不影响家里那条隧道。

## 设计：三道关卡

| 关卡 | 作用 | 谁能改 |
|------|------|--------|
| ① PSK | 链路加密、挡端口扫描 | 管理员，全网一致 |
| ② 账号密码 | 区分使用者，一人一号 | 管理员发号，本人改密 |
| ③ 站点白名单 | 决定这个账号能进哪个内网 | 管理员按人分配 |

认证发生在 **relay 的 client 端口（7100）**：PSK 握手成功后、mux 启动前，客户端把账号密码声明站点发给 relay 校验。密码走已加密的帧传输，不会明文上线；relay 日志只记账号名。校验通过后，该账号声明的站点会**绑到这条连接上**——同事改本地 `-site` 也越不过去。

**关键兼容点**：relay 不配 `-auth-file` 时，整层认证完全不存在，行为与 2.8.x 一字不差。家里那台 relay 和 202 上的 carweb-client 都不用动。

## 一、在 202（relay）上开通

### 1. 放账号管理工具

```bash
scp bin/authctl.linux-amd64 root@202:/usr/local/bin/tunnel-authctl
chmod +x /usr/local/bin/tunnel-authctl
```

### 2. 建账号文件

```bash
# 给同事张三开号，只允许办公网（office）
tunnel-authctl -file /etc/tunnel/users.json add zhangsan -s office -n "张三-研发"
# 提示输入密码（≥8 位，输两遍）；哈希自动写进文件，不存明文

# 给自己开全站点账号（不带 -s = 所有站点）
tunnel-authctl -file /etc/tunnel/users.json add jindekun -n "本人"

# 查看 / 改密 / 改站点 / 删除
tunnel-authctl -file /etc/tunnel/users.json list
tunnel-authctl -file /etc/tunnel/users.json passwd zhangsan
tunnel-authctl -file /etc/tunnel/users.json sites zhangsan office
tunnel-authctl -file /etc/tunnel/users.json del zhangsan
```

账号文件形如（权限 0600，只存 PBKDF2 哈希）：

```json
{
  "users": [
    { "user": "zhangsan", "hash": "pbkdf2-sha256$120000$...$...", "sites": ["office"], "note": "张三-研发" },
    { "user": "jindekun", "hash": "pbkdf2-sha256$120000$...$...", "note": "本人" }
  ]
}
```

- `sites` 省略或为空 = 允许所有站点；`""` 或 `"default"` 都指默认站点（家里）。
- 站点名就是各端 `-site` 的值，大小写不敏感。

### 3. relay 启用认证

改 systemd（`configs/tunnel-relay.service`）的 `ExecStart`，加一个参数：

```
ExecStart=/usr/local/bin/tunnel-relay -home 7000 -client 7100 \
  -key <PSK> -auth-file /etc/tunnel/users.json -status 127.0.0.1:9911
```

```bash
systemctl daemon-reload && systemctl restart tunnel-relay
curl -s 127.0.0.1:9911/status | grep -o '"auth_enabled":[^,]*'
# → "auth_enabled":true 表示已生效
```

**账号文件改动是热重载的**：加人、改密、删人都不用重启 relay。删除账号后，该账号下次建连立即被拒；已连上的连接在其建新流时也会因账号失效被拒。

**安全**：同一 IP 连续认证失败 8 次会封 2 分钟，挡在线爆破。建议仍在防火墙上把 7100 限制在必要来源。

## 二、同事在 Mac 上用

1. 用 2.9.0 的 App（图标和现在一样）。菜单里多了「账号」一项。
2. 顶部「环境」切到 **办公网**。
3. 点「账号 ▸ 登录」，输入管理员给的账号密码。
4. 密码存进**系统钥匙串**，不写配置文件、不进进程命令行（用环境变量传给 client，`ps` 里看不到）。同一台 Mac 上家里/办公网两个环境各存一套，互不覆盖。
5. 登录成功后自动重连。菜单栏「账号 · zhangsan（已登录）」即正常。

改了密码或账号被删，菜单栏会提示「账号认证失败」，点「账号」重新登录即可。菜单「环境」里也会显示当前环境用的账号。

> 说明：账号认证配合 SOCKS/端口转发模式使用（同事的默认用法）。TUN 全局直连以 root 运行，sudo 默认不保留环境变量，凭据传不进去；若同事确需 TUN，请另行配置 sudoers 的 `env_keep`（见 troubleshooting）。

## 三、部署顺序（避免中断自己）

1. 先在 202 上建好账号文件，但**先别**给 relay 加 `-auth-file`。
2. 把 2.9.0 的 App 发给同事，让他们切到办公网、点「账号」登录（此时 relay 还没强制，登录只是为了把密码存进钥匙串——可让他们先登录空跑）。
3. 确认同事 App 都已升到 2.9.0 并登录。
4. 给 relay 加 `-auth-file` 重启。此后所有 client（含你自己的 Mac）都要登录。你自己的 Mac 也点一次「账号」登录全站点账号即可。

> 灰度提示：老版本 client（2.8.x）在 relay 开启认证后会被拒。这是预期行为——需要升级客户端。反过来，新 client 连未开启认证的 relay 完全正常，所以 App 可以先发下去。

## 排错

- **「账号或密码错误」**：密码输错，或管理员改了密/删了号。点「账号」重登。
- **「账号无权访问该站点」**：账号的 `sites` 不含当前环境站点。找管理员用 `sites` 子命令加。
- **relay 日志「client 认证失败」**：同上，看具体错误码；1=账号密码错，2=站点越权，3=relay 要求认证但客户端没提供，4=失败太多被临时封禁。
- **「需要账号认证」但点了账号还是不行**：确认 relay `/status` 的 `auth_enabled=true`，且 App 已升到 2.9.0。
