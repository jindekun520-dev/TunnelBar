// 原生 Windows 界面（lxn/walk）。与 WebView2 版本不同，这里全部是 Win32 原生控件窗口。
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
	d "github.com/lxn/walk/declarative"
)

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

// ── 本地 API 客户端（UI 程序内部自己调自己的 127.0.0.1 管理接口） ──────────

type apiClient struct {
	base string
	hc   *http.Client
}

func newAPIClient(base string) *apiClient {
	return &apiClient{base: base, hc: &http.Client{Timeout: 15 * time.Second}}
}

type apiErr struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func (c *apiClient) state() (*stateResp, error) {
	r, err := c.hc.Get(c.base + "api/state")
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	var st stateResp
	if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *apiClient) post(path string, body interface{}) (apiErr, error) {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r, err := c.hc.Post(c.base+path, "application/json", &buf)
	if err != nil {
		return apiErr{}, err
	}
	defer r.Body.Close()
	data, _ := io.ReadAll(r.Body)
	var ae apiErr
	_ = json.Unmarshal(data, &ae)
	if ae.Error == "" && len(data) > 0 {
		// 非标准错误：比如 401 文本
		if r.StatusCode == http.StatusUnauthorized {
			ae = apiErr{OK: false, Error: "请先登录账号"}
		}
	}
	return ae, nil
}

// postJSON 调接口并把响应解到 out。
func (c *apiClient) postJSON(path string, body interface{}, out interface{}) error {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r, err := c.hc.Post(c.base+path, "application/json", &buf)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	data, _ := io.ReadAll(r.Body)
	if r.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("请先登录账号")
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// ── 原生界面控制器 ───────────────────────────────────────────────────

// nativeUI 持有所有 walk 控件，负责刷新。
type nativeUI struct {
	api  *apiClient
	tray *walk.NotifyIcon

	main  *walk.MainWindow
	mwMu  sync.Mutex
	state *stateResp

	// 连接页
	lblStatus       *walk.Label
	lblStatusInline *walk.Label
	lblAccount      *walk.Label
	lblAssetCount   *walk.Label
	lblSite         *walk.Label
	lblPool    *walk.Label
	lblFlow    *walk.Label
	lblTraffic *walk.Label
	lblLat     *walk.Label
	lblErr     *walk.Label
	btnConn    *walk.PushButton
	btnDiscon  *walk.PushButton
	btnTest    *walk.PushButton
	siteBox    *walk.Composite
	btnLogout  *walk.PushButton

	// 资产
	assetTV    *walk.TableView
	assetModel *assetTableModel

	// 转发
	fwModel *simpleTableModel
	fwTV    *walk.TableView

	// 高级
	chkTun   *walk.CheckBox
	lblTun   *walk.Label
	lblTunEr *walk.Label
	chkAuto  *walk.CheckBox

	// 日志
	logEdit *walk.TextEdit

	// 导航 / 分页
	navList      *walk.ListBox
	lblPageTitle *walk.Label
	lblPageSub   *walk.Label
	pageConn  *walk.Composite
	pageAsset *walk.Composite
	pageFw    *walk.Composite
	pageAdv   *walk.Composite
	pageLog   *walk.Composite

	lastSiteSig string
}

type assetRow struct {
	ID     string
	Name   string
	Scheme string
	Addr   string
	Note   string
	MAC    string
}

type assetTableModel struct {
	walk.TableModelBase
	rows []assetRow
}

func (m *assetTableModel) RowCount() int { return len(m.rows) }
func (m *assetTableModel) Value(row, col int) interface{} {
	r := m.rows[row]
	switch col {
	case 0:
		return r.Name
	case 1:
		return r.Scheme
	case 2:
		return r.Addr
	case 3:
		return r.Note
	case 4:
		if r.MAC != "" {
			return "可唤醒"
		}
		return ""
	}
	return ""
}

type simpleTableModel struct {
	walk.TableModelBase
	rows []string
}

func (m *simpleTableModel) RowCount() int { return len(m.rows) }
func (m *simpleTableModel) Value(row, col int) interface{} {
	if col == 0 && row < len(m.rows) {
		return m.rows[row]
	}
	return ""
}

// runLoginNative 显示原生登录窗口，登录成功返回 true。
func runLoginNative(api *apiClient) bool {
	var dlg *walk.Dialog
	var leRelay, leUser, lePass *walk.LineEdit
	var lblErr *walk.Label
	var btnLogin *walk.PushButton
	ok := false

	relayDefault := ""
	userDefault := ""
	if st, err := api.state(); err == nil && st.Config != nil {
		relayDefault = st.Config.AdminRelay
		if relayDefault == "" && len(st.Config.Sites) > 0 {
			relayDefault = st.Config.Sites[0].Relay
		}
		if relayDefault == "" {
			relayDefault = st.Config.Relay
		}
		userDefault = st.Config.LoggedIn
	}

	font9 := d.Font{Family: "Microsoft YaHei UI", PointSize: 9}
	font14 := d.Font{Family: "Microsoft YaHei UI", PointSize: 16, Bold: true}
	font10b := d.Font{Family: "Microsoft YaHei UI", PointSize: 10, Bold: true}

	doLogin := func() {
		relay := leRelay.Text()
		user := leUser.Text()
		pass := lePass.Text()
		if user == "" || pass == "" {
			lblErr.SetText("账号和密码都要填")
			return
		}
		lblErr.SetText("登录中…")
		var res struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		_ = api.postJSON("api/account/login", map[string]string{
			"relay": relay, "user": user, "pass": pass,
		}, &res)
		if !res.OK {
			msg := res.Error
			if msg == "" {
				msg = "登录失败"
			}
			lblErr.SetText(msg)
			return
		}
		ok = true
		dlg.Accept()
	}

	field := func(label string, edit d.Widget) d.Widget {
		return d.Composite{
			Layout: d.VBox{MarginsZero: true, Spacing: 4},
			Children: []d.Widget{
				d.Label{Text: label, TextColor: walk.RGB(89, 89, 89), Font: font9},
				edit,
			},
		}
	}

	d.Dialog{
		AssignTo:   &dlg,
		Title:      "私有隧道 · 登录",
		MinSize:    d.Size{Width: 400, Height: 440},
		Size:       d.Size{Width: 400, Height: 440},
		Background: d.SolidColorBrush{Color: walk.RGB(255, 255, 255)},
		Layout:       d.VBox{Margins: d.Margins{Left: 28, Top: 24, Right: 28, Bottom: 20}, Spacing: 12},
		Font:         font9,
		DefaultButton: &btnLogin,
		Children: []d.Widget{
			d.Composite{
				Layout: d.VBox{MarginsZero: true, Spacing: 4},
				Children: []d.Widget{
					d.Label{Text: "◆ 私有隧道", Font: font14, TextColor: walk.RGB(22, 119, 255)},
					d.Label{Text: "请使用管理员分配的账号密码登录", Font: font9, TextColor: walk.RGB(140, 140, 140)},
				},
			},
			field("relay 地址", d.LineEdit{AssignTo: &leRelay, Text: relayDefault, CueBanner: "例如 223.112.238.68:7100", MinSize: d.Size{Height: 30}}),
			field("账号", d.LineEdit{AssignTo: &leUser, Text: userDefault, CueBanner: "账号", MinSize: d.Size{Height: 30}}),
			field("密码", d.LineEdit{AssignTo: &lePass, PasswordMode: true, CueBanner: "密码", MinSize: d.Size{Height: 30}}),
			d.Label{AssignTo: &lblErr, Text: "", TextColor: walk.RGB(255, 77, 79), MinSize: d.Size{Height: 18}},
			d.PushButton{AssignTo: &btnLogin, Text: "登  录", Font: font10b, MinSize: d.Size{Height: 34}, OnClicked: doLogin},
			d.PushButton{Text: "退出", OnClicked: func() { dlg.Cancel() }},
		},
	}.Create(nil)
	dlg.Run()
	return ok
}

// isLoggedIn 查询当前是否已登录（走本地 API）。
func (u *nativeUI) isLoggedIn() bool {
	if st, err := u.api.state(); err == nil && st.Config != nil {
		return st.Config.LoggedIn != ""
	}
	return false
}

// showWindow 从托盘打开管理窗口。
func (u *nativeUI) showWindow() {
	u.main.Synchronize(func() {
		u.main.Show()
		u.main.Activate()
	})
}

// showAndRun 显示主窗口并启动轮询，进入消息循环（阻塞）。
func (u *nativeUI) showAndRun() {
	u.main.Show()
	u.main.Activate()
	u.startPolling()
	u.refresh()
	u.main.Run()
}

func (u *nativeUI) build() {
	u.assetModel = &assetTableModel{}
	u.fwModel = &simpleTableModel{}

	// ===== 配色（对齐参考程序 design-tokens：Ant Design 5 / #1677FF 品牌蓝）=====
	primary := walk.RGB(22, 119, 255)   // #1677FF
	primaryBg := walk.RGB(230, 244, 255) // #E6F4FF
	primaryBd := walk.RGB(186, 224, 255) // #BAE0FF
	success := walk.RGB(82, 196, 26)    // #52C41A
	warning := walk.RGB(250, 173, 20)   // #FAAD14
	danger := walk.RGB(255, 77, 79)     // #FF4D4F
	text := walk.RGB(31, 31, 31)        // #1F1F1F
	text2 := walk.RGB(89, 89, 89)       // #595959
	text3 := walk.RGB(140, 140, 140)    // #8C8C8C
	border := walk.RGB(240, 240, 240)   // #F0F0F0
	layoutBg := walk.RGB(245, 246, 250) // #F5F6FA
	white := walk.RGB(255, 255, 255)
	fillLight := walk.RGB(250, 250, 250) // #FAFAFA
	purple := walk.RGB(114, 46, 209)     // #722ED1
	cyan := walk.RGB(19, 194, 194)       // #13C2C2
	orange := walk.RGB(250, 140, 22)     // #FA8C16

	f9 := d.Font{Family: "Microsoft YaHei UI", PointSize: 9}
	f9b := d.Font{Family: "Microsoft YaHei UI", PointSize: 9, Bold: true}
	f10 := d.Font{Family: "Microsoft YaHei UI", PointSize: 10}
	f10b := d.Font{Family: "Microsoft YaHei UI", PointSize: 10, Bold: true}
	f12b := d.Font{Family: "Microsoft YaHei UI", PointSize: 12, Bold: true}
	f16b := d.Font{Family: "Microsoft YaHei UI", PointSize: 16, Bold: true}

	divider := func() d.Widget {
		return d.Composite{
			Background: d.SolidColorBrush{Color: border},
			Layout:     d.HBox{MarginsZero: true, SpacingZero: true},
			MinSize:    d.Size{Height: 1},
			MaxSize:    d.Size{Height: 1},
		}
	}
	// 按钮统一高度 30
	btn := func(text string, w int, onClick walk.EventHandler) d.Widget {
		b := d.PushButton{Text: text, Font: f9, MinSize: d.Size{Width: w, Height: 30}, OnClicked: onClick}
		return b
	}

	// ===== 侧栏（白色，200 宽；brand + 菜单 + 底部账号）=====
	navItems := []string{"连接状态", "内网资产", "端口转发", "高级设置", "运行日志"}

	sidebar := d.Composite{
		Background: d.SolidColorBrush{Color: white},
		Layout:     d.VBox{MarginsZero: true, SpacingZero: true},
		MinSize:    d.Size{Width: 200},
		MaxSize:    d.Size{Width: 200},
		Children: []d.Widget{
			// brand 区：高度约 64
			d.Composite{
				Layout: d.HBox{Margins: d.Margins{Left: 18, Top: 16, Right: 12, Bottom: 12}, Spacing: 10},
				Children: []d.Widget{
					d.Label{Text: "◆", Font: f16b, TextColor: primary},
					d.Composite{
						Layout: d.VBox{MarginsZero: true, Spacing: 0},
						Children: []d.Widget{
							d.Label{Text: "私有隧道", Font: f12b, TextColor: text},
							d.Label{Text: "Windows 客户端", Font: f9, TextColor: text3},
						},
					},
				},
			},
			divider(),
			// 菜单（ListBox；系统选中高亮）
			d.Composite{
				Layout: d.VBox{Margins: d.Margins{Left: 8, Top: 10, Right: 8, Bottom: 10}, Spacing: 0},
				Children: []d.Widget{
					d.ListBox{
						AssignTo:              &u.navList,
						Model:                 navItems,
						MinSize:               d.Size{Height: 190},
						MaxSize:               d.Size{Height: 230},
						Font:                  f10,
						OnCurrentIndexChanged: u.onNavChanged,
					},
				},
			},
			d.VSpacer{},
			divider(),
			// 底部账号区（参考程序底部按钮区：border-top + 浅蓝按钮）
			d.Composite{
				Layout: d.VBox{Margins: d.Margins{Left: 12, Top: 10, Right: 12, Bottom: 12}, Spacing: 8},
				Children: []d.Widget{
					d.Composite{
						Layout: d.HBox{MarginsZero: true, Spacing: 6},
						Children: []d.Widget{
							d.Label{Text: "●", Font: f9, TextColor: success},
							d.Label{AssignTo: &u.lblAccount, Text: "未登录", Font: f9b, TextColor: text2},
						},
					},
					d.PushButton{AssignTo: &u.btnLogout, Text: "退出登录", Font: f9, MinSize: d.Size{Height: 30}, OnClicked: u.onLogout},
				},
			},
		},
	}

	// ===== 内容卡片头部：页面标题 + 状态/操作 =====
	cardHeader := d.Composite{
		Layout: d.HBox{MarginsZero: true, Spacing: 10},
		Children: []d.Widget{
			d.Label{AssignTo: &u.lblPageTitle, Text: "连接状态", Font: f16b, TextColor: text},
			d.Label{AssignTo: &u.lblPageSub, Text: "实时查看隧道连接状态", Font: f9, TextColor: text3},
			d.HSpacer{},
			d.Label{AssignTo: &u.lblStatus, Text: "● 未连接", Font: f10b, TextColor: danger},
			d.Label{Text: "│", Font: f9, TextColor: border},
			d.Label{Text: "环境", Font: f9, TextColor: text3},
			d.Label{AssignTo: &u.lblSite, Text: "—", Font: f9b, TextColor: text},
			d.PushButton{AssignTo: &u.btnConn, Text: "连接", Font: f9, MinSize: d.Size{Width: 64, Height: 30}, OnClicked: func() { u.doPost("api/connect", nil, "已连接") }},
			d.PushButton{AssignTo: &u.btnDiscon, Text: "断开", Font: f9, MinSize: d.Size{Width: 64, Height: 30}, OnClicked: func() { u.doPost("api/disconnect", nil, "已断开") }},
			d.PushButton{AssignTo: &u.btnTest, Text: "测试连通性", Font: f9, MinSize: d.Size{Height: 30}, OnClicked: u.onTest},
			d.PushButton{Text: "刷新", Font: f9, MinSize: d.Size{Width: 60, Height: 30}, OnClicked: u.refresh},
		},
	}

	// ===== 统计卡（左侧 4px 彩条 + 标题 + 数值，参考 Dashboard Statistic 卡）=====
	statCard := func(color walk.Color, title string, lbl **walk.Label) d.Widget {
		return d.Composite{
			Background: d.SolidColorBrush{Color: white},
			Border:     true,
			Layout:     d.HBox{MarginsZero: true, SpacingZero: true},
			MinSize:    d.Size{Width: 170, Height: 92},
			Children: []d.Widget{
				d.Composite{
					Background: d.SolidColorBrush{Color: color},
					Layout:     d.VBox{MarginsZero: true, SpacingZero: true},
					MinSize:    d.Size{Width: 4},
					MaxSize:    d.Size{Width: 4},
				},
				d.Composite{
					Layout: d.VBox{Margins: d.Margins{Left: 16, Top: 12, Right: 16, Bottom: 12}, Spacing: 2},
					Children: []d.Widget{
						d.Label{Text: title, Font: f10, TextColor: text2},
						d.Label{AssignTo: lbl, Text: "—", Font: f16b, TextColor: text},
					},
				},
			},
		}
	}

	// ===== 页面：连接状态 =====
	connPage := d.Composite{
		AssignTo: &u.pageConn,
		Layout:   d.VBox{MarginsZero: true, Spacing: 16},
		Children: []d.Widget{
			d.Composite{
				Layout: d.HBox{Spacing: 12, MarginsZero: true},
				Children: []d.Widget{
					statCard(primary, "状态", &u.lblStatusInline),
					statCard(purple, "连接池", &u.lblPool),
					statCard(cyan, "活跃流", &u.lblFlow),
					statCard(orange, "流量 收/发", &u.lblTraffic),
					statCard(success, "延迟", &u.lblLat),
				},
			},
			d.Label{Text: "切换环境", Font: f10b, TextColor: text},
			d.Composite{
				Background: d.SolidColorBrush{Color: fillLight},
				Border:     true,
				Layout:     d.VBox{Margins: d.Margins{Left: 16, Top: 12, Right: 16, Bottom: 12}, Spacing: 8},
				Children: []d.Widget{
					d.Label{Text: "当前账号有权限的网络，点击即切换并重连", Font: f9, TextColor: text3},
					d.Composite{AssignTo: &u.siteBox, Layout: d.HBox{Spacing: 8, MarginsZero: true}},
				},
			},
			d.Label{AssignTo: &u.lblErr, Text: "", TextColor: danger, Font: f9},
		},
	}

	// ===== 页面：资产 =====
	assetPage := d.Composite{
		AssignTo: &u.pageAsset,
		Visible:  false,
		Layout:   d.VBox{MarginsZero: true, Spacing: 12},
		Children: []d.Widget{
			d.Composite{
				Layout: d.HBox{MarginsZero: true, Spacing: 8},
				Children: []d.Widget{
					d.PushButton{Text: "＋ 添加资产", Font: f9, MinSize: d.Size{Width: 100, Height: 30}, OnClicked: func() { u.onAssetEdit(-1) }},
					d.PushButton{Text: "打开", Font: f9, MinSize: d.Size{Width: 60, Height: 30}, OnClicked: u.onAssetOpen},
					d.PushButton{Text: "编辑", Font: f9, MinSize: d.Size{Width: 60, Height: 30}, OnClicked: func() { u.onAssetEdit(u.assetSelected()) }},
					d.PushButton{Text: "唤醒", Font: f9, MinSize: d.Size{Width: 60, Height: 30}, OnClicked: u.onAssetWake},
					d.PushButton{Text: "删除", Font: f9, MinSize: d.Size{Width: 60, Height: 30}, OnClicked: u.onAssetDel},
					d.HSpacer{},
					d.Label{AssignTo: &u.lblAssetCount, Text: "", Font: f9, TextColor: text3},
				},
			},
			d.TableView{
				AssignTo:         &u.assetTV,
				AlternatingRowBG: true,
				ColumnsOrderable: true,
				Columns: []d.TableViewColumn{
					{Title: "名称", Width: 200},
					{Title: "协议", Width: 70},
					{Title: "地址", Width: 220},
					{Title: "备注", Width: 200},
					{Title: "唤醒", Width: 70},
				},
				Model: u.assetModel,
			},
		},
	}

	// ===== 页面：端口转发 =====
	fwPage := d.Composite{
		AssignTo: &u.pageFw,
		Visible:  false,
		Layout:   d.VBox{MarginsZero: true, Spacing: 12},
		Children: []d.Widget{
			d.Composite{
				Layout: d.HBox{MarginsZero: true, Spacing: 8},
				Children: []d.Widget{
					d.PushButton{Text: "＋ 添加转发", Font: f9, MinSize: d.Size{Width: 100, Height: 30}, OnClicked: u.onForwardAdd},
					d.PushButton{Text: "删除选中", Font: f9, MinSize: d.Size{Width: 88, Height: 30}, OnClicked: u.onForwardDel},
					d.HSpacer{},
					d.Label{Text: "规则格式：本地端口:目标主机:目标端口（例 10022:10.10.1.91:22）", Font: f9, TextColor: text3},
				},
			},
			d.TableView{
				AssignTo:         &u.fwTV,
				AlternatingRowBG: true,
				Columns: []d.TableViewColumn{
					{Title: "转发规则", Width: 520},
				},
				Model: u.fwModel,
			},
		},
	}

	// ===== 页面：高级 =====
	advPage := d.Composite{
		AssignTo: &u.pageAdv,
		Visible:  false,
		Layout:   d.VBox{MarginsZero: true, Spacing: 14},
		Children: []d.Widget{
			d.Composite{
				Background: d.SolidColorBrush{Color: fillLight},
				Border:     true,
				Layout:     d.VBox{Margins: d.Margins{Left: 16, Top: 12, Right: 16, Bottom: 12}, Spacing: 6},
				Children: []d.Widget{
					d.Label{Text: "全局直连（TUN）", Font: f10b, TextColor: text},
					d.CheckBox{AssignTo: &u.chkTun, Text: "开启 TUN（WinTUN 虚拟网卡；需要以管理员身份运行本程序）", Font: f9, OnCheckedChanged: u.onTunToggle},
					d.Label{AssignTo: &u.lblTun, Text: "TUN：未启用", Font: f9, TextColor: text3},
					d.Label{AssignTo: &u.lblTunEr, Text: "", TextColor: danger, Font: f9},
				},
			},
			d.Composite{
				Background: d.SolidColorBrush{Color: fillLight},
				Border:     true,
				Layout:     d.HBox{Margins: d.Margins{Left: 16, Top: 12, Right: 16, Bottom: 12}, Spacing: 12},
				Children: []d.Widget{
					d.CheckBox{AssignTo: &u.chkAuto, Text: "开机自启", Font: f9, OnCheckedChanged: u.onAutoToggle},
					d.HSpacer{},
					d.PushButton{Text: "重建连接池", Font: f9, MinSize: d.Size{Width: 92, Height: 30}, OnClicked: func() { u.doPost("api/pool/rebuild", nil, "已重建连接池") }},
					d.PushButton{Text: "重载配置", Font: f9, MinSize: d.Size{Width: 84, Height: 30}, OnClicked: func() { u.doPost("api/config/reload", nil, "已重载配置") }},
					d.PushButton{Text: "管理账号…", Font: f9, MinSize: d.Size{Width: 92, Height: 30}, OnClicked: u.onManageAccounts},
				},
			},
		},
	}

	// ===== 页面：日志 =====
	logPage := d.Composite{
		AssignTo: &u.pageLog,
		Visible:  false,
		Layout:   d.VBox{MarginsZero: true, Spacing: 10},
		Children: []d.Widget{
			d.Composite{
				Layout: d.HBox{MarginsZero: true, Spacing: 8},
				Children: []d.Widget{
					d.HSpacer{},
					d.PushButton{Text: "刷新日志", Font: f9, MinSize: d.Size{Width: 88, Height: 30}, OnClicked: u.refreshLog},
				},
			},
			d.TextEdit{AssignTo: &u.logEdit, ReadOnly: true, VScroll: true, Font: d.Font{Family: "Consolas", PointSize: 9}},
		},
	}

	_ = primaryBg
	_ = primaryBd
	_ = warning
	_ = btn

	// ===== 主窗口：左侧栏 + 右侧内容（一张白色圆角感卡片，margin 16）=====
	mw := d.MainWindow{
		AssignTo:   &u.main,
		Title:      "私有隧道",
		MinSize:    d.Size{Width: 1000, Height: 640},
		Size:       d.Size{Width: 1120, Height: 720},
		Font:       f9,
		Background: d.SolidColorBrush{Color: layoutBg},
		Layout:     d.HBox{MarginsZero: true, SpacingZero: true},
		Children: []d.Widget{
			sidebar,
			// 侧栏右边 1px 分隔线
			d.Composite{
				Background: d.SolidColorBrush{Color: border},
				Layout:     d.VBox{MarginsZero: true, SpacingZero: true},
				MinSize:    d.Size{Width: 1},
				MaxSize:    d.Size{Width: 1},
			},
			// 右侧内容区：外边距 16，白卡片
			d.Composite{
				Layout: d.VBox{Margins: d.Margins{Left: 16, Top: 16, Right: 16, Bottom: 16}, Spacing: 0},
				Children: []d.Widget{
					d.Composite{
						Background: d.SolidColorBrush{Color: white},
						Border:     true,
						Layout:     d.VBox{Margins: d.Margins{Left: 24, Top: 18, Right: 24, Bottom: 20}, Spacing: 14},
						Children: []d.Widget{
							cardHeader,
							divider(),
							connPage, assetPage, fwPage, advPage, logPage,
						},
					},
				},
			},
		},
	}
	mw.Create()
	if ic, err := walk.NewIconFromResourceId(2); err == nil {
		_ = u.main.SetIcon(ic)
	}
	// 关闭窗口 → 最小化到托盘（不退出程序）
	u.main.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		if reason == walk.CloseReasonUser {
			*canceled = true
			u.main.Hide()
		}
	})

	// 初始页
	u.setPage(0)
}

// 各页标题与副标题（参考程序：内容卡顶部 H2 + 说明）
var navTitles = []struct{ Title, Sub string }{
	{"连接状态", "实时查看隧道连接状态"},
	{"内网资产", "管理可直连的内网机器"},
	{"端口转发", "把本地端口映射到内网服务"},
	{"高级设置", "TUN、开机自启、连接池与账号管理"},
	{"运行日志", "查看 client 运行日志"},
}

// onNavChanged 导航列表选择变化 → 切页。
func (u *nativeUI) onNavChanged() {
	if u.navList == nil {
		return
	}
	u.setPage(u.navList.CurrentIndex())
}

// setPage 显示指定页，隐藏其他页，并更新页面标题。
func (u *nativeUI) setPage(i int) {
	if i < 0 {
		return
	}
	all := []*walk.Composite{u.pageConn, u.pageAsset, u.pageFw, u.pageAdv, u.pageLog}
	for k, p := range all {
		if p == nil {
			continue
		}
		p.SetVisible(k == i)
	}
	if i < len(navTitles) {
		if u.lblPageTitle != nil {
			u.lblPageTitle.SetText(navTitles[i].Title)
		}
		if u.lblPageSub != nil {
			u.lblPageSub.SetText(navTitles[i].Sub)
		}
	}
}

// startPolling 定时刷新状态。
func (u *nativeUI) startPolling() {
	go func() {
		for {
			time.Sleep(2 * time.Second)
			st, err := u.api.state()
			if err == nil {
				u.mwMu.Lock()
				u.state = st
				u.mwMu.Unlock()
				u.main.Synchronize(func() { u.render(st) })
			}
		}
	}()
}

func (u *nativeUI) refresh() {
	st, err := u.api.state()
	if err != nil {
		return
	}
	u.mwMu.Lock()
	u.state = st
	u.mwMu.Unlock()
	u.render(st)
}

func fmtBytes(n uint64) string {
	if n == 0 {
		return "0"
	}
	units := []string{"B", "KB", "MB", "GB"}
	f := float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f%s", f, units[i])
	}
	return fmt.Sprintf("%.1f%s", f, units[i])
}

func (u *nativeUI) render(st *stateResp) {
	if st == nil || st.Config == nil {
		return
	}
	c := st.Config
	cs := st.Status

	ready := cs != nil && cs.Ready
	stateText := "未连接"
	stateColor := walk.RGB(255, 77, 79)   // #FF4D4F

	switch {
	case st.Running && ready:
		stateText = "● 已连接"
		stateColor = walk.RGB(82, 196, 26) // #52C41A
	case st.Running:
		stateText = "● 连接中"
		stateColor = walk.RGB(250, 173, 20) // #FAAD14
	default:
		stateText = "● 未连接"
	}
	u.lblStatus.SetText(stateText)
	u.lblStatus.SetTextColor(stateColor)
	if u.lblStatusInline != nil {
		u.lblStatusInline.SetText(map[bool]string{true: "已连接", false: map[bool]string{true: "连接中", false: "未连接"}[st.Running]}[ready])
	}
	u.lblSite.SetText(st.ActiveName)
	if u.lblAccount != nil {
		if c.LoggedIn != "" {
			u.lblAccount.SetText(c.LoggedIn)
		} else {
			u.lblAccount.SetText("未登录")
		}
	}
	if cs != nil {
		u.lblPool.SetText(fmt.Sprintf("%d/%d", cs.PoolAlive, cs.PoolTotal))
		u.lblFlow.SetText(fmt.Sprintf("%d", cs.Active))
		u.lblTraffic.SetText(fmt.Sprintf("%s / %s", fmtBytes(cs.RxBytes), fmtBytes(cs.TxBytes)))
		minRtt := 0.0
		for _, p := range cs.Pool {
			if p.RTTMs > 0 && (minRtt == 0 || p.RTTMs < minRtt) {
				minRtt = p.RTTMs
			}
		}
		if minRtt > 0 {
			u.lblLat.SetText(fmt.Sprintf("%.0f ms", minRtt))
		} else {
			u.lblLat.SetText("—")
		}
		if cs.LastError != "" {
			u.lblErr.SetText("最近错误：" + cs.LastError)
		} else {
			u.lblErr.SetText("")
		}
	} else {
		u.lblPool.SetText("—")
		u.lblFlow.SetText("—")
		u.lblTraffic.SetText("—")
		u.lblLat.SetText("—")
		u.lblErr.SetText("")
	}
	u.btnConn.SetEnabled(!st.Running)
	u.btnDiscon.SetEnabled(st.Running)
	u.btnTest.SetEnabled(st.Running)

	// 环境区：只为有权限的网络生成按钮
	u.rebuildSiteButtons(c)

	// 资产表
	if u.lblAssetCount != nil {
		u.lblAssetCount.SetText(fmt.Sprintf("共 %d 个资产", len(c.Assets)))
	}
	u.assetModel.rows = u.assetModel.rows[:0]
	for _, a := range c.Assets {
		u.assetModel.rows = append(u.assetModel.rows, assetRow{
			ID: a.ID, Name: a.Name, Scheme: a.Scheme,
			Addr: fmt.Sprintf("%s:%d", a.Host, a.Port), Note: a.Note, MAC: a.MAC,
		})
	}
	u.assetModel.PublishRowsReset()

	// 转发表
	u.fwModel.rows = append(u.fwModel.rows[:0], c.Forwards...)
	u.fwModel.PublishRowsReset()

	// 高级
	tunOn := cs != nil && cs.Tun != nil && cs.Tun.Enabled
	u.chkTun.SetChecked(tunOn)
	if tunOn {
		var routes []string
		if cs.Tun.Routes != nil {
			routes = cs.Tun.Routes
		}
		u.lblTun.SetText(fmt.Sprintf("TUN：已启用 · %s · %v", cs.Tun.Device, routes))
	} else {
		u.lblTun.SetText("TUN：未启用")
	}
	if st.TunError != "" {
		u.lblTunEr.SetText(st.TunError)
	} else if cs != nil && cs.Tun != nil && cs.Tun.Error != "" {
		u.lblTunEr.SetText("TUN 错误：" + cs.Tun.Error)
	} else {
		u.lblTunEr.SetText("")
	}
	u.chkAuto.SetChecked(st.AutoStart)
}

func (u *nativeUI) rebuildSiteButtons(c *Config) {
	if u.siteBox == nil {
		return
	}
	// 站点集合/当前项没变就不重建（避免每 2 秒刷新闪烁）
	sig := c.ActiveSite + "|"
	for _, s := range c.Sites {
		sig += s.Name + ":" + s.SiteID + ","
	}
	for _, id := range c.AuthSites {
		sig += "auth:" + id + ","
	}
	if sig == u.lastSiteSig {
		return
	}
	u.lastSiteSig = sig
	// 清掉旧按钮
	for u.siteBox.Children().Len() > 0 {
		ch := u.siteBox.Children().At(0)
		_ = u.siteBox.Children().Remove(ch)
		ch.Dispose()
	}
	auths := c.AuthSites
	allowed := func(s SiteProfile) bool {
		if len(auths) == 0 {
			return true
		}
		for _, id := range auths {
			if id == s.SiteID {
				return true
			}
		}
		return false
	}
	for _, s := range c.Sites {
		if !allowed(s) {
			continue
		}
		site := s
		title := site.Name
		if site.SiteID != "" {
			title += " (" + site.SiteID + ")"
		}
		if site.Name == c.ActiveSite {
			title = "● " + title
		}
		btn, err := walk.NewPushButton(u.siteBox)
		if err != nil {
			continue
		}
		_ = btn.SetText(title)
		btn.Clicked().Attach(func() {
			u.doPost("api/site", map[string]string{"name": site.Name}, "已切换到 "+site.Name)
		})
	}
}

// ── 事件处理 ─────────────────────────────────────────────────────

func (u *nativeUI) doPost(path string, body interface{}, okMsg string) {
	ae, err := u.api.post(path, body)
	if err != nil {
		walk.MsgBox(u.main, "错误", err.Error(), walk.MsgBoxIconError)
		return
	}
	if !ae.OK {
		msg := ae.Error
		if msg == "" {
			msg = "操作失败"
		}
		walk.MsgBox(u.main, "操作失败", msg, walk.MsgBoxIconError)
		return
	}
	if okMsg != "" {
		u.lblErr.SetText(okMsg)
	}
	u.refresh()
}

func (u *nativeUI) onTest() {
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		MS    int64  `json:"ms"`
		Target string `json:"target"`
	}
	_ = u.api.postJSON("api/test", nil, &res)
	if res.OK {
		walk.MsgBox(u.main, "测试结果", fmt.Sprintf("通过 · %s · %d ms", res.Target, res.MS), walk.MsgBoxIconInformation)
	} else {
		msg := res.Error
		if msg == "" {
			msg = "失败"
		}
		walk.MsgBox(u.main, "测试结果", msg, walk.MsgBoxIconError)
	}
}

func (u *nativeUI) onLogout() {
	if walk.MsgBox(u.main, "退出登录", "退出登录会清除本机凭据并断开隧道，确定？", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	u.doPost("api/account/logout", nil, "已退出登录")
	// 退出登录后回到登录窗口；登录成功再刷新界面，取消则退出程序
	if runLoginNative(u.api) {
		u.refresh()
		u.main.Show()
		u.main.Activate()
	} else {
		walk.App().Exit(0)
	}
}

func (u *nativeUI) assetSelected() int {
	if u.assetTV == nil {
		return -1
	}
	idxs := u.assetTV.SelectedIndexes()
	if len(idxs) == 0 {
		return -1
	}
	return idxs[0]
}

func (u *nativeUI) onAssetOpen() {
	i := u.assetSelected()
	if i < 0 || i >= len(u.assetModel.rows) {
		return
	}
	u.doPost("api/asset/open", map[string]string{"id": u.assetModel.rows[i].ID}, "")
}

func (u *nativeUI) onAssetWake() {
	i := u.assetSelected()
	if i < 0 || i >= len(u.assetModel.rows) {
		return
	}
	var res struct {
		OK    bool     `json:"ok"`
		Error string   `json:"error"`
		Lines []string  `json:"lines"`
	}
	_ = u.api.postJSON("api/asset/wake", map[string]string{"id": u.assetModel.rows[i].ID}, &res)
	if res.OK {
		walk.MsgBox(u.main, "唤醒包已发送", fmt.Sprintf("%v", res.Lines), walk.MsgBoxIconInformation)
	} else {
		msg := res.Error
		if msg == "" {
			msg = "唤醒失败"
		}
		walk.MsgBox(u.main, "唤醒失败", msg, walk.MsgBoxIconError)
	}
}

func (u *nativeUI) onAssetDel() {
	i := u.assetSelected()
	if i < 0 || i >= len(u.assetModel.rows) {
		return
	}
	if walk.MsgBox(u.main, "删除资产", "确定删除该资产？", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	u.doPost("api/asset/del", map[string]string{"id": u.assetModel.rows[i].ID}, "已删除")
}

// onAssetEdit 打开一个新的原生资产编辑窗口（idx = -1 表示新增）。
func (u *nativeUI) onAssetEdit(idx int) {
	var a Asset
	if idx >= 0 && idx < len(u.assetModel.rows) {
		// 从 state 里取完整资产
		u.mwMu.Lock()
		st := u.state
		u.mwMu.Unlock()
		if st != nil {
			for _, x := range st.Config.Assets {
				if x.ID == u.assetModel.rows[idx].ID {
					a = x
					break
				}
			}
		}
	}
	var dlg *walk.Dialog
	var leName, leHost, lePort, leLocal, leUser, leMac, leNote *walk.LineEdit
	var cbScheme *walk.ComboBox
	var lblErr *walk.Label
	schemes := []string{"https", "http", "ssh", "smb", "rdp", "vnc"}
	if a.Scheme == "" {
		a.Scheme = "https"
	}
	if a.Port == 0 {
		a.Port = 443
	}
	save := func() {
		out := Asset{
			ID: a.ID, Name: leName.Text(), Host: leHost.Text(),
			Scheme: cbScheme.Text(), User: leUser.Text(), Note: leNote.Text(),
			MAC: leMac.Text(), Enabled: true,
		}
		fmt.Sscanf(lePort.Text(), "%d", &out.Port)
		fmt.Sscanf(leLocal.Text(), "%d", &out.LocalPort)
		if out.Name == "" || out.Host == "" || out.Port <= 0 {
			lblErr.SetText("名称、地址、端口必填")
			return
		}
		var res apiErr
		_ = u.api.postJSON("api/asset/save", out, &res)
		if !res.OK {
			lblErr.SetText(res.Error)
			return
		}
		dlg.Accept()
		u.refresh()
	}
	d.Dialog{
		AssignTo: &dlg,
		Title:    map[bool]string{true: "编辑资产", false: "添加资产"}[idx >= 0],
		MinSize:  d.Size{Width: 420, Height: 360},
		Layout:   d.VBox{},
		Children: []d.Widget{
			d.Composite{
				Layout: d.Grid{Columns: 2},
				Children: []d.Widget{
					d.Label{Text: "名称", Row: 0, Column: 0},
					d.LineEdit{AssignTo: &leName, Text: a.Name, Row: 0, Column: 1},
					d.Label{Text: "地址", Row: 1, Column: 0},
					d.LineEdit{AssignTo: &leHost, Text: a.Host, Row: 1, Column: 1},
					d.Label{Text: "端口", Row: 2, Column: 0},
					d.LineEdit{AssignTo: &lePort, Text: fmt.Sprint(a.Port), Row: 2, Column: 1},
					d.Label{Text: "协议", Row: 3, Column: 0},
					d.ComboBox{AssignTo: &cbScheme, Model: schemes, Value: a.Scheme, Row: 3, Column: 1},
					d.Label{Text: "账号", Row: 4, Column: 0},
					d.LineEdit{AssignTo: &leUser, Text: a.User, Row: 4, Column: 1},
					d.Label{Text: "本地转发端口", Row: 5, Column: 0},
					d.LineEdit{AssignTo: &leLocal, Text: func() string {
						if a.LocalPort > 0 {
							return fmt.Sprint(a.LocalPort)
						}
						return ""
					}(), Row: 5, Column: 1},
					d.Label{Text: "MAC（唤醒用）", Row: 6, Column: 0},
					d.LineEdit{AssignTo: &leMac, Text: a.MAC, Row: 6, Column: 1},
					d.Label{Text: "备注", Row: 7, Column: 0},
					d.LineEdit{AssignTo: &leNote, Text: a.Note, Row: 7, Column: 1},
				},
			},
			d.Label{AssignTo: &lblErr, Text: "", TextColor: walk.RGB(220, 40, 40)},
			d.Composite{
				Layout: d.HBox{},
				Children: []d.Widget{
					d.HSpacer{},
					d.PushButton{Text: "保存", OnClicked: save},
					d.PushButton{Text: "取消", OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Create(u.main)
	dlg.Run()
}

func (u *nativeUI) onForwardAdd() {
	var dlg *walk.Dialog
	var le *walk.LineEdit
	var lbl *walk.Label
	d.Dialog{
		AssignTo: &dlg,
		Title:    "添加转发",
		MinSize:  d.Size{Width: 420, Height: 140},
		Layout:   d.VBox{},
		Children: []d.Widget{
			d.Label{Text: "规则格式：本地端口:目标主机:目标端口，例 10022:10.10.1.91:22"},
			d.LineEdit{AssignTo: &le},
			d.Label{AssignTo: &lbl, Text: "", TextColor: walk.RGB(220, 40, 40)},
			d.Composite{Layout: d.HBox{}, Children: []d.Widget{
				d.HSpacer{},
				d.PushButton{Text: "确定", OnClicked: func() {
					var res apiErr
					_ = u.api.postJSON("api/forward/add", map[string]string{"rule": le.Text()}, &res)
					if !res.OK {
						lbl.SetText(res.Error)
						return
					}
					dlg.Accept()
					u.refresh()
				}},
				d.PushButton{Text: "取消", OnClicked: func() { dlg.Cancel() }},
			}},
		},
	}.Create(u.main)
	dlg.Run()
}

func (u *nativeUI) onForwardDel() {
	if u.fwTV == nil {
		return
	}
	idxs := u.fwTV.SelectedIndexes()
	if len(idxs) == 0 || idxs[0] >= len(u.fwModel.rows) {
		return
	}
	u.doPost("api/forward/del", map[string]string{"rule": u.fwModel.rows[idxs[0]]}, "已删除")
}

func (u *nativeUI) onTunToggle() {
	// 防止 render 里 SetChecked 触发事件回写：比对状态
	u.mwMu.Lock()
	st := u.state
	u.mwMu.Unlock()
	if st != nil {
		cur := st.Config.TunEnabled
		if cur == u.chkTun.Checked() {
			return
		}
	}
	u.doPost("api/tun", map[string]bool{"on": u.chkTun.Checked()}, func() string {
		if u.chkTun.Checked() {
			return "已开启 TUN"
		}
		return "已关闭 TUN"
	}())
}

func (u *nativeUI) onAutoToggle() {
	u.mwMu.Lock()
	st := u.state
	u.mwMu.Unlock()
	if st != nil && st.AutoStart == u.chkAuto.Checked() {
		return
	}
	u.doPost("api/autostart", map[string]bool{"on": u.chkAuto.Checked()}, "已更新开机自启")
}

func (u *nativeUI) refreshLog() {
	r, err := u.api.hc.Get(u.api.base + "api/log")
	if err != nil {
		return
	}
	defer r.Body.Close()
	data, _ := io.ReadAll(r.Body)
	var res struct {
		Log string `json:"log"`
	}
	_ = json.Unmarshal(data, &res)
	u.logEdit.SetText(res.Log)
}

func (u *nativeUI) onManageAccounts() {
	runAccountManagerNative(u)
}

// ── 账号管理（原生对话框） ──────────────────────────────────────

type acctRow struct {
	User  string
	Sites []string
}

type acctTableModel struct {
	walk.TableModelBase
	rows []acctRow
}

func (m *acctTableModel) RowCount() int { return len(m.rows) }
func (m *acctTableModel) Value(row, col int) interface{} {
	r := m.rows[row]
	if col == 0 {
		return r.User
	}
	if len(r.Sites) == 0 {
		return "全部网络"
	}
	return strings.Join(r.Sites, ", ")
}

func runAccountManagerNative(u *nativeUI) {
	u.mwMu.Lock()
	st := u.state
	u.mwMu.Unlock()
	if st == nil || st.Config == nil {
		return
	}

	model := &acctTableModel{}
	var dlg *walk.Dialog
	var leAdmin *walk.LineEdit
	var lblStatus *walk.Label
	var tv *walk.TableView
	var leUser, lePass *walk.LineEdit
	var siteCbx []*walk.CheckBox
	var siteBox *walk.Composite
	var adminPass string
	var accounts []ctlAccount
	var copyText string

	// 站点复选框（按已配置的环境）
	rebuildSites := func() {
		for _, cb := range siteCbx {
			cb.Dispose()
		}
		siteCbx = nil
		if siteBox == nil {
			return
		}
		for _, s := range st.Config.Sites {
			cb, err := walk.NewCheckBox(siteBox)
			if err != nil {
				continue
			}
			title := s.Name
			if s.SiteID == "" {
				title += "（默认）"
			}
			_ = cb.SetText(title)
			siteCbx = append(siteCbx, cb)
		}
	}

	reloadList := func() {
		var res struct {
			OK       bool         `json:"ok"`
			Error    string       `json:"error"`
			Accounts []ctlAccount `json:"accounts"`
		}
		_ = u.api.postJSON("api/account/list?adminPass="+urlQueryEscape(adminPass), nil, &res)
		if !res.OK {
			lblStatus.SetText("加载失败：" + res.Error)
			return
		}
		accounts = res.Accounts
		model.rows = model.rows[:0]
		for _, a := range accounts {
			model.rows = append(model.rows, acctRow{User: a.User, Sites: a.Sites})
		}
		model.PublishRowsReset()
		lblStatus.SetText(fmt.Sprintf("共 %d 个账号", len(accounts)))
	}

	unlock := func() {
		adminPass = leAdmin.Text()
		if adminPass == "" {
			lblStatus.SetText("请输入管理密码")
			return
		}
		reloadList()
	}

	var dlgErr *walk.Label
	d.Dialog{
		AssignTo: &dlg,
		Title:    "管理账号",
		MinSize:  d.Size{Width: 620, Height: 520},
		Size:     d.Size{Width: 620, Height: 520},
		Layout:   d.VBox{},
		Children: []d.Widget{
			d.Composite{
				Layout: d.HBox{},
				Children: []d.Widget{
					d.Label{Text: "管理密码"},
					d.LineEdit{AssignTo: &leAdmin, PasswordMode: true},
					d.PushButton{Text: "解锁", OnClicked: unlock},
					d.Label{AssignTo: &lblStatus, Text: "输入管理密码后解锁"},
				},
			},
			d.TableView{
				AssignTo:         &tv,
				AlternatingRowBG: true,
				Columns: []d.TableViewColumn{
					{Title: "账号", Width: 180},
					{Title: "绑定网络", Width: 320},
				},
				Model: model,
			},
			d.Composite{
				Layout: d.HBox{},
				Children: []d.Widget{
					d.PushButton{Text: "删除选中账号", OnClicked: func() {
						idxs := tv.SelectedIndexes()
						if len(idxs) == 0 || idxs[0] >= len(model.rows) {
							return
						}
						name := model.rows[idxs[0]].User
						if walk.MsgBox(dlg, "删除账号", "确定删除账号 "+name+"？", walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
							return
						}
						var res apiErr
						_ = u.api.postJSON("api/account/del", map[string]string{"adminPass": adminPass, "user": name}, &res)
						if !res.OK {
							lblStatus.SetText(res.Error)
							return
						}
						reloadList()
					}},
					d.PushButton{Text: "重置选中账号密码", OnClicked: func() {
						idxs := tv.SelectedIndexes()
						if len(idxs) == 0 || idxs[0] >= len(model.rows) {
							return
						}
						name := model.rows[idxs[0]].User
						var dlg2 *walk.Dialog
						var le *walk.LineEdit
						d.Dialog{
							AssignTo: &dlg2,
							Title:    "重置密码 - " + name,
							MinSize:  d.Size{Width: 320, Height: 150},
							Layout:   d.VBox{},
							Children: []d.Widget{
								d.Label{Text: "新密码（至少 8 位）"},
								d.LineEdit{AssignTo: &le},
								d.Composite{Layout: d.HBox{}, Children: []d.Widget{
									d.HSpacer{},
									d.PushButton{Text: "确定", OnClicked: func() {
										if len(le.Text()) < 8 {
											return
										}
										var res apiErr
										_ = u.api.postJSON("api/account/pass", map[string]string{"adminPass": adminPass, "user": name, "pass": le.Text()}, &res)
										if !res.OK {
											lblStatus.SetText(res.Error)
											return
										}
										dlg2.Accept()
										reloadList()
									}},
									d.PushButton{Text: "取消", OnClicked: func() { dlg2.Cancel() }},
								}},
							},
						}.Create(dlg)
						dlg2.Run()
					}},
				},
			},
			d.GroupBox{
				Title:  "新建账号",
				Layout: d.VBox{},
				Children: []d.Widget{
					d.Composite{
						Layout: d.HBox{},
						Children: []d.Widget{
							d.Label{Text: "账号名"},
							d.LineEdit{AssignTo: &leUser, MinSize: d.Size{Width: 120, Height: 0}},
							d.Label{Text: "初始密码"},
							d.LineEdit{AssignTo: &lePass, MinSize: d.Size{Width: 160, Height: 0}},
							d.PushButton{Text: "随机", OnClicked: func() { lePass.SetText(genPassword()) }},
						},
					},
					d.Composite{AssignTo: &siteBox, Layout: d.HBox{}, Children: []d.Widget{
						d.Label{Text: "绑定网络（不勾=全部）："},
					}},
					d.Composite{
						Layout: d.HBox{},
						Children: []d.Widget{
							d.Label{AssignTo: &dlgErr, Text: "", TextColor: walk.RGB(220, 40, 40)},
							d.HSpacer{},
							d.PushButton{Text: "创建账号并复制", OnClicked: func() {
								name := leUser.Text()
								pass := lePass.Text()
								if name == "" || len(pass) < 8 {
									dlgErr.SetText("账号必填，密码至少 8 位")
									return
								}
								var sites []string
								for i, cb := range siteCbx {
									if cb.Checked() && i < len(st.Config.Sites) {
										sites = append(sites, st.Config.Sites[i].SiteID)
									}
								}
								var res apiErr
								_ = u.api.postJSON("api/account/add", map[string]interface{}{
									"adminPass": adminPass, "user": name, "pass": pass, "sites": sites,
								}, &res)
								if !res.OK {
									dlgErr.SetText(res.Error)
									return
								}
								// 复制文本：账号 + 密码 + 可访问网络
								var sb strings.Builder
								sb.WriteString("账号：" + name + "\n密码：" + pass + "\n可访问网络：\n")
								if len(sites) == 0 {
									for _, s := range st.Config.Sites {
										sb.WriteString(fmt.Sprintf("· %s — %s\n", s.Name, s.Relay))
									}
								} else {
									for _, id := range sites {
										for _, s := range st.Config.Sites {
											if s.SiteID == id {
												sb.WriteString(fmt.Sprintf("· %s — %s\n", s.Name, s.Relay))
											}
										}
									}
								}
								copyText = sb.String()
								_ = walk.Clipboard().SetText(copyText)
								dlgErr.SetText("已创建并复制到剪贴板：" + name)
								leUser.SetText("")
								lePass.SetText("")
								reloadList()
							}},
						},
					},
				},
			},
		},
	}.Create(u.main)
	// 站点复选框要等 siteBox 建好再放
	rebuildSites()
	dlg.Run()
}
