package main

// pageHTML 是内嵌的管理页面（现代卡片式仪表盘，单页，通过 fetch 调本地 API）。
const pageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>私有隧道 · 管理</title>
<style>
  :root{--bg:#0f172a;--card:#1e293b;--card2:#273449;--txt:#e2e8f0;--mut:#94a3b8;--acc:#3b82f6;--ok:#22c55e;--warn:#f59e0b;--err:#ef4444;--line:#334155}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
  .wrap{max-width:1100px;margin:0 auto;padding:18px 16px 80px}
  h1{font-size:20px;margin:0 0 4px}
  .sub{color:var(--mut);font-size:12px;margin-bottom:16px}
  .row{display:flex;gap:12px;flex-wrap:wrap}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:14px}
  .card h2{font-size:14px;margin:0 0 10px;display:flex;align-items:center;gap:8px}
  .card h2 .icon{width:18px;height:18px;border-radius:5px;background:var(--acc);display:inline-block}
  .stat{background:var(--card2);border-radius:10px;padding:10px 12px;min-width:120px;flex:1}
  .stat .k{color:var(--mut);font-size:11px}
  .stat .v{font-size:20px;font-weight:700;margin-top:2px}
  .mut{color:var(--mut)}
  .dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:middle}
  .dot.on{background:var(--ok);box-shadow:0 0 8px var(--ok)}
  .dot.off{background:var(--err)}
  .dot.wait{background:var(--warn)}
  button{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:7px 13px;font-size:13px;cursor:pointer}
  button:hover{filter:brightness(1.1)}
  button.ghost{background:transparent;border:1px solid var(--line);color:var(--txt)}
  button.danger{background:var(--err)}
  button.sm{padding:4px 9px;font-size:12px;border-radius:6px}
  input,select{background:#0b1220;border:1px solid var(--line);color:var(--txt);border-radius:8px;padding:7px 10px;font-size:13px;outline:none}
  input:focus,select:focus{border-color:var(--acc)}
  label{font-size:12px;color:var(--mut);display:block;margin:6px 0 3px}
  .field{display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap}
  .field>div{flex:1;min-width:120px}
  .asset{background:var(--card2);border-radius:10px;padding:10px 12px;display:flex;align-items:center;gap:10px;margin-bottom:8px}
  .asset .name{font-weight:600}
  .asset .addr{color:var(--mut);font-size:12px}
  .asset .sp{flex:1}
  .tag{font-size:11px;background:#0b1220;border:1px solid var(--line);border-radius:6px;padding:1px 6px;color:var(--mut)}
  .chip{display:inline-flex;align-items:center;gap:5px;background:var(--card2);border:1px solid var(--line);border-radius:20px;padding:4px 12px;margin:0 8px 8px 0;cursor:pointer}
  .chip.sel{border-color:var(--acc);background:#1e3a5f}
  .log{background:#0b1220;border-radius:8px;padding:10px;font:12px/1.5 ui-monospace,Consolas,monospace;white-space:pre-wrap;max-height:260px;overflow:auto;color:#cbd5e1}
  .grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
  .modal{position:fixed;inset:0;background:rgba(0,0,0,.55);display:none;align-items:center;justify-content:center;z-index:99}
  .modal.show{display:flex}
  .box{background:var(--card);border-radius:14px;padding:18px;width:440px;max-width:92vw;max-height:88vh;overflow:auto}
  .toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#0b1220;border:1px solid var(--line);border-radius:10px;padding:9px 16px;font-size:13px;display:none;z-index:100}
  .toast.show{display:block}
  .ok{color:var(--ok)}.err{color:var(--err)}.warn{color:var(--warn)}
  .sec{margin-bottom:6px}
  .login-page{position:fixed;inset:0;background:var(--bg);display:flex;align-items:center;justify-content:center;z-index:200}
  .login-card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:26px 28px;width:360px;max-width:92vw;box-shadow:0 12px 40px rgba(0,0,0,.4)}
  .login-title{font-size:22px;font-weight:700;text-align:center}
  .login-sub{color:var(--mut);font-size:13px;text-align:center;margin:6px 0 16px}
  .login-foot{color:var(--mut);font-size:12px;text-align:center;margin-top:14px}
</style>
</head>
<body>
<!-- 登录页：未登录时只显示这一页 -->
<div id="loginPage" class="login-page">
  <div class="login-card">
    <div class="login-title">私有隧道</div>
    <div class="login-sub">请使用管理员分配的账号密码登录</div>
    <label>relay 地址:端口</label><input id="lgRelay" style="width:100%" placeholder="223.112.238.68:7100">
    <label>账号</label><input id="lgUser" style="width:100%" autocomplete="username">
    <label>密码</label><input id="lgPass" type="password" style="width:100%" autocomplete="current-password">
    <div id="lgErr" class="err" style="font-size:12px;margin-top:8px;min-height:16px"></div>
    <div style="margin-top:10px;display:flex;gap:8px">
      <button id="btnLogin" style="flex:1;padding:9px 13px;font-size:14px">登录</button>
      <button class="ghost" id="btnExit" title="退出程序">退出</button>
    </div>
    <div class="login-foot">登录成功后即可看到网络切换、资产、端口转发等功能</div>
  </div>
</div>

<!-- 主界面：登录后才显示 -->
<div id="appMain" class="wrap" style="display:none">
  <h1>私有隧道 <span id="ver" class="mut" style="font-size:12px;font-weight:400"></span></h1>
  <div class="sub" id="sub">Windows 客户端 · 管理面板</div>

  <!-- 连接状态 -->
  <div class="card">
    <h2><span class="icon"></span>连接状态
      <span class="sp" style="flex:1"></span>
      <button id="btnConnect" class="sm">连接</button>
      <button id="btnDisconnect" class="sm ghost">断开</button>
      <button id="btnTest" class="sm ghost">测试连通性</button>
    </h2>
    <div class="row">
      <div class="stat"><div class="k">状态</div><div class="v" id="stState">—</div></div>
      <div class="stat"><div class="k">当前环境</div><div class="v" id="stSite" style="font-size:15px">—</div></div>
      <div class="stat"><div class="k">连接池</div><div class="v" id="stPool">—</div></div>
      <div class="stat"><div class="k">活跃流</div><div class="v" id="stFlow">—</div></div>
      <div class="stat"><div class="k">流量 收/发</div><div class="v" id="stTraffic" style="font-size:15px">—</div></div>
      <div class="stat"><div class="k">延迟</div><div class="v" id="stLat" style="font-size:15px">—</div></div>
    </div>
    <div id="stErr" class="err" style="margin-top:8px;font-size:12px"></div>
  </div>

  <!-- 账号 -->
  <div class="card">
    <h2><span class="icon" style="background:#a855f7"></span>账号
      <span class="sp" style="flex:1"></span>
      <button id="btnAcct" class="sm ghost">管理账号…</button>
      <button id="btnLogout" class="sm danger">退出登录</button>
    </h2>
    <div id="acctBox"></div>
  </div>

  <!-- 环境 -->
  <div class="card">
    <h2><span class="icon" style="background:#06b6d4"></span>环境</h2>
    <div id="siteBox"></div>
  </div>

  <!-- 资产 -->
  <div class="card">
    <h2><span class="icon" style="background:#f59e0b"></span>内网资产
      <span class="sp" style="flex:1"></span>
      <button id="btnAddAsset" class="sm ghost">＋ 添加资产</button>
    </h2>
    <div id="assetBox" class="mut">暂无资产</div>
  </div>

  <!-- 端口转发 -->
  <div class="card">
    <h2><span class="icon" style="background:#8b5cf6"></span>端口转发</h2>
    <div class="field" style="margin-bottom:8px">
      <div><input id="fwRule" placeholder="本地端口:目标主机:目标端口 例 10022:10.10.1.91:22" style="width:100%"></div>
      <button id="btnFwAdd" class="sm">添加</button>
    </div>
    <div id="fwBox" class="mut">暂无转发规则</div>
  </div>

  <!-- 连接池 / TUN -->
  <div class="card">
    <h2><span class="icon" style="background:#10b981"></span>高级</h2>
    <div class="row" style="align-items:center">
      <div class="stat" style="flex:2">
        <div class="k">全局直连（TUN，WinTUN）</div>
        <div style="display:flex;align-items:center;gap:10px;margin-top:6px">
          <span id="tunState" class="mut">未启用</span>
          <button id="btnTun" class="sm ghost">切换</button>
        </div>
        <div id="tunErr" class="err" style="font-size:11px;margin-top:4px"></div>
        <div class="mut" style="font-size:11px;margin-top:4px">开启 TUN 需要以管理员身份运行本程序</div>
      </div>
      <div class="stat" style="flex:2">
        <div class="k">连接池</div>
        <div style="display:flex;align-items:center;gap:10px;margin-top:6px">
          <button id="btnPool" class="sm ghost">重建连接池（重启 client）</button>
        </div>
      </div>
      <div class="stat" style="flex:1">
        <div class="k">开机自启</div>
        <div style="display:flex;align-items:center;gap:10px;margin-top:6px">
          <span id="autoState" class="mut">—</span>
          <button id="btnAuto" class="sm ghost">切换</button>
        </div>
      </div>
    </div>
  </div>

  <!-- 连接池明细 -->
  <div class="card">
    <h2><span class="icon" style="background:#10b981"></span>连接池明细</h2>
    <div id="poolBox" class="mut">未连接</div>
  </div>

  <!-- 日志 -->
  <div class="card">
    <h2><span class="icon" style="background:#64748b"></span>日志
      <span class="sp" style="flex:1"></span>
      <button id="btnLog" class="sm ghost">刷新</button>
      <button id="btnReload" class="sm ghost">重载配置</button>
    </h2>
    <div class="log" id="logBox">点「刷新」加载日志</div>
  </div>
</div>

<!-- 管理账号弹窗（仅登录后可用） -->
<div class="modal" id="modalAcct">
  <div class="box">
    <h2 style="margin-top:0">管理账号</h2>
    <div id="adminForm">
      <h3 style="margin:0 0 8px;font-size:14px">账号管理</h3>
      <div id="adminUnlock">
        <label>管理密码</label>
        <div style="display:flex;gap:6px"><input id="adAdminPass" type="password" style="flex:1" placeholder="管理员密码"><button class="sm" id="btnUnlock">解锁</button></div>
      </div>
      <div id="adminList" class="mut" style="margin-top:8px">需要先输入管理密码</div>
      <hr style="border-color:var(--line)">
      <h4 style="margin:6px 0;font-size:13px">新建账号</h4>
      <label>账号名</label><input id="adUser" style="width:100%">
      <label>初始密码</label>
      <div style="display:flex;gap:6px"><input id="adPass" style="flex:1"><button class="sm" id="btnRand">随机</button></div>
      <label>绑定网络（留空=全部）</label><div id="adSites"></div>
      <div style="margin-top:12px;display:flex;gap:8px">
        <button id="btnAddUser">创建账号</button>
        <button class="ghost" onclick="closeModal('modalAcct')">关闭</button>
      </div>
      <div id="copyBox" style="display:none;background:#0b1220;border-radius:8px;padding:10px;margin-top:10px;font:12px/1.6 ui-monospace,Consolas,monospace">
        <div id="copyTxt"></div>
        <button class="sm" id="btnCopy" style="margin-top:6px">复制账号密码和网络</button>
      </div>
    </div>
  </div>
</div>

<!-- 资产弹窗 -->
<div class="modal" id="modalAsset">
  <div class="box">
    <h2 style="margin-top:0" id="assetTitle">添加资产</h2>
    <input type="hidden" id="asID">
    <label>名称</label><input id="asName" style="width:100%" placeholder="ESXi 宿主机">
    <div class="grid2">
      <div><label>地址</label><input id="asHost" style="width:100%" placeholder="10.10.1.10"></div>
      <div><label>端口</label><input id="asPort" style="width:100%" placeholder="443"></div>
    </div>
    <div class="grid2">
      <div><label>协议</label><select id="asScheme" style="width:100%">
        <option>https</option><option>http</option><option>ssh</option><option>smb</option><option>rdp</option><option>vnc</option></select></div>
      <div><label>本地转发端口（可选）</label><input id="asLocal" style="width:100%" placeholder="留空=直连"></div>
    </div>
    <div class="grid2">
      <div><label>账号（ssh 用）</label><input id="asUser" style="width:100%" placeholder="root"></div>
      <div><label>MAC（唤醒用，可选）</label><input id="asMac" style="width:100%" placeholder="AA:BB:CC:DD:EE:FF"></div>
    </div>
    <label>备注</label><input id="asNote" style="width:100%">
    <div style="margin-top:14px;display:flex;gap:8px">
      <button id="btnSaveAsset">保存</button>
      <button class="ghost" onclick="closeModal('modalAsset')">取消</button>
    </div>
  </div>
</div>

<div class="toast" id="toast"></div>

<script>
let state = null, pollTimer = null, adminPass = "", adminList = [];

function toast(msg, isErr){ const t=document.getElementById('toast'); t.textContent=msg; t.className='toast show'+(isErr?' err':''); clearTimeout(t._t); t._t=setTimeout(()=>t.className='toast',2200); }
function openModal(id){document.getElementById(id).classList.add('show')}
function closeModal(id){document.getElementById(id).classList.remove('show')}
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function bytes(n){if(!n)return '0';const u=['B','KB','MB','GB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return n.toFixed(i?1:0)+u[i]}

async function api(path, body){
  const opt = body===undefined ? {} : {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)};
  const r = await fetch(path, opt);
  return r.json();
}

async function refresh(){
  try{
    state = await api('/api/state');
    render();
  }catch(e){}
  return state;
}

function render(){
  if(!state) return;
  const st = state.status;
  const c = state.config;
  // 登录门禁：未登录只显示登录页，隐藏整个主界面
  const logged = !!c.loggedInUser;
  document.getElementById('loginPage').style.display = logged ? 'none' : 'flex';
  document.getElementById('appMain').style.display = logged ? '' : 'none';
  if(!logged){
    // 登录页预填 relay
    const lr = document.getElementById('lgRelay');
    if(!lr.value) lr.value = c.adminRelay || (c.sites&&c.sites[0]&&c.sites[0].relay) || c.relay || '';
    return;
  }
  // 顶部状态
  const ready = st && st.ready;
  const stEl = document.getElementById('stState');
  stEl.innerHTML = (state.running
    ? (ready ? '<span class="dot on"></span>已连接' : '<span class="dot wait"></span>连接中')
    : '<span class="dot off"></span>未连接');
  stEl.className = 'v ' + (ready?'ok':(state.running?'warn':'err'));
  document.getElementById('stSite').textContent = state.activeName || '—';
  document.getElementById('stPool').textContent = st ? (st.pool_alive+'/'+st.pool_total) : '—';
  document.getElementById('stFlow').textContent = st ? (st.active??0) : '—';
  document.getElementById('stTraffic').textContent = st ? (bytes(st.rx_bytes||0)+' / '+bytes(st.tx_bytes||0)) : '—';
  document.getElementById('stLat').textContent = (st && st.pool && st.pool.length) ? (Math.min(...st.pool.filter(p=>p.rtt_ms>0).map(p=>p.rtt_ms)).toFixed(0)+' ms') : '—';
  const errEl = document.getElementById('stErr');
  errEl.textContent = st && st.last_error ? ('最近错误：'+st.last_error) : '';
  document.getElementById('btnConnect').style.display = (!state.running && c.loggedInUser) ? '' : 'none';
  document.getElementById('btnDisconnect').style.display = state.running ? '' : 'none';
  document.getElementById('btnTest').style.display = (state.running && c.loggedInUser) ? '' : 'none';

  // 账号区
  const ab = document.getElementById('acctBox');
  ab.innerHTML = '<div><span class="dot on"></span>已登录账号 <b>'+esc(c.loggedInUser)+'</b></div>'
    + '<div class="mut" style="font-size:12px;margin-top:4px">可在「环境」里切换有权限的网络；切换后自动重连</div>';

  // 环境：只列已登录账号有权限的网络（全权限=AuthSites 为空列全部）
  const sb = document.getElementById('siteBox');
  const auths = c.authorizedSites || [];
  const allow = (s) => {
    if(!c.loggedInUser) return false;
    if(auths.length === 0) return true;
    return auths.includes(s.siteID);
  };
  const visible = (c.sites||[]).filter(allow);
  if(!c.loggedInUser){
    sb.innerHTML = '<div class="mut">请先登录账号，登录后显示可访问的网络</div>';
  } else if(!visible.length){
    sb.innerHTML = '<div class="mut">当前账号没有可访问的网络</div>';
  } else {
    sb.innerHTML = visible.map(s=>
      '<span class="chip'+(s.name===c.activeSite?' sel':'')+'" data-site="'+esc(s.name)+'">'
      + '<b>'+esc(s.name)+'</b> <span class="mut" style="font-size:11px">'+esc(s.siteID||'默认')+'</span></span>'
    ).join('');
  }
  sb.querySelectorAll('.chip').forEach(el=>el.onclick=async()=>{
    const r = await api('/api/site',{name:el.dataset.site});
    if(!r.ok) toast(r.error||'切换失败', true); else toast('已切换到 '+el.dataset.site);
    refresh();
  });

  // 资产
  const asb = document.getElementById('assetBox');
  if(!c.assets || !c.assets.length){ asb.innerHTML='<div class="mut">暂无资产</div>'; }
  else {
    asb.innerHTML = c.assets.map(a=>{
      const isActive = a.id && state._activeAsset === a.id;
      return '<div class="asset">'
        +'<div><div class="name">'+esc(a.name)+' <span class="tag">'+esc(a.scheme)+'</span></div>'
        +'<div class="addr">'+esc(a.host)+':'+esc(a.port)+(a.note?' · '+esc(a.note):'')+'</div></div>'
        +'<div class="sp"></div>'
        +(a.mac?'<button class="sm ghost" data-wake="'+esc(a.id)+'">唤醒</button>':'')
        +'<button class="sm" data-open="'+esc(a.id)+'">打开</button>'
        +'<button class="sm ghost" data-edit="'+esc(a.id)+'">编辑</button>'
        +'<button class="sm danger" data-del="'+esc(a.id)+'">删</button>'
        +'</div>';
    }).join('');
    asb.querySelectorAll('[data-open]').forEach(b=>b.onclick=async()=>{
      const r=await api('/api/asset/open',{id:b.dataset.open}); if(!r.ok) toast(r.error||'打开失败',true);
    });
    asb.querySelectorAll('[data-wake]').forEach(b=>b.onclick=async()=>{
      const r=await api('/api/asset/wake',{id:b.dataset.wake});
      toast((r.ok?'已发送唤醒包':'唤醒失败')+(r.lines?'：'+r.lines.join('；'):''), !r.ok);
    });
    asb.querySelectorAll('[data-edit]').forEach(b=>b.onclick=()=>openAssetModal(b.dataset.edit));
    asb.querySelectorAll('[data-del]').forEach(b=>b.onclick=async()=>{
      const r=await api('/api/asset/del',{id:b.dataset.del}); if(r.ok) refresh();
    });
  }

  // 端口转发
  const fw = c.forwards || [];
  const fwb = document.getElementById('fwBox');
  if(!fw.length) fwb.innerHTML='<div class="mut">暂无转发规则</div>';
  else fwb.innerHTML = fw.map(r=>'<div class="asset"><span class="name">'+esc(r)+'</span><div class="sp"></div>'
    +'<button class="sm danger" data-fwdel="'+esc(r)+'">删</button></div>').join('');
  fwb.querySelectorAll('[data-fwdel]').forEach(b=>b.onclick=async()=>{const r=await api('/api/forward/del',{rule:b.dataset.fwdel}); if(r.ok) refresh()});

  // TUN
  const tunOn = !!(st && st.tun && st.tun.enabled);
  document.getElementById('tunState').textContent = tunOn ? ('已启用 · '+(st.tun.device||'')+' · '+((st.tun.routes||[]).join(','))) : '未启用';
  const tunErr = document.getElementById('tunErr');
  tunErr.textContent = (st && st.tun && st.tun.error) ? ('TUN 错误：'+st.tun.error) : (state.tunError||'');
  document.getElementById('tunState').className = tunOn?'ok':'mut';
  document.getElementById('autoState').textContent = state.autoStart ? '已开启' : '未开启';

  // 连接池明细
  const pbox = document.getElementById('poolBox');
  if(st && st.pool && st.pool.length){
    pbox.innerHTML = st.pool.map(p => '<div class="asset" style="padding:6px 10px;margin-bottom:4px">'
      + '<span class="dot '+(p.alive?'on':'off')+'"></span>'
      + '<span>#'+p.i+'</span>'
      + '<span class="tag">'+(p.alive?'在线':'断开')+'</span>'
      + (p.rtt_ms? '<span class="tag">RTT '+p.rtt_ms.toFixed(0)+' ms</span>':'')
      + (p.active? '<span class="tag">流 '+p.active+'</span>':'')
      + (p.err? '<span class="err" style="font-size:11px">'+esc(p.err)+'</span>':'')
      + '</div>').join('');
  } else {
    pbox.innerHTML = '<div class="mut">未连接</div>';
  }
}

async function doAction(path, body, okMsg){
  const r = await api(path, body||{});
  toast(r.ok ? (okMsg||'操作成功') : (r.error||'操作失败'), !r.ok);
  refresh();
  return r;
}

// ── 弹窗逻辑 ──
document.getElementById('btnAcct').onclick = ()=>{
  // 只有已登录才能打开账号管理
  if(!state || !state.config || !state.config.loggedInUser) return;
  document.getElementById('adminUnlock').style.display='';
  document.getElementById('adminList').textContent='需要先输入管理密码';
  document.getElementById('adAdminPass').value = adminPass||'';
  openModal('modalAcct');
  tryAutoUnlock();
};

async function doLogin(){
  const relay=document.getElementById('lgRelay').value.trim();
  const user=document.getElementById('lgUser').value.trim();
  const pass=document.getElementById('lgPass').value;
  const errEl = document.getElementById('lgErr');
  errEl.textContent = '';
  if(!user||!pass){ errEl.textContent='账号和密码都要填'; return; }
  const r=await api('/api/account/login',{relay,user,pass});
  if(!r.ok){ errEl.textContent = r.error||'登录失败'; return; }
  document.getElementById('lgPass').value = '';
  await refresh();
  toast('登录成功：'+r.login.user);
}
document.getElementById('btnLogin').onclick = doLogin;
document.getElementById('lgPass').addEventListener('keydown', (e)=>{ if(e.key==='Enter') doLogin(); });
document.getElementById('btnExit').onclick = async ()=>{
  try{ await fetch('/api/quit',{method:'POST'}); }catch(e){}
  window.close();
};

document.getElementById('btnLogout').onclick = async ()=>{
  const r=await api('/api/account/logout',{});
  toast(r.ok?'已退出登录':'退出失败',!r.ok);
  await refresh();
};

async function loadAdmin(){
  const pass = document.getElementById('adAdminPass').value;
  if(!pass){ return; }
  const r = await fetch('/api/account/list?adminPass='+encodeURIComponent(pass)).then(x=>x.json());
  if(!r.ok){ toast(r.error||'管理密码错误', true); return; }
  adminPass = pass;
  adminList = r.accounts||[];
  renderAdminList();
  renderAdminSites();
  document.getElementById('adminUnlock').style.display='none';
}

document.getElementById('btnUnlock').onclick = loadAdmin;

// 自动尝试用已存管理密码解锁（不必每次输入）
async function tryAutoUnlock(){
  if(!state || !state.hasAdmin) return;
  const r = await fetch('/api/account/list').then(x=>x.json());
  if(r.ok){ adminList = r.accounts||[]; renderAdminList(); renderAdminSites(); document.getElementById('adminUnlock').style.display='none'; }
}

function renderAdminList(){
  const box = document.getElementById('adminList');
  if(!adminList.length){box.innerHTML='<div class="mut">暂无账号</div>';return;}
  box.innerHTML = adminList.map(a=>'<div class="asset" style="margin-bottom:4px">'
   +'<div><div class="name">'+esc(a.user)+'</div><div class="addr">'+esc((a.sites||[]).length?a.sites.join(', '):'全部网络')+'</div></div>'
   +'<div class="sp"></div><button class="sm danger" data-adel="'+esc(a.user)+'">删</button></div>').join('');
  box.querySelectorAll('[data-adel]').forEach(b=>b.onclick=async()=>{
    const r=await api('/api/account/del',{adminPass,user:b.dataset.adel});
    toast(r.ok?'已删除':'删除失败：'+(r.error||''),!r.ok);
    if(r.ok){adminList=adminList.filter(x=>x.user!==b.dataset.adel);renderAdminList();}
  });
}

function renderAdminSites(){
  const box=document.getElementById('adSites');
  const ids=(state.config.sites||[]).map(s=>s.siteID);
  box.innerHTML = ids.map(id=>'<label style="display:inline-block;margin-right:12px"><input type="checkbox" value="'+esc(id)+'"> '+esc(id||'默认站点')+'</label>').join('');
}

document.getElementById('btnRand').onclick = ()=>{
  const chars='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  let s=''; for(let i=0;i<12;i++) s+=chars[Math.floor(Math.random()*chars.length)];
  document.getElementById('adPass').value=s;
};

document.getElementById('btnAddUser').onclick = async ()=>{
  const user=document.getElementById('adUser').value.trim();
  const pass=document.getElementById('adPass').value;
  if(!user||pass.length<8){toast('账号必填，密码至少 8 位',true);return;}
  const sites=[...document.querySelectorAll('#adSites input:checked')].map(x=>x.value).filter(x=>x!=null);
  const r=await api('/api/account/add',{adminPass,user,pass,sites});
  if(!r.ok){toast(r.error||'创建失败',true);return;}
  toast('账号已创建');
  adminList.push({user,sites});
  renderAdminList();
  // 显示可复制文本
  const netLines = (sites.length?sites:(state.config.sites||[]).map(s=>s.siteID)).map(id=>{
    const p=(state.config.sites||[]).find(s=>s.siteID===id)||{};
    return '· '+(p.name||id||'默认')+' — '+(p.relay||state.config.relay);
  });
  const txt = '账号：'+user+'\n密码：'+pass+'\n可访问网络：\n'+netLines.join('\n');
  document.getElementById('copyTxt').innerText = txt;
  document.getElementById('copyBox').style.display='';
  document.getElementById('btnCopy').onclick=async ()=>{
    try{ await navigator.clipboard.writeText(txt); toast('已复制'); }catch(e){ toast('复制失败，请手动选中', true); }
  };
};

// ── 资产弹窗 ──
function openAssetModal(id){
  const a = id ? (state.config.assets||[]).find(x=>x.id===id) : null;
  document.getElementById('assetTitle').textContent = a?'编辑资产':'添加资产';
  document.getElementById('asID').value = a?a.id:'';
  document.getElementById('asName').value = a?a.name:'';
  document.getElementById('asHost').value = a?a.host:'';
  document.getElementById('asPort').value = a?a.port:'';
  document.getElementById('asScheme').value = a?a.scheme:'https';
  document.getElementById('asLocal').value = a&&a.localPort?a.localPort:'';
  document.getElementById('asUser').value = a?a.user||'':'';
  document.getElementById('asMac').value = a?a.mac||'':'';
  document.getElementById('asNote').value = a?a.note||'':'';
  openModal('modalAsset');
}
document.getElementById('btnAddAsset').onclick = ()=>openAssetModal(null);
document.getElementById('btnSaveAsset').onclick = async ()=>{
  const a = {
    id: document.getElementById('asID').value || (crypto.randomUUID?crypto.randomUUID():String(Date.now())),
    name: document.getElementById('asName').value.trim(),
    host: document.getElementById('asHost').value.trim(),
    port: parseInt(document.getElementById('asPort').value)||0,
    scheme: document.getElementById('asScheme').value,
    user: document.getElementById('asUser').value.trim(),
    localPort: parseInt(document.getElementById('asLocal').value)||0,
    mac: document.getElementById('asMac').value.trim(),
    note: document.getElementById('asNote').value.trim(),
  };
  if(!a.name||!a.host||!a.port){toast('名称、地址、端口必填',true);return;}
  const r=await api('/api/asset/save',a);
  if(!r.ok){toast(r.error||'保存失败',true);return;}
  toast('已保存'); closeModal('modalAsset'); refresh();
};

// 按钮绑定
document.getElementById('btnConnect').onclick = ()=>doAction('/api/connect',{},'已连接');
document.getElementById('btnDisconnect').onclick = ()=>doAction('/api/disconnect',{},'已断开');
document.getElementById('btnTest').onclick = async ()=>{
  toast('测试中…');
  const r = await api('/api/test',{});
  toast(r.ok?('通过 · '+r.target+' · '+r.ms+' ms'):('失败：'+(r.error||'')), !r.ok);
};
document.getElementById('btnTun').onclick = ()=>{
  const on = !(state.status && state.status.tun && state.status.tun.enabled);
  doAction('/api/tun',{on}, on?'已开启 TUN':'已关闭 TUN');
};
document.getElementById('btnPool').onclick = ()=>doAction('/api/pool/rebuild',{},'已重建连接池');
document.getElementById('btnAuto').onclick = ()=>{
  const on = !state.autoStart;
  doAction('/api/autostart',{on}, on?'已开启开机自启':'已关闭开机自启');
};
document.getElementById('btnFwAdd').onclick = async ()=>{
  const rule=document.getElementById('fwRule').value.trim();
  if(!rule){toast('请输入转发规则',true);return;}
  const r=await api('/api/forward/add',{rule});
  if(!r.ok){toast(r.error||'添加失败',true);return;}
  document.getElementById('fwRule').value=''; toast('已添加'); refresh();
};
document.getElementById('btnLog').onclick = async ()=>{
  const r=await api('/api/log'); document.getElementById('logBox').textContent=r.log||'(无日志)';
};
document.getElementById('btnReload').onclick = ()=>{ doAction('/api/config/reload',{},'已重载配置'); };

refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>`
