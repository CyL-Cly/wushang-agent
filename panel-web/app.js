/* Wushang Server Panel - single page frontend (no external dependencies) */
'use strict';

const S = { user: null, panelName: 'Wushang 服务器面板', settings: {}, timer: null, poll: null, page: '', modal: null };
const $ = s => document.querySelector(s);
const esc = s => String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function fmtSize(n) {
  n = Number(n || 0);
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  if (n < 1099511627776) return (n / 1073741824).toFixed(2) + ' GB';
  return (n / 1099511627776).toFixed(2) + ' TB';
}
function fmtTime(t) {
  if (!t) return '-';
  const d = new Date(Number(t) * 1000);
  const p = x => String(x).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}
function fmtDur(sec) {
  sec = Math.floor(Number(sec || 0));
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  return (d > 0 ? d + ' 天 ' : '') + h + ' 小时 ' + m + ' 分';
}
function toast(msg, ok) {
  const el = document.createElement('div');
  el.className = 'toast ' + (ok === false ? 'err' : 'ok');
  el.textContent = msg;
  $('#toast-root').appendChild(el);
  setTimeout(() => el.remove(), 3200);
}
// Every request must carry the random secure entry, which is the first path
// segment of the page URL.
const BASE = location.pathname.replace(/\/index\.html$/, '').replace(/\/+$/, '');
function apiUrl(path) { return BASE + path; }
async function api(method, path, body, raw) {
  const opt = { method, credentials: 'same-origin', headers: { 'X-Wushang': '1' } };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch(apiUrl(path), opt);
  const text = await r.text();
  let j = {};
  try { j = text ? JSON.parse(text) : {}; } catch (e) { throw new Error('响应格式错误：' + text.slice(0, 100)); }
  if (r.status === 401 && !path.startsWith('/api/auth/')) { S.user = null; location.hash = '#/login'; throw new Error(j.error || '请先登录'); }
  if (!r.ok || j.ok === false) throw new Error(j.error || ('请求失败 HTTP ' + r.status));
  return raw ? j : (j.data !== undefined ? j.data : j);
}
async function act(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg); return r; }
  catch (e) { toast(e.message || String(e), false); throw e; }
}
function openModal(html) { $('#modal-root').innerHTML = '<div class="modal-mask" onclick="if(event.target===this)App.closeModal()"><div class="modal">' + html + '</div></div>'; }
function openModalWide(html) { $('#modal-root').innerHTML = '<div class="modal-mask" onclick="if(event.target===this)App.closeModal()"><div class="modal wide">' + html + '</div></div>'; }
function closeModal() { $('#modal-root').innerHTML = ''; }
function modalBody() {
  const m = $('#modal-root');
  const obj = {};
  m.querySelectorAll('[name]').forEach(el => {
    if (el.type === 'checkbox') obj[el.name] = el.checked;
    else if (el.type === 'number') obj[el.name] = el.value === '' ? '' : Number(el.value);
    else obj[el.name] = el.value;
  });
  return obj;
}
function stopPolling() { if (S.poll) { clearInterval(S.poll); S.poll = null; } }
function startPolling(fn, ms) { stopPolling(); fn(); S.poll = setInterval(fn, ms); }

const NAV = [
  ['home', '首页', '⌂'], ['sites', '网站', '🌐'], ['waf', 'WAF', '🛡'], ['files', '文件', '📁'], ['security', '安全', '⛨'],
  ['monitor', '监控', '📈'], ['docker', 'Docker', '🐳'], ['software', '软件商店', '📦'], ['node', 'Node 项目', '⬢'],
  ['cron', '计划任务', '⏱'], ['logs', '日志', '📄'], ['domains', '域名', '🌍'], ['terminal', '终端', '>_'],
  ['backup', '备份', '💾'], ['tasks', '后台任务', '⚙'], ['settings', '设置', '⚙'],
];

const App = {
  closeModal,
  go(hash) { location.hash = hash; },
  async logout() { try { await api('POST', '/api/auth/logout', {}); } catch (e) { } S.user = null; location.hash = '#/login'; },

  /* ---------------- login ---------------- */
  renderLogin() {
    stopPolling();
    const name = S.panelName || 'Wushang 服务器面板';
    $('#app').innerHTML = '<div class="login-wrap" style="width:100%"><div class="login-box">' +
      '<h2>' + esc(name) + '</h2><div class="muted small" style="margin-bottom:16px">请登录以管理服务器</div>' +
      '<input id="lg-user" placeholder="用户名" autocomplete="username" value="admin">' +
      '<input id="lg-pass" type="password" placeholder="密码" autocomplete="current-password">' +
      '<button class="primary" onclick="App.doLogin()">登 录</button></div></div>';
    $('#lg-pass').addEventListener('keydown', e => { if (e.key === 'Enter') App.doLogin(); });
    setTimeout(() => $('#lg-pass').focus(), 50);
  },
  async doLogin() {
    try {
      const u = $('#lg-user').value.trim(), p = $('#lg-pass').value;
      if (!u || !p) return toast('请输入用户名和密码', false);
      const d = await api('POST', '/api/auth/login', { username: u, password: p });
      S.user = d.user || { name: u };
      location.hash = '#/home';
    } catch (e) { toast(e.message, false); }
  },

  /* ---------------- layout ---------------- */
  render(page, title, bodyHtml, after) {
    S.page = page;
    const active = page === 'site' ? 'sites' : page === 'file' ? 'files' : page;
    $('#app').innerHTML = '<div id="side"><div class="brand">' + esc(S.panelName) + '</div><nav>' +
      NAV.map(([k, label, icon]) => '<a href="#/' + k + '" class="' + (k === active ? 'active' : '') + '"><span>' + icon + '</span>' + label + '</a>').join('') +
      '</nav><div class="foot"><div>' + esc(S.user ? S.user.name : '') + ' <span class="badge">' + (S.user && S.user.role === 'readonly' ? '只读' : '管理员') + '</span></div>' +
      '<div style="margin-top:6px"><a href="javascript:App.logout()">退出登录</a></div></div></div>' +
      '<div id="main"><div id="topbar"><div class="title">' + esc(title) + '</div><div class="muted small">' +
      (S.user ? esc(S.user.name) : '') + '</div></div><div id="view">' + bodyHtml + '</div></div>';
    if (after) after();
  },
  async loadSettings() { try { S.settings = await api('GET', '/api/settings'); } catch (e) { } },

  /* ---------------- router ---------------- */
  async route() {
    stopPolling();
    closeModal();
    if (S.timer) { clearTimeout(S.timer); S.timer = null; }
    let hash = location.hash.replace(/^#\/?/, '') || 'home';
    const [pathPart, qs] = hash.split('?');
    const q = {}; (qs || '').split('&').forEach(kv => { const [k, v] = kv.split('='); if (k) q[decodeURIComponent(k)] = decodeURIComponent(v || ''); });
    const seg = pathPart.split('/');
    const page = seg[0];
    if (page === 'login') return App.renderLogin();
    try {
      const st = await api('GET', '/api/auth/status');
      if (!st.logged_in) return App.renderLogin();
      S.user = st.user; S.panelName = st.panel_name || 'Wushang 服务器面板';
    } catch (e) { return App.renderLogin(); }
    try {
      switch (page) {
        case 'home': return await App.pageHome();
        case 'sites': return await App.pageSites();
        case 'waf': return await App.pageWaf();
        case 'site': return await App.pageSite(seg[1]);
        case 'files': return await App.pageFiles(q.path || '/www/wwwroot', q.trash === '1');
        case 'security': return await App.pageSecurity(seg[1] || 'scan');
        case 'monitor': return await App.pageMonitor();
        case 'docker': return await App.pageDocker(seg[1] || 'containers');
        case 'software': return await App.pageSoftware();
        case 'node': return await App.pageNode();
        case 'cron': return await App.pageCron();
        case 'logs': return await App.pageLogs();
        case 'domains': return await App.pageDomains();
        case 'terminal': return await App.pageTerminal();
        case 'backup': return await App.pageBackup();
        case 'tasks': return await App.pageTasks();
        case 'settings': return await App.pageSettings(seg[1] || 'panel');
        default: return location.hash = '#/home';
      }
    } catch (e) {
      App.render(page, '出错了', '<div class="card"><div style="color:#f07176">' + esc(e.message || e) + '</div></div>');
    }
  },

  /* ================= HOME ================= */
  async pageHome() {
    const html = '<div class="grid c3">' +
      '<div class="card"><div class="gauge"><div class="ring" id="g-cpu"><div class="inner"><b id="g-cpu-v">-</b><span>CPU</span></div></div><div class="muted small" id="g-cpu-t"></div></div></div>' +
      '<div class="card"><div class="gauge"><div class="ring" id="g-mem"><div class="inner"><b id="g-mem-v">-</b><span>内存</span></div></div><div class="muted small" id="g-mem-t"></div></div></div>' +
      '<div class="card"><div class="gauge"><div class="ring" id="g-disk"><div class="inner"><b id="g-disk-v">-</b><span>磁盘</span></div></div><div class="muted small" id="g-disk-t"></div></div></div></div>' +
      '<div class="row"><div class="col card" style="min-width:320px"><h3>系统信息</h3><div class="kv" id="sys-info"></div></div>' +
      '<div class="col card" style="min-width:320px"><h3>状态概览</h3><div class="grid c3" id="stat-cards"></div></div></div>' +
      '<div class="card"><h3>实时负载</h3><div class="row"><div class="col"><div class="muted small">CPU %</div><canvas class="chart" id="ch-cpu"></canvas></div>' +
      '<div class="col"><div class="muted small">内存 %</div><canvas class="chart" id="ch-mem"></canvas></div></div></div>' +
      '<div class="card"><h3>网络 / 磁盘 IO</h3><div class="row"><div class="col"><div class="muted small">网络 ↑↓ (KB/s)</div><canvas class="chart" id="ch-net"></canvas></div>' +
      '<div class="col"><div class="muted small">磁盘 IO (KB/s)</div><canvas class="chart" id="ch-io"></canvas></div></div>' +
      '<div class="muted small" id="net-rate" style="margin-top:8px"></div></div>' +
      '<div class="card"><h3>磁盘分区</h3><table><thead><tr><th>挂载点</th><th>设备</th><th>类型</th><th>已用</th><th>可用</th><th>总量</th><th style="width:180px">使用率</th></tr></thead><tbody id="disk-body"></tbody></table></div>';
    App.render('home', '首页', html, () => {
      const pts = { cpu: [], mem: [], net: [], io: [] };
      function ring(id, percent, text) {
        const el = $('#' + id); if (!el) return;
        const p = Math.max(0, Math.min(100, percent));
        const col = p > 85 ? 'var(--danger)' : p > 65 ? 'var(--warn)' : 'var(--accent)';
        el.style.background = 'conic-gradient(' + col + ' ' + (p * 3.6) + 'deg, #26303f 0deg)';
      }
      function draw(id, series, color) {
        const c = $('#' + id); if (!c) return;
        const dpr = window.devicePixelRatio || 1;
        const w = c.clientWidth || 300, h = 150;
        c.width = w * dpr; c.height = h * dpr;
        const g = c.getContext('2d'); g.scale(dpr, dpr);
        g.clearRect(0, 0, w, h);
        g.strokeStyle = '#232c39'; g.lineWidth = 1;
        for (let i = 1; i < 4; i++) { g.beginPath(); g.moveTo(0, h * i / 4); g.lineTo(w, h * i / 4); g.stroke(); }
        const max = Math.max.apply(null, [1].concat.apply([], series.map(s => s.data.map(v => v.y))));
        series.forEach(s => {
          const data = s.data; if (data.length < 2) return;
          const t0 = data[0].x, t1 = data[data.length - 1].x || t0 + 1;
          g.strokeStyle = s.color; g.lineWidth = 1.5; g.beginPath();
          data.forEach((pt, i) => {
            const x = (pt.x - t0) / (t1 - t0 || 1) * w;
            const y = h - 4 - (pt.y / max) * (h - 10);
            if (i === 0) g.moveTo(x, y); else g.lineTo(x, y);
          });
          g.stroke();
        });
        g.fillStyle = '#7f8b9c'; g.font = '11px sans-serif'; g.fillText('max ' + max.toFixed(1), 6, 12);
      }
      function push(arr, t, y) { arr.push({ x: t, y: y }); while (arr.length > 180) arr.shift(); }
      async function tick() {
        if (S.page !== 'home') return;
        try {
          const d = await api('GET', '/api/overview');
          const t = Number(d.time) || Date.now() / 1000;
          const cpu = Number(d.cpu.usage || 0), mem = Number(d.mem.percent || 0);
          ring('g-cpu', cpu); ring('g-mem', mem);
          const disks = d.disks || [];
          const mainDisk = disks.find(x => x.mount === '/') || disks[0] || { percent: 0, used: 0, total: 0 };
          ring('g-disk', mainDisk.percent);
          $('#g-cpu-v').textContent = cpu.toFixed(1) + '%';
          $('#g-cpu-t').textContent = '核心 ' + (d.cpu.cores || '-') + ' · 负载 ' + (d.cpu.load || []).map(x => Number(x).toFixed(2)).join(' ');
          $('#g-mem-v').textContent = mem.toFixed(1) + '%';
          $('#g-mem-t').textContent = fmtSize(d.mem.used) + ' / ' + fmtSize(d.mem.total) + ' · Swap ' + fmtSize(d.mem.swap_used) + '/' + fmtSize(d.mem.swap_total);
          $('#g-disk-v').textContent = Number(mainDisk.percent || 0).toFixed(1) + '%';
          $('#g-disk-t').textContent = fmtSize(mainDisk.used) + ' / ' + fmtSize(mainDisk.total);
          const h = d.host || {};
          $('#sys-info').innerHTML = [['主机名', h.hostname], ['系统', h.os], ['内核', h.kernel], ['架构', h.arch], ['CPU', h.cpu_model || (d.cpu && d.cpu.model)], ['IP', (h.ips || []).join(', ')], ['运行时间', fmtDur(h.uptime)], ['进程数', d.cpu.processes]].map(([k, v]) => '<div class="k">' + esc(k) + '</div><div>' + esc(v || '-') + '</div>').join('');
          const sc = d.counts || d.stats || {};
          const statItems = [['站点', sc.sites !== undefined ? sc.sites : '-'], ['启用站点', sc.sites_enabled !== undefined ? sc.sites_enabled : '-'], ['运行时间', fmtDur(h.uptime)]];
          $('#stat-cards').innerHTML = statItems.map(([k, v]) => '<div style="text-align:center"><div style="font-size:18px;font-weight:600">' + esc(v) + '</div><div class="muted small">' + esc(k) + '</div></div>').join('');
          $('#disk-body').innerHTML = disks.map(x => '<tr><td>' + esc(x.mount) + '</td><td class="mono small">' + esc(x.device || '') + '</td><td>' + esc(x.fs || '') + '</td><td>' + fmtSize(x.used) + '</td><td>' + fmtSize(x.avail) + '</td><td>' + fmtSize(x.total) + '</td><td><div class="bar"><i style="width:' + Math.min(100, x.percent) + '%"></i></div><span class="small muted">' + Number(x.percent).toFixed(1) + '%</span></td></tr>').join('');
          const net = d.net || {};
          $('#net-rate').innerHTML = '当前速率：上传 <b>' + (Number(net.up || 0) / 1024).toFixed(1) + ' KB/s</b> · 下载 <b>' + (Number(net.down || 0) / 1024).toFixed(1) + ' KB/s</b> &nbsp; 累计：↑ ' + fmtSize(net.total_up) + ' ↓ ' + fmtSize(net.total_down);
          push(pts.cpu, t, cpu); push(pts.mem, t, mem);
          push(pts.net, t, (Number(net.up || 0) + Number(net.down || 0)) / 1024);
          const io = d.diskio || d.io || {};
          const ior = (Number(io.read || io.read_bytes || 0) + Number(io.write || io.write_bytes || 0)) / 1024;
          push(pts.io, t, ior);
          draw('ch-cpu', [{ data: pts.cpu, color: '#21a84a' }]);
          draw('ch-mem', [{ data: pts.mem, color: '#3b82f6' }]);
          draw('ch-net', [{ data: pts.net, color: '#f59e0b' }]);
          draw('ch-io', [{ data: pts.io, color: '#a855f7' }]);
        } catch (e) { }
      }
      startPolling(tick, 2000);
    });
  },

  /* ================= SITES ================= */
  async pageSites() {
    const [ws, sites] = await Promise.all([api('GET', '/api/webserver'), api('GET', '/api/sites')]);
    const wsCard = '<div class="card"><div class="between"><div><b>Web 服务器：' + esc(ws.display || '未安装') + '</b> ' +
      (ws.installed ? '<span class="badge ' + (ws.running ? 'ok">运行中' : 'bad">已停止') + '</span> <span class="muted small">' + esc(ws.version || '') + ' · ' + esc(ws.prefix || '') + '</span>' : '<span class="badge warn">未安装</span> <span class="muted small">请到「软件商店」编译安装 OpenResty 或 Nginx</span>') +
      '</div><div class="actions-inline">' +
      (ws.installed ? '<button class="small" data-a="start" onclick="App.webAct(this)">启动</button><button class="small" data-a="stop" onclick="App.webAct(this)">停止</button><button class="small" data-a="restart" onclick="App.webAct(this)">重启</button><button class="small" data-a="reload" onclick="App.webAct(this)">重载</button><button class="small" data-a="test" onclick="App.webAct(this)">配置检测</button>' : '') +
      '<a class="btn-link" href="#/software">前往安装 →</a></div></div>' +
      (ws.installed ? '<div class="muted small" style="margin-top:8px">配置文件：' + esc(ws.config_path) + ' · 站点目录：' + esc(ws.sites_dir) + ' · <a href="javascript:App.webConfig()">编辑主配置</a></div>' : '') + '</div>';
    const rows = (sites || []).map(s =>
      '<tr><td><a href="#/site/' + s.id + '"><b>' + esc(s.name) + '</b></a></td><td>' + (s.type === 'proxy' ? '<span class="badge blue">反向代理</span>' : '<span class="badge">静态</span>') + '</td>' +
      '<td>' + (s.domains || []).map(d => '<span class="badge">' + esc(d) + '</span>').join(' ') + '</td>' +
      '<td>' + (s.ssl ? '<span class="badge ok">SSL</span>' : '<span class="muted">-</span>') + (s.waf ? ' <span class="badge blue">WAF</span>' : '') + '</td>' +
      '<td>' + (s.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge bad">停用</span>') + '</td>' +
      '<td class="small muted">' + (s.type === 'proxy' ? esc(s.proxy_target) : esc(s.root)) + '</td>' +
      '<td><div class="actions-inline"><a href="#/site/' + s.id + '"><button class="small">管理</button></a>' +
      '<button class="small" data-id="' + s.id + '" data-a="' + (s.enabled ? 'disable' : 'enable') + '" onclick="App.siteAct(this)">' + (s.enabled ? '停用' : '启用') + '</button></div></td></tr>').join('');
    const html = wsCard + '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">站点列表（' + (sites || []).length + '）</h3><button class="primary" onclick="App.siteCreate()">+ 新建站点</button></div>' +
      '<table><thead><tr><th>名称</th><th>类型</th><th>域名</th><th>安全</th><th>状态</th><th>根目录 / 目标</th><th>操作</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="7" class="muted" style="text-align:center;padding:30px">暂无站点</td></tr>') + '</tbody></table></div>' +
      '<div class="card"><h3>反向代理示例</h3><div class="muted small">新建站点时选择「反向代理」，填写域名与目标 URL（如 http://127.0.0.1:3000），可设置发送主机、WebSocket、URL 重写与超时。</div></div>';
    App.render('sites', '网站', html);
  },
  async webAct(el) {
    const a = el.dataset.a;
    try { const d = await api('POST', '/api/webserver/action', { action: a }); if (a === 'test') openModal('<h3>配置检测结果</h3><pre class="log">' + esc(d.output || '') + '</pre><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">关闭</button></div>'); else { toast('操作成功'); App.route(); } } catch (e) { toast(e.message, false); }
  },
  async webConfig() {
    try {
      const d = await api('GET', '/api/webserver/config');
      openModalWide('<h3>主配置：' + esc(d.path) + '</h3><textarea id="web-conf" rows="22">' + esc(d.content) + '</textarea><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.saveWebConfig()">保存并重载</button></div>');
    } catch (e) { toast(e.message, false); }
  },
  async saveWebConfig() {
    try { const d = await api('POST', '/api/webserver/config', { content: $('#web-conf').value }); toast('已保存' + (d.output ? '：' + String(d.output).slice(0, 80) : '')); closeModal(); } catch (e) { toast(e.message, false); }
  },
  siteCreate() {
    openModal('<h3>新建站点</h3>' +
      '<div class="form-row"><label>类型</label><select id="st-type" name="type" onchange="App.siteTypeChange()"><option value="static">静态站点</option><option value="proxy">反向代理</option></select></div>' +
      '<div class="form-row"><label>名称</label><input name="name" placeholder="留空则根据域名生成"></div>' +
      '<div class="form-row"><label>域名</label><textarea name="domains" rows="2" placeholder="example.com&#10;www.example.com:8080&#10;每行一个，可带端口"></textarea></div>' +
      '<div id="st-static"><div class="form-row"><label>根目录</label><input name="root" placeholder="/www/wwwroot/example.com"></div></div>' +
      '<div id="st-proxy" style="display:none">' +
      '<div class="form-row"><label>目标 URL</label><input name="proxy_target" placeholder="http://127.0.0.1:3000"></div>' +
      '<div class="form-row"><label>发送主机</label><input name="send_host" value="$http_host" placeholder="$http_host 或自定义 Host"></div>' +
      '<div class="form-row"><label>URL 重写</label><div class="grow" id="st-rewrite"><div class="flex"><input placeholder="源路径，如 /api" class="grow rw-from"><span>→</span><input placeholder="目标路径，如 /v1" class="grow rw-to"><button class="small" onclick="App.addRewriteRow()">+</button></div></div></div>' +
      '<div class="form-row"><label>高级</label><div class="flex wrap"><label class="check"><input type="checkbox" name="websocket"> WebSocket 支持</label><label class="check"><input type="checkbox" name="buffering" checked> 启用缓冲</label><span>超时(秒)</span><input type="number" name="timeout" value="60" style="width:80px"></div></div>' +
      '</div>' +
      '<div class="form-row"><label>备注</label><input name="remark"></div>' +
      '<div class="right"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.siteCreateSubmit()">创建</button></div>');
  },
  siteTypeChange() { $('#st-static').style.display = $('#st-type').value === 'proxy' ? 'none' : ''; $('#st-proxy').style.display = $('#st-type').value === 'proxy' ? '' : 'none'; },
  addRewriteRow() {
    const div = document.createElement('div'); div.className = 'flex'; div.style.marginTop = '6px';
    div.innerHTML = '<input placeholder="源路径" class="grow rw-from"><span>→</span><input placeholder="目标路径" class="grow rw-to"><button class="small" onclick="this.parentNode.remove()">-</button>';
    $('#st-rewrite').appendChild(div);
  },
  async siteCreateSubmit() {
    const b = modalBody();
    const body = { type: b.type, name: b.name, domains: b.domains, remark: b.remark };
    if (b.type === 'proxy') {
      body.proxy_target = b.proxy_target;
      body.proxy_opts = { send_host: b.send_host || '$http_host', websocket: !!b.websocket, timeout: Number(b.timeout || 60), buffering: !!b.buffering };
      const rw = [];
      $('#st-rewrite').querySelectorAll('.flex').forEach(row => {
        const f = row.querySelector('.rw-from').value.trim(), t = row.querySelector('.rw-to').value.trim();
        if (f || t) rw.push({ from: f, to: t });
      });
      body.rewrite = rw;
    } else if (b.root) body.root = b.root;
    try { await api('POST', '/api/sites', body); toast('站点已创建'); closeModal(); App.route(); } catch (e) { toast(e.message, false); }
  },
  async siteAct(el) {
    try { await api('POST', '/api/sites/' + el.dataset.id + '/action', { action: el.dataset.a }); toast('操作成功'); App.route(); } catch (e) { toast(e.message, false); }
  },

  /* ================= SITE DETAIL ================= */
  async pageSite(id) {
    S.siteId = id;
    const [s, ws] = await Promise.all([api('GET', '/api/sites/' + id), api('GET', '/api/webserver')]);
    const doms = (s.domains || []).join('\n');
    const rw = (s.rewrite || []).map(r => '<div class="flex" style="margin-top:4px"><input class="grow srw-from" value="' + esc(r.from) + '"><span>→</span><input class="grow srw-to" value="' + esc(r.to) + '"><button class="small" onclick="this.parentNode.remove()">-</button></div>').join('');
    const po = s.proxy_opts || {};
    const html = '<div class="between" style="margin-bottom:12px"><div><a href="#/sites">← 返回站点列表</a> <b style="font-size:15px;margin-left:10px">' + esc(s.name) + '</b> ' +
      (s.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge bad">停用</span>') + ' <span class="badge">' + (s.type === 'proxy' ? '反向代理' : '静态站点') + '</span></div>' +
      '<div class="actions-inline"><button class="small" data-id="' + id + '" data-a="' + (s.enabled ? 'disable' : 'enable') + '" onclick="App.siteAct(this)">' + (s.enabled ? '停用' : '启用') + '</button>' +
      '<button class="small" data-id="' + id + '" data-a="reload" onclick="App.siteAct(this)">重载配置</button>' +
      '<button class="small" data-id="' + id + '" data-a="clear_log" onclick="App.siteAct(this)">清空日志</button>' +
      '<button class="small danger" onclick="App.siteDelete(' + id + ')">删除站点</button></div></div>' +
      '<div class="tabs" id="site-tabs">' + [['basic', '基本设置'], ['ssl', 'SSL 证书'], ['proxy', '反向代理/重写'], ['waf', 'WAF'], ['logs', '日志'], ['stats', '访问统计'], ['conf', '配置文件']].map(([k, v]) => '<button class="' + (k === 'basic' ? 'active' : '') + '" data-t="' + k + '" onclick="App.siteTab(this)">' + v + '</button>').join('') + '</div>' +
      '<div id="site-tab-body"></div>';
    S.site = s;
    App.render('site', '站点：' + s.name, html, () => App.siteTabRender('basic'));
  },
  siteTab(el) { document.querySelectorAll('#site-tabs button').forEach(b => b.classList.remove('active')); el.classList.add('active'); App.siteTabRender(el.dataset.t); },
  siteTabRender(tab) {
    const s = S.site, id = S.siteId, el = $('#site-tab-body');
    if (tab === 'basic') {
      el.innerHTML = '<div class="card"><h3>基本设置</h3>' +
        '<div class="form-row"><label>域名</label><textarea id="sb-domains" rows="3">' + esc((s.domains || []).join('\n')) + '</textarea></div>' +
        '<div class="form-row"><label>类型</label><select id="sb-type"><option value="static"' + (s.type === 'static' ? ' selected' : '') + '>静态站点</option><option value="proxy"' + (s.type === 'proxy' ? ' selected' : '') + '>反向代理</option></select></div>' +
        '<div class="form-row"><label>根目录</label><input id="sb-root" value="' + esc(s.root || '') + '"></div>' +
        '<div class="form-row"><label>备注</label><input id="sb-remark" value="' + esc(s.remark || '') + '"></div>' +
        '<div class="form-row"><label>强制 HTTPS</label><label class="check"><input type="checkbox" id="sb-force"' + (s.force_https ? ' checked' : '') + '> 将 HTTP 请求 301 跳转到 HTTPS</label></div>' +
        '<div class="form-row"><label>站点 WAF</label><label class="check"><input type="checkbox" id="sb-waf"' + (s.waf ? ' checked' : '') + '> 启用 WAF（需安装 OpenResty 并在 WAF 页面开启总开关）</label></div>' +
        '<div class="right"><button class="primary" onclick="App.siteSaveBasic()">保存</button></div></div>' +
        '<div class="card"><h3>站点信息</h3><div class="kv"><div class="k">创建时间</div><div>' + fmtTime(s.created) + '</div><div class="k">访问日志</div><div class="mono small">' + esc(s.access_log || '') + '</div><div class="k">错误日志</div><div class="mono small">' + esc(s.error_log || '') + '</div><div class="k">配置文件</div><div>' + (s.config_exists ? '<span class="badge ok">已生成</span>' : '<span class="badge warn">未生成</span>') + '</div></div></div>';
    } else if (tab === 'proxy') {
      const po = s.proxy_opts || {};
      const rw = (s.rewrite || []).map(r => '<div class="flex" style="margin-top:4px"><input class="grow srw-from" value="' + esc(r.from) + '"><span>→</span><input class="grow srw-to" value="' + esc(r.to) + '"><button class="small" onclick="this.parentNode.remove()">-</button></div>').join('');
      el.innerHTML = '<div class="card"><h3>反向代理与 URL 重写</h3>' +
        '<div class="form-row"><label>目标 URL</label><input id="sp-target" value="' + esc(s.proxy_target || '') + '" placeholder="http://127.0.0.1:3000"></div>' +
        '<div class="form-row"><label>发送主机</label><input id="sp-host" value="' + esc(po.send_host || '$http_host') + '"></div>' +
        '<div class="form-row"><label>高级</label><div class="flex wrap"><label class="check"><input type="checkbox" id="sp-ws"' + (po.websocket ? ' checked' : '') + '> WebSocket</label><label class="check"><input type="checkbox" id="sp-buf"' + (po.buffering === false ? '' : ' checked') + '> 启用缓冲</label><span>超时(秒)</span><input type="number" id="sp-timeout" value="' + esc(po.timeout || 60) + '" style="width:80px"></div></div>' +
        '<div class="form-row"><label>URL 重写</label><div class="grow" id="sp-rewrite">' + rw + '<button class="small" style="margin-top:6px" onclick="App.siteAddRw()">+ 添加规则</button></div></div>' +
        '<div class="muted small" style="margin-bottom:8px">示例：将 /aaa 重写为 /bbb。仅在类型为「反向代理」时生效。</div>' +
        '<div class="right"><button class="primary" onclick="App.siteSaveProxy()">保存</button></div></div>' +
        '<div class="card"><h3>自定义 Nginx 规则（server 块内）</h3><textarea id="sp-rules" rows="6" placeholder="location /custom { ... }">' + esc(s.rewrite_rules || '') + '</textarea><div class="right" style="margin-top:8px"><button class="primary" onclick="App.siteSaveRules()">保存规则</button></div></div>';
    } else if (tab === 'ssl') {
      el.innerHTML = '<div class="card"><h3>SSL 证书</h3><div id="ssl-body" class="muted">加载中...</div></div>';
      api('GET', '/api/sites/' + id + '/ssl').then(d => {
        const c = d.cert || {};
        $('#ssl-body').innerHTML = '<div class="form-row"><label>状态</label><div>' + (d.ssl ? '<span class="badge ok">已启用</span> <span class="badge">' + esc(d.ssl_mode) + '</span>' : '<span class="badge bad">未启用</span>') + '</div></div>' +
          '<div class="form-row"><label>强制 HTTPS</label><label class="check"><input type="checkbox" id="ssl-force"' + (d.force_https ? ' checked' : '') + '> 301 跳转 HTTPS</label></div>' +
          (c && c.not_after ? '<div class="form-row"><label>到期时间</label><div>' + esc(c.not_after) + ' ' + (c.days_left !== undefined ? '<span class="badge ' + (c.days_left < 15 ? 'bad' : 'ok') + '">剩余 ' + c.days_left + ' 天</span>' : '') + '</div></div>' : '') +
          (c && c.subject ? '<div class="form-row"><label>证书主题</label><div class="mono small">' + esc(c.subject) + '</div></div>' : '') +
          '<div class="row" style="margin-top:12px">' +
          '<div class="col card" style="background:#131820"><b>自签名证书</b><div class="muted small" style="margin:6px 0">自动生成 10 年有效期自签名证书（浏览器会提示不受信任）</div><button class="primary" onclick="App.siteSsl(\'self_signed\')">生成并启用</button></div>' +
          '<div class="col card" style="background:#131820"><b>Let\'s Encrypt</b><div class="muted small" style="margin:6px 0">通过 acme.sh 自动申请（域名需解析到本机并开放 80 端口）</div><input id="le-email" placeholder="邮箱（可选）" value="' + esc(c.email || '') + '" style="width:100%;margin-bottom:6px"><button class="primary" onclick="App.siteSsl(\'letsencrypt\')">申请证书</button></div>' +
          '<div class="col card" style="background:#131820"><b>自定义证书</b><div class="muted small" style="margin:6px 0">粘贴 PEM 证书与私钥</div><textarea id="ssl-cert" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea><textarea id="ssl-key" rows="3" placeholder="-----BEGIN PRIVATE KEY-----" style="margin-top:6px"></textarea><button class="primary" style="margin-top:6px" onclick="App.siteSslCustom()">保存并启用</button></div></div>' +
          (d.ssl ? '<div style="margin-top:10px"><button class="danger" onclick="App.siteSsl(\'off\')">关闭 SSL</button></div>' : '');
      }).catch(e => { $('#ssl-body').textContent = e.message; });
    } else if (tab === 'waf') {
      el.innerHTML = '<div class="card"><h3>站点 WAF</h3><div class="muted" style="margin-bottom:10px">WAF 由 OpenResty + Lua 实现，在站点 server 块中注入 access_by_lua_file。规则与 IP 黑白名单请到「安全 → WAF」统一配置。</div>' +
        '<div class="form-row"><label>启用本站 WAF</label><label class="check"><input type="checkbox" id="waf-site"' + (s.waf ? ' checked' : '') + '> 开启后该站点的请求将经过 WAF 检测</label></div>' +
        '<div class="right"><button class="primary" onclick="App.siteSaveWaf()">保存</button></div></div>';
    } else if (tab === 'logs') {
      el.innerHTML = '<div class="card"><div class="between"><h3>站点日志</h3><div class="flex"><select id="log-type"><option value="access">访问日志</option><option value="error">错误日志</option></select><input id="log-lines" type="number" value="200" style="width:80px"><button class="small" onclick="App.siteLoadLogs()">刷新</button></div></div><pre class="log" id="site-log">加载中...</pre></div>';
      App.siteLoadLogs();
    } else if (tab === 'stats') {
      el.innerHTML = '<div class="card"><h3>访问统计</h3><div id="site-stats" class="muted">加载中...</div></div>';
      api('GET', '/api/sites/' + id + '/stats').then(d => {
        const st = d.status || {};
        $('#site-stats').innerHTML = '<div class="grid c4" style="margin-bottom:12px">' +
          '<div class="card"><div class="muted small">总请求</div><b style="font-size:20px">' + esc(d.total || 0) + '</b></div>' +
          '<div class="card"><div class="muted small">2xx / 3xx</div><b style="font-size:20px;color:#42c76a">' + esc(st['2xx'] || 0) + '</b> / ' + esc(st['3xx'] || 0) + '</div>' +
          '<div class="card"><div class="muted small">4xx</div><b style="font-size:20px;color:#fbbf24">' + esc(st['4xx'] || 0) + '</b></div>' +
          '<div class="card"><div class="muted small">5xx</div><b style="font-size:20px;color:#f07176">' + esc(st['5xx'] || 0) + '</b></div></div>' +
          '<div class="row"><div class="col"><b>Top IP</b><table>' + (d.top_ips || []).map(x => '<tr><td>' + esc(x.name || x.key || x[0]) + '</td><td class="right">' + esc(x.count || x.value || x[1]) + '</td></tr>').join('') + '</table></div>' +
          '<div class="col"><b>Top 路径</b><table>' + (d.top_paths || []).map(x => '<tr><td class="mono small">' + esc(x.name || x.key || x[0]) + '</td><td class="right">' + esc(x.count || x.value || x[1]) + '</td></tr>').join('') + '</table></div>' +
          '<div class="col"><b>Top UA</b><table>' + (d.top_uas || []).map(x => '<tr><td class="small">' + esc(x.name || x.key || x[0]) + '</td><td class="right">' + esc(x.count || x.value || x[1]) + '</td></tr>').join('') + '</table></div></div>';
      }).catch(e => { $('#site-stats').textContent = e.message; });
    } else if (tab === 'conf') {
      el.innerHTML = '<div class="card"><h3>站点配置文件</h3><div id="conf-body" class="muted">加载中...</div></div>';
      api('GET', '/api/sites/' + id + '/config').then(d => {
        $('#conf-body').innerHTML = '<div class="muted small" style="margin-bottom:6px">' + esc(d.path || '') + (d.custom ? ' <span class="badge warn">自定义模式</span>' : '') + '</div>' +
          '<textarea id="site-conf" rows="24">' + esc(d.content || '') + '</textarea>' +
          '<div class="between" style="margin-top:8px"><div class="actions-inline"><button class="primary" onclick="App.siteSaveConf()">保存配置</button>' + (d.custom ? '<button onclick="App.siteResetConf()">恢复自动生成</button>' : '') + '</div><span class="muted small">保存后自动测试并重载 Web 服务器</span></div>';
        if (d.custom) $('#site-conf').dataset.custom = '1';
      }).catch(e => { $('#conf-body').textContent = e.message; });
    }
  },
  async siteSaveBasic() {
    try {
      await api('POST', '/api/sites/' + S.siteId, { domains: $('#sb-domains').value, type: $('#sb-type').value, root: $('#sb-root').value, remark: $('#sb-remark').value, force_https: $('#sb-force').checked, waf: $('#sb-waf').checked });
      toast('已保存'); App.route();
    } catch (e) { toast(e.message, false); }
  },
  siteAddRw() {
    const div = document.createElement('div'); div.className = 'flex'; div.style.marginTop = '6px';
    div.innerHTML = '<input class="grow srw-from" placeholder="源路径"><span>→</span><input class="grow srw-to" placeholder="目标路径"><button class="small" onclick="this.parentNode.remove()">-</button>';
    $('#sp-rewrite').insertBefore(div, $('#sp-rewrite').lastElementChild);
  },
  async siteSaveProxy() {
    const rw = [];
    document.querySelectorAll('#sp-rewrite .flex').forEach(row => {
      const f = row.querySelector('.srw-from').value.trim(), t = row.querySelector('.srw-to').value.trim();
      if (f || t) rw.push({ from: f, to: t });
    });
    try {
      await api('POST', '/api/sites/' + S.siteId, { proxy_target: $('#sp-target').value, proxy_opts: { send_host: $('#sp-host').value, websocket: $('#sp-ws').checked, buffering: $('#sp-buf').checked, timeout: Number($('#sp-timeout').value || 60) }, rewrite: rw });
      toast('已保存'); App.route();
    } catch (e) { toast(e.message, false); }
  },
  async siteSaveRules() {
    try { await api('POST', '/api/sites/' + S.siteId, { rewrite_rules: $('#sp-rules').value }); toast('已保存'); } catch (e) { toast(e.message, false); }
  },
  async siteSsl(mode) {
    try {
      const body = { mode, force_https: $('#ssl-force') ? $('#ssl-force').checked : false };
      if (mode === 'letsencrypt' && $('#le-email')) body.email = $('#le-email').value.trim();
      await api('POST', '/api/sites/' + S.siteId + '/ssl', body);
      toast('操作成功'); App.siteTabRender('ssl');
    } catch (e) { toast(e.message, false); }
  },
  async siteSslCustom() {
    try {
      await api('POST', '/api/sites/' + S.siteId + '/ssl', { mode: 'custom', cert: $('#ssl-cert').value, key: $('#ssl-key').value, force_https: $('#ssl-force') ? $('#ssl-force').checked : false });
      toast('证书已保存'); App.siteTabRender('ssl');
    } catch (e) { toast(e.message, false); }
  },
  async siteSaveWaf() {
    try { await api('POST', '/api/sites/' + S.siteId, { waf: $('#waf-site').checked }); toast('已保存'); } catch (e) { toast(e.message, false); }
  },
  async siteLoadLogs() {
    const type = $('#log-type').value, lines = $('#log-lines').value || 200;
    try { const d = await api('GET', '/api/sites/' + S.siteId + '/logs?type=' + type + '&lines=' + lines); $('#site-log').textContent = (d.lines || []).join('\n'); } catch (e) { $('#site-log').textContent = e.message; }
  },
  async siteSaveConf() {
    try { await api('POST', '/api/sites/' + S.siteId + '/config', { content: $('#site-conf').value }); toast('已保存并重载'); App.siteTabRender('conf'); } catch (e) { toast(e.message, false); }
  },
  async siteResetConf() {
    try { await api('POST', '/api/sites/' + S.siteId + '/config', { reset: true }); toast('已恢复自动生成配置'); App.siteTabRender('conf'); } catch (e) { toast(e.message, false); }
  },
  siteDelete(id) {
    openModal('<h3>删除站点</h3><p>确定删除站点 <b>' + esc(S.site.name) + '</b> 吗？将删除其 Nginx 配置和证书，站点目录会保留。</p><div class="right"><button onclick="App.closeModal()">取消</button> <button class="danger" onclick="App.siteDeleteDo(' + id + ')">确认删除</button></div>');
  },
  async siteDeleteDo(id) {
    try { await api('POST', '/api/sites/' + id + '/action', { action: 'delete' }); closeModal(); toast('已删除'); location.hash = '#/sites'; } catch (e) { toast(e.message, false); }
  },

  /* ================= FILES ================= */
  async pageFiles(path, trash) {
    if (trash) return App.pageTrash(path);
    const d = await api('GET', '/api/files?path=' + encodeURIComponent(path));
    S.filePath = d.path;
    const u = d.usage || {};
    const entries = d.entries || [];
    const rows = entries.map(e => '<tr><td class="name" data-p="' + esc(e.path) + '" data-d="' + (e.is_dir ? '1' : '0') + '" onclick="App.fileOpen(this)"><span>' + (e.is_dir ? '📁' : '📄') + '</span> ' + esc(e.name) + (e.is_link ? ' <span class="badge">链接</span>' : '') + '</td>' +
      '<td class="small muted">' + esc(e.perm || '') + '</td><td class="small">' + esc(e.owner || '') + '/' + esc(e.group || '') + '</td><td class="right small">' + (e.is_dir ? '-' : fmtSize(e.size)) + '</td><td class="small muted">' + fmtTime(e.mtime) + '</td>' +
      '<td><div class="actions-inline">' +
      (e.is_dir ? '' : '<button class="small" data-p="' + esc(e.path) + '" onclick="App.fileEdit(this)">编辑</button>') +
      '<button class="small" data-p="' + esc(e.path) + '" data-n="' + esc(e.name) + '" data-d="' + (e.is_dir ? '1' : '0') + '" onclick="App.fileRename(this)">改名</button>' +
      '<button class="small" data-p="' + esc(e.path) + '" data-d="' + (e.is_dir ? '1' : '0') + '" onclick="App.fileChmod(this)">权限</button>' +
      '<button class="small" data-p="' + esc(e.path) + '" onclick="App.fileCompress(this)">压缩</button>' +
      (e.is_dir ? '' : '<a href="' + apiUrl('/api/files/download?path=' + encodeURIComponent(e.path)) + '"><button class="small">下载</button></a>') +
      '<button class="small danger" data-p="' + esc(e.path) + '" onclick="App.fileDelete(this)">删除</button></div></td></tr>').join('');
    const crumbs = d.path.split('/').filter(Boolean).reduce((acc, part) => { const p = acc.p + '/' + part; return { p, html: acc.html + ' / <a href="#/files?path=' + encodeURIComponent(p) + '">' + esc(part) + '</a>' }; }, { p: '', html: '<a href="#/files?path=%2F">根目录</a>' }).html;
    const html = '<div class="card"><div class="between wrap"><div class="mono small">' + crumbs + '</div><div class="actions-inline">' +
      '<button class="small" onclick="App.fileGoto()">跳转</button><button class="small" onclick="App.fileCreate(\'file\')">+ 新建文件</button><button class="small" onclick="App.fileCreate(\'dir\')">+ 新建目录</button>' +
      '<label class="small" style="cursor:pointer"><input type="file" id="file-upload" multiple style="display:none" onchange="App.fileUpload(this)"><span class="badge blue" style="padding:4px 10px" onclick="document.getElementById(\'file-upload\').click()">↑ 上传</span></label>' +
      '<button class="small" data-p="' + esc(d.path) + '" onclick="App.fileSearchPrompt()">搜索</button>' +
      '<button class="small" data-p="' + esc(d.path) + '" onclick="App.fileExtract(this)">解压</button>' +
      '<a href="#/files?path=' + encodeURIComponent(d.path) + '&trash=1"><button class="small">回收站</button></a></div></div>' +
      (u.total ? '<div class="muted small" style="margin-top:8px">分区使用：' + fmtSize(u.total - u.avail) + ' / ' + fmtSize(u.total) + '（可用 ' + fmtSize(u.avail) + '）</div><div class="bar" style="margin-top:4px"><i style="width:' + ((u.total - u.avail) / u.total * 100).toFixed(1) + '%"></i></div>' : '') + '</div>' +
      '<div class="card"><table><thead><tr><th>名称</th><th>权限</th><th>属主</th><th class="right">大小</th><th>修改时间</th><th style="width:320px">操作</th></tr></thead><tbody>' + (rows || '<tr><td colspan="6" class="muted" style="text-align:center;padding:30px">空目录</td></tr>') + '</tbody></table></div>';
    App.render('files', '文件管理', html);
  },
  async pageTrash(path) {
    const list = await api('GET', '/api/files/trash');
    const rows = (list || []).map(x => '<tr><td>' + esc(x.name) + '</td><td class="mono small">' + esc(x.orig) + '</td><td class="small muted">' + fmtTime(x.deleted) + '</td><td><button class="small" data-id="' + esc(x.id) + '" onclick="App.trashRestore(this)">恢复</button> <button class="small danger" data-id="' + esc(x.id) + '" onclick="App.trashDelete(this)">彻底删除</button></td></tr>').join('');
    const html = '<div class="between" style="margin-bottom:12px"><div><a href="#/files?path=' + encodeURIComponent(path) + '">← 返回文件管理</a> <b style="margin-left:10px">回收站</b></div><button class="danger small" onclick="App.trashEmpty()">清空回收站</button></div>' +
      '<div class="card"><table><thead><tr><th>名称</th><th>原路径</th><th>删除时间</th><th>操作</th></tr></thead><tbody>' + (rows || '<tr><td colspan="4" class="muted" style="text-align:center;padding:30px">回收站为空</td></tr>') + '</tbody></table></div>';
    App.render('files', '回收站', html);
  },
  fileGoto() { const p = prompt('输入目录路径', S.filePath || '/'); if (p) location.hash = '#/files?path=' + encodeURIComponent(p); },
  fileOpen(el) { const p = el.dataset.p; if (el.dataset.d === '1') location.hash = '#/files?path=' + encodeURIComponent(p); else App.fileEdit(el); },
  async fileEdit(el) {
    try {
      const d = await api('GET', '/api/files/read?path=' + encodeURIComponent(el.dataset.p));
      openModalWide('<h3>编辑：' + esc(d.path) + ' <span class="muted small">(' + fmtSize(d.size) + ' · ' + esc(d.perm || '') + ')</span></h3><textarea id="fe-content" rows="24">' + esc(d.content) + '</textarea><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.fileSaveEdit()">保存</button></div>');
      S.editingPath = d.path;
    } catch (e) { toast(e.message, false); }
  },
  async fileSaveEdit() { try { await api('POST', '/api/files/write', { path: S.editingPath, content: $('#fe-content').value }); toast('已保存'); closeModal(); } catch (e) { toast(e.message, false); } },
  fileCreate(type) {
    openModal('<h3>' + (type === 'dir' ? '新建目录' : '新建文件') + '</h3><div class="form-row"><label>名称</label><input id="fc-name" placeholder="' + (type === 'dir' ? '目录名' : '文件名，如 index.html') + '"></div><div class="muted small" style="margin-bottom:10px">位置：' + esc(S.filePath) + '</div><div class="right"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.fileCreateDo(\'' + type + '\')">创建</button></div>');
    setTimeout(() => $('#fc-name').focus(), 50);
  },
  async fileCreateDo(type) {
    try { await api('POST', '/api/files/create', { path: (S.filePath === '/' ? '' : S.filePath) + '/' + $('#fc-name').value.trim(), type }); toast('已创建'); closeModal(); App.route(); } catch (e) { toast(e.message, false); }
  },
  fileRename(el) {
    openModal('<h3>重命名</h3><div class="form-row"><label>新名称</label><input id="fr-name" value="' + esc(el.dataset.n) + '"></div><div class="right"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.fileRenameDo(\'' + esc(el.dataset.p) + '\')">确定</button></div>');
  },
  async fileRenameDo(p) { try { await api('POST', '/api/files/rename', { path: p, name: $('#fr-name').value.trim() }); toast('已重命名'); closeModal(); App.route(); } catch (e) { toast(e.message, false); } },
  fileChmod(el) {
    openModal('<h3>修改权限</h3><div class="form-row"><label>权限 (如 755)</label><input id="fcm-mode" value="755"></div><div class="muted small mono">' + esc(el.dataset.p) + '</div><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.fileChmodDo(\'' + esc(el.dataset.p) + '\')">确定</button></div>');
  },
  async fileChmodDo(p) { try { await api('POST', '/api/files/chmod', { path: p, mode: $('#fcm-mode').value.trim() }); toast('已修改'); closeModal(); App.route(); } catch (e) { toast(e.message, false); } },
  fileCompress(el) {
    openModal('<h3>压缩</h3><div class="form-row"><label>格式</label><select id="fz-format"><option value="zip">zip</option><option value="tar.gz">tar.gz</option></select></div><div class="muted small mono">' + esc(el.dataset.p) + '</div><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.fileCompressDo(\'' + esc(el.dataset.p) + '\')">压缩到当前目录</button></div>');
  },
  async fileCompressDo(p) { try { const d = await api('POST', '/api/files/compress', { paths: [p], format: $('#fz-format').value }); toast('已生成：' + (d.target || '')); closeModal(); App.route(); } catch (e) { toast(e.message, false); } },
  fileExtract(el) {
    openModal('<h3>解压</h3><div class="form-row"><label>压缩包路径</label><input id="fx-path" value="' + esc(el.dataset.p) + '"></div><div class="muted small">将解压到压缩包所在目录</div><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.fileExtractDo()">解压</button></div>');
  },
  async fileExtractDo() { try { await api('POST', '/api/files/decompress', { path: $('#fx-path').value.trim() }); toast('解压完成'); closeModal(); App.route(); } catch (e) { toast(e.message, false); } },
  fileDelete(el) {
    openModal('<h3>删除</h3><p>确定删除 <b class="mono">' + esc(el.dataset.p) + '</b> 吗？将移入回收站。</p><div class="right"><button onclick="App.closeModal()">取消</button> <button class="danger" onclick="App.fileDeleteDo(\'' + esc(el.dataset.p) + '\')">移入回收站</button></div>');
  },
  async fileDeleteDo(p) { try { await api('POST', '/api/files/delete', { paths: [p], permanent: false }); toast('已移入回收站'); closeModal(); App.route(); } catch (e) { toast(e.message, false); } },
  async trashRestore(el) { try { await api('POST', '/api/files/trash/restore', { ids: [el.dataset.id] }); toast('已恢复'); App.route(); } catch (e) { toast(e.message, false); } },
  async trashDelete(el) { try { await api('DELETE', '/api/files/trash/' + el.dataset.id); toast('已彻底删除'); App.route(); } catch (e) { toast(e.message, false); } },
  trashEmpty() { openModal('<h3>清空回收站</h3><p>将永久删除回收站所有内容，无法恢复。</p><div class="right"><button onclick="App.closeModal()">取消</button> <button class="danger" onclick="App.trashEmptyDo()">确认清空</button></div>'); },
  async trashEmptyDo() { try { await api('POST', '/api/files/trash/empty', {}); toast('已清空'); closeModal(); App.route(); } catch (e) { toast(e.message, false); } },
  async fileSearchPrompt() {
    const q = prompt('搜索文件名（当前目录递归）'); if (!q) return;
    try {
      const d = await api('GET', '/api/files/search?path=' + encodeURIComponent(S.filePath) + '&q=' + encodeURIComponent(q));
      const items = d.items || d.entries || [];
      openModalWide('<h3>搜索结果：' + esc(q) + '（' + items.length + '）</h3><table>' + items.map(x => '<tr><td class="mono small">' + esc(x.path || x.name) + '</td><td>' + (x.is_dir ? '目录' : fmtSize(x.size)) + '</td></tr>').join('') + '</table><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">关闭</button></div>');
    } catch (e) { toast(e.message, false); }
  },
  async fileUpload(el) {
    const files = Array.from(el.files || []); if (!files.length) return;
    let ok = 0;
    for (const f of files) {
      try {
        await fetch(apiUrl('/api/files/upload?path=') + encodeURIComponent(S.filePath) + '&name=' + encodeURIComponent(f.name) + '&overwrite=1', { method: 'POST', credentials: 'same-origin', headers: { 'X-Wushang': '1' }, body: f }).then(async r => { const j = await r.json(); if (!r.ok || j.ok === false) throw new Error(j.error || '上传失败'); });
        ok++;
      } catch (e) { toast(f.name + '：' + e.message, false); }
    }
    if (ok) toast('已上传 ' + ok + ' 个文件');
    App.route();
  },

  /* ================= SECURITY ================= */
  async pageSecurity(tab) {
    const tabs = [['scan', '安全扫描'], ['firewall', '防火墙'], ['ssh', 'SSH 管理'], ['fail2ban', 'Fail2ban'], ['logins', '登录记录']];
    const html = '<div class="tabs">' + tabs.map(([k, v]) => '<a href="#/security/' + k + '"><button class="' + (k === tab ? 'active' : '') + '">' + v + '</button></a>').join('') + '</div><div id="sec-body" class="muted">加载中...</div>';
    App.render('security', '安全', html, () => App.secRender(tab));
  },
  async secRender(tab) {
    const el = $('#sec-body');
    try {
      if (tab === 'scan') {
        const d = await api('POST', '/api/security/scan', {});
        el.classList.remove('muted');
        const lvl = l => l === 'ok' ? 'ok' : l === 'high' ? 'bad' : l === 'medium' ? 'warn' : 'blue';
        el.innerHTML = '<div class="card"><div class="between"><h3 style="margin:0">扫描结果</h3><div><span class="badge bad">高危 ' + d.high + '</span> <span class="badge warn">中危 ' + d.medium + '</span> <span class="muted small">' + fmtTime(d.time) + '</span> <button class="small" style="margin-left:8px" onclick="App.secRender(\'scan\')">重新扫描</button></div></div></div>' +
          (d.items || []).map(i => '<div class="card"><div class="between"><div><span class="badge ' + lvl(i.level) + '">' + esc(i.level) + '</span> <b>' + esc(i.title) + '</b> <span class="muted small" style="margin-left:8px">' + esc(i.detail) + '</span></div><span class="muted small">' + esc(i.advice || '') + '</span></div>' + (i.ports ? '<div class="small muted" style="margin-top:6px">' + (i.ports || []).map(p => '<span class="badge mono">' + esc(p.local) + ' ' + esc(p.proto) + '</span>').join(' ') + '</div>' : '') + '</div>').join('');
      } else if (tab === 'firewall') {
        const d = await api('GET', '/api/security/firewall');
        el.classList.remove('muted');
        if (!d.installed) { el.innerHTML = '<div class="card"><b>未安装 ufw</b><div class="muted" style="margin:8px 0">请在「软件商店 → 系统工具」中安装 ufw。</div><button class="primary" onclick="App.secToggleFw(true)">安装并尝试启用</button></div>'; return; }
        el.innerHTML = '<div class="card"><div class="between"><div><b>UFW 防火墙</b> ' + (d.active ? '<span class="badge ok">运行中</span>' : '<span class="badge bad">已关闭</span>') + ' <span class="muted small" style="margin-left:8px">' + esc(d.default || '') + '</span></div>' +
          '<div class="actions-inline"><button class="' + (d.active ? 'danger' : 'primary') + '" onclick="App.secToggleFw(' + (d.active ? 'false' : 'true') + ')">' + (d.active ? '关闭防火墙' : '开启防火墙') + '</button>' +
          '<select id="fw-def" style="width:150px"><option value="">默认入站策略...</option><option value="allow">允许</option><option value="deny">拒绝</option><option value="reject">拒绝(带回复)</option></select><button class="small" onclick="App.secFwDefault()">设置</button>' +
          '<button class="small" onclick="App.secRender(\'firewall\')">刷新</button></div></div></div>' +
          '<div class="card"><h3>添加规则</h3><div class="flex wrap"><select id="fw-action"><option value="allow">允许 allow</option><option value="deny">拒绝 deny</option><option value="limit">限速 limit</option><option value="reject">拒绝 reject</option></select>' +
          '<input id="fw-port" placeholder="端口，如 80 或 8000:9000（可留空）" style="width:240px"><select id="fw-proto"><option value="tcp">tcp</option><option value="udp">udp</option><option value="any">any</option></select>' +
          '<input id="fw-from" placeholder="来源 IP（可选，留空为 Anywhere）" style="width:240px"><button class="primary" onclick="App.secFwAdd()">添加规则</button></div></div>' +
          '<div class="card"><h3>规则列表（' + (d.rules || []).length + '）</h3><table><thead><tr><th>#</th><th>目标</th><th>动作</th><th>来源</th><th>操作</th></tr></thead><tbody>' +
          (d.rules || []).map(r => '<tr><td>' + r.num + '</td><td class="mono">' + esc(r.to) + '</td><td><span class="badge ' + (/ALLOW/.test(r.action) ? 'ok' : 'bad') + '">' + esc(r.action) + '</span></td><td class="mono">' + esc(r.from) + '</td><td><button class="small danger" data-num="' + r.num + '" onclick="App.secFwDel(this)">删除</button></td></tr>').join('') +
          '</tbody></table>' + (!d.rules || !d.rules.length ? '<div class="muted small" style="margin-top:8px">暂无规则</div>' : '') + '</div>';
      } else if (tab === 'ssh') {
        const d = await api('GET', '/api/security/ssh');
        el.classList.remove('muted');
        el.innerHTML = '<div class="card"><h3>SSH 配置</h3><div class="muted small" style="margin-bottom:10px">修改前会自动备份到 /etc/ssh/sshd_config.wushang.bak，并通过 sshd -t 校验后再重载。修改端口前请先在防火墙放行新端口。</div>' +
          '<div class="form-row"><label>端口 Port</label><input id="ssh-port" value="' + esc(d.port) + '" style="max-width:160px"></div>' +
          '<div class="form-row"><label>Root 登录</label><select id="ssh-root" style="max-width:240px">' + ['yes', 'prohibit-password', 'no'].map(v => '<option value="' + v + '"' + (d.permit_root_login === v ? ' selected' : '') + '>' + v + '</option>').join('') + '</select></div>' +
          '<div class="form-row"><label>密码登录</label><select id="ssh-pw" style="max-width:240px"><option value="yes"' + (d.password_auth === 'yes' ? ' selected' : '') + '>yes（允许）</option><option value="no"' + (d.password_auth === 'no' ? ' selected' : '') + '>no（仅密钥）</option></select></div>' +
          '<div class="form-row"><label>最大尝试次数</label><input id="ssh-tries" type="number" value="' + esc(d.max_auth_tries || 6) + '" style="max-width:120px"></div>' +
          '<div class="right"><button class="primary" onclick="App.secSshSave()">保存并重载 SSH</button></div></div>' +
          '<div class="card"><h3>当前生效配置（sshd -T 摘要）</h3><pre class="log">' + esc(Object.entries(d.effective || {}).filter(([k]) => ['port', 'permitrootlogin', 'passwordauthentication', 'pubkeyauthentication', 'permitemptypasswords', 'maxauthtries', 'usepam'].includes(k)).map(([k, v]) => k + ' ' + v).join('\n')) + '</pre></div>';
      } else if (tab === 'fail2ban') {
        const d = await api('GET', '/api/security/fail2ban');
        el.classList.remove('muted');
        if (!d.installed) { el.innerHTML = '<div class="card"><b>未安装 Fail2ban</b><div class="muted" style="margin:8px 0">在「软件商店 → 系统工具」中安装 fail2ban 后，可在「系统服务」中启动。</div></div>'; return; }
        el.innerHTML = '<div class="card"><div class="between"><div><b>Fail2ban</b> ' + (d.active ? '<span class="badge ok">运行中</span>' : '<span class="badge bad">未运行</span>') + '</div><button class="small" onclick="App.secRender(\'fail2ban\')">刷新</button></div></div>' +
          (d.jails || []).map(j => '<div class="card"><div class="between"><b>' + esc(j.name) + '</b><span class="muted small">当前失败 ' + esc(j.currently_failed || 0) + ' / 总失败 ' + esc(j.total_failed || 0) + ' · 当前封禁 ' + esc(j.currently_banned || 0) + ' / 总封禁 ' + esc(j.total_banned || 0) + '</span></div>' +
            '<div class="muted small" style="margin:6px 0">封禁列表：' + esc(j.banned_ips || '无') + '</div>' +
            '<div class="flex"><input id="f2b-ip-' + esc(j.name) + '" placeholder="IP 地址" style="width:200px"><button class="small" data-jail="' + esc(j.name) + '" onclick="App.secF2b(this, \'ban\')">封禁</button><button class="small" data-jail="' + esc(j.name) + '" onclick="App.secF2b(this, \'unban\')">解封</button></div></div>').join('') +
          '<div class="card"><h3>自定义封禁</h3><div class="flex"><input id="f2b-jail" placeholder="jail 名称，如 sshd" style="width:160px"><input id="f2b-ip" placeholder="IP 地址" style="width:200px"><button class="small" data-jail="" onclick="App.secF2bCustom(this, \'ban\')">封禁</button><button class="small" data-jail="" onclick="App.secF2bCustom(this, \'unban\')">解封</button></div></div>';
      } else if (tab === 'logins') {
        const d = await api('GET', '/api/security/ssh-logins');
        el.classList.remove('muted');
        el.innerHTML = '<div class="card"><h3>最近 SSH 登录</h3><pre class="log">' + esc((d.logins || []).join('\n') || '暂无记录') + '</pre></div>' +
          '<div class="card"><h3>失败登录尝试</h3><pre class="log">' + esc((d.failed || []).join('\n') || '暂无记录') + '</pre></div>';
      }
    } catch (e) { el.innerHTML = '<div class="card" style="color:#f07176">' + esc(e.message) + '</div>'; }
  },
  async secToggleFw(enable) {
    try {
      if (enable && !confirm('开启防火墙前请确认已放行 SSH 端口，否则可能失去远程连接。继续？')) return;
      const d = await api('POST', '/api/security/firewall/toggle', { enable });
      toast(enable ? '防火墙已开启' : '防火墙已关闭'); App.secRender('firewall');
    } catch (e) { toast(e.message, false); }
  },
  async secFwDefault() { const p = $('#fw-def').value; if (!p) return; try { await api('POST', '/api/security/firewall/default', { policy: p }); toast('已设置'); App.secRender('firewall'); } catch (e) { toast(e.message, false); } },
  async secFwAdd() { try { await api('POST', '/api/security/firewall/rule', { action: $('#fw-action').value, port: $('#fw-port').value.trim(), proto: $('#fw-proto').value, from: $('#fw-from').value.trim() }); toast('规则已添加'); App.secRender('firewall'); } catch (e) { toast(e.message, false); } },
  async secFwDel(el) { try { await api('POST', '/api/security/firewall/delete', { num: Number(el.dataset.num) }); toast('已删除'); App.secRender('firewall'); } catch (e) { toast(e.message, false); } },
  async secSshSave() {
    try {
      await api('POST', '/api/security/ssh', { port: Number($('#ssh-port').value), permit_root_login: $('#ssh-root').value, password_auth: $('#ssh-pw').value === 'yes', max_auth_tries: Number($('#ssh-tries').value) });
      toast('SSH 配置已保存并重载'); App.secRender('ssh');
    } catch (e) { toast(e.message, false); }
  },
  async secF2b(el, action) { const jail = el.dataset.jail; const ip = $('#f2b-ip-' + jail).value.trim(); try { await api('POST', '/api/security/fail2ban/action', { jail, ip, action }); toast('已执行'); App.secRender('fail2ban'); } catch (e) { toast(e.message, false); } },
  async secF2bCustom(el, action) { try { await api('POST', '/api/security/fail2ban/action', { jail: $('#f2b-jail').value.trim(), ip: $('#f2b-ip').value.trim(), action }); toast('已执行'); App.secRender('fail2ban'); } catch (e) { toast(e.message, false); } },

  /* ================= MONITOR ================= */
  async pageMonitor() {
    const html = '<div class="card"><div class="between"><h3 style="margin:0">历史监控（最近 1 小时）</h3><div class="flex"><select id="mon-min"><option value="60">1 小时</option><option value="360">6 小时</option><option value="1440">24 小时</option></select><button class="small" onclick="App.monLoadHistory()">刷新</button></div></div>' +
      '<div class="row" style="margin-top:10px"><div class="col"><div class="muted small">CPU %</div><canvas id="mh-cpu" class="chart"></canvas></div><div class="col"><div class="muted small">内存 %</div><canvas id="mh-mem" class="chart"></canvas></div><div class="col"><div class="muted small">负载</div><canvas id="mh-load" class="chart"></canvas></div></div></div>' +
      '<div class="row"><div class="col card"><h3>网络详情</h3><div id="mon-net" class="muted">加载中...</div></div></div>' +
      '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">进程管理</h3><div class="flex"><input id="proc-q" placeholder="搜索进程名/命令/PID" style="width:220px"><select id="proc-sort"><option value="cpu">按 CPU</option><option value="mem">按内存</option><option value="pid">按 PID</option></select><button class="small" onclick="App.monLoadProc()">刷新</button></div></div>' +
      '<div id="proc-table" class="muted">加载中...</div></div>';
    App.render('monitor', '监控', html, () => { App.monLoadHistory(); App.monLoadProc(); App.monLoadNet(); });
  },
  monDraw(id, rows, key) {
    const c = $('#' + id); if (!c) return;
    const dpr = window.devicePixelRatio || 1, w = c.clientWidth || 300, h = 150;
    c.width = w * dpr; c.height = h * dpr; const g = c.getContext('2d'); g.scale(dpr, dpr); g.clearRect(0, 0, w, h);
    g.strokeStyle = '#232c39'; for (let i = 1; i < 4; i++) { g.beginPath(); g.moveTo(0, h * i / 4); g.lineTo(w, h * i / 4); g.stroke(); }
    if (!rows || rows.length < 2) return;
    const max = Math.max(1, ...rows.map(r => Number(r[key] || 0)));
    const t0 = rows[0].t, t1 = rows[rows.length - 1].t || t0 + 1;
    g.strokeStyle = '#21a84a'; g.lineWidth = 1.5; g.beginPath();
    rows.forEach((r, i) => { const x = (r.t - t0) / (t1 - t0 || 1) * w, y = h - 4 - (Number(r[key] || 0) / max) * (h - 10); if (i === 0) g.moveTo(x, y); else g.lineTo(x, y); });
    g.stroke(); g.fillStyle = '#7f8b9c'; g.font = '11px sans-serif'; g.fillText('max ' + max.toFixed(2), 6, 12);
  },
  async monLoadHistory() {
    try {
      const rows = await api('GET', '/api/monitor/history?minutes=' + ($('#mon-min') ? $('#mon-min').value : 60));
      App._hist = rows; App.monDraw('mh-cpu', rows, 'cpu'); App.monDraw('mh-mem', rows, 'mem'); App.monDraw('mh-load', rows, 'load');
    } catch (e) { }
  },
  async monLoadNet() {
    try {
      const d = await api('GET', '/api/monitor/network');
      $('#mon-net').innerHTML = '<div class="kv"><div class="k">当前上传</div><div>' + (Number(d.up || 0) / 1024).toFixed(1) + ' KB/s</div><div class="k">当前下载</div><div>' + (Number(d.down || 0) / 1024).toFixed(1) + ' KB/s</div><div class="k">累计上传</div><div>' + fmtSize(d.total_up) + '</div><div class="k">累计下载</div><div>' + fmtSize(d.total_down) + '</div></div>' +
        '<table style="margin-top:8px"><thead><tr><th>网卡</th><th>RX</th><th>TX</th><th>RX 速率</th><th>TX 速率</th></tr></thead><tbody>' + (d.interfaces || []).map(i => '<tr><td>' + esc(i.name) + '</td><td>' + fmtSize(i.rx) + '</td><td>' + fmtSize(i.tx) + '</td><td>' + (Number(i.rx_speed || 0) / 1024).toFixed(1) + ' KB/s</td><td>' + (Number(i.tx_speed || 0) / 1024).toFixed(1) + ' KB/s</td></tr>').join('') + '</tbody></table>';
    } catch (e) { }
  },
  async monLoadProc() {
    try {
      const q = $('#proc-q') ? $('#proc-q').value.trim() : '', sort = $('#proc-sort') ? $('#proc-sort').value : 'cpu';
      const r = await api('GET', '/api/monitor/processes?limit=100&sort=' + sort + '&q=' + encodeURIComponent(q));
      const rows = Array.isArray(r) ? r : (r.items || []);
      $('#proc-table').classList.remove('muted');
      $('#proc-table').innerHTML = '<table><thead><tr><th>PID</th><th>名称</th><th>用户</th><th class="right">CPU%</th><th class="right">内存</th><th>命令</th><th>操作</th></tr></thead><tbody>' +
        (rows || []).map(p => '<tr><td>' + esc(p.pid) + '</td><td>' + esc(p.name) + '</td><td>' + esc(p.user || '') + '</td><td class="right">' + Number(p.cpu || 0).toFixed(1) + '</td><td class="right">' + fmtSize(p.mem || 0) + '</td><td class="mono small" style="max-width:360px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(p.cmd || p.path || '') + '</td><td><button class="small danger" data-pid="' + p.pid + '" onclick="App.monKill(this)">结束</button></td></tr>').join('') + '</tbody></table>';
    } catch (e) { $('#proc-table').textContent = e.message; }
  },
  async monKill(el) {
    const pid = Number(el.dataset.pid);
    openModal('<h3>结束进程</h3><p>确定向进程 <b>' + pid + '</b> 发送终止信号吗？</p><div class="right"><button onclick="App.closeModal()">取消</button> <button class="danger" onclick="App.monKillDo(' + pid + ', 15)">SIGTERM</button> <button class="danger" onclick="App.monKillDo(' + pid + ', 9)">SIGKILL</button></div>');
  },
  async monKillDo(pid, sig) { try { await api('POST', '/api/monitor/kill', { pid, signal: sig }); toast('已发送信号'); closeModal(); App.monLoadProc(); } catch (e) { toast(e.message, false); } },

  /* ================= DOCKER ================= */
  async pageDocker(tab) {
    const tabs = [['containers', '容器'], ['images', '镜像'], ['compose', 'Compose'], ['network', '网络与卷']];
    const [ov] = await Promise.all([api('GET', '/api/docker')]);
    let body = '';
    if (!ov.installed) {
      body = '<div class="card"><b>未安装 Docker</b><div class="muted" style="margin:8px 0">请在「软件商店」中安装 Docker（Docker Engine）。</div><a href="#/software"><button class="primary">前往软件商店</button></a></div>';
    } else if (!ov.running) {
      body = '<div class="card"><b>Docker 已安装但未运行</b> <span class="muted small">' + esc(ov.version || '') + '</span><div style="margin-top:10px"><button class="primary" onclick="App.dockerStart()">启动 Docker</button></div></div>';
    } else {
      body = '<div class="tabs">' + tabs.map(([k, v]) => '<a href="#/docker/' + k + '"><button class="' + (k === tab ? 'active' : '') + '">' + v + '</button></a>').join('') + '</div><div id="dk-body" class="muted">加载中...</div>';
    }
    App.render('docker', 'Docker', '<div class="muted small" style="margin-bottom:8px">' + esc(ov.version || '') + ' · Compose: ' + (ov.compose ? '可用' : '不可用') + '</div>' + body, () => { if (ov.installed && ov.running) App.dkRender(tab); });
  },
  async dockerStart() { try { await api('POST', '/api/software/action', { id: 'docker', action: 'start' }); toast('已启动'); App.route(); } catch (e) { toast(e.message, false); } },
  async dkRender(tab) {
    const el = $('#dk-body');
    try {
      if (tab === 'containers') {
        const all = $('#dk-all') ? $('#dk-all').checked : true;
        const d = await api('GET', '/api/docker/containers?all=1');
        const arr = Array.isArray(d) ? d : (d.containers || d.items || []);
        el.classList.remove('muted');
        el.innerHTML = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">容器</h3><div class="actions-inline"><input id="dk-run-image" placeholder="镜像，如 nginx:alpine" style="width:200px"><input id="dk-run-name" placeholder="容器名" style="width:140px"><input id="dk-run-ports" placeholder="端口 8080:80" style="width:140px"><button class="primary small" onclick="App.dkRun()">+ 运行容器</button><button class="small" onclick="App.dkRender(\'containers\')">刷新</button></div></div>' +
          '<table><thead><tr><th>ID</th><th>名称</th><th>镜像</th><th>状态</th><th>端口</th><th>操作</th></tr></thead><tbody>' +
          (arr.map(c => { const cid = c.ID || c.id || c.full_id || ''; const nm = c.Names || c.name || c.names || ''; return '<tr><td class="mono small">' + esc(String(cid).slice(0, 12)) + '</td><td>' + esc(nm) + '</td><td class="small">' + esc(c.Image || c.image || '') + '</td><td>' + esc(c.Status || c.status || c.State || c.state || '') + '</td><td class="small mono">' + esc(c.Ports || c.ports || '') + '</td>' +
            '<td><div class="actions-inline">' + ['start', 'stop', 'restart'].map(a => '<button class="small" data-id="' + esc(cid) + '" data-a="' + a + '" onclick="App.dkAct(this)">' + a + '</button>').join('') +
            '<button class="small" data-id="' + esc(cid) + '" onclick="App.dkLogs(this)">日志</button><button class="small danger" data-id="' + esc(cid) + '" data-a="rm" onclick="App.dkRemove(this)">删除</button></div></td></tr>'; }).join('') || '<tr><td colspan="6" class="muted" style="text-align:center;padding:20px">暂无容器</td></tr>') + '</tbody></table>' +
          (d.output && !arr.length ? '<pre class="log" style="margin-top:8px">' + esc(d.output) + '</pre>' : '') + '</div>';
      } else if (tab === 'images') {
        const d = await api('GET', '/api/docker/images');
        const arr = Array.isArray(d) ? d : (d.images || d.items || []);
        el.classList.remove('muted');
        el.innerHTML = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">镜像</h3><div class="actions-inline"><input id="dk-pull" placeholder="拉取镜像，如 nginx:alpine" style="width:240px"><button class="primary small" onclick="App.dkPull()">拉取</button><button class="small" onclick="App.dkRender(\'images\')">刷新</button></div></div>' +
          '<table><thead><tr><th>仓库</th><th>标签</th><th>ID</th><th class="right">大小</th><th>创建时间</th><th>操作</th></tr></thead><tbody>' +
          (arr.map(im => { const iid = im.ID || im.id || ''; return '<tr><td>' + esc(im.Repository || im.repository || im.name || '') + '</td><td>' + esc(im.Tag || im.tag || '') + '</td><td class="mono small">' + esc(String(iid).replace('sha256:', '').slice(0, 12)) + '</td><td class="right">' + esc(im.Size || im.size || '') + '</td><td class="small muted">' + esc(im.CreatedAt || im.CreatedSince || im.created || '') + '</td><td><button class="small danger" data-img="' + esc(iid) + '" onclick="App.dkRmi(this)">删除</button></td></tr>'; }).join('') || '<tr><td colspan="6" class="muted" style="text-align:center;padding:20px">暂无镜像</td></tr>') + '</tbody></table>' +
          (d.output && !arr.length ? '<pre class="log" style="margin-top:8px">' + esc(d.output) + '</pre>' : '') + '</div>';
      } else if (tab === 'compose') {
        const d = await api('GET', '/api/docker/compose');
        const arr = Array.isArray(d) ? d : (d.projects || d.items || []);
        el.classList.remove('muted');
        el.innerHTML = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">Compose 项目</h3><div class="actions-inline"><input id="dc-name" placeholder="项目名" style="width:140px"><button class="primary small" onclick="App.dkComposeNew()">+ 新建项目</button><button class="small" onclick="App.dkRender(\'compose\')">刷新</button></div></div>' +
          (arr.map(p => '<div class="card" style="background:#131820"><div class="between"><div><b>' + esc(p.name) + '</b> <span class="muted small mono">' + esc(p.path || '') + '</span></div><div class="actions-inline">' +
            '<button class="small" data-n="' + esc(p.name) + '" data-a="edit" onclick="App.dkComposeEdit(this)">编辑</button>' +
            ['up', 'down', 'restart', 'ps'].map(a => '<button class="small" data-n="' + esc(p.name) + '" data-a="' + a + '" onclick="App.dkComposeAct(this)">' + a + '</button>').join('') +
            '<button class="small danger" data-n="' + esc(p.name) + '" data-a="delete" onclick="App.dkComposeAct(this)">删除</button></div></div></div>').join('') || '<div class="muted small">暂无 compose 项目</div>') + '</div>';
      } else {
        const [n, v] = await Promise.all([api('GET', '/api/docker/networks'), api('GET', '/api/docker/volumes')]);
        el.classList.remove('muted');
        const netArr = Array.isArray(n) ? n : (n.items || []);
        const volArr = Array.isArray(v) ? v : (v.items || []);
        el.innerHTML = '<div class="card"><h3>网络</h3><table><thead><tr><th>名称</th><th>驱动</th><th>作用域</th><th>IPv6</th><th>ID</th></tr></thead><tbody>' +
          (netArr.map(i => '<tr><td><b>' + esc(i.Name || i.name || '') + '</b></td><td>' + esc(i.Driver || i.driver || '') + '</td><td>' + esc(i.Scope || i.scope || '') + '</td><td>' + esc(String(i.IPv6 || i.ipv6 || 'false')) + '</td><td class="mono small">' + esc(String(i.ID || i.id || '').slice(0, 12)) + '</td></tr>').join('') || '<tr><td colspan="5" class="muted" style="text-align:center;padding:16px">暂无网络</td></tr>') +
          '</tbody></table></div><div class="card"><h3>数据卷</h3><table><thead><tr><th>名称</th><th>驱动</th><th>作用域</th><th>挂载点</th></tr></thead><tbody>' +
          (volArr.map(i => '<tr><td><b>' + esc(i.Name || i.name || '') + '</b></td><td>' + esc(i.Driver || i.driver || '') + '</td><td>' + esc(i.Scope || i.scope || '') + '</td><td class="mono small">' + esc(i.Mountpoint || i.mountpoint || '') + '</td></tr>').join('') || '<tr><td colspan="4" class="muted" style="text-align:center;padding:16px">暂无数据卷</td></tr>') +
          '</tbody></table></div>';
      }
    } catch (e) { el.innerHTML = '<div class="card" style="color:#f07176">' + esc(e.message) + '</div>'; }
  },
  async dkAct(el) { try { await api('POST', '/api/docker/containers/' + encodeURIComponent(el.dataset.id) + '/action', { action: el.dataset.a }); toast('已执行'); App.dkRender('containers'); } catch (e) { toast(e.message, false); } },
  dkRemove(el) { openModal('<h3>删除容器</h3><p>确定删除该容器吗？</p><div class="right"><button onclick="App.closeModal()">取消</button> <button class="danger" onclick="App.dkRemoveDo(\'' + esc(el.dataset.id) + '\', true)">删除</button></div>'); },
  async dkRemoveDo(id, force) { try { await api('POST', '/api/docker/containers/' + encodeURIComponent(id) + '/action', { action: 'remove', force: true }); toast('已删除'); closeModal(); App.dkRender('containers'); } catch (e) { toast(e.message, false); } },
  async dkLogs(el) {
    try { const d = await api('GET', '/api/docker/containers/' + encodeURIComponent(el.dataset.id) + '/logs?lines=200'); openModalWide('<h3>容器日志</h3><pre class="log">' + esc(d.output || '') + '</pre><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">关闭</button></div>'); } catch (e) { toast(e.message, false); }
  },
  async dkRun() {
    try {
      const body = { image: $('#dk-run-image').value.trim(), name: $('#dk-run-name').value.trim(), ports: $('#dk-run-ports').value.trim() };
      if (!body.image) return toast('请输入镜像', false);
      const d = await api('POST', '/api/docker/containers/create', body);
      toast('容器已创建'); if (d.output) toast(String(d.output).slice(0, 100)); App.dkRender('containers');
    } catch (e) { toast(e.message, false); }
  },
  async dkPull() { try { const im = $('#dk-pull').value.trim(); if (!im) return; toast('开始拉取…'); await api('POST', '/api/docker/images/pull', { image: im }); toast('拉取完成'); App.dkRender('images'); } catch (e) { toast(e.message, false); } },
  async dkRmi(el) { try { await api('POST', '/api/docker/images/remove', { id: el.dataset.img }); toast('已删除'); App.dkRender('images'); } catch (e) { toast(e.message, false); } },
  async dkComposeNew() {
    const name = ($('#dc-name').value || '').trim(); if (!name) return toast('请输入项目名', false);
    openModalWide('<h3>新建 Compose 项目：' + esc(name) + '</h3><textarea id="dc-yml" rows="16">services:\n  web:\n    image: nginx:alpine\n    ports:\n      - "8080:80"\n</textarea><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.dkComposeSave(\'' + esc(name) + '\')">保存</button></div>');
  },
  async dkComposeSave(name) { try { await api('POST', '/api/docker/compose/' + encodeURIComponent(name) + '/action', { action: 'save', content: $('#dc-yml').value }); toast('已保存'); closeModal(); App.dkRender('compose'); } catch (e) { toast(e.message, false); } },
  async dkComposeEdit(el) {
    try {
      const d = await api('GET', '/api/docker/compose');
      const arr = Array.isArray(d) ? d : (d.projects || d.items || []);
      const p = arr.find(x => x.name === el.dataset.n);
      openModalWide('<h3>编辑：' + esc(el.dataset.n) + '</h3><textarea id="dc-yml" rows="18">' + esc(p ? p.content : '') + '</textarea><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.dkComposeSave(\'' + esc(el.dataset.n) + '\')">保存</button></div>');
    } catch (e) { toast(e.message, false); }
  },
  async dkComposeAct(el) {
    const name = el.dataset.n; let action = el.dataset.a;
    if (action === 'edit') return App.dkComposeEdit(el);
    if (action === 'delete' && !confirm('删除项目 ' + name + ' 的文件？')) return;
    if (action === 'delete') action = 'remove';
    try { const d = await api('POST', '/api/docker/compose/' + encodeURIComponent(name) + '/action', { action }); if (d.output) openModalWide('<h3>' + esc(name) + ' · ' + esc(action) + '</h3><pre class="log">' + esc(d.output) + '</pre><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">关闭</button></div>'); else { toast('完成'); App.dkRender('compose'); } } catch (e) { toast(e.message, false); }
  },

  /* ================= SOFTWARE ================= */
  async pageSoftware() {
    const d = await api('GET', '/api/software');
    const badge = (ok, yes, no) => ok ? '<span class="badge ok">' + yes + '</span>' : '<span class="badge">' + no + '</span>';
    const ws = d.openresty, ng = d.nginx, wsCur = d.webserver || 'auto';
    const node = d.nodejs || {}, redis = d.redis || {}, docker = d.docker || {};
    const card = (title, sub, body) => '<div class="card"><div class="between"><div><b>' + title + '</b> <span class="muted small">' + sub + '</span></div><div>' + body + '</div></div></div>';
    const html = '<div class="card"><div class="between"><h3 style="margin:0">Web 服务器</h3><div class="muted small">当前默认：<b>' + esc(wsCur) + '</b>（OpenResty 支持 WAF）</div></div></div>' +
      '<div class="grid c2">' +
      '<div class="card"><div class="between"><div><b>OpenResty</b> ' + badge(ws.installed, '已安装', '未安装') + (ws.running ? ' <span class="badge ok">运行中</span>' : '') + '<div class="muted small" style="margin-top:4px">' + esc(ws.version || '') + ' · ' + esc(ws.path || '') + '</div></div></div>' +
      '<div class="flex wrap" style="margin-top:10px"><button class="primary small" onclick="App.swInstall(\'openresty\')">' + (ws.installed ? '重新编译安装' : '编译安装') + '</button>' +
      (ws.installed ? '<button class="small" data-id="openresty" data-a="start" onclick="App.swAct(this)">启动</button><button class="small" data-id="openresty" data-a="stop" onclick="App.swAct(this)">停止</button><button class="small" data-id="openresty" data-a="restart" onclick="App.swAct(this)">重启</button><button class="small" onclick="App.swSetWs(\'openresty\')">设为默认</button>' : '') + '</div>' +
      '<div class="muted small" id="or-ver-info" style="margin-top:8px">正在从 openresty.org 获取版本号…</div>' +
      '<div class="muted small" style="margin-top:6px">版本号自动取自上游最新版，无需选择；编译参数由面板固定（ssl / http_v2 / realip / gzip_static / stub_status / sub / stream），安装完成后自动生成 systemd 服务。OpenResty 已内置 lua / echo / headers-more / set-misc 等模块。</div></div>' +
      '<div class="card"><div class="between"><div><b>Nginx</b> ' + badge(ng.installed, '已安装', '未安装') + (ng.running ? ' <span class="badge ok">运行中</span>' : '') + '<div class="muted small" style="margin-top:4px">' + esc(ng.version || '') + ' · ' + esc(ng.path || '') + '</div></div></div>' +
      '<div class="flex wrap" style="margin-top:10px"><button class="primary small" onclick="App.swInstall(\'nginx\')">' + (ng.installed ? '重新编译安装' : '编译安装') + '</button>' +
      (ng.installed ? '<button class="small" data-id="nginx" data-a="start" onclick="App.swAct(this)">启动</button><button class="small" data-id="nginx" data-a="stop" onclick="App.swAct(this)">停止</button><button class="small" data-id="nginx" data-a="restart" onclick="App.swAct(this)">重启</button><button class="small" onclick="App.swSetWs(\'nginx\')">设为默认</button>' : '') + '</div>' +
      '<div class="muted small" id="ng-ver-info" style="margin-top:8px">正在从 nginx.org 获取版本号…</div>' +
      '<div class="muted small" style="margin-top:6px">版本号自动取自上游最新版，无需选择；编译参数由面板固定（ssl / http_v2 / realip / gzip_static / stub_status / sub / stream，并一起编译 echo / headers-more / set-misc 扩展模块）。</div></div></div>' +
      '<div class="grid c3" style="margin-top:14px">' +
      '<div class="card"><b>Node.js</b> ' + badge(node.installed, '已安装 ' + esc(node.version || ''), '未安装') + '<div class="muted small" style="margin:8px 0">已安装版本：' + esc((node.versions || []).map(x => typeof x === 'string' ? x : (x.version || '')).join(', ') || '无') + '</div><div class="flex"><input id="node-ver" value="22.12.0" style="width:110px"><button class="primary small" onclick="App.swInstall(\'nodejs\')">安装</button>' + (node.installed ? '<button class="small" data-id="nodejs" data-a="uninstall" onclick="App.swAct(this)">卸载</button>' : '') + '</div></div>' +
      '<div class="card"><b>Redis</b> ' + badge(redis.installed, '已安装', '未安装') + (redis.running ? ' <span class="badge ok">运行中</span>' : '') + '<div class="muted small mono" style="margin:8px 0">' + esc(redis.version || '') + '</div><div class="flex">' + (redis.installed ? '<button class="small" data-id="redis" data-a="start" onclick="App.swAct(this)">启动</button><button class="small" data-id="redis" data-a="stop" onclick="App.swAct(this)">停止</button><button class="small" data-id="redis" data-a="restart" onclick="App.swAct(this)">重启</button>' : '<button class="primary small" onclick="App.swInstall(\'redis\')">安装 (apt)</button>') + '</div></div>' +
      '<div class="card"><b>Docker</b> ' + badge(docker.installed, '已安装', '未安装') + (docker.running ? ' <span class="badge ok">运行中</span>' : '') + '<div class="muted small mono" style="margin:8px 0">' + esc(docker.version || '') + '</div><div class="flex">' + (docker.installed ? '<button class="small" data-id="docker" data-a="start" onclick="App.swAct(this)">启动</button><button class="small" data-id="docker" data-a="stop" onclick="App.swAct(this)">停止</button><button class="small" data-id="docker" data-a="restart" onclick="App.swAct(this)">重启</button>' : '<button class="primary small" onclick="App.swInstall(\'docker\')">安装 (apt)</button>') + '</div></div></div>' +
      '<div class="card" style="margin-top:14px"><h3>系统工具</h3><table><thead><tr><th>名称</th><th>说明</th><th>状态</th><th>版本</th><th>操作</th></tr></thead><tbody>' +
      (d.tools || []).map(t => '<tr><td><b>' + esc(t.name) + '</b> <span class="muted small mono">' + esc(t.id) + '</span></td><td class="small muted">' + esc(t.description || '') + '</td><td>' + (t.installed ? '<span class="badge ok">已安装</span>' : '<span class="badge">未安装</span>') + '</td><td class="small">' + esc(t.version || '') + '</td><td>' + (t.installed ? '<button class="small" data-pkg="' + esc(t.id) + '" onclick="App.swToolUninstall(this)">卸载</button>' : '<button class="primary small" data-pkg="' + esc(t.id) + '" onclick="App.swToolInstall(this)">安装</button>') + '</td></tr>').join('') + '</tbody></table></div>';
    App.render('software', '软件商店', html);
    App.swVersions('openresty', '#or-ver-info');
    App.swVersions('nginx', '#ng-ver-info');
  },
  async swVersions(id, sel) {
    const el = $(sel);
    if (!el) return;
    try {
      const d = await api('GET', '/api/software/versions?type=' + id);
      if (!d.latest) { el.innerHTML = '<span class="badge bad">获取版本失败</span> ' + esc(d.error || '上游未返回版本号'); return; }
      el.innerHTML = '上游最新版本：<b>' + esc(d.latest) + '</b> <span class="muted">（来源 <span class="mono">' + esc(d.source) + '</span>，共 ' + (d.versions || []).length + ' 个版本，安装时自动使用最新版）</span>';
    } catch (e) { el.innerHTML = '<span class="badge bad">获取版本失败</span> ' + esc(e.message); }
  },
  async swInstall(id) {
    let body = { id };
    if (id === 'nodejs') { body.version = $('#node-ver').value.trim(); }
    try {
      const d = await api('POST', '/api/software/install', body);
      toast('已创建后台任务，正在编译/安装…');
      if (d.id) return App.watchTask(d.id);
      App.route();
    } catch (e) { toast(e.message, false); }
  },
  async swAct(el) {
    const id = el.dataset.id, a = el.dataset.a;
    try {
      if (a === 'uninstall') {
        let body = { id };
        if (id === 'nodejs') { const v = prompt('要卸载的 Node.js 版本（如 22.12.0）', ''); if (!v) return; body.version = v.trim(); }
        await api('POST', '/api/software/uninstall', body); toast('已卸载'); App.route(); return;
      }
      await api('POST', '/api/software/action', { id, action: a }); toast('完成'); App.route();
    } catch (e) { toast(e.message, false); }
  },
  async swToolInstall(el) {
    try { const d = await api('POST', '/api/software/install', { id: 'tool', package: el.dataset.pkg }); toast('已创建后台任务'); if (d.id) App.watchTask(d.id); } catch (e) { toast(e.message, false); }
  },
  async swToolUninstall(el) {
    try { await api('POST', '/api/software/uninstall', { id: 'tool', package: el.dataset.pkg }); toast('已卸载'); App.route(); } catch (e) { toast(e.message, false); }
  },
  async swSetWs(id) { try { await api('POST', '/api/software/webserver', { id }); toast('已切换默认 Web 服务器'); App.route(); } catch (e) { toast(e.message, false); } },

  /* ================= TASKS ================= */
  async pageTasks() {
    const list = await api('GET', '/api/tasks');
    S.taskId = null;
    const html = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">后台任务</h3><button class="small" onclick="App.route()">刷新</button></div>' +
      '<table><thead><tr><th>ID</th><th>名称</th><th>类型</th><th>状态</th><th>创建时间</th><th>结束时间</th><th>操作</th></tr></thead><tbody>' +
      (list || []).map(t => '<tr><td class="mono">' + esc(t.id) + '</td><td>' + esc(t.name) + '</td><td>' + esc(t.kind) + '</td><td>' + App.taskBadge(t.status) + '</td><td class="small muted">' + fmtTime(t.created) + '</td><td class="small muted">' + fmtTime(t.finished) + '</td>' +
        '<td><button class="small" data-id="' + esc(t.id) + '" onclick="App.taskView(this)">日志</button>' + (t.status === 0 ? ' <button class="small danger" data-id="' + esc(t.id) + '" onclick="App.taskCancel(this)">取消</button>' : '') + '</td></tr>').join('') + '</tbody></table></div>' +
      '<div class="card" id="task-log-card" style="display:none"><div class="between"><h3 style="margin:0" id="task-log-title">任务日志</h3><div class="flex"><label class="check small"><input type="checkbox" id="task-autoscroll" checked> 自动滚动</label><button class="small" onclick="App.closeTaskLog()">关闭</button></div></div><pre class="log" id="task-log" style="max-height:520px;margin-top:10px"></pre></div>';
    App.render('tasks', '后台任务', html, () => { if (S.autoTask) { App.taskViewById(S.autoTask); S.autoTask = null; } });
  },
  taskBadge(s) { return s === 0 ? '<span class="badge warn">运行中</span>' : s === 1 ? '<span class="badge ok">成功</span>' : s === 2 ? '<span class="badge bad">失败</span>' : '<span class="badge">已取消</span>'; },
  taskView(el) { App.taskViewById(el.dataset.id); },
  async taskViewById(id) {
    S.taskId = id;
    $('#task-log-card').style.display = '';
    $('#task-log-card').scrollIntoView({ behavior: 'smooth' });
    const poll = async () => {
      if (S.taskId !== id) return;
      try {
        const t = await api('GET', '/api/tasks/' + id);
        if (S.taskId !== id) return;
        $('#task-log-title').innerHTML = '任务 ' + esc(t.name) + ' ' + App.taskBadge(t.status) + ' <span class="muted small mono">' + esc(t.id) + '</span>';
        const pre = $('#task-log'); pre.textContent = t.log || '(暂无输出)';
        if ($('#task-autoscroll').checked) pre.scrollTop = pre.scrollHeight;
        if (t.status === 0) setTimeout(poll, 1500);
      } catch (e) { $('#task-log').textContent = e.message; }
    };
    poll();
  },
  closeTaskLog() { S.taskId = null; $('#task-log-card').style.display = 'none'; },
  async taskCancel(el) { try { await api('POST', '/api/tasks/' + el.dataset.id + '/cancel', {}); toast('已请求取消'); App.route(); } catch (e) { toast(e.message, false); } },
  watchTask(id) { S.autoTask = id; location.hash = '#/tasks'; if (location.hash === '#/tasks') App.route(); },
  taskViewAuto() { },

  /* ================= NODE ================= */
  async pageNode() {
    const [v, p] = await Promise.all([api('GET', '/api/node/versions'), api('GET', '/api/node/projects')]);
    const projs = Array.isArray(p) ? p : (p.projects || []);
    const html = '<div class="card"><div class="between"><div><h3 style="margin:0">Node.js 版本</h3><div class="muted small" style="margin-top:6px">当前默认：<b>' + esc(v.current || '未安装') + '</b> · 已安装：' + esc((v.installed || []).map(x => typeof x === 'string' ? x : (x.version || x.v)).join(', ') || '无') + '</div></div><div class="flex"><button class="small" onclick="App.nodeInstallPrompt()">安装新版本</button></div></div>' +
      '<div class="flex wrap" style="margin-top:10px">' + (v.installed || []).map(x => { const ver = typeof x === 'string' ? x : (x.version || x.v); return '<button class="small" data-v="' + esc(ver) + '" onclick="App.nodeSetDefault(this)">设为默认 ' + esc(ver) + '</button>'; }).join('') + '</div></div>' +
      '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">Node 项目</h3><button class="primary small" onclick="App.nodeProjCreate()">+ 新建项目</button></div>' +
      '<table><thead><tr><th>名称</th><th>目录</th><th>启动命令</th><th>端口</th><th>Node 版本</th><th>状态</th><th>操作</th></tr></thead><tbody>' +
      (projs.map(x => '<tr><td><b>' + esc(x.name) + '</b></td><td class="mono small">' + esc(x.path) + '</td><td class="mono small">' + esc(x.command) + '</td><td>' + esc(x.port || '') + '</td><td>' + esc(x.node_version || '') + '</td><td>' + (x.running ? '<span class="badge ok">运行中</span>' : '<span class="badge">已停止</span>') + '</td>' +
        '<td><div class="actions-inline">' + ['start', 'stop', 'restart'].map(a => '<button class="small" data-id="' + x.id + '" data-a="' + a + '" onclick="App.nodeProjAct(this)">' + a + '</button>').join('') +
        '<button class="small" data-id="' + x.id + '" onclick="App.nodeProjLogs(this)">日志</button><button class="small danger" data-id="' + x.id + '" onclick="App.nodeProjDel(this)">删除</button></div></td></tr>').join('') || '<tr><td colspan="7" class="muted" style="text-align:center;padding:20px">暂无项目</td></tr>') + '</tbody></table></div>';
    App.render('node', 'Node 项目', html);
  },
  nodeInstallPrompt() {
    const v = prompt('要安装的 Node.js 版本（如 22.12.0）', '22.12.0'); if (!v) return;
    api('POST', '/api/software/install', { id: 'nodejs', version: v }).then(d => { if (d.id) App.watchTask(d.id); else { toast('已安装'); App.route(); } }).catch(e => toast(e.message, false));
  },
  async nodeSetDefault(el) { try { await api('POST', '/api/node/default', { version: el.dataset.v }); toast('已设为默认'); App.route(); } catch (e) { toast(e.message, false); } },
  nodeProjCreate() {
    openModal('<h3>新建 Node 项目</h3><div class="form-row"><label>名称</label><input name="name"></div><div class="form-row"><label>项目目录</label><input name="path" placeholder="/www/wwwroot/my-app"></div><div class="form-row"><label>启动命令</label><input name="command" value="npm start"></div><div class="form-row"><label>Node 版本</label><input name="node_version" placeholder="22.12.0（留空用系统默认）"></div><div class="form-row"><label>端口</label><input type="number" name="port"></div><div class="form-row"><label>环境变量</label><input name="env" placeholder="KEY=value,FOO=bar"></div><div class="form-row"><label>备注</label><input name="remark"></div><div class="right"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.nodeProjCreateDo()">创建</button></div>');
  },
  async nodeProjCreateDo() { try { await api('POST', '/api/node/projects', modalBody()); toast('已创建'); closeModal(); App.route(); } catch (e) { toast(e.message, false); } },
  async nodeProjAct(el) { try { await api('POST', '/api/node/projects/' + el.dataset.id + '/action', { action: el.dataset.a }); toast('完成'); App.route(); } catch (e) { toast(e.message, false); } },
  async nodeProjLogs(el) {
    try { const d = await api('POST', '/api/node/projects/' + el.dataset.id + '/action', { action: 'logs' }); openModalWide('<h3>项目日志</h3><pre class="log">' + esc(d.output || '') + '</pre><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">关闭</button></div>'); } catch (e) { toast(e.message, false); }
  },
  nodeProjDel(el) { openModal('<h3>删除项目</h3><p>将停止并删除 systemd 服务（不删除项目文件）。</p><div class="right"><button onclick="App.closeModal()">取消</button> <button class="danger" onclick="App.nodeProjDelDo(' + el.dataset.id + ')">确认删除</button></div>'); },
  async nodeProjDelDo(id) { try { await api('POST', '/api/node/projects/' + id + '/action', { action: 'delete' }); closeModal(); toast('已删除'); App.route(); } catch (e) { toast(e.message, false); } },

  /* ================= CRON ================= */
  async pageCron() {
    const list = await api('GET', '/api/cron');
    const html = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">计划任务</h3><button class="primary small" onclick="App.cronForm()">+ 新建任务</button></div>' +
      '<table><thead><tr><th>名称</th><th>执行周期</th><th>命令</th><th>状态</th><th>上次执行</th><th>操作</th></tr></thead><tbody>' +
      ((list || []).map(c => '<tr><td><b>' + esc(c.name) + '</b>' + (c.remark ? '<div class="muted small">' + esc(c.remark) + '</div>' : '') + '</td><td class="mono small">' + esc(c.expr) + '</td><td class="mono small" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(c.command) + '</td><td>' + (c.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge bad">停用</span>') + '</td><td class="small muted">' + fmtTime(c.last_run) + ' ' + (c.last_status ? '<span class="badge ' + (c.last_status === '0' || c.last_status === 'success' ? 'ok' : 'bad') + '">' + esc(c.last_status) + '</span>' : '') + '</td>' +
        '<td><div class="actions-inline"><button class="small" data-id="' + c.id + '" onclick="App.cronForm(this)">编辑</button><button class="small" data-id="' + c.id + '" data-a="' + (c.enabled ? 'disable' : 'enable') + '" onclick="App.cronAct(this)">' + (c.enabled ? '停用' : '启用') + '</button><button class="small" data-id="' + c.id + '" data-a="run" onclick="App.cronAct(this)">立即执行</button><button class="small" data-id="' + c.id + '" onclick="App.cronLogs(this)">日志</button><button class="small danger" data-id="' + c.id + '" data-a="delete" onclick="App.cronAct(this)">删除</button></div></td></tr>').join('') || '<tr><td colspan="6" class="muted" style="text-align:center;padding:20px">暂无任务</td></tr>') + '</tbody></table></div>' +
      '<div class="muted small">任务同步写入 /etc/cron.d/wushang-panel，日志保存在面板目录 logs/cron-&lt;id&gt;.log</div>';
    App.render('cron', '计划任务', html);
  },
  async cronForm(el) {
    let c = { name: '', expr: '0 3 * * *', command: '', remark: '' };
    if (el) { const list = await api('GET', '/api/cron'); const f = (list || []).find(x => String(x.id) === el.dataset.id); if (f) c = f; }
    S.cronEdit = el ? el.dataset.id : null;
    openModal('<h3>' + (el ? '编辑计划任务' : '新建计划任务') + '</h3>' +
      '<div class="form-row"><label>名称</label><input id="cr-name" value="' + esc(c.name) + '"></div>' +
      '<div class="form-row"><label>Cron 表达式</label><input id="cr-expr" value="' + esc(c.expr) + '" placeholder="分 时 日 月 周，如 0 3 * * *"></div>' +
      '<div class="flex wrap small" style="margin:0 0 10px 130px"><button class="small" onclick="App.cronPreset(\'* * * * *\')">每分钟</button><button class="small" onclick="App.cronPreset(\'*/5 * * * *\')">每5分钟</button><button class="small" onclick="App.cronPreset(\'0 * * * *\')">每小时</button><button class="small" onclick="App.cronPreset(\'0 3 * * *\')">每天3点</button><button class="small" onclick="App.cronPreset(\'0 3 * * 0\')">每周日3点</button></div>' +
      '<div class="form-row"><label>执行命令</label><textarea id="cr-cmd" rows="3">' + esc(c.command) + '</textarea></div>' +
      '<div class="form-row"><label>备注</label><input id="cr-remark" value="' + esc(c.remark || '') + '"></div>' +
      '<div class="right"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.cronSave()">保存</button></div>');
  },
  cronPreset(v) { $('#cr-expr').value = v; },
  async cronSave() {
    const body = { name: $('#cr-name').value.trim(), expr: $('#cr-expr').value.trim(), command: $('#cr-cmd').value.trim(), remark: $('#cr-remark').value.trim() };
    try {
      if (S.cronEdit) await api('POST', '/api/cron/' + S.cronEdit, body); else await api('POST', '/api/cron', body);
      toast('已保存'); closeModal(); App.route();
    } catch (e) { toast(e.message, false); }
  },
  async cronAct(el) {
    const id = el.dataset.id, a = el.dataset.a;
    if (a === 'delete' && !confirm('确定删除该计划任务？')) return;
    try {
      if (a === 'run') { toast('已触发执行'); await api('POST', '/api/cron/' + id + '/run', {}); }
      else if (a === 'enable' || a === 'disable') await api('POST', '/api/cron/' + id + '/toggle', { enabled: a === 'enable' });
      else if (a === 'delete') await api('DELETE', '/api/cron/' + id);
      App.route();
    } catch (e) { toast(e.message, false); }
  },
  async cronLogs(el) {
    try { const d = await api('GET', '/api/cron/' + el.dataset.id + '/logs'); openModalWide('<h3>任务日志</h3><pre class="log">' + esc(Array.isArray(d.lines) ? d.lines.join('\n') : (d.output || d.log || JSON.stringify(d))) + '</pre><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">关闭</button></div>'); } catch (e) { toast(e.message, false); }
  },

  /* ================= LOGS ================= */
  async pageLogs() {
    const [groups, dm] = await Promise.all([api('GET', '/api/logs'), api('GET', '/api/logs/dmesg').catch(() => ({}))]);
    S.logGroups = groups;
    const html = '<div class="split"><div class="card list-pane"><h3>日志文件</h3>' +
      (groups || []).map(g => '<div style="margin-bottom:10px"><div class="muted small" style="margin-bottom:4px">' + esc(g.name) + '</div>' +
        (g.files || []).map(f => { const p = typeof f === 'string' ? f : f.path; const n = typeof f === 'string' ? f.split('/').pop() : f.name; return '<div style="padding:4px 0"><a href="javascript:void(0)" data-p="' + esc(p) + '" onclick="App.logTail(this)">📄 ' + esc(n) + '</a></div>'; }).join('') + '</div>').join('') +
      '<div style="margin-top:10px"><a href="javascript:void(0)" onclick="App.logDmesg()">📄 内核日志 (dmesg)</a></div></div>' +
      '<div class="col card" style="min-width:0"><div class="between" style="margin-bottom:10px"><h3 style="margin:0" id="log-title">选择左侧日志查看</h3><div class="flex"><input id="log-grep" placeholder="过滤关键词" style="width:150px"><input id="log-lines" type="number" value="200" style="width:80px"><button class="small" onclick="App.logReload()">刷新</button><button class="small" onclick="App.logClear()">清空</button><button class="small" onclick="App.logDmesg()">dmesg</button></div></div><pre class="log" id="log-pre" style="max-height:calc(100vh - 230px)">' + (Array.isArray((dm || {}).lines) ? esc(dm.lines.join('\n')) : esc((dm || {}).output || '')) + '</pre></div></div>';
    App.render('logs', '日志', html);
  },
  logTail(el) { S.logPath = el.dataset.p; if (S.logPath === '__dmesg__') return App.logDmesg(); $('#log-title').textContent = S.logPath; App.logReload(); },
  async logReload() {
    if (!S.logPath || S.logPath === '__dmesg__') return App.logDmesg();
    try { const d = await api('GET', '/api/logs/tail?path=' + encodeURIComponent(S.logPath) + '&lines=' + ($('#log-lines').value || 200) + '&grep=' + encodeURIComponent($('#log-grep').value.trim())); $('#log-pre').textContent = (d.lines || []).join('\n'); } catch (e) { toast(e.message, false); }
  },
  async logClear() {
    if (!S.logPath) return; if (!confirm('确定清空该日志文件？')) return;
    try { await api('POST', '/api/logs/clear', { path: S.logPath }); toast('已清空'); App.logReload(); } catch (e) { toast(e.message, false); }
  },
  async logDmesg() {
    S.logPath = '__dmesg__'; $('#log-title').textContent = 'dmesg 内核日志';
    try { const d = await api('GET', '/api/logs/dmesg'); $('#log-pre').textContent = Array.isArray(d.lines) ? d.lines.join('\n') : (d.output || ''); } catch (e) { toast(e.message, false); }
  },

  /* ================= DOMAINS ================= */
  async pageDomains() {
    const [accounts, certs, renewal, list, hosts, sites] = await Promise.all([
      api('GET', '/api/dns/accounts'), api('GET', '/api/dns/certs'), api('GET', '/api/dns/renewal'),
      api('GET', '/api/domains'), api('GET', '/api/domains/hosts'), api('GET', '/api/sites').catch(() => [])
    ]);
    S.dnsSites = Array.isArray(sites) ? sites : (sites && sites.sites) || [];
    const accRows = (accounts || []).map(a => '<tr><td><b>' + esc(a.name) + '</b></td><td>' + esc(a.provider_name || a.type) + '</td><td class="small muted mono">' +
      Object.keys(a.credentials || {}).map(k => k + '=' + esc(a.credentials[k])).join(' ') + '</td><td class="small">' + esc(a.remark || '') + '</td><td>' +
      '<button class="small" data-id="' + a.id + '" onclick="App.dnsQuery(this.dataset.id)">查询域名</button> ' +
      '<button class="small" data-id="' + a.id + '" onclick="App.dnsAccountTest(this.dataset.id)">测试</button> ' +
      '<button class="small" data-id="' + a.id + '" onclick="App.dnsAccountDel(this.dataset.id)">删除</button></td></tr>').join('') ||
      '<tr><td colspan="5" class="muted" style="text-align:center;padding:18px">尚未添加 DNS 解析账号</td></tr>';
    const certRows = (certs || []).map(c => {
      const st = c.status === 'issued' ? '<span class="badge ok">已签发</span>' : c.status === 'issuing' ? '<span class="badge">签发中</span>' : '<span class="badge bad">失败</span>';
      const left = c.days_left !== undefined ? '<span class="badge ' + (c.days_left < 15 ? 'bad' : 'ok') + '">' + c.days_left + ' 天</span>' : '-';
      return '<tr><td><b>' + esc(c.domain) + '</b></td><td class="small mono">' + esc(c.covers) + '</td><td>' + esc(c.provider_name || c.provider) + '</td><td>' + st +
        (c.message ? ' <span class="muted small">' + esc(c.message) + '</span>' : '') + '</td><td class="small">' + esc(c.not_after || '-') + '</td><td>' + left + '</td><td>' +
        (c.auto_renew ? '<span class="badge ok">自动续期</span>' : '-') + '</td><td>' +
        '<button class="small" data-id="' + c.id + '" onclick="App.dnsRenew(this.dataset.id)">续期</button> ' +
        '<button class="small" data-id="' + c.id + '" data-d="' + esc(c.domain) + '" onclick="App.dnsApply(this)">套用到站点</button> ' +
        '<button class="small" data-id="' + c.id + '" onclick="App.dnsCertDel(this.dataset.id)">删除</button></td></tr>';
    }).join('') || '<tr><td colspan="8" class="muted" style="text-align:center;padding:18px">暂无证书</td></tr>';
    const accOptions = (accounts || []).map(a => '<option value="' + a.id + '">' + esc(a.name) + '（' + esc(a.provider_name || a.type) + '）</option>').join('');
    const renewalHtml = '<div class="card"><div class="between"><div><b>自动续期</b> <span class="muted small">acme.sh 每日检查，到期前自动续期并重载 Web 服务</span></div><div>' +
      (renewal && renewal.cron_installed ? '<span class="badge ok">已配置</span>' : '<span class="badge bad">未配置</span>') + '</div></div>' +
      '<div class="muted small" style="margin-top:8px">acme.sh：' + (renewal && renewal.acme_installed ? '<span class="badge ok">已安装</span> ' : '<span class="badge">未安装</span> ') +
      '<span class="mono">' + esc((renewal && renewal.acme_path) || '') + '</span> · cron：<span class="mono">' + esc((renewal && renewal.cron_file) || '') + '</span> · 自动续期证书数：' + ((renewal && renewal.auto_certs) || 0) + '</div>' +
      (renewal && renewal.cron_content ? '<pre class="log" style="margin-top:8px">' + esc(renewal.cron_content) + '</pre>' : '') +
      '<div class="right" style="margin-top:8px"><button class="small" onclick="App.dnsRenewalInstall()">' + (renewal && renewal.cron_installed ? '重新写入续期任务' : '安装自动续期任务') + '</button></div></div>';
    const html =
      '<div class="card"><div class="between" style="margin-bottom:8px"><h3 style="margin:0">DNS 解析账号</h3><button class="primary small" onclick="App.dnsAccountNew()">添加 DNS 账号</button></div>' +
      '<table><thead><tr><th>名称</th><th>服务商</th><th>凭据</th><th>备注</th><th>操作</th></tr></thead><tbody>' + accRows + '</tbody></table>' +
      '<div class="muted small" style="margin-top:8px">添加各家 DNS 解析提供商账号后，可自动查询账号下的域名，并为域名申请「泛域名 + 主域名」合一的单张 SSL 证书（DNS-01 验证），证书自动续期。</div></div>' +
      '<div class="card"><h3>域名与证书申请</h3>' +
      '<div class="flex wrap" style="margin-bottom:8px"><select id="dns-acc" style="min-width:240px">' + (accOptions || '<option value="">请先添加 DNS 账号</option>') + '</select>' +
      '<button class="small" onclick="App.dnsQuery()">查询域名</button></div>' +
      '<div id="dns-domains"><div class="muted small">选择账号后点击「查询域名」，将列出该账号下的所有域名。</div></div>' +
      '<div class="flex wrap" style="margin-top:10px"><input id="dns-manual" placeholder="或手动填写域名，多个用空格/逗号分隔" style="min-width:260px">' +
      '<input id="dns-email" placeholder="acme 账号邮箱" value="' + esc((renewal && renewal.email) || '') + '" style="width:200px">' +
      '<label class="check small"><input type="checkbox" id="dns-apply" checked> 自动套用到匹配站点</label>' +
      '<label class="check small"><input type="checkbox" id="dns-staging"> 使用 Let\'s Encrypt 测试环境</label></div>' +
      '<div class="right" style="margin-top:10px"><button class="primary small" onclick="App.dnsIssue(\'selected\')">为所选域名申请证书</button> ' +
      '<button class="small" onclick="App.dnsIssue(\'all\')">为账号下全部域名申请证书</button> ' +
      '<button class="small" onclick="App.dnsIssue(\'manual\')">为手动填写的域名申请证书</button></div>' +
      '<div class="muted small" style="margin-top:6px">每张证书同时覆盖 <span class="mono">主域名</span> 与 <span class="mono">*.主域名</span>（泛域名），签发后落盘到面板证书目录并纳入自动续期。</div></div>' +
      '<div class="card"><h3>SSL 证书</h3><table><thead><tr><th>域名</th><th>覆盖</th><th>服务商</th><th>状态</th><th>到期</th><th>剩余</th><th>续期</th><th>操作</th></tr></thead><tbody>' + certRows + '</tbody></table></div>' +
      renewalHtml +
      '<div class="card"><h3>站点域名与证书</h3><table><thead><tr><th>域名</th><th>站点</th><th>SSL</th><th>证书到期</th><th>剩余</th><th>解析</th></tr></thead><tbody>' +
      ((list || []).map(d => '<tr><td><b>' + esc(d.domain) + '</b></td><td>' + (d.site ? '<a href="#/site/' + d.site_id + '">' + esc(d.site) + '</a>' : '-') + '</td><td>' + (d.ssl ? '<span class="badge ok">已启用</span>' : '-') + '</td><td class="small">' + esc(d.not_after || '-') + '</td><td>' + (d.days_left !== undefined ? '<span class="badge ' + (d.days_left < 15 ? 'bad' : 'ok') + '">' + d.days_left + ' 天</span>' : '-') + '</td><td><button class="small" data-d="' + esc(d.domain) + '" onclick="App.domainResolve(this)">检测</button></td></tr>').join('') || '<tr><td colspan="6" class="muted" style="text-align:center;padding:20px">暂无站点域名</td></tr>') + '</tbody></table><div id="dom-resolve" style="margin-top:10px"></div></div>' +
      '<div class="card"><div class="between" style="margin-bottom:8px"><h3 style="margin:0">/etc/hosts</h3><button class="primary small" onclick="App.hostsSave()">保存</button></div><textarea id="hosts-content" rows="14">' + esc(hosts.content || '') + '</textarea></div>';
    App.render('domains', '域名', html);
  },
  async dnsAccountNew() {
    try {
      S.dnsProviders = await api('GET', '/api/dns/providers');
      const opts = (S.dnsProviders || []).map(p => '<option value="' + esc(p.type) + '">' + esc(p.name) + '</option>').join('');
      openModal('<h3>添加 DNS 解析账号</h3>' +
        '<label class="small muted">服务商</label><select id="dns-new-type" onchange="App.dnsProviderFields()">' + opts + '</select>' +
        '<div id="dns-new-fields" style="margin-top:8px"></div>' +
        '<label class="small muted" style="margin-top:8px">备注</label><input id="dns-new-remark" placeholder="可选">' +
        '<div class="right" style="margin-top:12px"><button onclick="App.closeModal()">取消</button> <button onclick="App.dnsAccountTest()">测试连接</button> <button class="primary" onclick="App.dnsAccountSave()">保存</button></div>');
      App.dnsProviderFields();
    } catch (e) { toast(e.message, false); }
  },
  dnsProviderFields() {
    const type = $('#dns-new-type').value;
    const p = (S.dnsProviders || []).find(x => x.type === type);
    if (!p) return;
    const rows = (p.fields || []).map(f => {
      const input = f.key === 'env'
        ? '<textarea id="dns-f-' + esc(f.key) + '" rows="4" placeholder="' + esc(f.hint || '') + '"></textarea>'
        : '<input id="dns-f-' + esc(f.key) + '" type="' + (f.secret ? 'password' : 'text') + '" placeholder="' + esc(f.hint || '') + '" autocomplete="off">';
      return '<div style="margin-top:8px"><label class="small muted">' + esc(f.label) + (f.required ? ' *' : '') + '</label>' + input + '</div>';
    }).join('');
    $('#dns-new-fields').innerHTML = rows + (p.can_list ? '' : '<div class="muted small" style="margin-top:8px">该服务商不支持自动查询域名，保存后请手动填写域名申请证书。</div>');
  },
  dnsNewCreds() {
    const p = (S.dnsProviders || []).find(x => x.type === ($('#dns-new-type') ? $('#dns-new-type').value : ''));
    const cred = {};
    (p ? p.fields : []).forEach(f => { const el = $('#dns-f-' + f.key); if (el) cred[f.key] = el.value.trim(); });
    return cred;
  },
  async dnsAccountSave() {
    try {
      const type = $('#dns-new-type').value;
      const p = (S.dnsProviders || []).find(x => x.type === type);
      await api('POST', '/api/dns/accounts', { type, name: p ? p.name : type, credentials: App.dnsNewCreds(), remark: $('#dns-new-remark').value.trim() });
      toast('已添加 DNS 账号'); closeModal(); App.route();
    } catch (e) { toast(e.message, false); }
  },
  async dnsAccountTest(id) {
    try {
      const body = id ? { id } : { type: $('#dns-new-type').value, credentials: App.dnsNewCreds() };
      const d = await api('POST', '/api/dns/accounts/test', body);
      if (d.can_list) toast('连接成功，账号下共 ' + d.count + ' 个域名'); else toast(d.message || '连接成功');
    } catch (e) { toast(e.message, false); }
  },
  async dnsAccountDel(id) {
    if (!confirm('删除该 DNS 账号？已签发的证书不会被删除。')) return;
    try { await api('DELETE', '/api/dns/accounts/' + id); toast('已删除'); App.route(); } catch (e) { toast(e.message, false); }
  },
  async dnsQuery(id) {
    const accId = id || ($('#dns-acc') ? $('#dns-acc').value : '');
    if (!accId) return toast('请先添加并选择 DNS 账号', false);
    const box = $('#dns-domains');
    if (box) box.innerHTML = '<div class="muted small">正在查询域名…</div>';
    try {
      const d = await api('GET', '/api/dns/domains?account_id=' + encodeURIComponent(accId));
      const doms = d.domains || [];
      if (box) box.innerHTML = '<table><thead><tr><th style="width:30px"><input type="checkbox" onclick="App.dnsToggleAll(this)"></th><th>域名</th><th>状态</th><th>证书</th></tr></thead><tbody>' +
        (doms.map(x => '<tr><td><input type="checkbox" class="dns-dom" value="' + esc(x.domain) + '"></td><td><b>' + esc(x.domain) + '</b></td><td class="small">' + esc(x.status || '') + '</td><td>' +
          (x.cert_status === 'issued' ? '<span class="badge ok">已签发</span>' : x.cert_status ? '<span class="badge">' + esc(x.cert_status) + '</span>' : '<span class="muted small">未申请</span>') + '</td></tr>').join('') ||
          '<tr><td colspan="4" class="muted" style="text-align:center;padding:18px">该账号下没有域名</td></tr>') + '</tbody></table>';
    } catch (e) {
      if (box) box.innerHTML = '<div class="badge bad">查询失败</div> <span class="small">' + esc(e.message) + '</span>';
      toast(e.message, false);
    }
  },
  dnsToggleAll(el) { document.querySelectorAll('.dns-dom').forEach(c => { c.checked = el.checked; }); },
  async dnsIssue(mode) {
    const accId = $('#dns-acc') ? $('#dns-acc').value : '';
    if (!accId) return toast('请先添加并选择 DNS 账号', false);
    let domains = [];
    if (mode === 'selected') domains = Array.from(document.querySelectorAll('.dns-dom:checked')).map(c => c.value);
    else if (mode === 'all') domains = Array.from(document.querySelectorAll('.dns-dom')).map(c => c.value);
    else domains = ($('#dns-manual').value || '').split(/[\s,;]+/).filter(Boolean);
    if (!domains.length) return toast('没有可申请的域名，请先查询域名或手动填写', false);
    try {
      const d = await api('POST', '/api/dns/certs/issue', { account_id: accId, domains, email: ($('#dns-email').value || '').trim(), staging: $('#dns-staging').checked, apply_sites: $('#dns-apply').checked });
      toast('已创建后台任务，正在申请证书…');
      if (d.id) return App.watchTask(d.id);
      App.route();
    } catch (e) { toast(e.message, false); }
  },
  async dnsRenew(id) {
    try { const d = await api('POST', '/api/dns/certs/renew', { id, apply_sites: true }); toast('已创建续期任务'); if (d.id) App.watchTask(d.id); } catch (e) { toast(e.message, false); }
  },
  dnsApply(el) {
    const id = el.dataset.id, domain = el.dataset.d;
    const sites = S.dnsSites || [];
    const opts = sites.map(s => '<option value="' + s.id + '">' + esc(s.name) + '（' + esc((s.domains || []).join(', ')) + '）</option>').join('');
    if (!opts) return toast('没有可套用的站点', false);
    openModal('<h3>套用证书到站点</h3><div class="muted small">证书：' + esc(domain) + ' 与 *.' + esc(domain) + '</div>' +
      '<select id="dns-apply-site" style="margin-top:8px">' + opts + '</select>' +
      '<div class="right" style="margin-top:12px"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.dnsApplyGo(' + id + ')">套用</button></div>');
  },
  async dnsApplyGo(id) {
    try { await api('POST', '/api/dns/certs/apply', { id, site_id: $('#dns-apply-site').value }); toast('已套用证书'); closeModal(); App.route(); } catch (e) { toast(e.message, false); }
  },
  async dnsCertDel(id) {
    if (!confirm('删除该证书记录并移除证书文件？')) return;
    try { await api('DELETE', '/api/dns/certs/' + id); toast('已删除'); App.route(); } catch (e) { toast(e.message, false); }
  },
  async dnsRenewalInstall() {
    try { await api('POST', '/api/dns/renewal', {}); toast('自动续期任务已写入'); App.route(); } catch (e) { toast(e.message, false); }
  },
  async domainResolve(el) {
    try { const d = await api('POST', '/api/domains/resolve', { domain: el.dataset.d }); $('#dom-resolve').innerHTML = '<div class="card" style="background:#131820"><b>' + esc(d.domain) + '</b> → ' + esc((d.addresses || []).join(', ') || '无解析结果') + '<pre class="log" style="margin-top:6px">' + esc(d.raw || '') + '</pre></div>'; } catch (e) { toast(e.message, false); }
  },
  async hostsSave() { try { await api('POST', '/api/domains/hosts', { content: $('#hosts-content').value }); toast('/etc/hosts 已保存'); } catch (e) { toast(e.message, false); } },

  /* ================= TERMINAL ================= */
  pageTerminal() {
    const html = '<div class="term-wrap"><pre class="term-out" id="term-out" tabindex="0"></pre><div class="term-status" id="term-status">连接中...</div></div><textarea id="term-input" style="position:absolute;left:-9999px;opacity:0"></textarea>';
    App.render('terminal', '终端', html, () => App.termInit());
  },
  termInit() {
    const out = $('#term-out'), input = $('#term-input'), status = $('#term-status');
    const cols = 120, rows = 32;
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    let ws;
    try { ws = new WebSocket(proto + location.host + apiUrl('/ws/terminal') + '?cols=' + cols + '&rows=' + rows); } catch (e) { status.textContent = '无法连接：' + e.message; return; }
    let buf = '';
    let connected = false;
    const decoder = new TextDecoder('utf-8');
    function stripAnsi(s) { return s.replace(/\x1b\[[0-9;?]*[ -\/]*[@-~]/g, '').replace(/\x1b\][^\x07]*\x07/g, '').replace(/\x1b[()][0-9A-Za-z]/g, '').replace(/\x1b[=>]/g, ''); }
    function applyOut(text) {
      // minimal line discipline: handle \r, \b and clear-screen
      text = stripAnsi(text);
      for (let i = 0; i < text.length; i++) {
        const ch = text[i];
        if (ch === '\r') { if (text[i + 1] === '\n') continue; const nl = buf.lastIndexOf('\n'); buf = buf.slice(0, nl + 1); }
        else if (ch === '\b') buf = buf.slice(0, -1);
        else buf += ch;
      }
      if (buf.length > 200000) buf = buf.slice(-100000);
      out.textContent = buf;
      out.scrollTop = out.scrollHeight;
    }
    ws.onopen = () => { connected = true; status.textContent = '已连接 · 点击终端区域后即可输入 · Ctrl+C 复制(浏览器限制) 请使用终端内操作'; input.focus(); };
    ws.onmessage = ev => {
      try {
        const m = JSON.parse(ev.data);
        if (m.t === 'o') { const bin = atob(m.d); const arr = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i); applyOut(decoder.decode(arr, { stream: true })); }
        else if (m.t === 'e') { status.textContent = m.d; }
        else if (m.t === 'x') { status.textContent = '会话已结束'; connected = false; }
      } catch (e) { }
    };
    ws.onclose = () => { status.textContent = '连接已断开'; connected = false; };
    ws.onerror = () => { status.textContent = 'WebSocket 连接错误'; };
    function send(t, d) { if (ws.readyState === 1) ws.send(JSON.stringify({ t, d })); }
    out.addEventListener('click', () => input.focus());
    input.addEventListener('keydown', e => {
      if (!connected) return;
      let data = '';
      if (e.ctrlKey && e.key.length === 1) { const c = e.key.toLowerCase(); if (c === 'c') data = '\x03'; else if (c === 'd') data = '\x04'; else if (c === 'l') data = '\x0c'; else if (c === 'z') data = '\x1a'; else if (c === 'a') data = '\x01'; else if (c === 'e') data = '\x05'; else if (c === 'u') data = '\x15'; else if (c === 'k') data = '\x0b'; else if (c === 'w') data = '\x17'; else if (c === 'r') data = '\x12'; else return; }
      else if (e.key === 'Enter') data = '\r';
      else if (e.key === 'Backspace') data = '\x7f';
      else if (e.key === 'Tab') data = '\t';
      else if (e.key === 'Escape') data = '\x1b';
      else if (e.key === 'ArrowUp') data = '\x1b[A';
      else if (e.key === 'ArrowDown') data = '\x1b[B';
      else if (e.key === 'ArrowRight') data = '\x1b[C';
      else if (e.key === 'ArrowLeft') data = '\x1b[D';
      else if (e.key === 'Home') data = '\x1b[H';
      else if (e.key === 'End') data = '\x1b[F';
      else if (e.key === 'PageUp') data = '\x1b[5~';
      else if (e.key === 'PageDown') data = '\x1b[6~';
      else if (e.key === 'Delete') data = '\x1b[3~';
      else if (e.key.length === 1) data = e.key;
      if (data) { e.preventDefault(); send('i', data); input.value = ''; }
    });
    input.addEventListener('input', () => { if (connected && input.value) { send('i', input.value); input.value = ''; } });
  },

  /* ================= BACKUP ================= */
  async pageBackup() {
    const list = await api('GET', '/api/backup');
    const html = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">面板备份</h3><button class="primary small" onclick="App.backupCreate()">+ 立即备份</button></div>' +
      '<div class="muted small" style="margin-bottom:10px">备份内容为面板数据库（站点、任务、用户、设置等配置），恢复后面板进程会自动重启。</div>' +
      '<table><thead><tr><th>文件名</th><th class="right">大小</th><th>时间</th><th>操作</th></tr></thead><tbody>' +
      ((list || []).map(b => '<tr><td class="mono">' + esc(b.name) + '</td><td class="right">' + fmtSize(b.size) + '</td><td class="small muted">' + fmtTime(b.mtime > 1e12 ? b.mtime / 1000 : b.mtime) + '</td>' +
        '<td><div class="actions-inline"><a href="' + apiUrl('/api/backup/download?name=' + encodeURIComponent(b.name)) + '"><button class="small">下载</button></a><button class="small" data-n="' + esc(b.name) + '" onclick="App.backupRestore(this)">恢复</button><button class="small danger" data-n="' + esc(b.name) + '" onclick="App.backupDel(this)">删除</button></div></td></tr>').join('') || '<tr><td colspan="4" class="muted" style="text-align:center;padding:20px">暂无备份</td></tr>') + '</tbody></table></div>';
    App.render('backup', '备份', html);
  },
  async backupCreate() { try { const d = await api('POST', '/api/backup', {}); toast('已创建备份：' + d.name); App.route(); } catch (e) { toast(e.message, false); } },
  backupRestore(el) { openModal('<h3>恢复备份</h3><p>确定从 <b>' + esc(el.dataset.n) + '</b> 恢复吗？当前配置将被覆盖，面板会自动重启。</p><div class="right"><button onclick="App.closeModal()">取消</button> <button class="danger" onclick="App.backupRestoreDo(\'' + esc(el.dataset.n) + '\')">确认恢复</button></div>'); },
  async backupRestoreDo(name) { try { await api('POST', '/api/backup/restore', { name }); closeModal(); toast('恢复成功，面板正在重启…'); setTimeout(() => location.reload(), 3000); } catch (e) { toast(e.message, false); } },
  async backupDel(el) { if (!confirm('删除备份 ' + el.dataset.n + '？')) return; try { await api('POST', '/api/backup/delete', { name: el.dataset.n }); toast('已删除'); App.route(); } catch (e) { toast(e.message, false); } },

  /* ================= SETTINGS ================= */
  async pageSettings(tab) {
    const tabs = [['panel', '面板设置'], ['users', '账号管理'], ['mail', '邮件通知'], ['services', '系统服务'], ['password', '修改密码']];
    App.render('settings', '设置', '<div class="tabs">' + tabs.map(([k, v]) => '<a href="#/settings/' + k + '"><button class="' + (k === tab ? 'active' : '') + '">' + v + '</button></a>').join('') + '</div><div id="set-body" class="muted">加载中...</div>', () => App.setRender(tab));
  },
  async setRender(tab) {
    const el = $('#set-body');
    try {
      if (tab === 'panel') {
        const s = await api('GET', '/api/settings');
        S.settings = s; el.classList.remove('muted');
        el.innerHTML = '<div class="card"><h3>面板设置</h3>' +
          '<div class="form-row"><label>面板名称</label><input id="se-name" value="' + esc(s.panel_name || '') + '"></div>' +
          '<div class="form-row"><label>监听地址</label><input id="se-bind" value="' + esc(s.panel_bind || '0.0.0.0') + '"><span class="muted small">0.0.0.0 表示所有地址</span></div>' +
          '<div class="form-row"><label>面板端口</label><input id="se-port" type="number" value="' + esc(s.panel_port || 8888) + '"></div>' +
          '<div class="form-row"><label>会话超时(秒)</label><input id="se-timeout" type="number" value="' + esc(s.session_timeout || 86400) + '"></div>' +
          '<div class="form-row"><label>TLS 证书(PEM)</label><textarea id="se-cert" rows="4" placeholder="留空不使用 HTTPS，或粘贴 PEM 证书内容">' + esc(s.panel_tls_cert || '') + '</textarea></div>' +
          '<div class="form-row"><label>TLS 私钥(PEM)</label><textarea id="se-key" rows="4" placeholder="粘贴 PEM 私钥内容">' + esc(s.panel_tls_key || '') + '</textarea></div>' +
          '<div class="muted small" style="margin-bottom:10px">修改端口/监听地址后，面板会立即重新绑定（如果失败会自动重试）；使用 HTTPS 还需要在设置后重启面板进程。</div>' +
          '<div class="right"><button class="primary" onclick="App.setSavePanel()">保存设置</button></div></div>';
      } else if (tab === 'users') {
        const users = await api('GET', '/api/users'); el.classList.remove('muted');
        el.innerHTML = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">账号管理</h3><button class="primary small" onclick="App.userCreate()">+ 新建账号</button></div>' +
          '<table><thead><tr><th>ID</th><th>用户名</th><th>角色</th><th>创建时间</th><th>操作</th></tr></thead><tbody>' +
          (users || []).map(u => '<tr><td>' + u.id + '</td><td><b>' + esc(u.name) + '</b></td><td>' + (u.role === 'readonly' ? '<span class="badge">只读</span>' : '<span class="badge ok">管理员</span>') + '</td><td class="small muted">' + fmtTime(u.created) + '</td><td><button class="small" data-id="' + u.id + '" onclick="App.userReset(this)">重置密码</button> ' + (u.name !== S.user.name ? '<button class="small danger" data-id="' + u.id + '" onclick="App.userDel(this)">删除</button>' : '') + '</td></tr>').join('') + '</tbody></table></div>';
      } else if (tab === 'mail') {
        const m = await api('GET', '/api/mail'); el.classList.remove('muted');
        const mtls = (m.tls === 'starttls' || m.tls === 'none') ? m.tls : 'ssl';
        el.innerHTML = '<div class="card"><h3>SMTP 邮件通知</h3>' +
          '<div class="form-row"><label>SMTP 服务器</label><input id="ml-smtp" value="' + esc(m.smtp || '') + '" placeholder="smtp.example.com"></div>' +
          '<div class="form-row"><label>端口</label><input id="ml-port" value="' + esc(m.port || '465') + '"></div>' +
          '<div class="form-row"><label>加密方式</label><select id="ml-tls"><option value="ssl"' + (mtls === 'ssl' ? ' selected' : '') + '>SSL/TLS</option><option value="starttls"' + (mtls === 'starttls' ? ' selected' : '') + '>STARTTLS</option><option value="none"' + (mtls === 'none' ? ' selected' : '') + '>无</option></select></div>' +
          '<div class="form-row"><label>账号</label><input id="ml-user" value="' + esc(m.user || '') + '"></div>' +
          '<div class="form-row"><label>密码/授权码</label><input id="ml-pass" type="password" placeholder="' + (m.pass_set ? '已设置，留空不修改' : '未设置') + '"></div>' +
          '<div class="form-row"><label>收件人</label><input id="ml-to" value="' + esc(m.to || '') + '"></div>' +
          '<div class="between"><button class="small" onclick="App.mailTest()">发送测试邮件</button><button class="primary" onclick="App.mailSave()">保存</button></div></div>';
      } else if (tab === 'services') {
        const svcs = await api('GET', '/api/services'); el.classList.remove('muted');
        el.innerHTML = '<div class="card"><div class="between" style="margin-bottom:10px"><h3 style="margin:0">系统服务</h3><button class="small" onclick="App.setRender(\'services\')">刷新</button></div>' +
          '<table><thead><tr><th>服务</th><th>描述</th><th>状态</th><th>开机自启</th><th>操作</th></tr></thead><tbody>' +
          (svcs || []).map(s => '<tr><td class="mono">' + esc(s.unit) + '</td><td class="small muted">' + esc(s.description || '') + '</td><td>' + (s.active === 'active' ? '<span class="badge ok">运行中</span>' : '<span class="badge">' + esc(s.active || 'unknown') + '</span>') + '</td><td class="small">' + esc(s.enabled || '') + '</td>' +
            '<td><div class="actions-inline">' + ['start', 'stop', 'restart', 'reload'].map(a => '<button class="small" data-u="' + esc(s.unit) + '" data-a="' + a + '" onclick="App.svcAct(this)">' + a + '</button>').join('') +
            '<button class="small" data-u="' + esc(s.unit) + '" onclick="App.svcLogs(this)">日志</button></div></td></tr>').join('') + '</tbody></table></div>';
      } else if (tab === 'password') {
        el.classList.remove('muted');
        el.innerHTML = '<div class="card" style="max-width:520px"><h3>修改密码</h3><div class="form-row"><label>原密码</label><input id="pw-old" type="password"></div><div class="form-row"><label>新密码</label><input id="pw-new" type="password" placeholder="至少 6 位"></div><div class="form-row"><label>确认新密码</label><input id="pw-new2" type="password"></div><div class="right"><button class="primary" onclick="App.pwChange()">修改密码</button></div></div>';
      }
    } catch (e) { el.innerHTML = '<div class="card" style="color:#f07176">' + esc(e.message) + '</div>'; }
  },
  async setSavePanel() {
    const body = { panel_name: $('#se-name').value.trim(), panel_bind: $('#se-bind').value.trim(), panel_port: Number($('#se-port').value), session_timeout: Number($('#se-timeout').value || 86400), panel_tls_cert: $('#se-cert').value.trim(), panel_tls_key: $('#se-key').value.trim() };
    try { const d = await api('POST', '/api/settings', body); toast('设置已保存' + (d.rebind ? '，面板端口正在切换' : ''), true); S.panelName = body.panel_name; if (d.rebind) { setTimeout(() => { if (d.url && location.port !== String(body.panel_port)) { location.href = d.url.replace('<服务器IP>', location.hostname) + '/'; } }, 1200); } App.route(); } catch (e) { toast(e.message, false); }
  },
  userCreate() {
    openModal('<h3>新建账号</h3><div class="form-row"><label>用户名</label><input name="username"></div><div class="form-row"><label>密码</label><input name="password" type="password" placeholder="至少 6 位"></div><div class="form-row"><label>角色</label><select name="role"><option value="admin">管理员</option><option value="readonly">只读</option></select></div><div class="right"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.userCreateDo()">创建</button></div>');
  },
  async userCreateDo() { try { await api('POST', '/api/users', modalBody()); toast('已创建'); closeModal(); App.setRender('users'); } catch (e) { toast(e.message, false); } },
  userReset(el) { openModal('<h3>重置密码</h3><div class="form-row"><label>新密码</label><input id="ur-pw" type="password" placeholder="至少 6 位"></div><div class="right"><button onclick="App.closeModal()">取消</button> <button class="primary" onclick="App.userResetDo(' + el.dataset.id + ')">确定</button></div>'); },
  async userResetDo(id) { try { await api('POST', '/api/users/' + id + '/password', { password: $('#ur-pw').value }); toast('已重置'); closeModal(); } catch (e) { toast(e.message, false); } },
  async userDel(el) { if (!confirm('确定删除该账号？')) return; try { await api('DELETE', '/api/users/' + el.dataset.id); toast('已删除'); App.setRender('users'); } catch (e) { toast(e.message, false); } },
  async mailSave() { try { await api('POST', '/api/mail', { smtp: $('#ml-smtp').value.trim(), port: Number($('#ml-port').value || 465), tls: $('#ml-tls').value, user: $('#ml-user').value.trim(), pass: $('#ml-pass').value, to: $('#ml-to').value.trim() }); toast('已保存'); } catch (e) { toast(e.message, false); } },
  async mailTest() { try { await api('POST', '/api/mail/test', { to: $('#ml-to').value.trim() }); toast('测试邮件已发送'); } catch (e) { toast(e.message, false); } },
  async svcAct(el) { try { await api('POST', '/api/services/action', { unit: el.dataset.u, action: el.dataset.a }); toast('完成'); App.setRender('services'); } catch (e) { toast(e.message, false); } },
  async svcLogs(el) { try { const d = await api('GET', '/api/services/logs?unit=' + encodeURIComponent(el.dataset.u)); openModalWide('<h3>服务日志：' + esc(el.dataset.u) + '</h3><pre class="log">' + esc(d.output || '') + '</pre><div class="right" style="margin-top:10px"><button onclick="App.closeModal()">关闭</button></div>'); } catch (e) { toast(e.message, false); } },
  async pwChange() {
    const o = $('#pw-old').value, n = $('#pw-new').value, n2 = $('#pw-new2').value;
    if (n !== n2) return toast('两次输入的新密码不一致', false);
    try { await api('POST', '/api/auth/password', { old: o, new: n }); toast('密码已修改'); $('#pw-old').value = $('#pw-new').value = $('#pw-new2').value = ''; } catch (e) { toast(e.message, false); }
  },

  /* ================= WAF PAGE (linked from security) ================= */
  async pageWaf() {
    const d = await api('GET', '/api/waf');
    const logs = await api('GET', '/api/waf/logs?lines=100');
    const html = '<div class="card"><div class="between"><div><b>WAF 总开关</b> ' + (d.openresty ? '<span class="badge ok">OpenResty 可用</span>' : '<span class="badge warn">需安装 OpenResty</span>') + '</div><div class="flex"><label class="check"><input type="checkbox" id="waf-en"' + (d.enabled ? ' checked' : '') + '> 启用 WAF</label><label class="check"><input type="checkbox" id="waf-cc"' + (d.cc_enabled ? ' checked' : '') + '> CC 防护</label><span class="small">频率(次/分)</span><input id="waf-rate" type="number" value="' + esc(d.cc_rate) + '" style="width:80px"><button class="primary small" onclick="App.wafSave()">保存</button></div></div></div>' +
      '<div class="row"><div class="col card"><h3>防护规则</h3>' + (d.rules || []).map(r => '<label class="check" style="margin-bottom:6px"><input type="checkbox" data-rid="' + esc(r.id) + '"' + (r.enabled ? ' checked' : '') + '> ' + esc(r.name) + '</label>').join('') + '</div>' +
      '<div class="col card"><h3>自定义规则（正则）</h3><textarea id="waf-custom" rows="5">' + esc((d.custom || []).join('\n')) + '</textarea><div class="right" style="margin-top:6px"><button class="small" onclick="App.wafSaveRules()">保存规则</button></div></div></div>' +
      '<div class="card"><h3>IP 黑白名单</h3><div class="flex wrap" style="margin-bottom:8px"><select id="waf-ip-mode"><option value="block">黑名单(拦截)</option><option value="allow">白名单(放行)</option></select><input id="waf-ip" placeholder="IP 或 CIDR" style="width:180px"><input id="waf-ip-remark" placeholder="备注" style="width:180px"><button class="primary small" onclick="App.wafIpAdd()">添加</button></div>' +
      '<table><thead><tr><th>IP</th><th>模式</th><th>备注</th><th>操作</th></tr></thead><tbody>' + ((d.ips || []).map(i => '<tr><td class="mono">' + esc(i.ip) + '</td><td>' + (i.mode === 'allow' ? '<span class="badge ok">白名单</span>' : '<span class="badge bad">黑名单</span>') + '</td><td class="small">' + esc(i.remark || '') + '</td><td><button class="small danger" data-id="' + i.id + '" onclick="App.wafIpDel(this)">删除</button></td></tr>').join('') || '<tr><td colspan="4" class="muted">暂无</td></tr>') + '</tbody></table></div>' +
      '<div class="card"><div class="between" style="margin-bottom:8px"><h3 style="margin:0">攻击拦截日志</h3><button class="small" onclick="App.wafClearLogs()">清空日志</button></div><table><thead><tr><th>时间</th><th>IP</th><th>主机</th><th>URI</th><th>规则</th><th>UA</th></tr></thead><tbody>' + ((logs || []).map(l => '<tr><td class="small muted">' + esc(l.time) + '</td><td class="mono small">' + esc(l.ip) + '</td><td class="small">' + esc(l.host) + '</td><td class="mono small">' + esc(l.uri) + '</td><td><span class="badge bad">' + esc(l.rule) + '</span></td><td class="small muted">' + esc(String(l.ua || '').slice(0, 40)) + '</td></tr>').join('') || '<tr><td colspan="6" class="muted">暂无拦截记录</td></tr>') + '</tbody></table></div>';
    App.render('waf', 'WAF', html);
  },
  async wafSave() {
    const rules = {}; document.querySelectorAll('#view [data-rid]').forEach(c => rules[c.dataset.rid] = c.checked);
    try { await api('POST', '/api/waf/settings', { enabled: $('#waf-en').checked, cc_enabled: $('#waf-cc').checked, cc_rate: Number($('#waf-rate').value || 120), rules }); toast('已保存'); App.route(); } catch (e) { toast(e.message, false); }
  },
  async wafSaveRules() { try { await api('POST', '/api/waf/settings', { custom: $('#waf-custom').value.split('\n').map(x => x.trim()).filter(Boolean) }); toast('已保存'); } catch (e) { toast(e.message, false); } },
  async wafIpAdd() { try { await api('POST', '/api/waf/ips', { ip: $('#waf-ip').value.trim(), mode: $('#waf-ip-mode').value, remark: $('#waf-ip-remark').value.trim() }); toast('已添加'); App.route(); } catch (e) { toast(e.message, false); } },
  async wafIpDel(el) { try { await api('DELETE', '/api/waf/ips/' + el.dataset.id); toast('已删除'); App.route(); } catch (e) { toast(e.message, false); } },
  async wafClearLogs() { try { await api('POST', '/api/waf/logs/clear', {}); toast('已清空'); App.route(); } catch (e) { toast(e.message, false); } },
};

window.App = App;
window.addEventListener('hashchange', () => App.route());
window.addEventListener('DOMContentLoaded', () => App.route());
if (document.readyState !== 'loading') App.route();