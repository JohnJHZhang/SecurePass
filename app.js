/* =========================================================================
 * SecurePass  app.js   主程序逻辑  v2.0.0
 *   - 内置加密数据库 (localStorage 持久化)
 *   - 锁定 / 解锁 (PBKDF2 派生主密钥)
 *   - 密码库 CRUD + 密码强度检测 + 平台Logo + 同平台归并下拉
 *   - 随机密码生成器 / 用户名生成器
 *   - 许可证管理 / 快递收件人信息
 * ========================================================================= */
(function () {
  'use strict';
  const C = window.Crypto;
  const $ = id => document.getElementById(id);
  const APP_VERSION = 'v2.0.0';

  /* ---------------- 持久化键 ---------------- */
  const DB_KEY = 'securepass_db_v1';       // 密码条目(密文)
  const LIC_KEY = 'securepass_lic_v1';     // 许可证(密文)
  const EXP_KEY = 'securepass_exp_v1';     // 快递收件人(密文)
  const AUTH_KEY = 'securepass_auth_v1';   // 验证信息
  const CFG_KEY = 'securepass_cfg_v1';     // {defaultAlgo}

  /* ---------------- 运行时状态 ---------------- */
  let masterKey = null;
  let entries = [];     // 密码条目
  let licenses = [];    // 许可证
  let expresses = [];   // 快递收件人
  let cfg = { defaultAlgo: 'AES-256' };
  let editingId = null, editingLicId = null, editingExpId = null;
  let genType = 'random';
  let unStyle = 'nickname';
  let currentLogo = '';           // 编辑中的 logo dataURL
  let openGroups = {};            // 归并组展开状态 {platformLower:true}

  /* =========================================================================
   * 工具
   * ========================================================================= */
  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(t._t);
    t._t = setTimeout(() => t.classList.remove('show'), 1800);
  }
  async function copy(text) {
    if (!text) { toast('无内容可复制'); return; }
    try { await navigator.clipboard.writeText(text); toast('已复制到剪贴板'); }
    catch {
      const ta = document.createElement('textarea'); ta.value = text;
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
      toast('已复制到剪贴板');
    }
  }
  function esc(s) {
    return (s || '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  }
  function loadCfg() {
    try { cfg = Object.assign(cfg, JSON.parse(localStorage.getItem(CFG_KEY) || '{}')); } catch {}
    $('defaultAlgo').value = cfg.defaultAlgo;
  }
  function saveCfg() { localStorage.setItem(CFG_KEY, JSON.stringify(cfg)); }

  /* =========================================================================
   * 锁定 / 解锁
   * ========================================================================= */
  function isInitialized() { return !!localStorage.getItem(AUTH_KEY); }

  function setupLockUI() {
    const initialized = isInitialized();
    $('lockBoxTitle').textContent = initialized ? '请输入解锁密码' : '首次使用 · 设置解锁密码';
    $('lockInput2').style.display = initialized ? 'none' : 'block';
    $('lockBtn').textContent = initialized ? '解锁' : '创建密码库';
    $('lockHint').innerHTML = initialized
      ? '数据已通过主密码加密，仅保存在本机'
      : '此密码用于加密整个密码库，请务必牢记<br>忘记后数据将无法恢复';
    $('lockInput').value = '';
    $('lockInput2').value = '';
    $('lockErr').textContent = '';
    setTimeout(() => $('lockInput').focus(), 100);
  }

  async function handleUnlock() {
    const pwd = $('lockInput').value;
    const err = $('lockErr');
    err.textContent = '';
    if (!pwd) { err.textContent = '请输入密码'; return; }

    if (!isInitialized()) {
      const pwd2 = $('lockInput2').value;
      if (pwd.length < 4) { err.textContent = '密码至少 4 位'; return; }
      if (pwd !== pwd2) { err.textContent = '两次输入不一致'; return; }
      const { keyBytes, saltB64 } = await C.deriveKey(pwd);
      masterKey = keyBytes;
      const verifier = await C.encrypt('AES-256', 'SECUREPASS_OK', masterKey);
      localStorage.setItem(AUTH_KEY, JSON.stringify({ salt: saltB64, verifier }));
      entries = []; licenses = []; expresses = [];
      saveAll();
      enterApp();
    } else {
      const auth = JSON.parse(localStorage.getItem(AUTH_KEY));
      const { keyBytes } = await C.deriveKey(pwd, auth.salt);
      try {
        const check = await C.decrypt(auth.verifier, keyBytes);
        if (check !== 'SECUREPASS_OK') throw new Error();
        masterKey = keyBytes;
        loadAll();
        enterApp();
      } catch {
        err.textContent = '密码错误，请重试';
        $('lockInput').value = '';
        $('lockInput').focus();
      }
    }
  }

  function lockNow() {
    masterKey = null;
    entries = []; licenses = []; expresses = [];
    $('app').classList.remove('show');
    $('lockScreen').style.display = 'flex';
    setupLockUI();
  }

  function enterApp() {
    $('lockScreen').style.display = 'none';
    $('app').classList.add('show');
    loadCfg();
    renderVault();
    renderLicenses();
    renderExpresses();
  }

  /* =========================================================================
   * 内置数据库
   * ========================================================================= */
  function saveDB()  { localStorage.setItem(DB_KEY,  JSON.stringify(entries)); }
  function saveLic() { localStorage.setItem(LIC_KEY, JSON.stringify(licenses)); }
  function saveExp() { localStorage.setItem(EXP_KEY, JSON.stringify(expresses)); }
  function saveAll() { saveDB(); saveLic(); saveExp(); }
  function loadAll() {
    try { entries   = JSON.parse(localStorage.getItem(DB_KEY)  || '[]'); } catch { entries = []; }
    try { licenses  = JSON.parse(localStorage.getItem(LIC_KEY) || '[]'); } catch { licenses = []; }
    try { expresses = JSON.parse(localStorage.getItem(EXP_KEY) || '[]'); } catch { expresses = []; }
  }

  // 各类型敏感字段（logo 不加密，明文存 dataURL）
  const F_PWD = ['account', 'password', 'email', 'phone', 'note'];
  const F_LIC = ['apikey', 'token', 'code', 'expire', 'note'];
  const F_EXP = ['name', 'phone', 'region', 'address', 'tag', 'note'];

  async function encGeneric(raw, fields, algo, extra) {
    const e = { id: raw.id, platform: raw.platform || '', algo, updated: Date.now() };
    Object.assign(e, extra || {});
    for (const f of fields) e[f] = raw[f] ? await C.encrypt(algo, raw[f], masterKey) : '';
    return e;
  }
  async function decGeneric(e, fields, key) {
    const raw = { id: e.id, platform: e.platform || '', algo: e.algo, updated: e.updated, logo: e.logo || '' };
    for (const f of fields) raw[f] = e[f] ? await C.decrypt(e[f], key || masterKey) : '';
    return raw;
  }

  /* =========================================================================
   * 密码库渲染（同平台归并 + Logo + 下拉）
   * ========================================================================= */
  function platKey(p) { return (p || '').trim().toLowerCase(); }

  function logoHtml(raw, big) {
    const letter = (raw.platform || '?').trim().charAt(0).toUpperCase() || '?';
    if (raw.logo) return `<img src="${raw.logo}" alt="">`;
    return letter;
  }

  async function renderVault() {
    const list = $('vaultList');
    const kw = $('searchInput').value.trim().toLowerCase();
    const algoF = $('algoFilter').value;
    list.innerHTML = '';

    const decoded = [];
    for (const e of entries) decoded.push(await decGeneric(e, F_PWD));

    // 填充平台 datalist
    const platSet = [...new Set(decoded.map(r => r.platform).filter(Boolean))];
    $('platformList').innerHTML = platSet.map(p => `<option value="${esc(p)}">`).join('');

    let shown = decoded.filter(r => {
      if (algoF && r.algo !== algoF && !(algoF === 'SM4' && r.algo === 'SM1')) return false;
      if (!kw) return true;
      return [r.platform, r.account, r.email, r.phone, r.note]
        .some(v => (v || '').toLowerCase().includes(kw));
    });

    if (shown.length === 0) {
      list.innerHTML = `<div class="empty"><img src="assets/logo.svg"><p>${entries.length === 0 ? '还没有密码条目，点击右上角「新增条目」开始' : '没有匹配的结果'}</p></div>`;
      return;
    }

    // 按平台归并
    const groups = {};
    for (const r of shown) {
      const k = platKey(r.platform);
      (groups[k] = groups[k] || []).push(r);
    }
    // 组排序：按组内最新更新时间
    const groupArr = Object.keys(groups).map(k => {
      const items = groups[k].sort((a, b) => b.updated - a.updated);
      return { key: k, items, latest: items[0].updated };
    }).sort((a, b) => b.latest - a.latest);

    for (const g of groupArr) {
      if (g.items.length === 1) {
        list.appendChild(singleCard(g.items[0]));
      } else {
        list.appendChild(groupCard(g));
      }
    }
  }

  function metaOf(r) {
    const parts = [];
    if (r.account) parts.push(`账号 ${esc(r.account)}`);
    if (r.email) parts.push(`&#9993; ${esc(r.email)}`);
    if (r.phone) parts.push(`&#128241; ${esc(r.phone)}`);
    return parts.join('') || '<span style="color:#9aa5b1">无账号信息</span>';
  }
  function algoLabel(a) { return a === 'SM1' ? 'SM1→SM4' : a; }

  function singleCard(r) {
    const st = C.checkStrength(r.password || '');
    const card = document.createElement('div');
    card.className = 'vault-card';
    card.innerHTML = `
      <div class="vault-ico">${logoHtml(r)}</div>
      <div class="vault-main">
        <div class="t">${esc(r.platform)}<span class="algo-tag">${algoLabel(r.algo)}</span></div>
        <div class="m">${metaOf(r)}</div>
        <div class="strength-bar" style="max-width:180px"><i style="width:${st.percent}%;background:${st.color}"></i></div>
      </div>
      <div class="vault-actions">
        <button class="icon-btn" data-act="copy" title="复制密码">&#128203;</button>
        <button class="icon-btn" data-act="view" title="查看详情">&#128065;</button>
        <button class="icon-btn" data-act="edit" title="编辑">&#9998;</button>
        <button class="icon-btn danger" data-act="del" title="删除">&#128465;</button>
      </div>`;
    card.querySelector('[data-act=copy]').onclick = () => copy(r.password || '');
    card.querySelector('[data-act=view]').onclick = () => showPwdView(r);
    card.querySelector('[data-act=edit]').onclick = () => openEntry(r.id);
    card.querySelector('[data-act=del]').onclick = () => delEntry(r.id, r.platform);
    return card;
  }

  function groupCard(g) {
    const head = g.items[0];
    const card = document.createElement('div');
    card.className = 'vault-card grouped' + (openGroups[g.key] ? ' open' : '');
    const childrenHtml = g.items.map(r => {
      const st = C.checkStrength(r.password || '');
      return `<div class="group-child" data-id="${r.id}">
        <div class="vault-ico" style="width:32px;height:32px;flex:0 0 32px;font-size:14px;border-radius:9px">${logoHtml(r)}</div>
        <div class="cc-main">
          <div class="cc-t">${esc(r.account || r.email || '（无账号）')} <span class="algo-tag">${algoLabel(r.algo)}</span></div>
          <div class="cc-m">${r.email ? '&#9993; ' + esc(r.email) : ''} ${r.phone ? '&#128241; ' + esc(r.phone) : ''}</div>
        </div>
        <div class="vault-actions">
          <button class="icon-btn" data-cact="copy" title="复制密码">&#128203;</button>
          <button class="icon-btn" data-cact="view" title="查看详情">&#128065;</button>
          <button class="icon-btn" data-cact="edit" title="编辑">&#9998;</button>
          <button class="icon-btn danger" data-cact="del" title="删除">&#128465;</button>
        </div>
      </div>`;
    }).join('');
    card.innerHTML = `
      <div class="vault-ico">${logoHtml(head)}</div>
      <div class="vault-main">
        <div class="t">${esc(head.platform)}<span class="group-badge">${g.items.length} 个账号</span></div>
        <div class="m">点击右侧展开查看该平台全部账号</div>
      </div>
      <div class="group-toggle"><span>展开</span><span class="chev">&#9662;</span></div>
      <div class="group-children">${childrenHtml}</div>`;

    const toggle = () => {
      card.classList.toggle('open');
      openGroups[g.key] = card.classList.contains('open');
      card.querySelector('.group-toggle span').textContent = openGroups[g.key] ? '收起' : '展开';
    };
    card.querySelector('.group-toggle').onclick = toggle;
    card.querySelector('.vault-main').onclick = toggle;

    card.querySelectorAll('.group-child').forEach(ch => {
      const id = ch.getAttribute('data-id');
      const r = g.items.find(x => x.id === id);
      ch.querySelector('[data-cact=copy]').onclick = e => { e.stopPropagation(); copy(r.password || ''); };
      ch.querySelector('[data-cact=view]').onclick = e => { e.stopPropagation(); showPwdView(r); };
      ch.querySelector('[data-cact=edit]').onclick = e => { e.stopPropagation(); openEntry(r.id); };
      ch.querySelector('[data-cact=del]').onclick = e => { e.stopPropagation(); delEntry(r.id, r.platform); };
    });
    return card;
  }

  /* ---------------- 密码详情 ---------------- */
  function showPwdView(r) {
    const st = C.checkStrength(r.password || '');
    const rows = [
      ['平台 / 网站', r.platform],
      ['账号', r.account],
      ['密码', r.password],
      ['邮箱', r.email],
      ['手机号码', r.phone],
      ['备注', r.note],
      ['加密算法', r.algo === 'SM1' ? 'SM1（回退 SM4）' : r.algo],
    ];
    $('viewTitle').textContent = r.platform;
    renderViewRows(rows, { pwdKey: '密码', strength: st, pwdVal: r.password });
    $('viewModal').classList.add('show');
  }

  function renderViewRows(rows, extra) {
    extra = extra || {};
    $('viewBody').innerHTML = rows.map(([k, v]) => {
      const show = (v || v === 0) ? v : '—';
      const isPwd = extra.pwdKey && k === extra.pwdKey;
      return `<div class="field">
        <label>${k}</label>
        <div class="pwd-row">
          <input type="text" value="${esc(String(show))}" readonly style="background:var(--blue-softer)">
          ${v ? `<button class="ghost-btn" data-copy="${esc(String(v))}">&#128203;</button>` : ''}
        </div>
        ${isPwd && extra.pwdVal ? `<div class="strength-bar"><i style="width:${extra.strength.percent}%;background:${extra.strength.color}"></i></div><div style="font-size:12px;color:var(--text-sub);margin-top:5px">强度：<b style="color:${extra.strength.color}">${extra.strength.level}</b></div>` : ''}
      </div>`;
    }).join('');
    $('viewBody').querySelectorAll('[data-copy]').forEach(b => b.onclick = () => copy(b.getAttribute('data-copy')));
  }

  /* ---------------- 新增 / 编辑 密码条目 ---------------- */
  function setLogoPreview(dataUrl, letter) {
    currentLogo = dataUrl || '';
    const img = $('f_logoImg'), lt = $('f_logoLetter');
    if (dataUrl) { img.src = dataUrl; img.style.display = 'block'; lt.style.display = 'none'; }
    else { img.style.display = 'none'; lt.style.display = 'block'; lt.textContent = (letter || '?'); }
  }

  function openEntry(id) {
    editingId = id || null;
    $('entryModalTitle').textContent = id ? '编辑条目' : '新增条目';
    if (id) {
      const e = entries.find(x => x.id === id);
      decGeneric(e, F_PWD).then(r => {
        $('f_platform').value = r.platform || '';
        $('f_account').value = r.account || '';
        $('f_password').value = r.password || '';
        $('f_email').value = r.email || '';
        $('f_phone').value = r.phone || '';
        $('f_note').value = r.note || '';
        $('f_algo').value = r.algo || cfg.defaultAlgo;
        setLogoPreview(r.logo, (r.platform || '?').charAt(0).toUpperCase());
        updateFieldStrength();
      });
    } else {
      ['f_platform','f_account','f_password','f_email','f_phone','f_note'].forEach(k => $(k).value = '');
      $('f_algo').value = cfg.defaultAlgo;
      setLogoPreview('', '?');
      updateFieldStrength();
    }
    $('entryModal').classList.add('show');
    setTimeout(() => $('f_platform').focus(), 100);
  }

  async function saveEntry() {
    const platform = $('f_platform').value.trim();
    if (!platform) { toast('请填写平台 / 网站'); $('f_platform').focus(); return; }
    const raw = {
      id: editingId || ('e_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7)),
      platform,
      account: $('f_account').value.trim(),
      password: $('f_password').value,
      email: $('f_email').value.trim(),
      phone: $('f_phone').value.trim(),
      note: $('f_note').value.trim(),
    };
    const algo = $('f_algo').value;
    const enc = await encGeneric(raw, F_PWD, algo, { logo: currentLogo || '' });
    enc.strength = C.checkStrength(raw.password || '');
    if (editingId) entries[entries.findIndex(x => x.id === editingId)] = enc;
    else entries.push(enc);
    saveDB();
    $('entryModal').classList.remove('show');
    renderVault();
    toast(editingId ? '已保存修改' : '已新增条目');
  }

  function delEntry(id, name) {
    if (!confirm(`确定删除「${name}」？此操作不可恢复。`)) return;
    entries = entries.filter(x => x.id !== id);
    saveDB(); renderVault(); toast('已删除');
  }
  function updateFieldStrength() {
    const st = C.checkStrength($('f_password').value);
    $('f_bar').style.width = st.percent + '%';
    $('f_bar').style.background = st.color;
    $('f_level').textContent = st.level;
    $('f_level').style.color = st.color;
  }

  /* =========================================================================
   * 许可证管理
   * ========================================================================= */
  async function renderLicenses() {
    const list = $('licList');
    const kw = $('licSearch').value.trim().toLowerCase();
    list.innerHTML = '';
    const decoded = [];
    for (const e of licenses) decoded.push(await decGeneric(e, F_LIC));
    let shown = decoded.filter(r => {
      if (!kw) return true;
      return [r.platform, r.apikey, r.token, r.code, r.note].some(v => (v || '').toLowerCase().includes(kw));
    }).sort((a, b) => b.updated - a.updated);

    if (shown.length === 0) {
      list.innerHTML = `<div class="empty"><img src="assets/logo.svg"><p>${licenses.length === 0 ? '还没有许可证，点击右上角「新增许可证」添加' : '没有匹配的结果'}</p></div>`;
      return;
    }
    for (const r of shown) {
      const letter = (r.platform || '?').charAt(0).toUpperCase();
      const mask = s => s ? (s.length > 10 ? s.slice(0, 4) + '••••••' + s.slice(-3) : '••••••') : '—';
      const card = document.createElement('div');
      card.className = 'vault-card';
      card.innerHTML = `
        <div class="vault-ico">${letter}</div>
        <div class="vault-main">
          <div class="t">${esc(r.platform)}<span class="algo-tag">${algoLabel(r.algo)}</span>${r.expire ? `<span class="lic-tag">到期 ${esc(r.expire)}</span>` : ''}</div>
          <div class="m2">
            ${r.apikey ? `API密钥：${esc(mask(r.apikey))}　` : ''}
            ${r.token ? `令牌：${esc(mask(r.token))}　` : ''}
            ${r.code ? `激活码：${esc(mask(r.code))}` : ''}
            ${(!r.apikey && !r.token && !r.code) ? '<span style="color:#9aa5b1">无密钥信息</span>' : ''}
          </div>
        </div>
        <div class="vault-actions">
          <button class="icon-btn" data-act="view" title="查看详情">&#128065;</button>
          <button class="icon-btn" data-act="edit" title="编辑">&#9998;</button>
          <button class="icon-btn danger" data-act="del" title="删除">&#128465;</button>
        </div>`;
      card.querySelector('[data-act=view]').onclick = () => showLicView(r);
      card.querySelector('[data-act=edit]').onclick = () => openLic(r.id);
      card.querySelector('[data-act=del]').onclick = () => { if (confirm(`确定删除许可证「${r.platform}」？`)) { licenses = licenses.filter(x => x.id !== r.id); saveLic(); renderLicenses(); toast('已删除'); } };
      list.appendChild(card);
    }
  }
  function showLicView(r) {
    $('viewTitle').textContent = r.platform + ' · 许可证';
    renderViewRows([
      ['平台 / 网站名称', r.platform],
      ['API 密钥', r.apikey],
      ['令牌 Token', r.token],
      ['激活码', r.code],
      ['到期日期', r.expire],
      ['备注', r.note],
      ['加密算法', algoLabel(r.algo)],
    ]);
    $('viewModal').classList.add('show');
  }
  function openLic(id) {
    editingLicId = id || null;
    $('licModalTitle').textContent = id ? '编辑许可证' : '新增许可证';
    if (id) {
      decGeneric(licenses.find(x => x.id === id), F_LIC).then(r => {
        $('l_platform').value = r.platform || '';
        $('l_apikey').value = r.apikey || '';
        $('l_token').value = r.token || '';
        $('l_code').value = r.code || '';
        $('l_expire').value = r.expire || '';
        $('l_note').value = r.note || '';
        $('l_algo').value = r.algo || cfg.defaultAlgo;
      });
    } else {
      ['l_platform','l_apikey','l_token','l_code','l_expire','l_note'].forEach(k => $(k).value = '');
      $('l_algo').value = cfg.defaultAlgo;
    }
    $('licModal').classList.add('show');
    setTimeout(() => $('l_platform').focus(), 100);
  }
  async function saveLic2() {
    const platform = $('l_platform').value.trim();
    if (!platform) { toast('请填写平台 / 网站名称'); $('l_platform').focus(); return; }
    const raw = {
      id: editingLicId || ('l_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7)),
      platform,
      apikey: $('l_apikey').value.trim(),
      token: $('l_token').value.trim(),
      code: $('l_code').value.trim(),
      expire: $('l_expire').value.trim(),
      note: $('l_note').value.trim(),
    };
    const enc = await encGeneric(raw, F_LIC, $('l_algo').value);
    if (editingLicId) licenses[licenses.findIndex(x => x.id === editingLicId)] = enc;
    else licenses.push(enc);
    saveLic();
    $('licModal').classList.remove('show');
    renderLicenses();
    toast(editingLicId ? '已保存修改' : '已新增许可证');
  }

  /* =========================================================================
   * 快递收件人
   * ========================================================================= */
  function expFullText(r) {
    const parts = [];
    if (r.name) parts.push('收件人：' + r.name);
    if (r.phone) parts.push('联系电话：' + r.phone);
    const addr = [r.region, r.address].filter(Boolean).join(' ');
    if (addr) parts.push('收货地址：' + addr);
    if (r.note) parts.push('备注：' + r.note);
    return parts.join('\n');
  }
  async function renderExpresses() {
    const list = $('expList');
    const kw = $('expSearch').value.trim().toLowerCase();
    list.innerHTML = '';
    const decoded = [];
    for (const e of expresses) decoded.push(await decGeneric(e, F_EXP));
    let shown = decoded.filter(r => {
      if (!kw) return true;
      return [r.name, r.phone, r.region, r.address, r.tag, r.note].some(v => (v || '').toLowerCase().includes(kw));
    }).sort((a, b) => b.updated - a.updated);

    if (shown.length === 0) {
      list.innerHTML = `<div class="empty"><img src="assets/logo.svg"><p>${expresses.length === 0 ? '还没有收件人，点击右上角「新增收件人」添加' : '没有匹配的结果'}</p></div>`;
      return;
    }
    for (const r of shown) {
      const addr = [r.region, r.address].filter(Boolean).join(' ');
      const card = document.createElement('div');
      card.className = 'vault-card';
      card.innerHTML = `
        <div class="vault-ico">&#128100;</div>
        <div class="vault-main">
          <div class="t">${esc(r.name)} <span style="color:var(--text-sub);font-weight:500;font-size:13px">${esc(r.phone)}</span>${r.tag ? `<span class="lic-tag">${esc(r.tag)}</span>` : ''}</div>
          <div class="m2">${esc(addr) || '<span style="color:#9aa5b1">无地址</span>'}</div>
        </div>
        <div class="vault-actions">
          <button class="copy-all-btn" data-act="copyall">&#128203; 复制整条</button>
          <button class="icon-btn" data-act="edit" title="编辑">&#9998;</button>
          <button class="icon-btn danger" data-act="del" title="删除">&#128465;</button>
        </div>`;
      card.querySelector('[data-act=copyall]').onclick = () => copy(expFullText(r));
      card.querySelector('[data-act=edit]').onclick = () => openExp(r.id);
      card.querySelector('[data-act=del]').onclick = () => { if (confirm(`确定删除收件人「${r.name}」？`)) { expresses = expresses.filter(x => x.id !== r.id); saveExp(); renderExpresses(); toast('已删除'); } };
      list.appendChild(card);
    }
  }
  function openExp(id) {
    editingExpId = id || null;
    $('expModalTitle').textContent = id ? '编辑收件人' : '新增收件人';
    if (id) {
      decGeneric(expresses.find(x => x.id === id), F_EXP).then(r => {
        $('x_name').value = r.name || '';
        $('x_phone').value = r.phone || '';
        $('x_region').value = r.region || '';
        $('x_address').value = r.address || '';
        $('x_tag').value = r.tag || '';
        $('x_note').value = r.note || '';
        $('x_algo').value = r.algo || cfg.defaultAlgo;
      });
    } else {
      ['x_name','x_phone','x_region','x_address','x_tag','x_note'].forEach(k => $(k).value = '');
      $('x_algo').value = cfg.defaultAlgo;
    }
    $('expModal').classList.add('show');
    setTimeout(() => $('x_name').focus(), 100);
  }
  async function saveExp2() {
    const name = $('x_name').value.trim();
    const phone = $('x_phone').value.trim();
    const address = $('x_address').value.trim();
    if (!name) { toast('请填写收件人'); $('x_name').focus(); return; }
    if (!phone) { toast('请填写联系方式'); $('x_phone').focus(); return; }
    if (!address) { toast('请填写详细地址'); $('x_address').focus(); return; }
    const raw = {
      id: editingExpId || ('x_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7)),
      name, phone, address,
      region: $('x_region').value.trim(),
      tag: $('x_tag').value.trim(),
      note: $('x_note').value.trim(),
    };
    const enc = await encGeneric(raw, F_EXP, $('x_algo').value);
    if (editingExpId) expresses[expresses.findIndex(x => x.id === editingExpId)] = enc;
    else expresses.push(enc);
    saveExp();
    $('expModal').classList.remove('show');
    renderExpresses();
    toast(editingExpId ? '已保存修改' : '已新增收件人');
  }

  /* =========================================================================
   * 密码生成器
   * ========================================================================= */
  function genOpts() {
    return {
      length: parseInt($('lenRange').value, 10),
      upper: $('optUpper').checked, lower: $('optLower').checked,
      digits: $('optDigits').checked, symbols: $('optSymbols').checked,
    };
  }
  function doGenerate() {
    const pwd = C.generatePassword(genType, genOpts());
    $('genPwd').textContent = pwd;
    const st = C.checkStrength(pwd);
    $('genBar').style.width = st.percent + '%';
    $('genBar').style.background = st.color;
    $('genLevel').textContent = st.level;
    $('genLevel').style.color = st.color;
    $('genLen').textContent = `长度 ${pwd.length}`;
  }
  function setGenType(type) {
    genType = type;
    document.querySelectorAll('[data-type]').forEach(t => t.classList.toggle('active', t.dataset.type === type));
    const isPin = type === 'pin';
    ['upper','lower','symbols'].forEach(k => {
      const row = document.querySelector(`[data-opt=${k}]`);
      row.style.opacity = isPin ? .4 : 1;
      row.style.pointerEvents = isPin ? 'none' : 'auto';
    });
    if (isPin) { $('lenRange').min = 4; $('lenRange').max = 12; if ($('lenRange').value > 12) $('lenRange').value = 6; }
    else { $('lenRange').min = 4; $('lenRange').max = 40; }
    $('lenVal').textContent = $('lenRange').value;
    doGenerate();
  }

  /* =========================================================================
   * 用户名生成器
   * ========================================================================= */
  const UN_HINT = {
    nickname: '昵称型如 happyTiger88',
    professional: '正式型如 clever.eagle',
    gamer: '游戏型如 xXNinjaRaven42Xx',
    random: '随机型如 k7Rq2mXp9A',
  };
  function doGenUsername() {
    const len = parseInt($('unLenRange').value, 10);
    const un = C.genUsername(unStyle, { length: len });
    $('unOut').textContent = un;
    $('unLen').textContent = `长度 ${un.length}`;
  }
  function setUnStyle(style) {
    unStyle = style;
    document.querySelectorAll('[data-un]').forEach(t => t.classList.toggle('active', t.dataset.un === style));
    $('unHint').textContent = UN_HINT[style] || '';
    const row = document.querySelector('[data-un-opt=length]');
    row.style.opacity = style === 'random' ? 1 : .4;
    row.style.pointerEvents = style === 'random' ? 'auto' : 'none';
    doGenUsername();
  }

  /* =========================================================================
   * 导入 / 导出 / 清空 / 改密
   * ========================================================================= */
  function exportBackup() {
    const data = {
      auth: JSON.parse(localStorage.getItem(AUTH_KEY)),
      db: entries, lic: licenses, exp: expresses, cfg,
      exportedAt: new Date().toISOString(), app: 'SecurePass', version: APP_VERSION
    };
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `SecurePass备份_${new Date().toISOString().slice(0,10)}.json`;
    a.click();
    toast('已导出加密备份（内容仍为密文）');
  }
  function importBackup(file) {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const data = JSON.parse(reader.result);
        if (!data.auth || !data.db) throw new Error();
        if (!confirm('导入将覆盖当前所有数据，且需使用备份时的解锁密码。确定继续？')) return;
        localStorage.setItem(AUTH_KEY, JSON.stringify(data.auth));
        localStorage.setItem(DB_KEY, JSON.stringify(data.db));
        localStorage.setItem(LIC_KEY, JSON.stringify(data.lic || []));
        localStorage.setItem(EXP_KEY, JSON.stringify(data.exp || []));
        if (data.cfg) localStorage.setItem(CFG_KEY, JSON.stringify(data.cfg));
        toast('导入成功，请用备份时的密码重新解锁');
        setTimeout(lockNow, 800);
      } catch { toast('备份文件无效'); }
    };
    reader.readAsText(file);
  }
  function clearAll() {
    if (!confirm('⚠️ 将永久删除所有数据与解锁密码设置，无法恢复！确定清空？')) return;
    if (!confirm('请再次确认：所有数据将被彻底清除。')) return;
    [DB_KEY, LIC_KEY, EXP_KEY, AUTH_KEY, CFG_KEY].forEach(k => localStorage.removeItem(k));
    toast('已清空全部数据');
    setTimeout(() => location.reload(), 700);
  }
  async function changeLockPassword() {
    const oldP = prompt('请输入当前解锁密码：');
    if (oldP === null) return;
    const auth = JSON.parse(localStorage.getItem(AUTH_KEY));
    const { keyBytes: oldKey } = await C.deriveKey(oldP, auth.salt);
    try {
      const chk = await C.decrypt(auth.verifier, oldKey);
      if (chk !== 'SECUREPASS_OK') throw new Error();
    } catch { toast('当前密码错误'); return; }
    const newP = prompt('请输入新的解锁密码（至少 4 位）：');
    if (newP === null) return;
    if (newP.length < 4) { toast('新密码太短'); return; }
    if (newP !== prompt('请再次输入新密码确认：')) { toast('两次输入不一致'); return; }

    // 重新加密三类数据
    const decP = []; for (const e of entries)   decP.push({ src: await decGeneric(e, F_PWD, oldKey), logo: e.logo || '' });
    const decL = []; for (const e of licenses)  decL.push(await decGeneric(e, F_LIC, oldKey));
    const decX = []; for (const e of expresses) decX.push(await decGeneric(e, F_EXP, oldKey));
    const { keyBytes: newKey, saltB64 } = await C.deriveKey(newP);
    masterKey = newKey;
    entries = []; for (const d of decP) { const en = await encGeneric(d.src, F_PWD, d.src.algo, { logo: d.logo }); en.strength = C.checkStrength(d.src.password || ''); entries.push(en); }
    licenses = []; for (const d of decL) licenses.push(await encGeneric(d, F_LIC, d.algo));
    expresses = []; for (const d of decX) expresses.push(await encGeneric(d, F_EXP, d.algo));
    const verifier = await C.encrypt('AES-256', 'SECUREPASS_OK', masterKey);
    localStorage.setItem(AUTH_KEY, JSON.stringify({ salt: saltB64, verifier }));
    saveAll();
    toast('解锁密码已更新');
  }

  /* =========================================================================
   * 事件绑定
   * ========================================================================= */
  function bind() {
    $('sideVer').textContent = APP_VERSION;
    $('aboutVer').textContent = APP_VERSION;

    // 锁屏
    $('lockBtn').onclick = handleUnlock;
    $('lockInput').addEventListener('keydown', e => { if (e.key === 'Enter') { if ($('lockInput2').style.display !== 'none') $('lockInput2').focus(); else handleUnlock(); } });
    $('lockInput2').addEventListener('keydown', e => { if (e.key === 'Enter') handleUnlock(); });
    $('lockNowBtn').onclick = lockNow;

    // 导航
    document.querySelectorAll('.nav-item').forEach(nav => {
      nav.onclick = () => {
        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        nav.classList.add('active');
        const page = nav.dataset.page;
        document.querySelectorAll('.page').forEach(p => p.classList.remove('show'));
        $('page-' + page).classList.add('show');
        if (page === 'generator') doGenerate();
        if (page === 'username') doGenUsername();
      };
    });

    // 密码库
    $('addBtn').onclick = () => openEntry(null);
    $('searchInput').oninput = renderVault;
    $('algoFilter').onchange = renderVault;

    // 密码条目弹窗 + Logo
    $('entryCancel').onclick = () => $('entryModal').classList.remove('show');
    $('entrySave').onclick = saveEntry;
    $('f_password').oninput = updateFieldStrength;
    $('f_platform').oninput = () => { if (!currentLogo) setLogoPreview('', ($('f_platform').value.trim().charAt(0) || '?').toUpperCase()); };
    $('f_genBtn').onclick = () => { $('f_password').value = C.generatePassword('random', { length: 16, upper: 1, lower: 1, digits: 1, symbols: 1 }); updateFieldStrength(); };
    $('f_logoPreview').onclick = () => $('f_logoFile').click();
    $('f_logoUpload').onclick = () => $('f_logoFile').click();
    $('f_logoClear').onclick = () => setLogoPreview('', ($('f_platform').value.trim().charAt(0) || '?').toUpperCase());
    $('f_logoFile').onchange = e => {
      const file = e.target.files[0]; if (!file) return;
      if (file.size > 512 * 1024) { toast('图片请小于 512KB'); return; }
      const reader = new FileReader();
      reader.onload = () => resizeImage(reader.result, 128, dataUrl => setLogoPreview(dataUrl));
      reader.readAsDataURL(file);
      e.target.value = '';
    };

    // 许可证
    $('addLicBtn').onclick = () => openLic(null);
    $('licSearch').oninput = renderLicenses;
    $('licCancel').onclick = () => $('licModal').classList.remove('show');
    $('licSave').onclick = saveLic2;
    document.querySelectorAll('[data-copyfield]').forEach(b => b.onclick = () => copy($(b.getAttribute('data-copyfield')).value));

    // 快递
    $('addExpBtn').onclick = () => openExp(null);
    $('expSearch').oninput = renderExpresses;
    $('expCancel').onclick = () => $('expModal').classList.remove('show');
    $('expSave').onclick = saveExp2;

    // 查看弹窗
    $('viewClose').onclick = () => $('viewModal').classList.remove('show');
    document.querySelectorAll('.modal-mask').forEach(m => m.onclick = e => { if (e.target === m) m.classList.remove('show'); });

    // 密码生成器
    document.querySelectorAll('[data-type]').forEach(t => t.onclick = () => setGenType(t.dataset.type));
    $('lenRange').oninput = () => { $('lenVal').textContent = $('lenRange').value; doGenerate(); };
    ['optUpper','optLower','optDigits','optSymbols'].forEach(k => $(k).onchange = doGenerate);
    $('copyGenBtn').onclick = () => copy($('genPwd').textContent);
    $('refreshGenBtn').onclick = doGenerate;

    // 用户名生成器
    document.querySelectorAll('[data-un]').forEach(t => t.onclick = () => setUnStyle(t.dataset.un));
    $('unLenRange').oninput = () => { $('unLenVal').textContent = $('unLenRange').value; doGenUsername(); };
    $('copyUnBtn').onclick = () => copy($('unOut').textContent);
    $('refreshUnBtn').onclick = doGenUsername;

    // 设置
    $('defaultAlgo').onchange = () => { cfg.defaultAlgo = $('defaultAlgo').value; saveCfg(); toast('默认算法已更新'); };
    $('changeLockBtn').onclick = changeLockPassword;
    $('exportBtn').onclick = exportBackup;
    $('importBtn').onclick = () => $('importFile').click();
    $('importFile').onchange = e => { if (e.target.files[0]) importBackup(e.target.files[0]); };
    $('clearBtn').onclick = clearAll;

    document.addEventListener('keydown', e => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'l' && $('app').classList.contains('show')) {
        e.preventDefault(); lockNow();
      }
    });
  }

  // 图片缩放压缩为正方形
  function resizeImage(dataUrl, size, cb) {
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = size; canvas.height = size;
      const ctx = canvas.getContext('2d');
      const side = Math.min(img.width, img.height);
      const sx = (img.width - side) / 2, sy = (img.height - side) / 2;
      ctx.drawImage(img, sx, sy, side, side, 0, 0, size, size);
      cb(canvas.toDataURL('image/png'));
    };
    img.onerror = () => cb('');
    img.src = dataUrl;
  }

  /* 启动 */
  window.addEventListener('DOMContentLoaded', () => {
    bind();
    setupLockUI();
  });
})();
