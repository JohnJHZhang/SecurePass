'use strict';

const { app, BrowserWindow, Menu, shell, dialog, ipcMain } = require('electron');
const https = require('https');
const path = require('path');

const IS_MAC = process.platform === 'darwin';
const IS_WIN = process.platform === 'win32';

let mainWindow = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 980,
    height: 680,
    minWidth: 820,
    minHeight: 560,
    show: false,
    backgroundColor: '#f3f7fd',
    // macOS 保留原生交通灯 + 内嵌标题栏；Windows 用系统默认标题栏
    titleBarStyle: IS_MAC ? 'hiddenInset' : 'default',
    // 交通灯固定在左上，渲染层为它预留空间，避免压住 logo/品牌文字
    ...(IS_MAC ? { trafficLightPosition: { x: 16, y: 16 } } : {}),
    icon: IS_WIN
      ? path.join(__dirname, 'assets', 'icon.ico')
      : path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      spellcheck: false
    }
  });

  mainWindow.loadFile(path.join(__dirname, 'index.html'));
  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => { mainWindow = null; });

  // 外部链接用系统浏览器打开
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });
}

/* ================= IPC ================= */

// 用系统默认浏览器打开外链（作者主页等）
ipcMain.handle('shell:openExternal', async (_e, url) => {
  try {
    if (/^https?:\/\//i.test(url || '')) await shell.openExternal(url);
    return true;
  } catch { return false; }
});

ipcMain.handle('app:platform', () => process.platform);

// 自动拉取平台图标：优先 duckduckgo favicon 服务，失败回退站点 /favicon.ico
// 只按域名请求公开图标，不上传任何用户数据
function fetchBinary(url, redirects = 0) {
  return new Promise((resolve, reject) => {
    if (redirects > 3) return reject(new Error('too many redirects'));
    const req = https.get(url, {
      headers: { 'User-Agent': 'Mozilla/5.0 (SecurePass Desktop)', 'Accept': 'image/*,*/*' },
      timeout: 6000
    }, res => {
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        const next = new URL(res.headers.location, url).toString();
        return fetchBinary(next, redirects + 1).then(resolve, reject);
      }
      if (res.statusCode !== 200) { res.resume(); return reject(new Error('HTTP ' + res.statusCode)); }
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ buffer: Buffer.concat(chunks), type: res.headers['content-type'] || '' }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

ipcMain.handle('favicon:fetch', async (_e, domain) => {
  const d = String(domain || '').trim().toLowerCase();
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(d)) return '';
  const candidates = [
    `https://icons.duckduckgo.com/ip3/${d}.ico`,
    `https://${d}/favicon.ico`
  ];
  for (const url of candidates) {
    try {
      const { buffer, type } = await fetchBinary(url);
      if (!buffer.length || buffer.length > 2 * 1024 * 1024) continue;
      // 简单过滤 HTML 错误页
      const head = buffer.slice(0, 16).toString('utf8').toLowerCase();
      if (head.includes('<html') || head.includes('<!doctype')) continue;
      let mime = type.split(';')[0].trim();
      if (!mime.startsWith('image/')) mime = 'image/png';
      return `data:${mime};base64,${buffer.toString('base64')}`;
    } catch { /* 试下一个来源 */ }
  }
  return '';
});

function showAbout() {
  dialog.showMessageBox(mainWindow, {
    type: 'info',
    title: '关于 SecurePass',
    message: `SecurePass ${app.getVersion()}`,
    detail: [
      '本地加密账号密码管家',
      '支持 AES-256 / SM4 / DES',
      '',
      '作者：©JohnJHZhang',
      'GitHub：github.com/JohnJHZhang',
      '网站：johnjhzhang.com',
      `运行平台：${process.platform} ${process.arch}`,
      '',
      '账号数据仅保存在本机，不上传服务器。'
    ].join('\n'),
    buttons: ['好']
  });
}

// 跨平台菜单：macOS 用 appMenu，Windows 用「文件」菜单承载关于/退出
function buildMenu() {
  const appMenu = IS_MAC
    ? [{
        role: 'appMenu',
        label: 'SecurePass',
        submenu: [
          { label: '关于 SecurePass', click: showAbout },
          { type: 'separator' },
          { role: 'services', label: '服务' },
          { type: 'separator' },
          { role: 'hide', label: '隐藏 SecurePass' },
          { role: 'hideOthers', label: '隐藏其他' },
          { role: 'unhide', label: '显示全部' },
          { type: 'separator' },
          { role: 'quit', label: '退出 SecurePass' }
        ]
      }]
    : [{
        label: '文件',
        submenu: [
          { label: '关于 SecurePass', click: showAbout },
          { type: 'separator' },
          { role: 'quit', label: '退出' }
        ]
      }];

  const template = [
    ...appMenu,
    { label: '编辑', submenu: [
      { role: 'undo', label: '撤销' },
      { role: 'redo', label: '重做' },
      { type: 'separator' },
      { role: 'cut', label: '剪切' },
      { role: 'copy', label: '复制' },
      { role: 'paste', label: '粘贴' },
      { role: 'selectAll', label: '全选' }
    ]},
    { label: '视图', submenu: [
      { role: 'reload', label: '重新加载' },
      { role: 'toggleDevTools', label: '开发者工具' },
      { type: 'separator' },
      { role: 'resetZoom', label: '实际大小' },
      { role: 'zoomIn', label: '放大' },
      { role: 'zoomOut', label: '缩小' },
      { type: 'separator' },
      { role: 'togglefullscreen', label: '全屏' }
    ]}
  ];

  if (IS_MAC) template.push({ role: 'windowMenu', label: '窗口' });

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// 单实例：避免多开导致本地密码库并发写入
if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });

  app.whenReady().then(() => {
    buildMenu();
    createWindow();
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on('window-all-closed', () => {
    if (!IS_MAC) app.quit();
  });
}
