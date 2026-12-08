'use strict';

const { app, BrowserWindow, Menu, shell, dialog } = require('electron');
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
    icon: IS_WIN
      ? path.join(__dirname, 'assets', 'icon.ico')
      : path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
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

function showAbout() {
  dialog.showMessageBox(mainWindow, {
    type: 'info',
    title: '关于 SecurePass',
    message: `SecurePass ${app.getVersion()}`,
    detail: [
      '本地加密账号密码管家',
      '支持 AES-256 / SM4 / DES',
      '',
      '作者：©️JohnJHZhang',
      `运行平台：${process.platform} ${process.arch}`,
      '',
      '所有数据仅保存在本机，不联网、不上传。'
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
