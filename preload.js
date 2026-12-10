'use strict';

const { contextBridge, ipcRenderer } = require('electron');

// 渲染进程安全桥接：只暴露必要能力，不开放 nodeIntegration
contextBridge.exposeInMainWorld('spAPI', {
  // 拉取平台 favicon，返回 dataURL；失败返回空串
  fetchFavicon: (domain) => ipcRenderer.invoke('favicon:fetch', domain),
  // 用系统默认浏览器打开外链
  openExternal: (url) => ipcRenderer.invoke('shell:openExternal', url),
  // 当前平台
  platform: () => ipcRenderer.invoke('app:platform')
});
