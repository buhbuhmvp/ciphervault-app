const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('vaultAPI', {
  pickFiles: () => ipcRenderer.invoke('pick-files'),
  pickFolder: () => ipcRenderer.invoke('pick-folder'),
  pickSave: (def) => ipcRenderer.invoke('pick-save', def),
  pickDir: () => ipcRenderer.invoke('pick-dir'),
  readFile: (p) => ipcRenderer.invoke('read-file', p),
  writeFile: (p, d) => ipcRenderer.invoke('write-file', p, d),
  tree: (d) => ipcRenderer.invoke('tree', d),
  shredDelete: (p, passes) => ipcRenderer.invoke('shred-delete', p, passes),
  unlink: (p) => ipcRenderer.invoke('unlink', p),
  mkdirp: (d) => ipcRenderer.invoke('mkdirp', d),
  exists: (p) => ipcRenderer.invoke('exists', p),
  tmp: () => ipcRenderer.invoke('tmp'),
  isDesktop: true
});
