const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('desktopApp', {
  appName: 'OpenClaw Desktop',
  onGatewayDefaults(callback) {
    const listener = (_event, payload) => callback(payload);
    ipcRenderer.on('openclaw:gateway-defaults', listener);
    return () => {
      ipcRenderer.removeListener('openclaw:gateway-defaults', listener);
    };
  }
});
