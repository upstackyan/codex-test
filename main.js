const fs = require('fs');
const os = require('os');
const path = require('path');
const { app, BrowserWindow, session } = require('electron');

function readOpenClawGatewayDefaults() {
  try {
    const configPath = path.join(os.homedir(), '.openclaw', 'openclaw.json');
    const raw = fs.readFileSync(configPath, 'utf8');
    const parsed = JSON.parse(raw);
    const port = parsed?.gateway?.port || 18789;
    const bind = parsed?.gateway?.bind;
    const host = bind === 'loopback' ? '127.0.0.1' : '127.0.0.1';

    return {
      gatewayUrl: `ws://${host}:${port}`,
      authMode: parsed?.gateway?.auth?.mode || '',
      token: parsed?.gateway?.auth?.token || ''
    };
  } catch (error) {
    return {
      gatewayUrl: 'ws://127.0.0.1:18789',
      authMode: '',
      token: ''
    };
  }
}

function installGatewayOriginRewrite() {
  session.defaultSession.webRequest.onBeforeSendHeaders(
    {
      urls: ['<all_urls>']
    },
    (details, callback) => {
      try {
        const requestUrl = new URL(details.url);
        const isGatewayPort = requestUrl.port === '18789';
        const isLocalGateway =
          requestUrl.hostname === '127.0.0.1' || requestUrl.hostname === 'localhost';

        if (isGatewayPort && isLocalGateway) {
          details.requestHeaders.Origin = `http://${requestUrl.hostname}:18789`;
        }
      } catch (error) {
        // Ignore malformed URLs and continue with the original headers.
      }

      callback({ requestHeaders: details.requestHeaders });
    }
  );
}

function createWindow() {
  const mainWindow = new BrowserWindow({
    width: 1320,
    height: 860,
    minWidth: 1100,
    minHeight: 720,
    backgroundColor: '#f4efe7',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  mainWindow.webContents.once('did-finish-load', () => {
    mainWindow.webContents.send(
      'openclaw:gateway-defaults',
      readOpenClawGatewayDefaults()
    );
  });

  mainWindow.loadFile(path.join(__dirname, 'index.html'));
}

app.whenReady().then(() => {
  installGatewayOriginRewrite();
  createWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
