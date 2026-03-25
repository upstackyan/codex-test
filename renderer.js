const connectForm = document.getElementById('connectForm');
const connectionStatus = document.getElementById('connectionStatus');
const statusDot = document.getElementById('statusDot');
const disconnectButton = document.getElementById('disconnectButton');
const connectButton = document.getElementById('connectButton');
const gatewayUrlInput = document.getElementById('gatewayUrl');
const gatewayTokenInput = document.getElementById('gatewayToken');
const sessionKeyInput = document.getElementById('sessionKey');
const sessionKeyLabel = document.getElementById('sessionKeyLabel');
const messagesPanel = document.getElementById('messagesPanel');
const chatForm = document.getElementById('chatForm');
const chatInput = document.getElementById('chatInput');
const sendButton = document.getElementById('sendButton');
const abortButton = document.getElementById('abortButton');
const refreshHistoryButton = document.getElementById('refreshHistoryButton');
const newChatButton = document.getElementById('newChatButton');
const injectNoteButton = document.getElementById('injectNoteButton');
const chatHint = document.getElementById('chatHint');
const logPanel = document.getElementById('logPanel');
const toggleLogButton = document.getElementById('toggleLogButton');
const logContainer = document.getElementById('logContainer');

let socket = null;
let handshakeResolved = false;
let deviceIdentityPromise = null;
let chatMessages = [];
let activeAssistantMessageId = null;
let activeChatSendRequestId = null;
let logVisible = false;

function setStatus(status, text) {
  connectionStatus.textContent = text;
  statusDot.className = 'status-dot';
  statusDot.classList.add(`status-${status}`);
}

function appendLog(kind, payload) {
  const entry = document.createElement('article');
  entry.className = 'log-entry';

  const header = document.createElement('div');
  header.className = 'log-entry-header';
  header.innerHTML = `<span>${kind}</span><span>${new Date().toLocaleTimeString('zh-CN')}</span>`;

  const content = document.createElement('pre');
  content.textContent =
    typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);

  entry.append(header, content);
  logPanel.appendChild(entry);
  logPanel.scrollTop = logPanel.scrollHeight;
}

function makeRequestId(prefix) {
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
}

function bytesToBase64Url(bytes) {
  let binary = '';

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(value) {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/').padEnd(
    Math.ceil(value.length / 4) * 4,
    '='
  );
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);

  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }

  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function textToHtml(text) {
  return String(text || '')
    .split('\n')
    .filter((line, index, arr) => line || index !== arr.length - 1)
    .map((line) => `<p>${escapeHtml(line || ' ')}</p>`)
    .join('');
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

async function createDeviceIdentity() {
  const keyPair = await crypto.subtle.generateKey(
    'Ed25519',
    true,
    ['sign', 'verify']
  );

  const exportedPublicKey = new Uint8Array(
    await crypto.subtle.exportKey('raw', keyPair.publicKey)
  );
  const exportedPrivateKey = new Uint8Array(
    await crypto.subtle.exportKey('pkcs8', keyPair.privateKey)
  );
  const fingerprintBytes = new Uint8Array(
    await crypto.subtle.digest('SHA-256', exportedPublicKey)
  );
  const identity = {
    algorithm: 'Ed25519',
    id: bytesToHex(fingerprintBytes),
    publicKey: bytesToBase64Url(exportedPublicKey),
    privateKeyPkcs8: bytesToBase64Url(exportedPrivateKey)
  };

  localStorage.setItem('openclaw.deviceIdentity', JSON.stringify(identity));
  return identity;
}

async function isValidStoredDeviceIdentity(parsed) {
  if (
    !parsed ||
    parsed.algorithm !== 'Ed25519' ||
    !parsed.id ||
    !parsed.publicKey ||
    !parsed.privateKeyPkcs8
  ) {
    return false;
  }

  try {
    const publicKeyBytes = base64UrlToBytes(parsed.publicKey);

    if (publicKeyBytes.length !== 32) {
      return false;
    }

    const fingerprintBytes = new Uint8Array(
      await crypto.subtle.digest('SHA-256', publicKeyBytes)
    );

    return bytesToHex(fingerprintBytes) === parsed.id;
  } catch (error) {
    return false;
  }
}

async function getDeviceIdentity() {
  if (deviceIdentityPromise) {
    return deviceIdentityPromise;
  }

  deviceIdentityPromise = (async () => {
    const saved = localStorage.getItem('openclaw.deviceIdentity');

    if (!saved) {
      return createDeviceIdentity();
    }

    try {
      const parsed = JSON.parse(saved);

      if (await isValidStoredDeviceIdentity(parsed)) {
        return parsed;
      }

      appendSystemMessage('检测到旧版设备身份格式，已自动重新生成。');
    } catch (error) {
      appendSystemMessage(`设备身份缓存损坏，将重新生成：${error.message}`);
    }

    return createDeviceIdentity();
  })();

  return deviceIdentityPromise;
}

async function signChallengeNonce(identity, nonce) {
  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    base64UrlToBytes(identity.privateKeyPkcs8),
    'Ed25519',
    false,
    ['sign']
  );
  const signature = await crypto.subtle.sign('Ed25519', privateKey, new TextEncoder().encode(nonce));

  return bytesToBase64Url(new Uint8Array(signature));
}

function normalizeDeviceMetadataForAuth(value) {
  return String(value || '').trim().toLowerCase();
}

function buildDeviceAuthPayloadV3(params) {
  const scopes = params.scopes.join(',');
  const token = params.token ?? '';
  const platform = normalizeDeviceMetadataForAuth(params.platform);
  const deviceFamily = normalizeDeviceMetadataForAuth(params.deviceFamily);

  return [
    'v3',
    params.deviceId,
    params.clientId,
    params.clientMode,
    params.role,
    scopes,
    String(params.signedAtMs),
    token,
    params.nonce,
    platform,
    deviceFamily
  ].join('|');
}

async function buildConnectFrame({ token, password, nonce }) {
  const identity = await getDeviceIdentity();
  const auth = {};
  const clientId = 'openclaw-control-ui';
  const clientMode = 'webchat';
  const role = 'operator';
  const scopes = ['operator.read', 'operator.write'];
  const clientPlatform = navigator.platform || 'web';
  const clientDeviceFamily = 'desktop';

  if (token) {
    auth.token = token;
  }

  if (password) {
    auth.password = password;
  }

  const signedAtMs = Date.now();
  const signaturePayload = buildDeviceAuthPayloadV3({
    deviceId: identity.id,
    clientId,
    clientMode,
    role,
    scopes,
    signedAtMs,
    token: auth.token || null,
    nonce: nonce || 'local-nonce',
    platform: clientPlatform,
    deviceFamily: clientDeviceFamily
  });
  const signature = await signChallengeNonce(identity, signaturePayload);

  return {
    type: 'req',
    id: makeRequestId('connect'),
    method: 'connect',
    params: {
      minProtocol: 3,
      maxProtocol: 3,
      client: {
        id: clientId,
        version: '2026.3.13',
        platform: clientPlatform,
        deviceFamily: clientDeviceFamily,
        mode: clientMode,
        instanceId: getClientInstanceId()
      },
      role,
      scopes,
      caps: ['agent-events', 'tool-events'],
      commands: [],
      permissions: {},
      auth,
      locale: 'zh-CN',
      userAgent: `${window.desktopApp?.appName ?? 'Electron App'}/1.0.0`,
      device: {
        id: identity.id,
        publicKey: identity.publicKey,
        signature,
        nonce: nonce || 'local-nonce',
        signedAt: signedAtMs
      }
    }
  };
}

function getSessionKey() {
  return sessionKeyInput.value.trim() || 'agent:main:desktop-main';
}

function clearStoredDeviceAuth() {
  localStorage.removeItem('openclaw.deviceAuth');
  localStorage.removeItem('openclaw.lastDeviceToken');
}

function getClientInstanceId() {
  const storageKey = 'openclaw.clientInstanceId';
  const saved = localStorage.getItem(storageKey);

  if (saved) {
    return saved;
  }

  const created = `electron-webchat-${Date.now()}-${Math.random()
    .toString(16)
    .slice(2, 8)}`;
  localStorage.setItem(storageKey, created);
  return created;
}

function updateSessionLabel() {
  sessionKeyLabel.textContent = getSessionKey();
}

function resetConnectionState() {
  handshakeResolved = false;
  activeChatSendRequestId = null;
  activeAssistantMessageId = null;
  connectButton.disabled = false;
  sendButton.disabled = false;
  abortButton.disabled = true;
}

function resetMessages() {
  chatMessages = [];
  renderMessages();
}

function appendSystemMessage(text) {
  chatMessages.push({
    id: makeRequestId('system'),
    role: 'system',
    text,
    meta: `系统 · ${new Date().toLocaleTimeString('zh-CN')}`
  });
  renderMessages();
}

function upsertMessage(message) {
  const index = chatMessages.findIndex((entry) => entry.id === message.id);

  if (index === -1) {
    chatMessages.push(message);
  } else {
    chatMessages[index] = { ...chatMessages[index], ...message };
  }

  renderMessages();
}

function setAssistantStreamingPlaceholder() {
  const messageId = makeRequestId('assistant');
  activeAssistantMessageId = messageId;

  upsertMessage({
    id: messageId,
    role: 'assistant',
    text: '',
    streaming: true,
    meta: `助手 · ${new Date().toLocaleTimeString('zh-CN')}`
  });

  return messageId;
}

function ensureAssistantMessage() {
  return activeAssistantMessageId || setAssistantStreamingPlaceholder();
}

function appendAssistantDelta(delta) {
  const messageId = ensureAssistantMessage();
  const current = chatMessages.find((entry) => entry.id === messageId) || {
    id: messageId,
    role: 'assistant',
    text: '',
    meta: `助手 · ${new Date().toLocaleTimeString('zh-CN')}`
  };

  upsertMessage({
    ...current,
    text: `${current.text || ''}${delta || ''}`,
    streaming: true
  });
}

function completeAssistantMessage() {
  if (!activeAssistantMessageId) {
    return;
  }

  const current = chatMessages.find((entry) => entry.id === activeAssistantMessageId);

  if (current) {
    upsertMessage({
      ...current,
      streaming: false
    });
  }

  activeAssistantMessageId = null;
  activeChatSendRequestId = null;
  sendButton.disabled = false;
  abortButton.disabled = true;
}

function renderMessages() {
  if (!chatMessages.length) {
    messagesPanel.innerHTML = `
      <div class="empty-state">
        <strong>还没有消息</strong>
        <p>连接 OpenClaw 后发送第一条消息，这里会显示完整会话流。</p>
      </div>
    `;
    return;
  }

  const list = document.createElement('div');
  list.className = 'messages-list';

  for (const message of chatMessages) {
    const article = document.createElement('article');
    article.className = `message ${message.role}`;

    const bubble = document.createElement('div');
    bubble.className = 'message-bubble';

    const body = document.createElement('div');
    body.className = 'message-body';

    if (message.streaming && !message.text) {
      body.innerHTML = `
        <div class="typing-indicator">
          <span></span><span></span><span></span>
        </div>
      `;
    } else {
      body.innerHTML = textToHtml(message.text);
    }

    bubble.appendChild(body);

    const meta = document.createElement('div');
    meta.className = 'message-meta';
    meta.textContent = message.meta || '';

    article.append(bubble, meta);
    list.appendChild(article);
  }

  messagesPanel.innerHTML = '';
  messagesPanel.appendChild(list);
  messagesPanel.scrollTop = messagesPanel.scrollHeight;
}

function normalizeHistoryPayload(payload) {
  if (Array.isArray(payload)) {
    return payload;
  }

  if (Array.isArray(payload?.messages)) {
    return payload.messages;
  }

  if (Array.isArray(payload?.items)) {
    return payload.items;
  }

  if (Array.isArray(payload?.entries)) {
    return payload.entries;
  }

  return [];
}

function normalizeHistoryMessage(entry, index) {
  const role =
    entry.role ||
    entry.senderRole ||
    entry.authorRole ||
    (entry.direction === 'outbound' ? 'assistant' : 'user') ||
    'system';

  const text =
    entry.text ||
    entry.message ||
    entry.content ||
    entry.body ||
    entry.delta ||
    entry.summary ||
    '';

  const ts = entry.createdAt || entry.ts || entry.timestamp || Date.now();
  const label =
    role === 'assistant' ? '助手' : role === 'user' ? '你' : role === 'system' ? '系统' : role;

  return {
    id: entry.id || entry.messageId || `history-${index}`,
    role: role === 'tool' ? 'system' : role,
    text,
    meta: `${label} · ${new Date(ts).toLocaleTimeString('zh-CN')}`
  };
}

function sendFrame(frame) {
  appendLog('send', frame);
  socket.send(JSON.stringify(frame));
}

function callRpc(method, params) {
  return new Promise((resolve, reject) => {
    if (!socket || socket.readyState !== WebSocket.OPEN || !handshakeResolved) {
      reject(new Error('WebSocket 尚未准备好'));
      return;
    }

    const requestId = makeRequestId(method.replace(/\W+/g, '-'));
    const frame = {
      type: 'req',
      id: requestId,
      method,
      params
    };

    const onMessage = (event) => {
      let parsed;

      try {
        parsed = JSON.parse(event.data);
      } catch (error) {
        return;
      }

      if (parsed.type === 'res' && parsed.id === requestId) {
        socket.removeEventListener('message', onMessage);

        if (parsed.ok) {
          resolve(parsed.payload);
        } else {
          reject(
            new Error(
              parsed.error?.message ||
                parsed.error?.code ||
                JSON.stringify(parsed.error || parsed.payload || parsed)
            )
          );
        }
      }
    };

    socket.addEventListener('message', onMessage);
    sendFrame(frame);
  });
}

async function fetchHistory() {
  if (!handshakeResolved) {
    return;
  }

  const sessionKey = getSessionKey();
  const candidates = [
    { sessionKey, limit: 100 },
    { sessionKey },
    { key: sessionKey, limit: 100 },
    { key: sessionKey }
  ];

  for (const params of candidates) {
    try {
      const payload = await callRpc('chat.history', params);
      const normalized = normalizeHistoryPayload(payload).map(normalizeHistoryMessage);

      if (normalized.length) {
        chatMessages = normalized;
        renderMessages();
        chatHint.textContent = `已从 OpenClaw 读取 ${normalized.length} 条历史消息。`;
      } else {
        resetMessages();
        appendSystemMessage('当前会话暂无历史消息，可以直接开始新的对话。');
      }

      appendLog('system', `chat.history 成功，参数：${JSON.stringify(params)}`);
      return;
    } catch (error) {
      appendLog(
        'system',
        `chat.history 尝试失败，参数：${JSON.stringify(params)}，原因：${error.message}`
      );
    }
  }

  appendSystemMessage('未能读取历史消息，界面会继续显示当前连接期间的聊天内容。');
}

function extractEventPayload(frame) {
  if (frame.event === 'chat' || frame.event === 'agent') {
    return frame.payload || {};
  }

  return null;
}

function handleStreamEvent(eventPayload) {
  const stream = eventPayload.stream;
  const data = eventPayload.data || eventPayload.payload || {};

  if (stream === 'assistant') {
    if (typeof data.delta === 'string') {
      appendAssistantDelta(data.delta);
    }

    if (typeof data.text === 'string' && !data.delta) {
      upsertMessage({
        id: ensureAssistantMessage(),
        role: 'assistant',
        text: data.text,
        streaming: data.done !== true,
        meta: `助手 · ${new Date().toLocaleTimeString('zh-CN')}`
      });
    }

    if (data.done === true || data.phase === 'end') {
      completeAssistantMessage();
    }

    return true;
  }

  if (stream === 'tool') {
    const phase = data.phase || 'update';
    const name = data.name || 'tool';
    appendSystemMessage(`工具 ${name}：${phase}`);
    return true;
  }

  return false;
}

function handleChatEvent(frame) {
  const payload = extractEventPayload(frame);

  if (!payload) {
    return;
  }

  if (handleStreamEvent(payload)) {
    return;
  }

  const kind = payload.kind || payload.type || payload.event;
  const messageText =
    payload.text ||
    payload.message ||
    payload.content ||
    payload.body ||
    payload.summary ||
    payload.data?.text ||
    payload.data?.message;

  if (kind === 'message' || kind === 'user' || kind === 'assistant') {
    const role =
      payload.role ||
      payload.senderRole ||
      (kind === 'assistant' ? 'assistant' : kind === 'user' ? 'user' : 'system');

    upsertMessage({
      id: payload.id || payload.messageId || makeRequestId('event'),
      role: role === 'tool' ? 'system' : role,
      text: messageText || '',
      meta: `${role === 'assistant' ? '助手' : role === 'user' ? '你' : '系统'} · ${new Date().toLocaleTimeString('zh-CN')}`
    });
    return;
  }

  if (kind === 'lifecycle' && payload.data?.phase === 'end') {
    completeAssistantMessage();
    return;
  }

  if (kind === 'typing') {
    ensureAssistantMessage();
    return;
  }

  if (messageText) {
    appendSystemMessage(messageText);
  }
}

async function sendChatMessage(text) {
  const params = {
    sessionKey: getSessionKey(),
    message: text,
    idempotencyKey: makeRequestId('chat')
  };

  activeChatSendRequestId = makeRequestId('chat-send');

  try {
    sendButton.disabled = true;
    abortButton.disabled = false;

    await callRpc('chat.send', params);
    appendLog('system', `chat.send 已提交到会话 ${params.sessionKey}`);
  } catch (error) {
    sendButton.disabled = false;
    abortButton.disabled = true;
    activeAssistantMessageId = null;
    activeChatSendRequestId = null;
    appendSystemMessage(`发送失败：${error.message}`);
  }
}

async function abortActiveRun() {
  if (!handshakeResolved) {
    return;
  }

  const sessionKey = getSessionKey();
  const candidates = [{ sessionKey }, { key: sessionKey }];

  for (const params of candidates) {
    try {
      await callRpc('chat.abort', params);
      appendSystemMessage('已请求停止当前生成。');
      completeAssistantMessage();
      return;
    } catch (error) {
      appendLog(
        'system',
        `chat.abort 尝试失败，参数：${JSON.stringify(params)}，原因：${error.message}`
      );
    }
  }

  appendSystemMessage('当前版本未成功响应停止请求，但不会影响继续发起下一轮对话。');
  completeAssistantMessage();
}

async function injectAssistantNote() {
  const note = window.prompt('输入要插入到当前会话的助手备注：');

  if (!note) {
    return;
  }

  const sessionKey = getSessionKey();
  const candidates = [
    {
      sessionKey,
      message: note,
      role: 'assistant',
      idempotencyKey: makeRequestId('inject')
    },
    {
      sessionKey,
      text: note,
      idempotencyKey: makeRequestId('inject')
    }
  ];

  for (const params of candidates) {
    try {
      await callRpc('chat.inject', params);
      appendSystemMessage('已插入一条助手备注。');
      await fetchHistory();
      return;
    } catch (error) {
      appendLog(
        'system',
        `chat.inject 尝试失败，参数：${JSON.stringify(params)}，原因：${error.message}`
      );
    }
  }

  appendSystemMessage('未能插入助手备注，可能是当前 Gateway 版本的参数结构不同。');
}

function disconnectSocket() {
  if (!socket) {
    return;
  }

  appendLog('system', '主动断开连接');
  socket.close(1000, 'manual disconnect');
  socket = null;
  resetConnectionState();
  setStatus('idle', '未连接');
}

connectForm.addEventListener('submit', (event) => {
  event.preventDefault();

  if (socket && socket.readyState === WebSocket.OPEN) {
    appendSystemMessage('当前已连接，若要重连请先断开。');
    return;
  }

  const formData = new FormData(connectForm);
  const gatewayUrl = String(formData.get('gatewayUrl') || '').trim();
  const token = String(formData.get('gatewayToken') || '').trim();
  const password = String(formData.get('gatewayPassword') || '').trim();

  updateSessionLabel();

  if (!gatewayUrl) {
    appendSystemMessage('Gateway URL 不能为空。');
    return;
  }

  setStatus('connecting', '连接中');
  connectButton.disabled = true;
  appendSystemMessage(`开始连接 ${gatewayUrl}`);

  try {
    socket = new WebSocket(gatewayUrl);
  } catch (error) {
    setStatus('error', '连接失败');
    appendSystemMessage(error.message);
    resetConnectionState();
    return;
  }

  socket.addEventListener('open', () => {
    appendLog('system', 'WebSocket 已打开，等待 Gateway challenge。');
  });

  socket.addEventListener('message', (eventMessage) => {
    let parsed;

    try {
      parsed = JSON.parse(eventMessage.data);
    } catch (error) {
      appendLog('recv', eventMessage.data);
      return;
    }

    appendLog('recv', parsed);

    if (
      !handshakeResolved &&
      parsed.type === 'event' &&
      parsed.event === 'connect.challenge'
    ) {
      buildConnectFrame({
        token,
        password,
        nonce: parsed.payload?.nonce
      })
        .then((frame) => {
          sendFrame(frame);
        })
        .catch((error) => {
          setStatus('error', '签名失败');
          appendSystemMessage(`构建设备签名失败：${error.message}`);
        });
      return;
    }

    if (
      !handshakeResolved &&
      parsed.type === 'res' &&
      parsed.ok === true &&
      parsed.payload?.type === 'hello-ok'
    ) {
      handshakeResolved = true;
      setStatus('connected', '已连接');
      connectButton.disabled = true;
      appendSystemMessage('OpenClaw 握手完成，正在同步会话历史。');
      fetchHistory();
      return;
    }

    if (!handshakeResolved && parsed.type === 'res' && parsed.ok === false) {
      const errorText = (
        parsed.error?.message ||
        parsed.error?.code ||
        JSON.stringify(parsed.error || parsed.payload || parsed)
      ).toLowerCase();

      if (errorText.includes('device identity mismatch')) {
        clearStoredDeviceAuth();
      }

      setStatus('error', '握手失败');
      appendSystemMessage(
        parsed.error?.message ||
          parsed.error?.code ||
          JSON.stringify(parsed.error || parsed.payload || parsed)
      );
      resetConnectionState();
      return;
    }

    if (parsed.type === 'event') {
      handleChatEvent(parsed);
    }
  });

  socket.addEventListener('close', (closeEvent) => {
    const reason = closeEvent.reason || '无';
    appendLog('system', `连接关闭 code=${closeEvent.code} reason=${reason}`);
    socket = null;

    if (handshakeResolved) {
      setStatus('idle', '已断开');
      appendSystemMessage('与 OpenClaw 的连接已断开。');
    } else if (closeEvent.code !== 1000) {
      setStatus('error', `连接关闭 (${closeEvent.code})`);
    } else {
      setStatus('idle', '未连接');
    }

    resetConnectionState();
  });

  socket.addEventListener('error', () => {
    setStatus('error', '连接出错');
    appendSystemMessage(
      'WebSocket 出现错误。若本地 Gateway 已开启认证，请确认 token 或 password 是否正确。'
    );
  });
});

disconnectButton.addEventListener('click', () => {
  disconnectSocket();
});

sessionKeyInput.addEventListener('change', () => {
  updateSessionLabel();
});

chatForm.addEventListener('submit', async (event) => {
  event.preventDefault();

  if (!socket || socket.readyState !== WebSocket.OPEN || !handshakeResolved) {
    appendSystemMessage('尚未完成握手，暂时不能发送消息。');
    return;
  }

  const text = chatInput.value.trim();

  if (!text) {
    return;
  }

  upsertMessage({
    id: makeRequestId('user'),
    role: 'user',
    text,
    meta: `你 · ${new Date().toLocaleTimeString('zh-CN')}`
  });

  chatInput.value = '';
  setAssistantStreamingPlaceholder();
  await sendChatMessage(text);
});

chatInput.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && !event.shiftKey) {
    event.preventDefault();
    chatForm.requestSubmit();
  }
});

refreshHistoryButton.addEventListener('click', async () => {
  await fetchHistory();
});

newChatButton.addEventListener('click', () => {
  sessionKeyInput.value = `agent:main:desktop-${Date.now()}`;
  updateSessionLabel();
  resetMessages();
  appendSystemMessage('已创建新的本地会话键。连接后发送消息即可开始新的对话。');
});

abortButton.addEventListener('click', async () => {
  await abortActiveRun();
});

injectNoteButton.addEventListener('click', async () => {
  await injectAssistantNote();
});

toggleLogButton.addEventListener('click', () => {
  logVisible = !logVisible;
  logContainer.classList.toggle('is-hidden', !logVisible);
  toggleLogButton.textContent = logVisible ? '隐藏协议日志' : '显示协议日志';
});

appendLog('system', '会话页面已就绪。默认连接地址为 ws://127.0.0.1:18789。');
appendSystemMessage('聊天界面已就绪。连接 OpenClaw 后即可像 IM 一样开始对话。');
updateSessionLabel();
abortButton.disabled = true;

if (window.desktopApp?.onGatewayDefaults) {
  window.desktopApp.onGatewayDefaults((defaults) => {
    if (defaults?.gatewayUrl && !gatewayUrlInput.value.trim()) {
      gatewayUrlInput.value = defaults.gatewayUrl;
    } else if (defaults?.gatewayUrl) {
      gatewayUrlInput.value = defaults.gatewayUrl;
    }

    if (defaults?.token) {
      gatewayTokenInput.value = defaults.token;
      appendLog('system', '已从本地 OpenClaw 配置自动填充 Gateway token。');
    }
  });
}

getDeviceIdentity()
  .then((identity) => {
    appendLog('system', `设备身份已准备：${identity.id}`);
  })
  .catch((error) => {
    appendSystemMessage(`初始化设备身份失败：${error.message}`);
  });
