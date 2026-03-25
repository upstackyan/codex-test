# OpenClaw Electron Desktop

一个最小可运行的 Electron 桌面应用，内置一个“会话”页面，用来连接本地 OpenClaw Gateway，并以聊天界面的方式发送和展示消息。

## 默认连接

- Gateway URL: `ws://127.0.0.1:18789`
- 协议: WebSocket

## 已实现内容

- Electron 主窗口
- “会话”聊天页面 UI
- 连接状态展示
- 类 IM 的消息流界面
- 会话键切换与新会话创建
- 历史消息拉取与流式回复展示
- 可展开的协议日志面板
- 按 OpenClaw challenge/connect 流程发起握手
- 本地生成并缓存设备身份，用于对 challenge nonce 签名
- 握手成功后调用 `chat.history`、`chat.send`、`chat.inject`

## 启动

```bash
npm install
npm start
```

如果本地 OpenClaw Gateway 开启了认证，请在页面里填写对应的 `token` 或 `password`。

默认会话键是 `agent:main:desktop-main`，你也可以在界面里直接切换或创建新会话。

## 当前说明

我已经把项目代码创建完成，并校验了前端与 Electron 入口脚本语法。当前环境里 `npm install` 在下载 Electron 二进制时出现过超时，因此如果你本地网络更稳定，重新执行一次 `npm install` 即可完成安装。
