# 架构说明

本文描述 CPA Auto SMS 的运行结构、协议流程和状态管理，供二次开发和排障使用。

## 组件

```text
CPA 进程
└── cpa-auto-sms.so / .dylib / .dll
    ├── main.go               C ABI、插件生命周期、管理路由注册
    └── internal/autosms
        ├── manager.go        配置、队列、账号状态、管理 API
        ├── worker.go         单线程调度
        ├── oauth.go          Codex OAuth 协议
        ├── session.go        Cookie、uTLS、代理
        ├── sentinel.go       Sentinel 请求与 Node 执行
        ├── sms.go            接码平台与手机验证
        ├── store.go          AES-256-GCM 状态存储
        ├── redact.go         日志与错误脱敏
        └── web/              管理页面
```

插件以 C shared library 形式加载。`cliproxy_plugin_init` 保存宿主回调并注册
`management.register`；管理页和 API 通过 `management.handle` 进入 `Manager`。

## 单线程队列

`Manager` 只启动一个 `workerLoop`：

- 按 `created_at` 选择最早的 `waiting` / `retry` 账号
- 一个账号执行完整的七阶段流程
- 成功后标记 `success`，不重复执行
- 可重试失败写入 `next_retry_at`，按指数退避再次入队
- 不可重试失败标记 `failed`
- 没有待处理账号时 worker 退出

所有账号共用同一个 worker，避免并发触发风控，也避免多个账号同时消耗接码号码。

## 阶段与状态

账号检查项固定为：

```text
preflight -> login -> mfa -> phone -> oauth -> token -> credential
```

| 检查项 | 成功条件 | 典型不可重试错误 |
| --- | --- | --- |
| `preflight` | ChatGPT、Auth、Sentinel 入口可达 | 网络配置错误、代理协议不支持 |
| `login` | 邮箱和密码通过 | 密码错误、账号停用 |
| `mfa` | TOTP 验证通过 | TOTP 密钥错误、未开启 TOTP |
| `phone` | 已有手机号或短信验证通过 | 接码 Key 无效、余额不足 |
| `oauth` | 捕获 authorization code | workspace 缺失、state 不匹配 |
| `token` | 获得 access/refresh/id token | OAuth 客户端拒绝 |
| `credential` | 写入 CPA auth 目录 | 宿主保存失败 |

失败分为 `StageError.Fatal` 和可重试错误。可重试错误按 `retry_delay` 起步、
`max_retry_delay` 封顶退避；`continue_until_ok=false` 时还受 `max_attempts`
限制。

## 会话与网络

每个账号创建全新的 `oauthSession`：

- 独立 `http.CookieJar`
- 独立 `oai-did`、`sentinel_sid` 和 React 运行时 key
- 可选代理、User-Agent、Locale、Timezone

TLS 层使用 uTLS 的 Chrome 指纹，并强制 ALPN 为 `http/1.1`。标准 Go TLS 会被
Cloudflare 识别并返回 403，因此替换网络层时必须保留这一行为。

代理仅支持 HTTP/HTTPS。HTTPS 代理先建立 TLS，再通过 `CONNECT` 隧道连接目标；
SOCKS 等协议会在创建会话时明确报错。

## 协议流程

### 1. 建立 OAuth 会话

生成本地 PKCE verifier/challenge 和随机 `state`，访问
`https://auth.openai.com/oauth/authorize`，带上：

- `client_id=app_EMoamEEZ73f0CkXaXp7hrann`
- `redirect_uri=http://localhost:1455/auth/callback`
- `scope=openid email profile offline_access`
- `code_challenge` / `code_challenge_method=S256`
- `ext-oai-did`、`auth_session_logging_id`

auth 服务器随后下发 `oai-client-auth-session`，其中包含后续 workspace 信息。

### 2. 邮箱、密码与 TOTP

1. `POST /api/accounts/authorize/continue` 提交邮箱，带 `authorize_continue`
   Sentinel token。
2. `POST /api/accounts/password/verify` 提交密码，带 `password_verify`
   Sentinel token。
3. 从密码响应或 auth session 中查找 `factor_type=totp` 的 factor id。
4. 等待 TOTP 窗口剩余至少 4 秒，生成 6 位验证码。
5. `POST /api/accounts/mfa/verify` 提交 TOTP，带 `mfa_verify` Sentinel token。

### 3. MFA 后续接

MFA 成功后不能直接调用手机接口。插件会跟随响应中的 `continue_url`（没有时使用
`https://auth.openai.com/add-phone`）逐跳 GET，直到落到页面或 callback：

- 落到 `localhost:1455/auth/callback`：账号已绑定手机号，跳过接码，直接换 token
- 落到 `/add-phone`：会话状态已建立，进入手机验证
- 跳回 `/log-in` 或 `/mfa`：判定 `session_expired`，本轮结束

否则 `add-phone/send` 会返回 `409 invalid_state`（“sign-in session is no longer
valid”），与号码质量无关。

### 4. 手机验证

对每个号码：

1. `POST /api/accounts/add-phone/send`
   - body：`{"phone_number":"+<phone>","channel":"sms"}`
2. 通知平台短信已发送（HeroSMS `status=1`）
3. 轮询平台验证码；超时则取消号码
4. `POST /api/accounts/phone-otp/validate`
   - body：`{"code":"<sms_code>"}`
5. 成功通知平台完成（`status=6`），失败取消（`status=8`）并换号

验证通过后如果服务端直接返回继续地址，插件会尝试推进到 callback；否则进入
workspace 选择。

### 5. Workspace 与 callback

1. 解码 `oai-client-auth-session`，提取 workspace id
2. `POST /api/accounts/workspace/select`
3. 跟随 Location / JSON 中的继续地址，最多 15 跳
4. 命中 `localhost:1455/auth/callback` 后停止，校验 `state` 并取 `code`

workspace 提取支持 URL 转义、多段 JWT、raw/std base64、嵌套字段和 UUID 列表，
避免不同会话格式导致误判。

### 6. Token 与凭证

`POST https://auth.openai.com/oauth/token`（表单编码）交换：

- `grant_type=authorization_code`
- `client_id`
- `code`
- `redirect_uri`
- `code_verifier`

拿到 `access_token`、`refresh_token`、`id_token` 后，解析 ID token 的邮箱、
账号 ID 和套餐类型，组装 CPA 兼容 JSON：

```json
{
  "id_token": "...",
  "access_token": "...",
  "refresh_token": "...",
  "account_id": "...",
  "last_refresh": "2026-01-01T00:00:00Z",
  "email": "user@example.com",
  "type": "codex",
  "expired": "2026-01-01T01:00:00Z",
  "plan_type": "plus"
}
```

文件名格式为 `codex-<email>-<plan>.json`，最终通过宿主 `host.auth.save` 写入
CPA auth 目录并注册。

## Sentinel

Sentinel 分两步：

1. 生成浏览器指纹 `p`，POST
   `https://sentinel.openai.com/backend-api/sentinel/req`
   - body：`{"p": p, "id": oai_did, "flow": flow}`
   - 指纹数组第 14 项使用 `sentinel_sid`
2. 把 challenge JSON 交给 Node 执行 `sdk.js`，获得最终的
   `openai-sentinel-token`；如果 SDK 返回 `so`，再组装
   `openai-sentinel-so-token`

Node 缺失时 `login` 阶段报 `node_missing`，不会继续消耗接码号码。

## 状态存储

默认状态目录：

- macOS：`~/Library/Application Support/cpa-auto-sms`
- Linux：`$XDG_CONFIG_HOME/cpa-auto-sms` 或 `~/.config/cpa-auto-sms`
- Windows：`%AppData%\cpa-auto-sms`

可用插件配置 `home` 或环境变量 `CPA_AUTO_SMS_HOME` 覆盖。目录内容：

- `master.key`：AES-256 密钥，权限 `0600`
- `state.json.enc`：AES-GCM 加密状态，权限 `0600`
- `sentinel/`：运行时写入的 `sdk.js`、`sentinel-runner.js`，权限 `0600`

状态包含配置、账号、检查结果和日志。所有敏感字段在落盘前加密，接口返回前脱敏。

## 错误与脱敏

错误统一为 `StageError{Stage, Code, Message, Fatal}`。状态接口只返回脱敏后的
消息：

- 邮箱保留前两位
- 手机号保留首尾
- API Key、token、Cookie 和常见密钥字段替换为 `[redacted]`
- 上游响应体截断后再做脱敏

调试时不要把原始日志、状态文件或凭证 JSON 直接发到公开 issue。
