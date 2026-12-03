# CPA Auto SMS

在 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)（CPA）中自动完成
Codex OAuth 的动态插件。配置接码平台后，导入邮箱、密码和 TOTP 密钥，插件会按
单线程顺序完成登录、2FA、手机验证、OAuth 回调与 Token 交换，并把 CPA 兼容的
凭证写入 auth 目录。

![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)

> 当前版本 `0.1.0`，处于早期阶段。请只用于你拥有或获授权的账号，并遵守服务商
> 条款与当地法律。接码平台会产生真实费用。

## 功能

- **在 CPA 管理页完成配置**：接码平台、重试策略、代理和运行参数都通过插件面板
  保存，不需要修改 CPA 源码。
- **单线程账号队列**：按导入顺序逐个验证，一个账号失败不会阻塞其他账号；进程
  重启后队列和检查状态会恢复。
- **七阶段可观测检查**：网络预检、邮箱密码、TOTP 2FA、手机接码、OAuth 回调、
  Token 交换、凭证落盘，每一步都有独立状态和失败原因。
- **两种接码接入方式**：内置 HeroSMS（SMS-Activate 兼容协议），也支持自定义
  取号/轮询 HTTP API。
- **自动处理已有手机号**：账号已经绑定手机号时直接进入 OAuth callback，不会
  重复取号或产生接码费用。
- **凭证直接落盘**：通过宿主 `host.auth.save` 写入 CPA auth 目录，无需手工复制
  JSON。
- **敏感信息保护**：账号密码、TOTP 密钥和接码 API Key 使用 AES-256-GCM 加密
  保存；状态接口、日志和错误详情会脱敏。
- **网络兼容**：使用 uTLS 模拟 Chrome TLS 指纹，绕过 Cloudflare 对标准 Go TLS
  的拦截；支持 HTTP/HTTPS 代理。

## 工作流

| 阶段 | 检查项 | 说明 |
| --- | --- | --- |
| 1 | `preflight` | 检查 ChatGPT、Auth 和 Sentinel 入口可达 |
| 2 | `login` | 提交邮箱和密码，执行 Sentinel 校验 |
| 3 | `mfa` | 从会话中提取 TOTP factor，提交 6 位验证码 |
| 4 | `phone` | 跟随登录会话进入手机页；已有号码则跳过，否则取号并验证短信 |
| 5 | `oauth` | 选择 workspace，跟随重定向并捕获 authorization code |
| 6 | `token` | 用 PKCE verifier 换取 access/refresh/id token |
| 7 | `credential` | 组装 CPA Codex 凭证并写入 auth 目录 |

更完整的协议细节、状态机和错误处理见
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 环境要求

- Go 1.22+
- 支持 CGO 的 C 编译器（macOS 使用 Xcode Command Line Tools）
- Node.js 18+（用于执行 Sentinel SDK；可通过 `node_path` 指定路径）
- 可访问 `auth.openai.com`、`chatgpt.com`、`sentinel.openai.com`
- 一个可用的接码平台账号（HeroSMS 或兼容 HTTP API）

## 快速开始

### 1. 构建

```bash
git clone https://github.com/yourname/cpa-auto-sms.git
cd cpa-auto-sms
make test
make build
```

构建产物：

- Linux：`dist/cpa-auto-sms.so`
- macOS：`dist/cpa-auto-sms.dylib`
- Windows：`dist/cpa-auto-sms.dll`

### 2. 安装到 CPA

CPA 按 `<plugins.dir>/<goos>/<goarch>/` 查找插件。以 Linux amd64 为例：

```bash
make install PLUGIN_DIR=/path/to/cpa/plugins
```

也可手动复制：

```bash
mkdir -p /path/to/cpa/plugins/linux/amd64
cp dist/cpa-auto-sms.so /path/to/cpa/plugins/linux/amd64/
```

### 3. 在 CPA 中启用

编辑 CPA 的 `config.yaml`：

```yaml
plugins:
  enabled: true
  dir: "plugins"
  configs:
    cpa-auto-sms:
      enabled: true
      priority: 10
      # 可选：自定义插件状态目录
      # home: "/var/lib/cpa-auto-sms"
      auto_start: true
```

重启 CPA 后确认插件已加载：

```bash
curl -H "Authorization: Bearer $MANAGEMENT_KEY" \
  http://127.0.0.1:8317/v0/management/plugins
```

响应中应包含 `cpa-auto-sms`，且 `registered` 为 `true`。

### 4. 打开管理页

```text
http://127.0.0.1:8317/v0/resource/plugins/cpa-auto-sms/dashboard
```

输入 CPA 管理密钥，选择接码通道并保存配置，然后导入账号。

## Node 运行时

Sentinel SDK 需要 Node.js 18+。如果 CPA 运行在容器里，不要把 Node 临时安装在
容器文件系统中，否则容器重建后会丢失。推荐把官方 Node 二进制只读挂载到
`/usr/local/bin/node`：

```yaml
services:
  cli-proxy-api:
    volumes:
      - ./runtime/node18/bin/node:/usr/local/bin/node:ro
```

宿主机准备：

```bash
mkdir -p runtime
curl -fsSLO https://nodejs.org/dist/v18.20.4/node-v18.20.4-linux-x64.tar.xz
tar -xJf node-v18.20.4-linux-x64.tar.xz -C runtime
mv runtime/node-v18.20.4-linux-x64 runtime/node18
docker compose up -d --pull never
docker exec cli-proxy-api node --version
```

非容器部署也可以直接安装 Node，或在插件配置里填写 `node_path`。

## 配置

管理页保存的字段与状态接口中的名称一致。常用配置：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `sms_provider` | `hero` | `hero` 或 `generic` |
| `hero_api_key` | 空 | HeroSMS API Key |
| `hero_service` | `dr` | HeroSMS 服务代码 |
| `hero_countries` | `33` | 国家 ID 队列，逗号分隔，按顺序尝试 |
| `hero_max_price` | 空 | 取号价格上限；不填容易返回 `NO_NUMBERS` |
| `generic_acquire_url` | 空 | 通用接码取号 URL |
| `generic_poll_url` | 空 | 通用接码轮询 URL |
| `generic_headers` | 空 | 通用接码请求头 JSON |
| `poll_interval` | `5` | 短信轮询间隔（秒） |
| `code_wait` | `120` | 单次等待验证码上限（秒） |
| `phone_attempts` | `10` | 单个账号最多尝试号码数 |
| `request_timeout` | `30` | 单次 HTTP 请求超时（秒） |
| `retry_delay` | `60` | 失败后的初始重试间隔（秒） |
| `max_retry_delay` | `1800` | 指数退避上限（秒） |
| `continue_until_ok` | `true` | 是否持续重试直到成功 |
| `max_attempts` | `0` | `continue_until_ok=false` 时的最大轮数 |
| `proxy_url` | 空 | OAuth 代理，仅支持 `http://` / `https://` |
| `node_path` | 空 | 自定义 Node 可执行文件路径 |
| `auto_start` | `true` | 插件加载后是否自动启动队列 |

通用接码 API 的 URL、请求体和请求头支持模板变量：
`{api_key}`、`{service}`、`{country}`、`{activation_id}`、`{id}`。

## 导入账号

每行一个账号，支持 `|`、`----` 和制表符分隔：

```text
user1@example.com|<password>|<totp-secret>
user2@example.com----<password2>----<totp-secret2>
```

要求账号已开启 TOTP。仅支持邮箱验证码登录的账号会在 `login` 阶段明确失败，
不会继续消耗接码号码。

也可以通过管理 API 导入：

```bash
curl -H "Authorization: Bearer $MANAGEMENT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"text":"user@example.com|<password>|<totp-secret>"}' \
  http://127.0.0.1:8317/v0/management/plugins/cpa-auto-sms/import
```

## 管理 API

所有接口都需要 CPA 管理密钥：

```text
GET  /v0/management/plugins/cpa-auto-sms/status
POST /v0/management/plugins/cpa-auto-sms/config
POST /v0/management/plugins/cpa-auto-sms/import
POST /v0/management/plugins/cpa-auto-sms/action
```

`action` 支持 `start`、`stop`、`retry`、`delete`、`clear_logs`。

```bash
curl -H "Authorization: Bearer $MANAGEMENT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"action":"start"}' \
  http://127.0.0.1:8317/v0/management/plugins/cpa-auto-sms/action
```

## 接码平台

### HeroSMS

默认使用 SMS-Activate 兼容协议：

```text
Base:    https://hero-sms.com/stubs/handler_api.php
Service: dr
取号:    action=getNumber&service=dr&country=<id>&maxPrice=<price>
轮询:    action=getStatus&id=<activation_id>
发送:    action=setStatus&status=1&id=<activation_id>
完成:    action=setStatus&status=6&id=<activation_id>
取消:    action=setStatus&status=8&id=<activation_id>
```

返回 `ACCESS_NUMBER:<id>:<phone>`、`STATUS_OK:<code>` 等文本或等价 JSON 都能
解析。

### 通用 HTTP API

配置取号、轮询、完成和取消 URL，并用字段路径指定响应中的 activation id、
手机号和验证码，例如 `data.phone`、`data.code`。请求方法和请求头都可以自定义。

## 安全说明

- 插件状态使用 AES-256-GCM 加密，`master.key` 和 `state.json.enc` 权限为 `0600`。
- 管理页和状态接口不会返回完整密码、TOTP 密钥、API Key、手机号或 OAuth token。
- 错误详情和日志会过滤常见密钥、Cookie 和 token；仍建议不要把原始日志公开发布。
- 动态插件运行在 CPA 进程内，拥有宿主回调能力。只安装你信任来源的插件。
- 不要提交 `state.json.enc`、`master.key`、CPA 管理密钥或任何真实账号数据。

安全问题请按 [SECURITY.md](SECURITY.md) 的方式反馈。

## 故障排查

### `chatgpt-login HTTP 403`

通常是 Cloudflare 按 TLS 指纹拦截标准 Go HTTP 客户端。插件已使用 uTLS 模拟
Chrome 指纹，并固定 ALPN 为 `http/1.1`。如果你替换了网络层，需要保留这一行为。

### `send_rejected HTTP 409 invalid_state`

这不是号码问题，而是 MFA 后没有先加载 `/add-phone` 页面，登录会话状态没有推进。
当前版本会自动跟随 `continue_url`；如果仍出现，请确认使用的是最新构建。

### `node_missing`

CPA 进程找不到 Node。安装 Node 18+，或在插件配置中填写 `node_path`。容器部署
请参考上面的只读挂载方式。

### `NO_NUMBERS`

HeroSMS 没有符合条件的新号码。设置 `hero_max_price`，并增加或调整
`hero_countries` 队列。

### `workspace_missing`

登录会话里没有 workspace 信息。通常是会话没有完整建立或已失效；插件会重新走
一轮全新登录。

## 开发

```bash
make test          # 单元测试
make build         # 构建当前平台插件
make fmt           # gofmt
make vet           # go vet
```

Linux amd64 交叉构建（需要 Docker）：

```bash
docker run --rm --platform linux/amd64 \
  -v "$PWD:/src" -w /src \
  -e CGO_ENABLED=1 -e GOOS=linux -e GOARCH=amd64 \
  golang:1.22-bookworm \
  go build -trimpath -buildmode=c-shared \
  -o dist/cpa-auto-sms-linux-amd64.so .
```

代码结构：

```text
main.go                       CPA 插件 ABI 与生命周期
internal/autosms/manager.go   配置、队列、状态与管理 API
internal/autosms/oauth.go     Codex OAuth 流程
internal/autosms/session.go   Cookie、uTLS、代理
internal/autosms/sms.go       接码平台与手机验证
internal/autosms/sentinel.go  Sentinel SDK 调用
internal/autosms/store.go     加密状态存储
internal/autosms/web/         管理页
assets/sentinel/              Sentinel 运行时资源
```

## 发布前检查

本仓库使用 `yourname` 作为 GitHub 用户名的占位符。发布前请替换：

- `go.mod` 的 module 路径
- `main.go` 中 `import`、`Author` 和 `GitHubRepository`
- README 中的 clone 地址

然后更新 `CHANGELOG.md` 和插件版本号，执行 `make test` 并重新构建发布产物。

## 许可证

[MIT](LICENSE)。`vendor/turb-gpt-free-register-LICENSE` 保留了第三方代码的
原始许可证声明。
