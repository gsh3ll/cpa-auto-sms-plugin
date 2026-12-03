# Changelog

所有重要变更记录在此文件。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [0.1.0] - 2026-12-03

### Added

- CPA 动态插件 ABI 与管理页，可在页面配置接码平台并导入账号。
- 单线程账号队列，按顺序执行七阶段 Codex OAuth 验证。
- HeroSMS 与通用 HTTP 接码 API 支持。
- 手机号验证、短信轮询、号码取消与换号重试。
- AES-256-GCM 加密状态存储与敏感信息脱敏。
- uTLS Chrome TLS 指纹与 HTTP/HTTPS 代理支持。
- workspace 提取的多格式回退。
- 单元测试与 Linux/macOS 构建脚本。

### Fixed

- 标准 Go TLS 被 Cloudflare 拦截导致 `chatgpt-login HTTP 403`。
- MFA 后未加载 `/add-phone` 页面导致 `409 invalid_state`。
- 已绑定手机号的账号被重复取号。
- 同名 Cookie 和嵌套 workspace 字段导致 `workspace_missing`。
- HeroSMS 未传 `maxPrice` 导致持续返回 `NO_NUMBERS`。
