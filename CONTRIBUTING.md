# 贡献指南

感谢你帮助改进 CPA Auto SMS。

## 开发环境

```bash
git clone https://github.com/yourname/cpa-auto-sms.git
cd cpa-auto-sms
go mod download
make test
```

需要 Go 1.22+、CGO 编译器和 Node.js 18+（仅运行 Sentinel 相关流程时需要）。

## 提交前检查

```bash
make fmt
make vet
make test
make build
```

请确保：

- 新增逻辑有对应单元测试
- 不在测试、日志或示例中使用真实账号和密钥
- 错误信息不泄露 Cookie、token、完整手机号或 API Key
- 文档与配置字段保持同步

## Pull Request

- 一个 PR 聚焦一个主题，说明背景、改动和验证方式
- 行为变化请更新 `README.md`、`docs/ARCHITECTURE.md` 或 `CHANGELOG.md`
- 涉及协议变化时，附上脱敏后的请求/响应结构说明
- 不要提交 `dist/`、`state.json.enc`、`master.key` 或任何凭证

## 代码风格

- Go 代码使用 `gofmt`
- 包内保持小而明确的函数，复杂协议步骤拆成独立 helper
- 错误使用 `StageError` 表达阶段、错误码和是否可重试
- 面向用户的文本使用中文，代码标识符使用英文
