<div align="center">

<img src="./docs/assets/logo.svg" alt="Keel" width="80" />

# Keel

**透明 · 可回滚 · 默认安全 · 为人与 AI Agent 协作而生**

零锁定、零外部依赖的开源服务器控制面。

[![CI](https://github.com/Bistutu/keel/actions/workflows/ci.yml/badge.svg)](https://github.com/Bistutu/keel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Bistutu/keel)](https://github.com/Bistutu/keel/releases)
[![License](https://img.shields.io/badge/License-Apache--2.0-0d9488.svg)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-059669.svg)](#文档索引)

[快速开始](#快速开始) · [官网](https://bistutu.github.io/keel/) · [MCP 指南](./docs/MCP.md) · [架构设计](./docs/ARCHITECTURE.md) · [安全模型](./docs/SECURITY.md) · [English](./README.md)

</div>

Keel 是一款轻量、无侵入、开源（**Apache-2.0**）的服务器运维控制面，打包为**单个 ~7 MB 静态 Go 二进制**（`CGO_ENABLED=0`，**零第三方 Go 依赖**，**零运行时 npm 依赖**）。站点、Compose 应用、systemd 服务、防火墙规则和计划任务均以人类可读的标准文件落盘——**随时停用或卸载 Keel，所有服务照常运行**。

<div align="center">
<table>
  <tr>
    <td><img src="./docs/assets/overview-light.png" alt="Keel 总览（浅色）" width="460" /></td>
    <td><img src="./docs/assets/backups-drift-dark.png" alt="Keel 漂移检测与版本时间线（深色）" width="460" /></td>
  </tr>
  <tr>
    <td align="center"><sub>异常优先总览、趋势 Sparkline 与服务路由拓扑（浅色主题）</sub></td>
    <td align="center"><sub>SSH 漂移检测、统一 Diff 与快照回滚时间线（深色主题）</sub></td>
  </tr>
</table>
</div>

## 为什么做 Keel？

| 维度 | 传统面板 / 重型 PaaS | **Keel** |
| :--- | :--- | :--- |
| **真相源** | SQLite / Postgres 黑盒，难迁移 | **Config-as-Source**：标准文件 + 可选本地 Git 提交 |
| **SSH 手改兼容** | 下次保存静默覆盖 | **SHA-256 漂移检测**，一键采纳或回滚 |
| **变更安全** | 直接覆盖线上配置 | **Stage → 校验 → 统一/并排 Diff → 快照 → 原子替换** |
| **防火墙防失联** | 易误封 SSH 锁死机器 | **受保护端口 + 乐观锁 + `DOCKER-USER` 防护链 + 60s Deadman 自动回滚** |
| **AI / MCP 协作** | 请求内 `confirm: true` 自确认或仅托管容器 | **13 个精简分组工具 + `read_sensitive` 隔离 + 服务端人工 Diff 审批队列** |
| **运行时负担** | 依赖 PG / Redis / Flask / 8GB 前端构建 | **单二进制 ~7 MB、132 KB 严格 CSP 前端、`0.45 ms/op` 缓存总览接口** |
| **开源协议** | 常见 GPL 强传染、商业混源或非 OSI | **纯 Apache-2.0** |

## v1.0.0 核心特性

- **双引擎站点与反代**：同时生成标准 `Caddyfile`（默认自动 HTTPS）与 `Nginx` 配置，严格拦截 CRLF/分隔符注入，内置上游 HTTP 延迟探测与等效命令抽屉。
- **Compose + systemd 混跑**：`compose.yaml` 一等公民与 `.env` 键名/明文权限隔离，同时支持生成标准 `systemd` unit。
- **实时趋势与路由拓扑**：后台 60 点环形缓冲采样驱动 SVG Sparkline（`/api/v1/overview` 热缓存 `0.45 ms/op`），自动映射 `域名 → 反代 → 上游/Stack/systemd → 监听端口` 并标记异常端口。
- **防火墙 Deadman 保险**：互斥串行写、乐观并发锁（`409 rule_stale`）、`DOCKER-USER` 防绕过链渲染，以及跨重启恢复的 60s 自动回滚定时器。
- **AI-Native MCP 安全控制面**：同时支持 `keel mcp`（stdio）与 `POST /mcp`（HTTP Bearer Token），无权工具自动从 `tools/list` 隐藏，`propose_only` 令牌绝无法直接修改服务器。
- **加密备份、可逆恢复与 Cron 调度**：纯标准库 `tar.gz` 与 AES-256-GCM（`KEELENC1`）加密归档、恢复前文件预检与前置安全快照（防 tar slip），以及 5 字段 Cron 调度与自动保留裁剪。
- **极简双主题与安全默认**：默认绑定 `127.0.0.1:8090`，强制首装设置管理员密码（PBKDF2-HMAC-SHA256 210k 轮）、RFC 6238 TOTP 2FA、CSRF、活跃会话踢出、密码轮换、严格 CSP（0 内联样式/脚本）、Gzip 与 ETag `304`。

## 快速开始

```bash
git clone https://github.com/Bistutu/keel.git
cd keel
make build

# 可选：生成含演示站点、Compose Stack、SSH 漂移与待审 AI 提案的体验数据
./dist/keel seed --data ./data

# 默认仅绑定本机回环地址，远程建议走 SSH 隧道或 Tailscale
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

或直接通过 Go 安装：

```bash
go install github.com/Bistutu/keel/cmd/keel@latest
keel serve --data ./data --addr 127.0.0.1:8090
```

打开 `http://127.0.0.1:8090` 初始化管理员即可使用。

### 接入 Claude Code / Cursor / Codex（MCP）

```json
{
  "mcpServers": {
    "keel": {
      "command": "keel",
      "args": ["mcp", "--data", "./data", "--scope", "propose_only"]
    }
  }
}
```

## 测试与回归

```bash
./scripts/regression.sh
```

一键执行：零第三方依赖检查、严格 CSP 零内联样式检查、`go vet`、`go test -race -count=1 ./...`（含单元测试与 CLI/HTTP 功能测试）、`node --test web/tests/*.test.mjs`、CLI/MCP/Drift/Backup 端到端回归与多平台构建。

## 文档索引

- [架构设计 (docs/ARCHITECTURE.md)](./docs/ARCHITECTURE.md)
- [REST API 参考 (docs/API.md)](./docs/API.md)
- [MCP 接入指南 (docs/MCP.md)](./docs/MCP.md)
- [安全模型 (docs/SECURITY.md)](./docs/SECURITY.md)
- [贡献指南 (CONTRIBUTING.md)](./CONTRIBUTING.md) · [更新日志 (CHANGELOG.md)](./CHANGELOG.md)

## 开源许可

本项目采用 [Apache License 2.0](./LICENSE) 许可协议开源。
