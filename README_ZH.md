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

[快速开始](#快速开始) · [官网](https://bistutu.github.io/keel/) · [MCP 指南](./docs/MCP.md) · [API](./docs/API.md) · [架构设计](./docs/ARCHITECTURE.md) · [安全模型](./docs/SECURITY.md) · [English](./README.md)

</div>

Keel **v1.0.1** 是一款轻量、无侵入、开源（**Apache-2.0**）的服务器运维控制面，打包为**单个静态 Go 二进制**（`CGO_ENABLED=0`，**零第三方 Go 依赖**，**零运行时 npm 依赖**）。内置严格 CSP 前端总计仅 **`100.8 KiB` gzipped**（启动壳 `45.7 KiB` + 15 个按需懒加载 ES2022 视图）。所有站点、Compose 应用、systemd 服务、防火墙规则与计划任务均以人类可读的标准文件落盘——**随时停用或卸载 Keel，线上服务照常运行**。

<div align="center">
<table>
  <tr>
    <td><img src="./docs/assets/overview-light.png" alt="Keel 总览（浅色）" width="460" /></td>
    <td><img src="./docs/assets/backups-drift-dark.png" alt="Keel 漂移检测与版本时间线（深色）" width="460" /></td>
  </tr>
  <tr>
    <td align="center"><sub>异常优先总览、分层监控与服务路由拓扑（浅色主题）</sub></td>
    <td align="center"><sub>SSH 漂移检测、统一 Diff 与快照回滚时间线（深色主题）</sub></td>
  </tr>
</table>
</div>

## 为什么做 Keel？

| 维度 | 传统面板 / 重型 PaaS | **Keel v1.0.1** |
| :--- | :--- | :--- |
| **真相源** | SQLite / Postgres 黑盒，难迁移 | **Config-as-Source**：标准文件 + 可选本地 Git 提交 |
| **SSH 手改兼容** | 下次保存静默覆盖 | **SHA-256 漂移检测**，一键采纳或回滚 |
| **变更安全** | 直接覆盖线上配置 | **Stage → 校验 → Diff v2 → 快照 → 原子替换** |
| **防火墙防失联** | 易误封 SSH 锁死机器 | **真实 `nft`/`ufw`/`iptables` 驱动 + 受保护端口 + `DOCKER-USER` 防护链 + 60s Deadman 自动回滚** |
| **AI / MCP 协作** | 请求内 `confirm: true` 自确认或仅托管容器 | **18 个分组工具 + 6 资源 + 4 模板 + 6 Prompt + 多步 LIFO 回滚审批队列** |
| **运行时负担** | 依赖 PG / Redis / Flask / 重型前端构建 | **单静态 Go 二进制、0 外部依赖、`100.8 KiB` gz UI（启动壳 `45.7 KiB`）** |
| **开源协议** | 常见 GPL/AGPL 强传染、商业混源或非 OSI | **纯 Apache-2.0** |

## v1.0.1 核心特性

- **极简 4 组导航与 15 个懒加载视图**：按 **Monitor / Deploy / System / Control** 分组，支持浅/深 Zinc + Teal 双主题、100% 中英双语、持久化外壳、`⌘K` 全局检索、`g *` 键盘快捷键与 `<=768px` 移动端卡片表格。
- **双引擎站点与 SSL/TLS 证书管理**：内置真实 `caddy` / `nginx` 驱动（执行校验与重载，重载失败自动回滚；缺少二进制时诚实标记 `dryrun`），拦截 CRLF/分隔符注入，修复 `ForceHTTPS` 与自定义证书渲染，内置 `netguard` 防 SSRF 探测、实时 `crypto/tls` 证书到期检查、PEM 导入与 ECDSA 自签发。
- **Docker 探索、`docker run` 转换与 16 款离线应用商店**：单次批量 `docker ps -a` 状态查询、分栏 `compose.yaml` 与脱敏 `.env` 编辑、容器/镜像/卷/网络/`df`/`prune` 管理、纯 Go `docker run` → Compose 转换器，以及**离线内置 16 款常用应用模板**（`nginx`、`caddy`、`postgresql`、`redis`、`mariadb`、`mysql`、`uptime-kuma`、`gitea`、`minio`、`vaultwarden`、`prometheus`、`grafana`、`n8n`、`memos`、`wordpress`、`portainer`）。
- **原生 systemd 服务**：声明式 unit 规范与标准 `.service` 渲染，真实支持 `install`/`reload`/`enable`/`disable`/`start`/`stop`/`restart`（无权限或无 `systemctl` 时诚实回退 `dryrun`）。
- **真实防火墙驱动与 Deadman 自动回滚**：可插拔 `nftables` / `ufw` / `iptables` / `dryrun` 驱动、挂载前向 hook 的 `keel_docker_guard`、IPv6 `ip6 saddr`、乐观并发锁（`409 rule_stale`）、受保护端口强制校验，以及 OS 级 60s Deadman 定时回滚。
- **分层遥测、进程管理与告警通知**：`1m`/`10m`/`1h`/`6h`/`24h` 交互式 SVG 面积图与联动十字准星、进程列表与信号控制、只读系统更新检测（`apt`/`dnf`/`apk`），以及支持 **Webhook / Slack / Discord / Telegram** 的告警引擎（持续窗口、冷却、静默时段、自动恢复、HMAC 签名与 IP 锁定 SSRF 防护）。
- **文件管理器与双模式终端**：符号链接隔离的完整文件管理（`roots`/`stat`/`content`/`preview`/`mkdir`/`rename`/`chmod`/`upload`≤32 MiB/`download`/`search`），带 `409 revision_conflict` 乐观冲突检查；增量 SSE 日志流；白名单诊断控制台与受控 WebSocket 交互终端（诚实声明：纯标准库无 CGO，采用 `mode: "pipe"`，`pty_available: false`，需同时启用 `--allow-shell` 与交互式管理员会话）。
- **AI-Native MCP 控制面**：同时支持 `keel mcp`（stdio）与 `POST /mcp`（HTTP Bearer Token），协议协商支持 `2024-11-05` / `2025-03-26` / `2025-06-18`，提供 **18 个分组工具**（`15 read_only` / `16 read_sensitive` / `16 propose_only` / `18 operator`）、**6 静态资源**、**4 URI 模板**、**6 Prompt**、全程审计的 `keel_get_secret_env`、支持多步 `steps[]` LIFO 补偿回滚的 Change Plan、24h TTL 与 `confirm_high_risk` 高危二次确认。
- **流式加密备份、Cron 与加固认证**：纯标准库流式分块 AES-256-GCM **`KEELENC2`** 加密归档（向后兼容读取 `KEELENC1`）、双遍防 tar-slip 恢复、漂移无关的 Cron 状态与逐次运行日志、与 Git/版本隔离的 `secrets/` 保险库、非回环首装 `KEEL_SETUP_TOKEN`、敏感接口强制 `sessionOnly`、纯 JS 离线 TOTP 二维码、多用户 RBAC 及防公式注入的审计 CSV 导出。

## 快速开始

```bash
git clone https://github.com/Bistutu/keel.git
cd keel
make build

# 可选：生成含演示站点、Compose Stack、SSH 漂移与待审 AI 提案的体验数据
./dist/keel seed --data ./data

# 环境体检（驱动检测、权限、TLS 目录与端口占用）
./dist/keel doctor --data ./data

# 默认仅绑定本机回环地址，远程建议走 SSH 隧道或 Tailscale
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

或通过 Go 安装：

```bash
go install github.com/Bistutu/keel/cmd/keel@latest
keel serve --data ./data --addr 127.0.0.1:8090
```

打开 `http://127.0.0.1:8090` 初始化管理员。若绑定非回环地址，需提供 `KEEL_SETUP_TOKEN`（未设置时启动时会向 `stderr` 输出一次性随机初始化令牌）。

### 接入 Claude Code / Cursor / Codex / Antigravity（MCP）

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

### 一键脚本与 Docker

```bash
sh scripts/install.sh --dry-run
sh scripts/install.sh --service systemd --profile safe --dry-run
sh scripts/install.sh --uninstall   # 保留所有已托管站点/Stack/服务配置

docker build -t keel:local .
docker run -d --name keel -p 127.0.0.1:8090:8090 -v keel-data:/data keel:local
```

## CLI 命令一览

```text
keel serve          [--data ./data] [--addr 127.0.0.1:8090] [--allow-shell] [--deadman 60]
keel mcp            [--data ./data] [--scope propose_only|read_only|read_sensitive|operator]
keel status         [--data ./data] [--json]
keel doctor         [--data ./data] [--addr 127.0.0.1:8090] [--json]
keel plan           list|show|approve|reject|rollback [--data ./data] [--confirm-high-risk] [id] [reason]
keel revisions      [--data ./data] [--target ...]
keel rollback       <revision-id> [--data ./data]
keel drift          [--data ./data]
keel backup         [--data ./data] [--policy <id>] [--passphrase-env KEEL_BACKUP_KEY]
keel token          create|list|revoke [--data ./data] [--name n] [--scope s] [--ttl ...]
keel reset-password [--data ./data] [--user admin] [--password-env KEEL_NEW_PASSWORD]
keel healthcheck    [--addr 127.0.0.1:8090] [--timeout 3s]
keel service        print-unit [--data ./data] [--addr 127.0.0.1:8090] [--user root] [--profile safe|operator]
keel upgrade        [--version latest] [--install-dir ...] [--repo ...] [--dry-run]
keel seed           [--data ./data]
keel version        [--verbose|--json]
```

## 测试与回归

```bash
./scripts/regression.sh
```

一键执行：零第三方依赖检查、严格 CSP/零 CDN/本地链接检查、`gofmt`、`go vet`、`go test -race -count=1 ./...`、`node --test --test-concurrency=1 web/tests/*.test.mjs`、`install.sh` 演练与跨平台静态构建。

## 文档索引

- [架构设计 (docs/ARCHITECTURE.md)](./docs/ARCHITECTURE.md)
- [REST / SSE / WS API 参考 (docs/API.md)](./docs/API.md)
- [MCP 接入指南 (docs/MCP.md)](./docs/MCP.md)
- [安全模型 (docs/SECURITY.md)](./docs/SECURITY.md)
- [贡献指南 (CONTRIBUTING.md)](./CONTRIBUTING.md) · [更新日志 (CHANGELOG.md)](./CHANGELOG.md)

## 开源许可

本项目采用 [Apache License 2.0](./LICENSE) 许可协议开源。
