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

Keel **v1.1.2** 是一款轻量、无侵入、开源（**Apache-2.0**）的服务器运维控制面，打包为**单个静态 Go 二进制**（`CGO_ENABLED=0`，**零第三方 Go 依赖**，**零运行时 npm 依赖**）。内置严格 CSP 前端总计仅 **`125.1 KiB` gzipped**（启动壳 `52.4 KiB` + **17** 个按需懒加载 ES2022 视图，100% 中英双语并自动匹配 `navigator.language`）。所有站点、Compose 应用、systemd 服务、防火墙规则与计划任务均以人类可读的标准文件落盘——**随时停用或卸载 Keel，线上服务照常运行**。

<div align="center">
<table>
  <tr>
    <td><img src="./docs/assets/overview-light.png" alt="Keel 总览（浅色）" width="310" /></td>
    <td><img src="./docs/assets/acme-card-ui.png" alt="Keel 卡片式 UI 与 ACME 证书（v1.1.2）" width="310" /></td>
    <td><img src="./docs/assets/backups-drift-dark.png" alt="Keel 漂移检测与版本时间线（深色）" width="310" /></td>
  </tr>
  <tr>
    <td align="center"><sub>总览、分层监控与服务关系（浅色）</sub></td>
    <td align="center"><sub>现代化卡片式 UI 与 ACME 证书（v1.1.2）</sub></td>
    <td align="center"><sub>SSH 漂移检测与版本回滚（深色）</sub></td>
  </tr>
</table>
</div>

## 为什么做 Keel？

| 维度 | 传统面板 / 重型 PaaS | **Keel v1.1.2** |
| :--- | :--- | :--- |
| **真相源** | SQLite / Postgres 黑盒，难迁移 | **Config-as-Source**：标准文件 + 可选本地 Git 提交 |
| **SSH 手改兼容** | 下次保存静默覆盖 | **SHA-256 漂移检测**，一键采纳或回滚 |
| **变更安全** | 直接覆盖线上配置 | **Stage → 校验 → Diff v2 → 快照 → 原子替换** |
| **防火墙防失联** | 易误封 SSH 锁死机器 | **真实 `nft`/`ufw`/`iptables` 驱动 + 受保护端口 + `DOCKER-USER` 防护链 + 60s Deadman 自动回滚** |
| **AI / MCP 协作** | 请求内 `confirm: true` 自确认或仅托管容器 | **20 个分组工具 + 6 资源 + 4 模板 + 6 Prompt + 多步 LIFO 回滚审批队列** |
| **运行时负担** | 依赖 PG / Redis / Flask / 重型前端构建 | **单静态 Go 二进制、0 外部依赖、`125.1 KiB` gz UI（启动壳 `52.4 KiB`）** |
| **开源协议** | 常见 GPL/AGPL 强传染、商业混源或非 OSI | **纯 Apache-2.0** |

## v1.1.2 核心特性

- **现代化卡片式 UI 与去黑话导航（17 个懒加载视图）**：通透立体卡片视觉与自然简洁侧栏（`服务关系`/`网站`/`容器`/`系统服务`/`文件`/`终端`/`SSH 与安全`/`任务与备份`/`变更审核`/`管理`），浅/深 Zinc + Teal 双主题、100% 中英双语（自动检测 `navigator.language`）、`⌘K` 检索、`g *` 快捷键与 `<=768px` 移动端卡片表格。
- **6 类内置计划任务**：原生支持 `shell`、`backup_site`、`backup_db`、`url_curl`、`clean_logs` 与 `renew_ssl`，状态文件与声明配置解耦并记录逐次运行输出。
- **站点高级特性与访问统计**：真实 `caddy`/`nginx` 驱动（校验+重载失败自动回滚，缺少二进制诚实回退 `dryrun`），支持多上游负载均衡、重定向、IP 黑白名单、`basic_auth`、gzip 压缩、限流、自定义片段，以及混合 Nginx combined + Caddy JSON 访问分析（`internal/proxy/accesslog.go`）。
- **ACME / Let's Encrypt v2 自动化证书**：纯标准库 RFC 8555 ES256 JWS 客户端（`internal/acme`），原生支持 `/.well-known/acme-challenge/{token}` HTTP-01、手动 DNS-01 与 Cloudflare 保险库令牌、续签日志、实时 `crypto/tls` 探测、PEM 导入与 ECDSA 自签发。
- **数据库管理（`#/databases`，`internal/dbmgr`）**：支持 MySQL / MariaDB / PostgreSQL / Redis / SQLite，密码隔离进 `secrets/`，SQL/Redis 工作台默认只读，支持库级账号创建与 `0600` gzip + SHA-256 导出备份（缺失客户端时诚实回退提示）。
- **Docker 探索与 24 款离线应用商店**：全宽 Stack 行与分段 `Up`/`Restart`/`Down` 按钮、`+ 创建网络`/`+ 创建卷`、容器/镜像/卷/网络/`df`/`prune`、纯 Go `docker run` → Compose 转换器，以及**24 款双语离线模板**（新增 `mongodb`、`rabbitmq`、`traefik`、`nextcloud`、`alist`、`phpmyadmin`、`adminer`、`syncthing`）。
- **SSH 加固、Fail2ban 与系统工具箱（`#/security`，`internal/syssec`）**：`sshd_config` Diff/备份/`sshd -t` 校验、`authorized_keys` 增删、Fail2ban 状态与解封、活跃会话、`/etc/hosts` Diff 编辑及 Hostname/DNS/Timezone/Swap/Kernel 工具箱。
- **文件管理器完整对标**：多选批量复制/移动/压缩（`.tar.gz`/`.zip`）、`.keel-trash` 回收站恢复/清空、防 tar-slip/zip-slip 安全解压、防 SSRF 远程 URL 拉取、符号链接隔离、`409 revision_conflict` 冲突保护与 32 MiB 上传上限。
- **纯 Go Linux PTY 与快捷命令片段**：零 CGO 原生 Linux PTY（`pty_linux.go`），非 Linux 主机优雅回退 `pipe` 模式（通过 `/api/v1/meta/capabilities` 诚实报告 `pty_available`），内置快捷命令片段栏、白名单诊断与增量 SSE 日志流。
- **真实防火墙、告警、MCP 与流式备份**：`nft`/`ufw`/`iptables`/`dryrun` 驱动与 60s Deadman 回滚，`1m`–`24h` 联动 SVG 图表与 Webhook/Slack/Discord/Telegram 告警（IP 锁定 SSRF 防护），**20 工具 MCP**（`17`/`18`/`18`/`20`，新增只读 `keel_database` 与 `keel_security`；6 资源/4 模板/6 Prompt/LIFO 回滚），流式 `KEELENC2` 加密备份（兼容 `KEELENC1`），纯 JS 离线 TOTP 二维码与多用户 RBAC。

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
