<div align="center">

<img src="./docs/assets/logo.svg" alt="Keel" width="80" />

# Keel

**透明 · 可回滚 · 默认安全 · 适合人与 AI Agent 协作**

基于纯文件的开源服务器控制面——无数据库锁定、无额外面板依赖，为人与 AI 自动化提供可验证的安全边界。

[![CI](https://github.com/Bistutu/keel/actions/workflows/ci.yml/badge.svg)](https://github.com/Bistutu/keel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Bistutu/keel)](https://github.com/Bistutu/keel/releases)
[![License](https://img.shields.io/badge/License-Apache--2.0-0d9488.svg)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-059669.svg)](#文档索引)

[快速开始](#快速开始) · [官网](https://bistutu.github.io/keel/) · [在线文档](https://bistutu.github.io/keel/docs.html) · [入门指南](./docs/GETTING_STARTED.md) · [MCP 指南](./docs/MCP.md) · [API](./docs/API.md) · [安全模型](./docs/SECURITY.md) · [English](./README.md)

</div>

Keel **v1.3.0** 打包为单个静态 Go 二进制（`CGO_ENABLED=0`），**零第三方 Go 依赖**，**零运行时 npm 依赖**。运行控制面本身不需要额外安装 Postgres、Redis、Python 或其他后台守护进程。所有站点、Compose 应用、`systemd` 服务、防火墙规则和计划任务均以人类可读的标准文件落盘——**随时停用或卸载 Keel，线上服务照常运行**。

<div align="center">
<table>
  <tr>
    <td><img src="./docs/assets/overview-light.png" alt="Keel 主机总览与服务关系" width="310" /></td>
    <td><img src="./docs/assets/acme-card-ui.png" alt="Keel 站点管理与 ACME 证书签发" width="310" /></td>
    <td><img src="./docs/assets/backups-drift-dark.png" alt="Keel SSH 漂移检测与版本回滚" width="310" /></td>
  </tr>
  <tr>
    <td align="center"><sub>总览、监控指标与服务关系（浅色）</sub></td>
    <td align="center"><sub>站点反向代理与 ACME 自动证书</sub></td>
    <td align="center"><sub>SSH 漂移检测与版本回滚（深色）</sub></td>
  </tr>
</table>
</div>

## 为什么选择 Keel？

| 维度 | 传统面板 / 重型 PaaS | **Keel v1.3.0** |
| :--- | :--- | :--- |
| **配置真相源** | 黑盒内部数据库，难迁移 | **纯标准文件** + 可选本地 Git 同步 |
| **SSH 手改兼容** | 下次保存静默覆盖 | **SHA-256 漂移检测**，一键采纳或回滚 |
| **变更安全** | 直接覆盖线上配置 | **校验 → Diff → 快照 → 原子替换** |
| **防火墙防失联** | 误配规则易锁死 SSH | **受保护端口 + `keel_docker_guard` + 60s Deadman 自动回滚** |
| **AI / MCP 协作** | 直接开放 Shell 或无审核写入 | **默认 `propose_only` 提案队列、24h 过期与 LIFO 批量回滚** |
| **面板依赖负担** | 依赖数据库、缓存及多套运行时 | **单个静态二进制，`0` 外部依赖** |
| **开源协议** | 常见 GPL/AGPL、商业混源或强制云登录 | **纯 Apache-2.0，无功能阉割或强制云账号** |

## 核心亮点

- **零锁定，纯文件驱动**：反向代理配置（`Caddyfile` / Nginx server 块）、Docker Compose、`systemd` 单元、防火墙规则与定时任务都保存为标准文件，随时可用 SSH 直接查看、修改或纳入本地 Git 版本管理。
- **变更可预览、可回滚**：所有受管配置在应用前都会执行语法校验（`caddy validate`、`nginx -t`、`nft -c`、`sshd -t -f`）、生成统一 Diff、保存内容寻址快照并原子写入；在 SSH 中手动改过的文件会通过 SHA-256 漂移检测提示，由你决定采纳还是回滚。
- **防失联安全机制**：防火墙修改强制校验受保护端口（默认 `[22, 8090]`），通过 `keel_docker_guard` 防止容器端口绕过宿主机规则，并在生效后启动持久化的 60 秒 Deadman 定时器——未确认即自动恢复上一版本。
- **为 AI Agent 设计的受控协作**：内置双传输 MCP 服务（`keel mcp` stdio 与 `POST /mcp` HTTP），提供 **20 个分组工具**、**13 个静态资源**、**6 个 URI 模板**与 **6 个 Prompt**。默认以 `propose_only` 接入，密钥读取（`read_sensitive`）与提案权限相互隔离；高风险操作需显式确认，多步变更失败时按严格 LIFO 顺序自动补偿回滚。
- **覆盖上线到日常运维的完整工作流**：
  - **站点与 HTTPS**：支持 Caddy/Nginx 反向代理、多上游负载均衡、重定向、IP 黑白名单、`basic_auth`、gzip、Nginx 真实限流、访问日志统计，以及 Let's Encrypt v2 ACME 签发与自动续签（`http-01` / `dns-01` 支持 Cloudflare、阿里云 DNS、DNSPod，默认先走 staging 环境防止误触限流）。
  - **容器、应用与系统服务**：直连 `/var/run/docker.sock` HTTP/1.1（自动回退 CLI）、Docker Compose 编排、容器/镜像/卷/网络/`df`/`prune` 管理、`docker run` 转 Compose 工具、原生 `systemd` 服务管理，以及 **24 款离线内置应用模板**（覆盖 10 个分类）。
  - **数据库管理**：支持 MySQL、MariaDB、PostgreSQL、Redis 与 SQLite，密码隔离存入保险库，查询工作台默认只读，支持库级账号创建与流式 `0600` gzip + SHA-256 导出备份。
  - **安全加固与权限**：`sshd_config` Diff/备份/`sshd -t`、`authorized_keys` 管理、Fail2ban 状态与解封、活跃会话、`/etc/hosts` 编辑、多用户 RBAC（`admin`/`operator`/`viewer`）、TOTP 双因素认证、防篡改 SHA-256 审计哈希链及敏感接口 `sessionOnly` 隔离。
  - **备份、计划任务与监控**：6 类内置定时任务（`shell`、`backup_site_config`、`backup_db`、`url_curl`、`clean_keel_logs`、`renew_ssl`），流式分块加密备份 `KEELENC2`（兼容读取 `KEELENC1`）、S3 异地灾备与两阶段安全恢复，主机监控、主动 HTTP/TCP 拨测与 **9** 类告警规则、**9** 种通知通道（Webhook / Slack / Discord / Telegram / 钉钉 / 飞书 / 企业微信 / Bark / Ntfy），隔离文件管理器（回收站、批量操作、安全解压）、白名单诊断控制台、受控 `xterm.js` WebSocket 终端与实时 SSE 日志流。
- **诚实的驱动探测**：当宿主机未安装 `caddy`、`nginx`、`docker`、`nft`、`ufw`、`iptables`、`systemctl` 或数据库客户端时，Keel 会明确返回 `dry_run: true`，绝不伪造成功。

完整技术规格（内置资源体积、`KEELENC2` 二进制格式、SSRF 防护、本地仿真测试框架与代码模块分布）请参阅 [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md)。

## 快速开始

### 从源码构建

```bash
git clone https://github.com/Bistutu/keel.git
cd keel
make build

# 可选：生成演示数据（站点、Compose 应用、SSH 漂移与待审 AI 提案）
./dist/keel seed --data ./data

# 环境体检（检查驱动、权限、TLS 目录与端口占用）
./dist/keel doctor --data ./data

# 默认仅绑定本机回环地址，远程建议通过 SSH 隧道或 Tailscale 访问
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

或使用 `go install`：

```bash
go install github.com/Bistutu/keel/cmd/keel@latest
keel serve --data ./data --addr 127.0.0.1:8090
```

打开 `http://127.0.0.1:8090` 创建管理员账号（无弱默认密码）。若绑定到非回环地址，需提供 `KEEL_SETUP_TOKEN`（未设置时启动会向 `stderr` 输出一次性随机初始化令牌）。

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

HTTP Bearer 令牌配置及全部 **20 个工具**、**13 个静态资源**、**6 个 URI 模板**与 **6 个 Prompt** 说明见 [docs/MCP.md](./docs/MCP.md)。

### Docker

```bash
# 直接拉取多架构 GHCR 镜像（linux/amd64、linux/arm64、linux/arm/v7；非 root UID 10001）
docker run -d --name keel -p 127.0.0.1:8090:8090 -v keel-data:/data ghcr.io/bistutu/keel:latest

# 或从源码本地构建（默认 Alpine，亦支持非 root scratch 精简镜像）
docker build -t keel:local .
docker build --target runtime-minimal -t keel:minimal .
```

推荐参考加固版 [docker-compose.yml](./docker-compose.yml)（`read_only: true`、`cap_drop: [ALL]`、回环映射、日志轮转及可选 `--profile docker-proxy`）。

### 一键安装脚本（Linux / macOS）

```bash
sh scripts/install.sh --dry-run
sh scripts/install.sh --service systemd --profile safe --dry-run
sudo sh scripts/install.sh --upgrade --service systemd --profile safe   # 自动重启、健康检查与失败回滚
sudo sh scripts/install.sh --rollback                                   # 一键回滚至 keel.prev
sh scripts/install.sh --uninstall                                       # 保留受管数据与正在运行的服务
```

更多安装方式与反向代理配置请查看 [docs/GETTING_STARTED.md](./docs/GETTING_STARTED.md) 和 [docs/CONFIGURATION.md](./docs/CONFIGURATION.md)。

## CLI 命令一览

```text
keel serve          [--data ./data] [--addr 127.0.0.1:8090] [--allow-shell] [--deadman 60] [--setup-token ...]
keel mcp            [--data ./data] [--scope propose_only|read_only|read_sensitive|operator] [--addr ...]
keel status         [--data ./data] [--json]
keel doctor         [--data ./data] [--addr 127.0.0.1:8090] [--json]
keel healthcheck    [--addr 127.0.0.1:8090] [--timeout 3s]
keel reset-password [--data ./data] [--user admin] [--password-env KEEL_NEW_PASSWORD]
keel service        print-unit [--data /etc/keel] [--addr 127.0.0.1:8090] [--user root] [--profile safe|operator]
keel upgrade        [--version latest] [--install-dir /usr/local/bin] [--repo Bistutu/keel] [--dry-run]
keel plan           list|show|approve|reject|rollback [--data ./data] [--confirm-high-risk] [id] [reason]
keel revisions      [--data ./data] [--target ...]
keel rollback       <revision-id> [--data ./data]
keel drift          [--data ./data]
keel backup         [--data ./data] [--policy pol-default] [--passphrase-env KEEL_BACKUP_KEY]
keel audit          verify [--data ./data] [--full] [--json]
keel token          create|list|revoke [--data ./data] [--name n] [--scope s] [--ttl 0] [id]
keel seed           [--data ./data]
keel version        [--verbose|--json]
```

## 测试与回归

```bash
# 一键回归（零依赖检查、CSP/链接/文档同步校验、gofmt、go vet、-race 测试、前端单测、install.sh 演练、跨平台构建）
./scripts/regression.sh
```

- **Go 包**：共 `24` 个包（`cmd/keel`、`web` 与 `22` 个 `internal/*` 包，含本地仿真框架 `internal/testsim`），全部通过 `-race` 测试且零第三方依赖。
- **前端测试**：`node --test --test-concurrency=1 web/tests/*.test.mjs`
- **仿真与浏览器 E2E**：`make test-sim`、`make test-e2e`
- **基准测试**：`make bench`

## 文档索引

可通过 [Keel 在线文档门户](https://bistutu.github.io/keel/docs.html) 或直接点击下方仓库文档阅读：

- [docs/README.md](./docs/README.md) — 文档导航与角色阅读路径
- [docs/GETTING_STARTED.md](./docs/GETTING_STARTED.md) — 安装与前 10 分钟快速上手
- [docs/CONFIGURATION.md](./docs/CONFIGURATION.md) — CLI 参数、环境变量、数据目录与反向代理配置
- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) — Config-as-Source 架构、变更流水线、`KEELENC2` 与技术规格
- [docs/API.md](./docs/API.md) — 完整 REST / SSE / WebSocket API 参考
- [docs/MCP.md](./docs/MCP.md) — MCP 接入、20 个工具、13 个静态资源、6 个模板与 6 个 Prompt
- [docs/SECURITY.md](./docs/SECURITY.md) — 安全模型、`sessionOnly` 边界、SSRF 防护与威胁模型
- [docs/OPERATIONS.md](./docs/OPERATIONS.md) — `systemd`、升级、加密备份、漂移与告警运维手册
- [docs/TROUBLESHOOTING.md](./docs/TROUBLESHOOTING.md) — 故障排查与常见问题

## 参与贡献与许可

欢迎提交 Issue 与 Pull Request，详见 [CONTRIBUTING.md](./CONTRIBUTING.md)、[CHANGELOG.md](./CHANGELOG.md) 与 [SECURITY.md](./SECURITY.md)。

本项目基于 [Apache License 2.0](./LICENSE) 开源。
