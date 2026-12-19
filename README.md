# Keel

**透明、可回滚、默认安全、为人与 AI Agent 协作而生的无侵入服务器控制面。**

*A transparent, rollback-safe, agent-ready, zero-lock-in open-source server control panel.*

- **License:** Apache-2.0（单一纯净协议，无闭源商业补丁目录）
- **Core Runtime:** Go 1.23+ 单二进制（`CGO_ENABLED=0`，**零第三方 Go 依赖**，内嵌零运行时依赖 Web UI）
- **Default Bind:** `127.0.0.1:8090`（拒绝默认公网裸奔，推荐 SSH 隧道 / Tailscale / WireGuard）

## 为什么选择 Keel？

| 维度 | 传统面板 / 重型 PaaS | **Keel** |
| :--- | :--- | :--- |
| **真相源** | SQLite / Postgres 黑盒，面板坏了难迁移 | **Config-as-Source**：标准文件 + 可选本地 Git，卸载面板服务照跑 |
| **SSH 手改兼容** | 静默覆盖手动改动 | **SHA-256 漂移检测** + 一键采纳或回滚 |
| **变更安全** | 直接覆盖配置 | **Stage → Validate → Unified Diff → Snapshot → Fsync+Rename** |
| **防火墙防失联** | 易误封 SSH 锁死机器 | **端口白名单 + 乐观锁 + DOCKER-USER 护栏 + 60s Deadman 自动回滚** |
| **AI / MCP** | 托管外部 MCP 或请求内 `confirm: true` 自确认 | **13 个精简工具 + `read_sensitive` 隔离 + 服务端人工 Diff 审批队列** |
| **运行时负担** | 需要 PG / Redis / Flask / 8GB 前端构建 | **单个 ~8MB 静态二进制，零外部依赖** |

## 快速开始

```bash
# 构建单二进制（无需联网、无需 node_modules）
make build

# （可选）填充演示站点、Compose Stack、SSH 漂移与待审 AI 提案
./dist/keel seed --data ./data

# 启动控制面（默认仅绑定本机回环地址）
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

## v1.0 新增产品与性能特性

- **后台采样环形缓冲 + Drift TTL 缓存**：60 点 CPU/内存趋势 SVG Sparkline，`/api/v1/overview` 热缓存响应达亚毫秒级。
- **Gzip 传输压缩 + ETag `304` 缓存协商**：嵌入式静态资源极速加载。
- **服务路由拓扑图**：自动映射 `域名 → Caddy/Nginx → 上游/Stack/systemd → 监听端口`，标出未监听异常端口，并支持一键 HTTP 上游探测（`/api/v1/sites/{name}/probe`）。
- **双模式 Diff 对比器**：统一 / 并排（Side-by-Side）切换、真实行号、`+N / -M` 统计与一键复制。
- **真实 Cron 调度器与可逆备份恢复**：5 字段表达式匹配、自动保留策略裁剪、恢复前预检文件清单与前置安全快照备份（防 tar slip）。
- **会话管理与密码轮换**：列出活跃会话、一键踢出其他设备、Webhook 变更地址防密钥复用（`secret_target_changed`）。

打开 `http://127.0.0.1:8090` 完成首次管理员初始化（无弱默认密码）。

### 接入 AI Agent（MCP 协议）

将以下配置加入 Claude Code / Cursor / Codex / Antigravity：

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

默认 `propose_only` 权限下，AI **只能诊断状态与提交带 Diff 的 Change Plan**，不能直接修改服务器，也不能读取 `.env` 密钥明文。详见 [docs/MCP.md](docs/MCP.md)。

## 常用 CLI 命令

```bash
keel serve      [--data ./data] [--addr 127.0.0.1:8090] [--allow-shell] [--deadman 60]
keel mcp        [--data ./data] [--scope propose_only|read_only|read_sensitive|operator]
keel status     [--data ./data] [--json]
keel plan       list|show|approve|reject [--data ./data] [id] [reason]
keel revisions  [--data ./data] [--target ...]
keel rollback   <revision-id> [--data ./data]
keel drift      [--data ./data]
keel backup     [--data ./data] [--passphrase-env KEEL_BACKUP_KEY]
keel token      create|list [--data ./data] [--name n] [--scope s]
keel version
```

## 文档

- [架构设计 (docs/ARCHITECTURE.md)](docs/ARCHITECTURE.md)
- [REST API 参考 (docs/API.md)](docs/API.md)
- [MCP 接入指南 (docs/MCP.md)](docs/MCP.md)
- [安全模型 (docs/SECURITY.md)](docs/SECURITY.md)

## 开源许可

[Apache License 2.0](LICENSE)
