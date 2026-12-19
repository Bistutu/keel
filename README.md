<div align="center">

<img src="./docs/assets/logo.svg" alt="Keel" width="80" />

# Keel

**Transparent. Reversible. Agent-ready.**

A zero-lock-in, zero-dependency open-source server control plane for humans and AI agents.

[![CI](https://github.com/Bistutu/keel/actions/workflows/ci.yml/badge.svg)](https://github.com/Bistutu/keel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Bistutu/keel)](https://github.com/Bistutu/keel/releases)
[![License](https://img.shields.io/badge/License-Apache--2.0-0d9488.svg)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-059669.svg)](#architecture--design)

[Quick Start](#quick-start) · [Website](https://bistutu.github.io/keel/) · [MCP Guide](./docs/MCP.md) · [API](./docs/API.md) · [Architecture](./docs/ARCHITECTURE.md) · [Security](./docs/SECURITY.md) · [简体中文](./README_ZH.md)

</div>

Keel **v1.1.2** is a lightweight, non-intrusive server control panel shipped as a **single static Go binary** (`CGO_ENABLED=0`, **zero third-party Go dependencies**, **zero runtime npm dependencies**). Its strict-CSP embedded UI weighs **`125.1 KiB` gzipped total** (`52.4 KiB` boot shell + **17** lazy-loaded ES2022 views, 100% EN/ZH parity with `navigator.language` auto-detect). Every site, Compose stack, systemd unit, firewall rule, and scheduled task lives as plain human-readable files on disk — **uninstall Keel anytime and your services keep running**.

<div align="center">
<table>
  <tr>
    <td><img src="./docs/assets/overview-light.png" alt="Keel Overview (Light)" width="310" /></td>
    <td><img src="./docs/assets/acme-card-ui.png" alt="Keel Elevated Card UI & ACME (v1.1.2)" width="310" /></td>
    <td><img src="./docs/assets/backups-drift-dark.png" alt="Keel Drift & Revisions (Dark)" width="310" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Overview, Tiered Metrics &amp; Topology (Light)</sub></td>
    <td align="center"><sub>Elevated Card UI &amp; ACME / Certs (v1.1.2)</sub></td>
    <td align="center"><sub>SSH Drift Detection &amp; Revisions (Dark)</sub></td>
  </tr>
</table>
</div>

## Why Keel?

| Dimension | Legacy Panels / Heavy PaaS | **Keel v1.1.2** |
| :--- | :--- | :--- |
| **Source of truth** | Opaque SQLite / Postgres DB; hard to migrate | **Config-as-Source**: plain files + optional local Git sync |
| **Manual SSH edits** | Silently overwritten on next save | **SHA-256 drift detection** with one-click Adopt or Rollback |
| **Change safety** | Direct overwrite in place | **Stage → Validate → Diff v2 → Snapshot → Atomic Rename** |
| **Firewall lock-out** | Easy to cut off SSH permanently | **Real `nft`/`ufw`/`iptables` drivers + Protected ports + `DOCKER-USER` guard + 60s Deadman rollback** |
| **AI / MCP workflow** | Request-level `confirm: true` or external hosting | **20 grouped tools + 6 Resources + 4 URI templates + 6 Prompts + LIFO batch rollback** |
| **Footprint** | PG / Redis / Flask / heavy SPA bundle | **Single static Go binary, `0` Go/npm deps, `125.1 KiB` gz UI (`52.4 KiB` boot shell)** |
| **License** | Often GPL, AGPL, proprietary split, or non-OSI | **Pure Apache-2.0** |

## What's in v1.1.2

- **Elevated Card UI & Minimalist Copy (17 Lazy Views)**: Clean elevated card aesthetic with natural jargon-free sidebar labels (`服务关系`/`网站`/`容器`/`系统服务`/`文件`/`终端`/`SSH 与安全`/`任务与备份`/`变更审核`/`管理`), Light & Dark Zinc + Teal themes, 100% EN / 中文 parity (`navigator.language` auto-detect), `⌘K` search, `g *` chords, and `<=768px` card tables.
- **6 Built-In Cron Task Types**: First-class `shell`, `backup_site`, `backup_db`, `url_curl`, `clean_logs`, and `renew_ssl` tasks with declarative state separation and per-run JSONL output history.
- **Sites, Reverse Proxy Parity & Access Stats**: Real `caddy` / `nginx` drivers (`validate` + `reload` with auto-rollback on error and honest `dryrun` fallback), multi-upstream LB, redirects, IP allow/deny, `basic_auth`, gzip compression, rate-limiting, custom snippets, and mixed Nginx combined + Caddy JSON access analytics (`internal/proxy/accesslog.go`).
- **ACME / Let's Encrypt v2 & SSL/TLS Certs**: Pure-stdlib RFC 8555 ES256 JWS client (`internal/acme`) with native `/.well-known/acme-challenge/{token}` HTTP-01, manual DNS-01 + Cloudflare vault token, renewal logs, live `crypto/tls` expiry inspection, PEM import, and ECDSA self-signed generation.
- **Database Manager (`#/databases`, `internal/dbmgr`)**: MySQL / MariaDB / PostgreSQL / Redis / SQLite with vaulted passwords, read-only SQL/Redis workbench by default, DB-scoped user creation, `0600` gzip + SHA-256 dumps, and honest CLI fallback when client binaries are absent.
- **Docker Explorer, Compose & 24-App Offline Store**: Full-width Stack rows with segmented `Up`/`Restart`/`Down`, `+ Create Network` / `+ Create Volume`, images/volumes/networks/`df`/`prune`, pure-Go `docker run` → Compose converter, and **24 bilingual offline embedded templates** (added `mongodb`, `rabbitmq`, `traefik`, `nextcloud`, `alist`, `phpmyadmin`, `adminer`, `syncthing` alongside `nginx`, `caddy`, `postgresql`, `redis`, `mariadb`, `mysql`, `uptime-kuma`, `gitea`, `minio`, `vaultwarden`, `prometheus`, `grafana`, `n8n`, `memos`, `wordpress`, `portainer`).
- **SSH Hardening, Fail2ban & Toolbox (`#/security`, `internal/syssec`)**: `sshd_config` diff/backup/`sshd -t`, `authorized_keys` CRUD, Fail2ban status & unban, active host sessions, `/etc/hosts` diff editor, plus Hostname/DNS/Timezone/Swap/Kernel inspection.
- **File Manager Parity**: Multi-select batch copy/move/compress (`.tar.gz`/`.zip`), `.keel-trash` soft-delete/restore/empty, tar-slip/zip-slip safe extract, SSRF-guarded remote URL fetch, symlink jail, `409 revision_conflict` writes, and 32 MiB bounded uploads.
- **Pure-Go Linux PTY & Quick Command Snippets**: Zero-CGO native Linux PTY (`pty_linux.go`) with graceful `pipe` fallback on non-Linux hosts (`pty_available` reported honestly via `/api/v1/meta/capabilities`), Quick Command Snippets bar, allow-list diagnostic console, and delta SSE log streaming.
- **Real Firewall, Alerts & Tiered Telemetry**: Pluggable `nftables` / `ufw` / `iptables` / `dryrun` drivers with hooked `keel_docker_guard`, IPv6 `ip6 saddr`, 60s Deadman auto-rollback, interactive SVG charts (`1m`–`24h`), processes & OS updates (`apt`/`dnf`/`apk`), and **Webhook / Slack / Discord / Telegram** alerts with IP-pinned SSRF protection.
- **AI-Native MCP & Streaming Backups**: Dual transport (`keel mcp` + `POST /mcp`, protocol negotiation `2024-11-05`/`2025-03-26`/`2025-06-18`), **20 scoped tools** (`17`/`18`/`18`/`20`, adding read-only `keel_database` & `keel_security`), **6 Resources**, **4 URI templates**, **6 Prompts**, multi-step `steps[]` LIFO rollback, streaming `KEELENC2` AES-256-GCM backups (reads `KEELENC1`), drift-free cron history, `secrets/` vault, `KEEL_SETUP_TOKEN`, `sessionOnly` routes, pure-JS TOTP QR, and multi-user RBAC.

## Quick Start

### From Source

```bash
git clone https://github.com/Bistutu/keel.git
cd keel
make build

# Optional: populate realistic demo data (sites, Compose stack, drift & AI proposal)
./dist/keel seed --data ./data

# Verify host binaries, permissions, firewall/proxy drivers & port availability
./dist/keel doctor --data ./data

# Starts on loopback by default (use SSH tunnel / Tailscale for remote access)
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

Or via `go install`:

```bash
go install github.com/Bistutu/keel/cmd/keel@latest
keel serve --data ./data --addr 127.0.0.1:8090
```

Open `http://127.0.0.1:8090` to create your administrator account (no weak default password). If binding to a non-loopback interface, pass `KEEL_SETUP_TOKEN` (otherwise Keel prints a random one-time setup token to `stderr`).

### Connect Claude Code / Cursor / Codex / Antigravity (MCP)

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

See [docs/MCP.md](./docs/MCP.md) for HTTP Bearer token setup, all **20 tools**, **6 Resources**, **4 URI templates**, and **6 Prompts**.

### Docker

```bash
# Default Alpine runtime (includes ca-certificates, tzdata, git)
docker build -t keel:local .
docker run -d --name keel -p 127.0.0.1:8090:8090 -v keel-data:/data keel:local

# Or minimal scratch target
docker build --target runtime-minimal -t keel:minimal .
```

See [docker-compose.yml](./docker-compose.yml) for a hardened compose example (`read_only`, `cap_drop: ALL`, loopback bind).

### Installer Script (Linux / macOS)

```bash
sh scripts/install.sh --dry-run
sh scripts/install.sh --service systemd --profile safe --dry-run
sh scripts/install.sh --uninstall   # leaves managed site/stack/service configs intact
```

## CLI Reference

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

## Testing & Verification

```bash
# Full regression suite (0-dep audit, strict CSP/zero-CDN/link audit, gofmt, vet, -race tests, web tests, install.sh dry-runs, cross-compile)
./scripts/regression.sh
```

- **Go packages**: `21` Go packages tested with `-race`, zero external dependencies (`go list -m all` outputs strictly `github.com/Bistutu/keel`)
- **Web unit tests**: `node --test --test-concurrency=1 web/tests/ui-helpers.test.mjs web/tests/v101-core.test.mjs`
- **Benchmarks**: `make bench`

## Architecture & Design

- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) — Config-as-Source layout, `secrets/` vault, drivers & atomic batch pipeline
- [docs/API.md](./docs/API.md) — Complete REST, SSE & WebSocket API reference
- [docs/MCP.md](./docs/MCP.md) — Dual-transport MCP guide (20 tools, 6 resources, 4 templates, 6 prompts)
- [docs/SECURITY.md](./docs/SECURITY.md) — Threat model, `sessionOnly` boundaries, SSRF guard & honest limitations

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md).

Released under the [Apache License 2.0](./LICENSE).
