<div align="center">

<img src="./docs/assets/logo.svg" alt="Keel" width="80" />

# Keel

**Transparent. Reversible. Agent-ready.**

An open-source server control plane built on plain files — no database lock-in, no external panel dependencies, and safe guardrails for both humans and AI agents.

[![CI](https://github.com/Bistutu/keel/actions/workflows/ci.yml/badge.svg)](https://github.com/Bistutu/keel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Bistutu/keel)](https://github.com/Bistutu/keel/releases)
[![License](https://img.shields.io/badge/License-Apache--2.0-0d9488.svg)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8.svg)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-059669.svg)](#documentation)

[Quick Start](#quick-start) · [Website](https://bistutu.github.io/keel/) · [Docs Portal](https://bistutu.github.io/keel/docs.html) · [Getting Started](./docs/GETTING_STARTED.md) · [MCP Guide](./docs/MCP.md) · [API](./docs/API.md) · [Security](./docs/SECURITY.md) · [简体中文](./README_ZH.md)

</div>

Keel **v1.3.0** ships as a single static Go binary (`CGO_ENABLED=0`) with **zero third-party Go dependencies** and **zero runtime npm dependencies**. You don't need Postgres, Redis, Python, or background daemons just to run your control panel. Every site, Compose stack, `systemd` unit, firewall rule set, and scheduled task lives as plain, human-readable files on disk — **uninstall Keel anytime and your services keep running**.

<div align="center">
<table>
  <tr>
    <td><img src="./docs/assets/overview-light.png" alt="Keel host overview and topology" width="310" /></td>
    <td><img src="./docs/assets/acme-card-ui.png" alt="Keel sites and ACME certificate management" width="310" /></td>
    <td><img src="./docs/assets/backups-drift-dark.png" alt="Keel SSH drift detection and revision rollback" width="310" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Overview, Metrics &amp; Topology (Light)</sub></td>
    <td align="center"><sub>Sites, Reverse Proxy &amp; ACME HTTPS</sub></td>
    <td align="center"><sub>SSH Drift Detection &amp; Rollback (Dark)</sub></td>
  </tr>
</table>
</div>

## Why Keel?

| Dimension | Legacy Panels / Heavy PaaS | **Keel v1.3.0** |
| :--- | :--- | :--- |
| **Source of truth** | Opaque internal database; hard to migrate | **Plain files on disk** + optional local Git sync |
| **Manual SSH edits** | Silently overwritten on the next save | **SHA-256 drift detection** with one-click Adopt or Rollback |
| **Change safety** | Writes directly over live configs | **Validate → Diff → Snapshot → Atomic Rename** |
| **Firewall lock-out** | One wrong rule can cut off SSH | **Protected ports + `keel_docker_guard` + 60s Deadman rollback** |
| **AI / MCP workflows** | Full shell access or unreviewed edits | **Scoped `propose_only` queue, 24h TTL & LIFO batch rollback** |
| **Panel footprint** | Separate DB, cache, runtime & heavy stack | **Single static binary, `0` external dependencies** |
| **License** | Often GPL/AGPL, commercial split, or cloud login | **Pure Apache-2.0, no feature gating or forced cloud** |

## Core Highlights

- **Zero lock-in, plain files first**: Reverse-proxy configs (`Caddyfile` / Nginx server blocks), Docker Compose stacks, `systemd` units, firewall rules, and cron schedules are stored as standard files you can inspect, edit over SSH, or sync to local Git.
- **Safe and reversible changes**: Changes validate before applying (`caddy validate`, `nginx -t`, `nft -c`, `sshd -t -f`), produce unified diffs, save content-addressed revision snapshots, and write atomically. Manual SSH edits are flagged via SHA-256 drift detection so you can adopt or revert them without surprises.
- **Built-in lock-out protection**: Firewall updates enforce protected management ports (default `[22, 8090]`), guard published Docker ports via `keel_docker_guard`, and arm a persisted 60-second Deadman timer that automatically restores prior rules if you lose connectivity.
- **AI-agent ready with human guardrails**: Dual-transport MCP server (`keel mcp` stdio + `POST /mcp` HTTP) exposes **20 scoped tools**, **13 static resources**, **6 URI templates**, and **6 prompts**. Agents default to `propose_only` — secrets (`read_sensitive`) stay isolated, high-risk approvals require explicit confirmation, and multi-step Change Plans roll back in strict LIFO order on failure.
- **Complete day-1 to day-2 server workflows**:
  - **Sites & HTTPS**: Caddy/Nginx reverse proxy with multi-upstream LB, redirects, IP allow/deny, `basic_auth`, gzip, real Nginx rate limiting, access-log analytics, and Let's Encrypt v2 ACME (`http-01` / `dns-01` via Cloudflare, AliDNS, or DNSPod, defaulting to staging until you opt into production) with background auto-renewal.
  - **Containers, Apps & Services**: Direct `/var/run/docker.sock` HTTP/1.1 client with CLI fallback, Docker Compose stack management, Docker Explorer (containers, images, volumes, networks, `df`, `prune`), `docker run` → Compose converter, native `systemd` units, and **24 offline embedded app templates** across 10 categories.
  - **Databases**: MySQL, MariaDB, PostgreSQL, Redis, and SQLite with vaulted passwords, read-only query workbench by default, DB-scoped user creation, and streaming `0600` gzip + SHA-256 dumps.
  - **Security & Access**: `sshd_config` diff/backup/`sshd -t`, `authorized_keys` CRUD, Fail2ban status & unban, active host sessions, `/etc/hosts` editor, multi-user RBAC (`admin`/`operator`/`viewer`), TOTP 2FA, tamper-evident SHA-256 audit hash chain, and `sessionOnly` boundaries on sensitive API routes.
  - **Operations & Recovery**: 6 built-in cron task types (`shell`, `backup_site_config`, `backup_db`, `url_curl`, `clean_keel_logs`, `renew_ssl`), streaming encrypted `KEELENC2` backups (reads legacy `KEELENC1`) with S3-compatible off-site DR and two-pass restore safety, tiered host metrics, active HTTP/TCP uptime probes, **9** alert rule types across **9** notification channels (Webhook, Slack, Discord, Telegram, DingTalk, Feishu, WeCom, Bark, Ntfy), jailed file manager (`.keel-trash`, batch ops, archive/extract), allow-list diagnostic console, gated `xterm.js` WebSocket PTY terminal, and live SSE logs.
- **Honest driver detection**: When optional OS tools (`caddy`, `nginx`, `docker`, `nft`, `ufw`, `iptables`, `systemctl`, DB CLIs) aren't installed, Keel explicitly reports `dry_run: true` instead of simulating success.

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for internal technical specifications (embedded asset sizes, `KEELENC2` binary layout, SSRF dialer, local simulation harness, and package breakdown).

## Quick Start

### From Source

```bash
git clone https://github.com/Bistutu/keel.git
cd keel
make build

# Optional: populate demo data (sites, Compose stack, drift & pending AI plan)
./dist/keel seed --data ./data

# Verify host binaries, permissions, drivers & port availability
./dist/keel doctor --data ./data

# Starts on loopback by default (use SSH tunnel / Tailscale for remote access)
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

Or via `go install`:

```bash
go install github.com/Bistutu/keel/cmd/keel@latest
keel serve --data ./data --addr 127.0.0.1:8090
```

Open `http://127.0.0.1:8090` to create your admin account (no weak default password). If binding to a non-loopback address, provide `KEEL_SETUP_TOKEN` (otherwise Keel prints a one-time setup token to `stderr`).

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

See [docs/MCP.md](./docs/MCP.md) for HTTP Bearer token setup, client configs, all **20 tools**, **13 static resources**, **6 URI templates**, and **6 prompts**.

### Docker

```bash
# Pull published multi-arch GHCR image (linux/amd64, linux/arm64, linux/arm/v7; non-root UID 10001)
docker run -d --name keel -p 127.0.0.1:8090:8090 -v keel-data:/data ghcr.io/bistutu/keel:latest

# Or build locally (runtime-alpine default, or non-root scratch runtime-minimal)
docker build -t keel:local .
docker build --target runtime-minimal -t keel:minimal .
```

See [docker-compose.yml](./docker-compose.yml) for a hardened compose setup (`read_only: true`, `cap_drop: [ALL]`, loopback bind, log rotation, and opt-in `--profile docker-proxy`).

### Installer Script (Linux / macOS)

```bash
sh scripts/install.sh --dry-run
sh scripts/install.sh --service systemd --profile safe --dry-run
sudo sh scripts/install.sh --upgrade --service systemd --profile safe   # auto-restarts, healthchecks & rolls back on failure
sudo sh scripts/install.sh --rollback                                   # instant restore of keel.prev
sh scripts/install.sh --uninstall                                       # preserves managed data and running services
```

For complete installation and reverse-proxy setup, read [docs/GETTING_STARTED.md](./docs/GETTING_STARTED.md) and [docs/CONFIGURATION.md](./docs/CONFIGURATION.md).

## CLI Reference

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

## Testing & Verification

```bash
# Full regression suite (0-dep audit, CSP/link/docs audit, gofmt, vet, -race tests, web tests, install.sh dry-runs, cross-compile)
./scripts/regression.sh
```

- **Go packages**: `24` packages (`cmd/keel`, `web`, and `22` `internal/*` packages including `internal/testsim`) tested with `-race` and zero third-party Go dependencies.
- **Web unit & view tests**: `node --test --test-concurrency=1 web/tests/*.test.mjs`
- **Local simulation & browser E2E**: `make test-sim`, `make test-e2e`
- **Benchmarks**: `make bench`

## Documentation

Browse online on the [Keel Docs Portal](https://bistutu.github.io/keel/docs.html) or directly in this repository:

- [docs/README.md](./docs/README.md) — Documentation hub & role-based navigation
- [docs/GETTING_STARTED.md](./docs/GETTING_STARTED.md) — Installation & first 10 minutes
- [docs/CONFIGURATION.md](./docs/CONFIGURATION.md) — CLI flags, env vars, storage layout & reverse proxies
- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) — Config-as-Source design, pipeline, `KEELENC2`, package map & technical specs
- [docs/API.md](./docs/API.md) — Complete REST, SSE & WebSocket API reference
- [docs/MCP.md](./docs/MCP.md) — MCP setup, 20 tools, 13 static resources, 6 URI templates & 6 prompts
- [docs/SECURITY.md](./docs/SECURITY.md) — Security model, `sessionOnly` boundary, SSRF guard & threat model
- [docs/OPERATIONS.md](./docs/OPERATIONS.md) — `systemd`, upgrades, encrypted backups, drift & alerts runbook
- [docs/TROUBLESHOOTING.md](./docs/TROUBLESHOOTING.md) — Diagnostics, common issues & FAQ

## Contributing & License

Contributions are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md), [CHANGELOG.md](./CHANGELOG.md), and [SECURITY.md](./SECURITY.md).

Released under the [Apache License 2.0](./LICENSE).
