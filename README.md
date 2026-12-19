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

[Quick Start](#quick-start) · [Website](https://bistutu.github.io/keel/) · [MCP Guide](./docs/MCP.md) · [Architecture](./docs/ARCHITECTURE.md) · [Security](./docs/SECURITY.md) · [简体中文](./README_ZH.md)

</div>

Keel is a lightweight, non-intrusive server control panel shipped as a **single ~7 MB static Go binary** (`CGO_ENABLED=0`, **zero third-party Go dependencies**, **zero runtime npm dependencies**). Every site, Compose stack, systemd unit, firewall rule, and scheduled task lives as plain human-readable files on disk — **uninstall Keel anytime and your services keep running**.

<div align="center">
<table>
  <tr>
    <td><img src="./docs/assets/overview-light.png" alt="Keel Overview (Light)" width="460" /></td>
    <td><img src="./docs/assets/backups-drift-dark.png" alt="Keel Drift & Revisions (Dark)" width="460" /></td>
  </tr>
  <tr>
    <td align="center"><sub>Exception-first Overview, Sparklines & Service Topology (Light)</sub></td>
    <td align="center"><sub>SSH Drift Detection, Unified Diff & Revision Timeline (Dark)</sub></td>
  </tr>
</table>
</div>

## Why Keel?

| Dimension | Traditional Panels / Heavy PaaS | **Keel** |
| :--- | :--- | :--- |
| **Source of truth** | Opaque SQLite / Postgres DB; hard to migrate | **Config-as-Source**: plain files + optional local Git sync |
| **Manual SSH edits** | Silently overwritten on next save | **SHA-256 drift detection** with one-click Adopt or Rollback |
| **Change safety** | Direct overwrite in place | **Stage → Validate → Unified/Split Diff → Snapshot → Atomic Rename** |
| **Firewall lock-out** | Easy to cut off SSH permanently | **Protected ports + optimistic lock + `DOCKER-USER` guard + 60s Deadman auto-rollback** |
| **AI / MCP workflow** | Request-level `confirm: true` or external hosting | **13 concise grouped tools + `read_sensitive` isolation + human Diff approval queue** |
| **Footprint** | PG / Redis / Flask / 8 GB frontend build | **Single ~7 MB binary, 132 KB strict-CSP UI, `0.45 ms/op` cached overview** |
| **License** | Often GPL, proprietary split, or non-OSI | **Pure Apache-2.0** |

## Features (v1.0.0)

- **Config-as-Source Sites & Dual Proxy Dialects**: Renders clean `Caddyfile` (default auto-HTTPS) and `Nginx` configs with strict CRLF/delimiter injection checks, upstream latency probe, and equivalent native commands drawer.
- **Hybrid Runtime (Compose + systemd)**: First-class `docker-compose.yaml` management with `.env` secret masking (key names separated from values) alongside native `systemd` unit generation.
- **Service Topology & Telemetry**: 60-point background ring-buffer sampler powering SVG trend sparklines (`0.45 ms/op` cached `/api/v1/overview`), plus automatic `Domain → Proxy → Upstream → Port` routing graph flagging unlistening ports.
- **Declarative Firewall with Deadman Rollback**: Mutex-serialized mutations, optimistic concurrency (`409 rule_stale`), `DOCKER-USER` chain rendering, and persisted 60s auto-rollback timer across restarts.
- **AI-Native MCP Control Plane**: Dual transport (`keel mcp` stdio + `POST /mcp` HTTP) exposing 13 scoped tools (`read_only`, `read_sensitive`, `propose_only`, `operator`). Unauthorized tools are hidden from `tools/list`; `propose_only` tokens can never mutate the host directly.
- **Reversible Backups & Cron Scheduler**: Pure-stdlib `tar.gz` and AES-256-GCM (`KEELENC1`) encrypted archives, dry-run restore preview with safety pre-restore backup (tar-slip protected), and 5-field cron runner with retention pruning.
- **Security-First Defaults**: Loopback binding (`127.0.0.1:8090`), forced first-run admin setup, PBKDF2-HMAC-SHA256 (210k iterations), RFC 6238 TOTP 2FA, CSRF protection, active session management, jailed file editor, allow-listed diagnostic console, gzip + ETag `304`, and strict CSP (`0` inline styles / `0` inline scripts).

## Quick Start

### From Source

```bash
git clone https://github.com/Bistutu/keel.git
cd keel
make build

# Optional: populate a realistic demo workspace (sites, Compose stack, drift & AI proposal)
./dist/keel seed --data ./data

# Starts on loopback by default (use SSH tunnel / Tailscale for remote access)
./dist/keel serve --data ./data --addr 127.0.0.1:8090
```

Or via `go install`:

```bash
go install github.com/Bistutu/keel/cmd/keel@latest
keel serve --data ./data --addr 127.0.0.1:8090
```

Open `http://127.0.0.1:8090` to create your administrator account (no weak default password).

### Connect Claude Code / Cursor / Codex (MCP)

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

See [docs/MCP.md](./docs/MCP.md) for HTTP Bearer token setup and the complete 13-tool scope matrix.

### Docker

```bash
docker build -t keel:local .
docker run -d --name keel -p 127.0.0.1:8090:8090 -v keel-data:/data keel:local
```

## CLI Reference

```text
keel serve      [--data ./data] [--addr 127.0.0.1:8090] [--allow-shell] [--deadman 60]
keel mcp        [--data ./data] [--scope propose_only|read_only|read_sensitive|operator]
keel status     [--data ./data] [--json]
keel plan       list|show|approve|reject [--data ./data] [id] [reason]
keel revisions  [--data ./data] [--target ...]
keel rollback   <revision-id> [--data ./data]
keel drift      [--data ./data]
keel backup     [--data ./data] [--passphrase-env KEEL_BACKUP_KEY]
keel token      create|list [--data ./data] [--name n] [--scope s]
keel seed       [--data ./data]
keel version
```

## Testing & Verification

```bash
# Full regression suite (zero-dep audit, strict CSP audit, vet, -race unit + functional tests, web tests, CLI E2E, cross-compile)
./scripts/regression.sh
```

- **Unit tests**: 12 Go packages (`go test -race -count=1 ./...`) + 6 Web helper tests (`node --test web/tests/*.test.mjs`)
- **Functional & CLI tests**: `internal/server/server_test.go` (full HTTP/CSRF/MCP/security lifecycle) + `cmd/keel/main_test.go`
- **Benchmarks**: `go test -bench=BenchmarkOverviewCached -benchmem ./internal/server/...`

## Architecture & Design

- [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) — Config-as-Source layout & atomic change pipeline
- [docs/API.md](./docs/API.md) — REST API reference
- [docs/MCP.md](./docs/MCP.md) — MCP dual-transport setup & tool matrix
- [docs/SECURITY.md](./docs/SECURITY.md) — Threat model & defense-in-depth invariants

## Roadmap

- **v1.0 (Current)**: Single-binary control plane, Config-as-Source, atomic Diff/rollback, Deadman firewall, 13-tool MCP approval flow, topology, encrypted backups & restore, cron scheduler.
- **v1.1**: Real Linux `nftables` / `ufw` + `DOCKER-USER` live apply driver, WebAuthn/Passkey sign-in, ACME DNS-01 certificate lifecycle.
- **v1.2**: S3 / Cloudflare R2 / WebDAV backup targets, webhook alert dispatch, Git webhook compose redeploys.
- **v2.0**: Agentless SSH multi-node control + ~2.5 MB outbound-only Go metrics agent.

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md).

Released under the [Apache License 2.0](./LICENSE).
