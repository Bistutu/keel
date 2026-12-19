# Changelog

All notable changes to Keel are documented in this file.

## [1.0.0] - 2026-12-19

First public open-source release under **Apache-2.0**.

### Added
- Zero-dependency Go 1.23+ single-binary server control plane (`CGO_ENABLED=0`, ~7 MB) with embedded 132 KB strict-CSP Web UI (Light & Dark themes, 中文 / English, `⌘K` Command Palette).
- **Config-as-Source** storage with SHA-256 content-addressed revisions, one-click rollback, SSH drift detection & adopt, optional local Git sync, and append-only `audit/events.jsonl`.
- Dual-dialect reverse proxy generator (`Caddyfile` default + `Nginx`), upstream HTTP latency probe, and strict injection validation.
- Hybrid `Docker Compose` + native `systemd` management with `.env` masking and `read_sensitive` scope isolation.
- Declarative firewall engine with mutex serialization, optimistic concurrency (`409 rule_stale`), `DOCKER-USER` guard rendering, and persisted 60s Deadman auto-rollback.
- **13-tool grouped MCP server** (`keel mcp` stdio + `POST /mcp` HTTP) with human-approval Change Plan queue and readable JSON payloads.
- Background 60-point telemetry sampler (`0.45 ms/op` cached `/api/v1/overview`), SVG trend sparklines, service routing topology graph, dual Unified/Side-by-Side Diff viewer.
- Pure-stdlib `tar.gz` and AES-256-GCM (`KEELENC1`) encrypted backups, dry-run restore preview with safety pre-restore backup, and 5-field cron scheduler with retention pruning.
- Active session management, password rotation, RFC 6238 TOTP 2FA, gzip + ETag `304`, and `keel seed` demo command.
- Lightweight non-blocking CI/CD, multi-platform Release workflow, GitHub Pages landing page, and unified `./scripts/regression.sh`.
