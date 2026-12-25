# Changelog

All notable changes to Keel are documented in this file.

## [Unreleased]

- Ongoing post-`v1.3.0` maintenance and improvements.

## [1.3.0] - 2026-12-25

Major reliability, performance, UX craft, testing, and release-engineering milestone — keeping **zero third-party Go dependencies**, **zero runtime npm dependencies**, `CGO_ENABLED=0`, and pure **Apache-2.0** (`24` Go packages).

### UX Restraint, Modern Motion & Accessibility
- **Restrained UI & GPU Motion System (`web/dist/css/{tokens,app}.css`)**: Added semantic motion tokens (`--ease-out`, `--ease-in`, `--ease-spring`, `--dur-*`), smooth GPU-composited view/tab entrance (`.view-enter`), modal/drawer/popover `.is-closing` exits, toast `.is-leaving` exits, GPU-composited skeleton shimmers, tactile button feedback, refined focus halos, `-webkit-backdrop-filter` Safari parity, `100dvh` mobile viewport support, `44px` coarse-pointer touch targets, and full `prefers-reduced-motion: reduce` support.
- **P0/P1 Web UI Fixes**:
  - Eliminated permanent sidebar collapse lockout (`.shell.is-collapsed .sidebar-collapse-btn` stays visible with synced `aria-expanded`), duplicate `<h1>` landmarks, `[object HTMLButtonElement]` copy button interpolation in Docker `.env` & `docker run` converter, invisible empty-state CTA buttons (`emptyState({ actionHTML })`), missing `X-Keel-CSRF` header on XHR file uploads, `useUnsavedGuard` teardown leak in Files, duplicate header listeners and search focus loss in Alerts & Audit, and non-functional Logs wrap toggle.
  - Wired end-to-end cross-view workflows: canonical router alias resolution (`docker`, `stacks`, `processes`, `topology`), `sites?action=new`, pre-filled `Issue SSL` & `Add Probe`, `alerts?tab=rules&type=probe_down&target=<id>`, `security?tab=hosts`, backend-offline boot recovery card (`.boot-offline-card`), live `keel_theme_pref` (`system|light|dark`) sync across `prefers-color-scheme` and xterm.js, terminal `Ctrl+K` focus guard, SSE pause gating and jittered exponential backoff reconnect, and reusable `⋯` overflow menus + shared MCP Connect card + compact `.doctor-strip`.

### Backend Performance & Hot-Path Engineering
- **Server HTTP & Caching**: Bounded pre-serialized JSON + weak ETag `304` response cache on `/api/v1/overview` and `/api/v1/dashboard/snapshot` (**39x–72x faster**, **10.6x fewer allocs**), lock-free stack-formatted request IDs, pooled `gzipResponseWriter`, zero-alloc `queryParamFast`, cached `ListSites` & `loadCertMeta` validated by `store.MutationGen()`, embedded `Server.searchIndex` (fixing `*Server` leak), capped `64` SSE subscribers (`429`), coalesced WebSocket frames, and fixed terminal WS mode data race & goroutine joins.
- **Engine Speedups**: O(1) bitmask cron `NextRun` matcher (eliminating 527k-iteration brute-force stepping & impossible-date CPU DoS), pooled HTTP/1.1 keep-alive `/var/run/docker.sock` client with `sync.Pool` buffers, single-pass Linux `/proc` process scanner, zero-regex byte-slice Nginx/Caddy access-log parsers, `internal/store` stat-fingerprint cache + manifest WAL + incremental audit hash-chain verification, and pre-compressed `gzip-9` static asset serving.

### Reliability & Cross-Platform Compatibility
- **P0/P1 Operational Fixes**:
  - Fixed live HTTP-01 self-deadlock in `internal/acme` (separated `http01Mu` and released `m.mu` around network/DNS calls) + bounded `acme/renewals.jsonl` rotation.
  - Fixed silent `256 KiB` DB dump truncation in `internal/dbmgr` by streaming `StdoutPipe()` directly into `gzip.Writer` with atomic rename.
  - Fixed `internal/firewall` `iptables` renderer (`RenderIPTablesSave` for `iptables-restore`) and Linux `CAP_NET_ADMIN` effective-capability detection inside unprivileged containers.
  - Fixed `internal/tlsinfo` Let's Encrypt symlink resolution (`filepath.EvalSymlinks` + 60s TTL cache + macOS paths), `internal/syssec` non-root `sshd -t` fallback / bind-mounted `/etc/hosts` `EBUSY` handling / `/etc/localtime` timezone parsing, `runtime.IsSystemdLive()` detection, and `internal/alerts` in-memory event ring buffer.

### Panel Parity & Core Capabilities (Sprint 1–3 & Wave 1)
- **Audit Hash Chain**: SHA-256 tamper-evident chaining on `audit/events.jsonl` (`internal/store/audit_chain.go`), `keel audit verify [--data] [--full] [--json]` CLI, `GET /api/v1/audit/verify`, and Audit UI integrity verification.
- **Alerting, Uptime Probes & DNS-01 ACME**: Expanded alert rules to `9` types (adding `probe_down`) across `9` channels (`webhook`, `slack`, `discord`, `telegram`, `dingtalk`, `feishu`, `wecom`, `bark`, `ntfy`), added active `netguard`-guarded HTTP/TCP uptime probes (`internal/probes`), added pure-stdlib AliDNS POP & Tencent DNSPod TC3 DNS-01 providers + background ACME auto-renewal, and added real Nginx `limit_req_zone`/`limit_req` + site security presets.
- **S3 Off-Site DR & Extended Change Plans**: Pure-stdlib AWS SigV4 S3 off-site backup/download/delete/restore DR (`internal/backup/s3.go`), `backup_site_config` / `clean_keel_logs` cron tasks, Change Plans v2 (`alert_rule`, `schedule`, `hosts` + LIFO rollback), vendored `@xterm/xterm@6.0.0` + Linux `TIOCSWINSZ` PTY resize, `GET /api/v1/meta/doctor`, `POST /api/v1/drift/revert`, and MCP expansion to **20 tools**, **13 static resources**, **6 URI templates**, and **6 prompts**.

### Verification, CI/CD & Packaging
- **Zero-Dep Simulation & E2E Harness**: Added `internal/testsim` (in-process fake Docker Unix socket, S3 SigV4, RFC 8555 ACME/DNS, Webhook/Probe servers, and stateful PATH shims), `scripts/sim-shims/`, `tests/e2e/browser_e2e.py` (Playwright Chrome E2E across all views, dark/light, EN/ZH, mobile, and soak), and zero-dep Node DOM test suite (`web/tests/*.test.mjs`, **56/56 pass**, **79.6% V8 line coverage** across all 17 views).
- **Hardened Packaging & Enterprise CI/CD**: Fixed `Dockerfile` `TARGETVARIANT` ARMv7 builds, env-respecting `ENTRYPOINT ["/usr/local/bin/keel"]` + `CMD ["serve"]`, non-root `runtime-minimal` (UID `10001`), hardened `docker-compose.yml` (log rotation, limits, opt-in `--profile docker-proxy`), upgraded `scripts/install.sh` (`--upgrade` atomic swap + restart + healthcheck + auto-rollback, `--rollback`, `--addr`, non-root `--service none`, optional `-/etc/caddy -/etc/nginx`), and hardened `.github/workflows/{ci,release,pages}.yml` (Node-24 SHA-pinned actions, `govulncheck`, ARM64 + macOS test matrix, multi-arch GHCR publishing, SPDX SBOM & SLSA provenance attestations, `.github/release.yml`, and `.github/dependabot.yml`).

## [1.1.2] - 2026-12-19

### Added
- **MCP Tool Expansion (`18 → 20` tools)**: Added read-only `keel_database` (`drivers|connections|ping|databases|tables|query_readonly`) and `keel_security` (`ssh|ssh_keys|fail2ban|sessions|toolbox|hosts`) tools (`read_only=17`, `read_sensitive=18`, `propose_only=18`, `operator=20`).
- **Docs & Screenshot Sync**: Updated README, README_ZH, MCP guide, and landing page with refreshed elevated card UI / ACME screenshot (`acme-card-ui.png`).

## [1.1.1] - 2026-12-19

### Changed
- **Elevated Card UI & Minimalist Copy**: Refreshed visual polish and natural jargon-free Chinese/English sidebar labels (`服务关系`/`网站`/`容器`/`系统服务`/`文件`/`终端`/`SSH 与安全`/`任务与备份`/`变更审核`/`管理`).
- **6 Built-In Cron Task Types**: Added first-class `shell`, `backup_site`, `backup_db`, `url_curl`, `clean_logs`, and `renew_ssl` task execution and validation.

## [1.1.0] - 2026-12-19

Major feature-parity release delivering BT/1Panel-class everyday ops alongside Keel's Config-as-Source & AI-approval safety model — still **zero third-party Go deps**, **zero runtime npm deps**, `CGO_ENABLED=0`, and pure **Apache-2.0** (`21` Go packages tested with `-race`).

### Added
- **24 Bilingual App Store Templates (`internal/catalog`)**: Added `mongodb`, `rabbitmq`, `traefik`, `nextcloud`, `alist`, `phpmyadmin`, `adminer`, and `syncthing` plus `navigator.language` auto-detection.
- **Database Manager (`#/databases`, `internal/dbmgr`)**: MySQL / MariaDB / PostgreSQL / Redis / SQLite connections with vaulted passwords, read-only SQL/Redis workbench by default, DB-scoped user creation, `0600` gzip + SHA-256 dumps, and honest CLI fallback.
- **ACME / Let's Encrypt v2 (`internal/acme`)**: Pure-stdlib RFC 8555 ES256 JWS client, native `/.well-known/acme-challenge/{token}` HTTP-01 handler, manual DNS-01 + Cloudflare vault token, renewal scheduling, and logs.
- **SSH Hardening, Fail2ban & Toolbox (`#/security`, `internal/syssec`)**: `sshd_config` diff/backup/`sshd -t`, `authorized_keys` CRUD, Fail2ban status/unban, active sessions, `/etc/hosts` diff editor, and Hostname/DNS/Timezone/Swap/Kernel inspection.
- **Site Parity & Access Stats (`internal/proxy/accesslog.go`)**: Multi-upstream load balancing, redirects, IP allow/deny, `basic_auth`, gzip compression, rate-limiting, custom snippets, and mixed Nginx combined + Caddy JSON analytics.
- **File Manager Parity**: Multi-select batch copy/move/compress (`.tar.gz`/`.zip`), `.keel-trash` soft-delete/restore/empty, tar-slip/zip-slip safe extract, and SSRF-guarded remote URL fetch.
- **Pure-Go Zero-CGO Linux PTY (`internal/server/pty_linux.go`)**: Native Linux PTY with graceful `pipe` fallback on non-Linux hosts + Quick Command Snippets bar in Terminal.
- **UI & Docker Explorer Polish (`52.4 KiB` gz boot / `125.1 KiB` gz total)**: **17** modular lazy-loaded views (added `databases.js` & `security.js`, `g k` chord), full-width Stack rows with segmented `Up`/`Restart`/`Down`, and `+ Create Network` / `+ Create Volume` modals.

## [1.0.1] - 2026-12-19

Full architecture, security, runtime, MCP, packaging, and UI overhaul keeping **zero third-party Go dependencies**, **zero runtime npm dependencies**, `CGO_ENABLED=0`, and pure **Apache-2.0**.

### Added
- **Real OS Drivers with Honest `dryrun` Fallback**:
  - `internal/proxy`: Pluggable `caddy`/`nginx`/`dryrun` drivers executing real validate + reload with automatic revision rollback on reload failure, duplicate-domain conflict checks, fixed `ForceHTTPS` / custom TLS rendering, and `netguard`-protected upstream health probes.
  - `internal/firewall`: Pluggable `nftables`/`ufw`/`iptables`/`dryrun` drivers with hooked `keel_docker_guard`, IPv6 `ip6 saddr`, `Protocol=="any"` port support, CIDR validation, `ProtectedPorts` enforcement, and OS-level Deadman auto-rollback.
  - `internal/runtime`: Real `systemd` actions (`install`/`reload`/`enable`/`disable`), single batched `docker ps -a`, full Docker Explorer (`containers`, `images`, `volumes`, `networks`, `df`, `prune`), pure-Go `docker run` → Compose converter, and read-only OS update detection (`apt`/`dnf`/`apk`).
- **New Zero-Dependency Packages**:
  - `internal/catalog`: Offline embedded App Store with 16 curated Compose templates (`nginx`, `caddy`, `postgresql`, `redis`, `mariadb`, `mysql`, `uptime-kuma`, `gitea`, `minio`, `vaultwarden`, `prometheus`, `grafana`, `n8n`, `memos`, `wordpress`, `portainer`).
  - `internal/tlsinfo`: Live TLS handshake expiry inspection, PEM validation/import, ECDSA P-256 self-signed cert generator, and bounded local cert discovery.
  - `internal/alerts`: 8-type rule engine with sustain window, cooldown, overnight quiet hours, auto-resolve, HMAC-SHA256 webhook signing, and Slack/Discord/Telegram delivery guarded by IP-pinned SSRF protection.
  - `internal/netguard`: Pure-stdlib outbound SSRF protection (`net.Dialer.Control` IP pinning, `Proxy: nil`, metadata/link-local blocking).
- **MCP v1.0.1 Control Plane**: Expanded to **18 grouped tools** (`15 read_only` / `16 read_sensitive` / `16 propose_only` / `18 operator`), **6 static Resources**, **4 URI templates**, **6 Prompts**, protocol negotiation (`2024-11-05`/`2025-03-26`/`2025-06-18`), compact 32 KiB response capping with `truncated: true`, multi-step `steps[]` Change Plans with LIFO compensating rollback, 24h TTL, `confirm_high_risk`, and vaulted `.env` secrets.
- **Modular Minimalist UI (`100.8 KiB` gz total / `45.7 KiB` boot shell)**: 4 calm sidebar groups, 15 lazy-loaded ES2022 views, persistent shell, `⌘K` global search, `g *` keyboard navigation, synced interactive SVG area charts (`1m`/`10m`/`1h`/`6h`/`24h`), Diff v2, split Compose + masked `.env` editor, File Manager, delta SSE logs, dual-mode Terminal (allow-list + gated WebSocket `pipe` shell, `pty_available: false`), pure-JS offline TOTP QR, mobile card tables, and 100% EN / 中文 parity.
- **Full File Manager & APIs**: `/api/v1/files/{roots,stat,content,preview,mkdir,rename,chmod,upload,download,search}`, `/api/v1/dashboard/snapshot`, `/api/v1/search`, `/api/v1/meta/capabilities`, `/api/v1/processes*`, `/api/v1/alerts/*`, `/api/v1/certs*`, `/api/v1/apps*`, `/api/v1/docker/*`, `/api/v1/users*`, `/api/v1/audit/export`, and `/api/v1/terminal/{ws,sessions}`.
- **Streaming `KEELENC2` Backups & Drift-Free Cron**: Chunked streaming AES-256-GCM archives (reads legacy `KEELENC1`), two-pass tar-slip-safe restore, separate `schedules/state.json` + per-run `schedules/runs/<id>.jsonl`, strict cron bounds & humanization, and cron `allow_shell` gating.
- **CLI & Packaging**: `keel doctor`, `keel reset-password`, `keel healthcheck`, `keel service print-unit`, `keel upgrade`, `keel plan rollback`, `version --verbose`, `ldflags` versioning, `.dockerignore`, multi-stage `Dockerfile` (`runtime-alpine` default + `runtime-minimal` scratch), hardened `docker-compose.yml`, SHA-256 verified `scripts/install.sh` with non-destructive `--uninstall`, and 5-arch release workflow.

### Security
- Separated `secrets/` vault (`0600`) from revisions, Git sync, backups, and File Manager APIs.
- Closed File Browser / `plans.go` `auth/` & `.env` bypasses; added `409 revision_conflict` on stale file writes and `KEEL_SETUP_TOKEN` requirement for non-loopback first-run setup.
- Enforced `sessionOnly` on sensitive admin endpoints (tokens, settings PUT, users, password/TOTP, terminal/console, restore, schedule run, cert import, alert channels/test, process signal, chmod, audit export, docker prune).
- Added CIDR-gated trusted proxy handling, bounded `LoginGuard(2048)`, `conditionalGzip` with `http.Hijacker`, CSV formula neutralization on audit export, TOTP replay guard, and password-change session revocation.
- Fixed `Server.assetSum` map race, `backup.Manager` mutex race, `plans.Approve` `RollbackRevisionID` bug, firewall delete splice bug, and `runtime.ExecConsole` argument validation.

## [1.0.0] - 2026-12-19

First public open-source release under **Apache-2.0**.

### Added
- Zero-dependency Go 1.23+ single-binary server control plane (`CGO_ENABLED=0`, ~7 MB) with embedded strict-CSP Web UI (Light & Dark themes, 中文 / English, `⌘K` Command Palette).
- **Config-as-Source** storage with SHA-256 content-addressed revisions, one-click rollback, SSH drift detection & adopt, optional local Git sync, and append-only `audit/events.jsonl`.
- Dual-dialect reverse proxy generator (`Caddyfile` default + `Nginx`), upstream HTTP latency probe, and strict injection validation.
- Hybrid `Docker Compose` + native `systemd` management with `.env` masking and `read_sensitive` scope isolation.
- Declarative firewall engine with mutex serialization, optimistic concurrency (`409 rule_stale`), `DOCKER-USER` guard rendering, and persisted 60s Deadman auto-rollback.
- **13-tool grouped MCP server** (`keel mcp` stdio + `POST /mcp` HTTP) with human-approval Change Plan queue and readable JSON payloads.
- Background telemetry sampler, SVG trend sparklines, service routing topology graph, and dual Unified/Side-by-Side Diff viewer.
- Pure-stdlib `tar.gz` and AES-256-GCM (`KEELENC1`) encrypted backups, dry-run restore preview with safety pre-restore backup, and 5-field cron scheduler with retention pruning.
- Active session management, password rotation, RFC 6238 TOTP 2FA, gzip + ETag `304`, and `keel seed` demo command.
