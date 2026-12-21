# Changelog

All notable changes to Keel are documented in this file.

## [Unreleased] — Sprint 1–3 Hardening & Panel Parity

Branch `feat/v113-sprint1-hardening` (still **zero third-party Go deps**, **zero runtime npm deps**, `CGO_ENABLED=0`):

- **Sprint 1 (`f2eb36c` — Hardening & Parity)**:
  - Wired all optional MCP providers into `keel mcp` stdio (`cmd/keel/mcp_wire.go`, skipping `bm.StartScheduler()` to avoid racing `keel serve`) and added optional v1.1.0 tool probes (`mysql`/`mariadb`/`psql`/`redis-cli`/`sqlite3`/`sshd`/`fail2ban-client`) to `keel doctor`.
  - Added bounded background alert evaluator loop (`internal/server/alerts_loop.go`) with `EvaluateTypes` isolating continuous rules from event-driven `backup_failed` alerts, cleanly stopped in `Server.Close()`.
  - Moved Docker network/volume creation into `internal/runtime/docker_create.go`, replaced global syssec/snippet state with store-keyed registry (`cleanupSysSecState` on close), aligned snippet mutations (`POST/DELETE /terminal/snippets`) to `sessionOnly=true`, and hardened `AccessLogPath` validation & symlink checks (`internal/proxy/accesslog.go`).
  - Upgraded `internal/mcp` recursive schema validation (lifting coverage `26.9% → 76.7%`), bumped default `1.0.1` version fallbacks → `1.1.2`, expanded CI `gofmt -l .` & macOS smoke tests, and synced docs.
- **Sprint 2 (`68459d2` — Panel Parity)**:
  - Expanded alert channels `4 → 9` (`dingtalk`, `feishu`, `wecom`, `bark`, `ntfy`) with HMAC-SHA256 signing, provider error checks, secret/`sign=` redaction, and matching Web UI (`target_url` parity).
  - Expanded MCP resources `6 → 10` static (`keel://databases`, `keel://security`, `keel://alerts`, `keel://acme/orders`) and `4 → 6` templates (`keel://sites/{name}/access-stats`, `keel://services/{name}`) with strict secret redaction and stdio/HTTP parity.
  - Replaced Nginx rate-limit comment stub with real `limit_req_zone` + `limit_req` (`burst=max(5,rps*2) nodelay`), updated Caddy comment honestly (`caddy-ratelimit`), and added one-click Security Headers / CORS / Block Sensitive Files presets in Sites UI.
  - Expanded `/api/v1/search` (DBs, ACME orders, alert rules/channels, firewall rules, backup archives; 40-hit cap, secrets redacted; fixed schedule route to `automation?tab=cron`), added running Docker `container:<id>` log sources, and added Regex/Invert/Errors-only safe DOM highlighting in Logs UI.
  - Added background ACME auto-renewal loop (`acme/auto_renew.json`, `GET /api/v1/acme/info` `auto_renew`, `PUT /api/v1/acme/auto-renew`).
- **Sprint 3 (`1889e9d` + integration wiring — Engines, API, UI & MCP)**:
  - **Audit Hash Chain**: SHA-256 tamper-evident chaining on `audit/events.jsonl` (`internal/store/audit_chain.go`), `keel audit verify [--data] [--json]` CLI (exit `0`/`2`), `GET /api/v1/audit/verify`, and Audit UI Integrity Verification bar.
  - **DNS-01 Providers & ACME UI**: Pure-stdlib Aliyun DNS POP (`HMAC-SHA1`) and Tencent Cloud DNSPod v3 (`TC3-HMAC-SHA256`) DNS-01 providers with secret redaction, `GET /api/v1/acme/info` credential flags/`dns_providers`, and Sites ACME UI for AliDNS/DNSPod + Auto-Renew.
  - **S3-Compatible Off-Site Backups**: Pure-stdlib AWS SigV4 streaming client (`internal/backup/s3.go`), vault-only secret refs, HTTPS enforcement, `GET/PUT /api/v1/backups/s3`, `POST /api/v1/backups/s3/{test,upload,prune}`, `GET /api/v1/backups/s3/objects`, and Backups S3 UI.
  - **Active Uptime Probes**: `netguard`-guarded HTTP/HTTPS & TCP probe engine (`internal/probes`, metadata always blocked, TLS expiry days, lock-free transitions), `/api/v1/probes*` routes, and Overview Uptime Probes card.
  - **Change Plans v2**: Extended Change Plans & MCP `keel_propose_change` to support `alert_rule`, `schedule`, and `hosts` with TOCTOU checks and LIFO mixed-batch rollback (`internal/plans/extended.go`, `internal/server/plans_appliers.go`).
- **Wave 1 (`7c33b70` — UX Foundation, S3 DR, `probe_down`, DNS Creds & xterm.js)**:
  - Added `GET /favicon.ico` inline SVG, bumped default version `1.1.2 → 1.3.0`, added `GET /api/v1/meta/doctor` (`read_only`), `POST /api/v1/drift/revert` (`sessionOnly`), and `PUT /api/v1/probes/{id}` (`sessionOnly`).
  - Added `probe_down` alert rule type (9 total), `PUT/DELETE /api/v1/acme/dns-credentials/{provider}` (`sessionOnly`, zero secret echo), and canonical truthful cron task types `backup_site_config` & `clean_keel_logs` (legacy aliases preserved).
  - Completed S3 round-trip DR: `GET /api/v1/backups/s3/objects/download`, `DELETE /api/v1/backups/s3/objects`, `POST /api/v1/backups/s3/restore` (`sessionOnly`), `auto_upload_s3`, and HTTP `400` on missing S3 config / invalid key (`502` on upstream error).
  - Vendored `@xterm/xterm@6.0.0` + `addon-fit@0.11.0` under `web/dist/vendor/xterm/` (`style-src 'self' 'unsafe-inline'` solely for xterm.js dynamic styles; `script-src 'self'` strictly locked), added Linux `TIOCSWINSZ` PTY resize, and upgraded core frontend UX primitives (`api.js`, `dom.js`, `charts.js`, `router.js`, `i18n.js`).
  - Expanded MCP static resources `10 → 13` (`keel://probes`, `keel://backups/s3` redacted, `keel://audit/verify`).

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
