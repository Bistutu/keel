# Keel REST, SSE & WebSocket API Reference (v1.1.2)

Base prefix: `/api/v1` (except unauthenticated `GET /healthz` and Bearer-protected `POST /mcp`).

## Envelope & Status Codes

- **Success**: `{"ok": true, "data": ...}` (HTTP `2xx`)
- **Error**: `{"ok": false, "error": {"code": "...", "message": "..."}}` (HTTP `4xx` / `5xx`)
- Common conflict/guard codes: `401 unauthorized`, `403 forbidden`, `403 setup_token_invalid`, `403 high_risk_confirmation_required`, `409 rule_stale`, `409 plan_conflict`, `409 revision_conflict`, `410 plan_expired`, `429 rate_limited` (with `Retry-After`).

## Auth, CSRF & `sessionOnly` Boundaries

- **Cookie auth**: Mutations (including `POST /api/v1/auth/logout`) require header `X-Keel-CSRF: <csrf_token>`.
- **Bearer API tokens** (`Authorization: Bearer keel_...`): Bypass CSRF and enforce scopes (`read_only` < `read_sensitive` / `propose_only` < `operator`).
- **`sessionOnly` routes** reject Bearer tokens (even `operator` scope) and require an interactive browser session. Marked **`[session]`** below.
- Body size limits: `4 MiB` JSON default (`1 MiB` optional JSON), `32 MiB` for `POST /files/upload`, `2 MiB` text edit/read cap on `/files/content`.
- Compression: Conditional gzip skips `/healthz`, SSE streams, WebSockets, `HEAD`, `204`/`304`, binary downloads, uploads, and exports.

## Unauthenticated & Protocol Endpoints

| Method | Path | Auth | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/healthz` | None | `{"ok":true,"status":"ok","version":"..."}` (default `1.3.0`; un-gzipped, `no-store`) |
| `GET` | `/favicon.ico` | None | Inline SVG favicon |
| `GET` | `/.well-known/acme-challenge/{token}` | None | Native ACME HTTP-01 challenge response |
| `POST` | `/mcp` | Bearer `keel_` token | MCP JSON-RPC 2.0 — 20 grouped tools (see [MCP.md](./MCP.md)) |

## Auth, Users & Tokens

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/auth/status` | Public | `{initialized, authenticated, user, role, totp_enabled, csrf_token, scope, bind_warning}` |
| `POST` | `/auth/setup` | Public (if uninitialized) | Non-loopback bind requires `KEEL_SETUP_TOKEN` |
| `POST` | `/auth/login` | Public | Bounded `LoginGuard(2048)` backoff; optional `totp_code` |
| `POST` | `/auth/logout` | Cookie + CSRF | Invalidates current session |
| `POST` | `/auth/totp/{setup,verify,disable}` | `operator` `[session]` | RFC 6238 TOTP with replay prevention |
| `POST` | `/auth/password` | `operator` `[session]` | Rotates password & revokes active sessions |
| `GET` | `/auth/sessions` | `operator` `[session]` | List active sessions |
| `DELETE` | `/auth/sessions/{id}` | `operator` `[session]` | Revoke one session |
| `POST` | `/auth/sessions/revoke-others` | `operator` `[session]` | Revoke all other sessions |
| `GET` / `POST` | `/users` | `operator` `[session]` | Admin-only multi-user RBAC (`admin\|operator\|viewer`) |
| `DELETE` | `/users/{username}` | `operator` `[session]` | Delete user |
| `GET` / `POST` | `/tokens` | `operator` `[session]` | List or create scoped `keel_` API token (plaintext shown once) |
| `DELETE` | `/tokens/{id}` | `operator` `[session]` | Revoke API token |

## Overview, Metrics, Search & Topology

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/meta/capabilities` | `read_only` | Active OS drivers (`proxy`, `firewall`, `docker`, `systemctl`), `allow_shell`, `pty_available` (`true` on Linux zero-CGO PTY; `false` on pipe fallback) |
| `GET` | `/meta/doctor` | `read_only` | Host readiness diagnostics (CLI/driver availability, warnings, optional v1.1.0+ binaries) |
| `GET` | `/dashboard/snapshot` | `read_only` | Batched overview + topology + pending counts for instant load |
| `GET` | `/metrics/history` | `read_only` | Tiered history (`1m`, `10m`, `1h`, `6h`, `24h`) |
| `GET` | `/host/history` | `read_only` | Alias of `/metrics/history` |
| `GET` | `/host/metrics` | `read_only` | Latest sampled `HostMetrics` |
| `GET` | `/overview` | `read_only` | Cached host overview, attention queue, counts, recent audit |
| `GET` | `/topology` | `read_only` | `Domain → Proxy → Upstream → Stack/Container/Service` graph enriched with TLS & probe status |
| `GET` | `/search` | `read_only` | Unified global search across views, sites, stacks, services, plans, certs, databases, ACME orders, alert rules/channels, firewall rules & backup archives (40-hit cap, secrets redacted; schedule route `automation?tab=cron`) |

## Sites & Reverse Proxy

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` / `POST` | `/sites` | `read_only` / `operator` | List or create site (multi-upstream LB, redirects, IP allow/deny, `basic_auth`, `compress`, `rate_limit_rps` → Nginx `limit_req_zone`/`limit_req` w/ `burst=max(5,rps*2) nodelay` or Caddy `caddy-ratelimit` comment, `custom_snippet`; single-batch JSON + rendered config) |
| `POST` | `/sites/preview` | `read_only` | Validate, domain-conflict check, unified diff, dry-run & equivalent commands |
| `GET` / `PUT` / `DELETE` | `/sites/{name}` | `read_only` / `operator` | Read, update, or delete site |
| `POST` | `/sites/{name}/probe` | `read_only` | `netguard`-guarded upstream HTTP probe (metadata/link-local blocked) |
| `GET` | `/sites/{name}/access-stats` | `read_only` | Mixed Nginx combined + Caddy JSON analytics (`2xx/3xx/4xx/5xx`, top paths/IPs, errors) |
| `GET` | `/sites/{name}/revisions` | `read_only` | Site revision history |

## Compose Stacks & App Store

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` / `POST` | `/stacks` | `read_only` / `operator` | `.env` values always masked (`env_masked: true`) |
| `POST` | `/stacks/preview` | `read_only` | Compose validation & unified diff |
| `GET` / `PUT` / `DELETE` | `/stacks/{name}` | `read_only` / `operator` | Read, update, or delete stack |
| `POST` | `/stacks/{name}/action` | `operator` | Lifecycle action (`up`, `down`, `restart`, `pull`) |
| `POST` | `/stacks/{name}/adopt` | `operator` | Adopt manual SSH edit into revision history |
| `GET` | `/stacks/{name}/env` | `read_sensitive` | Plaintext `.env` values; **audit-logged (`secret.read`) without values** |
| `GET` | `/apps` | `read_only` | List 24 bilingual offline embedded Compose templates (`?category=...&q=...`) |
| `GET` | `/apps/{id}` | `read_only` | Template metadata & typed `form_fields` |
| `POST` | `/apps/{id}/preview` | `read_only` | Render `compose.yaml` + `.env` preview |
| `POST` | `/apps/{id}/deploy` | `propose_only` | Submit deployment as a reviewable Change Plan (or apply if operator) |

## Docker Explorer & `docker run` Converter

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/docker/info` | `read_only` | Daemon status, Compose v2/v1 engine |
| `GET` | `/docker/containers` | `read_only` | List containers (`?all=true`) |
| `GET` | `/docker/containers/{id}/inspect` | `read_only` | Inspect container (`Config.Env` redacted!) |
| `POST` | `/docker/containers/{id}/{action}` | `operator` | Start/stop/restart container |
| `GET` | `/docker/stats` | `read_only` | Live container resource stats |
| `GET` | `/docker/images` | `read_only` | List local images |
| `POST` | `/docker/images/pull` | `operator` | Pull image reference |
| `DELETE` | `/docker/images/{id}` | `operator` | Remove image |
| `GET` / `POST` | `/docker/volumes` | `read_only` / `operator` | List or create volumes |
| `DELETE` | `/docker/volumes/{name}` | `operator` | Remove volume |
| `GET` / `POST` | `/docker/networks` | `read_only` / `operator` | List or create networks |
| `GET` | `/docker/df` | `read_only` | `docker system df` summary |
| `POST` | `/docker/prune` | `operator` `[session]` | Prune unused resources |
| `POST` | `/docker/convert` | `read_only` | Pure-Go `docker run` → `compose.yaml` + `.env` draft |

## Native `systemd` Services & SSL/TLS Certificates

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` / `POST` | `/services` | `read_only` / `operator` | List or create declarative service specs |
| `POST` | `/services/preview` | `read_only` | Validate & preview rendered unit diff |
| `GET` / `PUT` / `DELETE` | `/services/{name}` | `read_only` / `operator` | Read, update, or delete service |
| `POST` | `/services/{name}/action` | `operator` | `start`/`stop`/`restart`/`install`/`reload`/`enable`/`disable` (audited; honest `dryrun`) |
| `GET` | `/certs` | `read_only` | Managed + bounded local certificate inventory |
| `POST` | `/certs/inspect` | `read_only` | Timeout-bounded `netguard` TLS handshake inspection |
| `POST` | `/certs/import` | `operator` `[session]` | Validate & import PEM cert + private key |
| `POST` | `/certs/self-signed` | `operator` | Generate ECDSA P-256 self-signed cert |
| `DELETE` | `/certs/{id}` | `operator` | Remove managed certificate |

## Firewall & Deadman Rollback

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/firewall` | `read_only` | Rules, driver name, `protected_ports`, `revision`, `deadman` status |
| `POST` | `/firewall/preview` | `read_only` | Diff + `nftables`/`ufw` output + risk checks |
| `PUT` | `/firewall` | `operator` | Optimistic `expected_revision` (`409 rule_stale`), arms Deadman timer |
| `POST` | `/firewall/confirm` | `operator` | Disarms Deadman timer and keeps rules |
| `POST` | `/firewall/rollback` | `operator` | Disarms timer and immediately restores prior revision + OS driver |

## Change Plans, Revisions, Drift & Audit

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` / `POST` | `/plans` | `read_only` / `propose_only` | List summaries or create single / batched `steps[]` Change Plan (24h TTL; supports `site`, `stack`, `service`, `catalog`, `firewall`, `file`, `alert_rule`, `schedule`, `hosts`) |
| `GET` | `/plans/{id}` | `read_only` | Full plan details, diff, validation, risk reasons |
| `POST` | `/plans/{id}/approve` | `operator` | Requires `confirm_high_risk: true` for high-risk plans |
| `POST` | `/plans/{id}/reject` | `operator` | Reject with optional `reason` |
| `POST` | `/plans/{id}/rollback` | `operator` | LIFO compensating rollback via `plans/<id>.rollback.json` |
| `GET` | `/revisions` | `read_only` | Filter by `?target=...&limit=...` |
| `GET` | `/revisions/{id}` | `read_only` | Revision metadata & content |
| `GET` | `/revisions/{id}/diff` | `read_only` | Unified diff for snapshot |
| `POST` | `/revisions/{id}/rollback` | `operator` | Restore snapshot to disk |
| `GET` | `/drift` | `read_only` | SHA-256 disk drift vs manifest |
| `POST` | `/drift/adopt` | `operator` | Adopt manual edit into revision history (`{path}`) |
| `POST` | `/drift/revert` | `operator` `[session]` | Revert drifted file back to last recorded snapshot (`{target}`) |
| `GET` | `/audit` | `read_only` | Filterable audit log (`?limit=...&action=...`) |
| `GET` | `/audit/verify` | `read_only` | Verify SHA-256 audit hash chain (`AuditChainReport`; CLI: `keel audit verify [--data] [--json]`, exit `0`/`2`) |
| `GET` | `/audit/export` | `operator` `[session]` | JSON/CSV export (spreadsheet formula neutralization!) |

## Alerts, Processes & OS Updates

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` / `POST` | `/alerts/rules` | `read_only` / `operator` | 9 rule types incl. `probe_down` (background loop via `EvaluateTypes` isolates continuous rules, `probe_down`, and `backup_failed`), sustain window, cooldown, quiet hours |
| `PUT` / `DELETE` | `/alerts/rules/{id}` | `operator` | Update or delete rule |
| `GET` | `/alerts/channels` | `read_only` | Redacted `webhook`/`slack`/`discord`/`telegram`/`dingtalk`/`feishu`/`wecom`/`bark`/`ntfy` channels |
| `POST` | `/alerts/channels` | `operator` `[session]` | Save channel (secret stored in `secrets/`) |
| `DELETE` | `/alerts/channels/{id}` | `operator` `[session]` | Delete channel |
| `POST` | `/alerts/channels/{id}/test` | `operator` `[session]` | Send test notification via IP-pinned SSRF guard |
| `GET` | `/alerts/history` | `read_only` | Firing & resolved alert events |
| `GET` | `/alerts/state` | `read_only` | Live alert rule evaluation state |
| `GET` / `POST` | `/probes` | `read_only` / `operator` `[session]` | List probe statuses (`{targets}`) or create HTTP/TCP probe (`netguard`-guarded; metadata always blocked) |
| `PUT` / `DELETE` | `/probes/{id}` | `operator` `[session]` | Update or remove uptime probe target |
| `POST` | `/probes/{id}/run` | `operator` | Run single probe immediately & return updated `TargetStatus` |
| `GET` | `/probes/{id}/history` | `read_only` | Bounded probe run history (`{results}`) |
| `GET` | `/processes` | `read_only` | Top host processes (`?sort=cpu\|mem&limit=...`) |
| `POST` | `/processes/{pid}/signal` | `operator` `[session]` | Send allowed OS signal to process |
| `GET` | `/system/updates` | `read_only` | Read-only pending package counts (`apt`/`dnf`/`apk`) |

## Backups & Schedules

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` / `PUT` | `/backups/policies` | `read_only` / `operator` | Declarative backup policies & retention |
| `GET` | `/backups/archives` | `read_only` | Archive index (`tar.gz`, `KEELENC2`, legacy `KEELENC1`) |
| `POST` | `/backups/run` | `operator` | Run backup (optional encryption passphrase) |
| `GET` | `/backups/archives/{id}/download` | `operator` | Stream archive file |
| `POST` | `/backups/archives/{id}/verify` | `read_only` | Verify SHA-256 / decrypt integrity |
| `POST` | `/backups/archives/{id}/restore-preview` | `operator` | Streaming tar-slip-safe restore preview |
| `POST` | `/backups/archives/{id}/restore` | `operator` `[session]` | Two-pass restore with pre-restore safety backup |
| `DELETE` | `/backups/archives/{id}` | `operator` | Delete archive |
| `GET` / `PUT` | `/backups/s3` | `read_only` / `operator` `[session]` | Read (`{config, has_secret}`, secret never returned) or save S3 config (`auto_upload_s3`, etc.) + optional write-only `secret_key` (vault-only; validated before storing; `400` on missing config/bad key, `502` on upstream error) |
| `POST` | `/backups/s3/test` | `operator` `[session]` | Test S3 bucket connectivity (`HeadBucket`, SigV4) |
| `GET` | `/backups/s3/objects` | `read_only` | List remote archives (`ListObjectsV2`, paginated) |
| `GET` / `DELETE` | `/backups/s3/objects/download` / `/backups/s3/objects` | `operator` `[session]` | Stream download (`Content-Disposition` sanitized) or delete remote archive (`?key=...`, prefix & traversal guarded) |
| `POST` | `/backups/s3/upload` | `operator` `[session]` | Stream local archive `{name}` to S3 (traversal names rejected) |
| `POST` | `/backups/s3/restore` | `operator` `[session]` | Download remote archive `{key}` and run verified two-pass restore (prefix & traversal guarded) |
| `POST` | `/backups/s3/prune` | `operator` `[session]` | Prune remote archives keeping `{keep}` newest (0 = `retention_count`) |
| `GET` | `/schedules` | `read_only` | Declarative cron tasks + runtime state |
| `GET` | `/schedules/preview` | `read_only` | Cron validation, human text & next fire times |
| `POST` / `PUT` / `DELETE` | `/schedules` / `/schedules/{id}` | `operator` | CRUD cron task definitions (`task_type`: `shell`, `backup_site_config` [alias `backup_site`], `backup_db`, `url_curl`, `clean_keel_logs` [alias `clean_logs`], `renew_ssl`) |
| `GET` | `/schedules/{id}/runs` | `read_only` | Per-run exit code, duration & captured stdout/stderr |
| `POST` | `/schedules/{id}/run` | `operator` `[session]` | Trigger cron task immediately |

## Jailed File Manager

All routes enforce `store.FilePolicy` (blocks `auth/`, `secrets/`, `revisions/`, `backups/archives/`, `schedules/runs/`, `schedules/state.json`, `certs/private/`, `firewall/deadman.json`, `*.env`, `*.key`, `*.kenc`, and symlink escapes outside `data` or `Settings.FileRoots`).

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/files/roots` | `read_only` | Allowed root directories |
| `GET` | `/files` | `read_only` | List directory (`?root=...&path=...`) |
| `GET` | `/files/stat` | `read_only` | Metadata, SHA-256 & editable flag |
| `GET` | `/files/content` | `read_only` | Read UTF-8 text (2 MiB cap) |
| `POST` | `/files/preview` | `read_only` | Unified diff preview before save |
| `PUT` | `/files/content` | `operator` | Atomic write; checks `expected_sha256` (`409 revision_conflict`) |
| `POST` | `/files/mkdir` | `operator` | Create directory |
| `POST` | `/files/rename` | `operator` | Rename / move within allowed root |
| `POST` | `/files/chmod` | `operator` `[session]` | Update perms (capped `0777`) |
| `DELETE` | `/files` | `operator` | Delete file/dir (preserves rollback blob for tracked files) |
| `POST` | `/files/upload` | `operator` | Bounded atomic upload (`32 MiB` cap) |
| `GET` | `/files/download` | `read_only` | Stream file download |
| `GET` | `/files/search` | `read_only` | Bounded filename/content search (max 100 hits / 4000 files / depth 8) |
| `POST` | `/files/batch` | `operator` `[session]` | Multi-select copy/move/delete/compress |
| `GET` / `DELETE` | `/files/trash` | `read_only` / `operator` `[session]` | List or empty `.keel-trash` |
| `POST` | `/files/trash/restore` | `operator` | Restore item from `.keel-trash` |
| `POST` | `/files/archive` | `operator` | Create `.tar.gz` or `.zip` archive |
| `POST` | `/files/extract` | `operator` | Tar-slip/zip-slip safe extract |
| `POST` | `/files/fetch` | `operator` | `netguard` SSRF-guarded remote URL download |

## Databases (`internal/dbmgr`) & ACME (`internal/acme`)

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/databases/drivers` | `read_only` | Installed DB CLI availability (MySQL/MariaDB/PostgreSQL/Redis/SQLite) |
| `GET` / `POST` | `/databases/connections` | `read_only` / `operator` `[session]` | List or create connection (passwords vaulted in `secrets/`) |
| `PUT` / `DELETE` | `/databases/connections/{id}` | `operator` `[session]` | Update or delete connection |
| `POST` | `/databases/connections/{id}/ping` | `read_only` | Test connectivity |
| `GET` / `POST` | `/databases/connections/{id}/dbs` | `read_only` / `operator` `[session]` | List or create database |
| `DELETE` | `/databases/connections/{id}/dbs/{db}` | `operator` `[session]` | Drop database |
| `GET` | `/databases/connections/{id}/dbs/{db}/tables` | `read_only` | List tables / keyspace summary |
| `POST` | `/databases/connections/{id}/users` | `operator` `[session]` | Create DB-scoped user |
| `POST` | `/databases/connections/{id}/dbs/{db}/dump` | `operator` `[session]` | Create `0600` gzip + SHA-256 dump |
| `POST` | `/databases/connections/{id}/query` | `operator` | Read-only SQL/Redis workbench by default |
| `GET` | `/acme/info` | `read_only` | ACME account, `dns_providers`, `has_cloudflare_token`, `has_alidns_credentials`, `has_dnspod_credentials` & `auto_renew` config/status |
| `PUT` | `/acme/auto-renew` | `operator` `[session]` | Update background ACME auto-renewal (`enabled`, `within_days` `1..90`, `interval_hours` `1..168`; `acme/auto_renew.json`) |
| `PUT` | `/acme/cloudflare-token` | `operator` `[session]` | Store Cloudflare DNS-01 token in `secrets/` |
| `PUT` / `DELETE` | `/acme/dns-credentials/{provider}` | `operator` `[session]` | Store or remove DNS-01 credentials (`cloudflare`, `alidns`, `dnspod`) in `secrets/` (strict decode, zero secret echo) |
| `GET` / `POST` | `/acme/orders` | `read_only` / `operator` | List or create Let's Encrypt v2 orders (DNS-01 providers: `cloudflare`, `alidns`, `dnspod`, `manual`; optional `dns_credential_key`) |
| `GET` / `DELETE` | `/acme/orders/{id}` | `read_only` / `operator` | Inspect or delete order |
| `POST` | `/acme/orders/{id}/verify` | `operator` | Trigger HTTP-01 / DNS-01 challenge verification |
| `POST` | `/acme/renew-due` | `operator` | Renew expiring orders |
| `GET` | `/acme/logs` | `read_only` | ACME renewal/issuance logs |

## SSH Hardening, Fail2ban & Toolbox (`internal/syssec`)

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` / `PUT` | `/security/ssh` | `read_only` / `operator` `[session]` | Read or save `sshd_config` (backup + `sshd -t`) |
| `POST` | `/security/ssh/preview` | `read_only` | Preview `sshd_config` diff & validation |
| `GET` / `POST` | `/security/ssh/keys` | `read_only` / `operator` `[session]` | List or add `authorized_keys` (rejects malformed/dups) |
| `DELETE` | `/security/ssh/keys/{id}` | `operator` `[session]` | Remove SSH public key |
| `GET` | `/security/fail2ban` | `read_only` | Fail2ban jails & banned IP status |
| `POST` | `/security/fail2ban/ban` | `operator` `[session]` | Ban IP in jail (strict IP + jail validation; audited `security.fail2ban_ban`) |
| `POST` | `/security/fail2ban/unban` | `operator` `[session]` | Unban IP (strict IP validation) |
| `GET` | `/security/sessions` | `read_only` | Active OS SSH/TTY login sessions |
| `GET` | `/toolbox/info` | `read_only` | Hostname, DNS, Timezone, Swap & Kernel details |
| `GET` / `PUT` | `/toolbox/hosts` | `read_only` / `operator` `[session]` | Read or save `/etc/hosts` |
| `POST` | `/toolbox/hosts/preview` | `read_only` | Preview `/etc/hosts` diff & validation |

## Logs, Diagnostic Console & Terminal WS

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/logs/sources` | `read_only` | Available log sources (`audit`, `keel`, `stack:*`, `site:*`, `service:*`, `cron:*`, and running Docker `container:<id>`) |
| `GET` | `/logs/tail` | `read_only` | Tail/filter (`?source=...&lines=...&q=...&level=...&since=...`) |
| `GET` | `/logs/stream` | `read_only` | Delta SSE (`text/event-stream`, pre-header source check, 15s `: keepalive`) |
| `GET` | `/logs/download` | `operator` | Download filtered log snapshot |
| `POST` | `/console/exec` | `operator` `[session]` | Allow-listed diagnostics unless `--allow-shell` is enabled; audited & redacted |
| `GET` | `/terminal/ws` | `operator` `[session]` | RFC 6455 WebSocket shell (`--allow-shell` + Origin check; zero-CGO Linux PTY w/ `TIOCSWINSZ` resize + `pipe` fallback; vendored `@xterm/xterm@6.0.0` + `addon-fit@0.11.0`) |
| `GET` | `/terminal/sessions` | `operator` `[session]` | List active interactive sessions |
| `GET` / `POST` | `/terminal/snippets` | `read_only` / `operator` `[session]` | List or save Quick Command Snippets |
| `DELETE` | `/terminal/snippets/{id}` | `operator` `[session]` | Delete saved snippet |

## Settings

| Method | Path | Scope | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/settings` | `read_only` | Instance settings |
| `PUT` | `/settings` | `operator` `[session]` | Update settings (never alters CLI `--allow-shell` safety floor) |
