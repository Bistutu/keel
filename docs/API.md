# Keel HTTP, SSE & WebSocket API Reference (`v1.3.0`)

Base prefix: `/api/v1` (except `GET /healthz`, `GET /favicon.ico`, `GET /.well-known/acme-challenge/{token}`, and Bearer-protected `POST /mcp`). Keel registers HTTP/SSE/WS endpoints for the embedded UI and API, including `sessionOnly` browser-only administrative routes.

For MCP JSON-RPC 2.0 tools and resources, see [MCP.md](./MCP.md). For authentication internals and threat model details, see [SECURITY.md](./SECURITY.md).

## Contents

- [Envelope & Error Conventions](#envelope--error-conventions)
- [Auth, CSRF & `sessionOnly` Boundaries](#auth-csrf--sessiononly-boundaries)
- [Unauthenticated & Protocol Endpoints](#unauthenticated--protocol-endpoints)
- [Auth, Sessions, Users & Tokens](#auth-sessions-users--tokens)
- [Overview, Monitoring, Search & Topology](#overview-monitoring-search--topology)
- [Sites, Reverse Proxy, ACME & Access Stats](#sites-reverse-proxy-acme--access-stats)
- [Apps, Compose Stacks, Docker & Services](#apps-compose-stacks-docker--services)
- [Databases](#databases)
- [Cron Schedules & Backups](#cron-schedules--backups)
- [SSH Hardening, Fail2ban, Hosts & Toolbox](#ssh-hardening-fail2ban-hosts--toolbox)
- [Firewall & Deadman Rollback](#firewall--deadman-rollback)
- [Files, Terminal, Console & Snippets](#files-terminal-console--snippets)
- [Change Plans, Revisions, Drift & Audit](#change-plans-revisions-drift--audit)
- [Alerts, Probes, Processes, OS Updates & Settings](#alerts-probes-processes-os-updates--settings)
- [Representative Request & Response Examples](#representative-request--response-examples)

---

## Envelope & Error Conventions

- **Success (`2xx`)**: `{"ok": true, "data": ...}`
- **Error (`4xx` / `5xx`)**: `{"ok": false, "error": {"code": "...", "message": "..."}}`
- **Common error codes**:
  - `401 unauthorized` — missing, invalid, or expired session cookie / Bearer token
  - `403 forbidden` — insufficient token scope or RBAC role
  - `403 csrf_invalid` — missing or invalid `X-Keel-CSRF` header on cookie mutation
  - `403 session_required` — Bearer token called a `[session]` route (or `allow_write: true` on DB query)
  - `403 setup_token_invalid` — non-loopback first-run setup missing valid `KEEL_SETUP_TOKEN`
  - `403 high_risk_confirmation_required` — missing `confirm_high_risk: true`
  - `403 shell_disabled` — terminal WS called without both `--allow-shell` and `settings.allow_shell`
  - `403 origin_denied` — WebSocket `Origin` header does not match server host
  - `409 rule_stale` — stale `expected_revision` on `PUT /firewall`
  - `409 plan_conflict` — conflicting plan state or target
  - `409 revision_conflict` — stale `expected_sha256` on `PUT /files/content`
  - `410 plan_expired` — Change Plan exceeded its TTL (default 24h)
  - `429 rate_limited` — `LoginGuard(2048)` backoff (includes `Retry-After`) or max `4` terminal sessions

---

## Auth, CSRF & `sessionOnly` Boundaries

- **Browser cookie auth (`keel_session`)**: `HttpOnly`, `SameSite=Lax`, conditional `Secure` on HTTPS (`24h` absolute TTL, `2h` idle TTL). All cookie-authenticated mutations — including `POST /api/v1/auth/logout` — require `X-Keel-CSRF: <csrf_token>`.
- **Bearer API tokens (`Authorization: Bearer keel_...`)**: Bypass CSRF and enforce scopes strictly (`read_only` < `read_sensitive` / `propose_only` < `operator`).
- **`[session]` (`sessionOnly`) routes**: **59** routes reject Bearer tokens (even `operator` scope) and require an interactive browser session. Additionally, `POST /api/v1/databases/connections/{id}/query` rejects `allow_write: true` for Bearer tokens.
- **Request limits**: `4 MiB` JSON default (`1 MiB` secondary strict helper), `32 MiB` file upload (`+1 MiB` multipart overhead), `2 MiB` text read/edit on `/files/content`. JSON decoders enforce `DisallowUnknownFields`.
- **Compression (`conditionalGzip`)**: Skips `HEAD`, non-gzip clients, WebSocket upgrades, `/healthz`, `/.well-known/acme-challenge/*`, `/api/v1/events`, `/api/v1/logs/stream`, `/api/v1/terminal/ws`, and paths ending in `/download`, `/upload`, or `/export`.

---

## Unauthenticated & Protocol Endpoints

| Method | Path | Auth | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | Public | Embedded Web UI SPA (pre-compressed `gzip-9`, strict `script-src 'self'` CSP, ETag / `304`, `?v=` `immutable`) |
| `GET` | `/healthz` | None | `{"ok":true,"status":"ok","version":"..."}` (default `1.3.0`; un-gzipped, `no-store`) |
| `GET` | `/favicon.ico` | None | Inline SVG favicon (`image/svg+xml`, `max-age=86400`) |
| `GET` | `/.well-known/acme-challenge/{token}` | None | RFC 8555 ACME HTTP-01 challenge response |
| `POST` | `/mcp` | Bearer `keel_` token | MCP JSON-RPC 2.0 endpoint (`4 MiB` cap; 20 tools, 13 resources, 6 templates; see [MCP.md](./MCP.md)) |

---

## Auth, Sessions, Users & Tokens

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/auth/status` | Public | Returns `{initialized, authenticated, user, role, totp_enabled, csrf_token, scope, bind_warning}` |
| `POST` | `/auth/setup` | Public (if uninitialized) | `{username, password, setup_token?}`; password `8–128` chars; non-loopback bind requires `KEEL_SETUP_TOKEN` |
| `POST` | `/auth/login` | Public | `{username, password, totp_code?}`; bounded `LoginGuard(2048)` backoff |
| `POST` | `/auth/logout` | Cookie + CSRF | Invalidates current session and clears `keel_session` cookie |
| `POST` | `/auth/totp/setup` | `operator` `[session]` | Generates RFC 6238 secret & `otpauth://` URI |
| `POST` | `/auth/totp/verify` | `operator` `[session]` | `{code}`; enables TOTP with replay prevention |
| `POST` | `/auth/totp/disable` | `operator` `[session]` | Disables TOTP for current user |
| `POST` | `/auth/password` | `operator` `[session]` | `{current_password, new_password}`; rotates hash & revokes active sessions |
| `GET` | `/auth/sessions` | `operator` `[session]` | Lists active sessions (marks current) |
| `DELETE` | `/auth/sessions/{id}` | `operator` `[session]` | Revokes a single session by ID |
| `POST` | `/auth/sessions/revoke-others` | `operator` `[session]` | Revokes all other active sessions |
| `GET` | `/users` | `operator` `[session]` | Admin-only user list (`admin\|operator\|viewer`) |
| `POST` | `/users` | `operator` `[session]` | `{username, password, role}` |
| `DELETE` | `/users/{username}` | `operator` `[session]` | Deletes user account |
| `GET` | `/tokens` | `operator` `[session]` | Lists API token metadata (hashes only; never returns plaintext) |
| `POST` | `/tokens` | `operator` `[session]` | `{name, scope, expires_in_days?}` (`1–3650` days); plaintext `keel_...` returned once |
| `DELETE` | `/tokens/{id}` | `operator` `[session]` | Revokes API token |

---

## Overview, Monitoring, Search & Topology

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/meta/capabilities` | `read_only` | Active OS drivers (`proxy`, `firewall`, `docker`, `systemctl`), `allow_shell`, `pty_available` (`true` on Linux zero-CGO PTY; `false` on pipe fallback) |
| `GET` | `/meta/doctor` | `read_only` | Host readiness diagnostics (CLI/driver availability, warnings, optional v1.1.0+ binaries) |
| `GET` | `/dashboard/snapshot` | `read_only` | Batched overview + topology + pending counts for initial load (deduped, weak ETag / `304`) |
| `GET` | `/overview` | `read_only` | Cached host overview, attention queue, resource counts, recent audit (weak ETag / `304`) |
| `GET` | `/events` | `read_only` | Multiplexed SSE fan-out stream (`text/event-stream`, shared hub, un-gzipped) |
| `GET` | `/host/metrics` | `read_only` | Latest sampled `HostMetrics` (CPU, load, RAM, disk, inodes, ports) |
| `GET` | `/metrics/history` | `read_only` | `?range=1m\|10m\|1h\|6h\|24h` |
| `GET` | `/host/history` | `read_only` | Alias of `/metrics/history` |
| `GET` | `/topology` | `read_only` | `Domain → Proxy → Upstream → Stack/Container/Service` graph enriched with TLS & probe status |
| `GET` | `/search` | `read_only` | `?q=...` — indexed unified search across 14 resource kinds (views, sites, stacks, services, plans, certs, databases, ACME orders, alert rules/channels, firewall rules, backup archives, etc.; 40-hit cap, secrets redacted; schedule route `automation?tab=cron`) |

---

## Sites, Reverse Proxy, ACME & Access Stats

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/sites` | `read_only` | Lists declarative reverse-proxy site specs |
| `POST` | `/sites` | `operator` | Creates site JSON + rendered `Caddyfile`/`reverse-proxy/nginx/<name>.conf` in one atomic batch |
| `POST` | `/sites/preview` | `read_only` | `{site, op}`; validates, checks domain collisions, returns unified diff & equivalent commands |
| `GET` | `/sites/{name}` | `read_only` | Gets single site config |
| `PUT` | `/sites/{name}` | `operator` | Updates site (`domains`, `upstream`/`upstreams`, `static_root`, `redirects`, `ip_allow`/`ip_deny`, `basic_auth_*`, `compress`, `rate_limit_rps` → Nginx `limit_req_zone`/`limit_req` w/ `burst=max(5,rps*2) nodelay` or Caddy `caddy-ratelimit` comment, `custom_snippet`, `tls_mode`, `proxy_engine`) |
| `DELETE` | `/sites/{name}` | `operator` | Deletes site (preserves prior revision blob) |
| `POST` | `/sites/{name}/probe` | `read_only` | `netguard`-guarded upstream HTTP probe (`allowPrivate=true`; metadata/link-local blocked) |
| `GET` | `/sites/{name}/access-stats` | `read_only` | Mixed Nginx combined + Caddy JSON analytics (`2xx/3xx/4xx/5xx`, top paths/IPs, errors) |
| `GET` | `/sites/{name}/revisions` | `read_only` | Revision history filtered to site |
| `GET` | `/certs` | `read_only` | Managed + bounded local certificate inventory & expiry status |
| `POST` | `/certs/inspect` | `read_only` | `{host, port?}`; timeout-bounded `netguard` TLS handshake check |
| `POST` | `/certs/import` | `operator` `[session]` | Validates & imports PEM certificate chain + private key |
| `POST` | `/certs/self-signed` | `operator` | Generates ECDSA P-256 self-signed certificate |
| `DELETE` | `/certs/{id}` | `operator` | Removes managed certificate |
| `GET` | `/acme/info` | `read_only` | ACME account, `dns_providers`, `has_cloudflare_token`, `has_alidns_credentials`, `has_dnspod_credentials` & `auto_renew` config/status (`DefaultStagingMode: true` by default) |
| `PUT` | `/acme/auto-renew` | `operator` `[session]` | Updates background ACME auto-renewal (`enabled`, `within_days` `1–90`, `interval_hours` `1–168`; `acme/auto_renew.json`) |
| `PUT` | `/acme/cloudflare-token` | `operator` `[session]` | Stores Cloudflare DNS-01 token in `secrets/acme_cloudflare_token` (`0600`) |
| `PUT` / `DELETE` | `/acme/dns-credentials/{provider}` | `operator` `[session]` | Stores or removes DNS-01 credentials (`cloudflare`, `alidns`, `dnspod`) in `secrets/` (strict decode, zero secret echo) |
| `GET` | `/acme/orders` | `read_only` | Lists Let's Encrypt v2 orders |
| `POST` | `/acme/orders` | `operator` | Creates order (`domains`, `challenge_type`: `http-01\|dns-01`, `dns_provider`: `cloudflare\|alidns\|dnspod\|manual`, `dns_credential_key?`, `staging?`, `directory_url?`); defaults to staging unless `staging: false` or `directory_url` set |
| `GET` | `/acme/orders/{id}` | `read_only` | Inspects single ACME order |
| `POST` | `/acme/orders/{id}/verify` | `operator` | Triggers HTTP-01 / DNS-01 challenge verification and certificate save |
| `DELETE` | `/acme/orders/{id}` | `operator` | Deletes order |
| `POST` | `/acme/renew-due` | `operator` | Renews orders approaching expiry |
| `GET` | `/acme/logs` | `read_only` | ACME issuance and renewal logs |

> [!NOTE]
> Keel instantiates `internal/acme` with `DefaultStagingMode: true` (`internal/server/server.go:166`). Pass `"staging": false` (or an explicit production `directory_url`) once DNS and HTTP-01 reachability are verified to avoid hitting Let's Encrypt production rate limits.

---

## Apps, Compose Stacks, Docker & Services

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/apps` | `read_only` | Lists `24` offline embedded Compose templates (`?category=...&q=...`) |
| `GET` | `/apps/{id}` | `read_only` | Template metadata, ports & typed `fields` |
| `POST` | `/apps/{id}/preview` | `read_only` | `{values}`; renders `compose.yaml` + preview `.env` |
| `POST` | `/apps/{id}/deploy` | `propose_only` | Submits template deployment as a reviewable Change Plan |
| `GET` | `/stacks` | `read_only` | Lists Compose stacks (`.env` always masked: `env_masked: true`) |
| `POST` | `/stacks` | `operator` | Creates Compose stack |
| `POST` | `/stacks/preview` | `read_only` | Validates YAML & returns unified diff |
| `GET` | `/stacks/{name}` | `read_only` | Gets stack (`.env` masked) |
| `PUT` | `/stacks/{name}` | `operator` | Updates stack (`compose_yaml`, `env`, `enabled`, `auto_restart`) |
| `DELETE` | `/stacks/{name}` | `operator` | Deletes stack |
| `POST` | `/stacks/{name}/action` | `operator` | `{action: "up"\|"down"\|"restart"\|"pull"}` |
| `POST` | `/stacks/{name}/adopt` | `operator` | Adopts manual SSH edit on `compose.yaml` into revision history |
| `GET` | `/stacks/{name}/env` | `read_sensitive` | Returns plaintext `.env` map; **always writes `secret.read` audit event without values** |
| `GET` | `/docker/info` | `read_only` | Daemon status & Compose engine |
| `GET` | `/docker/containers` | `read_only` | `?all=true` to include stopped containers |
| `GET` | `/docker/containers/{id}/inspect` | `read_only` | Inspects container (`Config.Env` redacted) |
| `POST` | `/docker/containers/{id}/{action}` | `operator` | Container lifecycle action (`start`/`stop`/`restart`) |
| `GET` | `/docker/stats` | `read_only` | Live container CPU/memory/network stats |
| `GET` | `/docker/images` | `read_only` | Lists local Docker images |
| `POST` | `/docker/images/pull` | `operator` | Pulls image reference |
| `DELETE` | `/docker/images/{id}` | `operator` | Removes image |
| `GET` | `/docker/volumes` | `read_only` | Lists Docker volumes |
| `POST` | `/docker/volumes` | `operator` | Creates Docker volume |
| `DELETE` | `/docker/volumes/{name}` | `operator` | Removes Docker volume |
| `GET` | `/docker/networks` | `read_only` | Lists Docker networks |
| `POST` | `/docker/networks` | `operator` | Creates Docker network |
| `GET` | `/docker/df` | `read_only` | `docker system df` summary |
| `POST` | `/docker/prune` | `operator` `[session]` | Prunes unused Docker resources |
| `POST` | `/docker/convert` | `read_only` | Pure-Go `docker run` → `compose.yaml` + `.env` draft (never executes `docker run`) |
| `GET` | `/services` | `read_only` | Lists declarative `systemd` specs |
| `POST` | `/services` | `operator` | Creates service spec + rendered unit file |
| `POST` | `/services/preview` | `read_only` | Validates & previews rendered unit diff |
| `GET` | `/services/{name}` | `read_only` | Reads single service spec & status |
| `PUT` | `/services/{name}` | `operator` | Updates service spec |
| `DELETE` | `/services/{name}` | `operator` | Deletes service spec |
| `POST` | `/services/{name}/action` | `operator` | `start\|stop\|restart\|install\|reload\|enable\|disable` (honest `dryrun` fallback) |

---

## Databases

Supported engines: `mysql`, `mariadb`, `postgres`, `redis`, `sqlite`. Passwords are stored in `secrets/` (`0600`).

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/databases/drivers` | `read_only` | Probes installed CLI binaries (`mysql`, `mariadb`, `psql`, `redis-cli`, `sqlite3`, `mysqldump`, `pg_dump`, `mariadb-dump`) |
| `GET` | `/databases/connections` | `read_only` | Lists connections (credentials never returned) |
| `POST` | `/databases/connections` | `operator` `[session]` | Creates connection; vaults password in `secrets/` |
| `PUT` | `/databases/connections/{id}` | `operator` `[session]` | Updates connection |
| `DELETE` | `/databases/connections/{id}` | `operator` `[session]` | Deletes connection & vaulted password |
| `POST` | `/databases/connections/{id}/ping` | `read_only` | Tests DB connectivity |
| `GET` | `/databases/connections/{id}/dbs` | `read_only` | Lists databases |
| `POST` | `/databases/connections/{id}/dbs` | `operator` `[session]` | Creates database |
| `DELETE` | `/databases/connections/{id}/dbs/{db}` | `operator` `[session]` | Drops database |
| `GET` | `/databases/connections/{id}/dbs/{db}/tables` | `read_only` | Lists tables or Redis keyspace summary |
| `POST` | `/databases/connections/{id}/users` | `operator` `[session]` | Creates DB-scoped user |
| `POST` | `/databases/connections/{id}/dbs/{db}/dump` | `operator` `[session]` | Creates `0600` gzip + SHA-256 dump under `backups/databases/` |
| `POST` | `/databases/connections/{id}/query` | `operator` (writes: `[session]`) | `{db, query, allow_write?, max_rows?}`; read-only by default — `allow_write: true` returns `403 session_required` for Bearer tokens |

---

## Cron Schedules & Backups

Six canonical cron task types: `shell`, `backup_site_config` (legacy alias `backup_site`), `backup_db`, `url_curl`, `clean_keel_logs` (legacy alias `clean_logs`), `renew_ssl`. Shell interpreters and inline eval flags (`-c`/`-e`/`-r`/`--eval`/`--exec`) are rejected unless both `--allow-shell` and `settings.allow_shell` are enabled.

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/schedules` | `read_only` | Lists declarative cron tasks + runtime state (`schedules/state.json`) |
| `GET` | `/schedules/preview` | `read_only` | Validates 5-field cron expression, returns human description & next fire times |
| `POST` | `/schedules` | `operator` | Creates task (`task_type`, `task_params`, `cron_expr`, `enabled`) |
| `PUT` | `/schedules/{id}` | `operator` | Updates task |
| `GET` | `/schedules/{id}/runs` | `read_only` | Per-run exit code, duration & captured stdout/stderr (`schedules/runs/<id>.jsonl`, `512 KiB` cap) |
| `POST` | `/schedules/{id}/run` | `operator` `[session]` | Runs scheduled task immediately |
| `DELETE` | `/schedules/{id}` | `operator` | Deletes task definition |
| `GET` | `/backups/policies` | `read_only` | Lists backup policies & retention |
| `PUT` | `/backups/policies` | `operator` | Saves backup policies |
| `GET` | `/backups/archives` | `read_only` | Lists archive index (`.tar.gz`, `KEELENC2`, legacy `KEELENC1`) |
| `POST` | `/backups/run` | `operator` | Triggers backup (optional passphrase; falls back to vaulted `backup_passphrase`) |
| `GET` | `/backups/archives/{id}/download` | `operator` | Streams archive file (un-gzipped) |
| `POST` | `/backups/archives/{id}/verify` | `read_only` | Verifies SHA-256 & decrypt integrity (`KEELENC2` / `KEELENC1`) |
| `POST` | `/backups/archives/{id}/restore-preview` | `operator` | Streaming tar-slip-safe restore preview |
| `POST` | `/backups/archives/{id}/restore` | `operator` `[session]` | Two-pass restore (`64 MiB`/file, `512 MiB` total, `10,000` entries) + pre-restore safety backup |
| `DELETE` | `/backups/archives/{id}` | `operator` | Deletes archive file & index entry |
| `GET` | `/backups/s3` | `read_only` | Reads `{config, has_secret}` (`auto_upload_s3`, etc.; secret key never returned) |
| `PUT` | `/backups/s3` | `operator` `[session]` | Saves S3 config + optional write-only `secret_key` (vault-only; validated before storing; `400` on missing config/bad key, `502` on upstream error) |
| `POST` | `/backups/s3/test` | `operator` `[session]` | Tests S3 bucket connectivity (`HeadBucket`, SigV4) |
| `GET` | `/backups/s3/objects` | `read_only` | Lists remote archives (`ListObjectsV2`, paginated) |
| `GET` | `/backups/s3/objects/download` | `operator` `[session]` | Streams remote archive (`?key=...`, prefix & traversal guarded, sanitized `Content-Disposition`) |
| `DELETE` | `/backups/s3/objects` | `operator` `[session]` | Deletes remote archive (`?key=...`, prefix & traversal guarded) |
| `POST` | `/backups/s3/upload` | `operator` `[session]` | Streams local archive `{name}` to S3 (traversal names rejected) |
| `POST` | `/backups/s3/restore` | `operator` `[session]` | Downloads remote archive `{key}` and runs verified two-pass restore |
| `POST` | `/backups/s3/prune` | `operator` `[session]` | Prunes remote archives keeping `{keep}` newest (`0` = `retention_count`) |

---

## SSH Hardening, Fail2ban, Hosts & Toolbox

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/security/ssh` | `read_only` | Reads `/etc/ssh/sshd_config` & parsed settings |
| `POST` | `/security/ssh/preview` | `read_only` | Previews `sshd_config` diff & `sshd -t -f <tmp>` validation |
| `PUT` | `/security/ssh` | `operator` `[session]` | Saves `sshd_config` (backup + `sshd -t -f <tmp>` when `sshd` is installed) |
| `GET` | `/security/ssh/keys` | `read_only` | Lists `~/.ssh/authorized_keys` |
| `POST` | `/security/ssh/keys` | `operator` `[session]` | Adds public key (rejects malformed or duplicate entries) |
| `DELETE` | `/security/ssh/keys/{id}` | `operator` `[session]` | Removes SSH public key |
| `GET` | `/security/fail2ban` | `read_only` | Fail2ban jails & banned IP status |
| `POST` | `/security/fail2ban/ban` | `operator` `[session]` | `{jail, ip}`; strict IP/CIDR + jail validation (audited `security.fail2ban_ban`) |
| `POST` | `/security/fail2ban/unban` | `operator` `[session]` | `{jail, ip}`; strict IP validation |
| `GET` | `/security/sessions` | `read_only` | Active OS SSH/TTY login sessions |
| `GET` | `/toolbox/info` | `read_only` | Hostname, DNS, timezone, swap & kernel info |
| `GET` | `/toolbox/hosts` | `read_only` | Reads `/etc/hosts` |
| `POST` | `/toolbox/hosts/preview` | `read_only` | Previews `/etc/hosts` diff & validation |
| `PUT` | `/toolbox/hosts` | `operator` `[session]` | Writes `/etc/hosts` |

---

## Firewall & Deadman Rollback

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/firewall` | `read_only` | Rules, active driver (`nftables\|ufw\|iptables\|dryrun`), `protected_ports` (default `[22, 8090]`), `revision`, `deadman` |
| `POST` | `/firewall/preview` | `read_only` | Diff + rendered `nftables`/`ufw` output + risk warnings |
| `PUT` | `/firewall` | `operator` | Checks `expected_revision` (`409 rule_stale`), enforces `protected_ports`, applies driver, arms Deadman timer (`firewall/deadman.json`, `0600`) |
| `POST` | `/firewall/confirm` | `operator` | Disarms Deadman timer and commits current rules |
| `POST` | `/firewall/rollback` | `operator` | Disarms Deadman timer and restores prior revision + OS driver |

---

## Files, Terminal, Console & Snippets

Generic file routes under the `data` root enforce `store.IsProtectedRel` (blocking `.git`, `auth`, `secrets`, `plans`, `revisions`, `audit`, `backups/archives`, `schedules/runs`, `backups/archives.json`, `schedules/state.json`, `settings/config.json`) and `store.IsSecretRel` (blocking `auth`, `secrets`, `audit`, `revisions`, `backups/archives`, `certs/private`, `.git`, `*.env`, `*.key`, `*.kenc`), plus symlink-escape checks against `data` and `settings.file_roots`. (`firewall/deadman.json` is written `0600` and blocked in Change Plans via `internal/plans/risk.go`, though not listed in `store.IsProtectedRel`.)

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/files/roots` | `read_only` | Allowed roots (`data` + `settings.file_roots`) |
| `GET` | `/files` | `read_only` | `?root=...&path=...` directory listing |
| `GET` | `/files/stat` | `read_only` | Metadata, SHA-256 & editable flag |
| `GET` | `/files/content` | `read_only` | Reads UTF-8 text (`2 MiB` cap) |
| `POST` | `/files/preview` | `read_only` | Unified diff preview before save |
| `PUT` | `/files/content` | `operator` | Atomic write; checks `expected_sha256` (`409 revision_conflict`) |
| `POST` | `/files/mkdir` | `operator` | Creates directory |
| `POST` | `/files/rename` | `operator` | Renames or moves within root |
| `POST` | `/files/chmod` | `operator` `[session]` | Updates permissions (capped `0777`) |
| `DELETE` | `/files` | `operator` | Deletes file/dir (preserves blob for tracked files; top-level system dirs protected) |
| `POST` | `/files/upload` | `operator` | Bounded atomic upload (`32 MiB` + `1 MiB` multipart overhead) |
| `GET` | `/files/download` | `read_only` | Streams file download (un-gzipped) |
| `GET` | `/files/search` | `read_only` | Filename/content search (`100` hits / `4,000` files / depth `8` caps) |
| `POST` | `/files/batch` | `operator` `[session]` | Multi-select copy/move/delete/compress (max `200` items) |
| `GET` | `/files/trash` | `read_only` | Lists `.keel-trash` items |
| `POST` | `/files/trash/restore` | `operator` | Restores item from `.keel-trash` |
| `DELETE` | `/files/trash` | `operator` `[session]` | Empties `.keel-trash` |
| `POST` | `/files/archive` | `operator` | Creates `.tar.gz` or `.zip` (`256 MiB` cap) |
| `POST` | `/files/extract` | `operator` | Tar-slip / zip-slip safe extract (`64 MiB`/file, `256 MiB` total, `10,000` entries) |
| `POST` | `/files/fetch` | `operator` | `netguard` SSRF-guarded remote URL fetch (`64 MiB` cap) |
| `GET` | `/logs/sources` | `read_only` | Lists sources (`audit`, `keel`, `stack:*`, `site:*`, `service:*`, `cron:*`, and running Docker `container:<id>`) |
| `GET` | `/logs/tail` | `read_only` | `?source=...&target=...&lines=...&q=...&level=...&since=...` |
| `GET` | `/logs/stream` | `read_only` | Delta SSE via shared `logFanoutHub` (`text/event-stream`, pre-header source check, 15s `: keepalive`, un-gzipped) |
| `GET` | `/logs/download` | `operator` | Downloads filtered log snapshot |
| `POST` | `/console/exec` | `operator` `[session]` | Allow-listed diagnostics unless `--allow-shell`; `512`-char max, `10s` timeout, `256 KiB` output, audited & redacted |
| `GET` | `/terminal/ws` | `operator` `[session]` | RFC 6455 WebSocket shell; requires **both** `--allow-shell` and `settings.allow_shell`, same-Origin check, max `4` sessions, `2h` timeout, `64 KiB` frame cap; zero-CGO Linux PTY w/ `TIOCSWINSZ` resize + `pipe` fallback (vendored `@xterm/xterm@6.0.0` + `addon-fit@0.11.0`, lazy-loaded) |
| `GET` | `/terminal/sessions` | `operator` `[session]` | Lists active terminal sessions |
| `GET` | `/terminal/snippets` | `read_only` | Lists Quick Command Snippets |
| `POST` | `/terminal/snippets` | `operator` `[session]` | Saves snippet |
| `DELETE` | `/terminal/snippets/{id}` | `operator` `[session]` | Deletes snippet |

---

## Change Plans, Revisions, Drift & Audit

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/plans` | `read_only` | `?status=...&limit=...`; compact plan summaries |
| `POST` | `/plans` | `propose_only` | Single-step or `steps[]` (`1–10` steps; `site`, `stack`, `service`, `catalog`, `firewall`, `file`, `alert_rule`, `schedule`, `hosts`), default `ttl_seconds: 86400` (`60–604800`); vaults `.env` in `secrets/` |
| `GET` | `/plans/{id}` | `read_only` | Full plan details, diff, validation, risk reasons |
| `POST` | `/plans/{id}/approve` | `operator` | `{confirm_high_risk?}`; applies atomically with LIFO rollback on batch failure |
| `POST` | `/plans/{id}/reject` | `operator` | `{reason?}` |
| `POST` | `/plans/{id}/rollback` | `operator` | `{confirm_high_risk?}`; strict LIFO rollback via `plans/<id>.rollback.json` |
| `GET` | `/revisions` | `read_only` | `?target=...&limit=...` |
| `GET` | `/revisions/{id}` | `read_only` | Revision metadata & stored content |
| `GET` | `/revisions/{id}/diff` | `read_only` | Patience/Myers unified diff for revision snapshot |
| `POST` | `/revisions/{id}/rollback` | `operator` | Restores revision blob onto disk |
| `GET` | `/drift` | `read_only` | SHA-256 disk drift vs `revisions/manifest.json` |
| `POST` | `/drift/adopt` | `operator` | `{path}`; adopts manual SSH edit into revision history |
| `POST` | `/drift/revert` | `operator` `[session]` | `{target}`; reverts drifted file back to last recorded snapshot |
| `GET` | `/audit` | `read_only` | `?limit=...&offset=...&action=...` (sparse index, real `total`) |
| `GET` | `/audit/verify` | `read_only` | `?full=1` optional; verifies SHA-256 audit hash chain (`AuditChainReport`; incremental checkpoint by default, CLI: `keel audit verify [--data] [--full] [--json]`, exit `0`/`2`) |
| `GET` | `/audit/export` | `operator` `[session]` | JSON/CSV export (spreadsheet formula neutralization; un-gzipped) |

---

## Alerts, Probes, Processes, OS Updates & Settings

| Method | Path | Scope | Key Params / Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/alerts/rules` | `read_only` | `9` rule types: `cpu_high`, `mem_high`, `disk_high`, `inode_high`, `service_down`, `cert_expiring`, `drift_detected`, `backup_failed`, `probe_down` |
| `POST` | `/alerts/rules` | `operator` | Creates rule with sustain window, cooldown, quiet hours (`EvaluateTypes` isolates continuous, `probe_down`, and `backup_failed` loops) |
| `PUT` | `/alerts/rules/{id}` | `operator` | Updates rule |
| `DELETE` | `/alerts/rules/{id}` | `operator` | Deletes rule |
| `GET` | `/alerts/channels` | `read_only` | Lists redacted `webhook\|slack\|discord\|telegram\|dingtalk\|feishu\|wecom\|bark\|ntfy` channels |
| `POST` | `/alerts/channels` | `operator` `[session]` | Saves channel (secret stored in `secrets/`) |
| `DELETE` | `/alerts/channels/{id}` | `operator` `[session]` | Deletes channel |
| `POST` | `/alerts/channels/{id}/test` | `operator` `[session]` | Sends test notification via IP-pinned `netguard` SSRF guard |
| `GET` | `/alerts/history` | `read_only` | Firing & resolved alert events (`2 MiB` log file cap) |
| `GET` | `/alerts/state` | `read_only` | Live alert rule evaluation state (weak ETag / `304`) |
| `GET` | `/probes` | `read_only` | Lists HTTP/TCP uptime probe statuses (`{targets}`, weak ETag / `304`) |
| `POST` | `/probes` | `operator` `[session]` | Creates HTTP/TCP probe (`netguard`-guarded; metadata always blocked) |
| `PUT` | `/probes/{id}` | `operator` `[session]` | Updates uptime probe target |
| `DELETE` | `/probes/{id}` | `operator` `[session]` | Removes uptime probe target |
| `POST` | `/probes/{id}/run` | `operator` | Runs single probe immediately & returns updated `TargetStatus` |
| `GET` | `/probes/{id}/history` | `read_only` | Bounded probe run history (`{results}`) |
| `GET` | `/processes` | `read_only` | `?sort=cpu\|mem&limit=...` |
| `POST` | `/processes/{pid}/signal` | `operator` `[session]` | Sends allowed OS signal to PID |
| `GET` | `/system/updates` | `read_only` | Read-only pending package counts (`apt`/`dnf`/`apk`) |
| `GET` | `/settings` | `read_only` | Instance settings (`settings/config.json`) |
| `PUT` | `/settings` | `operator` `[session]` | Updates settings (cannot override CLI `--allow-shell=false` safety floor) |

---

## Representative Request & Response Examples

### Error Response

```json
{
  "ok": false,
  "error": {
    "code": "revision_conflict",
    "message": "file has changed on disk; reload before saving"
  }
}
```

### Login (`POST /api/v1/auth/login`)

Request:
```json
{
  "username": "admin",
  "password": "your-strong-password",
  "totp_code": "123456"
}
```

Response (`200 OK`, sets `keel_session` cookie):
```json
{
  "ok": true,
  "data": {
    "user": "admin",
    "role": "admin",
    "scope": "operator",
    "csrf_token": "<random-csrf-token>"
  }
}
```

### Create a Reverse-Proxy Site (`POST /api/v1/sites`)

```bash
curl -sS -X POST http://127.0.0.1:8090/api/v1/sites \
  -H "Authorization: Bearer $KEEL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "blog",
    "domains": ["blog.example.com"],
    "upstream": "http://127.0.0.1:3000",
    "auto_https": true,
    "force_https": true,
    "tls_mode": "auto",
    "websocket": true,
    "compress": true,
    "enabled": true
  }'
```

### Apply Firewall Rules with Optimistic Lock (`PUT /api/v1/firewall`)

```bash
curl -sS -X PUT http://127.0.0.1:8090/api/v1/firewall \
  -H "Authorization: Bearer $KEEL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "expected_revision": 3,
    "enabled": true,
    "docker_guard": true,
    "default_inbound": "deny",
    "default_outbound": "allow",
    "protected_ports": [22, 8090],
    "rules": [
      {"protocol": "tcp", "port": "443", "source": "any", "action": "allow", "comment": "HTTPS"}
    ]
  }'
```

Returns `409 rule_stale` if `expected_revision` does not match the current revision. After applying, call `POST /api/v1/firewall/confirm` before the Deadman timer expires (default `60s`) or rules automatically roll back.

### Create a Read-Only Database Query (`POST /api/v1/databases/connections/{id}/query`)

```json
{
  "db": "app_prod",
  "query": "SELECT id, email FROM users LIMIT 20;",
  "allow_write": false,
  "max_rows": 20
}
```
