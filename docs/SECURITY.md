# Keel Security Model (v1.1.2)

Keel treats **every caller** — browser, API token, AI agent, and local file input — as untrusted until verified.

## 1. Network Binding & First-Run Bootstrap

- **Loopback by default**: `keel serve` binds `127.0.0.1:8090`. Non-loopback bindings trigger a persistent startup warning and dashboard alert banner.
- **Recommended remote access**: SSH port forward (`ssh -L 8090:127.0.0.1:8090 user@host`), Tailscale, or WireGuard — avoid exposing the panel directly to the public internet.
- **Non-loopback setup guard (`KEEL_SETUP_TOKEN`)**: Initializing admin credentials over a non-loopback bind requires a valid `KEEL_SETUP_TOKEN` (if unset, Keel generates a random one-time token and prints it to `stderr`).
- **Trusted proxies**: `X-Forwarded-For` / `X-Forwarded-Proto` are honored only when the peer IP matches configured trusted proxy CIDRs.

## 2. Authentication, RBAC & Session Hygiene

- **No weak default password**: First-run setup enforces an 8–128 character password hashed with pure-stdlib **PBKDF2-HMAC-SHA256** (210,000 iterations, random 16-byte salt, constant-time compare).
- **Brute-force protection**: Bounded in-memory `LoginGuard(2048)` enforces per-IP backoff with `Retry-After` (capped against memory exhaustion DoS).
- **TOTP 2FA**: Pure-stdlib RFC 6238 TOTP with replay prevention and offline pure-JS QR SVG rendering.
- **Password rotation**: Changing password revokes active sessions cleanly.
- **Multi-user RBAC**: Admin-only user management (`admin`, `operator`, `viewer`) via `auth/users.json` (`0600`).
- **CSRF**: All cookie-authenticated mutations — including `POST /api/v1/auth/logout` — require `X-Keel-CSRF` matching the session token. Bearer token calls bypass CSRF and enforce token scope strictly.
- **`sessionOnly` Isolation**: Even an `operator` API token cannot call sensitive administrative routes (`POST/GET/DELETE /tokens*`, `PUT /settings`, `/users*`, `/auth/password`, `/auth/totp/*`, `/auth/sessions*`, `/console/exec`, `/terminal/{ws,sessions}`, `POST/DELETE /terminal/snippets`, `/backups/archives/{id}/restore`, `PUT /backups/s3`, `POST /backups/s3/{test,upload,prune,restore}`, `GET/DELETE /backups/s3/objects*`, `/schedules/{id}/run`, `/certs/import`, alert channel mutations/tests, `/processes/{pid}/signal`, `POST/PUT/DELETE /probes*`, `POST /drift/revert`, `/files/chmod`, `/files/batch`, `DELETE /files/trash`, `/audit/export`, `/docker/prune`, `/databases/connections` mutations, `/databases/connections/{id}/{dbs,dbs/{db},users,dbs/{db}/dump}` mutations, `PUT /acme/cloudflare-token`, `PUT/DELETE /acme/dns-credentials/{provider}`, `PUT /acme/auto-renew`, `/security/ssh` & `/security/ssh/keys` mutations, `/security/fail2ban/{ban,unban}`, `PUT /toolbox/hosts`).

## 3. Secrets Vault & Data Isolation

- **`secrets/` Vault (`0700` dir, `0600` files)**: Holds `backup_passphrase`, notification channel secrets, and vaulted stack/catalog `.env` values from pending Change Plans (`plan_env_*`). Secrets are **never** written into `revisions/`, `plans/*.json`, Git commits, backups, or the File Manager API.
- **Masked `.env` Everywhere**: `ListStacks` and `GetStack` always mask `.env` values (`EnvMasked: true`). Plaintext values require isolated `read_sensitive` scope via `GET /api/v1/stacks/{name}/env` or MCP `keel_get_secret_env`, and **every read appends a `secret.read` audit event without logging secret values**.
- **Redaction**: Container inspect (`Config.Env`), alert channel lists/errors across all 9 types (Telegram bot tokens, `sign=` query params, secrets/URLs), global search (`database`/ACME/alert channels), MCP resources (`databases`/`security`/`alerts`/`acme/orders`/`backups/s3`), and `console/exec` audit entries automatically redact sensitive values.

## 4. Scoped MCP Control Plane

- API tokens (`keel_...`) store only SHA-256 hashes at rest in `auth/tokens.json`.
- Scopes: `read_only` (17 tools) < `read_sensitive` (+`keel_get_secret_env`, 18 tools) / `propose_only` (+`keel_propose_change`, 18 tools) < `operator` (20 tools). Unauthorized tools are hidden from `tools/list` and blocked with `isError: true` + audit entry.
- `propose_only` agents **cannot** mutate live sites, stacks, services, firewall, or files directly; they can only submit validated Change Plans (24h TTL).
- High-risk plan approvals and rollbacks require explicit `confirm_high_risk: true`.

## 5. Injection, Traversal & SSRF Defense

- **Strict HTTP headers & CSP**: `Content-Security-Policy` locks `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'self'`, and forbids external CDNs (`style-src 'self' 'unsafe-inline'` is permitted solely for vendored `@xterm/xterm@6.0.0` dynamic styles; Keel's own assets remain zero-inline-style). Paired with `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, strict JSON decoding (`DisallowUnknownFields`), and 4 MiB body limits (32 MiB bounded upload for `/files/upload`).
- **Reverse-proxy configs**: Reject CRLF, quotes, and block delimiters (`;`, `{`, `}`) in domains, upstreams, and headers.
- **File Manager jail (`store.FilePolicy`)**: Canonicalizes paths and blocks symlinks escaping `data` or `Settings.FileRoots`, hard-blocks `auth/`, `secrets/`, `revisions/`, `backups/archives/`, `schedules/runs/`, `schedules/state.json`, `certs/private/`, `firewall/deadman.json`, and `*.env`/`*.key`/`*.kenc`. Optimistic writes reject stale `expected_sha256` with `409 revision_conflict`.
- **Outbound SSRF Guard (`internal/netguard`)**: Alert webhooks, remote TLS checks, S3 off-site backup calls, and active uptime probes (`internal/probes`) use an IP-pinned `net.Dialer.Control` dialer with `Proxy: nil`, blocking metadata (`169.254.169.254`), link-local, unspecified, multicast, and internal/loopback targets (loopback/private allowed only for explicit `ProbeSite`, probe `allow_private: true`, or S3 `allow_insecure_http: true` — cloud metadata remains **always blocked**). Probe targets reject URL userinfo and cap response discards at `4 KiB`.
- **Console & Terminal**:
  - `POST /api/v1/console/exec` defaults to a strict read-only binary allow-list with per-command argument validation (blocks `date -s`, `ps eww`/`-E`/`auxe`, `ls /etc`/`..`, `hostname <arg>`, and all shell metacharacters) and bounded 256 KiB output.
  - Full shell execution and WebSocket `GET /api/v1/terminal/ws` require **both** `--allow-shell` CLI flag and an interactive admin session. On Linux, Keel uses a pure-Go zero-CGO PTY (`pty_linux.go` with `TIOCSWINSZ` resize); on non-Linux hosts it gracefully falls back to pipe mode (`pty_available: false` reported honestly in `/api/v1/meta/capabilities`).
- **Databases, ACME & File Archives**: Database passwords and DNS-01 credentials (Cloudflare token, AliDNS `access_key_id`/`access_key_secret`, DNSPod `secret_id`/`secret_key`, managed via `PUT/DELETE /api/v1/acme/dns-credentials/{provider}` with zero secret echo) live exclusively in `secrets/` (`0600`) and are scrubbed (raw, query-escaped, and percent-encoded, plus `Authorization`/`Signature`) from all ACME errors and `orders.json`; SQL/Redis workbench defaults to read-only; DB dumps save `0600` gzip + SHA-256; File Manager extraction enforces tar-slip/zip-slip guards, soft-delete uses `.keel-trash`, and remote URL fetch uses `internal/netguard`.
- **SSH & Fail2ban**: `sshd_config` writes require diff preview, create backups, and validate via `sshd -t` before saving; Fail2ban ban/unban strictly validate IP/CIDR + jail syntax and require `sessionOnly`.
- **Cron Execution**: Supports 6 task types (`shell`, `backup_site_config` [legacy alias `backup_site`], `backup_db`, `url_curl`, `clean_keel_logs` [legacy alias `clean_logs`], `renew_ssl`). `shell` tasks block shell interpreters (`sh`, `bash`, `zsh`, etc.), inline evaluators (`python* -c`, `perl -e`, `node -e`, `php -r`, `lua -e`), and shell metacharacters unless both daemon `--allow-shell` and `settings.AllowShell` are enabled.
- **Tamper-Evident Audit Chain & CSV Export**: `audit/events.jsonl` chains each appended event with SHA-256 (`prev_hash` + canonical JSON) verified via `GET /api/v1/audit/verify` or `keel audit verify` (detects edits, deletions, reordering, hash swaps, injected unknown fields, and unhashed-after-chain lines; resets cleanly on `RotateAudit`). CSV export neutralizes spreadsheet formula prefixes (`=`, `+`, `-`, `@`, tab, CR).

## 6. Firewall & Backup Integrity

- **Firewall**: Mutex-serialized mutations, optimistic locking (`409 rule_stale`), hooked `keel_docker_guard`, CIDR validation, `ProtectedPorts` enforcement (default `[22, 8090]`), real `nft`/`ufw`/`iptables` drivers (honest `dryrun` fallback when absent/unprivileged), and persisted OS-level Deadman auto-rollback.
- **Backups & S3 Off-Site**: Streaming chunked AES-256-GCM **`KEELENC2`** (64 KiB chunks + EOF marker detecting truncation; reads legacy `KEELENC1`). Scheduled encrypted backups fail loudly if passphrase is missing (never silently downgrade to plaintext). Restore runs two-pass tar-slip & symlink guards (64 MiB/file, 512 MiB total, 10,000 entries cap) plus an automatic pre-restore safety snapshot. Optional S3-compatible off-site backups (`internal/backup/s3.go`) use pure-stdlib AWS SigV4 streaming uploads, persist only the vault key reference in `backup/s3.json` (never secret keys), enforce `https://` unless `allow_insecure_http: true`, validate config before storing secrets, reject traversal/out-of-prefix object keys (`HTTP 400` on missing config or invalid keys vs `502` on upstream errors), sanitize `Content-Disposition` filenames, and redact credentials/`Credential=`/`Signature=` from XML and transport errors.

## 7. Vulnerability Disclosure

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via **GitHub Security Advisories** (`https://github.com/Bistutu/keel` → Security → Report a vulnerability) with reproduction steps, version, and impact. We aim to acknowledge reports within 72 hours.
