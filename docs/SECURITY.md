# Keel Security Architecture & Hardening Guide (`v1.3.0`)

Keel treats **every caller** — browser session, API token, AI agent, uploaded archive, remote URL, and disk file outside its manifest — as untrusted until validated.

For deployment steps and reverse-proxy snippets, see [CONFIGURATION.md](./CONFIGURATION.md) and [OPERATIONS.md](./OPERATIONS.md). For vulnerability disclosure, see the root `SECURITY.md` or the section at the end of this document.

---

## 1. Network Binding, Trusted Proxies & First-Run Bootstrap

- **Loopback by default**: `keel serve` binds `127.0.0.1:8090`. Binding to a non-loopback address prints a startup warning and displays a dashboard alert banner.
- **Recommended remote access**: SSH port forward (`ssh -L 8090:127.0.0.1:8090 user@host`), Tailscale, or WireGuard — avoid exposing the panel directly to the public internet.
- **Non-loopback setup guard (`KEEL_SETUP_TOKEN`)**: Initializing admin credentials on a non-loopback bind requires a valid `KEEL_SETUP_TOKEN` (if unset, Keel generates a random one-time token and prints it to `stderr`). Failure returns `403 setup_token_invalid`.
- **Trusted proxy headers**: `X-Forwarded-For` and `X-Forwarded-Proto` are honored only when the immediate peer IP matches configured trusted proxy CIDRs.
- **Conditional HSTS**: HTTPS requests (direct TLS or trusted forwarded HTTPS) receive `Strict-Transport-Security: max-age=31536000; includeSubDomains`.

---

## 2. Authentication, Password Hashing, Sessions & CSRF

- **No weak default password**: First-run setup enforces an `8–128` character password.
- **Password hashing**: **PBKDF2-HMAC-SHA256** (`210,000` iterations, random 16-byte salt, 32-byte key, constant-time comparison) stored in `auth/admin.json` and `auth/users.json` (`0600` in `0700` `auth/`).
- **Brute-force protection**: Bounded in-memory `LoginGuard(2048)` enforces per-IP exponential backoff with `429 rate_limited` and `Retry-After` (entry cap prevents memory-exhaustion DoS).
- **TOTP 2FA**: RFC 6238 TOTP with replay prevention and offline QR generation (no external QR APIs).
- **Sessions & cookie hygiene**: `keel_session` cookie uses `HttpOnly`, `SameSite=Lax`, and conditional `Secure` on HTTPS, with `24h` absolute TTL and `2h` idle TTL. Rotating the password revokes active sessions.
- **Multi-user RBAC**: Admin-only user management supporting `admin`, `operator`, and `viewer` roles.
- **CSRF protection**: Every cookie-authenticated mutation — including `POST /api/v1/auth/logout` — requires header `X-Keel-CSRF` checked via `subtle.ConstantTimeCompare`. Bearer tokens bypass CSRF and enforce token scopes strictly.

---

## 3. Complete `sessionOnly` Boundary (`59` Routes)

Bearer API tokens — even with `operator` scope — are rejected (`403 session_required`) on **59** sensitive administrative routes that require an interactive browser session:

| Domain | `[session]` Endpoints |
| :--- | :--- |
| **Account, TOTP & Sessions (7)** | `POST /auth/totp/setup`, `POST /auth/totp/verify`, `POST /auth/totp/disable`, `POST /auth/password`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, `POST /auth/sessions/revoke-others` |
| **Users & API Tokens (6)** | `GET /users`, `POST /users`, `DELETE /users/{username}`, `GET /tokens`, `POST /tokens`, `DELETE /tokens/{id}` |
| **Databases (7 + write query)** | `POST /databases/connections`, `PUT /databases/connections/{id}`, `DELETE /databases/connections/{id}`, `POST /databases/connections/{id}/dbs`, `DELETE /databases/connections/{id}/dbs/{db}`, `POST /databases/connections/{id}/users`, `POST /databases/connections/{id}/dbs/{db}/dump` — plus `POST /databases/connections/{id}/query` whenever `allow_write: true` |
| **SSH, Fail2ban & `/etc/hosts` (6)** | `PUT /security/ssh`, `POST /security/ssh/keys`, `DELETE /security/ssh/keys/{id}`, `POST /security/fail2ban/ban`, `POST /security/fail2ban/unban`, `PUT /toolbox/hosts` |
| **Files & Docker (4)** | `POST /files/chmod`, `POST /files/batch`, `DELETE /files/trash`, `POST /docker/prune` |
| **Console, Terminal & Snippets (5)** | `POST /console/exec`, `GET /terminal/ws`, `GET /terminal/sessions`, `POST /terminal/snippets`, `DELETE /terminal/snippets/{id}` |
| **Alerts & Probes (6)** | `POST /alerts/channels`, `DELETE /alerts/channels/{id}`, `POST /alerts/channels/{id}/test`, `POST /probes`, `PUT /probes/{id}`, `DELETE /probes/{id}` |
| **Certs, ACME & Settings (6)** | `POST /certs/import`, `PUT /acme/auto-renew`, `PUT /acme/cloudflare-token`, `PUT /acme/dns-credentials/{provider}`, `DELETE /acme/dns-credentials/{provider}`, `PUT /settings` |
| **Backups, S3, Cron, Drift, Processes & Audit (12)** | `POST /backups/archives/{id}/restore`, `PUT /backups/s3`, `POST /backups/s3/test`, `GET /backups/s3/objects/download`, `DELETE /backups/s3/objects`, `POST /backups/s3/restore`, `POST /backups/s3/upload`, `POST /backups/s3/prune`, `POST /schedules/{id}/run`, `POST /drift/revert`, `POST /processes/{pid}/signal`, `GET /audit/export` |

This prevents a leaked automation or MCP token from minting persistent credentials, modifying SSH keys, enabling shell access, mutating probes/S3 targets, restoring backups, reverting drift, or exporting audit logs.

---

## 4. Secrets Vault, S3 Off-Site & `KEELENC2` Backup Cryptography

### Isolated Vault (`secrets/`)

- Directory mode `0700`; file mode `0600`.
- Holds `backup_passphrase`, DNS-01 provider credentials (Cloudflare token, AliDNS `access_key_id`/`access_key_secret`, DNSPod `secret_id`/`secret_key`), database connection passwords, S3 secret keys (`backup/s3.json` stores only the vault key reference), notification channel secrets across all 9 channel types, and staged `.env` values for pending Change Plans (`plan_env_*`).
- Never written into `revisions/`, `plans/*.json`, Git commits, backup archives, or exposed through the File Manager API.
- `ListStacks` and `GetStack` always mask `.env` values (`env_masked: true`). Reading plaintext values requires `read_sensitive` scope (`GET /api/v1/stacks/{name}/env` or MCP `keel_get_secret_env`), and **every access appends a `secret.read` audit entry without logging secret values**.
- Automatic redaction strips sensitive values from container inspect (`Config.Env`), alert channel listings/errors across all 9 types (Telegram bot tokens matched by `/bot[^/]+/`, `sign=` query params, secrets/URLs), ACME errors and `orders.json` (raw, query-escaped, and percent-encoded, plus `Authorization`/`Signature`), global search (`database`, ACME, alert channels), MCP resources (`databases`, `security`, `alerts`, `acme/orders`, `backups/s3`), and console/database query audit summaries.
- `auth` session validation acquires an `RLock` and performs session persistence `fsync` outside the auth mutex (`persistMu`), eliminating lock stalls without weakening durability.
- `store` stat-fingerprint caches re-hash files modified within `<10ms` (coarse mtime guard) and never cache secret contents.

### Streaming Backup Encryption (`KEELENC2`) & S3 Off-Site Backups

- **Format**: Chunked AES-256-GCM (`internal/backup/backup.go`) with `8 B` magic (`KEELENC2`), `16 B` random salt, `8 B` random nonce prefix, `4 B` chunk size (`64 KiB` default, `16 MiB` max), length-prefixed ciphertext chunks (nonce = `prefix || uint32(chunkIdx)`, AAD = `KEELENC2 || uint32(chunkIdx) || finalFlag`), and a mandatory `4 B` zero-length EOF marker that detects silent truncation.
- **KDF**: PBKDF2-HMAC-SHA256 with `120,000` iterations producing a 32-byte AES-256 key (distinct from login auth's `210,000` iterations).
- **Backward compatibility**: Transparently verifies and decrypts legacy single-shot `KEELENC1` archives.
- **Fail-closed passphrase check**: Encrypted backup policies fail loudly if the passphrase is missing rather than silently downgrading to plaintext.
- **Backup exclusions**: `isExcludedFromBackup` excludes `auth`, `secrets`, `backups/archives`, `.git`, and `revisions/blobs`. Note honestly that `certs/private` is **not** excluded by `isExcludedFromBackup`, so enable backup encryption whenever managed TLS private keys are present.
- **S3-compatible off-site (`internal/backup/s3.go`)**: Pure-stdlib AWS SigV4 streaming uploads, vault-only secret keys (validated before storing), `https://` enforced unless `allow_insecure_http: true`, prefix and traversal guards on object keys (`HTTP 400` on missing config or invalid keys vs `502` on upstream errors), sanitized `Content-Disposition` filenames, and credential/`Credential=`/`Signature=` redaction from XML and transport errors.

---

## 5. HTTP Hardening, Injection, Path Traversal & SSRF Guardrails

### HTTP Headers & Input Parsing

Every HTTP response sets:
- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'` (`'unsafe-inline'` in `style-src` is permitted solely for vendored `@xterm/xterm@6.0.0` dynamic styles; `script-src 'self'` remains strict and Keel's own assets remain zero-inline-style)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`

JSON request decoders enforce `DisallowUnknownFields` with a `4 MiB` body cap (`1 MiB` on secondary strict decoder; `32 MiB` + `1 MiB` multipart overhead on `/files/upload`; `2 MiB` on `/files/content`). Reverse-proxy validators reject CRLF, quotes, and block delimiters (`;`, `{`, `}`, `\`, `/`, `?`, `#`) in domains, upstreams, and headers. CSV audit exports neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, tab, CR).

### Path Traversal, Symlink Jail & Archive-Slip Protection

- `store.CanonicalRel` and `store.SafePath` reject absolute paths, `..` traversal, and symlinks resolving outside `KEEL_DATA_DIR` or configured `settings.file_roots`.
- `store.IsProtectedRel` blocks generic edits/writes to: `.git`, `auth`, `secrets`, `plans`, `revisions`, `audit`, `backups/archives`, `schedules/runs`, `backups/archives.json`, `schedules/state.json`, `settings/config.json`.
- `store.IsSecretRel` prevents revision tracking, Git commits, and generic reads/exports of: `auth`, `secrets`, `audit`, `revisions`, `backups/archives`, `certs/private`, `.git`, `*.env`, `*.key`, `*.kenc`.
- `firewall/deadman.json` is written `0600` (`WritePrivate`) and blocked inside Change Plans (`internal/plans/risk.go`), though not listed in `store.IsProtectedRel`.
- Optimistic file writes reject stale `expected_sha256` with `409 revision_conflict`. Soft deletes move items to `.keel-trash`.
- File Manager extraction (`POST /files/extract`) rejects tar-slip, zip-slip, and escaping symlinks (`64 MiB`/file, `256 MiB` total, `10,000` entries). Backup restore runs a **two-pass** validation (`64 MiB`/file, `512 MiB` total uncompressed, `10,000` entries) and creates a pre-restore safety snapshot before touching live files.

### Outbound SSRF Guard (`internal/netguard`)

- Uses `SafeDialContext` (with pooled transport reuse): resolves the hostname once via `net.DefaultResolver.LookupNetIP(ctx, "ip", host)`, rejects the request if **any** resolved record is blocked (preventing dual-record DNS bypasses), and dials the validated IP directly (preventing DNS rebinding).
- Sets `Proxy: nil` (ignores ambient proxy env vars) and disables HTTP redirects (`http.ErrUseLastResponse`) to block redirect-to-metadata bypasses.
- **Always blocked**: invalid, unspecified, multicast, link-local unicast (`169.254.0.0/16`, `fe80::/10`), link-local multicast, and AWS IPv6 metadata (`fd00:ec2::254/128`).
- **Blocked unless `allowPrivate=true`**: loopback, RFC 1918 / IPv6 ULA private ranges, and CGNAT (`100.64.0.0/10`). Only explicit local reverse-proxy upstream probes (`ProbeSite`), certificate checks (`keel_certs(action=check)`), uptime probes with `allow_private: true` (`internal/probes`, which also reject URL userinfo and cap response discards at `4 KiB`), or S3 endpoints with `allow_insecure_http: true` allow private targets — cloud metadata remains **always blocked**. Alert webhooks, ACME requests, cron `url_curl`, and remote file fetches run with `allowPrivate=false`.

---

## 6. Host Access: Console, Terminal, Databases, SSH, Fail2ban & Cron

- **Diagnostic Console (`POST /api/v1/console/exec`)**: Defaults to a strict read-only binary allow-list with argument validation (blocks `date -s`, `ps eww`/`-E`/`auxe`, `ls /etc`/`..`, `hostname <arg>`, and all shell metacharacters; `512`-char max, `10s` timeout, `256 KiB` output cap), audited with sensitive-token redaction.
- **Interactive WebSocket Terminal (`GET /api/v1/terminal/ws`)**: Requires **both** the daemon `--allow-shell` flag (`KEEL_ALLOW_SHELL=true`) **and** `settings.allow_shell: true` (settings API cannot override `--allow-shell=false`), an interactive `sessionOnly` browser session, and a passing `sameOriginCheck`. Capped at `4` concurrent sessions, `2h` timeout, and `64 KiB` RFC 6455 frame size. Uses native pure-Go zero-CGO Linux PTY (`pty_linux.go` with `TIOCSWINSZ` resize) and vendored `@xterm/xterm@6.0.0` + `addon-fit@0.11.0` with pipe fallback (`pty_available: false` reported honestly when unavailable).
- **Databases (`internal/dbmgr`)**: Passwords vaulted in `secrets/`; SQL/Redis query workbench defaults to read-only (`allow_write: true` returns `403 session_required` for Bearer tokens); dumps are saved `0600` gzip + SHA-256.
- **SSH Hardening & Fail2ban (`internal/syssec`)**: Saving `/etc/ssh/sshd_config` previews the diff, writes a backup, and runs `sshd -t -f <tmp>` when `sshd` is installed before replacing the file. `authorized_keys` rejects malformed or duplicate keys. Fail2ban ban/unban enforce strict IP/CIDR + jail validation and `sessionOnly`.
- **Cron Execution (`internal/backup`)**: Supports 6 canonical task types (`shell`, `backup_site_config` [legacy alias `backup_site`], `backup_db`, `url_curl`, `clean_keel_logs` [legacy alias `clean_logs`], `renew_ssl`). Blocks shell interpreters and inline eval flags (`-c`, `-e`, `-r`, `--eval`, `--exec`) and shell metacharacters unless **both** `--allow-shell` and `settings.allow_shell` are enabled.

---

## 7. Firewall Safety & 60s Deadman Rollback

- Mutations are mutex-serialized under `context.WithoutCancel` with optimistic concurrency (`expected_revision` → `409 rule_stale`).
- Strict CIDR/IP/port/interface validation prevents rule injection.
- `ProtectedPorts` (default `[22, 8090]`) blocks accidental lock-out rules unless explicitly overridden.
- `table inet keel_docker_guard` hooks `forward priority -1` so published container ports cannot silently bypass host firewall rules.
- Every live apply arms the persisted OS-level Deadman auto-rollback timer (`firewall/deadman.json`, `0600`, default `60s`; CLI `--deadman` floor `10s`; Change Plan floor `15s`). Failing to call confirm automatically restores the previous revision and driver rules.
- When `nft`, `ufw`, or `iptables` binaries or privileges are missing, Keel falls back honestly to `dryrun` (`dry_run: true`, `applied: false`).

---

## 8. MCP Scope Isolation & Tamper-Evident Audit Trail

- API tokens (`keel_...`) store only SHA-256 hashes at rest in `auth/tokens.json`.
- Scopes enforce strict separation: `read_only` (`17` tools), `read_sensitive` (`18` tools, adds `keel_get_secret_env`), `propose_only` (`18` tools, adds `keel_propose_change`), `operator` (`20` tools, adds `keel_decide_plan`).
- Unauthorized tools are hidden from `tools/list`, return `isError: true` on direct invocation, and emit `mcp.denied` audit entries.
- High-risk plan approvals, high-risk rollbacks, and firewall rollbacks require explicit `confirm_high_risk: true`.
- Tool responses are capped at `32 KiB` (`truncated: true`). Prompt arguments strip control characters and truncate at `512` bytes.
- `audit/events.jsonl` is append-only (secrets redacted) with a **SHA-256 hash chain** (`prev_hash` + canonical JSON), verified via `GET /api/v1/audit/verify[?full=1]`, MCP `keel://audit/verify`, or `keel audit verify [--full]` (detects edits, deletions, reordering, hash swaps, injected unknown fields, and unhashed-after-chain lines; incremental verification uses a 4 KiB prefix + boundary SHA-256 checkpoint while `--full` / `?full=1` re-scans the entire file). Rotates cleanly to gzip archives (retaining up to `10` archives).

---

## 9. Reverse Proxy & Deployment Hardening Checklist

1. **Bind loopback**: Keep `keel serve --addr 127.0.0.1:8090` and terminate TLS with Caddy or Nginx (forward `Host`, `X-Forwarded-Proto`, `X-Forwarded-For`, and WebSocket `Upgrade`/`Connection` headers; configure trusted proxy CIDRs). See [CONFIGURATION.md](./CONFIGURATION.md) for copy-paste configs.
2. **Disable shell unless needed**: Run with `--allow-shell=false` (the default) in production and enable temporarily only when interactive terminal access is required.
3. **Use least-privilege profiles**: Prefer `keel service print-unit --profile safe` (runs as `keel` user) or the hardened `docker-compose.yml` (`read_only: true`, `cap_drop: [ALL]`, `no-new-privileges: true`, UID `10001:10001`) when host firewall/`systemctl`/`sshd` control isn't needed.
4. **Separate MCP tokens**: Mint short-lived `propose_only` tokens per AI client; never share an `operator` token with an autonomous agent.
5. **Encrypt backups**: Store a strong `backup_passphrase` (or pass `KEEL_BACKUP_KEY`) and test restore previews periodically with `keel backup` / Web UI verify.
6. **Enable TOTP 2FA**: Turn on TOTP for all admin accounts.
7. **Note ACME staging default**: `internal/acme` defaults to Let's Encrypt **staging** (`DefaultStagingMode: true`) until you explicitly switch to production (`staging: false`).

---

## 10. Threat Model & Explicit Non-Goals

**In scope (defended against)**:
- Unauthenticated or brute-force access to the panel and API.
- Cross-site request forgery (CSRF), clickjacking, inline script XSS, and third-party CDN compromise.
- Compromised or overly curious AI agents reading stack secrets or making unapproved host edits.
- Accidental operator lock-out from bad firewall or `sshd_config` changes.
- Path traversal, symlink escapes, tar-slip/zip-slip archives, CSV formula injection, and outbound SSRF to cloud metadata / internal networks.
- Silent backup truncation or silent downgrade from encrypted to plaintext backups.

**Out of scope / honest limitations**:
- **Compromised host `root`**: Keel cannot protect secrets or binaries from an attacker who already holds `root` on the server.
- **Unencrypted backups**: Backups created without a passphrase contain plaintext configs and (because `isExcludedFromBackup` does not skip `certs/private`) any managed TLS private keys.
- **Enabled `--allow-shell`**: When both `--allow-shell` and `settings.allow_shell` are turned on, an authenticated interactive `admin` session (with TOTP recommended) intentionally has full shell access equivalent to SSH.
- **Non-loopback plain HTTP**: Running `keel serve` over plain HTTP on a public interface exposes credentials and session cookies in transit — always use HTTPS, SSH forwarding, or a private mesh VPN.

---

## 11. Vulnerability Disclosure

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via **GitHub Security Advisories** (`https://github.com/Bistutu/keel` → **Security** → **Report a vulnerability**) with reproduction steps, affected version, and impact. We aim to acknowledge reports within 72 hours.
