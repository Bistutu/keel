# Configuration Reference

Complete reference for Keel `v1.3.0` CLI subcommands, flags, environment variables, `--data` storage layout, driver auto-detection, and reverse-proxy deployment configs. Every entry below is verified against `cmd/keel/main.go`, `internal/store/store.go`, `internal/proxy/proxy.go`, `internal/firewall/firewall.go`, and `internal/dbmgr/dbmgr.go`.

## CLI Subcommands & Flags

Running `keel` with no arguments (or `keel help` / `--help` / `-h`) prints usage and exits `0`. Unknown subcommands or invalid flags print an error to `stderr` and exit `1`.

### `keel serve`

Starts the HTTP control plane, background telemetry sampler (3s interval), cron/backup scheduler, ACME HTTP-01 handler, and `POST /mcp` endpoint.

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Config-as-Source data directory |
| `--addr` | `string` | `127.0.0.1:8090` | `KEEL_BIND_ADDR` | HTTP listen address (prefer loopback) |
| `--allow-shell` | `bool` | `false` | `KEEL_ALLOW_SHELL` (`"true"`) | Enables full interactive shell in console/terminal and allows `shell`/eval cron tasks (also requires `settings.allow_shell: true` for cron) |
| `--deadman` | `int` | `60` | — | Firewall Deadman auto-rollback window in seconds (must be `>= 10`). Note: if `settings.deadman_seconds` is already saved on disk, Keel logs a notice and continues using the saved setting for firewall edits until updated in Settings. |
| `--setup-token` | `string` | `""` | `KEEL_SETUP_TOKEN` | First-run setup token guard for non-loopback initialization (auto-generated and logged to `stderr` if unset on an uninitialized non-loopback bind) |

### `keel mcp`

Runs the JSON-RPC 2.0 MCP server over `stdin`/`stdout`. Diagnostic messages go to `stderr` only. Skips firewall Deadman recovery timers so it never races a running `keel serve` daemon.

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Data directory |
| `--scope` | `string` | `propose_only` | — | Caller scope: `read_only` \| `read_sensitive` \| `propose_only` \| `operator` |
| `--addr` | `string` | `""` | — | Panel bind address reported in MCP resources (defaults to `settings.bind_addr`, else `127.0.0.1:8090`) |

### `keel status`

Prints host telemetry and summary counts (sites, stacks, drift items, pending plans, Docker, proxy engine, firewall driver, Git sync, Deadman state).

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Data directory |
| `--json` | `bool` | `false` | — | Output structured JSON |

### `keel doctor`

Inspects runtime metadata, init system, `--data` writability, `auth/` permissions, admin initialization, drivers, CA pool, external binaries, TLS directories, and listen port availability. Exits `1` if any check has status `error` (`warn` exits `0`).

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Data directory to validate |
| `--addr` | `string` | `127.0.0.1:8090` | `KEEL_BIND_ADDR` | Configured listen address to test for loopback and port availability |
| `--json` | `bool` | `false` | — | Output JSON (`{"ok": bool, "checks": [...]}`) |

### `keel healthcheck`

Sends an HTTP `GET` probe to `<addr>/healthz` (proxy bypassed) and exits `0` only on HTTP `200`. Wildcard binds `0.0.0.0:` and `[::]:` are rewritten to `127.0.0.1:` and `[::1]:` automatically.

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--addr` | `string` | `127.0.0.1:8090` | `KEEL_BIND_ADDR` | `host:port` or full `http://` / `https://` URL |
| `--timeout` | `duration` | `3s` | — | HTTP probe timeout |

### `keel reset-password`

Resets a user's password from an environment variable (never accepted as a CLI flag to avoid shell history/process-list leaks), revokes active sessions for that user, and appends an `auth.password_reset` audit entry.

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Data directory |
| `--user` | `string` | `admin` | — | Username to reset |
| `--password-env` | `string` | `KEEL_NEW_PASSWORD` | — | Name of the environment variable holding the new password |

### `keel service print-unit`

Prints a hardened `systemd` unit file to `stdout` pointing to the current Keel executable path.

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--data` | `string` | `/etc/keel` | Config-as-Source data directory |
| `--addr` | `string` | `127.0.0.1:8090` | Listen address |
| `--user` | `string` | `""` | Service user override (defaults: `keel` for `safe`, `root` for `operator`) |
| `--profile` | `string` | `safe` | Privilege profile: `safe` \| `operator` |

### `keel upgrade`

Downloads the matching binary and `SHA256SUMS.txt` over TLS 1.2+, verifies SHA-256 before writing, backs up the existing binary to `<install-dir>/keel.prev`, and swaps atomically.

| Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--version` | `string` | `latest` | Release tag (e.g. `latest` or `v1.3.0`; leading `v` optional) |
| `--install-dir` | `string` | `/usr/local/bin` | Directory containing the `keel` binary |
| `--repo` | `string` | `Bistutu/keel` | GitHub `owner/repo` |
| `--dry-run` | `bool` | `false` | Print planned download, checksum, and swap steps without modifying disk |

### `keel plan`

Subcommands: `list`, `show <id>`, `approve <id>`, `reject <id> [reason]`, `rollback <id>`. Outputs JSON.

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Data directory |
| `--confirm-high-risk` | `bool` | `false` | — | Required when approving or rolling back a `high`-risk plan |

### `keel revisions`, `keel rollback`, and `keel drift`

| Command | Positional Args | Flag | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `keel revisions` | — | `--data` | `./data` | `KEEL_DATA_DIR` | Data directory |
| `keel revisions` | — | `--target` | `""` | — | Filter revisions by target path/name (returns up to 50 recent revisions) |
| `keel rollback` | `<revision-id>` | `--data` | `./data` | `KEEL_DATA_DIR` | Restores content from `<revision-id>` (or undoes creation/deletion) and prints JSON |
| `keel drift` | — | `--data` | `./data` | `KEEL_DATA_DIR` | Compares tracked files on disk against `revisions/manifest.json` SHA-256 hashes |

### `keel backup`

Runs a backup policy immediately using streaming `KEELENC2` AES-256-GCM encryption when encryption is enabled or a passphrase is provided. Falls back to the vaulted `secrets/backup_passphrase.secret` if the env var is empty.

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Data directory |
| `--policy` | `string` | `pol-default` | — | Backup policy ID |
| `--passphrase-env` | `string` | `KEEL_BACKUP_KEY` | — | Environment variable holding the optional encryption passphrase |

### `keel token`

Subcommands: `create`, `list`, `revoke <id>`. Outputs JSON (`create` prints both `token` metadata and the one-time `secret` starting with `keel_`).

| Flag | Type | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--data` | `string` | `./data` | `KEEL_DATA_DIR` | Data directory |
| `--name` | `string` | `""` | — | Human-readable token name (for `create`) |
| `--scope` | `string` | `propose_only` | — | Token scope: `read_only` \| `read_sensitive` \| `propose_only` \| `operator` |
| `--ttl` | `duration` | `0` | — | Optional expiration duration (e.g. `720h`; `0` means no expiry) |

### `keel seed` and `keel version`

| Command | Flags | Default | Env Fallback | Description |
| :--- | :--- | :--- | :--- | :--- |
| `keel seed` | `--data` | `./data` | `KEEL_DATA_DIR` | Populates demo sites, Compose stack, `systemd` spec, simulated drift on `sites/docs.json`, and a pending AI Change Plan |
| `keel version` (`--version`, `-v`) | `--verbose`, `--json` | `false` | — | Prints version (`1.3.0`); `--verbose` adds commit and build date; `--json` adds Go version, OS, and arch |

## Environment Variables

| Variable | Used By | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `KEEL_DATA_DIR` | Most CLI commands | `./data` | Overrides `--data` default directory |
| `KEEL_BIND_ADDR` | `serve`, `doctor`, `healthcheck` | `127.0.0.1:8090` | Overrides `--addr` default listen/probe address |
| `KEEL_ALLOW_SHELL` | `serve` | `false` | Setting to exact string `true` sets `--allow-shell=true` |
| `KEEL_SETUP_TOKEN` | `serve` | `""` | Shared secret required (`X-Keel-Setup-Token` or setup UI) to initialize an uninitialized non-loopback node |
| `KEEL_BACKUP_KEY` | `backup` CLI & `internal/backup` | `""` | Encryption passphrase fallback when `secrets/backup_passphrase.secret` is not set |
| `KEEL_NEW_PASSWORD` | `reset-password` | `""` | Default env var read by `--password-env` |
| `DOCKER_HOST` | `docker` subprocesses | Docker default | Point to a filtered socket proxy such as `tcp://docker-proxy:2375` instead of mounting `/var/run/docker.sock` |
| `SHELL` | Terminal PTY / pipe shell | `/bin/bash`, else `/bin/sh` | Preferred shell launched when `--allow-shell` is enabled |
| `TZ` | Docker image (`tzdata`) | `UTC` | Container timezone used for cron schedules and log timestamps |

> Keel stores runtime secrets (webhook HMAC keys, Telegram bot tokens, ACME Cloudflare token, database passwords, vaulted pending-plan `.env` values, backup passphrase) inside `<data>/secrets/*.secret` (`0600`), not in environment variables.

## Global Settings (`settings/config.json`)

Default values applied when `settings/config.json` does not exist yet (from `store.DefaultSettings()`):

| JSON Field | Type | Default | Constraints / Notes |
| :--- | :--- | :--- | :--- |
| `proxy_engine` | `string` | `"caddy"` | `"caddy"` or `"nginx"` |
| `bind_addr` | `string` | `"127.0.0.1:8090"` | Recorded address displayed in MCP resources |
| `allow_shell` | `bool` | `false` | Cannot be enabled unless `keel serve --allow-shell` was also passed at startup |
| `deadman_seconds` | `int` | `60` | Clamped/validated to `10`–`600` seconds |
| `git_sync` | `bool` | `true` | Auto-initializes local `.git` inside `--data` if `git` binary is installed |
| `language` | `string` | `"zh"` | Stored default (`"zh"` or `"en"`); Web UI initially auto-detects `navigator.language` |
| `site_base_dir` | `string` | `"/srv/www"` | Default parent directory for static sites |
| `instance_name` | `string` | `"Keel Node"` | Friendly label shown in UI and alerts |
| `trusted_proxies` | `[]string` | `[]` | CIDRs allowed to supply `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Proto` |
| `session_ttl_minutes` | `int` | `1440` | Absolute browser session lifetime (24h) |
| `session_idle_minutes` | `int` | `120` | Idle browser session timeout (2h) |
| `file_roots` | `[]string` | `[]` | Optional extra host directories permitted inside the File Manager jail |
| `webhook_url` | `string` | `""` | Legacy/global webhook target; secret lives in `secrets/webhook_secret.secret` |

Read-only status booleans returned by `GET /api/v1/settings`: `webhook_secret_set`, `backup_passphrase_set`.

## Data Directory Structure (`--data` / `KEEL_DATA_DIR`)

Keel enforces strict directory permissions (`auth/` and `secrets/` are `0700`, secret files are `0600`) and auto-generates a `.gitignore` excluding secrets, archives, logs, and runtime state.

| Path | Contents | Safe to Edit Manually? | Tracked in Revisions / Git? | Secret / Encrypted? | Include in Backups? |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `sites/<name>.json` | Declarative reverse-proxy site specs | Yes (triggers drift alert; adopt or rollback) | Yes | No | **Yes** (`pol-default`) |
| `reverse-proxy/Caddyfile`, `reverse-proxy/nginx/<name>.conf` | Rendered standard proxy configs | Yes (triggers drift) | Yes | No | **Yes** (`pol-default`) |
| `stacks/<name>/compose.yaml`, `meta.json` | Docker Compose stack definitions & metadata | Yes (triggers drift) | Yes | No | **Yes** (`pol-default`) |
| `stacks/<name>/.env` | Stack runtime environment secrets | Carefully (`0600`) | **Never** | **Secret** | Back up encrypted separately |
| `services/<name>.{json,service}` | Native `systemd` specs & rendered units | Yes (triggers drift) | Yes | No | **Yes** (`pol-default`) |
| `firewall/rules.json`, `firewall/rules.nft` | Declarative rules & rendered `nftables` config | Yes (triggers drift) | Yes | No | **Yes** (`pol-default`) |
| `firewall/deadman.json` | Active Deadman rollback timer state | **No** (runtime state) | **Never** | No (`0600` private file) | No |
| `schedules/tasks.json` | Declarative cron task definitions (6 task types: `shell`, `backup_site`, `backup_db`, `url_curl`, `clean_logs`, `renew_ssl`) | Yes (triggers drift) | Yes | No | **Yes** (`pol-default`) |
| `schedules/state.json`, `schedules/runs/<id>.jsonl` | Runtime execution state & stdout/stderr logs | **No** | **Never** | No | Optional |
| `backups/policies.json` | Backup schedules, include paths, retention | Yes | Yes | No | **Yes** |
| `backups/archives.json`, `backups/archives/` | Archive index, `.tar.gz`, and `.tar.gz.kenc` files | **No** | **Never** | `.kenc` = `KEELENC2` encrypted | Copy off-host |
| `backups/databases/` | Database dumps created by both API manual dumps and `backup_db` cron tasks (`0600` gzip + SHA-256) | **No** | **Never** | Sensitive data | Copy off-host encrypted |
| `databases/connections.json` | Database connection metadata (no plaintext passwords) | Prefer UI/API | Yes (no creds) | Passwords in `secrets/` | Yes (metadata only) |
| `databases/dumps/` | `dbmgr.DumpDatabase` fallback directory when no output directory is passed | **No** | **Never** | Sensitive data | Copy off-host encrypted |
| `acme/orders.json`, `acme/renewals.jsonl` | ACME v2 orders & renewal logs (`0700` dir) | **No** | **Never** | Account/cert keys in `secrets/` | Yes (encrypted) |
| `certs/` (`certs/private/` blocked) | TLS certificate inventory & private keys | Import via UI/API | Private keys **Never** | `certs/private/` **Secret** | Yes (encrypted) |
| `alerts/` | Alert rules, redacted channel metadata, state & history | Prefer UI/API | Secrets excluded | Secrets in `secrets/` | Yes (metadata) |
| `settings/config.json` | Global panel settings | Prefer Settings UI | Revisions only (protected from File API) | No | **Yes** (`pol-default`) |
| `plans/<id>.json`, `plans/<id>.rollback.json` | Pending/decided Change Plans & LIFO rollback data | **No** | Own lifecycle | `.env` vaulted in `secrets/` | Optional |
| `revisions/{blobs/,meta/,manifest.json}` | Content-addressed SHA-256 history & drift baseline | **No** | Internal | No | Optional |
| `audit/events.jsonl` | Append-only structured audit log (rotates up to 10 gzip archives) | **No** | **Never** | Sensitive actions logged (values redacted) | Archive off-host |
| `auth/` (`admin.json`, `users.json`, `sessions.json`, `tokens.json`) | PBKDF2-HMAC-SHA256 hashes, TOTP secrets, hashed sessions/tokens (`0700`/`0600`) | **No** | **Never** | **Secret** | Yes (encrypted, separate) |
| `secrets/*.secret` | Isolated vault (`backup_passphrase`, `webhook_secret`, `acme_cloudflare_token`, `acme_account_*`, `acme_cert_key_*`, `plan_env_*`, DB creds) (`0700`/`0600`) | **No** | **Never** | **Secret** | **Critical** (store in separate encrypted vault / password manager) |
| `logs/` | Auxiliary service log workspace | Read-only | **Never** | May contain app logs | Optional |

> **Note**: `backups` default policy (`pol-default`) backs up `["sites", "reverse-proxy", "stacks", "services", "firewall", "schedules", "settings"]`. Internal exclusion rules skip `auth`, `secrets`, `backups/archives`, `.git`, and `revisions/blobs` — if you add `certs` to a custom policy, keep that archive encrypted because `certs/private` is not excluded by `isExcludedFromBackup`.

## Driver Selection & Detection

Keel detects host tools dynamically via `PATH` lookups (`exec.LookPath`) and privilege checks. Check the active drivers anytime with `keel doctor` or `keel status --json`.

| Subsystem | Detection Order | Live Driver Requirement | Fallback Behavior |
| :--- | :--- | :--- | :--- |
| **Reverse Proxy** (`internal/proxy`) | 1. `caddy` → 2. `nginx` → 3. `settings.proxy_engine` (else `caddy`) | Binary on `PATH` and permission to validate/reload | `dryrun`: renders files under `reverse-proxy/` without running reload |
| **Firewall** (`internal/firewall`) | 1. `nft` → 2. `ufw` → 3. `iptables-restore` | Must run as **root (`euid == 0`)**; non-root immediately selects `dryrun` | `dryrun`: renders `firewall/rules.nft` without touching kernel netfilter |
| **Terminal Shell** (`internal/server`) | Build tag `linux`: `/dev/ptmx` + `/dev/pts` (`pty_linux.go`) | `--allow-shell` flag, `settings.allow_shell: true`, same-Origin check, **and** interactive admin session (max 4 sessions, 2h timeout, 64 KiB WS frame cap) | Graceful `pipe` shell when `/dev/ptmx` is unavailable or on non-Linux hosts (`pty_available: false`) |
| **Docker & Compose** (`internal/runtime`) | `docker` daemon ping; `docker compose` v2 plugin or `docker-compose` | Reachable socket or `DOCKER_HOST` | Declarative Compose file editing only |
| **Databases** (`internal/dbmgr`) | MySQL: `mysql` / `mariadb` (`mysqldump` / `mariadb-dump`); MariaDB: `mariadb` / `mysql` (`mariadb-dump` / `mysqldump`); PostgreSQL: `psql` / `pg_dump`; Redis: `redis-cli`; SQLite: `sqlite3` | Client binary on `PATH` | Stores connection metadata safely; queries/dumps return tool-unavailable error |
| **OS Updates** (`internal/runtime`) | 1. `apt-get` → 2. `dnf` → 3. `apk` | Read-only check only | Reports unsupported package manager |

## Reverse Proxy Deployment Configs (HTTPS in Front of `127.0.0.1:8090`)

If you prefer accessing Keel over a domain name instead of an SSH tunnel or VPN:

1. Place Keel behind TLS using **Caddy** or **Nginx** forwarding to `127.0.0.1:8090`.
2. Add your reverse proxy's address (for example `["127.0.0.1/32", "::1/128"]`) to **`trusted_proxies`** in **Settings** (`settings/config.json`) so Keel honors `X-Forwarded-For` and `X-Forwarded-Proto: https` (enabling `Secure` cookies and HSTS) **only** from that proxy.
3. Preserve WebSocket upgrade headers (`Connection`, `Upgrade`) for `/api/v1/terminal/ws` and disable response buffering for SSE log streams (`/api/v1/logs/stream`).

### Caddyfile

```caddyfile
panel.example.com {
    # Optional: restrict access to an office/VPN CIDR
    # @blocked not remote_ip 100.64.0.0/10 192.168.1.0/24
    # respond @blocked 403

    reverse_proxy 127.0.0.1:8090 {
        # Caddy forwards WebSocket upgrades and X-Forwarded-* automatically.
        # Flush immediately so SSE log streams update in real time.
        flush_interval -1
    }
}
```

Reload with `sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy`.

### Nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 80;
    listen [::]:80;
    server_name panel.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name panel.example.com;

    ssl_certificate     /etc/letsencrypt/live/panel.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/panel.example.com/privkey.pem;

    # Match File Manager upload limit (32 MiB)
    client_max_body_size 36m;

    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_http_version 1.1;

        # Client identity & TLS scheme (honored when 127.0.0.1/32 is in trusted_proxies)
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket support for interactive terminal (/api/v1/terminal/ws)
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $connection_upgrade;

        # Disable buffering for real-time SSE streams and long terminal sessions
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

Validate and reload with `sudo nginx -t && sudo systemctl reload nginx`.

> Keep `/api/v1/terminal/ws` disabled in production unless you explicitly pass `--allow-shell`, and always pair an internet-facing panel with **TOTP 2FA** or VPN/mTLS gating at the reverse proxy. See [Security Model](./SECURITY.md).
