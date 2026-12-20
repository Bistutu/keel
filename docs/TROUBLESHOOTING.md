# Troubleshooting & FAQ

Start almost every investigation with `keel doctor`. It inspects host binaries, drivers, permissions, CA roots, and port availability in under a second without modifying state.

```bash
keel doctor --data /etc/keel --addr 127.0.0.1:8090
```

| Status | Meaning | Exit Code Impact |
| :--- | :--- | :--- |
| `[OK]` | Check passed | None |
| `[WARN]` | Optional dependency missing, non-loopback bind, uninitialized admin, or port already held (normal if `keel serve` is already running) | Exits `0` |
| `[ERROR]` | Blocking issue such as unreadable or unwritable `--data` directory | Exits `1` |

Use `--json` when capturing diagnostics for bug reports (`keel doctor --data /etc/keel --json`).

---

## Startup, Bind & Permissions

### `listen tcp 127.0.0.1:8090: bind: address already in use`
- Another Keel process (or another service) already holds port `8090`.
- Check with `ss -tulpn | grep 8090` or `lsof -i :8090`.
- Either stop the existing process (`sudo systemctl status keel`) or bind Keel to a different port with `--addr 127.0.0.1:8091` (or `KEEL_BIND_ADDR=127.0.0.1:8091`).

### `data_dir` error: permission denied
- Under the `safe` `systemd` profile, Keel runs as user `keel:keel`. If you manually ran `keel seed` or `keel doctor` as `root`, files inside `/etc/keel` may now be owned by `root`.
- Fix ownership and tighten sensitive directories:

```bash
sudo chown -R keel:keel /etc/keel
sudo chmod 0700 /etc/keel/auth /etc/keel/secrets
```

### `auth_perms` warning (`mode 0755`, recommend `0700`)
- Tighten permissions on `auth/` and `secrets/`:

```bash
chmod 0700 /etc/keel/auth /etc/keel/secrets
chmod 0600 /etc/keel/auth/*.json /etc/keel/secrets/*.secret 2>/dev/null || true
```

### `tls_roots` warning in minimal Docker image
- The `runtime-minimal` (`scratch`) image depends on copied `ca-certificates.crt`. If you built a custom minimal container without CA certificates, HTTPS probes, ACME calls, and Slack/Discord/Telegram alerts will fail TLS verification. Use the default `runtime-alpine` image or mount/install `ca-certificates`.

### `keel upgrade` fails with `permission denied` or `SHA-256 mismatch`
- Run `sudo keel upgrade` when installing to `/usr/local/bin`.
- If SHA-256 mismatches, **do not bypass verification**; re-try the download or check for proxy interception / partial CDN propagation on a brand-new release tag.

---

## Auth, Sessions, Reverse Proxy & Terminal

### Setup wizard returns `403 setup_token_invalid`
- Initializing admin credentials over a non-loopback bind (including Docker `0.0.0.0:8090`) requires `KEEL_SETUP_TOKEN`.
- If you did not set one explicitly, retrieve the one-time generated token from startup logs:

```bash
docker compose logs keel | grep "one-time setup token"
# or
sudo journalctl -u keel | grep "one-time setup token"
```

### Locked out of admin password
- Reset it directly from the host shell via environment variable (never as a CLI flag):

```bash
export KEEL_NEW_PASSWORD="NewStrongPassword!2026"
sudo -E -u keel keel reset-password --data /etc/keel --user admin --password-env KEEL_NEW_PASSWORD
unset KEEL_NEW_PASSWORD
```

- All existing browser sessions for `admin` are revoked automatically.

### `403 csrf_invalid` on mutations behind a reverse proxy
- Browser cookie mutations (including logout) require header `X-Keel-CSRF` matching the session cookie. Make sure your reverse proxy does not strip `X-Keel-*` headers or cache `/api/v1/*` responses.

### `403 session_required` when calling an API endpoint with a `keel_...` Bearer token
- Sensitive administrative actions are **`sessionOnly`** — even an `operator` API token cannot call them. These include token management (`/tokens*`), `PUT /api/v1/settings`, `/users*`, password/TOTP changes, active browser session management (`/auth/sessions*`), terminal/console execution, backup restore, manual schedule execution, certificate import, alert channel edits/tests, process signals, file `chmod`/batch/`trash` deletion, audit export, `docker prune`, database connection/DB/user/dump writes (and `allow_write: true` SQL queries), `PUT /api/v1/acme/cloudflare-token`, `PUT /api/v1/security/ssh`, `ssh/keys`, Fail2ban unban, and `PUT /api/v1/toolbox/hosts`. Use an interactive browser session instead.

### Client IP always shows `127.0.0.1` or `Secure` cookie/HSTS missing behind Nginx/Caddy
- Keel ignores `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Proto` unless the TCP peer IP matches **`trusted_proxies`** in **Settings** (`settings/config.json`).
- Add `["127.0.0.1/32", "::1/128"]` (or your proxy container's subnet CIDR) and reload.

### WebSocket terminal fails to connect or shows `pipe` mode (`pty_available: false`)
- Check that Keel was started with **both** `--allow-shell` (or `KEEL_ALLOW_SHELL=true`) **and** `settings.allow_shell: true`, that your request matches the panel's `Origin` (`sameOriginCheck`), and that you are signed into an interactive browser session (API tokens are blocked). Keel caps interactive terminals at `4` concurrent sessions with a `2h` timeout.
- Behind **Nginx**, verify you forwarded `proxy_http_version 1.1`, `Upgrade $http_upgrade`, and `Connection $connection_upgrade` (copy the full snippet from [Configuration Reference](./CONFIGURATION.md#nginx)).
- In restricted containers without `/dev/ptmx` or `/dev/pts`, or on non-Linux hosts, Keel gracefully falls back to `pipe` mode rather than failing. That behavior is normal and reported in `/api/v1/meta/capabilities`.

### Repeated `429` login errors
- `LoginGuard(2048)` enforces per-IP backoff after failed login attempts. Wait for the `Retry-After` interval before retrying.

---

## Caddy, Nginx & ACME (HTTP-01 / DNS-01)

### Site saves show `dry_run: true` and live proxy does not reload
- `caddy` or `nginx` was not found on `PATH`, or the Keel user lacks permission to validate/reload the system proxy.
- Run `keel doctor` to check `proxy_engine` and `bin:caddy` / `bin:nginx`.
- Under `systemd`, the `safe` profile intentionally cannot write `/etc/caddy` or `/etc/nginx`; switch to `--profile operator` or configure your system proxy to include files from `/etc/keel/reverse-proxy/`.

### Site save fails with validation error or rolls back immediately
- Keel wraps single Nginx server blocks in temporary `events {} http {}` config and runs `nginx -t` (or `caddy validate`). If reload fails, Keel automatically rolls back the prior revision.
- Check for duplicate domains across two sites, invalid characters (`;`, `{`, `}`, CRLF, quotes), or a custom snippet containing a syntax error.

### Browser warns certificate is untrusted after ACME issuance
- Keel enables **`DefaultStagingMode: true`** by default, so orders use **Let's Encrypt Staging** unless you explicitly set `staging: false` (or supply a production `directory_url`). Once staging validation passes, re-issue with staging disabled.

### ACME HTTP-01 challenge fails
- Keel serves `GET /.well-known/acme-challenge/{token}` directly. Verify:
  1. DNS `A`/`AAAA` points to this host.
  2. External port `80` reaches Keel (or your front proxy forwards `/.well-known/acme-challenge/` to `http://127.0.0.1:8090`).

### ACME DNS-01 fails with Cloudflare
- Ensure your Cloudflare API token has **Zone → DNS → Edit** permission for the target zone and is saved in **ACME** settings (stored in `secrets/acme_cloudflare_token.secret`).
- For manual DNS-01, confirm the `_acme-challenge.<domain>` TXT record has propagated before completing verification (`dig TXT _acme-challenge.example.com`).

---

## Docker, Compose & App Store

### `docker` check shows `daemon unavailable (declarative Compose mode only)`
- Verify Docker is running (`sudo systemctl status docker`).
- If Keel runs as the non-root `keel` user (or UID `10001` in Docker Compose), it needs access to either:
  - A filtered socket proxy (`DOCKER_HOST=tcp://docker-proxy:2375` — recommended), or
  - The host `docker` group (`group_add: ["<docker-gid>"]` in Compose). Remember that direct `/var/run/docker.sock` access is equivalent to host root.
- Ensure either the `docker compose` v2 plugin or standalone `docker-compose` binary is installed.

### App Store stack fails to start on port conflict
- Check which port is already bound (`ss -tulpn` or **Overview → Ports**). Edit the host port mapping in `compose.yaml` (e.g. `127.0.0.1:3002:3001`) and restart the stack.

### `.env` values show as masked or missing in Files view
- This is intentional. `stacks/<name>/.env` is hard-blocked from the File Manager API and `revisions/`/`git_sync`. View or edit stack environment variables from the **Containers** split editor (requires `read_sensitive` / `operator` scope). Plaintext reads are logged as `secret.read` in `audit/events.jsonl`.

---

## Databases

### Query or dump fails with tool unavailable
- Keel executes native CLI clients rather than embedding heavy drivers: install `mysql-client` / `mariadb-client`, `postgresql-client`, `redis-tools`, or `sqlite3` on the host running Keel (or inside a custom image). Check available binaries in **Databases** (`GET /api/v1/databases/drivers`).

### Write SQL / Redis commands rejected in workbench
- The database workbench runs **read-only by default** to prevent accidental mutations. Switch to write mode explicitly from an interactive browser session (`allow_write: true` is rejected for Bearer API tokens), and prefer taking a gzip + SHA-256 dump first.

---

## Firewall, Deadman, SSH Hardening & Fail2ban

### Firewall changes report `dry_run: true`
- Live OS firewall mutation requires **`euid == 0`** (`root` / `operator` profile) and one of `nft`, `ufw`, or `iptables-restore` on `PATH`. Non-root processes (`safe` profile, unprivileged containers, local dev) intentionally stay in `dryrun` mode instead of failing with `EPERM`.

### Firewall rolled back unexpectedly after ~60 seconds
- The **Deadman auto-rollback** timer fired because the change was not confirmed in time. Re-apply the rule change and click **Confirm** (or call `POST /api/v1/firewall/confirm`) before `deadman_seconds` expires.

### Error `409 rule_stale` on firewall save
- Another tab, operator, or Deadman rollback changed `firewall/rules.json` since you loaded it. Refresh the firewall view and re-apply your edit against the latest revision.

### Cannot remove port `22` or `8090` from allowed ports
- Keel protects `protected_ports` (default `[22, 8090]`) to prevent locking out SSH and the panel itself. Change SSH port first (and verify login in a second terminal!) before adjusting `protected_ports`.

### `sshd_config` save fails or `fail2ban` unban returns error
- Keel validates staged changes via `sshd -t -f <tmp>` before writing `/etc/ssh/sshd_config` (creating a `.keel.bak` backup). Fix the reported `sshd -t` directive error and preview again.
- Fail2ban unban strictly validates IP/CIDR syntax, requires `fail2ban-client` on `PATH`, and enforces `sessionOnly` (browser session only).

---

## MCP Client Connection & Scopes

### Client connects to `keel mcp` stdio but fails to parse JSON
- Verify nothing else writes to `stdout`. Keel sends all logs to `stderr`. Confirm your client config passes `["mcp", "--data", "/path/to/data", "--scope", "propose_only"]` without shell wrappers that print banners.

### `keel_get_secret_env` or `keel_decide_plan` is missing from `tools/list`
- Unauthorized tools are **hidden dynamically** based on scope:
  - `read_only`: 17 tools
  - `read_sensitive`: 18 tools (adds `keel_get_secret_env`)
  - `propose_only`: 18 tools (adds `keel_propose_change`; intentionally **cannot** read plaintext `.env`)
  - `operator`: 20 tools (adds `keel_decide_plan` and `keel_get_secret_env`)
- Create a token with the exact minimum scope required. See [MCP Server Guide](./MCP.md#scope-matrix).

### `POST /mcp` returns `401` or `410 plan_expired`
- `401`: Missing or revoked Bearer token (`Authorization: Bearer keel_...`). Generate a new token with `keel token create` or in **Settings → Tokens**.
- `410 plan_expired`: Change Plans expire after **24 hours** (`ttl_seconds`, default `86400`). Re-submit the proposal so the diff is recomputed against current disk state.

### High-risk plan approval or rollback rejected
- High-risk plans (such as firewall changes or destructive operations) require explicit confirmation (`confirm_high_risk: true` in API/MCP, `--confirm-high-risk` in `keel plan approve/rollback`, or the confirmation toggle in the UI).

---

## Backups & Encryption

### Scheduled encrypted backup fails with missing passphrase
- When a policy has `encrypt: true`, Keel refuses to downgrade silently to plaintext. Set `backup_passphrase` in **Settings** (`secrets/backup_passphrase.secret`) or export `KEEL_BACKUP_KEY` in the daemon environment.

### Restore fails with `SHA-256 checksum mismatch` or truncation error
- `KEELENC2` appends a zero-length authenticated EOF marker so truncated downloads or corrupted chunks fail immediately. Re-copy the archive from your backup target and check `sha256sum` against the recorded index value.

### Restore fails on path or size limit
- Restore validates every entry against tar-slip/symlink escapes and enforces limits of `64 MiB` per file, `512 MiB` total uncompressed, and `10,000` entries. Do not place large media directories or database data volumes inside Keel's declarative config backups — back those up with `backups/databases/` or dedicated volume snapshots.

### `keel_backup` verify fails on a legacy v1.0.0 `.kenc` file
- Keel reads both `KEELENC2` and legacy `KEELENC1` archives. Verify you supplied the exact passphrase used when the archive was created (trailing whitespace is trimmed).

---

## Frequently Asked Questions (FAQ)

### Why plain files instead of SQLite or PostgreSQL?
Because server state belongs in readable, diffable, standard files (`Caddyfile`, Nginx `.conf`, `compose.yaml`, `.service`, `rules.nft`, JSON specs). You can inspect them over SSH, track them in Git, edit them with standard tools, and recover a server even without Keel running.

### Does Keel lock me in?
No. All generated proxy configs, Compose files, and `systemd` units are standard formats. Run `sudo sh scripts/install.sh --uninstall` anytime and every running workload continues uninterrupted.

### How is Keel different from 1Panel, aaPanel, or BaoTa?
Keel intentionally trades heavy runtime stacks and opaque databases for:
- **Zero external dependencies**: one static Go binary (`CGO_ENABLED=0`), no bundled database/Redis/Python/Node runtime.
- **Config-as-Source & SHA-256 drift detection**: manual SSH edits are surfaced as diffs (Adopt or Rollback), never silently overwritten.
- **Safety rails by default**: loopback bind, no default password, `secrets/` isolation, `protected_ports`, Deadman firewall rollback, and `sessionOnly` admin routes.
- **Human-approved AI governance**: MCP `propose_only` agents submit validated Change Plans with diffs and LIFO batch rollback rather than executing arbitrary root shell commands.

### What is Keel's resource footprint?
Keel runs as a single static Go binary with a `256M` `MemoryMax` cap in the default `systemd` unit and typically uses far less under idle monitoring (3s telemetry ring buffer, zero external DB/Redis daemons).

### Does Keel work offline or in air-gapped networks?
Yes. There is no required cloud login, no telemetry, no external runtime CDN assets in the embedded web UI, and all 24 App Store templates are embedded inside the binary. Only optional actions (downloading updates via `keel upgrade`, issuing Let's Encrypt ACME certificates, pulling container images, or firing outbound webhooks) need internet access.

### What license is Keel released under?
[Apache License 2.0](../LICENSE) — permissive, OSI-approved, with no AGPL/GPL copyleft obligations or proprietary feature split.

### How do I report a bug or contribute?
- General bugs and feature requests: open an issue on [GitHub](https://github.com/Bistutu/keel/issues) and include `keel version --verbose` and `keel doctor --json` output (redact any hostnames or private paths).
- Security vulnerabilities: **never** open a public issue — follow [SECURITY.md](../SECURITY.md) to report privately via GitHub Security Advisories.
- Pull requests: read [CONTRIBUTING.md](../CONTRIBUTING.md) and run `./scripts/regression.sh` locally before submitting.
