# Day-2 Operations Runbook

Practical procedures for running, upgrading, backing up, securing, monitoring, and cleanly removing Keel in production.

## Running Under `systemd`

### `systemd` Service Profiles

Generate the exact unit file matching your binary path and flags with `keel service print-unit`:

```bash
# Default least-privilege profile (user: keel, ProtectSystem=strict, MemoryMax=256M)
keel service print-unit --data /etc/keel --addr 127.0.0.1:8090 --profile safe

# Operator profile (user: root, writes /etc/systemd/system, /etc/caddy, /etc/nginx, CAP_NET_ADMIN for live firewall)
keel service print-unit --data /etc/keel --addr 127.0.0.1:8090 --profile operator
```

| Profile | User | Writable Paths | Capabilities / Hardening | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **`safe`** (default) | `keel:keel` | `/etc/keel` only | `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `MemoryMax=256M`, `RestrictSUIDSGID=true`, `SystemCallArchitectures=native` | Config-as-Source authoring, MCP `propose_only`, reverse-proxy config rendering, Docker via filtered proxy |
| **`operator`** | `root` | `/etc/keel`, `/etc/systemd/system`, `-/etc/caddy`, `-/etc/nginx` (`-` optional prefix) | `ProtectSystem=full`, `PrivateTmp=true`, `EnvironmentFile=-/etc/keel.env`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_KILL` | Live `nft`/`ufw`/`iptables` firewall rules, system Caddy/Nginx reloads, `systemd` unit installation |

### Hardened Unit Example (`safe` profile)

```ini
[Unit]
Description=Keel Server Control Plane (Config-as-Source)
Documentation=https://github.com/Bistutu/keel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=keel
Group=keel
EnvironmentFile=-/etc/keel.env
ExecStart=/usr/local/bin/keel serve --data /etc/keel --addr 127.0.0.1:8090
WorkingDirectory=/etc/keel
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0027

# Hardening (least privilege)
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/etc/keel
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
SystemCallArchitectures=native
MemoryMax=256M
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Install and manage:

```bash
sudo tee /etc/systemd/system/keel.service >/dev/null < <(keel service print-unit --data /etc/keel --profile safe)
sudo systemctl daemon-reload
sudo systemctl enable --now keel.service

# Routine checks
sudo systemctl status keel.service
sudo journalctl -u keel.service -n 100 --no-pager
keel healthcheck --addr 127.0.0.1:8090
```

To supply optional environment variables such as `KEEL_SETUP_TOKEN` or `KEEL_BACKUP_KEY`, place them in a root-only `0600` `/etc/keel.env` file (loaded automatically via `EnvironmentFile=-/etc/keel.env`) or a `systemd` drop-in (`sudo systemctl edit keel.service`).

## Running Under Docker Compose

Using the repository's hardened [`docker-compose.yml`](../docker-compose.yml) (backed by multi-arch `ghcr.io/bistutu/keel:latest` and non-root UID `10001` `runtime-minimal` scratch images, with `ENTRYPOINT ["/usr/local/bin/keel"]` + `CMD ["serve"]`):

```bash
# Check status and healthcheck
docker compose ps
docker compose logs --tail=100 keel

# Pull & recreate with a newer release image
docker compose pull keel
docker compose up -d keel

# Optional: enable the built-in filtered Docker socket proxy profile
docker compose --profile docker-proxy up -d

# Run CLI commands directly via the container entrypoint
docker compose exec keel /usr/local/bin/keel doctor --data /data
docker compose exec keel /usr/local/bin/keel status --data /data
```

Key operational reminders for containerized deployments:
- Keep host port binding on `127.0.0.1:8090:8090` unless behind a trusted VPN or firewall.
- Back up the `keel_data` named volume regularly (see below).
- For Docker management from inside the Keel container, prefer the built-in `--profile docker-proxy` service (`DOCKER_HOST=tcp://docker-proxy:2375` on an `internal: true` network) rather than exposing port `2375` or mounting `/var/run/docker.sock` unless you explicitly accept host-root equivalence.

## Upgrading & Safe Rollback

### Binary Upgrade (`keel upgrade` or `install.sh --upgrade`)

Always preview first with `--dry-run`, and verify a recent backup exists before upgrading:

```bash
keel backup --data /etc/keel --policy pol-default
keel upgrade --dry-run
sudo keel upgrade --version v1.3.0 --install-dir /usr/local/bin
sudo systemctl restart keel.service
keel healthcheck --addr 127.0.0.1:8090
keel version --verbose
```

Both `keel upgrade` and `scripts/install.sh` resolve `latest` once (avoiding TOCTOU drift between binary and checksum downloads), normalize missing `v` version prefixes, verify SHA-256 over TLS 1.2+, preserve the previous binary at `<install-dir>/keel.prev`, and swap atomically.

Alternatively, upgrade in one step with `scripts/install.sh --upgrade` (which automatically restarts an active `keel.service`, runs `keel healthcheck --addr`, and **auto-rolls back to `keel.prev`** if the healthcheck fails):

```bash
sudo sh scripts/install.sh --upgrade --version v1.3.0 --service systemd --profile safe --addr 127.0.0.1:8090
```

Non-root installs without `systemd` are supported via `--service none`:

```bash
sh scripts/install.sh --service none --install-dir "$HOME/.local/bin" --data-dir "$HOME/.keel"
```

### Instant Binary Rollback

Restore `.prev` and restart via `install.sh --rollback` (or manually):

```bash
sudo sh scripts/install.sh --rollback --install-dir /usr/local/bin --service systemd
# Or manually:
sudo mv /usr/local/bin/keel.prev /usr/local/bin/keel
sudo systemctl restart keel.service
keel healthcheck --addr 127.0.0.1:8090
```

Configuration files remain plain JSON/YAML/text and are backward-compatible across `v1.0.x`–`v1.3.x` (Keel reads legacy `KEELENC1` encrypted backups in addition to writing `KEELENC2`).

## Encrypted Backups (`KEELENC2`) & Disaster Recovery

Keel writes streaming, chunked **AES-256-GCM** encrypted archives (`KEELENC2`, 64 KiB default chunks, 16 MiB max chunk, PBKDF2-HMAC-SHA256 key derivation with 120,000 iterations, plus an authenticated zero-length EOF marker to catch truncation). It never buffers the entire archive in RAM and still reads legacy `KEELENC1` archives.

> **Important**: If a policy sets `encrypt: true` and neither `KEEL_BACKUP_KEY` nor `secrets/backup_passphrase.secret` is configured, Keel **fails loudly** instead of silently falling back to plaintext.

### Running & Verifying Backups

Pass the passphrase via environment variable (never as a CLI argument):

```bash
export KEEL_BACKUP_KEY="your-strong-passphrase"
keel backup --data /etc/keel --policy pol-default --passphrase-env KEEL_BACKUP_KEY
```

Alternatively, store the passphrase once in Keel's isolated vault via **Settings** (saved to `<data>/secrets/backup_passphrase.secret` with mode `0600`) so scheduled backups and `keel backup` use it automatically.

Verify archive integrity (SHA-256 checksum check + full streaming decryption and tar-entry validation):

- **UI**: **Tasks & Backups** (`#/automation?tab=backups`) → **Verify**
- **API**: `POST /api/v1/backups/archives/{id}/verify` (returns verification message)
- **Off-host checksum check**:

```bash
sha256sum /etc/keel/backups/archives/<archive>.tar.gz.kenc
```

### Safe Restore Procedure

1. Run **Restore Preview** (`POST /api/v1/backups/archives/{id}/restore-preview` or UI button) to inspect every file inside the archive and verify SHA-256 + decryption succeed.
2. Trigger **Restore** (`POST /api/v1/backups/archives/{id}/restore` — requires an interactive browser session, `sessionOnly`).
3. During restore, Keel executes a **two-pass check**:
   - Pass 1 validates every tar entry for path traversal, symlinks, and caps (`64 MiB` per file, `512 MiB` total uncompressed, `10,000` entries).
   - Pass 2a automatically creates a **safety pre-restore backup** (`pre-restore` policy ID, preserving encryption if a passphrase is provided).
   - Pass 2b writes restored files back safely.
4. Reload managed services (Caddy/Nginx/firewall) and run `keel drift --data /etc/keel` to confirm disk state matches expectations.

### Disaster Recovery on a Fresh Host

Because `pol-default` backs up declarative configs (`sites`, `reverse-proxy`, `stacks`, `services`, `firewall`, `schedules`, `settings`) and intentionally excludes `secrets/` and `auth/`:

1. Install Keel on the fresh host and restore your encrypted copy of `secrets/` (`0700`/`0600`) and `auth/` (`0700`/`0600`) — or re-initialize admin credentials and re-enter vault secrets (DB passwords, webhook secrets, Cloudflare token).
2. Restore any off-host `.env` files (`stacks/<name>/.env`, mode `0600`), database dumps (`backups/databases/` or `databases/dumps/`), and `certs/private/` keys.
3. Restore the `KEELENC2` config archive (and place it in `backups/archives/` if restoring through Keel's UI/API).
4. Run `keel doctor --data /etc/keel` to confirm permissions and drivers before starting `keel serve`.

### Database Dumps

Both manual dumps created from **Databases** (`#/databases`) and scheduled `backup_db` cron tasks write `0600` gzip archives with matching SHA-256 metadata to `backups/databases/` (`databases/dumps/` is only the `dbmgr.DumpDatabase` fallback when no output directory is specified). Copy them off-host onto encrypted storage alongside your Keel config archives.

## Handling SSH Drift

Keel tracks the SHA-256 hash of every managed config file in `revisions/manifest.json`. When you edit a file directly over SSH (e.g., `vim /etc/keel/sites/blog.json` or `reverse-proxy/Caddyfile`), Keel **never silently overwrites it**. Instead, it raises a drift alert.

### Inspect Drift

```bash
keel drift --data /etc/keel
```

In the UI, open **Changes** (`#/plans?tab=drift`) to view the exact Myers unified diff between the last recorded revision (`expected_sha256`) and the live file on disk (`actual_sha256`).

### Adopt vs Revert

| Situation | Recommended Action | Command / UI Action |
| :--- | :--- | :--- |
| The SSH hotfix is intentional and you want to keep it | **Adopt** — records the current disk content as the new canonical revision | UI **Adopt** button, or `POST /api/v1/drift/adopt` with `{"path": "..."}` |
| The edit was accidental or you want to undo it | **Revert** — restores the previous tracked revision cleanly | UI **Rollback** button, or inspect `keel revisions --target <file>` then `keel rollback <revision-id>` |

After adopting or reverting, run `keel drift --data /etc/keel` to confirm the queue is clean (`[]`).

## Firewall Safety & Deadman Rollback

Keel's firewall manager enforces:
- **Protected ports**: defaults to `[22, 8090]` so changes cannot accidentally block SSH or the panel.
- **Docker guard (`keel_docker_guard`)**: protects container-published ports from bypassing host rules on `nftables` (`table inet keel_docker_guard`) and `DOCKER-USER` on `iptables`.
- **Optimistic concurrency**: rejects stale writes with `409 rule_stale`.
- **Persisted Deadman timer** (`firewall/deadman.json`, default `60s`, configurable `10`–`600s` in Settings): every firewall apply starts a countdown. If you lose connectivity and fail to confirm (`POST /api/v1/firewall/confirm` or click **Confirm** in **Firewall**), Keel automatically rolls back to the previous revision and reconciles rendered rules.

### Recovering if Locked Out or Restarting Mid-Change

- **Wait for the timer**: If `keel serve` is running and the change was not confirmed, wait out `deadman_seconds` (default 60s) — Keel reverts automatically and logs `firewall.auto_rollback` to `audit/events.jsonl`.
- **If the server rebooted or Keel restarted while Deadman was active**: On startup, `keel serve` reads `firewall/deadman.json`. If the timer expired while stopped, it immediately executes auto-rollback; otherwise it resumes the remaining countdown.
- **Manual rollback from local/console SSH**:
  1. Check revisions: `keel revisions --data /etc/keel --target firewall/rules.json`
  2. Roll back: `keel rollback <prev-revision-id> --data /etc/keel`
  3. Inspect `firewall/rules.nft` and remove any stale `/etc/keel/firewall/deadman.json` **only** after verifying the live ruleset (`nft list table inet keel_filter`, `ufw status`, or `iptables -L`).
- **Verify `euid` before debugging "nothing applied"**: Non-root Keel processes intentionally run in `dryrun` mode.

## Monitoring, SSL Expiry & Alert Channels

### Health & Status Probes

Use `keel healthcheck` for liveness monitors, uptime probes, or `systemd` watchdog scripts:

```bash
keel healthcheck --addr http://127.0.0.1:8090 --timeout 3s
keel status --data /etc/keel --json
```

`/healthz` returns HTTP `200` without authentication.

### SSL Expiry & ACME Renewal

- **Live TLS inspection**: Check expiry dates of managed or remote domains under **Websites → Certificates** (`POST /api/v1/certs/inspect`, SSRF-guarded).
- **Automated renewal**: Create a scheduled task of type `renew_ssl` in **Tasks & Backups** (`#/automation?tab=cron`), and inspect renewal history in `acme/renewals.jsonl`.
- **Built-in cron task types**: `shell`, `backup_site`, `backup_db`, `url_curl`, `clean_logs`, and `renew_ssl`. Note that `shell` tasks containing interpreters or shell metacharacters are blocked unless **both** `--allow-shell` and `settings.allow_shell: true` are enabled.

### Alert Channels

Configure rules across **8 built-in rule types** (`cpu_high`, `mem_high`, `disk_high`, `inode_high`, `service_down`, `cert_expiring`, `drift_detected`, `backup_failed`) with sustain window, cooldown, overnight quiet hours, and auto-resolve in **Alerts** (`#/alerts`). All outbound deliveries use `internal/netguard` (`SafeDialContext` single-resolve IP pinning, `Proxy: nil`, redirects disabled, blocking link-local/metadata/internal ranges).

| Channel Type | Configuration Notes | Secret Stored in `secrets/` |
| :--- | :--- | :--- |
| **`webhook`** | HTTPS/HTTP endpoint; Keel sends `X-Keel-Event: alert` and HMAC-SHA256 `X-Keel-Signature: sha256=<hex>` when a signing secret is configured | Optional HMAC signing key |
| **`slack`** | Incoming Webhook URL | Webhook secret/token |
| **`discord`** | Discord Webhook URL | Webhook secret/token |
| **`telegram`** | Numeric/string `chat_id` + Bot API token (defaults to `https://api.telegram.org/bot<token>/sendMessage`; optional `target_url` override) | Telegram bot token |

Channel create, edit, delete, and **Test** calls require an interactive browser session (`sessionOnly`). Always send a test alert after adding a channel.

## Git Sync Workflow

When `git_sync` is `true` (default) and `git` is on `PATH`, Keel automatically runs `git init -q` inside `--data` and writes a `.gitignore` excluding:

```text
auth/
secrets/
revisions/
audit/
backups/archives/
schedules/runs/
schedules/state.json
certs/private/
*.env
*.key
*.kenc
```

Every `AtomicWrite` / `AtomicWriteBatch` emits a coalesced local commit asynchronously (with `GIT_TERMINAL_PROMPT=0` so Keel never hangs waiting for credentials).

### Inspecting History & Mirroring Off-Host

```bash
git -C /etc/keel log --oneline -n 20
git -C /etc/keel diff HEAD~1
```

Keel manages **local** commits only; it does not run `git push` automatically. To archive config history off-host or across environments:

1. Attach a private SSH remote (deploy key with repo-scoped access):

   ```bash
   sudo -u keel git -C /etc/keel remote add origin git@github.com:your-org/server-configs.git
   ```

2. Verify `git -C /etc/keel status` shows zero secrets or `.env` files tracked.
3. Push from a controlled operator session or cron script. Never push `auth/`, `secrets/`, `*.env`, `*.key`, or `*.kenc`.

## Uninstall / Clean Removal

Keel's uninstaller is **non-destructive by default**: stopping and removing Keel leaves all running Caddy, Nginx, Docker, `systemd`, and database workloads untouched, and preserves `--data` (`/etc/keel`).

```bash
# Preview removal
sudo sh scripts/install.sh --uninstall --dry-run

# Stop/disable service and remove /usr/local/bin/keel (+ keel.prev)
sudo sh scripts/install.sh --uninstall

# Also remove /etc/systemd/system/keel.service
sudo sh scripts/install.sh --uninstall --remove-unit
```

If you also want to remove Keel's configuration directory after migrating away or copying standard files out of `/etc/keel/reverse-proxy/` and `/etc/keel/stacks/`:

```bash
# Archive first as a precaution
sudo tar -czf ~/keel-final-backup.tar.gz -C /etc keel
# Then remove manually only when certain
sudo rm -rf /etc/keel
```

For Docker Compose installs:

```bash
# Stop and remove container only (keeps keel_data volume)
docker compose down

# Remove container AND delete keel_data volume permanently
docker compose down -v
```
