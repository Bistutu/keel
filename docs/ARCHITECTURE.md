# Keel Architecture (v1.1.2)

Keel follows five core invariants: **Config-as-Source**, **Diff Before Apply**, **Always Reversible**, **Agent Proposes / Human Approves**, and **Zero Lock-in**. Everything compiles into a single static Go binary (`CGO_ENABLED=0`, **zero third-party Go dependencies**) with an embedded **`125.1 KiB` gzipped** zero-runtime-dep ES2022 Web UI (`52.4 KiB` boot shell + **17** lazy-loaded view modules).

```mermaid
flowchart LR
  Human["Human Browser (SPA)"] -->|Cookie + X-Keel-CSRF / SSE / WS| HTTP["internal/server (net/http)"]
  Agent["AI Agent (MCP Client)"] -->|Bearer keel_ token / POST /mcp| MCP["internal/mcp (JSON-RPC 2.0)"]
  AgentCLI["Local Agent (stdio)"] -->|keel mcp --scope propose_only| MCP
  HTTP --> Plans["internal/plans (Batch + LIFO Rollback)"]
  MCP --> Plans
  HTTP --> Core["proxy · runtime · firewall · backup · alerts · tlsinfo · catalog · sysinfo · topology"]
  Plans --> Core
  Core --> Store["internal/store (Atomic Files + Revisions + Drift + Secrets Vault)"]
  Core --> Drivers["OS Drivers (caddy/nginx, nft/ufw/iptables, docker, systemctl) w/ honest dryrun"]
```

## Data Directory Layout (`KEEL_DATA_DIR`)

| Path | Purpose | Tracked in Revisions / Git? | Exposed to File API? |
| :--- | :--- | :---: | :---: |
| `sites/<name>.json` | Declarative reverse-proxy site specs | Yes | Yes |
| `reverse-proxy/Caddyfile` & `reverse-proxy/nginx/<name>.conf` | Rendered standard proxy configs usable without Keel | Yes | Yes |
| `stacks/<name>/{compose.yaml, meta.json}` | First-class Docker Compose stacks | Yes | Yes |
| `stacks/<name>/.env` | Stack runtime secrets (`0600`) | **No** | **No** (`read_sensitive` API/MCP only) |
| `services/<name>.{json,service}` | Native `systemd` specs & rendered units | Yes | Yes |
| `firewall/{rules.json, rules.nft}` | Declarative rules & rendered `nftables` (with hooked `keel_docker_guard`) | Yes | Yes |
| `firewall/deadman.json` | Persisted OS-level Deadman rollback timer state | **No** | **No** (protected) |
| `plans/<id>.json` & `plans/<id>.rollback.json` | Change Plans & multi-step LIFO rollback snapshots (stack `.env` vaulted!) | **No** (own lifecycle) | Yes (read-only) |
| `revisions/{blobs/, meta/, manifest.json}` | SHA-256 content-addressed blobs & drift manifest | Internal | **No** (blocked) |
| `schedules/tasks.json` | Declarative cron task definitions | Yes | Yes |
| `schedules/state.json` & `schedules/runs/<id>.jsonl` | Runtime state & per-run stdout/stderr history (drift-free!) | **No** | **No** |
| `backups/{policies.json, archives.json, archives/}` | Policies, index, `tar.gz` / `KEELENC2` / `KEELENC1` archives | Archives excluded | Archives blocked |
| `alerts/` | Alert rules, redacted channel metadata, state & history | Channels secret-free | Restricted |
| `certs/` (`certs/private/` blocked) | Managed SSL/TLS cert inventory & private keys | Private keys **No** | `certs/private/` **No** |
| `secrets/` (`0700`, files `0600`) | Isolated vault (`backup_passphrase`, webhook secrets, `plan_env_*`) | **Never** | **Never** |
| `audit/events.jsonl` | Append-only structured audit log (with rotation & export) | **No** | Read-only via Audit API |
| `auth/` (`admin.json`, `users.json`, `sessions.json`, `tokens.json`) | Credentials (PBKDF2-HMAC-SHA256 & SHA-256 hashes only, `0600`) | **Never** | **Never** |

Keel auto-generates a `.gitignore` excluding `auth/`, `secrets/`, `revisions/`, `audit/`, `backups/archives/`, `schedules/runs/`, `schedules/state.json`, `certs/private/`, `*.env`, `*.key`, and `*.kenc`.

## Atomic Change Pipeline & Multi-Step Rollback

1. **Stage & Validate**: Strict schema checks, CRLF/delimiter injection rejection, duplicate-domain conflict checks, `store.IsEditableRel` policy check, optimistic lock (`expected_revision` / `expected_sha256`).
2. **Preview & Diff v2**: Pure-Go Myers unified diff against live disk state + rendered native configs (`Caddyfile`, `Nginx`, `nftables`, `ufw`, `systemd`, `compose.yaml`) + equivalent shell commands.
3. **Batch Pre-flight (`internal/plans`)**: Single or `steps[]` (1–10 steps) plans reject duplicate targets, validate every step up front, vault any stack/catalog `.env` values in `secrets/`, enforce a 24h TTL (`410 plan_expired`), and require `confirm_high_risk` for high-risk approve/rollback.
4. **Snapshot**: Pre-change and post-change blobs written to `revisions/blobs/<sha256>` (deletes preserve prior content). Multi-step plans record `PreviousRevisionID`, `AppliedRevisionID`, and `plans/<id>.rollback.json`.
5. **Atomic Write**: Same-directory temp file → `chmod` → `fsync` → `os.Rename` (`AtomicWriteBatch` emits a single Git commit when `git_sync` is enabled).
6. **Real OS Driver Apply (w/ Honest `dryrun` Fallback)**:
   - **Proxy**: `caddy validate` / `nginx -t` (wrapping single server block in temp `events {} http {}`) → reload; automatically rolls back prior revision on reload failure.
   - **Firewall**: `nftables` / `ufw` / `iptables` serialized under mutex with `context.WithoutCancel`, atomic `delete table` + recreate header, hooked `keel_docker_guard` (`forward priority -1`), and persisted OS-level Deadman auto-rollback timer.
   - **Services / Docker**: `systemctl` (`install`/`reload`/`enable`/`disable`) and batched `docker ps -a` / Explorer commands. When binaries or privileges are absent, results explicitly set `dry_run: true`, `applied: false`.
7. **Compensating Rollback**: If any step of a multi-step plan fails mid-batch, or an operator calls `POST /api/v1/plans/{id}/rollback`, Keel restores snapshots in strict **LIFO** order and reconciles rendered configs.
8. **Audit**: Every mutation, `secret.read`, login/TOTP event, console execution, and MCP decision appends to `audit/events.jsonl` (secrets redacted).

## Package Map (Zero Third-Party Dependencies)

| Package | Responsibility |
| :--- | :--- |
| `internal/model` | Domain structs, scopes, strict name/CIDR validators |
| `internal/diff` | SHA-256 hashing & Myers unified diff |
| `internal/store` | Config-as-Source FS store, `FilePolicy`, `secrets/` vault, revisions, drift, SHA-256 tamper-evident audit hash chain, async Git sync |
| `internal/auth` | PBKDF2-HMAC-SHA256, TOTP, sessions, multi-user RBAC, scoped tokens, `LoginGuard(2048)` |
| `internal/netguard` | Outbound SSRF dialer (`net.Dialer.Control` IP pinning, `Proxy: nil`) |
| `internal/sysinfo` | Host metrics, 3-tier history ring buffer, processes & signals, locale-neutral `AttentionItem` |
| `internal/proxy` | Caddy/Nginx rendering (Nginx `limit_req_zone`/`limit_req`, Caddy `caddy-ratelimit` note), conflict check, real drivers, `netguard` upstream probe |
| `internal/runtime` | Compose stacks, Docker Explorer, `docker run` converter, `systemd`, logs, OS updates, allow-list console |
| `internal/firewall` | `nftables`/`ufw`/`iptables`/`dryrun` drivers, `keel_docker_guard`, Deadman timer |
| `internal/catalog` | 24 bilingual offline embedded self-hosted Compose templates |
| `internal/dbmgr` | MySQL/MariaDB/PostgreSQL/Redis/SQLite management, vaulted creds, read-only default workbench & gzip SHA-256 dumps |
| `internal/acme` | Pure-stdlib RFC 8555 ES256 JWS Let's Encrypt v2 client (HTTP-01 + DNS-01 Cloudflare/AliDNS POP/DNSPod TC3, background auto-renew via `acme/auto_renew.json`, renewal logs) |
| `internal/syssec` | `sshd_config` diff/validate, `authorized_keys`, Fail2ban, host sessions, `/etc/hosts` & toolbox |
| `internal/tlsinfo` | Live TLS inspection, PEM validator, ECDSA P-256 self-signed generator, local cert discovery |
| `internal/alerts` | 9-type rule engine (background loop via `EvaluateTypes` isolating continuous rules, `probe_down`, and `backup_failed`), cooldown, quiet hours, HMAC-SHA256 signing & 9 notifiers (`webhook`/`slack`/`discord`/`telegram`/`dingtalk`/`feishu`/`wecom`/`bark`/`ntfy`) |
| `internal/probes` | Active HTTP/HTTPS & TCP uptime probe engine (`netguard` SSRF guard, TLS expiry tracking, lock-free transition audit hooks) |
| `internal/backup` | Streaming `KEELENC2` (compat `KEELENC1`) backups, pure-stdlib AWS SigV4 S3 off-site client (`backup/s3.json`, `auto_upload_s3`, download/delete/restore DR), two-pass restore, drift-free cron scheduler (`backup_site_config`, `clean_keel_logs`, legacy aliases) |
| `internal/plans` | Change Plan lifecycle (`site`/`stack`/`service`/`catalog`/`firewall`/`file`/`alert_rule`/`schedule`/`hosts`), `steps[]` batching, LIFO compensating rollback, secret vaulting |
| `internal/topology` | `Domain → Proxy → Upstream → Stack/Container/Service` graph with TLS & probe status |
| `internal/mcp` | JSON-RPC 2.0 server (`stdio` + HTTP w/ optional provider parity), 20 tools, 13 resources, 6 URI templates, 6 prompts |
| `internal/server` | `net/http` API (`GET /favicon.ico`, default `1.3.0`), middleware, RFC 6455 WS, zero-CGO Linux PTY (`pty_linux.go` w/ `TIOCSWINSZ` resize + `pipe` fallback), jailed File Manager, embedded SPA w/ vendored `@xterm/xterm@6.0.0` + `addon-fit@0.11.0` |
| `cmd/keel` | Single binary CLI (`serve`, `mcp`, `doctor`, `plan`, `audit verify`, `reset-password`, `healthcheck`, `upgrade`, ...) |
