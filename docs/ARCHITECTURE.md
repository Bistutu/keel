# Keel Architecture (`v1.1.2`)

Keel is a single-binary server control plane built around five invariants:

1. **Config-as-Source**: Every site, Compose stack, `systemd` unit, firewall rule set, and scheduled task lives on disk as plain, human-readable files. Uninstall Keel anytime and your services keep running.
2. **Diff Before Apply**: Proposed changes are validated against live state and rendered into native configs (`Caddyfile`, Nginx server blocks, `nftables`/`ufw`, `systemd` units, `compose.yaml`) with unified diffs before writing.
3. **Always Reversible**: Every tracked mutation writes content-addressed SHA-256 blobs before and after applying, supports single-revision rollback, and gives multi-step Change Plans strict LIFO compensating rollback.
4. **Agent Proposes, Human Approves**: AI agents connected over MCP default to `propose_only` — they can inspect state and submit validated Change Plans, never mutate live hosts directly without approval.
5. **Zero Lock-in**: No internal Postgres, Redis, SQLite, or daemon runtime is required to operate Keel itself.

For installation and day-to-day usage, see [GETTING_STARTED.md](./GETTING_STARTED.md), [CONFIGURATION.md](./CONFIGURATION.md), and [OPERATIONS.md](./OPERATIONS.md). For the full docs index, see [docs/README.md](./README.md).

---

## System Overview

```mermaid
flowchart LR
  Human["Human Operator (Browser)"] -->|"Cookie + X-Keel-CSRF / SSE / WS"| HTTP["internal/server (net/http)"]
  AgentHTTP["AI Agent (MCP HTTP)"] -->|"Bearer keel_ token / POST /mcp"| MCP["internal/mcp (JSON-RPC 2.0)"]
  AgentStdio["Local AI Agent (stdio)"] -->|"keel mcp --scope propose_only"| MCP
  CLI["Operator CLI (cmd/keel)"] --> Plans["internal/plans (Batch + LIFO Rollback)"]
  HTTP --> Plans
  MCP --> Plans
  HTTP --> Core["Domain Managers\n(proxy · runtime · firewall · backup · alerts · dbmgr · acme · syssec · tlsinfo · catalog · sysinfo · topology)"]
  MCP --> Core
  Plans --> Core
  Core --> Store["internal/store\n(Atomic Writes · Revisions · Drift · Secrets Vault · Audit · Git Sync)"]
  Core --> Drivers["OS Drivers w/ Honest dryrun Fallback\n(caddy/nginx · nft/ufw/iptables · docker · systemctl · sshd · fail2ban · db CLIs)"]
```

- **Control-plane separation**: Both `keel serve` (HTTP API, WebSocket terminal, SSE logs, ACME HTTP-01, HTTP MCP) and `keel mcp` (stdio MCP) share the same `internal/store`, `internal/plans`, and domain managers. `keel mcp` explicitly skips firewall Deadman recovery (`firewall.NewWithOptions(st, true)`) so a short-lived stdio process never races a running `keel serve` daemon.
- **Honest driver fallback**: If optional host binaries (`caddy`, `nginx`, `nft`, `ufw`, `iptables`, `docker`, `systemctl`, `sshd`, `fail2ban-client`, `mysql`, `psql`, `redis-cli`, `sqlite3`) or privileges are absent, Keel reports `dry_run: true` / `applied: false` rather than faking success.

---

## Data Directory Layout (`KEEL_DATA_DIR`)

Keel initializes the following directory tree under `--data` / `KEEL_DATA_DIR` (default `./data`, typically `/etc/keel` on systemd deployments). Directories `auth/` and `secrets/` are locked to `0700`; sensitive files inside them are written `0600`.

| Path | Purpose | Tracked in Revisions / Git? | Generic File API / Plan Access |
| :--- | :--- | :---: | :--- |
| `sites/<name>.json` | Declarative reverse-proxy site specifications | Yes | Allowed |
| `reverse-proxy/Caddyfile` & `reverse-proxy/nginx/<name>.conf` | Rendered native proxy configs usable without Keel | Yes | Allowed |
| `stacks/<name>/{compose.yaml, meta.json}` | Managed Docker Compose stacks | Yes | Allowed |
| `stacks/<name>/.env` | Stack runtime secrets (`0600`) | **No** | Blocked (`read_sensitive` API/MCP only) |
| `services/<name>.{json,service}` | Declarative `systemd` specs & rendered unit files | Yes | Allowed |
| `firewall/{rules.json, rules.nft}` | Declarative rules & rendered `nftables` (incl. `keel_docker_guard`) | Yes | Allowed |
| `firewall/deadman.json` | Persisted Deadman rollback timer state (`0600` via `WritePrivate`) | **No** | Blocked in Change Plans (`internal/plans/risk.go`); not listed in `store.IsProtectedRel` |
| `schedules/tasks.json` | Declarative cron task definitions | Yes | Allowed |
| `schedules/state.json` | Runtime cron scheduler state (drift-free separation) | **No** | Blocked (`IsProtectedRel`) |
| `schedules/runs/<id>.jsonl` | Per-run stdout/stderr history (capped `512 KiB`) | **No** | Blocked (`IsProtectedRel`) |
| `plans/<id>.json` & `plans/<id>.rollback.json` | Change Plans & LIFO rollback snapshots (stack `.env` vaulted) | **No** (own lifecycle) | Read-only listing in File Manager; writes blocked (`IsProtectedRel`) |
| `revisions/{blobs/, meta/, manifest.json}` | SHA-256 content-addressed blobs, metadata & drift manifest | Internal | Blocked (`IsProtectedRel` + `IsSecretRel`) |
| `backups/policies.json` | Declarative backup policies & retention rules | Yes | Allowed |
| `backups/archives.json` & `backups/archives/` | Archive index & `.tar.gz` / `.kenc` (`KEELENC2`/`KEELENC1`) files | Archives excluded | Blocked (`IsProtectedRel`) |
| `backups/databases/` | Database dump outputs (`.sql.gz` / dump files, `0600`) | Not auto-tracked | Allowed under `data` root |
| `alerts/` | Alert rules, secret-free channel metadata, state & history | Rules/meta yes | Writable for non-secret files |
| `certs/` (`certs/private/` blocked) | Managed SSL/TLS cert metadata & PEM files | `certs/private/` **No** | `certs/private/` blocked (`IsSecretRel`) |
| `logs/` | Keel operational logs | **No** | Writable for non-secret files |
| `settings/config.json` | Instance settings (`bind_addr`, `allow_shell`, `file_roots`, `git_sync`, `deadman_seconds`) | Yes | Blocked from generic edits (`IsProtectedRel`) |
| `secrets/` (`0700`, files `0600`) | Isolated vault (`backup_passphrase`, `acme_cloudflare_token`, DB passwords, webhook secrets, `plan_env_*`) | **Never** | Blocked (`IsProtectedRel` + `IsSecretRel`) |
| `audit/events.jsonl` (+ `.gz` archives) | Append-only structured audit log (keeps up to 10 gzip archives) | **Never** | Read-only via Audit API / listed in File Manager; writes blocked |
| `auth/` (`0700`, `0600` files) | Credentials (`admin.json`, `users.json`, `sessions.json`, `tokens.json`) — hashes only | **Never** | Blocked (`IsProtectedRel` + `IsSecretRel`) |

When `git_sync` is enabled, Keel writes a `.gitignore` excluding:

```gitignore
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

---

## Request & Mutation Pipeline

Every declarative change — whether from the web UI, REST API, CLI, or approved MCP Change Plan — follows the same pipeline:

```mermaid
sequenceDiagram
  participant Caller as UI / API / CLI / MCP Plan
  participant Val as Validate & Diff v2
  participant Plan as Change Plan (optional)
  participant Store as internal/store
  participant OS as OS Driver
  participant Audit as audit/events.jsonl

  Caller->>Val: Submit resource or file change
  Val->>Val: Schema + injection + conflict + FilePolicy + optimistic lock
  Val-->>Caller: Unified Myers diff + rendered config + equivalent commands
  opt Batched or MCP proposal
    Caller->>Plan: Create 1..10 steps (24h TTL, vault .env in secrets/)
    Plan-->>Caller: pending (requires approval; confirm_high_risk if flagged)
  end
  Val->>Store: Record pre-change SHA-256 blob + previous revision
  Store->>Store: Write temp file -> chmod -> fsync -> os.Rename
  Store->>OS: Validate & reload driver (caddy/nginx, nft/ufw/iptables, systemctl)
  alt Driver reload or batch step fails
    OS->>Store: Restore prior revision(s) in strict LIFO order
    Store-->>Caller: Error + rollback status
  else Success
    Store->>Store: Record post-change blob + manifest entry (+ async Git commit)
    Store->>Audit: Append redacted audit event
    Store-->>Caller: Revision + driver apply status (dry_run honest flag)
  end
```

1. **Stage & Validate**: Strict JSON decoding (`DisallowUnknownFields`), name/domain/CIDR validation, CRLF/quote/delimiter rejection for proxy configs, duplicate-domain conflict checks, `store.IsEditableRel` policy enforcement, and optimistic concurrency (`expected_revision` / `expected_sha256`).
2. **Preview & Diff v2**: Pure-Go Myers unified diff (`internal/diff`) against live disk state, rendered native configs, risk flags, and equivalent shell commands.
3. **Batch Pre-flight (`internal/plans`)**: Single-step or `steps[]` (1–10 ordered steps) Change Plans validate every step upfront, reject duplicate targets, vault stack/catalog `.env` values in `secrets/` (`plan_env_*`), enforce a default 24h TTL (`60–604800s`, returning `410 plan_expired`), and require `confirm_high_risk: true` for high-risk approvals and rollbacks (plus firewall rollbacks).
4. **Snapshot**: Pre-change and post-change contents are stored as content-addressed SHA-256 blobs in `revisions/blobs/<sha256>` (deletions retain prior content so they remain reversible). Revision index holds up to `2,000` entries. Multi-step plans persist `plans/<id>.rollback.json`.
5. **Atomic Write**: Writes go to a same-directory temporary file, apply `chmod`, call `fsync`, and replace the target via `os.Rename`. `AtomicWriteBatch` emits a single coalesced local Git commit when `git_sync` is enabled.
6. **OS Driver Apply (with Honest `dryrun` Fallback)**:
   - **Proxy**: Runs `caddy validate` or `nginx -t` (wrapping single server blocks in temporary `events {} http {}` config) before reloading; automatically rolls back the prior revision if reload fails.
   - **Firewall**: Mutex-serialized under `context.WithoutCancel`, atomic table recreation including `table inet keel_docker_guard` (forward priority `-1`), `ProtectedPorts` enforcement (default `[22, 8090]`), and persisted OS-level Deadman rollback (`firewall/deadman.json`).
   - **Services & Docker**: Calls `systemctl` (`install`/`reload`/`enable`/`disable`) and batched `docker` commands. Missing binaries or insufficient privileges surface explicitly as `dry_run: true`, `applied: false`.
7. **Compensating LIFO Rollback**: If any step in a multi-step plan fails mid-batch — or an operator triggers `POST /api/v1/plans/{id}/rollback` or `keel plan rollback <id>` — Keel restores recorded snapshots in strict **LIFO** order and reconciles rendered configs.
8. **Audit Trail**: Every mutation, `secret.read`, `mcp.denied`, authentication event, console execution, and plan decision appends to `audit/events.jsonl` (secrets redacted). `RotateAudit` compresses rotated logs and retains up to `10` gzip archives.

---

## Drift Detection (SHA-256) & Adopt Flow

Because operators often edit files directly over SSH, Keel maintains `revisions/manifest.json` mapping every tracked relative path to its last Keel-applied SHA-256 digest and revision ID:

1. **Detection (`GET /api/v1/drift`, `keel drift`, `keel://drift`)**: `internal/store` hashes every non-secret tracked file on disk (skipping paths matching `IsSecretRel` and deleted manifest entries) and compares against the manifest digest. Mismatches or missing files surface as `DriftItem` entries (cached briefly for overview responsiveness).
2. **Noise-free runtime separation**: Mutable runtime data (`schedules/state.json`, `schedules/runs/*.jsonl`, `audit/`, `revisions/`, `backups/archives/`, `auth/`, `secrets/`) is excluded from drift tracking so normal scheduler ticks or backups never produce false drift alerts.
3. **Review**: Operators view the Myers unified diff between the last recorded revision blob and the live file on disk.
4. **Reconcile — two choices**:
   - **Adopt** (`POST /api/v1/drift/adopt`, `POST /api/v1/stacks/{name}/adopt`, or Change Plan `resource_type: "adopt_drift"`): Records the manual SSH edit as a new revision blob, updates `revisions/manifest.json` to the disk SHA-256, and optionally commits it via async Git sync.
   - **Rollback** (`POST /api/v1/revisions/{id}/rollback` or Change Plan `resource_type: "rollback"`): Atomically restores the prior manifest revision blob back onto disk and reloads the corresponding driver.

---

## Secrets Vault & `KEELENC2` Backup Encryption

### Isolated Vault (`secrets/`)

Sensitive values are stored outside config files, revision blobs, Git commits, and Change Plan JSON files:

- Directory permissions: `0700`; file permissions: `0600`.
- Key naming policy: `^[a-z0-9][a-z0-9_.-]{0,63}$`.
- Stored items include `backup_passphrase`, `acme_cloudflare_token`, database connection passwords, alert channel secrets (webhook signing secrets / bot tokens), and staged `.env` values for pending Change Plans (`plan_env_*`).
- `ListStacks` and `GetStack` always mask `.env` values (`env_masked: true`). Plaintext access requires the isolated `read_sensitive` scope (`GET /api/v1/stacks/{name}/env` or MCP `keel_get_secret_env`) and writes a `secret.read` audit event without recording values.

### Streaming Chunked Backup Format (`KEELENC2`)

Backups stream directly from disk through gzip into chunked AES-256-GCM without buffering the entire archive in RAM (`internal/backup/backup.go`):

| Offset / Segment | Size | Description |
| :--- | :--- | :--- |
| Magic | `8 bytes` | ASCII `KEELENC2` |
| Salt | `16 bytes` | Random per-archive salt for PBKDF2-HMAC-SHA256 (`120,000` iterations → 32-byte AES-256 key) |
| Nonce Prefix | `8 bytes` | Random prefix combined with big-endian `uint32` chunk index to form each 12-byte GCM nonce |
| Chunk Size | `4 bytes` | Big-endian `uint32` plaintext chunk size (default `64 KiB`, max `16 MiB`) |
| Chunks (repeated) | `4 bytes + ctLen` | Big-endian `uint32` ciphertext length followed by AES-256-GCM ciphertext (`16 B` tag included). AAD = `KEELENC2` (`8 B`) + `chunkIdx` (`4 B`) + `finalFlag` (`1 B`, `1` on final chunk) |
| EOF Marker | `4 bytes` | Explicit `0x00000000` zero-length frame detecting silent truncation |

- **Legacy compatibility**: Verification and restore transparently decrypt legacy `KEELENC1` archives (non-chunked single-shot AES-256-GCM, PBKDF2 `120,000` iterations).
- **Backup exclusions**: `isExcludedFromBackup` skips `auth`, `secrets`, `backups/archives`, `.git`, and `revisions/blobs`. Note that `certs/private` is **not** excluded by `isExcludedFromBackup`, so always encrypt backup archives containing TLS private keys.
- **Restore safety**: Two-pass restore validates tar-slip, symlink escape, and size caps (`64 MiB` per file, `512 MiB` total uncompressed, `10,000` entries) before modifying disk, and takes a pre-restore safety backup automatically.

---

## Zero-CGO Linux PTY Architecture

Interactive web terminal sessions (`GET /api/v1/terminal/ws`) require **both** the `--allow-shell` CLI flag and `settings.allow_shell: true`, plus an interactive `sessionOnly` browser session and same-Origin check (capped at `4` concurrent sessions, `2h` timeout, `64 KiB` RFC 6455 frame cap).

- **Linux (`internal/server/pty_linux.go`)**: Allocates a real pseudo-terminal using pure Go and `syscall.Syscall` with Linux asm-generic ioctls (identical across `amd64`, `arm64`, `arm`, `386`, `riscv64`) — no `cgo` or external PTY package:
  1. Opens `/dev/ptmx` (`O_RDWR | O_NOCTTY`).
  2. Unlocks slave via `tiocsptlck` (`0x40045431`) and fetches slave number via `tiocgptn` (`0x80045430`).
  3. Opens `/dev/pts/<n>`, sets window size via `tiocswinsz` (`0x5414`), and spawns `$SHELL -i` (falling back to `/bin/bash` or `/bin/sh`) with `Setsid: true`, `Setctty: true`, `TERM=xterm-256color`.
- **Restricted containers & non-Linux (`pty_linux.go` fallback / `pty_other.go`)**: If `/dev/ptmx` or `/dev/pts` is unavailable (or on non-Linux hosts such as macOS), Keel falls back gracefully to piped `stdin`/`stdout` shell mode and reports `pty_available: false` honestly via `GET /api/v1/meta/capabilities`.

---

## Single-Binary Embedded UI & Technical Specifications

These measurements describe how Keel packages its web interface inside a single static binary:

| Metric | Verified Value (`v1.1.2`) |
| :--- | :--- |
| Go version & CGO | Go 1.23+, `CGO_ENABLED=0` |
| Third-party Go dependencies | `0` (`go.mod` lists only `module github.com/Bistutu/keel`) |
| Runtime npm dependencies | `0` (plain ES2022 modules, no bundler required at runtime) |
| Total Go packages (`go list ./...`) | `22` (`cmd/keel`, `web`, + `20` `internal/*` packages) |
| HTTP routes registered | `194` (`193` API/protocol/challenge routes + `GET /` SPA; `42` `sessionOnly`) |
| Embedded Web UI (`web/dist/`) | `32` files, `476.8 KiB` raw / **`127.5 KiB` gzip-6** (`126.8 KiB` gzip-9) total |
| Initial boot shell (12 files) | `183.1 KiB` raw / **`52.4 KiB` gzip-6** (`52.0 KiB` gzip-9) |
| Lazy-loaded views | `17` views across `4` sidebar groups + `19` hash aliases |
| Release targets | `linux/{amd64,arm64,armv7}`, `darwin/{amd64,arm64}` + `SHA256SUMS.txt` |
| Container targets | `runtime-alpine` (default, Alpine 3.21, UID `10001:10001`) and `runtime-minimal` (`scratch`) |

- **UI routing (`web/dist/js/core/router.js`)**:
  - `groupMonitor`: `overview`, `processes`, `topology`, `logs`
  - `groupDeploy`: `sites`, `containers`, `apps`, `databases`, `services`
  - `groupSystem`: `files`, `terminal`, `firewall`, `security`, `automation`
  - `groupControl`: `plans`, `alerts`, `settings`
  - Hash aliases (19): `stacks`, `docker`, `certs`, `ssl`, `acme`, `db`, `database`, `proxy`, `ops`, `console`, `cron`, `schedules`, `backups`, `revisions`, `drift`, `mcp`, `audit`, `tokens`, `sessions`.
- **Strict CSP & compression**: Responses send `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'` (zero external CDNs, zero inline scripts/styles). Conditional gzip skips `HEAD`, non-gzip clients, WebSocket upgrades, `/healthz`, `/.well-known/acme-challenge/*`, `/api/v1/logs/stream`, `/api/v1/terminal/ws`, and `*/download`, `*/upload`, `*/export`.

---

## Package & Module Responsibility Map (`22` Go Packages)

| Package / Key Files | Responsibility |
| :--- | :--- |
| `cmd/keel` (`main.go`) | Single-binary CLI: `serve`, `mcp`, `status`, `doctor`, `healthcheck`, `reset-password`, `service`, `upgrade`, `plan`, `revisions`, `rollback`, `drift`, `backup`, `token`, `seed`, `version` |
| `web` (`embed` `web/dist/*`) | Embedded strict-CSP ES2022 web UI (32 files, 17 lazy views, EN/ZH localization, offline SVG charts & TOTP QR) |
| `internal/model` (`types.go`) | Domain structs, authorization scopes, RBAC roles, strict name/domain/CIDR validators |
| `internal/diff` (`diff.go`) | SHA-256 content hashing and pure-Go Myers unified diff |
| `internal/store` (`store.go`) | Config-as-Source store, `IsProtectedRel` / `IsSecretRel` / `IsEditableRel` policies, `SafePath` symlink jail, `secrets/` vault, revision blobs & manifest, drift detection, rotated audit log, coalesced async local Git sync |
| `internal/auth` (`auth.go`) | PBKDF2-HMAC-SHA256 (`210,000` iter), RFC 6238 TOTP with replay prevention, sessions (`24h` / `2h` idle), multi-user RBAC (`admin\|operator\|viewer`), SHA-256 hashed `keel_` tokens, bounded `LoginGuard(2048)` |
| `internal/netguard` (`netguard.go`) | Outbound SSRF protection via `SafeDialContext` (single DNS resolution, rejects if any record is blocked, dials validated IP directly, `Proxy: nil`, redirects disabled) |
| `internal/sysinfo` (`sysinfo.go`) | Host metrics sampling, tiered ring-buffer history (`1m`–`24h`), listening ports, process list & signals, locale-neutral `AttentionItem` queue |
| `internal/proxy` (`proxy.go`, `accesslog.go`) | Caddy/Nginx rendering (multi-upstream LB, redirects, IP allow/deny, `basic_auth`, gzip, rate-limiting, custom snippets), conflict checks, real drivers w/ reload rollback, `netguard` upstream probes, mixed Nginx combined + Caddy JSON access analytics |
| `internal/runtime` (`runtime.go`, `docker_convert.go`, `updates.go`) | Docker Compose stacks, Docker Explorer (`containers`, `images`, `volumes`, `networks`, `df`, `prune`), pure-Go `docker run` → Compose converter, native `systemd` unit rendering & actions, log tail/stream, OS update checks (`apt`/`dnf`/`apk`), allow-list diagnostic console |
| `internal/firewall` (`firewall.go`) | `nftables` / `ufw` / `iptables` / `dryrun` drivers, `table inet keel_docker_guard`, IPv6 `ip6 saddr`, `ProtectedPorts` `[22, 8090]`, optimistic `409 rule_stale`, persisted `firewall/deadman.json` auto-rollback |
| `internal/catalog` (`catalog.go`) | Offline embedded bilingual catalog of `24` curated Docker Compose templates across `10` categories |
| `internal/dbmgr` (`dbmgr.go`) | MySQL, MariaDB, PostgreSQL, Redis, and SQLite management, vaulted credentials, read-only default query workbench, DB-scoped users, `0600` gzip + SHA-256 dumps |
| `internal/acme` (`acme.go`) | Pure-stdlib RFC 8555 ES256 JWS Let's Encrypt v2 client (`DefaultStagingMode: true`), HTTP-01 challenge handler, DNS-01 (manual & Cloudflare vault token), renewal logs |
| `internal/syssec` (`syssec.go`) | `/etc/ssh/sshd_config` diff/backup/`sshd -t -f <tmp>`, `authorized_keys` CRUD, Fail2ban status & unban, active host sessions, `/etc/hosts` editor, hostname/DNS/timezone/swap/kernel toolbox |
| `internal/tlsinfo` (`tlsinfo.go`) | Live `crypto/tls` handshake inspection, PEM validation/import, ECDSA P-256 self-signed generator, bounded local certificate discovery |
| `internal/alerts` (`alerts.go`) | `8`-type rule engine (`cpu_high`, `mem_high`, `disk_high`, `inode_high`, `service_down`, `cert_expiring`, `drift_detected`, `backup_failed`), sustain window, cooldown, quiet hours, HMAC webhook & Slack/Discord/Telegram notifiers |
| `internal/backup` (`backup.go`) | Streaming `KEELENC2` encryption (reads `KEELENC1`), two-pass tar-slip-safe restore w/ pre-restore snapshot, drift-free cron scheduler supporting `6` task types (`shell`, `backup_site`, `backup_db`, `url_curl`, `clean_logs`, `renew_ssl`) |
| `internal/plans` (`plans.go`, `risk.go`) | Change Plan lifecycle (24h default TTL), `steps[]` batching (1–10 steps), risk evaluation, `firewall/deadman.json` path blocking, secret vaulting, LIFO compensating rollback |
| `internal/topology` (`topology.go`) | `Domain → Proxy → Upstream → Stack/Container/Service` graph enriched with TLS expiry, container state, and probe status |
| `internal/mcp` (`mcp.go`, `tools.go`, `resources.go`, `prompts.go`) | JSON-RPC 2.0 MCP server (`stdio` + `POST /mcp`), protocol negotiation (`2024-11-05`/`2025-03-26`/`2025-06-18`), `20` grouped tools, `6` static resources, `4` URI templates, `6` prompts, `32 KiB` response cap |
| `internal/server` (`server.go`, `features.go`, `files.go`, `mcp_providers.go`, `pty_linux.go`, `pty_unix.go`, `pty_other.go`, `ws.go`, `v110_db_acme.go`, `v110_syssec.go`) | `net/http` API (`194` routes), CSRF/session/RBAC middleware, `conditionalGzip`, RFC 6455 WebSocket server, zero-CGO Linux PTY w/ pipe fallback, jailed File Manager (`.keel-trash`, batch ops, archive/extract, `netguard` fetch), MCP adapter providers, embedded SPA |
