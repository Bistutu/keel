# Keel MCP Server Guide (`v1.3.0`)

Keel includes a built-in Model Context Protocol (MCP) server exposing **20 grouped tools**, **13 static Resources**, **6 URI templates**, and **6 Prompts** over JSON-RPC 2.0 with protocol version negotiation (`2024-11-05` default, `2025-03-26`, `2025-06-18`). It runs over both local **stdio** (`keel mcp`) and remote **HTTP** (`POST /mcp`).

All tool responses return compact JSON capped at **`32 KiB`** (setting `"truncated": true` when trimmed) to keep agent context clean. Requests are limited to `4 MiB` per JSON-RPC line/body.

For authorization and threat-model details, see [SECURITY.md](./SECURITY.md). For the underlying Change Plan architecture, see [ARCHITECTURE.md](./ARCHITECTURE.md).

---

## Scope Matrix

Caller scopes strictly govern which tools appear in `tools/list` and what `tools/call` permits. Notice that `read_sensitive` (reading plaintext `.env` secrets) and `propose_only` (submitting Change Plans) are **deliberately isolated** from each other so a planning agent cannot read stack secrets by default.

| Caller Scope | Visible Tools | Capabilities |
| :--- | :---: | :--- |
| `read_only` | **17** | Inspect host health, logs, topology, sites, stacks (redacted), Docker, services, catalog, certs, databases (read-only), SSH/Fail2ban status, firewall, jailed files, cron, alerts, backups, revisions, drift, and Change Plans. Zero host mutations. |
| `read_sensitive` | **18** | Everything in `read_only` plus `keel_get_secret_env`. Cannot submit or approve Change Plans. |
| `propose_only` | **18** | Everything in `read_only` plus `keel_propose_change`. **Default for `keel mcp`.** Cannot read plaintext `.env` or apply/approve host changes. |
| `operator` | **20** | All tools, including `keel_get_secret_env`, `keel_propose_change`, and `keel_decide_plan` (approve, reject, rollback). |

- Unauthorized tools are **hidden dynamically** from `tools/list`.
- Direct `tools/call` attempts outside the caller's scope return `isError: true` with an explicit permission denial and write an `mcp.denied` audit entry to `audit/events.jsonl`.
- `resources/list`, `resources/templates/list`, and `resources/read` require at least `read_only` scope.

---

## Transports & Client Setup

### Local stdio (`keel mcp`)

- Diagnostic messages go strictly to `stderr`; `stdout` emits pure JSON-RPC lines only.
- `keel mcp` skips firewall Deadman recovery (`firewall.NewWithOptions(st, true)`) so a short-lived stdio process never races a running `keel serve` daemon.
- Optional flags: `--data` (default `$KEEL_DATA_DIR` or `./data`), `--scope` (default `propose_only`), `--addr` (panel address shown in MCP resources; defaults to `settings.bind_addr` or `127.0.0.1:8090`).

#### Claude Code

CLI registration:
```bash
claude mcp add keel -- keel mcp --data ./data --scope propose_only
```

Or `.mcp.json` at project root:
```json
{
  "mcpServers": {
    "keel": {
      "command": "keel",
      "args": ["mcp", "--data", "./data", "--scope", "propose_only"]
    }
  }
}
```

- `keel mcp` skips firewall Deadman recovery (`firewall.NewWithOptions(st, true)`) and `bm.StartScheduler()` so it never races a running `keel serve` daemon, while wiring optional providers (`Metrics`, `Docker`, `Certs`, `Alerts`, `Cron`, `Backup`, `Database`, `Security`, `ACME`, `AccessStats`, `Probes`, `AuditVerify`, `S3Backup`) via `cmd/keel/mcp_wire.go` for parity with HTTP.

#### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "keel": {
      "command": "keel",
      "args": ["mcp", "--data", "/etc/keel", "--scope", "propose_only"]
    }
  }
}
```

#### Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.keel]
command = "keel"
args = ["mcp", "--data", "/etc/keel", "--scope", "propose_only"]
```

#### Antigravity

```json
{
  "mcpServers": {
    "keel": {
      "command": "keel",
      "args": ["mcp", "--data", "/etc/keel", "--scope", "propose_only"]
    }
  }
}
```

### HTTP Transport (`POST /mcp`)

1. Mint a scoped `keel_` token via CLI (or in the Web UI under **Settings → API Tokens**):
   ```bash
   keel token create --data /etc/keel --name ci-agent --scope propose_only --ttl 2592000
   ```
   The plaintext token is shown once; only its SHA-256 hash is stored in `auth/tokens.json`.
2. Export the token as an environment variable rather than committing it to config files:
   ```bash
   export KEEL_MCP_TOKEN="keel_..."
   ```
3. Configure your MCP client (use HTTPS or an SSH/Tailscale tunnel for remote hosts):
   ```json
   {
     "mcpServers": {
       "keel": {
         "url": "http://127.0.0.1:8090/mcp",
         "headers": {
           "Authorization": "Bearer ${KEEL_MCP_TOKEN}"
         }
       }
     }
   }
   ```

HTTP transport notes:
- Requires `Content-Type: application/json` (when provided) and valid `Authorization: Bearer keel_...`.
- Supports JSON-RPC batch arrays; notifications without `id` (or `notifications/initialized`, `notifications/cancelled`) return `202 Accepted`.

---

## Tool Catalog (20 Tools)

### Host & Observability (`read_only`)

| Tool | Classification | Actions / Key Arguments | Notes |
| :--- | :---: | :--- | :--- |
| `keel_status` | Read-only | `view`: `overview \| health \| metrics_history \| processes \| ports`; `detail` (`summary \| full`), `range` (`1m \| 10m \| 1h \| 6h \| 24h`), `sort` (`cpu \| mem`), `limit` (`1–50`) | Server summary, exception-first attention queue, tiered metrics history, top processes, and listening ports |
| `keel_logs` | Read-only | `source` (`audit \| keel \| stack:<name> \| site:<name> \| service:<name> \| cron:<id>`), `target`, `lines` (`1–500`), `query`, `level` (`info \| warn \| error \| all`), `since` (RFC 3339) | Tail and filter logs (capped at `32 KiB`) |
| `keel_alerts` | Read-only | `action`*: `rules \| history \| channels`; `limit` (`1–100`) | Redacts webhook secrets and Telegram bot tokens |

### Sites, Stacks, Docker, Services & App Catalog (`read_only`)

| Tool | Classification | Actions / Key Arguments | Notes |
| :--- | :---: | :--- | :--- |
| `keel_site` | Read-only | `action`*: `list \| get \| preview \| probe`; `name`, `op` (`create \| update \| delete`), `site` (object) | Dry-run config diff and `netguard`-safe upstream health probe |
| `keel_stack` | Read-only | `action`*: `list \| get \| preview \| env_keys`; `name`, `include_yaml`, `op`, `stack` (object) | `.env` values are always redacted; lists key names only |
| `keel_docker` | Read-only | `action`*: `info \| containers \| images \| volumes \| networks \| stats \| convert_run`; `all`, `command` | Pure-Go `docker run` → Compose converter (never executes `docker run`) |
| `keel_service` | Read-only | `action`*: `list \| get \| preview`; `name`, `op`, `service` (object) | Native `systemd` spec inspection and rendered unit preview |
| `keel_catalog` | Read-only | `action`*: `list \| get \| render`; `id`, `category`, `query`, `values` (object) | `24` offline Compose templates across `10` categories; secrets replaced with placeholders on render |

### TLS, Databases, Security & Firewall (`read_only`)

| Tool | Classification | Actions / Key Arguments | Notes |
| :--- | :---: | :--- | :--- |
| `keel_certs` | Read-only | `action`*: `list \| get \| check`; `id`, `host`, `port` (`1–65535`) | Managed/local expiry inventory and timeout-bounded TLS handshake check (`netguard` blocks metadata/link-local) |
| `keel_database` | Read-only | `action`*: `drivers \| connections \| ping \| databases \| tables \| query_readonly`; `conn_id`, `db`, `query`, `max_rows` (`1–500`) | Strictly read-only DB inspection across MySQL/MariaDB/PostgreSQL/Redis/SQLite; zero passwords exposed |
| `keel_security` | Read-only | `action`*: `ssh \| ssh_keys \| fail2ban \| sessions \| toolbox \| hosts` | Read-only SSH config, `authorized_keys`, Fail2ban status, active logins, host info, and `/etc/hosts` |
| `keel_firewall` | Read-only | `action`*: `get \| preview`; `state` (object) | Shows `keel_docker_guard`, `protected_ports`, Deadman timer status, and `nftables`/`ufw` preview diff |

### Files, Cron & Backups (`read_only`)

| Tool | Classification | Actions / Key Arguments | Notes |
| :--- | :---: | :--- | :--- |
| `keel_files` | Read-only | `action`*: `list \| read \| search \| diff`; `path`, `query`, `start_line`, `end_line`, `proposed` | Jailed to `KEEL_DATA_DIR`; blocks `auth/`, `secrets/`, `*.env`, `*.key`, `*.kenc`, archives |
| `keel_cron` | Read-only | `action`*: `list \| runs \| output \| explain`; `id`, `run_id`, `cron_expr`, `limit` (`1–50`) | Run history, stdout/stderr, and next 5 UTC fire times |
| `keel_backup` | Read-only | `action`*: `policies \| list \| verify \| restore_preview`; `id` | Integrity check & restore preview; never logs passphrases |

### Revisions & Change Plans (`read_only`)

| Tool | Classification | Actions / Key Arguments | Notes |
| :--- | :---: | :--- | :--- |
| `keel_revisions` | Read-only | `action`*: `list \| diff \| drift \| validate`; `target`, `id`, `limit` (`1–100`), `kind` (`site \| stack \| service \| firewall \| cron`), `content`, `payload` | Revision history, Myers diff, SHA-256 disk drift, and unified dry-run validator |
| `keel_plan` | Read-only | `action`*: `list \| get \| diff`; `status` (`pending \| applied \| rejected \| failed \| expired \| rolled_back \| all`), `id`, `limit` (`1–50`) | Compact plan summaries by default; full plan or unified diff by ID |

### Secrets & Change-Control Tools (Elevated Scopes)

| Tool | Required Scope | Classification | Key Arguments | Notes |
| :--- | :---: | :---: | :--- | :--- |
| `keel_get_secret_env` | `read_sensitive` | Sensitive Read | `name`*, `keys?` (string array), `reason?` | Reads plaintext stack `.env`; **every call writes a `secret.read` audit entry without logging secret values** |
| `keel_propose_change` | `propose_only` | Propose (non-mutating) | `title`*, `rationale?`, `resource_type`, `resource_name?`, `action?` (`create \| update \| delete \| rollback \| adopt`), `payload?`, `target_path?`, `proposed_content?`, `ttl_seconds?` (`60–604800`, default `86400`), `steps?` (`1–10` items) | Submits validated single-step or batched Change Plan (`site \| stack \| service \| firewall \| catalog \| rollback \| file \| adopt_drift \| alert_rule \| schedule \| hosts`). Never mutates live host; vaults `.env` in `secrets/`; blocks protected paths incl. `firewall/deadman.json`. |
| `keel_decide_plan` | `operator` | **Mutating** | `action`* (`approve \| reject \| rollback`), `id`*, `reason?`, `confirm_high_risk?` | High-risk approvals, high-risk rollbacks, and firewall rollbacks require `confirm_high_risk: true`. Fully audited. |

`*` denotes a required argument in the tool's JSON Schema. Unknown top-level keys are rejected (`additionalProperties: false`).

---

## Resources (13 Static + 6 URI Templates)

**Static Resources (`resources/list`)**:

| URI | MIME Type | Contents |
| :--- | :--- | :--- |
| `keel://overview` | `application/json` | Host summary, proxy/docker/git status, Deadman state, resource counts |
| `keel://topology` | `application/json` | `Domain → Proxy → Upstream → Stack/Service` graph with TLS & container state |
| `keel://drift` | `application/json` | Active SHA-256 drift between tracked files on disk and `revisions/manifest.json` |
| `keel://plans/pending` | `application/json` | Pending Change Plan summaries awaiting human review (up to 50) |
| `keel://audit/recent` | `application/json` | Last 30 audit events (metadata keys matching `secret`/`token`/`pass` scrubbed) |
| `keel://audit/verify` | `application/json` | Live SHA-256 tamper-evidence verification report for `audit/events.jsonl` |
| `keel://certs` | `application/json` | Managed, local, and inspected TLS certificate inventory & expiry status |
| `keel://databases` | `application/json` | DB driver availability & connection metadata (passwords/URIs redacted) |
| `keel://security` | `application/json` | SSH config summary, key count/fingerprints, Fail2ban jails & toolbox snapshot |
| `keel://alerts` | `application/json` | Enabled alert rules, firing state & redacted notification channels |
| `keel://acme/orders` | `application/json` | ACME orders & recent renewal logs (tokens/account keys omitted) |
| `keel://probes` | `application/json` | HTTP/TCP uptime probe targets, state, latency, uptime % & TLS days left |
| `keel://backups/s3` | `application/json` | S3 off-site backup config (credentials masked, `auto_upload_s3`) & remote archive objects |

**URI Templates (`resources/templates/list`)**:

| URI Template | MIME Type | Contents |
| :--- | :--- | :--- |
| `keel://sites/{name}` | `application/json` | Single reverse-proxy site specification |
| `keel://sites/{name}/access-stats` | `application/json` | Parsed access-log analytics for a single site |
| `keel://stacks/{name}` | `application/json` | Compose stack metadata, drift flag, and masked `.env` keys |
| `keel://services/{name}` | `application/json` | Native `systemd` service spec & runtime status (env values masked) |
| `keel://logs/{source}` | `application/json` | Recent 100 log lines for `audit`, `keel`, `stack:<name>`, `site:<name>`, `service:<name>`, or `cron:<id>` |
| `keel://revisions/{id}` | `text/x-diff` | Unified diff for the specified revision snapshot ID |

---

## Prompts (6 Argument-Validated Workflows)

Prompt arguments strip control characters (`< 0x20`, `0x7f`) and truncate to `512` bytes (`internal/mcp/prompts.go`).

| Prompt | Required Args | Optional Args | Guided Workflow |
| :--- | :--- | :--- | :--- |
| `incident_triage` | `symptom` | `target` | Read `keel://overview`, `keel://drift`, `keel_status(health/processes)`, error logs, and certs; rank root causes; propose fix via Change Plan |
| `safe_proxy_setup` | `name`, `domain`, `upstream` | — | Check domain collisions, listening ports, TLS readiness, and `keel_site(preview)` before proposing a Change Plan |
| `firewall_hardening_check` | — | `panel_port` (default `8090`) | Audit firewall rules, ports, Docker containers, and `keel_docker_guard`; propose staged rules noting Deadman rollback |
| `drift_reconciliation` | — | `path` | Inspect `keel://drift`, `keel://audit/recent`, and revisions; propose `adopt_drift` or `rollback` per file |
| `backup_verification` | — | `archive_id` (default `latest`) | Inspect policies/archives, run `verify` and `restore_preview`, check cron backup runs |
| `compose_from_docker_run` | `command` | `name` | Convert `docker run` → Compose YAML, inspect warnings & exposed DB ports, validate, and propose creation without leaking secrets |

---

## Proposal Lifecycle & Rollback Safety

```mermaid
sequenceDiagram
  participant AI as AI Agent (propose_only)
  participant MCP as Keel MCP Server
  participant Plan as Change Plan Queue
  participant Human as Human Operator (UI / CLI)
  participant Host as OS Drivers

  AI->>MCP: keel_status / keel_logs / keel_revisions
  AI->>MCP: keel_propose_change (single or 1..10 steps[])
  MCP->>Plan: Validate all steps + vault .env + compute Diff v2 + 24h TTL
  Plan-->>AI: { id, status: "pending", risk, diff, equivalent_commands }
  Human->>Plan: Review diff & approve (confirm_high_risk: true if high risk)
  Plan->>Host: Apply atomically + snapshot pre/post revisions
  alt Step fails mid-batch or operator rolls back
    Plan->>Host: Strict LIFO compensating rollback via plans/<id>.rollback.json
    Plan-->>Human: status: "rolled_back" (or "failed" w/ rollback details)
  else All steps succeed
    Plan-->>Human: status: "applied"
  end
```

- **Statuses**: `pending` → `applied` / `rejected` / `failed` / `expired` (`410 plan_expired`) / `rolled_back`.
- **TTL**: Default `86400s` (24 hours), configurable per proposal between `60s` and `604800s` (7 days).
- **Batch atomicity (`steps[]`)**: Accepts `1–10` ordered steps, rejects duplicate targets upfront, validates every step before writing, and records `plans/<id>.rollback.json` so any partial failure triggers strict **LIFO** rollback.
- **Secret handling**: Any `.env` values included in `stack` or `catalog` proposals are extracted into `secrets/plan_env_*` (`0600`) and stripped from `plans/<id>.json` and diff outputs.

---

## Security Model & Best Practices

1. **Default to `propose_only` for AI assistants**: Give Claude Code, Cursor, Codex, and Antigravity `propose_only` tokens — review and approve plans yourself in the Web UI or via `keel plan approve <id>`.
2. **Isolate `read_sensitive`**: Only grant `read_sensitive` to dedicated automation that genuinely needs plaintext `.env` values, and monitor `secret.read` events in `audit/events.jsonl`.
3. **Never commit raw Bearer tokens**: Reference `${KEEL_MCP_TOKEN}` in client configs and set token TTLs (`--ttl`) so credentials expire automatically.
4. **Rotate and revoke cleanly**: Use `keel token list` / `keel token revoke <id>` (or the Web UI) immediately if an agent workstation is replaced.
5. **Avoid passing secrets in prompts**: When running `compose_from_docker_run`, replace real passwords with placeholder strings and populate final values via the stack UI or vaulted secrets.
6. **Remote access**: Do not expose plain HTTP `POST /mcp` directly on the public internet. Terminate TLS behind a reverse proxy or reach `127.0.0.1:8090` over SSH forwarding, Tailscale, or WireGuard.

---

## Example Workflows

### 1. Protocol Negotiation (`initialize`)

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2025-03-26",
    "capabilities": {},
    "clientInfo": { "name": "claude-code", "version": "1.0" }
  }
}
```

### 2. Multi-Step Deployment Proposal (`propose_only`)

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "keel_propose_change",
    "arguments": {
      "title": "Deploy Uptime Kuma with HTTPS proxy",
      "rationale": "Add internal uptime monitoring behind Caddy auto-HTTPS",
      "ttl_seconds": 86400,
      "steps": [
        {
          "resource_type": "catalog",
          "resource_name": "uptime-kuma",
          "action": "create",
          "payload": {
            "template_id": "uptime-kuma",
            "values": { "app_name": "kuma", "port": "3001" }
          }
        },
        {
          "resource_type": "site",
          "resource_name": "kuma",
          "action": "create",
          "payload": {
            "name": "kuma",
            "domains": ["status.example.com"],
            "upstream": "http://127.0.0.1:3001",
            "auto_https": true,
            "force_https": true,
            "enabled": true
          }
        }
      ]
    }
  }
}
```

### 3. Human Review & Rollback via CLI

```bash
keel plan list --data /etc/keel
keel plan show <plan-id> --data /etc/keel
keel plan approve <plan-id> --data /etc/keel                  # add --confirm-high-risk if flagged
keel plan rollback <plan-id> --data /etc/keel --confirm-high-risk
```
