# Keel MCP Server Guide (v1.1.2)

Keel exposes **20 grouped MCP tools**, **13 static Resources**, **6 URI templates**, and **6 Prompts** over JSON-RPC 2.0 with protocol negotiation (`2024-11-05`, `2025-03-26`, `2025-06-18`) on both local **stdio** (`keel mcp`) and **HTTP** (`POST /mcp`).

All tool responses are compact JSON capped at **`32 KiB`** (setting `"truncated": true` when trimmed) so AI agent context windows remain clean. Max JSON-RPC request line size is `4 MiB`.

## Transports & Client Setup

### 1. Local stdio (Claude Code / Cursor / Codex / Antigravity)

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

- All diagnostic logs go to `stderr`; `stdout` emits pure JSON-RPC lines only.
- `keel mcp` disables competing firewall Deadman recovery (`firewall.NewWithOptions(st, true)`) and skips `bm.StartScheduler()` so it never races a running `keel serve` daemon, while wiring optional providers (`Metrics`, `Docker`, `Certs`, `Alerts`, `Cron`, `Backup`, `Database`, `Security`, `ACME`, `AccessStats`) via `cmd/keel/mcp_wire.go` for parity with HTTP.

### 2. HTTP (`POST /mcp`)

Create a `propose_only` token in **Security & Settings** (or via `keel token create --name agent --scope propose_only`), export it in your environment as `KEEL_MCP_TOKEN` (avoid pasting raw tokens into committed project configs!), and configure your client:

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

## Safe Human-in-the-Loop Flow

```mermaid
sequenceDiagram
  participant AI as AI Agent (propose_only)
  participant MCP as Keel MCP Server
  participant Plan as Change Plan Queue
  participant Human as Human Operator (Web UI / CLI)
  participant Host as OS Drivers (Proxy / Firewall / Docker)

  AI->>MCP: tools/call keel_status / keel_logs / keel_revisions
  AI->>MCP: tools/call keel_propose_change (single or steps[])
  MCP->>Plan: Validate all steps + vault .env + compute Diff v2 + 24h TTL
  Plan-->>AI: { id, status: "pending", risk, diff, equivalent_commands }
  Human->>Plan: Review Diff & approve (confirm_high_risk for high risk)
  Plan->>Host: Atomic apply + snapshot (LIFO rollback on batch failure)
```

- Unauthorized tools are **hidden dynamically** from `tools/list`.
- Direct `tools/call` attempts outside caller scope return `isError: true` with an explicit permission denial and an audit entry.

## Scope Counts & Tool Matrix (20 Tools)

| Caller Scope | Visible Tools | Included Capabilities |
| :--- | :---: | :--- |
| `read_only` | **17** | Inspection, probes, previews, `docker run` conversion, read-only DB/security status, validation (zero mutations, secrets redacted) |
| `read_sensitive` | **18** | Adds `keel_get_secret_env` (isolated from `propose_only`!) |
| `propose_only` | **18** | Adds `keel_propose_change` (cannot read plaintext `.env`, cannot approve or mutate host!) |
| `operator` | **20** | All tools including `keel_get_secret_env`, `keel_propose_change`, and `keel_decide_plan` |

| Tool | Required Scope | Actions / Key Arguments | Notes |
| :--- | :--- | :--- | :--- |
| `keel_status` | `read_only` | `view`: `overview \| health \| metrics_history \| processes \| ports`, `detail`, `range`, `sort`, `limit` | Tiered history (`1m`–`24h`), top processes, ports |
| `keel_logs` | `read_only` | `source`, `target`, `lines` (1–500), `query`, `level`, `since` | `audit`, `keel`, `stack:*`, `site:*`, `service:*`, `cron:*` |
| `keel_site` | `read_only` | `action`: `list \| get \| preview \| probe`, `name`, `op`, `site` | Dry-run diff & `netguard`-safe upstream probe |
| `keel_stack` | `read_only` | `action`: `list \| get \| preview \| env_keys`, `name`, `include_yaml`, `op`, `stack` | `.env` values always redacted |
| `keel_docker` | `read_only` | `action`: `info \| containers \| images \| volumes \| networks \| stats \| convert_run`, `all`, `command` | Pure-Go `docker run` converter (never executes `docker run`) |
| `keel_service` | `read_only` | `action`: `list \| get \| preview`, `name`, `op`, `service` | Status & rendered `systemd` unit preview |
| `keel_catalog` | `read_only` | `action`: `list \| get \| render`, `id`, `category`, `query`, `values` | 24 bilingual offline Compose templates (secrets replaced w/ placeholders) |
| `keel_certs` | `read_only` | `action`: `list \| get \| check`, `id`, `host`, `port` | Timeout-bounded TLS check (`netguard` SSRF guard!) |
| `keel_database` | `read_only` | `action`: `drivers \| connections \| ping \| databases \| tables \| query_readonly` | Strictly read-only DB inspection; zero password exposure |
| `keel_security` | `read_only` | `action`: `ssh \| ssh_keys \| fail2ban \| sessions \| toolbox \| hosts` | Read-only SSH/Fail2ban/host toolbox status |
| `keel_firewall` | `read_only` | `action`: `get \| preview`, `state` | Shows `DOCKER-USER` guard, `protected_ports`, Deadman status |
| `keel_files` | `read_only` | `action`: `list \| read \| search \| diff`, `path`, `query`, `start_line`, `end_line`, `proposed` | Hard-blocks `auth/`, `secrets/`, `*.env`, `*.key`, archives |
| `keel_cron` | `read_only` | `action`: `list \| runs \| output \| explain`, `id`, `run_id`, `cron_expr`, `limit` | Run history, stdout/stderr, next fire times |
| `keel_alerts` | `read_only` | `action`: `rules \| history \| channels`, `limit` | Redacts webhook secrets & bot tokens |
| `keel_backup` | `read_only` | `action`: `policies \| list \| verify \| restore_preview`, `id` | Never logs passphrases |
| `keel_revisions` | `read_only` | `action`: `list \| diff \| drift \| validate`, `target`, `id`, `limit`, `kind`, `content`, `payload` | Unified dry-run validator & SHA-256 drift |
| `keel_plan` | `read_only` | `action`: `list \| get \| diff`, `status`, `id`, `limit` | Compact plan summaries by default |
| `keel_get_secret_env` | `read_sensitive` | `name`, `keys?`, `reason?` | Every call audit-logged (`secret.read`, values omitted) |
| `keel_propose_change` | `propose_only` | `title`, `rationale?`, `resource_type`, `resource_name?`, `action?`, `payload?`, `target_path?`, `proposed_content?`, `ttl_seconds?`, `steps?` | Single or 1..10 ordered `steps[]` (`site`, `stack`, `service`, `catalog`, `firewall`, `file`, `alert_rule`, `schedule`, `hosts`) w/ LIFO rollback; `.env` vaulted in `secrets/`; blocks protected paths |
| `keel_decide_plan` | `operator` | `action`: `approve \| reject \| rollback`, `id`, `reason?`, `confirm_high_risk?` | High-risk approve/rollback requires `confirm_high_risk: true` |

## Resources (13 Static + 6 URI Templates)

**Static Resources**:
- `keel://overview` (`application/json`) — Host summary, engine/docker/git status, deadman state, counts
- `keel://topology` (`application/json`) — Routing graph enriched with TLS & container state
- `keel://drift` (`application/json`) — Active SHA-256 drift vs revision manifest
- `keel://plans/pending` (`application/json`) — Compact pending Change Plan queue
- `keel://audit/recent` (`application/json`) — Last 30 audit events (secrets omitted)
- `keel://audit/verify` (`application/json`) — Live SHA-256 tamper-evidence verification report for `audit/events.jsonl`
- `keel://certs` (`application/json`) — Certificate inventory & expiry status
- `keel://databases` (`application/json`) — DB driver availability & connection metadata (passwords/URIs redacted)
- `keel://security` (`application/json`) — SSH config summary, key count/fingerprints, fail2ban jails & toolbox snapshot
- `keel://alerts` (`application/json`) — Enabled alert rules, firing state & redacted notification channels
- `keel://acme/orders` (`application/json`) — ACME orders & recent renewal logs (tokens/account keys omitted)
- `keel://probes` (`application/json`) — HTTP/TCP uptime probe targets, state, latency, uptime % & TLS days left
- `keel://backups/s3` (`application/json`) — S3 off-site backup config (credentials masked, `auto_upload_s3`) & remote archive objects

**URI Templates**:
- `keel://sites/{name}` (`application/json`) — Single site configuration
- `keel://sites/{name}/access-stats` (`application/json`) — Parsed access-log analytics for a single site
- `keel://stacks/{name}` (`application/json`) — Stack metadata, drift flag & masked env keys
- `keel://services/{name}` (`application/json`) — Native `systemd` service spec & runtime status (env values masked)
- `keel://logs/{source}` (`application/json`) — Filtered logs (`audit`, `keel`, `stack:<name>`, `site:<name>`)
- `keel://revisions/{id}` (`text/x-diff`) — Unified diff for snapshot ID

## Prompts (6 Argument-Validated Workflows)

| Prompt | Required Args | Optional Args | Purpose |
| :--- | :--- | :--- | :--- |
| `incident_triage` | `symptom` | `target` | Guided outage diagnosis using status, logs, topology & drift |
| `safe_proxy_setup` | `name`, `domain`, `upstream` | — | Preview + propose reverse-proxy site with TLS checks |
| `firewall_hardening_check` | — | `panel_port` | Review default-deny, SSH/panel ports & `DOCKER-USER` guard |
| `drift_reconciliation` | — | `path` | Compare manual SSH edits vs manifest & propose adopt/rollback |
| `backup_verification` | — | `archive_id` | Verify archive integrity & dry-run restore preview |
| `compose_from_docker_run` | `command` | `name` | Convert `docker run` → Compose YAML & submit reviewable plan |

## Example JSON-RPC Payloads

### Initialize (Protocol Negotiation)
```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"claude-code","version":"1.0"}}}
```

### Propose a Multi-Step Change Plan (`propose_only`)
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "keel_propose_change",
    "arguments": {
      "title": "Deploy Uptime Kuma + reverse proxy",
      "rationale": "Add internal monitoring behind Caddy HTTPS",
      "ttl_seconds": 86400,
      "steps": [
        {
          "resource_type": "catalog",
          "resource_name": "uptime-kuma",
          "action": "create",
          "payload": {"template_id": "uptime-kuma", "values": {"app_name": "kuma", "port": "3001"}}
        },
        {
          "resource_type": "site",
          "resource_name": "kuma",
          "action": "create",
          "payload": {"name": "kuma", "domains": ["status.example.com"], "upstream": "http://127.0.0.1:3001", "auto_https": true, "force_https": true, "enabled": true}
        }
      ]
    }
  }
}
```
If step 2 fails during approval, Keel automatically executes a **LIFO compensating rollback** of step 1 and leaves the host consistent.
