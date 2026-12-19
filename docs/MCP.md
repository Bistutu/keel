# Keel MCP Server Guide

Keel exposes **13 concise, grouped MCP tools** (JSON-RPC 2.0, protocol `2024-11-05`) over both stdio (`keel mcp`) and HTTP (`POST /mcp`).

## Transports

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
All diagnostic logs go to `stderr`; `stdout` emits pure JSON-RPC lines only.

### 2. HTTP (`POST /mcp`)
Create a `propose_only` token in Security & Settings (or via `keel token create --name agent --scope propose_only`) and pass:
`Authorization: Bearer keel_...`

## Tool & Scope Matrix

| Scope | Tools | Notes |
| :--- | :--- | :--- |
| `read_only` | `keel_status`, `keel_health_report`, `keel_site`, `keel_stack`, `keel_service`, `keel_firewall`, `keel_logs`, `keel_revisions`, `keel_drift`, `keel_plan` | `keel_stack` masks `.env` values (`env_keys` returns names only) |
| `read_sensitive` | `keel_get_secret_env` | Isolated from `propose_only`! |
| `propose_only` | `keel_propose_change` | **Never mutates live server**; writes pending Change Plan with Diff & risk badge |
| `operator` | `keel_approve_plan` | Hidden from non-operator `tools/list`; audited |

Unauthorized tools are automatically hidden from `tools/list`, and direct `tools/call` attempts return `isError: true` with an explicit permission denial and audit entry.
