package mcp

import (
	"sync"

	"github.com/Bistutu/keel/internal/model"
)

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	scope       string
}

var (
	toolsOnce     sync.Once
	compiledTools []toolDef
)

func allTools() []toolDef {
	toolsOnce.Do(func() {
		compiledTools = buildTools()
	})
	return compiledTools
}

func buildTools() []toolDef {
	readAnn := map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
	return []toolDef{
		{
			Name:        "keel_status",
			Description: "Server overview, exception-first health report, tiered metrics history, top processes, or listening ports.",
			InputSchema: objSchema(map[string]any{
				"view":   strEnum("View mode (default: overview).", "overview", "health", "metrics_history", "processes", "ports"),
				"detail": strEnum("Detail level for overview (default: summary).", "summary", "full"),
				"range":  strEnum("Range for metrics_history.", "1m", "10m", "1h", "6h", "24h"),
				"sort":   strEnum("Sort order for processes.", "cpu", "mem"),
				"limit":  intRange("Max rows for processes/ports.", 1, 50),
			}),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_logs",
			Description: "Tail and filter audit, keel, stack, site, service, or cron logs (capped at 32 KiB).",
			InputSchema: objSchema(map[string]any{
				"source": map[string]any{"type": "string", "description": "audit | keel | stack:<name> | site:<name> | service:<name> | cron:<id>"},
				"target": map[string]any{"type": "string", "description": "Optional sub-target name"},
				"lines":  intRange("Max log lines (default: 100).", 1, 500),
				"query":  map[string]any{"type": "string", "description": "Case-insensitive substring filter"},
				"level":  map[string]any{"type": "string", "description": "info | warn | error | all"},
				"since":  map[string]any{"type": "string", "description": "Optional RFC3339 cursor"},
			}),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_site",
			Description: "List/get reverse-proxy sites, dry-run preview changes with unified diff, or probe upstream health.",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Operation to perform.", "list", "get", "preview", "probe"),
				"name":   map[string]any{"type": "string", "description": "Site identifier"},
				"op":     strEnum("Preview operation (default: update).", "create", "update", "delete"),
				"site": objSchema(map[string]any{
					"name":         map[string]any{"type": "string"},
					"domains":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"upstream":     map[string]any{"type": "string"},
					"static_root":  map[string]any{"type": "string"},
					"auto_https":   map[string]any{"type": "boolean"},
					"force_https":  map[string]any{"type": "boolean"},
					"tls_mode":     strEnum("TLS mode.", "auto", "custom", "off"),
					"tls_cert_id":  map[string]any{"type": "string"},
					"health_path":  map[string]any{"type": "string"},
					"websocket":    map[string]any{"type": "boolean"},
					"headers":      map[string]any{"type": "object"},
					"max_body_mb":  intRange("Max request body MB.", 0, 10240),
					"enabled":      map[string]any{"type": "boolean"},
					"proxy_engine": strEnum("Reverse-proxy dialect.", "caddy", "nginx"),
					"notes":        map[string]any{"type": "string"},
				}),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_stack",
			Description: "Inspect Compose stacks (summaries by default), preview YAML changes, or list .env key names (values always redacted).",
			InputSchema: objSchema(map[string]any{
				"action":       strEnum("Operation to perform.", "list", "get", "preview", "env_keys"),
				"name":         map[string]any{"type": "string"},
				"include_yaml": map[string]any{"type": "boolean", "description": "Include compose_yaml on list"},
				"op":           strEnum("Preview operation (default: update).", "create", "update", "delete"),
				"stack": objSchema(map[string]any{
					"name":         map[string]any{"type": "string"},
					"compose_yaml": map[string]any{"type": "string"},
					"env":          map[string]any{"type": "object"},
					"description":  map[string]any{"type": "string"},
					"enabled":      map[string]any{"type": "boolean"},
					"auto_restart": map[string]any{"type": "boolean"},
				}),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_docker",
			Description: "Inspect Docker daemon resources or convert a docker run command into Compose YAML (pure Go, never executes docker run).",
			InputSchema: objSchema(map[string]any{
				"action":  strEnum("Operation to perform.", "info", "containers", "images", "volumes", "networks", "stats", "convert_run"),
				"all":     map[string]any{"type": "boolean", "description": "Include stopped containers"},
				"command": map[string]any{"type": "string", "description": "docker run command for convert_run"},
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_service",
			Description: "Inspect native systemd service specs, runtime status, or preview rendered unit files.",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Operation to perform.", "list", "get", "preview"),
				"name":   map[string]any{"type": "string"},
				"op":     strEnum("Preview operation (default: update).", "create", "update", "delete"),
				"service": objSchema(map[string]any{
					"name":           map[string]any{"type": "string"},
					"description":    map[string]any{"type": "string"},
					"exec_start":     map[string]any{"type": "string"},
					"working_dir":    map[string]any{"type": "string"},
					"user":           map[string]any{"type": "string"},
					"env":            map[string]any{"type": "object"},
					"restart_policy": map[string]any{"type": "string"},
					"enabled":        map[string]any{"type": "boolean"},
				}),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_catalog",
			Description: "Browse the offline curated App Store Compose catalog and render template previews (secrets replaced with placeholders).",
			InputSchema: objSchema(map[string]any{
				"action":   strEnum("Operation to perform.", "list", "get", "render"),
				"id":       map[string]any{"type": "string", "description": "Template ID (e.g. postgresql, uptime-kuma)"},
				"category": map[string]any{"type": "string"},
				"query":    map[string]any{"type": "string"},
				"values":   map[string]any{"type": "object", "description": "Template field values for render"},
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_certs",
			Description: "Inspect SSL/TLS certificate inventory, expiry days, or run a timeout-bounded TLS handshake check.",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Operation to perform.", "list", "get", "check"),
				"id":     map[string]any{"type": "string", "description": "Certificate ID or hostname"},
				"host":   map[string]any{"type": "string", "description": "Hostname for check"},
				"port":   intRange("TLS port (default: 443).", 1, 65535),
			}, "action"),
			Annotations: map[string]any{"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_firewall",
			Description: "Inspect declarative firewall rules, DOCKER-USER guard, Deadman status, or preview nftables/ufw diff.",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Operation to perform.", "get", "preview"),
				"state": objSchema(map[string]any{
					"enabled":          map[string]any{"type": "boolean"},
					"docker_guard":     map[string]any{"type": "boolean"},
					"protected_ports":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
					"default_inbound":  strEnum("Default inbound policy.", "allow", "deny"),
					"default_outbound": strEnum("Default outbound policy.", "allow", "deny"),
					"rules":            map[string]any{"type": "array", "items": map[string]any{"type": "object"}},
				}),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_files",
			Description: "Browse, read, search, or diff jailed config files under KEEL_DATA_DIR (hard-blocks auth/, secrets/, *.env, *.key, archives).",
			InputSchema: objSchema(map[string]any{
				"action":     strEnum("Operation to perform.", "list", "read", "search", "diff"),
				"path":       map[string]any{"type": "string", "description": "Relative path under data dir"},
				"query":      map[string]any{"type": "string", "description": "Search query for action=search"},
				"start_line": intRange("First 1-based line to read.", 1, 100000),
				"end_line":   intRange("Last 1-based line to read.", 1, 100000),
				"proposed":   map[string]any{"type": "string", "description": "Proposed file content for action=diff"},
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_cron",
			Description: "List scheduled tasks, inspect run history/stdout output, or explain a cron expression with next fire times.",
			InputSchema: objSchema(map[string]any{
				"action":    strEnum("Operation to perform.", "list", "runs", "output", "explain"),
				"id":        map[string]any{"type": "string", "description": "Schedule task ID"},
				"run_id":    map[string]any{"type": "string", "description": "Specific run ID for output"},
				"cron_expr": map[string]any{"type": "string", "description": "Cron expression for explain"},
				"limit":     intRange("Max runs to return (default: 20).", 1, 50),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_alerts",
			Description: "Inspect alert rules, alert firing/resolved history, and notification channels (secrets and bot tokens redacted).",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Operation to perform.", "rules", "history", "channels"),
				"limit":  intRange("Max history events (default: 50).", 1, 100),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_backup",
			Description: "Inspect backup policies/archives, verify archive integrity, or preview restore contents (never logs passphrases).",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Operation to perform.", "policies", "list", "verify", "restore_preview"),
				"id":     map[string]any{"type": "string", "description": "Backup archive ID"},
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_revisions",
			Description: "List revisions, diff a snapshot, detect SHA-256 disk drift, or run unified dry-run config validation.",
			InputSchema: objSchema(map[string]any{
				"action":  strEnum("Operation to perform.", "list", "diff", "drift", "validate"),
				"target":  map[string]any{"type": "string", "description": "Revision target or drift path filter"},
				"id":      map[string]any{"type": "string", "description": "Revision ID for diff"},
				"limit":   intRange("Max revisions (default: 20).", 1, 100),
				"kind":    strEnum("Validation kind for action=validate.", "site", "stack", "service", "firewall", "cron"),
				"content": map[string]any{"type": "string", "description": "Cron expression or raw YAML for validate"},
				"payload": map[string]any{"type": "object", "description": "Structured payload for validate"},
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_plan",
			Description: "List compact Change Plan summaries, inspect a full plan, or view its unified diff.",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Operation to perform.", "list", "get", "diff"),
				"status": strEnum("Filter status for list.", "pending", "applied", "rejected", "failed", "expired", "rolled_back", "all"),
				"id":     map[string]any{"type": "string", "description": "Plan ID for get/diff"},
				"limit":  intRange("Max plan summaries (default: 20).", 1, 50),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_database",
			Description: "Inspect database drivers/connections/schemas or execute read-only queries (writes disabled, zero passwords exposed).",
			InputSchema: objSchema(map[string]any{
				"action":   strEnum("Operation to perform.", "drivers", "connections", "ping", "databases", "tables", "query_readonly"),
				"conn_id":  map[string]any{"type": "string", "description": "Database connection ID"},
				"db":       map[string]any{"type": "string", "description": "Database name for tables/query_readonly"},
				"query":    map[string]any{"type": "string", "description": "Read-only SQL or Redis query"},
				"max_rows": intRange("Max rows for query_readonly (default: 100).", 1, 500),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_security",
			Description: "Read-only security status inspection for SSH config, authorized keys, fail2ban, active sessions, toolbox, and /etc/hosts.",
			InputSchema: objSchema(map[string]any{
				"action": strEnum("Inspection target.", "ssh", "ssh_keys", "fail2ban", "sessions", "toolbox", "hosts"),
			}, "action"),
			Annotations: readAnn,
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_get_secret_env",
			Description: "Read plaintext .env values for a stack (isolated read_sensitive scope; EVERY call is audit-logged without recording secret values).",
			InputSchema: objSchema(map[string]any{
				"name":   map[string]any{"type": "string", "description": "Stack name"},
				"keys":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional key subset"},
				"reason": map[string]any{"type": "string", "description": "Audit rationale for reading secrets"},
			}, "name"),
			Annotations: readAnn,
			scope:       model.ScopeReadSensitive,
		},
		{
			Name:        "keel_propose_change",
			Description: "Create a single-step or batched multi-step Change Plan (NEVER mutates live host; protected paths auth/, secrets/, settings/, *.env are blocked).",
			InputSchema: objSchema(map[string]any{
				"title":            map[string]any{"type": "string"},
				"rationale":        map[string]any{"type": "string"},
				"resource_type":    strEnum("Single-step resource type.", "site", "stack", "service", "firewall", "catalog", "rollback", "file", "adopt_drift", "alert_rule", "schedule", "hosts"),
				"resource_name":    map[string]any{"type": "string"},
				"action":           strEnum("Action (default: update).", "create", "update", "delete", "rollback", "adopt"),
				"payload":          map[string]any{"type": "object", "description": "Typed resource object (site: name/domains/upstream/static_root/auto_https/tls_mode/enabled; stack: name/compose_yaml/env/enabled; catalog: template_id/values; service: name/exec_start/working_dir/user/enabled; firewall: enabled/docker_guard/protected_ports/default_inbound/default_outbound/rules; alert_rule: id/name/type/target/threshold/for_seconds/cooldown_minutes/severity/channel_ids/quiet_hours/enabled; schedule: id/name/task_type/task_params/cron_expr/command/enabled; hosts: ip/hostnames/comment/enabled)"},
				"target_path":      map[string]any{"type": "string", "description": "Relative editable path for file/adopt_drift"},
				"proposed_content": map[string]any{"type": "string", "description": "New content for resource_type=file"},
				"ttl_seconds":      intRange("Plan expiry TTL seconds (default: 86400).", 60, 604800),
				"steps": map[string]any{
					"type":        "array",
					"description": "Optional 1..10 ordered steps for atomic batch plan with LIFO rollback on failure",
					"items": objSchema(map[string]any{
						"resource_type":    strEnum("Step resource type.", "site", "stack", "service", "firewall", "catalog", "rollback", "file", "adopt_drift", "alert_rule", "schedule", "hosts"),
						"resource_name":    map[string]any{"type": "string"},
						"action":           strEnum("Step action.", "create", "update", "delete", "rollback", "adopt"),
						"payload":          map[string]any{"type": "object"},
						"target_path":      map[string]any{"type": "string"},
						"proposed_content": map[string]any{"type": "string"},
					}, "resource_type"),
				},
			}, "title"),
			Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false},
			scope:       model.ScopeProposeOnly,
		},
		{
			Name:        "keel_decide_plan",
			Description: "Approve, reject, or roll back a Change Plan (operator scope required; high-risk approve/rollback requires confirm_high_risk=true; audited).",
			InputSchema: objSchema(map[string]any{
				"action":            strEnum("Decision action.", "approve", "reject", "rollback"),
				"id":                map[string]any{"type": "string", "description": "Plan ID"},
				"reason":            map[string]any{"type": "string", "description": "Optional rejection reason"},
				"confirm_high_risk": map[string]any{"type": "boolean", "description": "Must be true to approve or roll back high-risk plans"},
			}, "action", "id"),
			Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false},
			scope:       model.ScopeOperator,
		},
	}
}

func objSchema(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	m := map[string]any{
		"type":                 "object",
		"properties":           props,
		"additionalProperties": false,
	}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func strEnum(desc string, values ...string) map[string]any {
	return map[string]any{
		"type":        "string",
		"description": desc,
		"enum":        values,
	}
}

func intRange(desc string, minVal, maxVal int) map[string]any {
	return map[string]any{
		"type":        "integer",
		"description": desc,
		"minimum":     minVal,
		"maximum":     maxVal,
	}
}
