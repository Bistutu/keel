package mcp

import (
	"fmt"
	"strings"
)

type promptArg struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

type promptDef struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Arguments   []promptArg `json:"arguments,omitempty"`
}

var allPrompts = []promptDef{
	{
		Name:        "incident_triage",
		Description: "Correlate server metrics, drift, error logs, and TLS expiry to diagnose an incident and propose (not apply) remediation.",
		Arguments: []promptArg{
			{Name: "symptom", Description: "Short description of the outage or anomaly", Required: true},
			{Name: "target", Description: "Optional site, stack, or service name", Required: false},
		},
	},
	{
		Name:        "safe_proxy_setup",
		Description: "Validate domains, port availability, TLS readiness, and propose a reverse-proxy site via Change Plan.",
		Arguments: []promptArg{
			{Name: "name", Description: "Lowercase site identifier", Required: true},
			{Name: "domain", Description: "Public domain or localhost", Required: true},
			{Name: "upstream", Description: "Upstream URL such as http://127.0.0.1:3000", Required: true},
		},
	},
	{
		Name:        "firewall_hardening_check",
		Description: "Audit firewall rules, listening ports, Docker published ports, and SSH/panel port safety.",
		Arguments: []promptArg{
			{Name: "panel_port", Description: "Keel management port (default 8090)", Required: false},
		},
	},
	{
		Name:        "drift_reconciliation",
		Description: "Inspect SHA-256 drift vs revision history and recommend adopt or rollback Change Plans.",
		Arguments: []promptArg{
			{Name: "path", Description: "Optional relative config path filter", Required: false},
		},
	},
	{
		Name:        "backup_verification",
		Description: "Verify backup archive integrity, preview restore contents, and check recent cron backup runs.",
		Arguments: []promptArg{
			{Name: "archive_id", Description: "Optional archive ID (defaults to latest)", Required: false},
		},
	},
	{
		Name:        "compose_from_docker_run",
		Description: "Convert a docker run command into validated Compose YAML and propose a Change Plan (secrets kept redacted).",
		Arguments: []promptArg{
			{Name: "command", Description: "Original docker run command string", Required: true},
			{Name: "name", Description: "Target stack name", Required: false},
		},
	},
}

func sanitizePromptArg(v string) string {
	v = strings.TrimSpace(v)
	var sb strings.Builder
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			sb.WriteByte(' ')
		} else {
			sb.WriteRune(r)
		}
	}
	res := sb.String()
	if len(res) > 512 {
		res = res[:512]
	}
	return res
}

func renderPrompt(name string, args map[string]string) (string, string, error) {
	var def *promptDef
	for i := range allPrompts {
		if allPrompts[i].Name == name {
			def = &allPrompts[i]
			break
		}
	}
	if def == nil {
		return "", "", fmt.Errorf("unknown prompt %q", name)
	}
	for _, a := range def.Arguments {
		if a.Required && strings.TrimSpace(args[a.Name]) == "" {
			return "", "", fmt.Errorf("missing required prompt argument %q for %s", a.Name, name)
		}
	}
	get := func(k, fb string) string {
		v := sanitizePromptArg(args[k])
		if v == "" {
			return fb
		}
		return v
	}

	switch name {
	case "incident_triage":
		symptom := get("symptom", "unspecified issue")
		target := get("target", "all services")
		return def.Description, fmt.Sprintf(
			"Triage incident %q affecting %s. Read keel://overview, keel://drift, keel_status(view=health), keel_status(view=processes), keel_logs(level=error, lines=100), and keel_certs(action=list). Rank root causes with evidence, and if a fix is needed submit a Change Plan via keel_propose_change (never apply directly).",
			symptom, target,
		), nil
	case "safe_proxy_setup":
		return def.Description, fmt.Sprintf(
			"Plan reverse-proxy site %q for domain %q -> upstream %q. Call keel_site(action=list) for domain collisions, keel_status(view=ports) to verify the upstream port is listening, keel_certs(action=list) for TLS readiness, and keel_site(action=preview) to inspect the rendered config. Then submit keel_propose_change with rationale and risk summary.",
			get("name", ""), get("domain", ""), get("upstream", ""),
		), nil
	case "firewall_hardening_check":
		return def.Description, fmt.Sprintf(
			"Audit host firewall posture protecting SSH port 22 and panel port %s. Inspect keel_firewall(action=get), keel_status(view=ports), and keel_docker(action=containers). Flag publicly exposed databases or disabled docker_guard chains, then propose a staged firewall Change Plan noting the Deadman auto-rollback window.",
			get("panel_port", "8090"),
		), nil
	case "drift_reconciliation":
		return def.Description, fmt.Sprintf(
			"Reconcile configuration drift (scope: %s). Read keel://drift, keel://audit/recent, and keel_revisions(action=list). For each drifted file, summarize manual edits and risk, then propose either adopt_drift or rollback via keel_propose_change.",
			get("path", "all tracked paths"),
		), nil
	case "backup_verification":
		return def.Description, fmt.Sprintf(
			"Verify backup readiness (archive: %s). Inspect keel_backup(action=policies), keel_backup(action=list), run keel_backup(action=verify) and keel_backup(action=restore_preview), and inspect keel_cron(action=runs) for recent schedule failures. Report recovery readiness and any gaps.",
			get("archive_id", "latest"),
		), nil
	case "compose_from_docker_run":
		return def.Description, fmt.Sprintf(
			"Convert docker run command (%s) into a Compose stack (name: %s). Call keel_docker(action=convert_run), review warnings and privileged flags or public DB port bindings, validate with keel_stack(action=preview), and propose creation via keel_propose_change without leaking secret env values into diffs.",
			get("command", ""), get("name", "auto"),
		), nil
	default:
		return "", "", fmt.Errorf("unknown prompt %q", name)
	}
}
