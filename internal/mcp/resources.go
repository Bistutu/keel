package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/topology"
)

type resourceDef struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

type resourceTemplateDef struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

var staticResources = []resourceDef{
	{URI: "keel://overview", Name: "Server Overview", Description: "Compact host summary, engine/docker/git status, deadman state, and resource counts.", MimeType: "application/json"},
	{URI: "keel://topology", Name: "Traffic Topology", Description: "Domain -> proxy -> upstream -> stack/service routing graph enriched with TLS and container state.", MimeType: "application/json"},
	{URI: "keel://drift", Name: "Config Drift", Description: "Active SHA-256 drift between tracked files on disk and Keel's revision manifest.", MimeType: "application/json"},
	{URI: "keel://plans/pending", Name: "Pending Change Plans", Description: "Compact summary list of pending Change Plans awaiting human review.", MimeType: "application/json"},
	{URI: "keel://audit/recent", Name: "Recent Audit Events", Description: "Last 30 security and operations audit events (secret values omitted).", MimeType: "application/json"},
	{URI: "keel://certs", Name: "TLS Certificates", Description: "Managed, local, and inspected SSL/TLS certificate inventory and expiry status.", MimeType: "application/json"},
	{URI: "keel://databases", Name: "Databases", Description: "Database driver availability and connection metadata (no passwords or credentialed URIs).", MimeType: "application/json"},
	{URI: "keel://security", Name: "Security Posture", Description: "SSH config summary, authorized key count/fingerprints, fail2ban jails, and toolbox snapshot.", MimeType: "application/json"},
	{URI: "keel://alerts", Name: "Alerts", Description: "Enabled alert rules, currently firing alert state, and redacted notification channels.", MimeType: "application/json"},
	{URI: "keel://acme/orders", Name: "ACME Orders", Description: "ACME certificate orders and recent renewal logs (tokens and account keys omitted).", MimeType: "application/json"},
	{URI: "keel://probes", Name: "Uptime Probes", Description: "HTTP/TCP uptime probe targets, current state, latency, uptime %, and TLS days left.", MimeType: "application/json"},
	{URI: "keel://backups/s3", Name: "S3 Off-Site Backups", Description: "S3 off-site backup configuration (credentials masked) and remote archive objects.", MimeType: "application/json"},
	{URI: "keel://audit/verify", Name: "Audit Hash Chain", Description: "Live SHA-256 tamper-evidence verification report for audit/events.jsonl.", MimeType: "application/json"},
}

var resourceTemplates = []resourceTemplateDef{
	{URITemplate: "keel://sites/{name}", Name: "Site Config", Description: "Single reverse-proxy site configuration by name.", MimeType: "application/json"},
	{URITemplate: "keel://sites/{name}/access-stats", Name: "Site Access Stats", Description: "Parsed access-log analytics for a single reverse-proxy site.", MimeType: "application/json"},
	{URITemplate: "keel://stacks/{name}", Name: "Compose Stack", Description: "Single Compose stack metadata, drift flag, and masked env keys (no secret values).", MimeType: "application/json"},
	{URITemplate: "keel://services/{name}", Name: "Systemd Service", Description: "Single native systemd service spec and runtime status (env values masked).", MimeType: "application/json"},
	{URITemplate: "keel://logs/{source}", Name: "Recent Logs", Description: "Recent filtered logs for source (audit, keel, stack:<name>, site:<name>).", MimeType: "application/json"},
	{URITemplate: "keel://revisions/{id}", Name: "Revision Diff", Description: "Unified diff for a specific config revision snapshot ID.", MimeType: "text/x-diff"},
}

func (s *Server) handleResourcesList(req rpcRequest, caller auth.Identity) rpcResponse {
	if !auth.ScopeAllows(caller.Scope, model.ScopeReadOnly) {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32001, Message: "permission denied: read_only scope required"}}
	}
	return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"resources": staticResources}}
}

func (s *Server) handleResourceTemplatesList(req rpcRequest, caller auth.Identity) rpcResponse {
	if !auth.ScopeAllows(caller.Scope, model.ScopeReadOnly) {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32001, Message: "permission denied: read_only scope required"}}
	}
	return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"resourceTemplates": resourceTemplates}}
}

func (s *Server) handleResourcesRead(ctx context.Context, req rpcRequest, caller auth.Identity) rpcResponse {
	if !auth.ScopeAllows(caller.Scope, model.ScopeReadOnly) {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32001, Message: "permission denied: read_only scope required"}}
	}
	var p struct {
		URI string `json:"uri"`
	}
	if err := decodeStrict(req.Params, &p); err != nil || strings.TrimSpace(p.URI) == "" {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params: uri is required"}}
	}
	uri := strings.TrimSpace(p.URI)
	mime := "application/json"
	var text string
	var err error

	switch {
	case uri == "keel://overview":
		text = encodeCompactLimited(s.buildOverview(false), MaxToolResponseBytes)
	case uri == "keel://topology":
		sites, _ := s.proxy.ListSites()
		stacks, _ := s.runtime.ListStacks()
		svcs, _ := s.runtime.ListServices()
		m := s.latestMetrics()
		opts := topology.Options{}
		if s.certs != nil {
			opts.Certs = s.certs.ListCerts()
		}
		if s.docker != nil {
			if ctrs, cErr := s.docker.ListContainers(ctx, true); cErr == nil {
				opts.Containers = ctrs
			}
		}
		g := topology.BuildWithOptions(sites, stacks, svcs, m.Ports, s.proxy.DetectEngine(), opts)
		text = encodeCompactLimited(g, MaxToolResponseBytes)
	case uri == "keel://drift":
		drifts, dErr := s.store.DetectDrift()
		err = dErr
		if err == nil {
			text = encodeCompactLimited(drifts, MaxToolResponseBytes)
		}
	case uri == "keel://plans/pending":
		list, pErr := s.plans.ListSummaries("pending", 50)
		err = pErr
		if err == nil {
			text = encodeCompactLimited(list, MaxToolResponseBytes)
		}
	case uri == "keel://audit/recent":
		events, aErr := s.store.ListAudit(30, "")
		err = aErr
		if err == nil {
			text = encodeCompactLimited(scrubAuditEvents(events), MaxToolResponseBytes)
		}
	case uri == "keel://certs":
		if s.certs == nil {
			text = encodeCompactLimited([]model.CertInfo{}, MaxToolResponseBytes)
		} else {
			text = encodeCompactLimited(s.certs.ListCerts(), MaxToolResponseBytes)
		}
	case uri == "keel://databases":
		if s.database == nil {
			text = encodeCompactLimited(map[string]any{
				"drivers":     map[string]bool{},
				"connections": []any{},
			}, MaxToolResponseBytes)
		} else {
			conns, cErr := s.database.ListConnections()
			err = cErr
			if err == nil {
				text = encodeCompactLimited(map[string]any{
					"drivers":     s.database.DriverStatus(),
					"connections": sanitizeDatabaseConnections(conns),
				}, MaxToolResponseBytes)
			}
		}
	case uri == "keel://security":
		if s.security == nil {
			text = encodeCompactLimited(map[string]any{
				"ssh":      map[string]any{"available": false},
				"ssh_keys": map[string]any{"count": 0, "fingerprints": []string{}},
				"fail2ban": map[string]any{},
				"toolbox":  map[string]any{},
			}, MaxToolResponseBytes)
		} else {
			sshCfg, _ := s.security.SSHStatus(ctx)
			keys, _ := s.security.SSHKeys()
			f2b, _ := s.security.Fail2BanStatus(ctx)
			tb, _ := s.security.ToolboxStatus(ctx)
			text = encodeCompactLimited(map[string]any{
				"ssh":      redactSecretsRecursive(sshCfg),
				"ssh_keys": summarizeSSHKeys(keys),
				"fail2ban": redactSecretsRecursive(f2b),
				"toolbox":  redactSecretsRecursive(tb),
			}, MaxToolResponseBytes)
		}
	case uri == "keel://alerts":
		if s.alerts == nil {
			text = encodeCompactLimited(map[string]any{
				"rules":    []model.AlertRule{},
				"firing":   []model.AlertEvent{},
				"channels": []model.AlertChannel{},
			}, MaxToolResponseBytes)
		} else {
			allRules := s.alerts.ListRules()
			enabledRules := make([]model.AlertRule, 0, len(allRules))
			for _, r := range allRules {
				if r.Enabled {
					enabledRules = append(enabledRules, r)
				}
			}
			allEvents := s.alerts.ListEvents(100)
			text = encodeCompactLimited(map[string]any{
				"rules":    enabledRules,
				"firing":   currentlyFiringAlerts(allEvents),
				"channels": maskAlertChannels(s.alerts.ListChannels()),
			}, MaxToolResponseBytes)
		}
	case uri == "keel://acme/orders":
		if s.acme == nil {
			text = encodeCompactLimited(map[string]any{
				"orders":       []any{},
				"renewal_logs": []any{},
			}, MaxToolResponseBytes)
		} else {
			orders, oErr := s.acme.ListOrders()
			err = oErr
			if err == nil {
				logs, lErr := s.acme.ListRenewalLogs(20)
				if lErr != nil {
					logs = []any{}
				}
				text = encodeCompactLimited(map[string]any{
					"orders":       sanitizeACMEOrders(orders),
					"renewal_logs": logs,
				}, MaxToolResponseBytes)
			}
		}
	case uri == "keel://probes":
		if s.probes == nil {
			text = encodeCompactLimited(map[string]any{"targets": []any{}}, MaxToolResponseBytes)
		} else {
			targets, pErr := s.probes.ListStatuses(ctx)
			err = pErr
			if err == nil {
				text = encodeCompactLimited(map[string]any{"targets": targets}, MaxToolResponseBytes)
			}
		}
	case uri == "keel://backups/s3":
		if s.s3Backup == nil {
			text = encodeCompactLimited(map[string]any{
				"enabled":    false,
				"has_secret": false,
				"objects":    []any{},
			}, MaxToolResponseBytes)
		} else {
			status, sErr := s.s3Backup.S3Status(ctx)
			err = sErr
			if err == nil {
				objs, oErr := s.s3Backup.ListS3Objects(ctx)
				if oErr != nil || objs == nil {
					objs = []any{}
				}
				payload := sanitizeS3Status(status)
				payload["objects"] = objs
				text = encodeCompactLimited(payload, MaxToolResponseBytes)
			}
		}
	case uri == "keel://audit/verify":
		if s.auditVerify == nil {
			text = encodeCompactLimited(map[string]any{
				"configured":             false,
				"ok":                     false,
				"total_events":           0,
				"chained_events":         0,
				"legacy_unhashed_events": 0,
			}, MaxToolResponseBytes)
		} else {
			report, vErr := s.auditVerify.VerifyAuditChain()
			err = vErr
			if err == nil {
				text = encodeCompactLimited(report, MaxToolResponseBytes)
			}
		}
	case strings.HasPrefix(uri, "keel://sites/") && strings.HasSuffix(uri, "/access-stats"):
		name := strings.TrimSuffix(strings.TrimPrefix(uri, "keel://sites/"), "/access-stats")
		if err = model.ValidateName(name); err == nil {
			if s.accessStats != nil {
				var stats any
				stats, err = s.accessStats.SiteAccessStats(name)
				if err == nil {
					text = encodeCompactLimited(stats, MaxToolResponseBytes)
				}
			} else {
				if _, err = s.proxy.GetSite(name); err == nil {
					text = encodeCompactLimited(proxy.AccessStats{}, MaxToolResponseBytes)
				}
			}
		}
	case strings.HasPrefix(uri, "keel://sites/"):
		name := strings.TrimPrefix(uri, "keel://sites/")
		if err = model.ValidateName(name); err == nil {
			var site model.Site
			site, err = s.proxy.GetSite(name)
			if err == nil {
				text = encodeCompactLimited(site, MaxToolResponseBytes)
			}
		}
	case strings.HasPrefix(uri, "keel://stacks/"):
		name := strings.TrimPrefix(uri, "keel://stacks/")
		if err = model.ValidateName(name); err == nil {
			var st model.Stack
			st, err = s.runtime.GetStack(name)
			if err == nil {
				st.Env = maskEnv(st.Env)
				st.EnvMasked = true
				text = encodeCompactLimited(st, MaxToolResponseBytes)
			}
		}
	case strings.HasPrefix(uri, "keel://services/"):
		name := strings.TrimPrefix(uri, "keel://services/")
		if err = model.ValidateName(name); err == nil {
			var svc model.ServiceSpec
			svc, err = s.runtime.GetService(name)
			if err == nil {
				svc.Env = maskEnv(svc.Env)
				text = encodeCompactLimited(svc, MaxToolResponseBytes)
			}
		}
	case strings.HasPrefix(uri, "keel://logs/"):
		source := strings.TrimPrefix(uri, "keel://logs/")
		var logs any
		logs, err = s.tailLogsCompat(source, "", 100, "", "", "")
		if err == nil {
			text = encodeCompactLimited(logs, MaxToolResponseBytes)
		}
	case strings.HasPrefix(uri, "keel://revisions/"):
		id := strings.TrimPrefix(uri, "keel://revisions/")
		mime = "text/x-diff"
		var d string
		d, err = s.store.DiffRevision(id)
		if err == nil {
			text = truncateText(d, MaxToolResponseBytes)
		}
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32002, Message: "resource not found: " + uri}}
	}

	if err != nil {
		code := -32603
		if err == store.ErrNotFound {
			code = -32002
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: code, Message: fmt.Sprintf("read %s: %v", uri, err)}}
	}
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"contents": []map[string]any{
				{"uri": uri, "mimeType": mime, "text": text},
			},
		},
	}
}

func (s *Server) latestMetrics() model.HostMetrics {
	if s.metrics != nil {
		return s.metrics.Latest()
	}
	return sysinfo.Collect()
}

func scrubAuditEvents(events []model.AuditEvent) []model.AuditEvent {
	out := make([]model.AuditEvent, len(events))
	for i, ev := range events {
		out[i] = ev
		if len(ev.Metadata) > 0 {
			clean := make(map[string]string, len(ev.Metadata))
			for k, v := range ev.Metadata {
				lk := strings.ToLower(k)
				if strings.Contains(lk, "secret") || strings.Contains(lk, "token") || strings.Contains(lk, "pass") {
					clean[k] = "<redacted>"
				} else {
					clean[k] = v
				}
			}
			out[i].Metadata = clean
		}
	}
	return out
}

func toGenericJSON(raw any) any {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var out any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

func redactSecretsRecursive(raw any) any {
	return redactGenericValue(toGenericJSON(raw), nil)
}

func sanitizeDatabaseConnections(raw any) any {
	v := toGenericJSON(raw)
	if v == nil {
		return []any{}
	}
	return redactGenericValue(v, func(lk string) bool {
		return lk == "uri" || lk == "dsn" || lk == "connection_string"
	})
}

func sanitizeACMEOrders(raw any) any {
	v := toGenericJSON(raw)
	if v == nil {
		return []any{}
	}
	return stripACMESensitiveFields(v)
}

func stripACMESensitiveFields(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(k)
			if lk == "cloudflare_token_key" || lk == "key_auth" || lk == "token" ||
				lk == "dns_value" || lk == "account_key" || lk == "private_key" ||
				strings.Contains(lk, "secret") || strings.Contains(lk, "token") {
				continue
			}
			out[k] = stripACMESensitiveFields(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = stripACMESensitiveFields(item)
		}
		return out
	default:
		return v
	}
}

func redactGenericValue(v any, extraKey func(lowerKey string) bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "password") || strings.Contains(lk, "passwd") ||
				strings.Contains(lk, "secret") || strings.Contains(lk, "token") ||
				strings.Contains(lk, "private_key") || (extraKey != nil && extraKey(lk)) {
				out[k] = "<redacted>"
				continue
			}
			out[k] = redactGenericValue(val, extraKey)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactGenericValue(item, extraKey)
		}
		return out
	default:
		return v
	}
}

func summarizeSSHKeys(raw any) map[string]any {
	v := toGenericJSON(raw)
	fps := make([]string, 0)
	if items, ok := v.([]any); ok {
		for _, item := range items {
			switch entry := item.(type) {
			case map[string]any:
				if fp, ok := entry["fingerprint"].(string); ok && strings.TrimSpace(fp) != "" {
					fps = append(fps, fp)
				}
			case string:
				if strings.TrimSpace(entry) != "" {
					fps = append(fps, entry)
				}
			}
		}
		return map[string]any{"count": len(items), "fingerprints": fps}
	}
	return map[string]any{"count": 0, "fingerprints": fps}
}

// currentlyFiringAlerts returns only alerts whose latest event (by CreatedAt,
// breaking ties in favor of the first/newest entry from ListEvents) is "firing".
func currentlyFiringAlerts(events []model.AlertEvent) []model.AlertEvent {
	order := make([]string, 0)
	latest := make(map[string]model.AlertEvent)
	for _, ev := range events {
		key := ev.RuleID
		if key == "" {
			key = ev.ID
		}
		prev, seen := latest[key]
		if !seen {
			order = append(order, key)
			latest[key] = ev
			continue
		}
		if ev.CreatedAt.After(prev.CreatedAt) {
			latest[key] = ev
		}
	}
	firing := make([]model.AlertEvent, 0)
	for _, key := range order {
		if ev := latest[key]; strings.EqualFold(ev.Status, "firing") {
			firing = append(firing, ev)
		}
	}
	return firing
}

func sanitizeS3Status(raw any) map[string]any {
	v := toGenericJSON(raw)
	src, ok := v.(map[string]any)
	if !ok {
		return map[string]any{"enabled": false, "has_secret": false}
	}
	out := make(map[string]any, len(src))
	for k, val := range src {
		lk := strings.ToLower(k)
		if lk == "secret_key" || lk == "secret_access_key" || lk == "password" ||
			lk == "token" || lk == "private_key" || (strings.Contains(lk, "secret") && lk != "has_secret" && lk != "secret_key_name") {
			continue
		}
		if lk == "access_key_id" {
			if s, isStr := val.(string); isStr {
				out[k] = maskAccessKeyID(s)
				continue
			}
		}
		out[k] = val
	}
	return out
}

func maskAccessKeyID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	if len(id) <= 4 {
		return "****"
	}
	return id[:4] + "****"
}
