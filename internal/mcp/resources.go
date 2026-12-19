package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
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
}

var resourceTemplates = []resourceTemplateDef{
	{URITemplate: "keel://sites/{name}", Name: "Site Config", Description: "Single reverse-proxy site configuration by name.", MimeType: "application/json"},
	{URITemplate: "keel://stacks/{name}", Name: "Compose Stack", Description: "Single Compose stack metadata, drift flag, and masked env keys (no secret values).", MimeType: "application/json"},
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
