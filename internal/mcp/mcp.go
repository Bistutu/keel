package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/keel-panel/keel/internal/auth"
	"github.com/keel-panel/keel/internal/firewall"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/plans"
	"github.com/keel-panel/keel/internal/proxy"
	"github.com/keel-panel/keel/internal/runtime"
	"github.com/keel-panel/keel/internal/store"
	"github.com/keel-panel/keel/internal/sysinfo"
)

const ProtocolVersion = "2024-11-05"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
	scope       string
}

type Server struct {
	store    *store.Store
	proxy    *proxy.Manager
	runtime  *runtime.Manager
	firewall *firewall.Manager
	plans    *plans.Manager
	version  string
	bindAddr string
}

func New(st *store.Store, pr *proxy.Manager, rt *runtime.Manager, fw *firewall.Manager, pm *plans.Manager, version, bindAddr string) *Server {
	if version == "" {
		version = "0.1.0"
	}
	return &Server{
		store: st, proxy: pr, runtime: rt, firewall: fw, plans: pm,
		version: version, bindAddr: bindAddr,
	}
}

// 13 concise, grouped MCP tools (avoids tool bloat while enforcing Coolify-style
// visibility filtering AND server-side Change Plan human approval).
func allTools() []toolDef {
	return []toolDef{
		{
			Name:        "keel_status",
			Description: "Get host metrics, proxy/docker/git status, drift count, pending plan count, and deadman countdown.",
			InputSchema: objSchema(nil),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_health_report",
			Description: "Generate an exception-first health and attention report for the server.",
			InputSchema: objSchema(nil),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_site",
			Description: "Inspect reverse-proxy sites or dry-run preview a site change with unified diff.",
			InputSchema: objSchema(map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"list", "get", "preview"}},
				"name":   map[string]any{"type": "string"},
				"site":   map[string]any{"type": "object"},
			}, "action"),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_stack",
			Description: "Inspect Docker Compose stacks or list .env key names (values are redacted for safety).",
			InputSchema: objSchema(map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"list", "get", "preview", "env_keys"}},
				"name":   map[string]any{"type": "string"},
				"stack":  map[string]any{"type": "object"},
			}, "action"),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_service",
			Description: "Inspect native systemd service specs or preview rendered unit files.",
			InputSchema: objSchema(map[string]any{
				"action":  map[string]any{"type": "string", "enum": []string{"list", "get", "preview"}},
				"name":    map[string]any{"type": "string"},
				"service": map[string]any{"type": "object"},
			}, "action"),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_firewall",
			Description: "Inspect declarative firewall rules, DOCKER-USER guard state, or preview nftables/ufw diff.",
			InputSchema: objSchema(map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"get", "preview"}},
				"state":  map[string]any{"type": "object"},
			}, "action"),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_logs",
			Description: "Tail and filter audit, keel, stack, or site logs.",
			InputSchema: objSchema(map[string]any{
				"source": map[string]any{"type": "string", "description": "audit | keel | stack:<name> | site:<name>"},
				"lines":  map[string]any{"type": "integer"},
				"query":  map[string]any{"type": "string"},
				"level":  map[string]any{"type": "string"},
			}),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_revisions",
			Description: "List content-addressed config revision snapshots or view unified diff for a revision ID.",
			InputSchema: objSchema(map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"list", "diff"}},
				"target": map[string]any{"type": "string"},
				"id":     map[string]any{"type": "string"},
				"limit":  map[string]any{"type": "integer"},
			}, "action"),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_drift",
			Description: "Detect manual out-of-band (SSH) edits that drifted from Keel's last recorded SHA-256 manifest.",
			InputSchema: objSchema(nil),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_plan",
			Description: "List or inspect pending/applied/rejected Change Plans.",
			InputSchema: objSchema(map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"list", "get"}},
				"status": map[string]any{"type": "string"},
				"id":     map[string]any{"type": "string"},
			}, "action"),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadOnly,
		},
		{
			Name:        "keel_get_secret_env",
			Description: "Read plaintext .env values for a stack (isolated scope: requires read_sensitive or operator).",
			InputSchema: objSchema(map[string]any{
				"name": map[string]any{"type": "string"},
			}, "name"),
			Annotations: map[string]any{"readOnlyHint": true},
			scope:       model.ScopeReadSensitive,
		},
		{
			Name:        "keel_propose_change",
			Description: "Propose a Change Plan (site, stack, service, firewall, rollback, or file). NEVER mutates the live server — humans review the unified Diff and approve in Keel UI/CLI.",
			InputSchema: objSchema(map[string]any{
				"title":            map[string]any{"type": "string"},
				"rationale":        map[string]any{"type": "string"},
				"resource_type":    map[string]any{"type": "string", "enum": []string{"site", "stack", "service", "firewall", "rollback", "file"}},
				"resource_name":    map[string]any{"type": "string"},
				"action":           map[string]any{"type": "string", "enum": []string{"create", "update", "delete", "rollback"}},
				"payload":          map[string]any{"type": "object"},
				"target_path":      map[string]any{"type": "string"},
				"proposed_content": map[string]any{"type": "string"},
			}, "title", "resource_type", "resource_name", "action"),
			Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": false},
			scope:       model.ScopeProposeOnly,
		},
		{
			Name:        "keel_approve_plan",
			Description: "Approve and apply a validated pending Change Plan (requires explicit operator token; audited).",
			InputSchema: objSchema(map[string]any{
				"id": map[string]any{"type": "string"},
			}, "id"),
			Annotations: map[string]any{"readOnlyHint": false, "destructiveHint": true},
			scope:       model.ScopeOperator,
		},
	}
}

func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer, caller auth.Identity) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp, send := s.Dispatch([]byte(line), caller)
		if !send {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (s *Server) HandleHTTP(w http.ResponseWriter, r *http.Request, caller auth.Identity) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}
	resp, send := s.Dispatch(body, caller)
	if !send {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) Dispatch(raw []byte, caller auth.Identity) (rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}, true
	}
	if req.Method == "notifications/initialized" || len(req.ID) == 0 {
		return rpcResponse{}, false
	}

	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"serverInfo":      map[string]string{"name": "keel", "version": s.version},
				"capabilities":    map[string]any{"tools": map[string]any{}, "prompts": map[string]any{}},
			},
		}, true
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true
	case "tools/list":
		// Hide tools the caller's token cannot invoke (Coolify-inspired hygiene).
		visible := make([]toolDef, 0)
		for _, t := range allTools() {
			if auth.ScopeAllows(caller.Scope, t.scope) {
				visible = append(visible, t)
			}
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": visible}}, true
	case "prompts/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"prompts": []map[string]any{
					{"name": "explain_drift", "description": "Inspect detected SHA-256 config drift and propose whether to adopt or roll back."},
					{"name": "troubleshoot_stack", "description": "Diagnose an unhealthy Compose stack using redacted env keys and recent logs."},
				},
			},
		}, true
	case "prompts/get":
		var p struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &p)
		msg := "Call keel_drift and keel_revisions to compare disk edits against expected hashes, then propose a rollback or adopt recommendation."
		if p.Name == "troubleshoot_stack" {
			msg = "Call keel_stack (action=get and action=env_keys) plus keel_logs (source=stack:<name>) to diagnose issues without reading secret values."
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"messages": []map[string]any{
					{"role": "user", "content": map[string]any{"type": "text", "text": msg}},
				},
			},
		}, true
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}, true
		}
		result, isErr := s.callTool(params.Name, params.Arguments, caller)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{{"type": "text", "text": result}},
				"isError": isErr,
			},
		}, true
	default:
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}}, true
	}
}

func (s *Server) callTool(name string, rawArgs json.RawMessage, caller auth.Identity) (string, bool) {
	var def *toolDef
	for _, t := range allTools() {
		if t.Name == name {
			copyDef := t
			def = &copyDef
			break
		}
	}
	if def == nil {
		return "unknown tool: " + name, true
	}
	if !auth.ScopeAllows(caller.Scope, def.scope) {
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor:   callerActor(caller),
			Source:  "mcp",
			Action:  "mcp.denied",
			Target:  name,
			Status:  "denied",
			Summary: fmt.Sprintf("scope %q denied for tool %q (requires %q)", caller.Scope, name, def.scope),
		})
		return fmt.Sprintf("permission denied: token scope %q does not satisfy required scope %q for %s", caller.Scope, def.scope, name), true
	}

	args := make(map[string]json.RawMessage)
	if len(rawArgs) > 0 {
		_ = json.Unmarshal(rawArgs, &args)
	}
	strArg := func(k string) string {
		var v string
		if r, ok := args[k]; ok {
			_ = json.Unmarshal(r, &v)
		}
		return v
	}
	intArg := func(k string, fb int) int {
		var v int
		if r, ok := args[k]; ok {
			if json.Unmarshal(r, &v) == nil && v > 0 {
				return v
			}
		}
		return fb
	}

	var data any
	var err error
	switch name {
	case "keel_status":
		sites, _ := s.proxy.ListSites()
		stacks, _ := s.runtime.ListStacks()
		drifts, _ := s.store.DetectDrift()
		data = map[string]any{
			"version":          s.version,
			"host":             sysinfo.Collect(),
			"proxy_engine":     s.proxy.DetectEngine(),
			"docker_available": s.runtime.DockerAvailable(),
			"git_enabled":      s.store.IsGitEnabled(),
			"deadman":          s.firewall.Deadman(),
			"counts": map[string]int{
				"sites":         len(sites),
				"stacks":        len(stacks),
				"drift":         len(drifts),
				"pending_plans": s.plans.CountPending(),
			},
		}
	case "keel_health_report":
		metrics := sysinfo.Collect()
		sites, _ := s.proxy.ListSites()
		stacks, _ := s.runtime.ListStacks()
		drifts, _ := s.store.DetectDrift()
		items := sysinfo.BuildAttention(metrics, sites, stacks, drifts, s.plans.CountPending(), s.firewall.Deadman(), s.bindAddr)
		data = map[string]any{"attention": items, "drift_count": len(drifts), "healthy": len(items) == 0}
	case "keel_site":
		switch strArg("action") {
		case "list":
			data, err = s.proxy.ListSites()
		case "get":
			data, err = s.proxy.GetSite(strArg("name"))
		case "preview":
			var site model.Site
			if err = json.Unmarshal(args["site"], &site); err == nil {
				data, err = s.proxy.PreviewSite(site, "update")
			}
		default:
			err = fmt.Errorf("invalid action for keel_site")
		}
	case "keel_stack":
		switch strArg("action") {
		case "list":
			list, lErr := s.runtime.ListStacks()
			err = lErr
			for i := range list {
				list[i].Env = runtime.MaskEnv(list[i].Env)
			}
			data = list
		case "get":
			st, gErr := s.runtime.GetStack(strArg("name"))
			err = gErr
			st.Env = runtime.MaskEnv(st.Env)
			data = st
		case "env_keys":
			data, err = s.runtime.GetStackEnvKeys(strArg("name"))
		case "preview":
			var st model.Stack
			if err = json.Unmarshal(args["stack"], &st); err == nil {
				data, err = s.runtime.PreviewStack(st, "update")
			}
		default:
			err = fmt.Errorf("invalid action for keel_stack")
		}
	case "keel_service":
		switch strArg("action") {
		case "list":
			data, err = s.runtime.ListServices()
		case "get":
			data, err = s.runtime.GetService(strArg("name"))
		case "preview":
			var sp model.ServiceSpec
			if err = json.Unmarshal(args["service"], &sp); err == nil {
				data, err = s.runtime.PreviewService(sp, "update")
			}
		default:
			err = fmt.Errorf("invalid action for keel_service")
		}
	case "keel_firewall":
		switch strArg("action") {
		case "get":
			fw, gErr := s.firewall.GetState()
			err = gErr
			data = map[string]any{"state": fw, "deadman": s.firewall.Deadman()}
		case "preview":
			var fw model.FirewallState
			if err = json.Unmarshal(args["state"], &fw); err == nil {
				data, err = s.firewall.Preview(fw)
			}
		default:
			err = fmt.Errorf("invalid action for keel_firewall")
		}
	case "keel_logs":
		data, err = s.runtime.TailLogs(strArg("source"), intArg("lines", 100), strArg("query"), strArg("level"))
	case "keel_revisions":
		switch strArg("action") {
		case "list":
			data, err = s.store.ListRevisions(strArg("target"), intArg("limit", 30))
		case "diff":
			data, err = s.store.DiffRevision(strArg("id"))
		default:
			err = fmt.Errorf("invalid action for keel_revisions")
		}
	case "keel_drift":
		data, err = s.store.DetectDrift()
	case "keel_plan":
		switch strArg("action") {
		case "list":
			data, err = s.plans.List(strArg("status"))
		case "get":
			data, err = s.plans.Get(strArg("id"))
		default:
			err = fmt.Errorf("invalid action for keel_plan")
		}
	case "keel_get_secret_env":
		st, gErr := s.runtime.GetStack(strArg("name"))
		err = gErr
		if err == nil {
			data = st.Env
		}
	case "keel_propose_change":
		req := plans.CreateRequest{
			Title:           strArg("title"),
			Rationale:       strArg("rationale"),
			Source:          "mcp",
			Author:          callerActor(caller),
			ResourceType:    strArg("resource_type"),
			ResourceName:    strArg("resource_name"),
			Action:          strArg("action"),
			Payload:         args["payload"],
			TargetPath:      strArg("target_path"),
			ProposedContent: strArg("proposed_content"),
		}
		data, err = s.plans.Create(req)
	case "keel_approve_plan":
		data, err = s.plans.Approve(strArg("id"), callerActor(caller), "mcp")
	}

	if err != nil {
		return err.Error(), true
	}
	b, _ := json.MarshalIndent(data, "", "  ")
	return string(b), false
}

func callerActor(id auth.Identity) string {
	if id.Username != "" {
		return id.Username
	}
	if id.TokenName != "" {
		return "token:" + id.TokenName
	}
	return "mcp-client"
}

func objSchema(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	m := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
