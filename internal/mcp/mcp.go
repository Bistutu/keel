package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/catalog"
	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/firewall"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

const (
	ProtocolVersion      = "2024-11-05"
	MaxToolResponseBytes = 32 * 1024
	maxRequestLineBytes  = 4 * 1024 * 1024
)

var supportedProtocolVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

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

// Optional v1.0.1 dependency providers keep internal/mcp cleanly decoupled and
// compile-safe across Wave 2B adapters.
type MetricsProvider interface {
	Latest() model.HostMetrics
	HistoryRange(rangeSpec string) []model.MetricPoint
	ListProcesses(limit int, sortBy string) ([]model.ProcessInfo, error)
}

type DockerProvider interface {
	Info(ctx context.Context) (any, error)
	ListContainers(ctx context.Context, all bool) ([]model.DockerContainer, error)
	ListImages(ctx context.Context) ([]model.DockerImage, error)
	ListVolumes(ctx context.Context) ([]model.DockerVolume, error)
	ListNetworks(ctx context.Context) ([]model.DockerNetwork, error)
	Stats(ctx context.Context) (any, error)
	ConvertRun(cmd string) (model.ComposeConvertResult, error)
}

type CertProvider interface {
	ListCerts() []model.CertInfo
	GetCert(id string) (model.CertInfo, error)
}

type AlertProvider interface {
	ListRules() []model.AlertRule
	ListChannels() []model.AlertChannel
	ListEvents(limit int) []model.AlertEvent
}

type CronProvider interface {
	ListSchedules() ([]model.ScheduleTask, error)
	ListRuns(taskID string, limit int) ([]model.ScheduleRun, error)
}

type BackupProvider interface {
	ListPolicies() ([]model.BackupPolicy, error)
	ListArchives() ([]model.BackupArchive, error)
	VerifyArchive(id, passphrase string) (bool, string, error)
	PreviewRestore(id, passphrase string) (model.RestorePreview, error)
}

type DatabaseProvider interface {
	DriverStatus() map[string]bool
	ListConnections() (any, error)
	Ping(ctx context.Context, connID string) (any, error)
	ListDatabases(ctx context.Context, connID string) (any, error)
	ListTables(ctx context.Context, connID, dbName string) (any, error)
	QueryReadOnly(ctx context.Context, connID, dbName, query string, maxRows int) (any, error)
}

type SecurityProvider interface {
	SSHStatus(ctx context.Context) (any, error)
	SSHKeys() (any, error)
	Fail2BanStatus(ctx context.Context) (any, error)
	ListSessions() (any, error)
	ToolboxStatus(ctx context.Context) (any, error)
	ListHosts() (any, error)
}

type ACMEProvider interface {
	ListOrders() (any, error)
	ListRenewalLogs(limit int) (any, error)
}

type AccessStatsProvider interface {
	SiteAccessStats(siteName string) (any, error)
}

type ProbesProvider interface {
	ListStatuses(ctx context.Context) (any, error)
}

type AuditVerifyProvider interface {
	VerifyAuditChain() (any, error)
}

type S3BackupProvider interface {
	S3Status(ctx context.Context) (any, error)
	ListS3Objects(ctx context.Context) (any, error)
}

// Runtime adapter interfaces handle either v1.0.0 or v1.0.1 TailLogs signatures.
type logTailerSince interface {
	TailLogsSince(source, target string, lines int, query, level, since string) ([]runtime.LogEntry, error)
}
type logTailerV1 interface {
	TailLogs(source string, lines int, query, level string) ([]runtime.LogEntry, error)
}
type siteProber interface {
	ProbeSite(ctx context.Context, name string) (model.ProbeResult, error)
}

type Server struct {
	store       *store.Store
	proxy       *proxy.Manager
	runtime     *runtime.Manager
	firewall    *firewall.Manager
	plans       *plans.Manager
	metrics     MetricsProvider
	docker      DockerProvider
	certs       CertProvider
	alerts      AlertProvider
	cron        CronProvider
	backup      BackupProvider
	database    DatabaseProvider
	security    SecurityProvider
	acme        ACMEProvider
	accessStats AccessStatsProvider
	probes      ProbesProvider
	auditVerify AuditVerifyProvider
	s3Backup    S3BackupProvider
	version     string
	bindAddr    string
}

func New(st *store.Store, pr *proxy.Manager, rt *runtime.Manager, fw *firewall.Manager, pm *plans.Manager, version, bindAddr string) *Server {
	if version == "" {
		version = "1.1.2"
	}
	if bindAddr == "" {
		if settings, err := st.LoadSettings(); err == nil && settings.BindAddr != "" {
			bindAddr = settings.BindAddr
		} else {
			bindAddr = "127.0.0.1:8090"
		}
	}
	return &Server{
		store: st, proxy: pr, runtime: rt, firewall: fw, plans: pm,
		version: version, bindAddr: bindAddr,
	}
}

func (s *Server) SetMetrics(p MetricsProvider)         { s.metrics = p }
func (s *Server) SetDocker(p DockerProvider)           { s.docker = p }
func (s *Server) SetCerts(p CertProvider)              { s.certs = p }
func (s *Server) SetAlerts(p AlertProvider)            { s.alerts = p }
func (s *Server) SetCron(p CronProvider)               { s.cron = p }
func (s *Server) SetBackup(p BackupProvider)           { s.backup = p }
func (s *Server) SetDatabase(p DatabaseProvider)       { s.database = p }
func (s *Server) SetSecurity(p SecurityProvider)       { s.security = p }
func (s *Server) SetACME(p ACMEProvider)               { s.acme = p }
func (s *Server) SetAccessStats(p AccessStatsProvider) { s.accessStats = p }
func (s *Server) SetProbes(p ProbesProvider)           { s.probes = p }
func (s *Server) SetAuditVerify(p AuditVerifyProvider) { s.auditVerify = p }
func (s *Server) SetS3Backup(p S3BackupProvider)       { s.s3Backup = p }
func (s *Server) SetBindAddr(addr string)              { s.bindAddr = addr }

func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer, caller auth.Identity) error {
	reader := bufio.NewReaderSize(r, 64*1024)
	var writeMu sync.Mutex
	enc := json.NewEncoder(w)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line, err := readBoundedLine(reader, maxRequestLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			if errors.Is(err, errLineTooLong) {
				writeMu.Lock()
				_ = enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "request exceeds 4 MiB line limit"}})
				writeMu.Unlock()
				continue
			}
			return err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		resp, send := s.DispatchContext(ctx, trimmed, caller)
		if !send {
			continue
		}
		writeMu.Lock()
		encErr := enc.Encode(resp)
		writeMu.Unlock()
		if encErr != nil {
			return encErr
		}
	}
}

var errLineTooLong = errors.New("line too long")

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			// Discard rest of oversized line.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			return nil, errLineTooLong
		}
		buf = append(buf, frag...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return buf, err
		}
	}
}

func (s *Server) HandleHTTP(w http.ResponseWriter, r *http.Request, caller auth.Identity) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, -32600, "method not allowed; use POST /mcp")
		return
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if ct != "" && !strings.HasPrefix(ct, "application/json") {
		writeJSONError(w, http.StatusUnsupportedMediaType, -32600, "Content-Type must be application/json")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestLineBytes))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, -32700, "failed to read request body")
		return
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			writeJSONError(w, http.StatusBadRequest, -32700, "invalid JSON batch")
			return
		}
		if len(batch) == 0 {
			writeJSONError(w, http.StatusBadRequest, -32600, "empty batch request")
			return
		}
		responses := make([]rpcResponse, 0, len(batch))
		for _, item := range batch {
			if resp, send := s.DispatchContext(r.Context(), item, caller); send {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(responses)
		return
	}

	resp, send := s.DispatchContext(r.Context(), trimmed, caller)
	if !send {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeJSONError(w http.ResponseWriter, status, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		Error:   &rpcError{Code: code, Message: msg},
	})
}

func (s *Server) Dispatch(raw []byte, caller auth.Identity) (rpcResponse, bool) {
	return s.DispatchContext(context.Background(), raw, caller)
}

func (s *Server) DispatchContext(ctx context.Context, raw []byte, caller auth.Identity) (rpcResponse, bool) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}, true
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"}}, true
	}
	// Absent ID means notification (no response). Explicit "id": null is invalid except on parse error.
	if len(req.ID) == 0 {
		return rpcResponse{}, false
	}
	if bytes.Equal(bytes.TrimSpace(req.ID), []byte("null")) {
		return rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32600, Message: "request id must not be null"}}, true
	}
	if req.Method == "notifications/initialized" || req.Method == "notifications/cancelled" {
		return rpcResponse{}, false
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		neg := ProtocolVersion
		if supportedProtocolVersions[p.ProtocolVersion] {
			neg = p.ProtocolVersion
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": neg,
				"serverInfo":      map[string]string{"name": "keel", "version": s.version},
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"subscribe": false, "listChanged": false},
					"prompts":   map[string]any{"listChanged": false},
				},
			},
		}, true
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true
	case "tools/list":
		visible := make([]toolDef, 0)
		for _, t := range allTools() {
			if auth.ScopeAllows(caller.Scope, t.scope) {
				visible = append(visible, t)
			}
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": visible}}, true
	case "resources/list":
		return s.handleResourcesList(req, caller), true
	case "resources/templates/list":
		return s.handleResourceTemplatesList(req, caller), true
	case "resources/read":
		return s.handleResourcesRead(ctx, req, caller), true
	case "prompts/list":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"prompts": allPrompts}}, true
	case "prompts/get":
		var p struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if err := decodeStrict(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params: prompt name is required"}}, true
		}
		desc, msg, err := renderPrompt(p.Name, p.Arguments)
		if err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: err.Error()}}, true
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"description": desc,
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
		if err := decodeStrict(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}, true
		}
		result, isErr := s.callTool(ctx, params.Name, params.Arguments, caller)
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

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage, caller auth.Identity) (string, bool) {
	var def *toolDef
	tools := allTools()
	for i := range tools {
		if tools[i].Name == name {
			def = &tools[i]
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
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "invalid tool arguments JSON: " + err.Error(), true
		}
	}
	// Validate argument keys, required fields, types, enums, and nested schemas.
	if err := checkAllowedKeys(args, def.InputSchema); err != nil {
		return err.Error(), true
	}

	strArg := func(k string) (string, error) {
		r, ok := args[k]
		if !ok || len(bytes.TrimSpace(r)) == 0 {
			return "", nil
		}
		var v string
		if err := json.Unmarshal(r, &v); err != nil {
			return "", fmt.Errorf("argument %q must be a string", k)
		}
		return v, nil
	}
	boolArg := func(k string) (bool, error) {
		r, ok := args[k]
		if !ok || len(bytes.TrimSpace(r)) == 0 {
			return false, nil
		}
		var v bool
		if err := json.Unmarshal(r, &v); err != nil {
			return false, fmt.Errorf("argument %q must be a boolean", k)
		}
		return v, nil
	}
	intArg := func(k string, fb, minV, maxV int) (int, error) {
		r, ok := args[k]
		if !ok || len(bytes.TrimSpace(r)) == 0 {
			return fb, nil
		}
		var v int
		if err := json.Unmarshal(r, &v); err != nil {
			return 0, fmt.Errorf("argument %q must be an integer", k)
		}
		if v < minV || v > maxV {
			return 0, fmt.Errorf("argument %q must be between %d and %d", k, minV, maxV)
		}
		return v, nil
	}

	var data any
	var err error

	switch name {
	case "keel_status":
		view, e := strArg("view")
		if e != nil {
			return e.Error(), true
		}
		if view == "" {
			view = "overview"
		}
		switch view {
		case "overview":
			detail, e := strArg("detail")
			if e != nil {
				return e.Error(), true
			}
			data = s.buildOverview(detail == "full")
		case "health":
			metrics := s.latestMetrics()
			sites, _ := s.proxy.ListSites()
			stacks, _ := s.runtime.ListStacks()
			drifts, _ := s.store.DetectDrift()
			items := sysinfo.BuildAttention(metrics, sites, stacks, drifts, s.plans.CountPending(), s.firewall.Deadman(), s.bindAddr)
			data = map[string]any{"attention": items, "drift_count": len(drifts), "healthy": len(items) == 0}
		case "metrics_history":
			rng, e := strArg("range")
			if e != nil {
				return e.Error(), true
			}
			if rng == "" {
				rng = "1h"
			}
			if s.metrics == nil {
				err = errors.New("metrics history sampler is not configured")
			} else {
				data = s.metrics.HistoryRange(rng)
			}
		case "processes":
			limit, e := intArg("limit", 20, 1, 50)
			if e != nil {
				return e.Error(), true
			}
			sortBy, e := strArg("sort")
			if e != nil {
				return e.Error(), true
			}
			if sortBy == "" {
				sortBy = "cpu"
			}
			if s.metrics != nil {
				data, err = s.metrics.ListProcesses(limit, sortBy)
			} else {
				data, err = sysinfo.ListProcesses(limit, sortBy)
			}
		case "ports":
			limit, e := intArg("limit", 50, 1, 50)
			if e != nil {
				return e.Error(), true
			}
			ports := s.latestMetrics().Ports
			if len(ports) > limit {
				ports = ports[:limit]
			}
			data = ports
		default:
			err = fmt.Errorf("invalid view %q for keel_status", view)
		}

	case "keel_logs":
		source, _ := strArg("source")
		target, _ := strArg("target")
		lines, e := intArg("lines", 100, 1, 500)
		if e != nil {
			return e.Error(), true
		}
		query, _ := strArg("query")
		level, _ := strArg("level")
		since, _ := strArg("since")
		data, err = s.tailLogsCompat(source, target, lines, query, level, since)

	case "keel_site":
		action, _ := strArg("action")
		switch action {
		case "list":
			sites, lErr := s.proxy.ListSites()
			err = lErr
			if err == nil {
				summaries := make([]map[string]any, 0, len(sites))
				for _, st := range sites {
					summaries = append(summaries, map[string]any{
						"name": st.Name, "domains": st.Domains, "upstream": st.Upstream,
						"static_root": st.StaticRoot, "auto_https": st.AutoHTTPS,
						"tls_mode": st.TLSMode, "enabled": st.Enabled, "engine": st.ProxyEngine,
					})
				}
				data = summaries
			}
		case "get":
			nm, _ := strArg("name")
			data, err = s.proxy.GetSite(nm)
		case "preview":
			if len(bytes.TrimSpace(args["site"])) == 0 {
				return "argument \"site\" object is required for action=preview", true
			}
			var site model.Site
			if err = decodeStrict(args["site"], &site); err == nil {
				op, _ := strArg("op")
				data, err = s.proxy.PreviewSite(site, defaultStr(op, "update"))
			}
		case "probe":
			nm, _ := strArg("name")
			if p, ok := any(s.proxy).(siteProber); ok {
				data, err = p.ProbeSite(ctx, nm)
			} else {
				err = errors.New("site probe is not available")
			}
		default:
			err = fmt.Errorf("invalid action %q for keel_site", action)
		}

	case "keel_stack":
		action, _ := strArg("action")
		switch action {
		case "list":
			incYAML, _ := boolArg("include_yaml")
			list, lErr := s.runtime.ListStacks()
			err = lErr
			if err == nil {
				out := make([]map[string]any, 0, len(list))
				for _, st := range list {
					row := map[string]any{
						"name": st.Name, "description": st.Description, "status": st.Status,
						"enabled": st.Enabled, "drifted": st.Drifted, "env_keys": sortedEnvKeys(st.Env),
					}
					if incYAML {
						row["compose_yaml"] = st.ComposeYAML
					}
					out = append(out, row)
				}
				data = out
			}
		case "get":
			nm, _ := strArg("name")
			st, gErr := s.runtime.GetStack(nm)
			err = gErr
			if err == nil {
				st.Env = maskEnv(st.Env)
				st.EnvMasked = true
				data = st
			}
		case "env_keys":
			nm, _ := strArg("name")
			data, err = s.runtime.GetStackEnvKeys(nm)
		case "preview":
			if len(bytes.TrimSpace(args["stack"])) == 0 {
				return "argument \"stack\" object is required for action=preview", true
			}
			var st model.Stack
			if err = decodeStrict(args["stack"], &st); err == nil {
				op, _ := strArg("op")
				data, err = s.runtime.PreviewStack(st, defaultStr(op, "update"))
			}
		default:
			err = fmt.Errorf("invalid action %q for keel_stack", action)
		}

	case "keel_docker":
		if s.docker == nil {
			return "docker provider is not configured", true
		}
		action, _ := strArg("action")
		switch action {
		case "info":
			data, err = s.docker.Info(ctx)
		case "containers":
			all, _ := boolArg("all")
			data, err = s.docker.ListContainers(ctx, all)
		case "images":
			data, err = s.docker.ListImages(ctx)
		case "volumes":
			data, err = s.docker.ListVolumes(ctx)
		case "networks":
			data, err = s.docker.ListNetworks(ctx)
		case "stats":
			data, err = s.docker.Stats(ctx)
		case "convert_run":
			cmd, _ := strArg("command")
			if strings.TrimSpace(cmd) == "" {
				return "argument \"command\" is required for action=convert_run", true
			}
			data, err = s.docker.ConvertRun(cmd)
		default:
			err = fmt.Errorf("invalid action %q for keel_docker", action)
		}

	case "keel_service":
		action, _ := strArg("action")
		switch action {
		case "list":
			data, err = s.runtime.ListServices()
		case "get":
			nm, _ := strArg("name")
			data, err = s.runtime.GetService(nm)
		case "preview":
			if len(bytes.TrimSpace(args["service"])) == 0 {
				return "argument \"service\" object is required for action=preview", true
			}
			var sp model.ServiceSpec
			if err = decodeStrict(args["service"], &sp); err == nil {
				op, _ := strArg("op")
				data, err = s.runtime.PreviewService(sp, defaultStr(op, "update"))
			}
		default:
			err = fmt.Errorf("invalid action %q for keel_service", action)
		}

	case "keel_catalog":
		action, _ := strArg("action")
		switch action {
		case "list":
			cat, _ := strArg("category")
			q, _ := strArg("query")
			items := catalog.List(cat, q)
			compact := make([]map[string]any, 0, len(items))
			for _, it := range items {
				compact = append(compact, map[string]any{
					"id": it.ID, "name": it.Name, "category": it.Category,
					"summary": it.Summary, "image": it.Image, "arch": it.Arch,
				})
			}
			data = map[string]any{"categories": catalog.Categories(), "templates": compact}
		case "get":
			id, _ := strArg("id")
			tpl, ok := catalog.Get(id)
			if !ok {
				err = fmt.Errorf("catalog template %q not found", id)
			} else {
				data = tpl
			}
		case "render":
			id, _ := strArg("id")
			vals := map[string]string{}
			if len(bytes.TrimSpace(args["values"])) > 0 {
				if err = json.Unmarshal(args["values"], &vals); err != nil {
					return "argument \"values\" must be a string map", true
				}
			}
			rendered, rErr := catalog.Render(id, vals)
			err = rErr
			if err == nil {
				// Never leak generated secret defaults in preview output.
				rendered.Env = maskEnv(rendered.Env)
				data = rendered
			}
		default:
			err = fmt.Errorf("invalid action %q for keel_catalog", action)
		}

	case "keel_certs":
		action, _ := strArg("action")
		switch action {
		case "list":
			if s.certs != nil {
				data = s.certs.ListCerts()
			} else {
				data = tlsinfo.DiscoverLocalCerts(tlsinfo.DefaultLocalCertDirs())
			}
		case "get":
			id, _ := strArg("id")
			if s.certs == nil {
				err = errors.New("certificate manager is not configured")
			} else {
				data, err = s.certs.GetCert(id)
			}
		case "check":
			host, _ := strArg("host")
			port, e := intArg("port", 443, 1, 65535)
			if e != nil {
				return e.Error(), true
			}
			if strings.TrimSpace(host) == "" {
				return "argument \"host\" is required for action=check", true
			}
			if _, err = netguard.CheckHost(ctx, host, true); err != nil {
				return "blocked certificate check target: " + err.Error(), true
			}
			data, err = tlsinfo.InspectRemote(ctx, host, port, 5*time.Second)
		default:
			err = fmt.Errorf("invalid action %q for keel_certs", action)
		}

	case "keel_firewall":
		action, _ := strArg("action")
		switch action {
		case "get":
			fw, gErr := s.firewall.GetState()
			err = gErr
			if err == nil {
				data = map[string]any{"state": fw, "deadman": s.firewall.Deadman()}
			}
		case "preview":
			if len(bytes.TrimSpace(args["state"])) == 0 {
				return "argument \"state\" object is required for action=preview", true
			}
			var fw model.FirewallState
			if err = decodeStrict(args["state"], &fw); err == nil {
				data, err = s.firewall.Preview(fw)
			}
		default:
			err = fmt.Errorf("invalid action %q for keel_firewall", action)
		}

	case "keel_files":
		data, err = s.handleFilesTool(args, strArg, intArg)

	case "keel_cron":
		action, _ := strArg("action")
		switch action {
		case "list":
			if s.cron == nil {
				err = errors.New("cron provider is not configured")
			} else {
				data, err = s.cron.ListSchedules()
			}
		case "runs":
			id, _ := strArg("id")
			limit, e := intArg("limit", 20, 1, 50)
			if e != nil {
				return e.Error(), true
			}
			if s.cron == nil {
				err = errors.New("cron provider is not configured")
			} else {
				data, err = s.cron.ListRuns(id, limit)
			}
		case "output":
			id, _ := strArg("id")
			runID, _ := strArg("run_id")
			if s.cron == nil {
				err = errors.New("cron provider is not configured")
			} else {
				runs, rErr := s.cron.ListRuns(id, 50)
				err = rErr
				if err == nil {
					found := false
					for _, run := range runs {
						if runID == "" || run.ID == runID {
							data = run
							found = true
							break
						}
					}
					if !found {
						err = store.ErrNotFound
					}
				}
			}
		case "explain":
			expr, _ := strArg("cron_expr")
			if err = backup.ValidateCron(expr); err == nil {
				next := nextCronTimes(expr, time.Now().UTC(), 5)
				data = map[string]any{"cron_expr": expr, "valid": true, "next_runs_utc": next}
			}
		default:
			err = fmt.Errorf("invalid action %q for keel_cron", action)
		}

	case "keel_alerts":
		if s.alerts == nil {
			return "alerts engine is not configured", true
		}
		action, _ := strArg("action")
		switch action {
		case "rules":
			data = s.alerts.ListRules()
		case "channels":
			data = maskAlertChannels(s.alerts.ListChannels())
		case "history":
			limit, e := intArg("limit", 50, 1, 100)
			if e != nil {
				return e.Error(), true
			}
			data = s.alerts.ListEvents(limit)
		default:
			err = fmt.Errorf("invalid action %q for keel_alerts", action)
		}

	case "keel_backup":
		if s.backup == nil {
			return "backup provider is not configured", true
		}
		action, _ := strArg("action")
		switch action {
		case "policies":
			data, err = s.backup.ListPolicies()
		case "list":
			data, err = s.backup.ListArchives()
		case "verify":
			id, _ := strArg("id")
			pass, _ := s.store.GetSecret("backup_passphrase")
			ok, msg, vErr := s.backup.VerifyArchive(id, pass)
			err = vErr
			if err == nil {
				data = map[string]any{"id": id, "ok": ok, "message": msg}
			}
		case "restore_preview":
			id, _ := strArg("id")
			pass, _ := s.store.GetSecret("backup_passphrase")
			data, err = s.backup.PreviewRestore(id, pass)
		default:
			err = fmt.Errorf("invalid action %q for keel_backup", action)
		}

	case "keel_revisions":
		action, _ := strArg("action")
		switch action {
		case "list":
			tgt, _ := strArg("target")
			limit, e := intArg("limit", 20, 1, 100)
			if e != nil {
				return e.Error(), true
			}
			data, err = s.store.ListRevisions(tgt, limit)
		case "diff":
			id, _ := strArg("id")
			data, err = s.store.DiffRevision(id)
		case "drift":
			pathFilter, _ := strArg("target")
			drifts, dErr := s.store.DetectDrift()
			err = dErr
			if err == nil && pathFilter != "" {
				filtered := make([]model.DriftItem, 0)
				for _, d := range drifts {
					if strings.Contains(d.Path, pathFilter) || strings.Contains(d.Target, pathFilter) {
						filtered = append(filtered, d)
					}
				}
				drifts = filtered
			}
			if err == nil {
				data = drifts
			}
		case "validate":
			data, err = s.handleValidateTool(args, strArg)
		default:
			err = fmt.Errorf("invalid action %q for keel_revisions", action)
		}

	case "keel_plan":
		action, _ := strArg("action")
		switch action {
		case "list":
			status, _ := strArg("status")
			limit, e := intArg("limit", 20, 1, 50)
			if e != nil {
				return e.Error(), true
			}
			data, err = s.plans.ListSummaries(status, limit)
		case "get":
			id, _ := strArg("id")
			data, err = s.plans.Get(id)
		case "diff":
			id, _ := strArg("id")
			var p model.Plan
			p, err = s.plans.Get(id)
			if err == nil {
				return truncateText(p.Diff, MaxToolResponseBytes), false
			}
		default:
			err = fmt.Errorf("invalid action %q for keel_plan", action)
		}

	case "keel_database":
		if s.database == nil {
			return "database provider is not configured", true
		}
		action, _ := strArg("action")
		switch action {
		case "drivers":
			data = s.database.DriverStatus()
		case "connections":
			data, err = s.database.ListConnections()
		case "ping":
			connID, _ := strArg("conn_id")
			if strings.TrimSpace(connID) == "" {
				return "argument \"conn_id\" is required for action=ping", true
			}
			data, err = s.database.Ping(ctx, connID)
		case "databases":
			connID, _ := strArg("conn_id")
			if strings.TrimSpace(connID) == "" {
				return "argument \"conn_id\" is required for action=databases", true
			}
			data, err = s.database.ListDatabases(ctx, connID)
		case "tables":
			connID, _ := strArg("conn_id")
			dbName, _ := strArg("db")
			if strings.TrimSpace(connID) == "" {
				return "argument \"conn_id\" is required for action=tables", true
			}
			data, err = s.database.ListTables(ctx, connID, dbName)
		case "query_readonly":
			connID, _ := strArg("conn_id")
			dbName, _ := strArg("db")
			query, _ := strArg("query")
			maxRows, e := intArg("max_rows", 100, 1, 500)
			if e != nil {
				return e.Error(), true
			}
			if strings.TrimSpace(connID) == "" || strings.TrimSpace(query) == "" {
				return "arguments \"conn_id\" and \"query\" are required for action=query_readonly", true
			}
			data, err = s.database.QueryReadOnly(ctx, connID, dbName, query, maxRows)
		default:
			err = fmt.Errorf("invalid action %q for keel_database", action)
		}

	case "keel_security":
		if s.security == nil {
			return "security provider is not configured", true
		}
		action, _ := strArg("action")
		switch action {
		case "ssh":
			data, err = s.security.SSHStatus(ctx)
		case "ssh_keys":
			data, err = s.security.SSHKeys()
		case "fail2ban":
			data, err = s.security.Fail2BanStatus(ctx)
		case "sessions":
			data, err = s.security.ListSessions()
		case "toolbox":
			data, err = s.security.ToolboxStatus(ctx)
		case "hosts":
			data, err = s.security.ListHosts()
		default:
			err = fmt.Errorf("invalid action %q for keel_security", action)
		}

	case "keel_get_secret_env":
		nm, _ := strArg("name")
		reason, _ := strArg("reason")
		var filterKeys []string
		if len(bytes.TrimSpace(args["keys"])) > 0 {
			if err = json.Unmarshal(args["keys"], &filterKeys); err != nil {
				return "argument \"keys\" must be an array of strings", true
			}
		}
		envVals, gErr := s.runtime.GetStackEnvValues(nm)
		err = gErr
		if err == nil {
			out := envVals
			if len(filterKeys) > 0 {
				subset := make(map[string]string, len(filterKeys))
				for _, k := range filterKeys {
					if v, ok := envVals[k]; ok {
						subset[k] = v
					}
				}
				out = subset
			}
			// CRITICAL P0 FIX: EVERY read_sensitive secret access MUST be audit-logged (NEVER log values!).
			keysRead := sortedEnvKeys(out)
			_ = s.store.AppendAudit(model.AuditEvent{
				Actor:   callerActor(caller),
				Source:  "mcp",
				Action:  "secret.read",
				Target:  "stack:" + nm,
				Status:  "ok",
				Summary: fmt.Sprintf("read %d secret env key(s) from stack %s", len(keysRead), nm),
				Metadata: map[string]string{
					"keys":   strings.Join(keysRead, ","),
					"reason": reason,
				},
			})
			data = out
		}

	case "keel_propose_change":
		title, _ := strArg("title")
		rationale, _ := strArg("rationale")
		rt, _ := strArg("resource_type")
		rn, _ := strArg("resource_name")
		act, _ := strArg("action")
		tp, _ := strArg("target_path")
		pc, _ := strArg("proposed_content")
		ttl, e := intArg("ttl_seconds", 86400, 60, 604800)
		if e != nil {
			return e.Error(), true
		}
		var steps []plans.StepRequest
		if len(bytes.TrimSpace(args["steps"])) > 0 {
			if err = json.Unmarshal(args["steps"], &steps); err != nil {
				return "invalid steps array: " + err.Error(), true
			}
		}
		data, err = s.plans.Create(plans.CreateRequest{
			Title:           title,
			Rationale:       rationale,
			Source:          "mcp",
			Author:          callerActor(caller),
			ResourceType:    rt,
			ResourceName:    rn,
			Action:          act,
			Payload:         args["payload"],
			TargetPath:      tp,
			ProposedContent: pc,
			Steps:           steps,
			TTLSeconds:      ttl,
		})

	case "keel_decide_plan":
		action, _ := strArg("action")
		id, _ := strArg("id")
		reason, _ := strArg("reason")
		confirmHigh, e := boolArg("confirm_high_risk")
		if e != nil {
			return e.Error(), true
		}
		switch action {
		case "approve":
			data, err = s.plans.ApproveWithOptions(id, callerActor(caller), "mcp", plans.ApproveOptions{ConfirmHighRisk: confirmHigh})
		case "reject":
			data, err = s.plans.Reject(id, callerActor(caller), "mcp", reason)
		case "rollback":
			data, err = s.plans.Rollback(id, callerActor(caller), "mcp", confirmHigh)
		default:
			err = fmt.Errorf("invalid action %q for keel_decide_plan (expected approve|reject|rollback)", action)
		}
	}

	if err != nil {
		return err.Error(), true
	}
	return encodeCompactLimited(data, MaxToolResponseBytes), false
}

func (s *Server) buildOverview(full bool) map[string]any {
	sites, _ := s.proxy.ListSites()
	stacks, _ := s.runtime.ListStacks()
	drifts, _ := s.store.DetectDrift()
	m := s.latestMetrics()
	host := any(map[string]any{
		"hostname":       m.Hostname,
		"os":             m.OS,
		"arch":           m.Arch,
		"uptime_seconds": m.UptimeSeconds,
		"cpu_percent":    m.CPUPercent,
		"load1":          m.Load1,
		"mem_percent":    m.MemPercent,
		"disk_percent":   m.DiskPercent,
		"inode_percent":  m.DiskInodePercent,
	})
	if full {
		host = m
	}
	return map[string]any{
		"version":          s.version,
		"host":             host,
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
}

func (s *Server) handleFilesTool(args map[string]json.RawMessage, strArg func(string) (string, error), intArg func(string, int, int, int) (int, error)) (any, error) {
	action, _ := strArg("action")
	rel, _ := strArg("path")
	norm, err := store.CanonicalRel(rel)
	if err != nil {
		return nil, err
	}
	if _, err := s.store.SafePath(norm); err != nil {
		return nil, err
	}
	switch action {
	case "list":
		return s.store.ListFiles(norm)
	case "read":
		if norm == "" || store.IsSecretRel(norm) || store.IsProtectedRel(norm) {
			return nil, fmt.Errorf("%w: %q cannot be read via keel_files", store.ErrProtected, norm)
		}
		raw, err := s.store.ReadFile(norm)
		if err != nil {
			return nil, err
		}
		start, e := intArg("start_line", 1, 1, 100000)
		if e != nil {
			return nil, e
		}
		end, e := intArg("end_line", 200, 1, 100000)
		if e != nil {
			return nil, e
		}
		lines := strings.Split(raw, "\n")
		if start > len(lines) {
			return map[string]any{"path": norm, "total_lines": len(lines), "content": ""}, nil
		}
		if end > len(lines) {
			end = len(lines)
		}
		if end < start {
			end = start
		}
		slice := strings.Join(lines[start-1:end], "\n")
		return map[string]any{
			"path":        norm,
			"sha256":      diff.SHA256Hex(raw),
			"start_line":  start,
			"end_line":    end,
			"total_lines": len(lines),
			"content":     truncateText(slice, MaxToolResponseBytes-1024),
		}, nil
	case "search":
		q, _ := strArg("query")
		qLower := strings.ToLower(strings.TrimSpace(q))
		if qLower == "" {
			return nil, errors.New("argument \"query\" is required for action=search")
		}
		root := s.store.DataDir()
		base, err := s.store.SafePath(norm)
		if err != nil {
			return nil, err
		}
		hits := make([]model.FileSearchHit, 0, 50)
		_ = filepath.WalkDir(base, func(p string, d os.DirEntry, wErr error) error {
			if len(hits) >= 50 {
				return filepath.SkipAll
			}
			if wErr != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			relPath, rErr := filepath.Rel(root, p)
			if rErr != nil {
				return nil
			}
			relSlash := filepath.ToSlash(relPath)
			if relSlash == "." {
				return nil
			}
			if d.IsDir() {
				if d.Name() == ".git" || store.IsSecretRel(relSlash) || store.IsProtectedRel(relSlash) {
					return filepath.SkipDir
				}
				return nil
			}
			if store.IsSecretRel(relSlash) || store.IsProtectedRel(relSlash) {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil || info.Size() > 512*1024 {
				return nil
			}
			raw, readErr := os.ReadFile(p)
			if readErr != nil || bytes.IndexByte(raw, 0) >= 0 {
				return nil
			}
			for idx, line := range strings.Split(string(raw), "\n") {
				if strings.Contains(strings.ToLower(line), qLower) {
					snippet := line
					if len(snippet) > 160 {
						snippet = snippet[:160]
					}
					hits = append(hits, model.FileSearchHit{Path: relSlash, Line: idx + 1, Snippet: snippet})
					if len(hits) >= 50 {
						break
					}
				}
			}
			return nil
		})
		return hits, nil
	case "diff":
		if norm == "" || !store.IsEditableRel(norm) {
			return nil, fmt.Errorf("%w: %q cannot be diffed via keel_files", store.ErrProtected, norm)
		}
		proposed, _ := strArg("proposed")
		before, _ := s.store.ReadFile(norm)
		d, truncated := diff.UnifiedLimited(norm, before, proposed, 3, MaxToolResponseBytes-512)
		return map[string]any{"path": norm, "diff": d, "truncated": truncated}, nil
	default:
		return nil, fmt.Errorf("invalid action %q for keel_files", action)
	}
}

func (s *Server) handleValidateTool(args map[string]json.RawMessage, strArg func(string) (string, error)) (any, error) {
	kind, _ := strArg("kind")
	content, _ := strArg("content")
	switch kind {
	case "site":
		var site model.Site
		if err := decodeStrict(args["payload"], &site); err != nil {
			return nil, err
		}
		return s.proxy.PreviewSite(site, "update")
	case "stack":
		var st model.Stack
		if len(bytes.TrimSpace(args["payload"])) > 0 {
			if err := decodeStrict(args["payload"], &st); err != nil {
				return nil, err
			}
		} else {
			st = model.Stack{Name: "preview", ComposeYAML: content}
		}
		return s.runtime.PreviewStack(st, "update")
	case "service":
		var sp model.ServiceSpec
		if err := decodeStrict(args["payload"], &sp); err != nil {
			return nil, err
		}
		return s.runtime.PreviewService(sp, "update")
	case "firewall":
		var fw model.FirewallState
		if err := decodeStrict(args["payload"], &fw); err != nil {
			return nil, err
		}
		return s.firewall.Preview(fw)
	case "cron":
		err := backup.ValidateCron(content)
		return map[string]any{"kind": "cron", "valid": err == nil, "error": errString(err)}, nil
	default:
		return nil, fmt.Errorf("invalid kind %q for validate", kind)
	}
}

func (s *Server) tailLogsCompat(source, target string, lines int, query, level, since string) (any, error) {
	if ts, ok := any(s.runtime).(logTailerSince); ok {
		return ts.TailLogsSince(source, target, lines, query, level, since)
	}
	if t1, ok := any(s.runtime).(logTailerV1); ok {
		if source == "" && target != "" {
			source = target
		}
		return t1.TailLogs(source, lines, query, level)
	}
	return nil, errors.New("log tailer unavailable")
}

func filterLogEntries(entries []runtime.LogEntry, query, level string) []runtime.LogEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	lvl := strings.ToLower(strings.TrimSpace(level))
	if q == "" && (lvl == "" || lvl == "all") {
		return entries
	}
	out := make([]runtime.LogEntry, 0, len(entries))
	for _, e := range entries {
		if lvl != "" && lvl != "all" && strings.ToLower(e.Level) != lvl {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Message), q) && !strings.Contains(strings.ToLower(e.Source), q) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func nextCronTimes(expr string, from time.Time, count int) []string {
	t := from.Truncate(time.Minute).Add(time.Minute)
	out := make([]string, 0, count)
	for i := 0; i < 60*24*366 && len(out) < count; i++ {
		if backup.CronMatches(expr, t) {
			out = append(out, t.Format(time.RFC3339))
		}
		t = t.Add(time.Minute)
	}
	return out
}

func maskEnv(env map[string]string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for k := range env {
		out[k] = "***"
	}
	return out
}

func maskAlertChannels(ch []model.AlertChannel) []model.AlertChannel {
	out := make([]model.AlertChannel, len(ch))
	for i, c := range ch {
		out[i] = c
		if out[i].URL != "" {
			out[i].URL = "<redacted>"
		}
	}
	return out
}

func sortedEnvKeys(env map[string]string) []string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func encodeCompactLimited(data any, maxBytes int) string {
	b, err := json.Marshal(data)
	if err != nil {
		errB, _ := json.Marshal(map[string]any{"error": err.Error()})
		return string(errB)
	}
	if len(b) <= maxBytes {
		return string(b)
	}
	previewLen := maxBytes - 256
	if previewLen < 64 {
		previewLen = 64
	}
	if previewLen > len(b) {
		previewLen = len(b)
	}
	env, _ := json.Marshal(map[string]any{
		"truncated": true,
		"max_bytes": maxBytes,
		"hint":      "response exceeded 32 KiB cap; narrow with query, path, limit, or start_line/end_line",
		"preview":   string(b[:previewLen]),
	})
	return string(env)
}

func truncateText(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes-64] + "\n...[truncated at 32 KiB; narrow query or line range]"
}

const maxSchemaValidationDepth = 8

func checkAllowedKeys(args map[string]json.RawMessage, schema map[string]any) error {
	return validateObjectSchema("", args, schema, 0)
}

func validateObjectSchema(path string, obj map[string]json.RawMessage, schema map[string]any, depth int) error {
	if schema == nil {
		return nil
	}
	if depth > maxSchemaValidationDepth {
		if path == "" {
			return fmt.Errorf("arguments exceed maximum nesting depth %d", maxSchemaValidationDepth)
		}
		return fmt.Errorf("argument %q exceeds maximum nesting depth %d", path, maxSchemaValidationDepth)
	}
	props, hasProps := schema["properties"].(map[string]any)
	ap, hasAP := schema["additionalProperties"].(bool)
	rejectUnknown := (hasProps && (!hasAP || !ap)) || (hasAP && !ap)
	if rejectUnknown {
		for k := range obj {
			if !hasProps {
				return fmt.Errorf("unknown argument %q", joinPath(path, k))
			}
			if _, allowed := props[k]; !allowed {
				return fmt.Errorf("unknown argument %q", joinPath(path, k))
			}
		}
	}
	for _, rk := range requiredKeys(schema["required"]) {
		raw, present := obj[rk]
		trimmed := bytes.TrimSpace(raw)
		if !present || len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			return fmt.Errorf("missing required argument %q", joinPath(path, rk))
		}
	}
	if hasProps {
		for k, raw := range obj {
			propSchema, ok := props[k].(map[string]any)
			if !ok {
				continue
			}
			if err := validateSchemaValue(joinPath(path, k), raw, propSchema, depth); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateSchemaValue(path string, raw json.RawMessage, schema map[string]any, depth int) error {
	if schema == nil {
		return nil
	}
	if depth > maxSchemaValidationDepth {
		return fmt.Errorf("argument %q exceeds maximum nesting depth %d", path, maxSchemaValidationDepth)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return fmt.Errorf("argument %q must be valid JSON", path)
	}
	schemaType, _ := schema["type"].(string)
	if schemaType != "" {
		if err := validateJSONType(path, trimmed, schemaType, schema, depth); err != nil {
			return err
		}
	} else if trimmed[0] == '{' {
		_, hasProps := schema["properties"]
		_, hasReq := schema["required"]
		_, hasAP := schema["additionalProperties"]
		if hasProps || hasReq || hasAP {
			var nested map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &nested); err != nil {
				return fmt.Errorf("argument %q must be an object", path)
			}
			if err := validateObjectSchema(path, nested, schema, depth+1); err != nil {
				return err
			}
		}
	}
	if enumRaw, hasEnum := schema["enum"]; hasEnum {
		if ok, checked := matchesEnum(trimmed, enumRaw); checked && !ok {
			if ss, isStrSlice := enumRaw.([]string); isStrSlice {
				return fmt.Errorf("argument %q must be one of [%s]", path, strings.Join(ss, ", "))
			}
			return fmt.Errorf("argument %q must match one of the allowed enum values", path)
		}
	}
	return nil
}

func validateJSONType(path string, trimmed []byte, schemaType string, schema map[string]any, depth int) error {
	switch schemaType {
	case "string":
		var s string
		if trimmed[0] != '"' || json.Unmarshal(trimmed, &s) != nil {
			return fmt.Errorf("argument %q must be a string", path)
		}
	case "boolean":
		if !bytes.Equal(trimmed, []byte("true")) && !bytes.Equal(trimmed, []byte("false")) {
			return fmt.Errorf("argument %q must be a boolean", path)
		}
	case "integer":
		if trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9') {
			return fmt.Errorf("argument %q must be an integer", path)
		}
		var v int64
		if err := json.Unmarshal(trimmed, &v); err != nil {
			return fmt.Errorf("argument %q must be an integer", path)
		}
	case "number":
		if trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9') {
			return fmt.Errorf("argument %q must be a number", path)
		}
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return fmt.Errorf("argument %q must be a number", path)
		}
		f, err := strconv.ParseFloat(n.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("argument %q must be a finite number", path)
		}
	case "array":
		if trimmed[0] != '[' {
			return fmt.Errorf("argument %q must be an array", path)
		}
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return fmt.Errorf("argument %q must be an array", path)
		}
		if itemSchema, ok := schema["items"].(map[string]any); ok {
			for i, item := range items {
				if err := validateSchemaValue(fmt.Sprintf("%s[%d]", path, i), item, itemSchema, depth+1); err != nil {
					return err
				}
			}
		}
	case "object":
		if trimmed[0] != '{' {
			return fmt.Errorf("argument %q must be an object", path)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return fmt.Errorf("argument %q must be an object", path)
		}
		return validateObjectSchema(path, obj, schema, depth+1)
	}
	return nil
}

func matchesEnum(raw json.RawMessage, enumRaw any) (bool, bool) {
	switch vals := enumRaw.(type) {
	case []string:
		var s string
		if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
			return false, true
		}
		for _, v := range vals {
			if s == v {
				return true, true
			}
		}
		return false, true
	case []any:
		var got any
		if err := json.Unmarshal(raw, &got); err != nil {
			return false, true
		}
		for _, candidate := range vals {
			cb, err := json.Marshal(candidate)
			if err != nil {
				continue
			}
			var want any
			if err := json.Unmarshal(cb, &want); err != nil {
				continue
			}
			if reflect.DeepEqual(got, want) {
				return true, true
			}
		}
		return false, true
	default:
		return true, false
	}
}

func requiredKeys(raw any) []string {
	switch r := raw.(type) {
	case []string:
		return r
	case []any:
		out := make([]string, 0, len(r))
		for _, item := range r {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func joinPath(prefix, key string) string {
	if prefix == "" {
		return key
	}
	return prefix + "." + key
}

func decodeStrict(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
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

func defaultStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Suppress unused import error when os is only used by filepath walk closures.
var _ = os.ErrNotExist
