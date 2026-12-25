package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/firewall"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
)

func newEdgeMCPServer(t *testing.T) (*Server, *store.Store, *proxy.Manager, *runtime.Manager, *plans.Manager) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pr := proxy.New(st)
	rt := runtime.New(st)
	t.Cleanup(func() { _ = rt.Close() })
	fw := firewall.NewWithOptions(st, true)
	t.Cleanup(fw.Close)
	pm := plans.New(st, pr, rt, fw)
	srv := New(st, pr, rt, fw, pm, "1.3.0-test", "127.0.0.1:8090")
	return srv, st, pr, rt, pm
}

func callEdgeTool(t *testing.T, srv *Server, scope, name string, args map[string]any) (string, bool) {
	t.Helper()
	reqBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, send := srv.DispatchContext(context.Background(), reqBytes, auth.Identity{
		Kind: "token", TokenName: "edge-agent", Scope: scope,
	})
	if !send {
		t.Fatalf("expected response for tool %s", name)
	}
	if resp.Error != nil {
		return resp.Error.Message, true
	}
	raw, _ := json.Marshal(resp.Result)
	var tr struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatalf("decode tool result: %v (%s)", err, string(raw))
	}
	txt := ""
	if len(tr.Content) > 0 {
		txt = tr.Content[0].Text
	}
	return txt, tr.IsError
}

func TestMCPFilesValidateLogsAndScopes(t *testing.T) {
	srv, st, _, _, _ := newEdgeMCPServer(t)

	// Seed normal, multi-line, long-line, binary, and secret files.
	if _, err := st.AtomicWrite("www/notes.txt", "line1 alpha\nline2 beta\n"+strings.Repeat("LONG_BETA_", 25)+"\nline4 end\n", store.WriteMeta{Target: "www/notes.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AtomicWrite("stacks/app/.env", "API_SECRET=beta-should-not-leak\n", store.WriteMeta{Target: "stack:app"}); err != nil {
		t.Fatal(err)
	}
	binAbs, _ := st.SafePath("www/blob.bin")
	if err := os.WriteFile(binAbs, []byte("beta\x00binary"), 0o640); err != nil {
		t.Fatal(err)
	}
	bigAbs, _ := st.SafePath("www/huge.txt")
	if err := os.WriteFile(bigAbs, bytes.Repeat([]byte("beta"), 140*1024), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = st.AppendAudit(model.AuditEvent{Actor: "admin", Action: "site.save", Target: "site:demo", Summary: "demo audit log line"})

	// 1. keel_files: list, read (normal, start>len, end<start, protected/secret blocked, missing), search, diff, invalid action, traversal.
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "list", "path": "www"}); isErr || !strings.Contains(out, "notes.txt") {
		t.Fatalf("keel_files list failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "read", "path": "www/notes.txt", "start_line": 1, "end_line": 2}); isErr || !strings.Contains(out, "line1 alpha") {
		t.Fatalf("keel_files read failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "read", "path": "www/notes.txt", "start_line": 999, "end_line": 1000}); isErr || !strings.Contains(out, `"content":""`) {
		t.Fatalf("keel_files read past EOF failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "read", "path": "www/notes.txt", "start_line": 3, "end_line": 1}); isErr || !strings.Contains(out, "LONG_BETA_") {
		t.Fatalf("keel_files read end<start failed: isErr=%v out=%s", isErr, out)
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "read", "path": "stacks/app/.env"}); !isErr {
		t.Fatal("expected keel_files read on .env secret to be denied")
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "read", "path": "www/missing.txt"}); !isErr {
		t.Fatal("expected keel_files read on missing file to error")
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "search", "path": "", "query": "   "}); !isErr {
		t.Fatal("expected keel_files search empty query error")
	}
	out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "search", "path": "", "query": "beta"})
	if isErr || !strings.Contains(out, "www/notes.txt") || strings.Contains(out, ".env") || strings.Contains(out, "blob.bin") || strings.Contains(out, "huge.txt") {
		t.Fatalf("keel_files search unexpected output: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "diff", "path": "www/notes.txt", "proposed": "line1 alpha\nline2 changed\n"}); isErr || !strings.Contains(out, "-line2 beta") {
		t.Fatalf("keel_files diff failed: isErr=%v out=%s", isErr, out)
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "diff", "path": "auth/admin.json", "proposed": "{}"}); !isErr {
		t.Fatal("expected keel_files diff on protected path to error")
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "list", "path": "../etc"}); !isErr {
		t.Fatal("expected keel_files path traversal to error")
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_files", map[string]any{"action": "bogus", "path": "www"}); !isErr {
		t.Fatal("expected invalid keel_files action error")
	}

	// 2. keel_revisions action=validate: site, stack (payload & raw content), service, firewall, cron (valid & invalid), invalid kind.
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate",
		"kind":   "site",
		"payload": map[string]any{
			"name": "vsite", "domains": []string{"v.example.com"}, "upstream": "http://127.0.0.1:8080", "enabled": true,
		},
	}); isErr || !strings.Contains(out, `"valid":true`) {
		t.Fatalf("keel_revisions validate site failed: isErr=%v out=%s", isErr, out)
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate", "kind": "site", "payload": map[string]any{"unknown_field": 1},
	}); !isErr {
		t.Fatal("expected strict JSON decode error on unknown site field")
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate", "kind": "stack", "content": "services:\n  web:\n    image: nginx:alpine\n",
	}); isErr || !strings.Contains(out, `"valid":true`) {
		t.Fatalf("keel_revisions validate stack content failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate", "kind": "stack", "payload": map[string]any{"name": "stk", "compose_yaml": "services:\n  web:\n    image: nginx:alpine\n"},
	}); isErr || !strings.Contains(out, `"valid":true`) {
		t.Fatalf("keel_revisions validate stack payload failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate", "kind": "service", "payload": map[string]any{"name": "svc", "exec_start": "/usr/bin/app", "user": "www-data"},
	}); isErr || !strings.Contains(out, `"valid":true`) {
		t.Fatalf("keel_revisions validate service failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate", "kind": "firewall", "payload": map[string]any{"enabled": true, "default_inbound": "deny", "rules": []any{}},
	}); isErr || out == "" {
		t.Fatalf("keel_revisions validate firewall failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate", "kind": "cron", "content": "*/5 * * * *",
	}); isErr || !strings.Contains(out, `"valid":true`) {
		t.Fatalf("keel_revisions validate valid cron failed: isErr=%v out=%s", isErr, out)
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{
		"action": "validate", "kind": "cron", "content": "not a cron",
	}); isErr || !strings.Contains(out, `"valid":false`) {
		t.Fatalf("keel_revisions validate invalid cron failed: isErr=%v out=%s", isErr, out)
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_revisions", map[string]any{"action": "validate", "kind": "unknown"}); !isErr {
		t.Fatal("expected invalid kind error")
	}

	// 3. keel_logs / tailLogsCompat & filterLogEntries.
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadOnly, "keel_logs", map[string]any{"source": "audit", "lines": 10}); isErr || !strings.Contains(out, "demo audit log line") {
		t.Fatalf("keel_logs(audit) failed: isErr=%v out=%s", isErr, out)
	}
	if logs, err := srv.tailLogsCompat("audit", "", 10, "demo", "", ""); err != nil || logs == nil {
		t.Fatalf("tailLogsCompat(audit) failed: %v %v", logs, err)
	}
	entries := []runtime.LogEntry{
		{Source: "audit", Level: "info", Message: "started ok"},
		{Source: "caddy", Level: "error", Message: "upstream timeout"},
	}
	if got := filterLogEntries(entries, "", "all"); len(got) != 2 {
		t.Fatalf("filterLogEntries all: %+v", got)
	}
	if got := filterLogEntries(entries, "timeout", "error"); len(got) != 1 || got[0].Source != "caddy" {
		t.Fatalf("filterLogEntries error+query: %+v", got)
	}

	// 4. Scope enforcement across read_only / read_sensitive / propose_only / operator.
	proposeArgs := map[string]any{
		"title": "Add note", "resource_type": "file", "target_path": "www/p.txt", "action": "create", "proposed_content": "hello\n",
	}
	for _, deniedScope := range []string{model.ScopeReadOnly, model.ScopeReadSensitive} {
		if _, isErr := callEdgeTool(t, srv, deniedScope, "keel_propose_change", proposeArgs); !isErr {
			t.Fatalf("expected scope %s denied on keel_propose_change", deniedScope)
		}
	}
	planOut, isErr := callEdgeTool(t, srv, model.ScopeProposeOnly, "keel_propose_change", proposeArgs)
	if isErr {
		t.Fatalf("expected propose_only allowed on keel_propose_change, got %s", planOut)
	}
	var created model.Plan
	if err := json.Unmarshal([]byte(planOut), &created); err != nil || created.ID == "" {
		t.Fatalf("decode created plan: %v (%s)", err, planOut)
	}
	// propose_only and read_only denied on keel_get_secret_env; read_sensitive allowed.
	for _, deniedScope := range []string{model.ScopeReadOnly, model.ScopeProposeOnly} {
		if _, isErr := callEdgeTool(t, srv, deniedScope, "keel_get_secret_env", map[string]any{"name": "app", "reason": "audit"}); !isErr {
			t.Fatalf("expected scope %s denied on keel_get_secret_env", deniedScope)
		}
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeReadSensitive, "keel_get_secret_env", map[string]any{"name": "app", "reason": "debug", "keys": []string{"API_SECRET"}}); isErr || !strings.Contains(out, "beta-should-not-leak") {
		t.Fatalf("expected read_sensitive allowed on keel_get_secret_env, isErr=%v out=%s", isErr, out)
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeProposeOnly, "keel_decide_plan", map[string]any{"action": "approve", "id": created.ID}); !isErr {
		t.Fatal("expected propose_only denied on keel_decide_plan approve")
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeOperator, "keel_decide_plan", map[string]any{"action": "approve", "id": created.ID}); isErr || !strings.Contains(out, `"applied"`) {
		t.Fatalf("expected operator allowed on keel_decide_plan approve, isErr=%v out=%s", isErr, out)
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeProposeOnly, "keel_decide_plan", map[string]any{"action": "rollback", "id": created.ID}); !isErr {
		t.Fatal("expected propose_only denied on keel_decide_plan rollback")
	}
	if out, isErr := callEdgeTool(t, srv, model.ScopeOperator, "keel_decide_plan", map[string]any{"action": "rollback", "id": created.ID}); isErr || !strings.Contains(out, `"rolled_back"`) {
		t.Fatalf("expected operator allowed on keel_decide_plan rollback, isErr=%v out=%s", isErr, out)
	}
	if _, isErr := callEdgeTool(t, srv, model.ScopeOperator, "keel_decide_plan", map[string]any{"action": "invalid", "id": created.ID}); !isErr {
		t.Fatal("expected invalid keel_decide_plan action error")
	}
}

func TestMCPProtocolStdioHTTPAndHelpers(t *testing.T) {
	srv, _, _, _, _ := newEdgeMCPServer(t)
	caller := auth.Identity{Kind: "token", TokenName: "proto", Scope: model.ScopeReadOnly}

	// ServeStdio: blank lines, notification (no response), valid request, oversized line (>4 MiB), canceled ctx.
	var outBuf bytes.Buffer
	oversized := strings.Repeat("a", maxRequestLineBytes+16) + "\n"
	input := "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n" +
		oversized +
		`{"jsonrpc":"2.0","id":2,"method":"prompts/list"}` + "\n"
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &outBuf, caller); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "-32700") {
		t.Fatalf("expected 3 stdio responses (ping, -32700 oversized, prompts/list), got %d:\n%s", len(lines), outBuf.String())
	}

	// readBoundedLine across multi-chunk buffer (>64 KiB) without exceeding limit.
	longLine := strings.Repeat("x", 80*1024) + "\n"
	gotLine, err := readBoundedLine(bufio.NewReaderSize(strings.NewReader(longLine), 1024), 128*1024)
	if err != nil || len(gotLine) != len(longLine) {
		t.Fatalf("readBoundedLine multi-chunk failed: len=%d err=%v", len(gotLine), err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := srv.ServeStdio(canceledCtx, strings.NewReader("{}\n"), &bytes.Buffer{}, caller); err == nil {
		t.Fatal("expected ServeStdio to return context error on canceled ctx")
	}

	// HandleHTTP protocol edge cases: GET 405, bad Content-Type 415, invalid batch 400, empty batch 400, notification batch 202, valid batch 200.
	doHTTP := func(method, ct, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/mcp", strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		srv.HandleHTTP(rec, req, caller)
		return rec
	}
	if rec := doHTTP(http.MethodGet, "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp status = %d, want 405", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "text/plain", "{}"); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain status = %d, want 415", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", "[{bad"); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid batch status = %d, want 400", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", "[]"); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty batch status = %d, want 400", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", `[{"jsonrpc":"2.0","method":"notifications/initialized"}]`); rec.Code != http.StatusAccepted {
		t.Fatalf("notification-only batch status = %d, want 202", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", `[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"unknown/method"}]`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "-32601") {
		t.Fatalf("batch 200 failed: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// All 6 prompts + control char sanitization + truncation + unknown/missing required arg.
	if s := sanitizePromptArg("  a\tb\nc\x7fd  " + strings.Repeat("z", 600)); len(s) != 512 || strings.ContainsAny(s, "\t\n\x7f") {
		t.Fatalf("sanitizePromptArg failed: len=%d", len(s))
	}
	for _, tc := range []struct {
		name string
		args map[string]string
	}{
		{"incident_triage", map[string]string{"symptom": "502 errors", "target": "blog"}},
		{"safe_proxy_setup", map[string]string{"name": "app", "domain": "app.example.com", "upstream": "http://127.0.0.1:3000"}},
		{"firewall_hardening_check", map[string]string{"panel_port": "8090"}},
		{"drift_reconciliation", map[string]string{"path": "sites/blog.json"}},
		{"backup_verification", map[string]string{"archive_id": "arch-1"}},
		{"compose_from_docker_run", map[string]string{"command": "docker run nginx", "name": "web"}},
	} {
		if _, _, err := renderPrompt(tc.name, tc.args); err != nil {
			t.Fatalf("renderPrompt(%s): %v", tc.name, err)
		}
	}
	if _, _, err := renderPrompt("missing_prompt", nil); err == nil {
		t.Fatal("expected unknown prompt error")
	}
	if _, _, err := renderPrompt("incident_triage", map[string]string{}); err == nil {
		t.Fatal("expected missing required prompt arg error")
	}

	// Helper edge cases: encodeCompactLimited, maskEnv, callerActor, resources helpers.
	if got := encodeCompactLimited(make(chan int), 1024); !strings.Contains(got, `"error"`) {
		t.Fatalf("expected error json for unmarshalable input, got %s", got)
	}
	if got := encodeCompactLimited(map[string]string{"big": strings.Repeat("A", 1024)}, 200); !strings.Contains(got, `"truncated":true`) {
		t.Fatalf("expected truncation envelope, got %s", got)
	}
	if maskEnv(nil) != nil || maskEnv(map[string]string{"K": "V"})["K"] != "***" {
		t.Fatal("maskEnv mismatch")
	}
	if callerActor(auth.Identity{Username: "alice"}) != "alice" ||
		callerActor(auth.Identity{TokenName: "bot"}) != "token:bot" ||
		callerActor(auth.Identity{}) != "mcp-client" {
		t.Fatal("callerActor mismatch")
	}
	if toGenericJSON(nil) != nil || toGenericJSON(make(chan int)) != nil {
		t.Fatal("toGenericJSON nil/error mismatch")
	}
	if got := sanitizeDatabaseConnections(nil); len(got.([]any)) != 0 {
		t.Fatal("sanitizeDatabaseConnections(nil) should return empty slice")
	}
	if got := sanitizeACMEOrders(nil); len(got.([]any)) != 0 {
		t.Fatal("sanitizeACMEOrders(nil) should return empty slice")
	}
	if got := summarizeSSHKeys("not-a-slice"); got["count"] != 0 {
		t.Fatalf("summarizeSSHKeys non-slice: %+v", got)
	}
	if got := summarizeSSHKeys([]any{"SHA256:raw", map[string]any{"fingerprint": "SHA256:map"}}); got["count"] != 2 {
		t.Fatalf("summarizeSSHKeys mixed: %+v", got)
	}
	if maskAccessKeyID("") != "" || maskAccessKeyID("abc") != "****" || maskAccessKeyID("AKIA123456") != "AKIA****" {
		t.Fatal("maskAccessKeyID mismatch")
	}
	// matchesEnum non-string and string match/mismatch edges.
	if ok, _ := matchesEnum(json.RawMessage(`123`), []string{"a", "b"}); ok {
		t.Fatal("matchesEnum non-string should return false")
	}
	if ok, _ := matchesEnum(json.RawMessage(`"a"`), []string{"a", "b"}); !ok {
		t.Fatal("matchesEnum valid value should return true")
	}
	// Trigger safe_proxy_setup via JSON-RPC prompts/get.
	pReq := `{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"safe_proxy_setup","arguments":{"name":"s","domain":"s.local","upstream":"http://127.0.0.1:80"}}}`
	if resp, send := srv.DispatchContext(context.Background(), []byte(pReq), caller); !send || resp.Error != nil {
		t.Fatalf("prompts/get failed: send=%v err=%+v", send, resp.Error)
	}
	// SetBindAddr + filepath check.
	srv.SetBindAddr("127.0.0.1:9999")
	_ = filepath.Clean("www")
}
