package mcp

import (
	"bytes"
	"context"
	"encoding/json"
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

func setupTestMCP(t *testing.T) (*Server, *store.Store, *proxy.Manager, *runtime.Manager) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.NewWithOptions(st, true)
	t.Cleanup(fw.Close)
	pm := plans.New(st, pr, rt, fw)
	srv := New(st, pr, rt, fw, pm, "1.0.1-test", "127.0.0.1:8090")
	return srv, st, pr, rt
}

func TestMCPToolCountsAndScopeIsolation(t *testing.T) {
	srv, st, pr, rt := setupTestMCP(t)

	if len(allTools()) != 20 {
		t.Fatalf("expected exactly 20 grouped tools, got %d", len(allTools()))
	}
	countForScope := func(scope string) int {
		r, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":99,"method":"tools/list"}`), auth.Identity{Scope: scope})
		res := r.Result.(map[string]any)
		return len(res["tools"].([]toolDef))
	}
	if c := countForScope(model.ScopeReadOnly); c != 17 {
		t.Fatalf("read_only tools count: got %d, want 17", c)
	}
	if c := countForScope(model.ScopeReadSensitive); c != 18 {
		t.Fatalf("read_sensitive tools count: got %d, want 18", c)
	}
	if c := countForScope(model.ScopeProposeOnly); c != 18 {
		t.Fatalf("propose_only tools count: got %d, want 18", c)
	}
	if c := countForScope(model.ScopeOperator); c != 20 {
		t.Fatalf("operator tools count: got %d, want 20", c)
	}
	_, _, err := rt.SaveStack(model.Stack{
		Name:        "api",
		ComposeYAML: "services:\n  api:\n    image: alpine\n",
		Env:         map[string]string{"JWT_SECRET": "top-secret-xyz"},
		Enabled:     true,
	}, "admin", "test")
	if err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keel_stack","arguments":{"action":"get","name":"api"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"keel_get_secret_env","arguments":{"name":"api"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keel_propose_change","arguments":{"title":"Add blog","resource_type":"site","resource_name":"blog","action":"create","payload":{"name":"blog","domains":["blog.example.com"],"upstream":"http://127.0.0.1:3000","auto_https":true,"enabled":true}}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"keel_decide_plan","arguments":{"action":"approve","id":"fake"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"keel://overview"}}`,
		`{"jsonrpc":"2.0","id":9,"method":"prompts/get","params":{"name":"nonexistent_prompt"}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	caller := auth.Identity{Kind: "token", TokenName: "agent", Scope: model.ScopeProposeOnly}
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out, caller); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 9 {
		t.Fatalf("expected 9 responses (no response for notification), got %d:\n%s", len(lines), out.String())
	}

	// Negotiated protocol version.
	if !strings.Contains(lines[0], `"protocolVersion":"2025-03-26"`) {
		t.Fatalf("expected negotiated protocolVersion 2025-03-26: %s", lines[0])
	}
	// Hidden privileged tools from propose_only tools/list.
	if strings.Contains(lines[1], "keel_decide_plan") || strings.Contains(lines[1], "keel_get_secret_env") {
		t.Fatalf("propose_only tools/list leaked privileged tools: %s", lines[1])
	}
	// Masked env on keel_stack get.
	if strings.Contains(lines[2], "top-secret-xyz") {
		t.Fatalf("keel_stack leaked plaintext secret: %s", lines[2])
	}
	// Denied secret read.
	if !strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("expected keel_get_secret_env denied for propose_only: %s", lines[3])
	}
	// Propose change creates pending plan without mutating sites.
	if sites, _ := pr.ListSites(); len(sites) != 0 {
		t.Fatalf("propose_change must NOT mutate live sites: %+v", sites)
	}
	// Denied decide_plan.
	if !strings.Contains(lines[5], `"isError":true`) {
		t.Fatalf("expected keel_decide_plan denied for propose_only: %s", lines[5])
	}
	// Resources list & read.
	if !strings.Contains(lines[6], "keel://overview") || !strings.Contains(lines[6], "keel://certs") {
		t.Fatalf("missing static resources: %s", lines[6])
	}
	if !strings.Contains(lines[7], `"uri":"keel://overview"`) {
		t.Fatalf("unexpected overview resource read: %s", lines[7])
	}
	// Unknown prompt returns -32602.
	if !strings.Contains(lines[8], `-32602`) {
		t.Fatalf("expected -32602 for unknown prompt: %s", lines[8])
	}

	// Verify read_sensitive audits secret.read WITHOUT secret value.
	secResp, send := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"keel_get_secret_env","arguments":{"name":"api","reason":"debug"}}}`), auth.Identity{Kind: "token", TokenName: "vault-reader", Scope: model.ScopeReadSensitive})
	if !send || secResp.Error != nil {
		t.Fatalf("expected secret read success, got %+v", secResp)
	}
	events, _ := st.ListAudit(20, "secret.read")
	if len(events) == 0 {
		t.Fatalf("expected secret.read audit event")
	}
	evRaw, _ := json.Marshal(events[0])
	if strings.Contains(string(evRaw), "top-secret-xyz") {
		t.Fatalf("audit event leaked secret value: %s", string(evRaw))
	}

	// Verify keel_files blocks auth/ and .env.
	fResp, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"keel_files","arguments":{"action":"read","path":"auth/admin.json"}}}`), caller)
	resMap, _ := fResp.Result.(map[string]any)
	if isErr, _ := resMap["isError"].(bool); !isErr {
		t.Fatalf("expected keel_files to block auth/admin.json: %+v", fResp)
	}
}

type mockDBProvider struct{}

func (mockDBProvider) DriverStatus() map[string]bool { return map[string]bool{"sqlite": true} }
func (mockDBProvider) ListConnections() (any, error) {
	return []map[string]any{{"id": "c1", "engine": "sqlite", "has_password": false}}, nil
}
func (mockDBProvider) Ping(_ context.Context, connID string) (any, error) {
	return map[string]any{"conn_id": connID, "ok": true}, nil
}
func (mockDBProvider) ListDatabases(_ context.Context, connID string) (any, error) {
	return []string{"main"}, nil
}
func (mockDBProvider) ListTables(_ context.Context, connID, db string) (any, error) {
	return []string{"users"}, nil
}
func (mockDBProvider) QueryReadOnly(_ context.Context, connID, db, query string, maxRows int) (any, error) {
	return map[string]any{"rows": 1, "max_rows": maxRows, "query": query}, nil
}

type mockSecProvider struct{}

func (mockSecProvider) SSHStatus(_ context.Context) (any, error) {
	return map[string]any{"port": 22}, nil
}
func (mockSecProvider) SSHKeys() (any, error) { return []string{"ed25519"}, nil }
func (mockSecProvider) Fail2BanStatus(_ context.Context) (any, error) {
	return map[string]any{"active": false}, nil
}
func (mockSecProvider) ListSessions() (any, error) { return []string{"pts/0"}, nil }
func (mockSecProvider) ToolboxStatus(_ context.Context) (any, error) {
	return map[string]any{"timezone": "UTC"}, nil
}
func (mockSecProvider) ListHosts() (any, error) { return []string{"127.0.0.1 localhost"}, nil }

func TestMCPDatabaseAndSecurityTools(t *testing.T) {
	srv, _, _, _ := setupTestMCP(t)
	ro := auth.Identity{Kind: "token", TokenName: "reader", Scope: model.ScopeReadOnly}

	// Unconfigured graceful fallback.
	for _, msg := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"drivers"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"ssh"}}}`,
	} {
		resp, _ := srv.Dispatch([]byte(msg), ro)
		rm := resp.Result.(map[string]any)
		if isErr, _ := rm["isError"].(bool); !isErr {
			t.Fatalf("expected not configured error for %s, got %+v", msg, resp)
		}
		txt := rm["content"].([]map[string]any)[0]["text"].(string)
		if !strings.Contains(txt, "not configured") {
			t.Fatalf("expected 'not configured', got %q", txt)
		}
	}

	srv.SetDatabase(mockDBProvider{})
	srv.SetSecurity(mockSecProvider{})

	for _, tc := range []struct {
		payload string
		want    string
	}{
		{`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"drivers"}}}`, `"sqlite":true`},
		{`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"connections"}}}`, `"id":"c1"`},
		{`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"ping","conn_id":"c1"}}}`, `"ok":true`},
		{`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"databases","conn_id":"c1"}}}`, `"main"`},
		{`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"tables","conn_id":"c1","db":"main"}}}`, `"users"`},
		{`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"query_readonly","conn_id":"c1","db":"main","query":"SELECT 1","max_rows":25}}}`, `"max_rows":25`},
		{`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"ssh"}}}`, `"port":22`},
		{`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"ssh_keys"}}}`, `"ed25519"`},
		{`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"fail2ban"}}}`, `"active":false`},
		{`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"sessions"}}}`, `"pts/0"`},
		{`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"toolbox"}}}`, `"UTC"`},
		{`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"hosts"}}}`, `"127.0.0.1 localhost"`},
	} {
		resp, _ := srv.Dispatch([]byte(tc.payload), ro)
		rm := resp.Result.(map[string]any)
		if isErr, _ := rm["isError"].(bool); isErr {
			t.Fatalf("unexpected error for %s: %+v", tc.payload, rm)
		}
		txt := rm["content"].([]map[string]any)[0]["text"].(string)
		if !strings.Contains(txt, tc.want) {
			t.Fatalf("expected %q in %q", tc.want, txt)
		}
	}
}
