package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

func callToolJSON(t *testing.T, srv *Server, caller auth.Identity, name, argsJSON string) (string, bool) {
	t.Helper()
	payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, argsJSON)
	resp, send := srv.Dispatch([]byte(payload), caller)
	if !send {
		t.Fatalf("expected response for %s", name)
	}
	if resp.Error != nil {
		t.Fatalf("unexpected RPC error for %s(%s): %+v", name, argsJSON, resp.Error)
	}
	rm, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("unexpected result shape: %+v", resp.Result)
	}
	isErr, _ := rm["isError"].(bool)
	content := rm["content"].([]map[string]any)
	return content[0]["text"].(string), isErr
}

func TestMCPDefaultVersionAndProtocolErrors(t *testing.T) {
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

	srv := New(st, pr, rt, fw, pm, "", "")
	if srv.version != "1.1.2" {
		t.Fatalf("default version = %q, want 1.1.2", srv.version)
	}
	if srv.bindAddr != "127.0.0.1:8090" {
		t.Fatalf("default bindAddr = %q, want 127.0.0.1:8090", srv.bindAddr)
	}
	srv.SetBindAddr("127.0.0.1:9090")
	if srv.bindAddr != "127.0.0.1:9090" {
		t.Fatalf("SetBindAddr did not update bindAddr: %q", srv.bindAddr)
	}

	ro := auth.Identity{Scope: model.ScopeReadOnly}
	resp, send := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`), ro)
	if !send || resp.Error != nil {
		t.Fatalf("initialize failed: %+v", resp)
	}
	res := resp.Result.(map[string]any)
	if res["protocolVersion"] != ProtocolVersion {
		t.Fatalf("expected fallback protocolVersion %q, got %v", ProtocolVersion, res["protocolVersion"])
	}
	info := res["serverInfo"].(map[string]string)
	if info["version"] != "1.1.2" {
		t.Fatalf("serverInfo.version = %q, want 1.1.2", info["version"])
	}

	if r, ok := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":2,"method":"ping"}`), ro); !ok || r.Error != nil {
		t.Fatalf("ping failed: %+v", r)
	}
	if r, ok := srv.Dispatch([]byte(`{bad json`), ro); !ok || r.Error == nil || r.Error.Code != -32700 {
		t.Fatalf("expected -32700 parse error, got %+v", r)
	}
	if r, ok := srv.Dispatch([]byte(`{"jsonrpc":"1.0","id":3,"method":"ping"}`), ro); !ok || r.Error == nil || r.Error.Code != -32600 {
		t.Fatalf("expected -32600 invalid request, got %+v", r)
	}
	if r, ok := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":null,"method":"ping"}`), ro); !ok || r.Error == nil || r.Error.Code != -32600 {
		t.Fatalf("expected -32600 null id error, got %+v", r)
	}
	if _, ok := srv.Dispatch([]byte(`{"jsonrpc":"2.0","method":"ping"}`), ro); ok {
		t.Fatalf("expected absent id notification to suppress response")
	}
	if r, ok := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":4,"method":"notifications/cancelled"}`), ro); ok {
		t.Fatalf("expected notifications/cancelled to suppress response, got %+v", r)
	}
	if r, ok := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":5,"method":"no/such/method"}`), ro); !ok || r.Error == nil || r.Error.Code != -32601 {
		t.Fatalf("expected -32601 method not found, got %+v", r)
	}
	if r, ok := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"bad":true}}`), ro); !ok || r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 invalid params, got %+v", r)
	}
	if txt, isErr := callToolJSON(t, srv, ro, "keel_nonexistent", `{}`); !isErr || !strings.Contains(txt, "unknown tool") {
		t.Fatalf("expected unknown tool error, got (%v) %q", isErr, txt)
	}
}

func TestMCPSchemaValidation(t *testing.T) {
	// Direct schema validator unit tests covering types, enums, nested objects,
	// missing schema fields, additionalProperties, required variants, and depth bounds.
	if err := checkAllowedKeys(map[string]json.RawMessage{"any": json.RawMessage(`1`)}, nil); err != nil {
		t.Fatalf("nil schema should accept safely: %v", err)
	}
	if err := checkAllowedKeys(map[string]json.RawMessage{"extra": json.RawMessage(`true`)}, map[string]any{
		"properties":           map[string]any{"name": map[string]any{"type": "string"}},
		"additionalProperties": true,
	}); err != nil {
		t.Fatalf("additionalProperties:true should allow extra key: %v", err)
	}
	if err := checkAllowedKeys(map[string]json.RawMessage{"extra": json.RawMessage(`true`)}, map[string]any{
		"additionalProperties": false,
	}); err == nil {
		t.Fatalf("additionalProperties:false without properties should reject extra key")
	}
	if err := checkAllowedKeys(map[string]json.RawMessage{"a": json.RawMessage(`null`)}, map[string]any{
		"properties": map[string]any{"a": map[string]any{"type": "string"}},
		"required":   []any{"a"},
	}); err == nil {
		t.Fatalf("required []any should reject null value")
	}

	numSchema := map[string]any{
		"properties": map[string]any{
			"ratio": map[string]any{"type": "number"},
			"count": map[string]any{"type": "integer"},
			"flag":  map[string]any{"type": "boolean"},
			"label": map[string]any{"type": "string"},
			"mode":  map[string]any{"enum": []any{"fast", 2, true}},
			"tags":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"cfg": map[string]any{
				"properties": map[string]any{
					"nested": map[string]any{"type": "integer"},
				},
				"required":             []string{"nested"},
				"additionalProperties": false,
			},
		},
	}
	validArgs := map[string]json.RawMessage{
		"ratio": json.RawMessage(`3.14`),
		"count": json.RawMessage(`-7`),
		"flag":  json.RawMessage(`true`),
		"label": json.RawMessage(`"ok"`),
		"mode":  json.RawMessage(`2`),
		"tags":  json.RawMessage(`["a","b"]`),
		"cfg":   json.RawMessage(`{"nested":42}`),
	}
	if err := checkAllowedKeys(validArgs, numSchema); err != nil {
		t.Fatalf("expected validArgs to pass, got: %v", err)
	}
	for name, bad := range map[string]map[string]json.RawMessage{
		"bad_number_str":     {"ratio": json.RawMessage(`"3.14"`)},
		"bad_number_bool":    {"ratio": json.RawMessage(`true`)},
		"bad_number_ovf":     {"ratio": json.RawMessage(`1e999`)},
		"bad_integer_float":  {"count": json.RawMessage(`1.5`)},
		"bad_integer_dot0":   {"count": json.RawMessage(`1.0`)},
		"bad_integer_str":    {"count": json.RawMessage(`"1"`)},
		"bad_bool_str":       {"flag": json.RawMessage(`"true"`)},
		"bad_string_num":     {"label": json.RawMessage(`123`)},
		"bad_string_null":    {"label": json.RawMessage(`null`)},
		"bad_enum_value":     {"mode": json.RawMessage(`"slow"`)},
		"bad_enum_float":     {"mode": json.RawMessage(`3`)},
		"bad_array_type":     {"tags": json.RawMessage(`"a"`)},
		"bad_array_item":     {"tags": json.RawMessage(`["a",1]`)},
		"bad_nested_missing": {"cfg": json.RawMessage(`{}`)},
		"bad_nested_unknown": {"cfg": json.RawMessage(`{"nested":1,"extra":2}`)},
		"bad_nested_type":    {"cfg": json.RawMessage(`{"nested":"nope"}`)},
		"bad_raw_json":       {"label": json.RawMessage(`123abc`)},
	} {
		if err := checkAllowedKeys(bad, numSchema); err == nil {
			t.Errorf("case %s: expected validation error, got nil", name)
		}
	}

	// Bounded depth protection.
	deepSchema := map[string]any{"type": "object", "properties": map[string]any{"leaf": map[string]any{"type": "string"}}}
	deepJSON := `{"leaf":"x"}`
	for i := 0; i <= maxSchemaValidationDepth+1; i++ {
		deepSchema = map[string]any{"type": "object", "properties": map[string]any{"child": deepSchema}}
		deepJSON = `{"child":` + deepJSON + `}`
	}
	if err := checkAllowedKeys(map[string]json.RawMessage{"child": json.RawMessage(deepJSON)}, deepSchema); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected max nesting depth error, got: %v", err)
	}

	// End-to-end tool schema validation via Dispatch.
	srv, _, _, _ := setupTestMCP(t)
	prop := auth.Identity{Scope: model.ScopeProposeOnly}

	// Valid nested objects accepted.
	if txt, isErr := callToolJSON(t, srv, prop, "keel_site", `{"action":"preview","op":"create","site":{"name":"demo","domains":["demo.example.com"],"upstream":"http://127.0.0.1:8080","tls_mode":"auto","proxy_engine":"caddy","headers":{"X-A":"1"},"enabled":true}}`); isErr {
		t.Fatalf("expected valid keel_site preview, got error: %s", txt)
	}
	if txt, isErr := callToolJSON(t, srv, prop, "keel_firewall", `{"action":"preview","state":{"enabled":true,"docker_guard":true,"protected_ports":[22,443],"default_inbound":"deny","default_outbound":"allow","rules":[]}}`); isErr {
		t.Fatalf("expected valid keel_firewall preview, got error: %s", txt)
	}

	// Invalid nested fields / types / enums rejected.
	for _, tc := range []struct {
		tool string
		args string
		want string
	}{
		{"keel_status", `{"view":"bogus"}`, "view"},
		{"keel_status", `{"limit":10.5}`, "integer"},
		{"keel_status", `{"limit":"10"}`, "integer"},
		{"keel_status", `{"detail":123}`, "string"},
		{"keel_site", `{"action":"preview","site":{"name":"demo","unknown_nested":1}}`, "site.unknown_nested"},
		{"keel_site", `{"action":"preview","site":{"domains":[123]}}`, "site.domains[0]"},
		{"keel_site", `{"action":"preview","site":{"tls_mode":"ftp"}}`, "site.tls_mode"},
		{"keel_site", `{"action":"preview","site":{"max_body_mb":"5"}}`, "site.max_body_mb"},
		{"keel_site", `{"action":"preview","site":null}`, "site"},
		{"keel_firewall", `{"action":"preview","state":{"protected_ports":[22,"80"]}}`, "state.protected_ports[1]"},
		{"keel_propose_change", `{"title":"bad step","steps":[{"resource_type":"bogus"}]}`, "steps[0].resource_type"},
		{"keel_propose_change", `{"title":"missing rt","steps":[{"action":"create"}]}`, "steps[0].resource_type"},
	} {
		txt, isErr := callToolJSON(t, srv, prop, tc.tool, tc.args)
		if !isErr {
			t.Errorf("%s(%s): expected validation error, got success: %s", tc.tool, tc.args, txt)
			continue
		}
		if !strings.Contains(txt, tc.want) {
			t.Errorf("%s(%s): expected %q in error %q", tc.tool, tc.args, tc.want, txt)
		}
	}
	if txt, isErr := callToolJSON(t, srv, auth.Identity{Scope: model.ScopeReadSensitive}, "keel_get_secret_env", `{"name":"api","keys":[123]}`); !isErr || !strings.Contains(txt, "keys[0]") {
		t.Fatalf("keel_get_secret_env bad keys: expected keys[0] error, got (%v) %q", isErr, txt)
	}
}

func TestMCPScopeEnforcementMatrix(t *testing.T) {
	srv, st, _, rt := setupTestMCP(t)
	if _, _, err := rt.SaveStack(model.Stack{
		Name:        "web",
		ComposeYAML: "services:\n  web:\n    image: nginx:alpine\n",
		Env:         map[string]string{"DB_PASS": "s3cr3t", "MODE": "prod"},
		Enabled:     true,
	}, "admin", "test"); err != nil {
		t.Fatal(err)
	}

	// Verify exact tool visibility per scope (17/18/18/20) and 0 for unknown scope.
	for _, tc := range []struct {
		scope string
		want  int
	}{
		{model.ScopeReadOnly, 17},
		{model.ScopeReadSensitive, 18},
		{model.ScopeProposeOnly, 18},
		{model.ScopeOperator, 20},
		{"", 0},
		{"invalid_scope", 0},
	} {
		r, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), auth.Identity{Scope: tc.scope})
		got := len(r.Result.(map[string]any)["tools"].([]toolDef))
		if got != tc.want {
			t.Fatalf("scope %q: got %d tools, want %d", tc.scope, got, tc.want)
		}
	}

	// Verify unknown/empty scope is denied on resources endpoints.
	for _, req := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/templates/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"keel://overview"}}`,
	} {
		r, _ := srv.Dispatch([]byte(req), auth.Identity{Scope: ""})
		if r.Error == nil || r.Error.Code != -32001 {
			t.Fatalf("expected -32001 for empty scope on %s, got %+v", req, r)
		}
	}

	ro := auth.Identity{Kind: "token", TokenName: "ro", Scope: model.ScopeReadOnly}
	rs := auth.Identity{Kind: "token", TokenName: "rs", Scope: model.ScopeReadSensitive}
	po := auth.Identity{Kind: "token", TokenName: "po", Scope: model.ScopeProposeOnly}
	op := auth.Identity{Kind: "token", TokenName: "op", Scope: model.ScopeOperator}

	for _, tc := range []struct {
		caller  auth.Identity
		tool    string
		args    string
		wantErr bool
	}{
		{ro, "keel_get_secret_env", `{"name":"web"}`, true},
		{ro, "keel_propose_change", `{"title":"t"}`, true},
		{ro, "keel_decide_plan", `{"action":"reject","id":"x"}`, true},
		{rs, "keel_get_secret_env", `{"name":"web","keys":["MODE"]}`, false},
		{rs, "keel_propose_change", `{"title":"t"}`, true},
		{rs, "keel_decide_plan", `{"action":"reject","id":"x"}`, true},
		{po, "keel_get_secret_env", `{"name":"web"}`, true},
		{po, "keel_decide_plan", `{"action":"reject","id":"x"}`, true},
		{op, "keel_get_secret_env", `{"name":"web","keys":["MODE"]}`, false},
	} {
		txt, isErr := callToolJSON(t, srv, tc.caller, tc.tool, tc.args)
		if isErr != tc.wantErr {
			t.Errorf("scope=%s tool=%s: isErr=%v want=%v text=%q", tc.caller.Scope, tc.tool, isErr, tc.wantErr, txt)
		}
		if tc.tool == "keel_get_secret_env" && !tc.wantErr && (strings.Contains(txt, "s3cr3t") || !strings.Contains(txt, "prod")) {
			t.Errorf("keys filter failed on keel_get_secret_env: %s", txt)
		}
	}

	denied, _ := st.ListAudit(20, "mcp.denied")
	if len(denied) < 4 {
		t.Fatalf("expected mcp.denied audit events, got %d", len(denied))
	}
}

type mockMetricsProvider struct {
	metrics model.HostMetrics
	hist    []model.MetricPoint
	procs   []model.ProcessInfo
	procErr error
}

func (m mockMetricsProvider) Latest() model.HostMetrics               { return m.metrics }
func (m mockMetricsProvider) HistoryRange(string) []model.MetricPoint { return m.hist }
func (m mockMetricsProvider) ListProcesses(limit int, sortBy string) ([]model.ProcessInfo, error) {
	if m.procErr != nil {
		return nil, m.procErr
	}
	if len(m.procs) > limit {
		return m.procs[:limit], nil
	}
	return m.procs, nil
}

type mockDockerProvider struct{ fail bool }

func (d mockDockerProvider) Info(context.Context) (any, error) {
	if d.fail {
		return nil, errors.New("docker down")
	}
	return map[string]any{"containers": 2}, nil
}
func (d mockDockerProvider) ListContainers(_ context.Context, all bool) ([]model.DockerContainer, error) {
	if d.fail {
		return nil, errors.New("containers err")
	}
	return []model.DockerContainer{{ID: "c1", Name: "app", Image: "nginx", State: "running", Status: "Up"}}, nil
}
func (d mockDockerProvider) ListImages(context.Context) ([]model.DockerImage, error) {
	if d.fail {
		return nil, errors.New("images err")
	}
	return []model.DockerImage{{ID: "i1", Repository: "nginx", Tag: "alpine", Size: "40MB"}}, nil
}
func (d mockDockerProvider) ListVolumes(context.Context) ([]model.DockerVolume, error) {
	if d.fail {
		return nil, errors.New("volumes err")
	}
	return []model.DockerVolume{{Name: "data", Driver: "local"}}, nil
}
func (d mockDockerProvider) ListNetworks(context.Context) ([]model.DockerNetwork, error) {
	if d.fail {
		return nil, errors.New("networks err")
	}
	return []model.DockerNetwork{{ID: "n1", Name: "bridge", Driver: "bridge", Scope: "local"}}, nil
}
func (d mockDockerProvider) Stats(context.Context) (any, error) {
	if d.fail {
		return nil, errors.New("stats err")
	}
	return map[string]any{"cpu": 1.2}, nil
}
func (d mockDockerProvider) ConvertRun(cmd string) (model.ComposeConvertResult, error) {
	if d.fail {
		return model.ComposeConvertResult{}, errors.New("invalid docker run")
	}
	return model.ComposeConvertResult{StackName: "redis", ComposeYAML: "services:\n  redis:\n    image: redis\n"}, nil
}

type mockCertProvider struct{ fail bool }

func (c mockCertProvider) ListCerts() []model.CertInfo {
	return []model.CertInfo{{ID: "cert1", Host: "example.com", Source: "local", DaysRemaining: 42}}
}
func (c mockCertProvider) GetCert(id string) (model.CertInfo, error) {
	if c.fail {
		return model.CertInfo{}, store.ErrNotFound
	}
	return model.CertInfo{ID: id, Host: "example.com", Source: "local", DaysRemaining: 42}, nil
}

type mockAlertProvider struct{}

func (mockAlertProvider) ListRules() []model.AlertRule {
	return []model.AlertRule{{ID: "r1", Name: "CPU High", Type: "cpu_high", Threshold: 90, Severity: "warning", Enabled: true}}
}
func (mockAlertProvider) ListChannels() []model.AlertChannel {
	return []model.AlertChannel{{ID: "ch1", Name: "Slack", Kind: "slack", URL: "https://hooks.slack.com/secret-token", Enabled: true}}
}
func (mockAlertProvider) ListEvents(limit int) []model.AlertEvent {
	return []model.AlertEvent{{ID: "e1", RuleID: "r1", Severity: "warning", Title: "CPU", Status: "firing"}}
}

type mockCronProvider struct{ fail bool }

func (c mockCronProvider) ListSchedules() ([]model.ScheduleTask, error) {
	if c.fail {
		return nil, errors.New("cron list err")
	}
	return []model.ScheduleTask{{ID: "t1", Name: "Backup", CronExpr: "0 3 * * *", Enabled: true}}, nil
}
func (c mockCronProvider) ListRuns(taskID string, limit int) ([]model.ScheduleRun, error) {
	if c.fail {
		return nil, errors.New("cron runs err")
	}
	return []model.ScheduleRun{
		{ID: "run1", TaskID: taskID, Status: "ok", Output: "done1"},
		{ID: "run2", TaskID: taskID, Status: "error", Output: "boom"},
	}, nil
}

type mockBackupProvider struct{ fail bool }

func (b mockBackupProvider) ListPolicies() ([]model.BackupPolicy, error) {
	if b.fail {
		return nil, errors.New("policies err")
	}
	return []model.BackupPolicy{{ID: "p1", Name: "Daily", ScheduleCron: "0 2 * * *", Enabled: true}}, nil
}
func (b mockBackupProvider) ListArchives() ([]model.BackupArchive, error) {
	if b.fail {
		return nil, errors.New("archives err")
	}
	return []model.BackupArchive{{ID: "a1", Filename: "daily.tar.gz", SizeBytes: 1024, Verified: true}}, nil
}
func (b mockBackupProvider) VerifyArchive(id, _ string) (bool, string, error) {
	if b.fail {
		return false, "", errors.New("corrupt archive")
	}
	return true, "ok", nil
}
func (b mockBackupProvider) PreviewRestore(id, _ string) (model.RestorePreview, error) {
	if b.fail {
		return model.RestorePreview{}, errors.New("cannot preview")
	}
	return model.RestorePreview{ArchiveID: id, Filename: "daily.tar.gz", FileCount: 2, Files: []string{"a", "b"}}, nil
}

type mockErrDBProvider struct{}

func (mockErrDBProvider) DriverStatus() map[string]bool { return map[string]bool{} }
func (mockErrDBProvider) ListConnections() (any, error) { return nil, errors.New("db list err") }
func (mockErrDBProvider) Ping(context.Context, string) (any, error) {
	return nil, errors.New("ping err")
}
func (mockErrDBProvider) ListDatabases(context.Context, string) (any, error) {
	return nil, errors.New("databases err")
}
func (mockErrDBProvider) ListTables(context.Context, string, string) (any, error) {
	return nil, errors.New("tables err")
}
func (mockErrDBProvider) QueryReadOnly(context.Context, string, string, string, int) (any, error) {
	return nil, errors.New("query err")
}

type mockErrSecProvider struct{}

func (mockErrSecProvider) SSHStatus(context.Context) (any, error) { return nil, errors.New("ssh err") }
func (mockErrSecProvider) SSHKeys() (any, error)                  { return nil, errors.New("keys err") }
func (mockErrSecProvider) Fail2BanStatus(context.Context) (any, error) {
	return nil, errors.New("f2b err")
}
func (mockErrSecProvider) ListSessions() (any, error) { return nil, errors.New("sess err") }
func (mockErrSecProvider) ToolboxStatus(context.Context) (any, error) {
	return nil, errors.New("tb err")
}
func (mockErrSecProvider) ListHosts() (any, error) { return nil, errors.New("hosts err") }

func TestMCPProvidersStatusDockerCertsAlertsBackupCron(t *testing.T) {
	srv, _, _, _ := setupTestMCP(t)
	ro := auth.Identity{Scope: model.ScopeReadOnly}

	// Unconfigured provider errors.
	for _, tc := range []struct {
		tool string
		args string
		want string
	}{
		{"keel_status", `{"view":"metrics_history"}`, "not configured"},
		{"keel_docker", `{"action":"info"}`, "not configured"},
		{"keel_certs", `{"action":"get","id":"x"}`, "not configured"},
		{"keel_alerts", `{"action":"rules"}`, "not configured"},
		{"keel_backup", `{"action":"list"}`, "not configured"},
		{"keel_cron", `{"action":"list"}`, "not configured"},
		{"keel_cron", `{"action":"runs","id":"t1"}`, "not configured"},
		{"keel_cron", `{"action":"output","id":"t1"}`, "not configured"},
	} {
		if txt, isErr := callToolJSON(t, srv, ro, tc.tool, tc.args); !isErr || !strings.Contains(txt, tc.want) {
			t.Errorf("%s(%s): expected %q error, got (%v) %q", tc.tool, tc.args, tc.want, isErr, txt)
		}
	}

	// Certs list without provider still succeeds; check validates host/port/SSRF without network dial.
	if _, isErr := callToolJSON(t, srv, ro, "keel_certs", `{"action":"list"}`); isErr {
		t.Fatalf("keel_certs list without provider should fall back to local scan")
	}
	for _, args := range []string{
		`{"action":"check"}`,
		`{"action":"check","host":"example.com","port":70000}`,
		`{"action":"check","host":"127.0.0.1","port":443}`,
	} {
		if _, isErr := callToolJSON(t, srv, ro, "keel_certs", args); !isErr {
			t.Errorf("keel_certs(%s): expected error", args)
		}
	}

	// Wire mock providers.
	srv.SetMetrics(mockMetricsProvider{
		metrics: model.HostMetrics{
			Hostname: "node1", OS: "linux", Arch: "amd64", CPUPercent: 12.5,
			Ports: []model.ListeningPort{{Port: 80}, {Port: 443}, {Port: 8090}},
		},
		hist:  []model.MetricPoint{{Timestamp: time.Now().UTC(), CPUPercent: 12.5}},
		procs: []model.ProcessInfo{{PID: 1, Name: "init"}, {PID: 2, Name: "keel"}},
	})
	srv.SetDocker(mockDockerProvider{})
	srv.SetCerts(mockCertProvider{})
	srv.SetAlerts(mockAlertProvider{})
	srv.SetCron(mockCronProvider{})
	srv.SetBackup(mockBackupProvider{})

	for _, tc := range []struct {
		tool string
		args string
		want string
	}{
		{"keel_status", `{}`, `"hostname":"node1"`},
		{"keel_status", `{"view":"overview","detail":"full"}`, `"cpu_percent":12.5`},
		{"keel_status", `{"view":"health"}`, `"healthy":`},
		{"keel_status", `{"view":"metrics_history","range":"6h"}`, `"cpu_percent":12.5`},
		{"keel_status", `{"view":"processes","limit":1,"sort":"mem"}`, `"init"`},
		{"keel_status", `{"view":"ports","limit":2}`, `443`},
		{"keel_docker", `{"action":"info"}`, `"containers":2`},
		{"keel_docker", `{"action":"containers","all":true}`, `"app"`},
		{"keel_docker", `{"action":"images"}`, `"nginx"`},
		{"keel_docker", `{"action":"volumes"}`, `"data"`},
		{"keel_docker", `{"action":"networks"}`, `"bridge"`},
		{"keel_docker", `{"action":"stats"}`, `"cpu":1.2`},
		{"keel_docker", `{"action":"convert_run","command":"docker run -p 6379:6379 redis"}`, `"stack_name":"redis"`},
		{"keel_certs", `{"action":"list"}`, `"cert1"`},
		{"keel_certs", `{"action":"get","id":"cert1"}`, `"example.com"`},
		{"keel_alerts", `{"action":"rules"}`, `"CPU High"`},
		{"keel_alerts", `{"action":"channels"}`, `\u003credacted\u003e`},
		{"keel_alerts", `{"action":"history","limit":10}`, `"firing"`},
		{"keel_backup", `{"action":"policies"}`, `"Daily"`},
		{"keel_backup", `{"action":"list"}`, `"daily.tar.gz"`},
		{"keel_backup", `{"action":"verify","id":"a1"}`, `"ok":true`},
		{"keel_backup", `{"action":"restore_preview","id":"a1"}`, `"file_count":2`},
		{"keel_cron", `{"action":"list"}`, `"Backup"`},
		{"keel_cron", `{"action":"runs","id":"t1","limit":5}`, `"run1"`},
		{"keel_cron", `{"action":"output","id":"t1","run_id":"run2"}`, `"boom"`},
		{"keel_cron", `{"action":"output","id":"t1"}`, `"done1"`},
		{"keel_cron", `{"action":"explain","cron_expr":"0 3 * * *"}`, `"next_runs_utc"`},
	} {
		txt, isErr := callToolJSON(t, srv, ro, tc.tool, tc.args)
		if isErr {
			t.Errorf("%s(%s): unexpected error: %s", tc.tool, tc.args, txt)
			continue
		}
		if !strings.Contains(txt, tc.want) {
			t.Errorf("%s(%s): want %q in %s", tc.tool, tc.args, tc.want, txt)
		}
		if tc.tool == "keel_alerts" && strings.Contains(txt, "secret-token") {
			t.Errorf("keel_alerts leaked channel webhook URL: %s", txt)
		}
	}

	// Argument validation and missing/not-found errors on those tools.
	for _, tc := range []struct {
		tool string
		args string
	}{
		{"keel_status", `{"view":"processes","limit":99}`},
		{"keel_status", `{"view":"ports","limit":0}`},
		{"keel_docker", `{"action":"convert_run"}`},
		{"keel_alerts", `{"action":"history","limit":200}`},
		{"keel_cron", `{"action":"runs","limit":100}`},
		{"keel_cron", `{"action":"output","id":"t1","run_id":"missing"}`},
		{"keel_cron", `{"action":"explain","cron_expr":"not a cron"}`},
	} {
		if txt, isErr := callToolJSON(t, srv, ro, tc.tool, tc.args); !isErr {
			t.Errorf("%s(%s): expected error, got %s", tc.tool, tc.args, txt)
		}
	}

	// Provider error propagation across docker, certs, backup, cron, database, security.
	srv.SetDocker(mockDockerProvider{fail: true})
	srv.SetCerts(mockCertProvider{fail: true})
	srv.SetBackup(mockBackupProvider{fail: true})
	srv.SetCron(mockCronProvider{fail: true})
	srv.SetDatabase(mockErrDBProvider{})
	srv.SetSecurity(mockErrSecProvider{})

	for _, tc := range []struct {
		tool string
		args string
	}{
		{"keel_docker", `{"action":"info"}`},
		{"keel_docker", `{"action":"containers"}`},
		{"keel_docker", `{"action":"images"}`},
		{"keel_docker", `{"action":"volumes"}`},
		{"keel_docker", `{"action":"networks"}`},
		{"keel_docker", `{"action":"stats"}`},
		{"keel_docker", `{"action":"convert_run","command":"docker run alpine"}`},
		{"keel_certs", `{"action":"get","id":"missing"}`},
		{"keel_backup", `{"action":"policies"}`},
		{"keel_backup", `{"action":"list"}`},
		{"keel_backup", `{"action":"verify","id":"a1"}`},
		{"keel_backup", `{"action":"restore_preview","id":"a1"}`},
		{"keel_cron", `{"action":"list"}`},
		{"keel_cron", `{"action":"runs","id":"t1"}`},
		{"keel_cron", `{"action":"output","id":"t1"}`},
		{"keel_database", `{"action":"connections"}`},
		{"keel_database", `{"action":"ping"}`},
		{"keel_database", `{"action":"ping","conn_id":"c1"}`},
		{"keel_database", `{"action":"databases"}`},
		{"keel_database", `{"action":"databases","conn_id":"c1"}`},
		{"keel_database", `{"action":"tables"}`},
		{"keel_database", `{"action":"tables","conn_id":"c1"}`},
		{"keel_database", `{"action":"query_readonly","conn_id":"c1"}`},
		{"keel_database", `{"action":"query_readonly","conn_id":"c1","query":"SELECT 1","max_rows":999}`},
		{"keel_database", `{"action":"query_readonly","conn_id":"c1","query":"SELECT 1"}`},
		{"keel_security", `{"action":"ssh"}`},
		{"keel_security", `{"action":"ssh_keys"}`},
		{"keel_security", `{"action":"fail2ban"}`},
		{"keel_security", `{"action":"sessions"}`},
		{"keel_security", `{"action":"toolbox"}`},
		{"keel_security", `{"action":"hosts"}`},
	} {
		if txt, isErr := callToolJSON(t, srv, ro, tc.tool, tc.args); !isErr {
			t.Errorf("error path %s(%s): expected isError=true, got %s", tc.tool, tc.args, txt)
		}
	}
}

func TestMCPResourcesPromptsHTTPAndCoreTools(t *testing.T) {
	srv, st, pr, rt := setupTestMCP(t)
	srv.SetDocker(mockDockerProvider{})
	srv.SetCerts(mockCertProvider{})

	if _, _, _, err := pr.SaveSite(model.Site{
		Name: "blog", Domains: []string{"blog.example.com"}, Upstream: "http://127.0.0.1:3000", Enabled: true,
	}, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rt.SaveStack(model.Stack{
		Name: "api", ComposeYAML: "services:\n  api:\n    image: alpine\n", Env: map[string]string{"API_KEY": "supersecret"}, Enabled: true,
	}, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	_ = st.AppendAudit(model.AuditEvent{
		Actor: "admin", Source: "api", Action: "test", Status: "ok",
		Metadata: map[string]string{"api_token": "tok-123", "note": "visible"},
	})

	op := auth.Identity{Kind: "token", TokenName: "op", Scope: model.ScopeOperator}

	// Resources list, templates, and reads including redaction.
	if r, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":1,"method":"resources/templates/list"}`), op); r.Error != nil {
		t.Fatalf("resources/templates/list failed: %+v", r)
	}
	for _, tc := range []struct {
		uri  string
		want string
	}{
		{"keel://topology", "blog"},
		{"keel://drift", "["},
		{"keel://plans/pending", "["},
		{"keel://audit/recent", `u003credacted\\u003e`},
		{"keel://certs", "cert1"},
		{"keel://sites/blog", "blog.example.com"},
		{"keel://stacks/api", "***"},
	} {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":%q}}`, tc.uri)
		r, _ := srv.Dispatch([]byte(req), op)
		if r.Error != nil {
			t.Fatalf("resources/read %s failed: %+v", tc.uri, r.Error)
		}
		b, _ := json.Marshal(r.Result)
		if !strings.Contains(string(b), tc.want) {
			t.Errorf("resources/read %s missing %q in %s", tc.uri, tc.want, string(b))
		}
		if tc.uri == "keel://audit/recent" && strings.Contains(string(b), "tok-123") {
			t.Errorf("audit resource leaked token value: %s", string(b))
		}
		if tc.uri == "keel://stacks/api" && strings.Contains(string(b), "supersecret") {
			t.Errorf("stack resource leaked secret value: %s", string(b))
		}
	}
	if r, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"keel://unknown"}}`), op); r.Error == nil || r.Error.Code != -32002 {
		t.Fatalf("expected -32002 for unknown resource, got %+v", r)
	}
	if r, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{}}`), op); r.Error == nil || r.Error.Code != -32602 {
		t.Fatalf("expected -32602 for empty uri, got %+v", r)
	}

	// Prompts list & render all 6 prompts + missing required arg.
	if r, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":5,"method":"prompts/list"}`), op); r.Error != nil {
		t.Fatalf("prompts/list failed: %+v", r)
	}
	for _, tc := range []struct {
		name string
		args map[string]string
	}{
		{"incident_triage", map[string]string{"symptom": "502 errors"}},
		{"safe_proxy_setup", map[string]string{"name": "app", "domain": "app.example.com", "upstream": "http://127.0.0.1:8080"}},
		{"firewall_hardening_check", nil},
		{"drift_reconciliation", nil},
		{"backup_verification", nil},
		{"compose_from_docker_run", map[string]string{"command": "docker run redis"}},
	} {
		desc, msg, err := renderPrompt(tc.name, tc.args)
		if err != nil || desc == "" || msg == "" {
			t.Errorf("renderPrompt(%s) failed: desc=%q msg=%q err=%v", tc.name, desc, msg, err)
		}
	}
	if _, _, err := renderPrompt("incident_triage", nil); err == nil {
		t.Fatalf("expected missing required prompt arg error")
	}

	// Core tool dispatch paths.
	for _, tc := range []struct {
		tool string
		args string
		want string
	}{
		{"keel_site", `{"action":"list"}`, `"blog"`},
		{"keel_site", `{"action":"get","name":"blog"}`, `"blog.example.com"`},
		{"keel_stack", `{"action":"list","include_yaml":true}`, `"compose_yaml"`},
		{"keel_stack", `{"action":"env_keys","name":"api"}`, `"API_KEY"`},
		{"keel_stack", `{"action":"preview","stack":{"name":"api","compose_yaml":"services:\n  api:\n    image: alpine\n"}}`, `"diff"`},
		{"keel_service", `{"action":"list"}`, `[`},
		{"keel_catalog", `{"action":"list"}`, `"templates"`},
		{"keel_catalog", `{"action":"get","id":"uptime-kuma"}`, `"uptime-kuma"`},
		{"keel_firewall", `{"action":"get"}`, `"deadman"`},
		{"keel_files", `{"action":"list","path":""}`, `[`},
		{"keel_revisions", `{"action":"list"}`, `[`},
		{"keel_revisions", `{"action":"drift"}`, `[`},
		{"keel_revisions", `{"action":"validate","kind":"cron","content":"*/5 * * * *"}`, `"valid":true`},
		{"keel_plan", `{"action":"list"}`, `[`},
	} {
		txt, isErr := callToolJSON(t, srv, op, tc.tool, tc.args)
		if isErr {
			t.Errorf("%s(%s): unexpected error: %s", tc.tool, tc.args, txt)
			continue
		}
		if !strings.Contains(txt, tc.want) {
			t.Errorf("%s(%s): expected %q in %s", tc.tool, tc.args, tc.want, txt)
		}
	}

	// Propose -> get -> diff -> reject plan lifecycle.
	pTxt, isErr := callToolJSON(t, srv, op, "keel_propose_change", `{"title":"Add svc","resource_type":"site","resource_name":"s2","action":"create","payload":{"name":"s2","domains":["s2.example.com"],"upstream":"http://127.0.0.1:4000","enabled":true}}`)
	if isErr {
		t.Fatalf("propose failed: %s", pTxt)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(pTxt), &created); err != nil || created.ID == "" {
		t.Fatalf("bad plan response: %s", pTxt)
	}
	if _, isErr := callToolJSON(t, srv, op, "keel_plan", fmt.Sprintf(`{"action":"get","id":%q}`, created.ID)); isErr {
		t.Fatalf("plan get failed")
	}
	if _, isErr := callToolJSON(t, srv, op, "keel_plan", fmt.Sprintf(`{"action":"diff","id":%q}`, created.ID)); isErr {
		t.Fatalf("plan diff failed")
	}
	if _, isErr := callToolJSON(t, srv, op, "keel_decide_plan", fmt.Sprintf(`{"action":"reject","id":%q,"reason":"test"}`, created.ID)); isErr {
		t.Fatalf("plan reject failed")
	}

	// HandleHTTP edge cases.
	doHTTP := func(method, ct, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/mcp", strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		srv.HandleHTTP(rec, req, op)
		return rec
	}
	if rec := doHTTP(http.MethodGet, "", ""); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp status = %d, want 405", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "text/plain", `{}`); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong Content-Type status = %d, want 415", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", `[]`); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty batch status = %d, want 400", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", `[{bad]`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid batch status = %d, want 400", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); rec.Code != http.StatusAccepted {
		t.Fatalf("notification status = %d, want 202", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`); rec.Code != http.StatusOK {
		t.Fatalf("batch ping status = %d, want 200", rec.Code)
	}
	if rec := doHTTP(http.MethodPost, "application/json", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); rec.Code != http.StatusOK {
		t.Fatalf("single ping status = %d, want 200", rec.Code)
	}

	// Compact truncation & utility helpers.
	trunc := encodeCompactLimited(map[string]string{"big": strings.Repeat("a", 1024)}, 256)
	if !strings.Contains(trunc, `"truncated":true`) {
		t.Fatalf("expected truncated envelope, got %s", trunc)
	}
	if got := truncateText(strings.Repeat("x", 200), 100); !strings.Contains(got, "truncated") {
		t.Fatalf("expected truncated text, got %q", got)
	}
	if out := filterLogEntries([]runtime.LogEntry{{Level: "info", Message: "hello"}, {Level: "error", Message: "boom"}}, "boom", "error"); len(out) != 1 {
		t.Fatalf("filterLogEntries got %d, want 1", len(out))
	}
	if errString(nil) != "" || errString(errors.New("x")) != "x" {
		t.Fatalf("errString mismatch")
	}
	if defaultStr("  ", "fb") != "fb" || defaultStr("v", "fb") != "v" {
		t.Fatalf("defaultStr mismatch")
	}
}

type mockRichDBProvider struct{}

func (mockRichDBProvider) DriverStatus() map[string]bool { return map[string]bool{"postgres": true} }
func (mockRichDBProvider) ListConnections() (any, error) {
	return []map[string]any{{
		"id":           "db1",
		"name":         "primary",
		"engine":       "postgres",
		"password":     "pg-super-secret",
		"uri":          "postgres://admin:pg-super-secret@db/app",
		"dsn":          "host=db password=pg-super-secret",
		"has_password": true,
	}}, nil
}
func (mockRichDBProvider) Ping(context.Context, string) (any, error)          { return nil, nil }
func (mockRichDBProvider) ListDatabases(context.Context, string) (any, error) { return nil, nil }
func (mockRichDBProvider) ListTables(context.Context, string, string) (any, error) {
	return nil, nil
}
func (mockRichDBProvider) QueryReadOnly(context.Context, string, string, string, int) (any, error) {
	return nil, nil
}

type mockRichSecProvider struct{}

func (mockRichSecProvider) SSHStatus(context.Context) (any, error) {
	return map[string]any{"available": true, "port": 2222, "host_private_key": "SECRET-KEY"}, nil
}
func (mockRichSecProvider) SSHKeys() (any, error) {
	return []map[string]any{
		{"id": "k1", "type": "ssh-ed25519", "key": "AAAAC3Nza-RAW-KEY-BODY", "fingerprint": "SHA256:abc123"},
		{"id": "k2", "type": "ssh-rsa", "key": "AAAAB3Nza-RAW-KEY-2", "fingerprint": "SHA256:def456"},
	}, nil
}
func (mockRichSecProvider) Fail2BanStatus(context.Context) (any, error) {
	return map[string]any{"active": true, "jails": []map[string]any{{"name": "sshd", "currently_banned": 1}}}, nil
}
func (mockRichSecProvider) ListSessions() (any, error) { return []string{}, nil }
func (mockRichSecProvider) ToolboxStatus(context.Context) (any, error) {
	return map[string]any{"timezone": "UTC"}, nil
}
func (mockRichSecProvider) ListHosts() (any, error) { return []string{}, nil }

type mockRichAlertProvider struct{}

func (mockRichAlertProvider) ListRules() []model.AlertRule {
	return []model.AlertRule{
		{ID: "r1", Name: "Enabled Rule", Type: "cpu_high", Enabled: true},
		{ID: "r2", Name: "Disabled Rule", Type: "mem_high", Enabled: false},
	}
}
func (mockRichAlertProvider) ListChannels() []model.AlertChannel {
	return []model.AlertChannel{{ID: "ch1", Name: "Ding", Kind: "dingtalk", URL: "https://oapi.dingtalk.com/robot/send?access_token=ding-secret", HasSecret: true, Enabled: true}}
}
func (mockRichAlertProvider) ListEvents(int) []model.AlertEvent {
	t0 := time.Now().UTC().Add(-10 * time.Minute)
	t1 := t0.Add(2 * time.Minute)
	t2 := t1.Add(2 * time.Minute)
	return []model.AlertEvent{
		{ID: "e3", RuleID: "r2", Severity: "info", Title: "Resolved Later", Status: "resolved", CreatedAt: t2},
		{ID: "e2", RuleID: "r2", Severity: "warning", Title: "Was Firing", Status: "firing", CreatedAt: t1},
		{ID: "e1", RuleID: "r1", Severity: "critical", Title: "CPU Firing", Status: "firing", CreatedAt: t1},
		{ID: "e0", RuleID: "r1", Severity: "info", Title: "Earlier Resolved", Status: "resolved", CreatedAt: t0},
	}
}

type mockACMEProvider struct {
	fail bool
}

func (a mockACMEProvider) ListOrders() (any, error) {
	if a.fail {
		return nil, errors.New("acme read failed")
	}
	return []map[string]any{{
		"id":                   "ord1",
		"domains":              []string{"app.example.com"},
		"status":               "valid",
		"cloudflare_token_key": "cf_api_token_secret",
		"account_key":          "PRIVATE-ACCOUNT-KEY",
		"challenges": []map[string]any{{
			"domain":    "app.example.com",
			"type":      "dns-01",
			"status":    "valid",
			"token":     "chal-tok-secret",
			"key_auth":  "key-auth-secret",
			"dns_value": "dns-val-secret",
			"dns_name":  "_acme-challenge.app.example.com",
		}},
	}}, nil
}

func (a mockACMEProvider) ListRenewalLogs(limit int) (any, error) {
	if a.fail {
		return nil, errors.New("logs failed")
	}
	return []map[string]any{{"order_id": "ord1", "action": "renew", "status": "ok", "limit_seen": limit}}, nil
}

type mockAccessStatsProvider struct{}

func (mockAccessStatsProvider) SiteAccessStats(siteName string) (any, error) {
	if siteName != "web" {
		return nil, store.ErrNotFound
	}
	return map[string]any{"site": siteName, "total_requests": 42}, nil
}

func TestMCPResourcesParityAndRedaction(t *testing.T) {
	srv, _, pr, rt := setupTestMCP(t)
	ro := auth.Identity{Scope: model.ScopeReadOnly}

	// Verify exact counts: 13 static resources, 6 URI templates.
	rl, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`), ro)
	if rl.Error != nil {
		t.Fatalf("resources/list error: %+v", rl.Error)
	}
	resList := rl.Result.(map[string]any)["resources"].([]resourceDef)
	if len(resList) != 13 {
		t.Fatalf("resources/list count = %d, want 13", len(resList))
	}

	tl, _ := srv.Dispatch([]byte(`{"jsonrpc":"2.0","id":2,"method":"resources/templates/list"}`), ro)
	if tl.Error != nil {
		t.Fatalf("resources/templates/list error: %+v", tl.Error)
	}
	tplList := tl.Result.(map[string]any)["resourceTemplates"].([]resourceTemplateDef)
	if len(tplList) != 6 {
		t.Fatalf("resources/templates/list count = %d, want 6", len(tplList))
	}

	// Create one site and one service with secret env.
	if _, _, _, err := pr.SaveSite(model.Site{
		Name: "web", Domains: []string{"web.example.com"}, Upstream: "http://127.0.0.1:8080", Enabled: true,
	}, "admin", "test"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rt.SaveService(model.ServiceSpec{
		Name: "worker", ExecStart: "/usr/bin/true", Env: map[string]string{"WORKER_SECRET": "svc-top-secret"}, Enabled: true,
	}, "admin", "test"); err != nil {
		t.Fatal(err)
	}

	readRes := func(uri string, caller auth.Identity) (rpcResponse, string) {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":%q}}`, uri)
		r, _ := srv.Dispatch([]byte(req), caller)
		if r.Error != nil {
			return r, ""
		}
		contents := r.Result.(map[string]any)["contents"].([]map[string]any)
		return r, contents[0]["text"].(string)
	}

	// Scope enforcement: empty scope denied on all new resources.
	for _, uri := range []string{
		"keel://databases", "keel://security", "keel://alerts", "keel://acme/orders",
		"keel://sites/web/access-stats", "keel://services/worker",
	} {
		r, _ := readRes(uri, auth.Identity{Scope: ""})
		if r.Error == nil || r.Error.Code != -32001 {
			t.Errorf("empty scope on %s: expected -32001, got %+v", uri, r.Error)
		}
	}

	// Nil-safe empty JSON fallbacks when providers are unset.
	for _, tc := range []struct {
		uri  string
		want string
	}{
		{"keel://databases", `"connections":[]`},
		{"keel://security", `"count":0`},
		{"keel://alerts", `"rules":[]`},
		{"keel://acme/orders", `"orders":[]`},
		{"keel://sites/web/access-stats", `{`},
	} {
		r, txt := readRes(tc.uri, ro)
		if r.Error != nil {
			t.Fatalf("nil-provider read %s failed: %+v", tc.uri, r.Error)
		}
		if !strings.Contains(txt, tc.want) {
			t.Errorf("nil-provider read %s: expected %q in %s", tc.uri, tc.want, txt)
		}
	}
	// Unknown site access-stats returns -32002 even without accessStats provider.
	if r, _ := readRes("keel://sites/missing/access-stats", ro); r.Error == nil || r.Error.Code != -32002 {
		t.Fatalf("expected -32002 for missing site access-stats (nil provider), got %+v", r.Error)
	}

	// Attach rich mock providers and verify content + redaction.
	srv.SetDatabase(mockRichDBProvider{})
	srv.SetSecurity(mockRichSecProvider{})
	srv.SetAlerts(mockRichAlertProvider{})
	srv.SetACME(mockACMEProvider{})
	srv.SetAccessStats(mockAccessStatsProvider{})

	for _, tc := range []struct {
		uri       string
		mustHave  []string
		mustAvoid []string
	}{
		{"keel://databases", []string{`"postgres":true`, `"db1"`, `\u003credacted\u003e`}, []string{"pg-super-secret", "postgres://admin:"}},
		{"keel://security", []string{`"port":2222`, `"count":2`, "SHA256:abc123", "SHA256:def456", `"sshd"`}, []string{"AAAAC3Nza-RAW-KEY-BODY", "AAAAB3Nza-RAW-KEY-2", "SECRET-KEY"}},
		{"keel://alerts", []string{"Enabled Rule", "CPU Firing", `\u003credacted\u003e`}, []string{"Disabled Rule", "Was Firing", "Resolved Later", "Earlier Resolved", "ding-secret"}},
		{"keel://acme/orders", []string{"ord1", "app.example.com", "_acme-challenge.app.example.com", `"limit_seen":20`}, []string{"cf_api_token_secret", "PRIVATE-ACCOUNT-KEY", "chal-tok-secret", "key-auth-secret", "dns-val-secret"}},
		{"keel://sites/web/access-stats", []string{`"total_requests":42`}, nil},
		{"keel://services/worker", []string{`"name":"worker"`, `"WORKER_SECRET":"***"`}, []string{"svc-top-secret"}},
	} {
		r, txt := readRes(tc.uri, ro)
		if r.Error != nil {
			t.Fatalf("resources/read %s failed: %+v", tc.uri, r.Error)
		}
		for _, want := range tc.mustHave {
			if !strings.Contains(txt, want) {
				t.Errorf("%s missing %q in %s", tc.uri, want, txt)
			}
		}
		for _, bad := range tc.mustAvoid {
			if strings.Contains(txt, bad) {
				t.Errorf("%s leaked %q in %s", tc.uri, bad, txt)
			}
		}
	}

	// Unknown names / URIs return -32002.
	for _, uri := range []string{
		"keel://sites/does-not-exist/access-stats",
		"keel://services/does-not-exist",
		"keel://acme/nonexistent",
	} {
		r, _ := readRes(uri, ro)
		if r.Error == nil || r.Error.Code != -32002 {
			t.Errorf("expected -32002 for %s, got %+v", uri, r.Error)
		}
	}

	// ACME provider error path returns -32603.
	srv.SetACME(mockACMEProvider{fail: true})
	if r, _ := readRes("keel://acme/orders", ro); r.Error == nil || r.Error.Code != -32603 {
		t.Fatalf("expected -32603 on ACME provider error, got %+v", r.Error)
	}
}

func TestMCPProposeChangePlansV2(t *testing.T) {
	srv, _, _, _ := setupTestMCP(t)
	po := auth.Identity{Kind: "token", TokenName: "agent", Scope: model.ScopeProposeOnly}
	op := auth.Identity{Kind: "token", TokenName: "admin", Scope: model.ScopeOperator}
	ro := auth.Identity{Kind: "token", TokenName: "reader", Scope: model.ScopeReadOnly}

	// Tool count & scope counts remain unchanged (20 total, 17/18/18/20).
	if got := len(allTools()); got != 20 {
		t.Fatalf("expected 20 tools, got %d", got)
	}

	// read_only is still denied on Plans v2 proposals.
	if txt, isErr := callToolJSON(t, srv, ro, "keel_propose_change", `{"title":"deny","resource_type":"alert_rule","action":"create","payload":{"id":"r1","name":"CPU","type":"cpu_high","threshold":80,"enabled":true}}`); !isErr || !strings.Contains(txt, "permission denied") {
		t.Fatalf("expected read_only denial, got (%v) %q", isErr, txt)
	}

	// Single-step proposals under propose_only and operator scopes.
	for _, tc := range []struct {
		name   string
		caller auth.Identity
		args   string
		wantRT string
	}{
		{
			name:   "alert_rule_propose_only",
			caller: po,
			args:   `{"title":"Propose CPU alert","resource_type":"alert_rule","action":"create","payload":{"id":"cpu-1","name":"CPU High","type":"cpu_high","threshold":85,"severity":"warning","enabled":true}}`,
			wantRT: `"resource_type":"alert_rule"`,
		},
		{
			name:   "schedule_operator",
			caller: op,
			args:   `{"title":"Propose backup schedule","resource_type":"schedule","action":"create","payload":{"id":"bak-1","name":"Daily Backup","task_type":"backup_site","cron_expr":"0 3 * * *","enabled":true}}`,
			wantRT: `"resource_type":"schedule"`,
		},
		{
			name:   "hosts_propose_only",
			caller: po,
			args:   `{"title":"Propose host entry","resource_type":"hosts","action":"create","payload":{"ip":"10.0.0.10","hostnames":["internal.local"],"comment":"api","enabled":true}}`,
			wantRT: `"resource_type":"hosts"`,
		},
	} {
		txt, isErr := callToolJSON(t, srv, tc.caller, "keel_propose_change", tc.args)
		if isErr {
			t.Fatalf("%s: unexpected error: %s", tc.name, txt)
		}
		if !strings.Contains(txt, tc.wantRT) || !strings.Contains(txt, `"status":"pending"`) {
			t.Fatalf("%s: expected %s and pending status, got %s", tc.name, tc.wantRT, txt)
		}
	}

	// Mixed steps[] batch containing site + alert_rule + schedule + hosts under propose_only.
	batchArgs := `{"title":"Mixed Plans v2 batch","steps":[` +
		`{"resource_type":"site","resource_name":"v2site","action":"create","payload":{"name":"v2site","domains":["v2.local"],"static_root":"/var/www","enabled":true}},` +
		`{"resource_type":"alert_rule","action":"create","payload":{"id":"r-mix","name":"Disk High","type":"disk_high","threshold":90,"enabled":true}},` +
		`{"resource_type":"schedule","action":"create","payload":{"id":"s-mix","name":"Clean logs","task_type":"clean_logs","cron_expr":"0 4 * * *","enabled":true}},` +
		`{"resource_type":"hosts","action":"create","payload":{"ip":"10.0.0.20","hostnames":["v2.local"],"enabled":true}}` +
		`]}`
	txt, isErr := callToolJSON(t, srv, po, "keel_propose_change", batchArgs)
	if isErr {
		t.Fatalf("mixed batch propose failed: %s", txt)
	}
	if !strings.Contains(txt, `"resource_type":"batch"`) || !strings.Contains(txt, `"risk":"high"`) ||
		!strings.Contains(txt, `"alert_rule"`) || !strings.Contains(txt, `"schedule"`) || !strings.Contains(txt, `"hosts"`) {
		t.Fatalf("unexpected mixed batch plan response: %s", txt)
	}

	// Invalid Plans v2 payload is rejected cleanly via plans validation.
	if txt, isErr := callToolJSON(t, srv, po, "keel_propose_change", `{"title":"bad host","resource_type":"hosts","action":"create","payload":{"ip":"not-an-ip","hostnames":["x.local"]}}`); !isErr {
		t.Fatalf("expected invalid hosts IP rejection, got %s", txt)
	}
}

type mockProbesProvider struct{ fail bool }

func (m mockProbesProvider) ListStatuses(context.Context) (any, error) {
	if m.fail {
		return nil, errors.New("probes unavailable")
	}
	return []map[string]any{{
		"target":      map[string]any{"id": "p1", "name": "API", "type": "http"},
		"state":       "up",
		"uptime_pct":  99.5,
		"last_result": map[string]any{"latency_ms": 18, "tls_days_left": 45},
	}}, nil
}

type mockAuditVerifyProvider struct{ fail bool }

func (m mockAuditVerifyProvider) VerifyAuditChain() (any, error) {
	if m.fail {
		return nil, errors.New("verify failed")
	}
	return map[string]any{
		"ok":                     true,
		"total_events":           12,
		"chained_events":         10,
		"legacy_unhashed_events": 2,
		"head_hash":              "abcdef123456",
	}, nil
}

type mockS3BackupProvider struct{ fail bool }

func (m mockS3BackupProvider) S3Status(context.Context) (any, error) {
	if m.fail {
		return nil, errors.New("s3 status failed")
	}
	return map[string]any{
		"enabled":         true,
		"auto_upload_s3":  true,
		"bucket":          "keel-backups",
		"region":          "us-west-2",
		"access_key_id":   "AKIA1234567890EXAMPLE",
		"secret_key_name": "s3_secret_key",
		"secret_key":      "RAW-SECRET-DO-NOT-LEAK",
		"has_secret":      true,
	}, nil
}

func (m mockS3BackupProvider) ListS3Objects(context.Context) (any, error) {
	if m.fail {
		return nil, errors.New("s3 list failed")
	}
	return []map[string]any{{"key": "keel/daily.tar.gz", "size": 2048}}, nil
}

func TestMCPWave1ProbesS3AndAuditVerify(t *testing.T) {
	srv, _, _, _ := setupTestMCP(t)
	ro := auth.Identity{Scope: model.ScopeReadOnly}

	readRes := func(uri string, caller auth.Identity) (rpcResponse, string) {
		req := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":%q}}`, uri)
		r, _ := srv.Dispatch([]byte(req), caller)
		if r.Error != nil {
			return r, ""
		}
		contents := r.Result.(map[string]any)["contents"].([]map[string]any)
		return r, contents[0]["text"].(string)
	}

	// Enforce read_only scope on all 3 new resources.
	for _, uri := range []string{"keel://probes", "keel://backups/s3", "keel://audit/verify"} {
		if r, _ := readRes(uri, auth.Identity{Scope: ""}); r.Error == nil || r.Error.Code != -32001 {
			t.Errorf("empty scope on %s: expected -32001, got %+v", uri, r.Error)
		}
	}

	// Nil-safe empty JSON fallbacks.
	for _, tc := range []struct {
		uri  string
		want string
	}{
		{"keel://probes", `"targets":[]`},
		{"keel://backups/s3", `"enabled":false`},
		{"keel://audit/verify", `"configured":false`},
	} {
		r, txt := readRes(tc.uri, ro)
		if r.Error != nil || !strings.Contains(txt, tc.want) {
			t.Fatalf("nil fallback %s: err=%+v txt=%s want=%q", tc.uri, r.Error, txt, tc.want)
		}
	}

	// Attach mocks and assert content + credential masking.
	srv.SetProbes(mockProbesProvider{})
	srv.SetAuditVerify(mockAuditVerifyProvider{})
	srv.SetS3Backup(mockS3BackupProvider{})

	for _, tc := range []struct {
		uri       string
		mustHave  []string
		mustAvoid []string
	}{
		{"keel://probes", []string{`"p1"`, `"API"`, `"up"`, `"uptime_pct":99.5`, `"tls_days_left":45`}, nil},
		{"keel://backups/s3", []string{`"enabled":true`, `"auto_upload_s3":true`, `"keel-backups"`, `"AKIA****"`, `"s3_secret_key"`, `"has_secret":true`, `"keel/daily.tar.gz"`}, []string{"AKIA1234567890EXAMPLE", "RAW-SECRET-DO-NOT-LEAK"}},
		{"keel://audit/verify", []string{`"ok":true`, `"total_events":12`, `"chained_events":10`, `"head_hash":"abcdef123456"`}, nil},
	} {
		r, txt := readRes(tc.uri, ro)
		if r.Error != nil {
			t.Fatalf("%s failed: %+v", tc.uri, r.Error)
		}
		for _, want := range tc.mustHave {
			if !strings.Contains(txt, want) {
				t.Errorf("%s missing %q in %s", tc.uri, want, txt)
			}
		}
		for _, bad := range tc.mustAvoid {
			if strings.Contains(txt, bad) {
				t.Errorf("%s leaked %q in %s", tc.uri, bad, txt)
			}
		}
	}

	// Provider error paths return -32603.
	srv.SetProbes(mockProbesProvider{fail: true})
	srv.SetAuditVerify(mockAuditVerifyProvider{fail: true})
	srv.SetS3Backup(mockS3BackupProvider{fail: true})
	for _, uri := range []string{"keel://probes", "keel://backups/s3", "keel://audit/verify"} {
		if r, _ := readRes(uri, ro); r.Error == nil || r.Error.Code != -32603 {
			t.Errorf("error path %s: expected -32603, got %+v", uri, r.Error)
		}
	}
}
