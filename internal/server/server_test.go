package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func doJSON(t *testing.T, handler http.Handler, method, path string, body any, headers map[string]string, cookies []*http.Cookie) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "http://keel.local"+path, rd)
	req.RemoteAddr = "127.0.0.1:54321"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func TestEndToEndLifecycleAndSecurity(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), BindAddr: "127.0.0.1:18090", Version: "0.1.0-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := srv.Handler()

	// 1. Healthz & unauth rejection
	resp, _ := doJSON(t, ts, "GET", "/healthz", nil, nil, nil)
	if resp.StatusCode != 200 || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("bad healthz: status=%d xfo=%q", resp.StatusCode, resp.Header.Get("X-Frame-Options"))
	}
	resp, _ = doJSON(t, ts, "GET", "/api/v1/overview", nil, nil, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 unauth overview, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}, nil, nil)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401 unauth mcp, got %d", resp.StatusCode)
	}

	// 2. First-run setup
	resp, raw := doJSON(t, ts, "POST", "/api/v1/auth/setup", map[string]string{"username": "admin", "password": "SuperStrong!Password"}, nil, nil)
	if resp.StatusCode != 201 {
		t.Fatalf("setup failed: %d %s", resp.StatusCode, raw)
	}
	cookies := resp.Cookies()
	var setupEnv struct {
		Data struct {
			CSRFToken string `json:"csrf_token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &setupEnv)
	csrf := map[string]string{"X-Keel-CSRF": setupEnv.Data.CSRFToken}

	// 3. CSRF rejection on mutation without header
	site := map[string]any{
		"name": "blog", "domains": []string{"blog.example.com"}, "upstream": "http://127.0.0.1:8080", "auto_https": true, "enabled": true,
	}
	resp, _ = doJSON(t, ts, "POST", "/api/v1/sites", site, nil, cookies)
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 without CSRF, got %d", resp.StatusCode)
	}

	// 4. Create site with CSRF & verify Caddyfile written
	resp, raw = doJSON(t, ts, "POST", "/api/v1/sites", site, csrf, cookies)
	if resp.StatusCode != 200 {
		t.Fatalf("create site failed: %d %s", resp.StatusCode, raw)
	}
	caddy, err := os.ReadFile(filepath.Join(srv.Store().DataDir(), "reverse-proxy", "Caddyfile"))
	if err != nil || !strings.Contains(string(caddy), "blog.example.com") {
		t.Fatalf("expected Caddyfile generated, got %q err=%v", caddy, err)
	}

	// 5. Simulate SSH drift -> detect -> adopt
	siteAbs := filepath.Join(srv.Store().DataDir(), "sites", "blog.json")
	_ = os.WriteFile(siteAbs, []byte(`{"name":"blog","domains":["drift.example.com"],"upstream":"http://127.0.0.1:9090","auto_https":true,"enabled":true}`), 0o640)
	resp, raw = doJSON(t, ts, "GET", "/api/v1/drift", nil, nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "sites/blog.json") {
		t.Fatalf("expected drift detected: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, ts, "POST", "/api/v1/drift/adopt", map[string]string{"path": "sites/blog.json"}, csrf, cookies)
	if resp.StatusCode != 200 {
		t.Fatalf("adopt drift failed: %d %s", resp.StatusCode, raw)
	}

	// 6. Propose-only AI token via /mcp cannot directly mutate /api/v1/sites, can submit Change Plan
	resp, raw = doJSON(t, ts, "POST", "/api/v1/tokens", map[string]string{"name": "cursor-ai", "scope": "propose_only"}, csrf, cookies)
	if resp.StatusCode != 201 {
		t.Fatalf("create token failed: %d %s", resp.StatusCode, raw)
	}
	var tokEnv struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	_ = json.Unmarshal(raw, &tokEnv)
	bearer := map[string]string{"Authorization": "Bearer " + tokEnv.Data.Secret}

	resp, _ = doJSON(t, ts, "POST", "/api/v1/sites", site, bearer, nil)
	if resp.StatusCode != 403 {
		t.Fatalf("propose_only token must get 403 on direct POST /sites, got %d", resp.StatusCode)
	}
	resp, raw = doJSON(t, ts, "POST", "/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name": "keel_propose_change",
			"arguments": map[string]any{
				"title": "Add API site", "resource_type": "site", "resource_name": "api", "action": "create",
				"payload": map[string]any{"name": "api", "domains": []string{"api.example.com"}, "upstream": "http://127.0.0.1:5000", "auto_https": true, "enabled": true},
			},
		},
	}, bearer, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "pending") {
		t.Fatalf("mcp propose failed: %d %s", resp.StatusCode, raw)
	}
	var mcpResp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	_ = json.Unmarshal(raw, &mcpResp)
	var createdPlan struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(mcpResp.Result.Content[0].Text), &createdPlan)
	if createdPlan.ID == "" {
		t.Fatalf("expected plan id from mcp: %s", raw)
	}

	// Admin approves plan -> site api now exists!
	resp, raw = doJSON(t, ts, "POST", "/api/v1/plans/"+createdPlan.ID+"/approve", nil, csrf, cookies)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"applied"`) {
		t.Fatalf("approve plan failed: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, ts, "GET", "/api/v1/sites/api", nil, nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "api.example.com") {
		t.Fatalf("expected site api after approval: %d %s", resp.StatusCode, raw)
	}

	// 7. Security probes: traversal & shell injection & auth dir access
	resp, _ = doJSON(t, ts, "GET", "/api/v1/files/content?path=../../etc/passwd", nil, nil, cookies)
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 for path traversal, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, "GET", "/api/v1/files/content?path=auth/admin.json", nil, nil, cookies)
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 for auth dir read, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, "POST", "/api/v1/console/exec", map[string]string{"command": "uptime; id"}, csrf, cookies)
	if resp.StatusCode != 403 {
		t.Fatalf("expected 403 for shell injection in safe mode, got %d", resp.StatusCode)
	}

	// 8. SPA index served with CSP + gzip + ETag 304 on JS assets
	resp, raw = doJSON(t, ts, "GET", "/", nil, nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "Keel") || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("bad SPA response: status=%d len=%d csp=%q", resp.StatusCode, len(raw), resp.Header.Get("Content-Security-Policy"))
	}
	resp, _ = doJSON(t, ts, "GET", "/js/app.js", nil, map[string]string{"Accept-Encoding": "gzip"}, nil)
	etag := resp.Header.Get("ETag")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Encoding") != "gzip" || etag == "" {
		t.Fatalf("expected gzip + ETag on /js/app.js: status=%d ce=%q etag=%q", resp.StatusCode, resp.Header.Get("Content-Encoding"), etag)
	}
	resp, _ = doJSON(t, ts, "GET", "/js/app.js", nil, map[string]string{"If-None-Match": etag}, nil)
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified for matching ETag, got %d", resp.StatusCode)
	}

	// 9. Topology, history, sessions, password rotation, and webhook secret-target guard
	resp, raw = doJSON(t, ts, "GET", "/api/v1/topology", nil, nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "drift.example.com") {
		t.Fatalf("topology failed: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, ts, "GET", "/api/v1/host/history", nil, nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), "cpu_percent") {
		t.Fatalf("host history failed: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, ts, "GET", "/api/v1/auth/sessions", nil, nil, cookies)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"current":true`) {
		t.Fatalf("sessions list failed: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, ts, "PUT", "/api/v1/settings", map[string]any{
		"proxy_engine": "caddy", "bind_addr": "127.0.0.1:18090", "deadman_seconds": 60,
		"git_sync": true, "language": "zh", "instance_name": "Keel",
		"webhook_url": "https://hooks.a.example/notify", "webhook_secret": "s3cr3t",
	}, csrf, cookies)
	if resp.StatusCode != 200 || strings.Contains(string(raw), "s3cr3t") {
		t.Fatalf("save webhook settings failed or leaked secret: %d %s", resp.StatusCode, raw)
	}
	resp, _ = doJSON(t, ts, "PUT", "/api/v1/settings", map[string]any{
		"proxy_engine": "caddy", "bind_addr": "127.0.0.1:18090", "deadman_seconds": 60,
		"git_sync": true, "language": "zh", "instance_name": "Keel",
		"webhook_url": "https://evil.example/steal", "webhook_secret": "********",
	}, csrf, cookies)
	if resp.StatusCode != 400 {
		t.Fatalf("expected 400 refusing masked secret reuse on changed webhook_url, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, ts, "POST", "/api/v1/auth/password", map[string]string{
		"current_password": "SuperStrong!Password", "new_password": "EvenStronger!Password2",
	}, csrf, cookies)
	if resp.StatusCode != 200 {
		t.Fatalf("password change failed: %d", resp.StatusCode)
	}
}

func BenchmarkOverviewCached(b *testing.B) {
	srv, err := New(Config{DataDir: b.TempDir(), BindAddr: "127.0.0.1:18090", Version: "1.0.0"})
	if err != nil {
		b.Fatal(err)
	}
	defer srv.Close()
	_, sess, _, err := srv.auth.SetupAdmin("admin", "StrongPass!2026")
	if err != nil {
		b.Fatal(err)
	}
	h := srv.Handler()
	req := httptest.NewRequest("GET", "http://keel.local/api/v1/overview", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sess})
	// Warm caches once.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			b.Fatalf("unexpected code %d", rec.Code)
		}
	}
}
