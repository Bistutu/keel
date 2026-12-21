package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPR7SysSecToolboxSnippetsAndAccessStats(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// 1. SSH preview validation (invalid port -> 400; valid -> 200 dry-run)
	rec, _ := doJSON(t, h, http.MethodPost, "/api/v1/security/ssh/preview", map[string]any{
		"port": 99999,
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid SSH port, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/security/ssh", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/security/ssh failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. authorized_keys rejects malformed key safely without touching ~/.ssh/authorized_keys
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/security/ssh/keys", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/security/ssh/keys failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/security/ssh/keys", map[string]string{
		"key": "not-a-valid-ssh-key\ninjected",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for malformed SSH key, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Fail2ban status + invalid IP unban rejected + sessionOnly enforcement
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/security/fail2ban", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/security/fail2ban failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/security/fail2ban/unban", map[string]string{
		"jail": "sshd", "ip": "not-an-ip",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid fail2ban IP, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/security/fail2ban/ban", map[string]string{
		"jail": "sshd;rm", "ip": "203.0.113.10",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid fail2ban ban jail, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/security/fail2ban/ban", map[string]string{
		"jail": "sshd", "ip": "not-an-ip",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid fail2ban ban IP, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/security/sessions", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/security/sessions failed: %d", rec.Code)
	}

	// Enforce sessionOnly on PUT /api/v1/security/ssh and fail2ban/unban
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name": "op-pr7", "scope": "operator",
	}, sess, csrf, "")
	var tok struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(resp.Data, &tok)
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/security/ssh", map[string]any{}, nil, "", tok.Secret)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required for API token on PUT /security/ssh, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/security/fail2ban/ban", map[string]string{
		"jail": "sshd", "ip": "203.0.113.10",
	}, nil, "", tok.Secret)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required for API token on POST /security/fail2ban/ban, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Toolbox info + hosts preview (invalid IP -> 400)
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/toolbox/info", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/toolbox/info failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/toolbox/hosts/preview", map[string]any{
		"entries": []map[string]any{
			{"ip": "999.999.999.999", "hostnames": []string{"bad.local"}, "enabled": true},
		},
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid host IP, got %d %s", rec.Code, rec.Body.String())
	}

	// 5. Quick Command Snippets CRUD + sessionOnly enforcement
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/terminal/snippets", map[string]string{
		"name": "Disk usage", "command": "df -h", "category": "system",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("create snippet failed: %d %s", rec.Code, rec.Body.String())
	}
	var sn struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp.Data, &sn)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/terminal/snippets", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "Disk usage") {
		t.Fatalf("list snippets missing created snippet: %d %s", rec.Code, rec.Body.String())
	}
	// API token may read snippets, but must be blocked from mutating them (sessionOnly=true).
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/terminal/snippets", nil, nil, "", tok.Secret)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for API token GET /terminal/snippets, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/terminal/snippets", map[string]string{
		"name": "Blocked", "command": "id",
	}, nil, "", tok.Secret)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required for API token POST /terminal/snippets, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodDelete, "/api/v1/terminal/snippets/"+sn.ID, nil, nil, "", tok.Secret)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required for API token DELETE /terminal/snippets, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/terminal/snippets/"+sn.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete snippet failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Site access-stats with mixed Nginx combined + Caddy JSON lines
	logFile := filepath.Join(t.TempDir(), "site-access.log")
	sampleLog := strings.Join([]string{
		`127.0.0.1 - - [19/Dec/2026:12:00:00 +0000] "GET /hello HTTP/1.1" 200 1234 "-" "curl/8.0"`,
		`{"ts":1700000000,"request":{"remote_ip":"10.0.0.2","method":"GET","uri":"/api"},"status":502,"size":50}`,
	}, "\n") + "\n"
	if err := os.WriteFile(logFile, []byte(sampleLog), 0o600); err != nil {
		t.Fatalf("write sample log: %v", err)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name":            "statsdemo",
		"domains":         []string{"stats.example.com"},
		"upstream":        "http://127.0.0.1:9000",
		"access_log_path": logFile,
		"enabled":         true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("save statsdemo site failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/sites/statsdemo/access-stats", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET access-stats failed: %d %s", rec.Code, rec.Body.String())
	}
	var stats struct {
		TotalRequests int `json:"total_requests"`
		Status2xx     int `json:"status_2xx"`
		Status5xx     int `json:"status_5xx"`
	}
	_ = json.Unmarshal(resp.Data, &stats)
	if stats.TotalRequests != 2 || stats.Status2xx != 1 || stats.Status5xx != 1 {
		t.Fatalf("unexpected access stats: %s", string(resp.Data))
	}

	// 7. Docker network/volume create validation (503 when daemon unavailable, 400 on bad name if available)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/networks", map[string]string{
		"name": "; rm -rf /",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 400 or 503 for bad docker network name, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/volumes", map[string]string{
		"name": "; rm -rf /",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 400 or 503 for bad docker volume name, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestV110SysSecPerStoreIsolation(t *testing.T) {
	s1 := newTestServer(t, nil)
	s2 := newTestServer(t, nil)
	t.Cleanup(func() {
		cleanupSysSecState(s1.store)
		cleanupSysSecState(s2.store)
	})

	if s1.syssecManager() == s2.syssecManager() {
		t.Fatal("expected distinct syssec.Manager instances per store")
	}
	if s1.syssecManager() != s1.syssecManager() {
		t.Fatal("expected stable syssec.Manager instance for same store")
	}
	if s1.snippetMutex() == s2.snippetMutex() {
		t.Fatal("expected distinct snippet mutexes per store")
	}
	if s1.snippetMutex() != s1.snippetMutex() {
		t.Fatal("expected stable snippet mutex for same store")
	}

	cleanupSysSecState(s1.store)
	syssecReg.mu.Lock()
	_, mgrLeft := syssecReg.byStore[s1.store]
	_, muLeft := syssecReg.snippetMu[s1.store]
	syssecReg.mu.Unlock()
	if mgrLeft || muLeft {
		t.Fatalf("expected cleanupSysSecState to remove store entries, got mgrLeft=%v muLeft=%v", mgrLeft, muLeft)
	}
}
