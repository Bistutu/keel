package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/acme"
)

func TestPR6DatabasesAndACMERoutes(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// 1. Database drivers check
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/databases/drivers", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/databases/drivers failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Create connection with password — plaintext MUST NOT appear in response or list JSON
	const secretPass = "SuperDbSecret!9981"
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections", map[string]any{
		"name":     "local-mysql",
		"engine":   "mysql",
		"host":     "127.0.0.1",
		"port":     3306,
		"username": "root",
		"password": secretPass,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("create db connection failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretPass) {
		t.Fatal("plaintext DB password leaked in create response")
	}
	var conn struct {
		ID          string `json:"id"`
		HasPassword bool   `json:"has_password"`
	}
	_ = json.Unmarshal(resp.Data, &conn)
	if conn.ID == "" || !conn.HasPassword {
		t.Fatalf("expected non-empty ID and has_password=true, got %s", rec.Body.String())
	}

	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/databases/connections", nil, sess, "", "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secretPass) {
		t.Fatalf("list db connections failed or leaked password: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Read-only query workbench MUST block DROP TABLE
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+conn.ID+"/query", map[string]any{
		"db":          "app",
		"query":       "DROP TABLE users",
		"allow_write": false,
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "query_blocked" {
		t.Fatalf("expected 403 query_blocked for DROP TABLE, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. Delete connection
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/databases/connections/"+conn.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete db connection failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. ACME info + Cloudflare token vaulting (never leaked in response!)
	const cfTok = "cf_ut_secret_token_value_123456"
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/acme/cloudflare-token", map[string]string{
		"token": cfTok,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), cfTok) {
		t.Fatalf("set cf token failed or leaked value: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/acme/info", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"has_cloudflare_token":true`) {
		t.Fatalf("expected has_cloudflare_token=true, got %d %s", rec.Code, rec.Body.String())
	}
	if !srv.Store().HasSecret(acme.DefaultCloudflareKeyName) {
		t.Fatal("expected Cloudflare token stored in secret vault")
	}

	// 6. Operator API token MUST be rejected from session-only CF token endpoint
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name": "op-tok", "scope": "operator",
	}, sess, csrf, "")
	var tokOut struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(resp.Data, &tokOut)
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/acme/cloudflare-token", map[string]string{
		"token": "evil",
	}, nil, "", tokOut.Secret)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required on cf token for API token, got %d %s", rec.Code, rec.Body.String())
	}

	// 7. Public RFC 8555 HTTP-01 endpoint returns 404 for unknown token (no auth, no gzip)
	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/nonexistent-token", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown ACME challenge token, got %d", w.Code)
	}
	if w.Header().Get("Content-Encoding") == "gzip" {
		t.Fatal("ACME HTTP-01 challenge path must never be gzipped")
	}
}
