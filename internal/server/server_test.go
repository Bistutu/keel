package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type apiResp struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func newTestServer(t *testing.T, cfgMod func(*Config)) *Server {
	t.Helper()
	cfg := Config{
		DataDir:        t.TempDir(),
		BindAddr:       "127.0.0.1:18090",
		AllowShell:     false,
		DeadmanSeconds: 30,
		Version:        "1.0.1-test",
	}
	if cfgMod != nil {
		cfgMod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func doJSON(t *testing.T, h http.Handler, method, target string, body any, cookie *http.Cookie, csrf, bearer string) (*httptest.ResponseRecorder, apiResp) {
	t.Helper()
	var buf io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		buf = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, buf)
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-Keel-CSRF", csrf)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out apiResp
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func setupAdmin(t *testing.T, h http.Handler, setupToken string) (*http.Cookie, string) {
	t.Helper()
	payload := map[string]string{
		"username": "admin",
		"password": "StrongPassword!2026",
	}
	if setupToken != "" {
		payload["setup_token"] = setupToken
	}
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/auth/setup", payload, nil, "", "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("setup failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var data struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(resp.Data, &data); err != nil {
		t.Fatalf("unmarshal setup data: %v", err)
	}
	var sess *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sess = c
			break
		}
	}
	if sess == nil || data.CSRFToken == "" {
		t.Fatalf("missing session cookie or csrf token")
	}
	return sess, data.CSRFToken
}

func TestFullWorkflowAndSecurityBoundaries(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()

	// 1. Healthz unauthenticated & un-gzipped even with Accept-Encoding: gzip
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status=%d", rec.Code)
	}
	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Fatalf("healthz must not be gzipped")
	}
	if rec.Header().Get("X-Request-Id") == "" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers on /healthz")
	}

	// 2. Setup -> logout CSRF check -> login
	sess, csrf := setupAdmin(t, h, "")
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/auth/logout", nil, sess, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout without CSRF must return 403, got %d", rec.Code)
	}

	// 3. Site preview, save, drift detect & adopt, revision rollback
	sitePayload := map[string]any{
		"name":       "blog",
		"domains":    []string{"blog.example.com"},
		"upstream":   "http://127.0.0.1:4321",
		"auto_https": true,
		"enabled":    true,
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", sitePayload, sess, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mutation without CSRF must return 403, got %d", rec.Code)
	}
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/sites/preview", map[string]any{"site": sitePayload, "action": "create"}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("preview site failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/sites", sitePayload, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("save site failed: %d %s", rec.Code, rec.Body.String())
	}
	var savedSite struct {
		Revision struct {
			ID string `json:"id"`
		} `json:"revision"`
	}
	_ = json.Unmarshal(resp.Data, &savedSite)

	// Simulate SSH drift
	siteAbs := filepath.Join(srv.Store().DataDir(), "sites", "blog.json")
	origBytes, err := os.ReadFile(siteAbs)
	if err != nil {
		t.Fatalf("read blog.json: %v", err)
	}
	if err := os.WriteFile(siteAbs, append(origBytes, []byte("\n")...), 0o640); err != nil {
		t.Fatalf("tamper blog.json: %v", err)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/drift", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "sites/blog.json") {
		t.Fatalf("expected drift on sites/blog.json: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/drift/adopt", map[string]string{"path": "sites/blog.json"}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("adopt drift failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/revisions/"+savedSite.Revision.ID+"/rollback", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("rollback failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Firewall apply & confirm
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/firewall", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get firewall failed: %d", rec.Code)
	}
	var fwResp struct {
		State struct {
			Revision        int    `json:"revision"`
			Enabled         bool   `json:"enabled"`
			DefaultInbound  string `json:"default_inbound"`
			DefaultOutbound string `json:"default_outbound"`
			ProtectedPorts  []int  `json:"protected_ports"`
			Rules           []any  `json:"rules"`
		} `json:"state"`
	}
	_ = json.Unmarshal(resp.Data, &fwResp)
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/firewall", map[string]any{
		"state":             fwResp.State,
		"expected_revision": fwResp.State.Revision,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("apply firewall failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/firewall/confirm", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("confirm firewall failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Token scoping: propose_only, read_only, operator (sessionOnly enforcement!)
	mkTok := func(name, scope string) string {
		rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
			"name": name, "scope": scope, "expires_in_days": 30,
		}, sess, csrf, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("create token %s failed: %d %s", name, rec.Code, rec.Body.String())
		}
		var out struct {
			Secret string `json:"secret"`
		}
		_ = json.Unmarshal(resp.Data, &out)
		return out.Secret
	}
	proposeTok := mkTok("ai-proposer", "propose_only")
	opTok := mkTok("ci-operator", "operator")
	roTok := mkTok("ro-viewer", "read_only")
	sensTok := mkTok("env-reader", "read_sensitive")

	// propose_only cannot mutate live sites
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", sitePayload, nil, "", proposeTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("propose_only must not mutate sites directly, got %d", rec.Code)
	}
	// operator token cannot hit session-only endpoints
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/tokens"},
		{http.MethodPut, "/api/v1/settings"},
		{http.MethodGet, "/api/v1/users"},
		{http.MethodPost, "/api/v1/console/exec"},
		{http.MethodGet, "/api/v1/terminal/ws"},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, map[string]any{}, nil, "", opTok)
		if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
			t.Fatalf("operator token on %s %s expected 403 session_required, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Secret .env scoping via stack + file manager
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/stacks", map[string]any{
		"name":         "demo",
		"compose_yaml": "services:\n  app:\n    image: alpine:3.20\n",
		"env":          map[string]string{"DB_PASS": "super-secret-value"},
		"enabled":      true,
	}, sess, csrf, "")
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/content?path=stacks/demo/.env", nil, nil, "", roTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read_only token must not read .env, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/content?path=stacks/demo/.env", nil, nil, "", sensTok)
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "super-secret-value") {
		t.Fatalf("read_sensitive token should read .env, got %d %s", rec.Code, rec.Body.String())
	}

	// 6. Malformed JSON must return 400 (never silently ignored!)
	badReq := httptest.NewRequest(http.MethodPost, "/api/v1/backups/run", strings.NewReader("{bad json"))
	badReq.AddCookie(sess)
	badReq.Header.Set("X-Keel-CSRF", csrf)
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON on backups/run must return 400, got %d", badRec.Code)
	}

	// 7. Logs SSE validates source BEFORE sending 200 text/event-stream
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/logs/stream?source=invalid:..", nil, sess, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid SSE log source must return 400, got %d", rec.Code)
	}

	// 8. Console blocks shell injection & Terminal WS returns 403 shell_disabled
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/console/exec", map[string]string{"command": "date; id"}, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("console must block shell injection when allow_shell=false, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/terminal/ws", nil, sess, "", "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "shell_disabled" {
		t.Fatalf("terminal ws expected 403 shell_disabled, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestNonLoopbackRequiresSetupToken(t *testing.T) {
	srv := newTestServer(t, func(c *Config) {
		c.BindAddr = "0.0.0.0:18090"
	})
	if srv.SetupToken() == "" {
		t.Fatalf("expected auto-generated setup token on non-loopback bind")
	}
	h := srv.Handler()
	rec, _ := doJSON(t, h, http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin", "password": "StrongPassword!2026",
	}, nil, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without setup token, got %d", rec.Code)
	}
	setupAdmin(t, h, srv.SetupToken())
}

func TestFileManagerJailAndConflict(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Protected & traversal paths must be blocked
	for _, p := range []string{
		"../../etc/passwd",
		"./auth/admin.json",
		"sites/../auth/admin.json",
		"secrets/webhook_secret",
		"settings/config.json",
		"/etc/passwd",
	} {
		rec, _ := doJSON(t, h, http.MethodGet, "/api/v1/files/content?path="+p, nil, sess, "", "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for path %q, got %d %s", p, rec.Code, rec.Body.String())
		}
	}

	// Symlink escape must be blocked
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("outside"), 0o600)
	_ = os.Symlink(outside, filepath.Join(srv.Store().DataDir(), "escape.txt"))
	rec, _ := doJSON(t, h, http.MethodGet, "/api/v1/files/content?path=escape.txt", nil, sess, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for symlink escape, got %d", rec.Code)
	}

	// Write -> read -> conflict with stale expected_sha256 -> chmod rejects setuid
	rec, resp := doJSON(t, h, http.MethodPut, "/api/v1/files/content", map[string]string{
		"path": "notes/hello.txt", "content": "v1",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("write file failed: %d %s", rec.Code, rec.Body.String())
	}
	var wOut struct {
		SHA256 string `json:"sha256"`
	}
	_ = json.Unmarshal(resp.Data, &wOut)

	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/files/content", map[string]string{
		"path": "notes/hello.txt", "content": "v2", "expected_sha256": strings.Repeat("0", 64),
	}, sess, csrf, "")
	if rec.Code != http.StatusConflict || resp.Error.Code != "revision_conflict" {
		t.Fatalf("expected 409 revision_conflict, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/chmod", map[string]string{
		"path": "notes/hello.txt", "mode": "4755",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("setuid chmod must be rejected, got %d", rec.Code)
	}

	// Multipart upload + download
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("path", "notes")
	fw, _ := mw.CreateFormFile("file", "up.txt")
	_, _ = fw.Write([]byte("uploaded-data"))
	_ = mw.Close()
	upReq := httptest.NewRequest(http.MethodPost, "/api/v1/files/upload", &buf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.AddCookie(sess)
	upReq.Header.Set("X-Keel-CSRF", csrf)
	upRec := httptest.NewRecorder()
	h.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("upload failed: %d %s", upRec.Code, upRec.Body.String())
	}
	if wOut.SHA256 == "" {
		t.Fatalf("expected sha256 on write")
	}
}

func TestFeaturesAndSPAGzipRace(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Capabilities, dashboard snapshot, metrics history, search, apps
	for _, path := range []string{
		"/api/v1/meta/capabilities",
		"/api/v1/dashboard/snapshot?range=1h",
		"/api/v1/metrics/history?range=10m",
		"/api/v1/search?q=nginx",
		"/api/v1/apps",
		"/api/v1/apps/nginx",
		"/api/v1/processes?limit=5",
		"/api/v1/schedules/preview?expr=*/5+*+*+*+*",
		"/api/v1/logs/sources",
	} {
		rec, resp := doJSON(t, h, http.MethodGet, path, nil, sess, "", "")
		if rec.Code != http.StatusOK || !resp.OK {
			t.Fatalf("GET %s failed: %d %s", path, rec.Code, rec.Body.String())
		}
	}

	// Self-signed cert create -> list -> delete
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/certs/self-signed", map[string]any{
		"name": "localdev", "hosts": []string{"localhost", "127.0.0.1"}, "days": 30,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("self-signed cert failed: %d %s", rec.Code, rec.Body.String())
	}
	var cert struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp.Data, &cert)
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/certs/"+cert.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete cert failed: %d %s", rec.Code, rec.Body.String())
	}

	// Audit CSV export + users RBAC
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/audit/export?format=csv", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/csv") {
		t.Fatalf("audit csv export failed: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/users", map[string]string{
		"username": "viewer1", "password": "ViewerPassword!1", "role": "viewer",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create user failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/users/viewer1", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete user failed: %d %s", rec.Code, rec.Body.String())
	}

	// Concurrent SPA static requests + 304 must NOT race or emit Content-Encoding: gzip
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/css/app.css", nil)
			req.Header.Set("Accept-Encoding", "gzip")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if etag := rec.Header().Get("ETag"); etag != "" {
				req2 := httptest.NewRequest(http.MethodGet, "/css/app.css", nil)
				req2.Header.Set("Accept-Encoding", "gzip")
				req2.Header.Set("If-None-Match", etag)
				rec2 := httptest.NewRecorder()
				h.ServeHTTP(rec2, req2)
				if rec2.Code == http.StatusNotModified && rec2.Header().Get("Content-Encoding") == "gzip" {
					t.Errorf("304 response must not set Content-Encoding: gzip")
				}
			}
		}()
	}
	wg.Wait()

	// Missing static asset must return 404 (not 200 index.html)
	rec, _ = doJSON(t, h, http.MethodGet, "/js/does-not-exist.js", nil, nil, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing .js asset must return 404, got %d", rec.Code)
	}
}

func TestStaticAssetETagFastPath(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()

	// Initial GET returns 200 with ETag.
	req := httptest.NewRequest(http.MethodGet, "/css/app.css", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /css/app.css status=%d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("missing ETag header")
	}

	// Conditional GET returns 304 without gzip or body.
	req304 := httptest.NewRequest(http.MethodGet, "/css/app.css", nil)
	req304.Header.Set("If-None-Match", etag)
	req304.Header.Set("Accept-Encoding", "gzip")
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", rec304.Code)
	}
	if rec304.Header().Get("ETag") != etag {
		t.Fatalf("304 missing matching ETag: %q", rec304.Header().Get("ETag"))
	}
	if rec304.Header().Get("Content-Encoding") == "gzip" {
		t.Fatal("304 must not set Content-Encoding: gzip")
	}
	if rec304.Body.Len() != 0 {
		t.Fatalf("304 must have empty body, got %d bytes", rec304.Body.Len())
	}

	// HEAD returns 200 with ETag, Content-Length, and empty body.
	reqHead := httptest.NewRequest(http.MethodHead, "/css/app.css", nil)
	reqHead.Header.Set("Accept-Encoding", "gzip")
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK {
		t.Fatalf("HEAD /css/app.css status=%d", recHead.Code)
	}
	if recHead.Header().Get("ETag") != etag || recHead.Header().Get("Content-Encoding") == "gzip" {
		t.Fatalf("HEAD unexpected headers: etag=%q enc=%q", recHead.Header().Get("ETag"), recHead.Header().Get("Content-Encoding"))
	}
	if recHead.Body.Len() != 0 {
		t.Fatalf("HEAD must have empty body, got %d bytes", recHead.Body.Len())
	}
}

func TestPR5FilesParityAndBilingualCatalog(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Seed two files inside notes/
	for _, fn := range []string{"a.txt", "b.txt"} {
		rec, _ := doJSON(t, h, http.MethodPut, "/api/v1/files/content", map[string]string{
			"path": "notes/" + fn, "content": "hello " + fn,
		}, sess, csrf, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("seed %s failed: %d %s", fn, rec.Code, rec.Body.String())
		}
	}

	// Batch soft-delete -> hidden from listing -> appears in trash -> restore
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "delete", "paths": []string{"notes/a.txt"},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("batch delete failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/trash?root=data", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "notes/a.txt") {
		t.Fatalf("trash list missing notes/a.txt: %d %s", rec.Code, rec.Body.String())
	}
	var trash []struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp.Data, &trash)
	if len(trash) != 1 {
		t.Fatalf("expected 1 trash item, got %d", len(trash))
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/trash/restore", map[string]string{
		"root": "data", "id": trash[0].ID,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("trash restore failed: %d %s", rec.Code, rec.Body.String())
	}

	// .keel-trash hidden from root listing and cannot be read directly
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files?root=data", nil, sess, "", "")
	if rec.Code != http.StatusOK || strings.Contains(string(resp.Data), ".keel-trash") {
		t.Fatalf(".keel-trash must be hidden from root listing: %s", rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/content?root=data&path=.keel-trash/x", nil, sess, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("direct trash read must return 403, got %d", rec.Code)
	}

	// Soft-delete again then empty trash
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "delete", "paths": []string{"notes/a.txt"},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("batch delete 2 failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files/trash?root=data", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("empty trash failed: %d %s", rec.Code, rec.Body.String())
	}

	// Archive (.zip and .tar.gz) & extract round-trip
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/archive", map[string]any{
		"root": "data", "paths": []string{"notes/b.txt"}, "output": "notes/bundle.tar.gz",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("archive tar.gz failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/extract", map[string]any{
		"root": "data", "path": "notes/bundle.tar.gz", "dest": "notes/unpacked",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("extract tar.gz failed: %d %s", rec.Code, rec.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(srv.Store().DataDir(), "notes", "unpacked", "b.txt")); err != nil || string(got) != "hello b.txt" {
		t.Fatalf("extracted content mismatch: got=%q err=%v", string(got), err)
	}

	// Zip-slip entry ("../evil.txt") MUST be rejected with 403
	evilZipPath := filepath.Join(srv.Store().DataDir(), "notes", "evil.zip")
	evilFile, err := os.Create(evilZipPath)
	if err != nil {
		t.Fatalf("create evil.zip: %v", err)
	}
	zw := zip.NewWriter(evilFile)
	w, _ := zw.Create("../evil.txt")
	_, _ = w.Write([]byte("pwned"))
	_ = zw.Close()
	_ = evilFile.Close()
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/extract", map[string]any{
		"root": "data", "path": "notes/evil.zip", "dest": "notes/unpacked2",
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "path_escape" {
		t.Fatalf("zip-slip must return 403 path_escape, got %d %s", rec.Code, rec.Body.String())
	}

	// SSRF-blocked remote fetch (loopback + cloud metadata)
	for _, badURL := range []string{"http://127.0.0.1:80/secret", "http://169.254.169.254/latest/meta-data/"} {
		rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/fetch", map[string]string{
			"root": "data", "url": badURL, "dest": "notes/fetched.bin",
		}, sess, csrf, "")
		if rec.Code != http.StatusForbidden || resp.Error.Code != "ssrf_blocked" {
			t.Fatalf("fetch %s expected 403 ssrf_blocked, got %d %s", badURL, rec.Code, rec.Body.String())
		}
	}

	// Bilingual catalog ?lang=en must return zero CJK characters in summary/description
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/apps?lang=en", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/apps?lang=en failed: %d %s", rec.Code, rec.Body.String())
	}
	var catResp struct {
		Apps []struct {
			ID          string `json:"id"`
			Summary     string `json:"summary"`
			Description string `json:"description"`
		} `json:"apps"`
	}
	_ = json.Unmarshal(resp.Data, &catResp)
	if len(catResp.Apps) < 24 {
		t.Fatalf("expected >= 24 apps in catalog, got %d", len(catResp.Apps))
	}
	for _, a := range catResp.Apps {
		for _, r := range a.Summary + a.Description {
			if r >= 0x4E00 && r <= 0x9FFF {
				t.Fatalf("app %s leaked CJK char %q in lang=en mode", a.ID, r)
			}
		}
	}
}

func TestWSComputeAcceptRFC6455Vector(t *testing.T) {
	// RFC 6455 Section 1.3 official test vector.
	got := computeWSAccept("dGhlIHNhbXBsZSBub25jZQ==")
	want := "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got != want {
		t.Fatalf("computeWSAccept = %q, want %q", got, want)
	}
}

func TestMinGzipBytesAndVersionedAssetCaching(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()

	// Tiny JSON (< 1 KiB) must NOT be gzip-compressed.
	reqSmall := httptest.NewRequest(http.MethodGet, "/api/v1/auth/status", nil)
	reqSmall.Header.Set("Accept-Encoding", "gzip")
	recSmall := httptest.NewRecorder()
	h.ServeHTTP(recSmall, reqSmall)
	if recSmall.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/status status=%d", recSmall.Code)
	}
	if recSmall.Body.Len() >= minGzipBytes {
		t.Fatalf("expected small response < %d bytes, got %d", minGzipBytes, recSmall.Body.Len())
	}
	if enc := recSmall.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("tiny JSON (%d B) must not be gzip-encoded, got Content-Encoding=%q", recSmall.Body.Len(), enc)
	}

	// Versioned JS/CSS (?v=) must emit immutable Cache-Control and gzip large payloads.
	reqVer := httptest.NewRequest(http.MethodGet, "/css/app.css?v=2.1.0", nil)
	reqVer.Header.Set("Accept-Encoding", "gzip")
	recVer := httptest.NewRecorder()
	h.ServeHTTP(recVer, reqVer)
	if recVer.Code != http.StatusOK {
		t.Fatalf("GET /css/app.css?v=2.1.0 status=%d", recVer.Code)
	}
	if got := recVer.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("versioned CSS Cache-Control = %q, want immutable", got)
	}
	if recVer.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("large CSS should be gzip-encoded, got %q", recVer.Header().Get("Content-Encoding"))
	}
	etag := recVer.Header().Get("ETag")

	// Versioned 304 preserves immutable Cache-Control without gzip.
	req304 := httptest.NewRequest(http.MethodGet, "/css/app.css?v=2.1.0", nil)
	req304.Header.Set("Accept-Encoding", "gzip")
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("expected 304, got %d", rec304.Code)
	}
	if got := rec304.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("versioned 304 Cache-Control = %q, want immutable", got)
	}
	if rec304.Header().Get("Content-Encoding") != "" {
		t.Fatalf("304 must not set Content-Encoding")
	}

	// Unversioned JS/CSS keeps no-cache; index.html keeps no-store even with ?v=.
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/css/app.css", "no-cache"},
		{"/js/app.js", "no-cache"},
		{"/js/app.js?v=2.1.0", "public, max-age=31536000, immutable"},
		{"/index.html?v=2.1.0", "no-store"},
		{"/vendor/xterm/LICENSE", "public, max-age=86400"},
		{"/vendor/xterm/LICENSE?v=6.0.0", "public, max-age=86400"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.path, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != tc.want {
			t.Fatalf("GET %s Cache-Control = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestTrustedProxyMiddlewareReflectsSettingsSave(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	probe := func() (string, bool) {
		var gotIP string
		var gotHTTPS bool
		mw := srv.trustedProxyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotIP = clientIP(r)
			gotHTTPS = isHTTPS(r)
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/probe", nil)
		req.RemoteAddr = "10.0.0.5:43210"
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.5")
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		return gotIP, gotHTTPS
	}

	if ip, https := probe(); ip != "10.0.0.5" || https {
		t.Fatalf("before trusted_proxies save: got ip=%q https=%v, want 10.0.0.5/false", ip, https)
	}

	rec, resp := doJSON(t, h, http.MethodPut, "/api/v1/settings", map[string]any{
		"proxy_engine":    "caddy",
		"deadman_seconds": 60,
		"language":        "en",
		"trusted_proxies": []string{"10.0.0.0/8"},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("PUT /api/v1/settings failed: %d %s", rec.Code, rec.Body.String())
	}

	if ip, https := probe(); ip != "203.0.113.9" || !https {
		t.Fatalf("after trusted_proxies save: got ip=%q https=%v, want 203.0.113.9/true", ip, https)
	}

	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/settings", map[string]any{
		"proxy_engine":    "caddy",
		"deadman_seconds": 60,
		"language":        "en",
		"trusted_proxies": []string{},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("PUT /api/v1/settings clear failed: %d %s", rec.Code, rec.Body.String())
	}

	if ip, https := probe(); ip != "10.0.0.5" || https {
		t.Fatalf("after clearing trusted_proxies: got ip=%q https=%v, want 10.0.0.5/false", ip, https)
	}
}
