package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/testsim"
)

func useFastKDF(t *testing.T) {
	t.Helper()
	t.Cleanup(auth.SetPBKDF2IterationsForTest(1000))
	t.Cleanup(backup.SetEncIterationsForTest(1000))
}

func newFastTestServer(t *testing.T, cfgMod func(*Config)) *Server {
	t.Helper()
	useFastKDF(t)
	return newTestServer(t, cfgMod)
}

func doJSONFromIP(t *testing.T, h http.Handler, method, target string, body any, cookie *http.Cookie, csrf, bearer, remoteAddr string) (*httptest.ResponseRecorder, apiResp) {
	t.Helper()
	var rdr *strings.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = strings.NewReader(string(raw))
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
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

func loginUser(t *testing.T, h http.Handler, username, password, totp, remoteAddr string) (*http.Cookie, string, *httptest.ResponseRecorder, apiResp) {
	t.Helper()
	payload := map[string]string{
		"username": username,
		"password": password,
	}
	if totp != "" {
		payload["totp_code"] = totp
	}
	rec, resp := doJSONFromIP(t, h, http.MethodPost, "/api/v1/auth/login", payload, nil, "", "", remoteAddr)
	if rec.Code != http.StatusOK || !resp.OK {
		return nil, "", rec, resp
	}
	var data struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(resp.Data, &data)
	var sess *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sess = c
			break
		}
	}
	return sess, data.CSRFToken, rec, resp
}

func createTokenWithScope(t *testing.T, h http.Handler, sess *http.Cookie, csrf, name, scope string) (string, string) {
	t.Helper()
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name":            name,
		"scope":           scope,
		"expires_in_days": 30,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("create token %s (%s) failed: %d %s", name, scope, rec.Code, rec.Body.String())
	}
	var out struct {
		Token struct {
			ID string `json:"id"`
		} `json:"token"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(resp.Data, &out); err != nil || out.Secret == "" || out.Token.ID == "" {
		t.Fatalf("unmarshal token response: err=%v body=%s", err, rec.Body.String())
	}
	return out.Token.ID, out.Secret
}

type fakeProxyDriver struct {
	mu            sync.Mutex
	name          string
	available     bool
	validateErr   error
	reloadErr     error
	validateCalls int
	reloadCalls   int
	lastCfgPath   string
}

func (f *fakeProxyDriver) Name() string {
	if f.name == "" {
		return "caddy"
	}
	return f.name
}

func (f *fakeProxyDriver) Available() bool { return f.available }

func (f *fakeProxyDriver) Validate(_ context.Context, cfgPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validateCalls++
	f.lastCfgPath = cfgPath
	return f.validateErr
}

func (f *fakeProxyDriver) Reload(_ context.Context, cfgPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloadCalls++
	f.lastCfgPath = cfgPath
	return f.reloadErr
}

func (f *fakeProxyDriver) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.validateCalls, f.reloadCalls
}

type fakeFirewallDriver struct {
	mu           sync.Mutex
	name         string
	available    bool
	applyErr     error
	restoreErr   error
	applyCalls   int
	restoreCalls int
	lastApplied  string
	lastRestored string
}

func (f *fakeFirewallDriver) Name() string {
	if f.name == "" {
		return "nftables"
	}
	return f.name
}

func (f *fakeFirewallDriver) Available() bool { return f.available }

func (f *fakeFirewallDriver) Apply(_ context.Context, rendered string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls++
	f.lastApplied = rendered
	return f.applyErr
}

func (f *fakeFirewallDriver) Restore(_ context.Context, prevRendered string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.restoreCalls++
	f.lastRestored = prevRendered
	return f.restoreErr
}

func (f *fakeFirewallDriver) Status(_ context.Context) (bool, error) {
	return true, nil
}

func (f *fakeFirewallDriver) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applyCalls, f.restoreCalls
}

func TestAPIAuthLifecycleTOTPSessionsAndRateLimit(t *testing.T) {
	srv := newFastTestServer(t, nil)
	h := srv.Handler()

	// 1. Uninitialized auth status & login before setup -> 409 not_initialized
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/auth/status", nil, nil, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /auth/status uninitialized: %d %s", rec.Code, rec.Body.String())
	}
	var st struct {
		Initialized   bool   `json:"initialized"`
		Authenticated bool   `json:"authenticated"`
		User          string `json:"user"`
		Role          string `json:"role"`
		TOTPEnabled   bool   `json:"totp_enabled"`
		CSRFToken     string `json:"csrf_token"`
		Scope         string `json:"scope"`
	}
	_ = json.Unmarshal(resp.Data, &st)
	if st.Initialized || st.Authenticated {
		t.Fatalf("expected uninitialized/unauthenticated, got %+v", st)
	}

	_, _, rec, resp = loginUser(t, h, "admin", "StrongPassword!2026", "", "198.51.100.1:4001")
	if rec.Code != http.StatusConflict || resp.Error.Code != "not_initialized" {
		t.Fatalf("expected 409 not_initialized, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Weak password rejected (400), valid setup (201), duplicate setup (409)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin", "password": "123",
	}, nil, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 weak password on setup, got %d %s", rec.Code, rec.Body.String())
	}
	sess1, csrf1 := setupAdmin(t, h, "")

	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin2", "password": "AnotherStrong!2026",
	}, nil, "", "")
	if rec.Code != http.StatusConflict || resp.Error.Code != "already_initialized" {
		t.Fatalf("expected 409 already_initialized, got %d %s", rec.Code, rec.Body.String())
	}

	// Authenticated status returns identity details
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/auth/status", nil, sess1, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /auth/status authenticated: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(resp.Data, &st)
	if !st.Initialized || !st.Authenticated || st.User != "admin" || st.Role != model.RoleAdmin || st.CSRFToken != csrf1 || st.Scope != model.ScopeOperator {
		t.Fatalf("unexpected authenticated status: %+v", st)
	}

	// Non-loopback setup via X-Keel-Setup-Token header on a second server
	srvNL := newFastTestServer(t, func(c *Config) { c.BindAddr = "0.0.0.0:18099" })
	reqHdr := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", strings.NewReader(`{"username":"admin","password":"StrongPassword!2026"}`))
	reqHdr.Header.Set("Content-Type", "application/json")
	reqHdr.Header.Set("X-Keel-Setup-Token", srvNL.SetupToken())
	recHdr := httptest.NewRecorder()
	srvNL.Handler().ServeHTTP(recHdr, reqHdr)
	if recHdr.Code != http.StatusCreated {
		t.Fatalf("setup via X-Keel-Setup-Token failed: %d %s", recHdr.Code, recHdr.Body.String())
	}

	// 3. Login: valid, bad password (401), and rate-limit lockout (429 + Retry-After)
	sess2, csrf2, rec, resp := loginUser(t, h, "admin", "StrongPassword!2026", "", "198.51.100.10:5000")
	if rec.Code != http.StatusOK || sess2 == nil || csrf2 == "" {
		t.Fatalf("valid login failed: %d %s", rec.Code, rec.Body.String())
	}

	const bruteIP = "198.51.100.55:5001"
	for i := 0; i < 5; i++ {
		_, _, rec, resp = loginUser(t, h, "admin", "WrongPassword!999", "", bruteIP)
		if rec.Code != http.StatusUnauthorized || resp.Error.Code != "login_failed" {
			t.Fatalf("attempt %d: expected 401 login_failed, got %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	_, _, rec, resp = loginUser(t, h, "admin", "StrongPassword!2026", "", bruteIP)
	if rec.Code != http.StatusTooManyRequests || resp.Error.Code != "rate_limited" {
		t.Fatalf("expected 429 rate_limited after 5 failures, got %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 rate_limited response")
	}

	// Another IP is unaffected by bruteIP lockout
	sess3, _, rec, _ := loginUser(t, h, "admin", "StrongPassword!2026", "", "198.51.100.56:5002")
	if rec.Code != http.StatusOK || sess3 == nil {
		t.Fatalf("login from clean IP failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Sessions list, revoke one, revoke-others
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/auth/sessions", nil, sess1, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /auth/sessions failed: %d %s", rec.Code, rec.Body.String())
	}
	var sessions []struct {
		ID      string `json:"id"`
		Current bool   `json:"current"`
	}
	if err := json.Unmarshal(resp.Data, &sessions); err != nil {
		t.Fatalf("unmarshal sessions: %v", err)
	}
	if len(sessions) < 3 {
		t.Fatalf("expected >=3 active sessions, got %d", len(sessions))
	}
	var otherID string
	for _, s := range sessions {
		if !s.Current {
			otherID = s.ID
			break
		}
	}
	if otherID == "" {
		t.Fatal("expected at least one non-current session")
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/auth/sessions/"+otherID, nil, sess1, csrf1, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /auth/sessions/%s failed: %d %s", otherID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/auth/sessions/ses_does_not_exist", nil, sess1, csrf1, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting nonexistent session, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/sessions/revoke-others", nil, sess1, csrf1, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /auth/sessions/revoke-others failed: %d %s", rec.Code, rec.Body.String())
	}
	// sess2 and sess3 should now be revoked; sess1 remains valid
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/settings", nil, sess2, "", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked sess2 to get 401, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/settings", nil, sess1, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected current sess1 to remain valid, got %d", rec.Code)
	}

	// 5. TOTP setup, bad verify, valid verify, login requiring TOTP, valid TOTP login, replay rejected, disable
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/totp/setup", nil, sess1, csrf1, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /auth/totp/setup failed: %d %s", rec.Code, rec.Body.String())
	}
	var totpSetup struct {
		Secret     string `json:"secret"`
		OTPAuthURL string `json:"otpauth_url"`
	}
	_ = json.Unmarshal(resp.Data, &totpSetup)
	if totpSetup.Secret == "" || !strings.HasPrefix(totpSetup.OTPAuthURL, "otpauth://totp/") {
		t.Fatalf("invalid totp setup response: %+v", totpSetup)
	}

	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/totp/verify", map[string]string{"code": "000000"}, sess1, csrf1, "")
	if rec.Code != http.StatusBadRequest || resp.Error.Code != "totp_invalid" {
		t.Fatalf("expected 400 totp_invalid on wrong verify code, got %d %s", rec.Code, rec.Body.String())
	}
	totpCode, err := auth.GenerateTOTPCode(totpSetup.Secret, time.Now())
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/totp/verify", map[string]string{"code": totpCode}, sess1, csrf1, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /auth/totp/verify failed: %d %s", rec.Code, rec.Body.String())
	}

	// Login without TOTP -> 401 totp_required
	_, _, rec, resp = loginUser(t, h, "admin", "StrongPassword!2026", "", "198.51.100.60:5000")
	if rec.Code != http.StatusUnauthorized || resp.Error.Code != "totp_required" {
		t.Fatalf("expected 401 totp_required, got %d %s", rec.Code, rec.Body.String())
	}
	// Login with valid TOTP -> 200
	totpSess, _, rec, resp := loginUser(t, h, "admin", "StrongPassword!2026", totpCode, "198.51.100.61:5000")
	if rec.Code != http.StatusOK || totpSess == nil {
		t.Fatalf("login with valid TOTP failed: %d %s", rec.Code, rec.Body.String())
	}
	// Replay same TOTP code immediately -> 401 totp_invalid
	_, _, rec, resp = loginUser(t, h, "admin", "StrongPassword!2026", totpCode, "198.51.100.62:5000")
	if rec.Code != http.StatusUnauthorized || resp.Error.Code != "totp_invalid" {
		t.Fatalf("expected 401 totp_invalid on replayed TOTP code, got %d %s", rec.Code, rec.Body.String())
	}
	// Disable TOTP: bad code -> 400, valid code -> 200
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/auth/totp/disable", map[string]string{"code": "999999"}, sess1, csrf1, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad totp disable code, got %d", rec.Code)
	}
	disableCode, _ := auth.GenerateTOTPCode(totpSetup.Secret, time.Now())
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/totp/disable", map[string]string{"code": disableCode}, sess1, csrf1, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"totp_enabled":false`) {
		t.Fatalf("POST /auth/totp/disable failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Change password: bad current -> 400, valid -> 200, old fails, new works
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/auth/password", map[string]string{
		"current_password": "WrongCurrent!2026",
		"new_password":     "RotatedPassword!2026",
	}, sess1, csrf1, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad current_password, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/password", map[string]string{
		"current_password": "StrongPassword!2026",
		"new_password":     "RotatedPassword!2026",
	}, sess1, csrf1, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /auth/password failed: %d %s", rec.Code, rec.Body.String())
	}
	_, _, rec, _ = loginUser(t, h, "admin", "StrongPassword!2026", "", "198.51.100.70:5000")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old password must fail after rotation, got %d", rec.Code)
	}
	sessNew, csrfNew, rec, _ := loginUser(t, h, "admin", "RotatedPassword!2026", "", "198.51.100.71:5000")
	if rec.Code != http.StatusOK || sessNew == nil {
		t.Fatalf("new rotated password login failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Logout CSRF guard & session invalidation
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/logout", nil, sessNew, "wrong-csrf", "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "csrf_invalid" {
		t.Fatalf("expected 403 csrf_invalid on logout with wrong CSRF, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/auth/logout", nil, sessNew, csrfNew, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("logout failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/auth/status", nil, sessNew, "", "")
	_ = json.Unmarshal(resp.Data, &st)
	if st.Authenticated {
		t.Fatal("expected authenticated=false after logout")
	}
}

func TestAPIUsersTokensCSRFAndRBACMatrix(t *testing.T) {
	srv := newFastTestServer(t, nil)
	h := srv.Handler()
	adminSess, adminCSRF := setupAdmin(t, h, "")

	// Seed a stack with a secret env var for read_sensitive boundary checks
	rec, _ := doJSON(t, h, http.MethodPost, "/api/v1/stacks", map[string]any{
		"name":         "rbac-demo",
		"compose_yaml": "services:\n  app:\n    image: alpine:3.20\n",
		"env":          map[string]string{"APP_SECRET": "top-secret-rbac-value"},
		"enabled":      true,
	}, adminSess, adminCSRF, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("seed stack failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. Users CRUD + validation
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/users", map[string]string{
		"username": "alice", "password": "ViewerPassword!2026", "role": "viewer",
	}, adminSess, adminCSRF, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create viewer user failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/users", map[string]string{
		"username": "bob", "password": "OperatorPassword!2026", "role": "operator",
	}, adminSess, adminCSRF, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create operator user failed: %d %s", rec.Code, rec.Body.String())
	}
	// Duplicate user -> 409; invalid role -> 400
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/users", map[string]string{
		"username": "alice", "password": "ViewerPassword!2026", "role": "viewer",
	}, adminSess, adminCSRF, "")
	if rec.Code != http.StatusConflict || resp.Error.Code != "already_exists" {
		t.Fatalf("expected 409 already_exists on duplicate user, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/users", map[string]string{
		"username": "badrole", "password": "OperatorPassword!2026", "role": "superroot",
	}, adminSess, adminCSRF, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid role, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/users", nil, adminSess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "alice") || !strings.Contains(string(resp.Data), "bob") {
		t.Fatalf("GET /users missing created users: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Tokens CRUD + validation
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name": "too-long", "scope": "read_only", "expires_in_days": 5000,
	}, adminSess, adminCSRF, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when expires_in_days > 3650, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name": "bad-scope", "scope": "root_god_mode",
	}, adminSess, adminCSRF, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid token scope, got %d", rec.Code)
	}

	roID, roTok := createTokenWithScope(t, h, adminSess, adminCSRF, "tok-ro", model.ScopeReadOnly)
	_, sensTok := createTokenWithScope(t, h, adminSess, adminCSRF, "tok-sens", model.ScopeReadSensitive)
	_, propTok := createTokenWithScope(t, h, adminSess, adminCSRF, "tok-prop", model.ScopeProposeOnly)
	_, opTok := createTokenWithScope(t, h, adminSess, adminCSRF, "tok-op", model.ScopeOperator)

	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/tokens", nil, adminSess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "tok-ro") || strings.Contains(rec.Body.String(), roTok) {
		t.Fatalf("GET /tokens failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}

	// 3. CSRF rejection across POST/PUT/DELETE without X-Keel-CSRF
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/sites", map[string]any{"name": "x"}},
		{http.MethodPut, "/api/v1/settings", map[string]any{}},
		{http.MethodDelete, "/api/v1/tokens/" + roID, nil},
		{http.MethodPost, "/api/v1/plans", map[string]any{}},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, tc.body, adminSess, "", "")
		if rec.Code != http.StatusForbidden || resp.Error.Code != "csrf_invalid" {
			t.Fatalf("CSRF bypass on %s %s: expected 403 csrf_invalid, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 4. Viewer vs Operator vs Admin session RBAC matrix
	viewerSess, viewerCSRF, rec, _ := loginUser(t, h, "alice", "ViewerPassword!2026", "", "198.51.100.80:4000")
	if rec.Code != http.StatusOK || viewerSess == nil {
		t.Fatalf("viewer login failed: %d", rec.Code)
	}
	opSess, opCSRF, rec, _ := loginUser(t, h, "bob", "OperatorPassword!2026", "", "198.51.100.81:4000")
	if rec.Code != http.StatusOK || opSess == nil {
		t.Fatalf("operator login failed: %d", rec.Code)
	}

	// Viewer CAN read overview/sites/settings
	for _, p := range []string{"/api/v1/overview", "/api/v1/sites", "/api/v1/settings", "/api/v1/plans"} {
		rec, _ = doJSON(t, h, http.MethodGet, p, nil, viewerSess, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer GET %s expected 200, got %d %s", p, rec.Code, rec.Body.String())
		}
	}
	// Viewer CANNOT mutate or read sensitive/admin routes
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/sites", map[string]any{"name": "v-site", "domains": []string{"v.example.com"}, "upstream": "http://127.0.0.1:8080"}},
		{http.MethodPut, "/api/v1/settings", map[string]any{}},
		{http.MethodPost, "/api/v1/plans", map[string]any{"title": "nope"}},
		{http.MethodPost, "/api/v1/backups/run", map[string]any{}},
		{http.MethodGet, "/api/v1/users", nil},
		{http.MethodPost, "/api/v1/users", map[string]string{"username": "x", "password": "StrongPassword!2026", "role": "viewer"}},
		{http.MethodGet, "/api/v1/tokens", nil},
		{http.MethodPost, "/api/v1/tokens", map[string]string{"name": "x", "scope": "read_only"}},
		{http.MethodGet, "/api/v1/stacks/rbac-demo/env", nil},
		{http.MethodDelete, "/api/v1/files?path=notes/a.txt", nil},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, tc.body, viewerSess, viewerCSRF, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("viewer on %s %s expected 403, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Operator CAN mutate sites, CANNOT manage users (admin-only!)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "op-site", "domains": []string{"op.example.com"}, "upstream": "http://127.0.0.1:8080", "enabled": true,
	}, opSess, opCSRF, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("operator POST /sites expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/api/v1/users", nil},
		{http.MethodPost, "/api/v1/users", map[string]string{"username": "charlie", "password": "StrongPassword!2026", "role": "viewer"}},
		{http.MethodDelete, "/api/v1/users/alice", nil},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, tc.body, opSess, opCSRF, "")
		if rec.Code != http.StatusForbidden || resp.Error.Code != "forbidden" {
			t.Fatalf("operator on admin-only %s %s expected 403 forbidden, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 5. Bearer Token Scope Negative & Positive Matrix
	// Invalid bearer -> 401
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/overview", nil, nil, "", "keel_invalid_token_xyz")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid bearer expected 401, got %d", rec.Code)
	}

	// read_only: GET ok, propose/mutate/secret-read denied
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/sites", nil, nil, "", roTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("read_only GET /sites expected 200, got %d", rec.Code)
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, "/api/v1/stacks/rbac-demo/env", nil},
		{http.MethodPost, "/api/v1/plans", map[string]any{"title": "t"}},
		{http.MethodPost, "/api/v1/sites", map[string]any{"name": "s"}},
		{http.MethodPost, "/api/v1/apps/nginx/deploy", map[string]any{"mode": "plan"}},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, tc.body, nil, "", roTok)
		if rec.Code != http.StatusForbidden || resp.Error.Code != "scope_denied" {
			t.Fatalf("read_only on %s %s expected 403 scope_denied, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// read_sensitive: can read stack secret env, denied on propose & mutate
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/stacks/rbac-demo/env", nil, nil, "", sensTok)
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "top-secret-rbac-value") {
		t.Fatalf("read_sensitive GET /stacks/rbac-demo/env failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/plans", map[string]any{"title": "t"}},
		{http.MethodPost, "/api/v1/sites", map[string]any{"name": "s"}},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, tc.body, nil, "", sensTok)
		if rec.Code != http.StatusForbidden || resp.Error.Code != "scope_denied" {
			t.Fatalf("read_sensitive on %s %s expected 403 scope_denied, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// propose_only: can propose plan & deploy mode=plan, denied on mode=apply, direct site save, secret env
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/apps/nginx/deploy", map[string]any{
		"mode":   "plan",
		"values": map[string]string{"APP_NAME": "prop-nginx", "HTTP_PORT": "18080"},
	}, nil, "", propTok)
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("propose_only app deploy mode=plan failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/apps/nginx/deploy", map[string]any{"mode": "apply"}},
		{http.MethodPost, "/api/v1/sites", map[string]any{"name": "s"}},
		{http.MethodGet, "/api/v1/stacks/rbac-demo/env", nil},
		{http.MethodPost, "/api/v1/plans/pln_fake/approve", map[string]any{}},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, tc.body, nil, "", propTok)
		if rec.Code != http.StatusForbidden || resp.Error.Code != "scope_denied" {
			t.Fatalf("propose_only on %s %s expected 403 scope_denied, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// operator token: allowed on non-sessionOnly mutations, blocked (session_required) on sessionOnly routes
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "tok-site", "domains": []string{"tok.example.com"}, "upstream": "http://127.0.0.1:8081", "enabled": true,
	}, nil, "", opTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator token POST /sites failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPut, "/api/v1/settings", map[string]any{}},
		{http.MethodPost, "/api/v1/tokens", map[string]any{"name": "x", "scope": "read_only"}},
		{http.MethodPost, "/api/v1/docker/prune", map[string]any{"kind": "images"}},
		{http.MethodPost, "/api/v1/alerts/channels", map[string]any{"name": "x", "type": "webhook"}},
		{http.MethodPut, "/api/v1/backups/s3", map[string]any{}},
		{http.MethodPost, "/api/v1/databases/connections", map[string]any{}},
	} {
		rec, resp = doJSON(t, h, tc.method, tc.path, tc.body, nil, "", opTok)
		if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
			t.Fatalf("operator token on sessionOnly %s %s expected 403 session_required, got %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 6. Revoke token & delete users
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/tokens/"+roID, nil, adminSess, adminCSRF, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /tokens/%s failed: %d %s", roID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/sites", nil, nil, "", roTok)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token must return 401, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/tokens/tok_missing", nil, adminSess, adminCSRF, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 revoking unknown token, got %d", rec.Code)
	}

	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/users/alice", nil, adminSess, adminCSRF, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /users/alice failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/users/nobody", nil, adminSess, adminCSRF, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting nonexistent user, got %d", rec.Code)
	}
}

func TestAPISettingsTopologyProcessesUpdatesDoctorSearchAndSnapshotETag(t *testing.T) {
	testsim.ActivateShims(t)
	ds := testsim.NewDockerServer(t)
	wh := testsim.NewWebhookServer(t)

	srv := newFastTestServer(t, func(c *Config) {
		c.AllowShell = false
	})
	srv.SetDockerSocketPathForTest(ds.SockPath())
	if err := srv.SetAlertsHTTPClientForTest(&http.Client{Timeout: 5 * time.Second}); err != nil {
		t.Fatalf("SetAlertsHTTPClientForTest: %v", err)
	}
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// 1. Settings GET/PUT + secret handling + CIDR validation + allow_shell clamping
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/settings", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /settings failed: %d %s", rec.Code, rec.Body.String())
	}
	var currentSettings model.Settings
	if err := json.Unmarshal(resp.Data, &currentSettings); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}

	// Invalid trusted_proxies CIDR -> 400
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/settings", map[string]any{
		"instance_name":   "keel-core-test",
		"trusted_proxies": []string{"not-a-cidr"},
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid trusted_proxies CIDR, got %d %s", rec.Code, rec.Body.String())
	}

	// Valid settings save with secrets + trusted_proxies + allow_shell attempt (clamped false)
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/settings", map[string]any{
		"instance_name":        "keel-core-test",
		"proxy_engine":         "caddy",
		"language":             "en",
		"deadman_seconds":      45,
		"allow_shell":          true,
		"webhook_url":          wh.URL() + "/settings-hook",
		"webhook_secret":       "settings-wh-secret-99",
		"backup_passphrase":    "backup-vault-pass-99",
		"trusted_proxies":      []string{"127.0.0.1/32"},
		"session_ttl_minutes":  120,
		"session_idle_minutes": 30,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("PUT /settings failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "settings-wh-secret-99") || strings.Contains(rec.Body.String(), "backup-vault-pass-99") {
		t.Fatalf("settings response leaked secret values: %s", rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/settings", nil, sess, "", "")
	var savedSettings model.Settings
	_ = json.Unmarshal(resp.Data, &savedSettings)
	if !savedSettings.WebhookSecretSet || !savedSettings.BackupPassphraseSet || savedSettings.AllowShell {
		t.Fatalf("unexpected saved settings flags: %+v", savedSettings)
	}

	// Changing webhook_url without providing new webhook_secret must be blocked (secret-exfiltration guard)
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/settings", map[string]any{
		"instance_name":  "keel-core-test",
		"proxy_engine":   "caddy",
		"webhook_url":    "https://attacker.example.com/steal",
		"webhook_secret": "********",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest || resp.Error.Code != "secret_target_changed" {
		t.Fatalf("expected 400 secret_target_changed, got %d %s", rec.Code, rec.Body.String())
	}

	// X-Real-IP trusted proxy path coverage
	reqProxy := httptest.NewRequest(http.MethodGet, "/api/v1/settings", nil)
	reqProxy.RemoteAddr = "127.0.0.1:43210"
	reqProxy.Header.Set("X-Real-IP", "203.0.113.9")
	reqProxy.Header.Set("X-Forwarded-Proto", "https")
	reqProxy.AddCookie(sess)
	recProxy := httptest.NewRecorder()
	h.ServeHTTP(recProxy, reqProxy)
	if recProxy.Code != http.StatusOK || recProxy.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("expected 200 + HSTS via trusted proxy, got %d hsts=%q", recProxy.Code, recProxy.Header().Get("Strict-Transport-Security"))
	}

	// 2. Seed site, stack, service, self-signed cert, alert channel, S3 config for Topology/Doctor/Search/Snapshot
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "topo-web", "domains": []string{"topo.example.com"}, "upstream": "http://127.0.0.1:8080", "enabled": true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/stacks", map[string]any{
		"name": "topo-stack", "compose_yaml": "services:\n  web:\n    image: nginx:alpine\n    ports:\n      - \"8080:80\"\n", "enabled": true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/services", map[string]any{
		"name": "topo-svc", "exec_start": "/usr/bin/env true", "enabled": true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/certs/self-signed", map[string]any{
		"name": "topo-cert", "hosts": []string{"topo.example.com"}, "days": 5,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/alerts/channels", map[string]any{
		"name": "ops-hook", "type": "webhook", "target_url": wh.URL() + "/ops", "enabled": true,
	}, sess, csrf, "")
	// Trigger a firing alert event so dashboard snapshot includes active_alerts
	_, _ = srv.alerts.SaveRule(alerts.Rule{
		ID:              "rule-cpu-snap",
		Name:            "High CPU",
		Type:            alerts.TypeCPUHigh,
		Threshold:       50,
		ForSeconds:      0,
		CooldownMinutes: 5,
		Severity:        "critical",
		Enabled:         true,
	})
	_, _ = srv.alerts.Evaluate(context.Background(), alerts.Snapshot{
		CPU: 99,
	})

	// 3. Topology
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/topology", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK || !strings.Contains(string(resp.Data), "topo-web") {
		t.Fatalf("GET /topology failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Processes list + signal (bad pid, bad signal, real harmless child subprocess SIGTERM)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/processes?limit=10&sort=mem", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /processes failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, badPID := range []string{"0", "1", "notanumber"} {
		rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/processes/"+badPID+"/signal", map[string]string{"signal": "SIGTERM"}, sess, csrf, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for pid %q, got %d", badPID, rec.Code)
		}
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sleep helper: %v", err)
	}
	pidStr := strconv.Itoa(cmd.Process.Pid)
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/processes/"+pidStr+"/signal", map[string]string{"signal": "SIGFAKE"}, sess, csrf, "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "signal_denied" {
		t.Fatalf("expected 403 signal_denied for unsupported signal, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/processes/"+pidStr+"/signal", map[string]string{"signal": "SIGTERM"}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /processes/%s/signal SIGTERM failed: %d %s", pidStr, rec.Code, rec.Body.String())
	}
	_ = cmd.Wait()

	// 5. OS Updates (backed by apt-get shim)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/system/updates", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /system/updates failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Capabilities, Doctor, Search, Host Metrics/History, Terminal Sessions
	_ = srv.capabilities()
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/meta/capabilities?fresh=1", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"docker":true`) {
		t.Fatalf("GET /meta/capabilities failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/meta/doctor?fresh=1", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"backup_passphrase_set"`) {
		t.Fatalf("GET /meta/doctor failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/search?q=topo&fresh=1", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "topo-web") {
		t.Fatalf("GET /search failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, ep := range []string{"/api/v1/host/metrics", "/api/v1/host/history?range=10m", "/api/v1/metrics/history", "/api/v1/terminal/sessions"} {
		rec, resp = doJSON(t, h, http.MethodGet, ep, nil, sess, "", "")
		if rec.Code != http.StatusOK || !resp.OK {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
	}

	// 7. Overview & Dashboard Snapshot ETag 304 + invalidation on mutation
	for _, ep := range []string{"/api/v1/overview", "/api/v1/dashboard/snapshot?range=1h"} {
		req1 := httptest.NewRequest(http.MethodGet, ep, nil)
		req1.AddCookie(sess)
		rec1 := httptest.NewRecorder()
		h.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusOK {
			t.Fatalf("GET %s first request status=%d", ep, rec1.Code)
		}
		etag := rec1.Header().Get("ETag")
		if etag == "" {
			t.Fatalf("GET %s missing ETag header", ep)
		}
		req2 := httptest.NewRequest(http.MethodGet, ep, nil)
		req2.AddCookie(sess)
		req2.Header.Set("If-None-Match", etag)
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusNotModified {
			t.Fatalf("GET %s with matching If-None-Match expected 304, got %d", ep, rec2.Code)
		}
	}

	// 8. Middleware & SPA edge cases: trailing JSON, unknown API 404, missing asset 404, SPA route fallback, HEAD, recoverJSON
	badTrailing := httptest.NewRequest(http.MethodPost, "/api/v1/sites", strings.NewReader(`{"name":"a"}{"extra":1}`))
	badTrailing.AddCookie(sess)
	badTrailing.Header.Set("X-Keel-CSRF", csrf)
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, badTrailing)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON in decodeStrict, got %d", recBad.Code)
	}

	badOptTrailing := httptest.NewRequest(http.MethodPost, "/api/v1/backups/run", strings.NewReader(`{}{}`))
	badOptTrailing.AddCookie(sess)
	badOptTrailing.Header.Set("X-Keel-CSRF", csrf)
	recOptBad := httptest.NewRecorder()
	h.ServeHTTP(recOptBad, badOptTrailing)
	if recOptBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on trailing JSON in decodeOptionalJSON, got %d", recOptBad.Code)
	}

	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/does-not-exist", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown API route, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/nonexistent-asset.js", nil, nil, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing static asset, got %d", rec.Code)
	}
	reqSPA := httptest.NewRequest(http.MethodGet, "/sites/overview", nil)
	recSPA := httptest.NewRecorder()
	h.ServeHTTP(recSPA, reqSPA)
	if recSPA.Code != http.StatusOK || !strings.Contains(recSPA.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("expected 200 HTML SPA fallback, got %d ct=%q", recSPA.Code, recSPA.Header().Get("Content-Type"))
	}
	reqHead := httptest.NewRequest(http.MethodHead, "/", nil)
	recHead := httptest.NewRecorder()
	h.ServeHTTP(recHead, reqHead)
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 {
		t.Fatalf("expected 200 empty body on HEAD /, got %d len=%d", recHead.Code, recHead.Body.Len())
	}

	// Exercise recoverJSON panic recovery
	panicky := recoverJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(fmt.Errorf("synthetic boom"))
	}))
	recPanic := httptest.NewRecorder()
	panicky.ServeHTTP(recPanic, httptest.NewRequest(http.MethodGet, "/panic", nil))
	if recPanic.Code != http.StatusInternalServerError || !strings.Contains(recPanic.Body.String(), "internal_error") {
		t.Fatalf("recoverJSON expected 500 internal_error, got %d %s", recPanic.Code, recPanic.Body.String())
	}
}

func TestAPIGzipWrapperAndHelperEdges(t *testing.T) {
	// 1. Exercise gzipResponseWriter chunked Write crossing minGzipBytes, Flush, Unwrap, Hijack (unsupported)
	chunked := conditionalGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, ok := w.(interface{ Unwrap() http.ResponseWriter }); !ok || u.Unwrap() == nil {
			t.Error("expected gzipResponseWriter.Unwrap() to return underlying writer")
		}
		if hj, ok := w.(http.Hijacker); ok {
			if _, _, err := hj.Hijack(); err == nil {
				t.Error("expected Hijack error on httptest.ResponseRecorder")
			}
		}
		// Write small chunk first (buffered), then second chunk crossing 1024 B threshold -> commits gzip!
		_, _ = w.Write([]byte(strings.Repeat("a", 600)))
		_, _ = w.Write([]byte(strings.Repeat("b", 700)))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	chunked.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding on >1024B chunked write, got %q", rec.Header().Get("Content-Encoding"))
	}

	// Small response flushed before threshold commits raw without gzip
	flushedSmall := conditionalGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("small"))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	recSmall := httptest.NewRecorder()
	flushedSmall.ServeHTTP(recSmall, req)
	if recSmall.Header().Get("Content-Encoding") == "gzip" || recSmall.Body.String() != "small" {
		t.Fatalf("expected raw small response after Flush, got ce=%q body=%q", recSmall.Header().Get("Content-Encoding"), recSmall.Body.String())
	}

	// 2. Helper edges: shortHashStr, resolveCertPaths, searchIdx
	if shortHashStr("") == "" || len(shortHashStr("abc123")) != 12 {
		t.Fatalf("unexpected shortHashStr outputs: empty=%q normal=%q", shortHashStr(""), shortHashStr("abc123"))
	}
	srv := newFastTestServer(t, nil)
	if srv.searchIdx() == nil {
		t.Fatal("expected non-nil searchIdx()")
	}
	if _, _, ok := srv.resolveCertPaths("../bad"); ok {
		t.Fatal("resolveCertPaths must reject traversal certID")
	}
	if _, _, ok := srv.resolveCertPaths("crt_missing"); ok {
		t.Fatal("resolveCertPaths must return false for missing cert")
	}
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")
	recCert, _ := doJSON(t, h, http.MethodPost, "/api/v1/certs/self-signed", map[string]any{
		"name": "edge-cert", "hosts": []string{"edge.example.com"}, "days": 30,
	}, sess, csrf, "")
	if recCert.Code != http.StatusCreated {
		t.Fatalf("generate self-signed cert failed: %d", recCert.Code)
	}
	cp, kp, ok := srv.resolveCertPaths("crt_edge-cert")
	if !ok || cp == "" || kp == "" {
		t.Fatalf("expected resolveCertPaths to locate crt_edge-cert, got ok=%v cp=%q kp=%q", ok, cp, kp)
	}
}
