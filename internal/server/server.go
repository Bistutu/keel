package server

import (
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/auth"
	"github.com/keel-panel/keel/internal/backup"
	"github.com/keel-panel/keel/internal/diff"
	"github.com/keel-panel/keel/internal/firewall"
	"github.com/keel-panel/keel/internal/mcp"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/plans"
	"github.com/keel-panel/keel/internal/proxy"
	"github.com/keel-panel/keel/internal/runtime"
	"github.com/keel-panel/keel/internal/store"
	"github.com/keel-panel/keel/internal/sysinfo"
	"github.com/keel-panel/keel/internal/topology"
	"github.com/keel-panel/keel/web"
)

const sessionCookieName = "keel_session"

type Config struct {
	DataDir        string
	BindAddr       string
	AllowShell     bool
	DeadmanSeconds int
	Version        string
}

type Server struct {
	cfg      Config
	store    *store.Store
	auth     *auth.Manager
	proxy    *proxy.Manager
	runtime  *runtime.Manager
	firewall *firewall.Manager
	backup   *backup.Manager
	plans    *plans.Manager
	mcp      *mcp.Server
	sampler  *sysinfo.Sampler
	mux      *http.ServeMux
	limiter  *loginLimiter
	assetSum map[string]string
}

type loginLimiter struct {
	mu       sync.Mutex
	failures map[string]loginAttempt
}

type loginAttempt struct {
	count int
	until time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{failures: make(map[string]loginAttempt)}
}

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a, ok := l.failures[ip]
	if !ok {
		return true
	}
	if time.Now().After(a.until) {
		delete(l.failures, ip)
		return true
	}
	return a.count < 8
}

func (l *loginLimiter) recordFail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.failures[ip]
	a.count++
	if a.count >= 5 {
		a.until = time.Now().Add(time.Duration(a.count-4) * 15 * time.Second)
	} else {
		a.until = time.Now().Add(time.Minute)
	}
	l.failures[ip] = a
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
}

func New(cfg Config) (*Server, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "./data"
	}
	if cfg.BindAddr == "" {
		cfg.BindAddr = "127.0.0.1:8090"
	}
	if cfg.DeadmanSeconds < 10 {
		cfg.DeadmanSeconds = 60
	}
	if cfg.Version == "" {
		cfg.Version = "1.0.0"
	}

	st, err := store.New(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	am := auth.New(st)
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	bm := backup.New(st)
	pm := plans.New(st, pr, rt, fw)
	mc := mcp.New(st, pr, rt, fw, pm, cfg.Version, cfg.BindAddr)
	sampler := sysinfo.NewSampler()
	sampler.Start(3 * time.Second)
	bm.StartScheduler()

	s := &Server{
		cfg:      cfg,
		store:    st,
		auth:     am,
		proxy:    pr,
		runtime:  rt,
		firewall: fw,
		backup:   bm,
		plans:    pm,
		mcp:      mc,
		sampler:  sampler,
		mux:      http.NewServeMux(),
		limiter:  newLoginLimiter(),
		assetSum: make(map[string]string),
	}
	s.registerRoutes()
	return s, nil
}

func (s *Server) Store() *store.Store { return s.store }
func (s *Server) Close() error {
	s.sampler.Close()
	s.backup.Close()
	s.firewall.Close()
	return nil
}

func (s *Server) Handler() http.Handler {
	return securityHeaders(gzipMiddleware(s.mux))
}

var gzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) { return g.gz.Write(p) }
func (g *gzipResponseWriter) Flush() {
	_ = g.gz.Flush()
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			strings.HasPrefix(r.URL.Path, "/api/v1/logs/stream") ||
			strings.HasSuffix(r.URL.Path, "/download") {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Add("Vary", "Accept-Encoding")
		gz := gzipPool.Get().(*gzip.Writer)
		gz.Reset(w)
		defer func() {
			_ = gz.Close()
			gzipPool.Put(gz)
		}()
		next.ServeHTTP(&gzipResponseWriter{ResponseWriter: w, gz: gz}, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	m := s.mux

	// Liveness (unauthenticated)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "ok", "version": s.cfg.Version})
	})

	// HTTP MCP JSON-RPC 2.0 (Bearer token required!)
	m.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		raw := bearerToken(r)
		id, ok := s.auth.ValidateAPIToken(raw)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized", "valid Bearer keel_ API token required for /mcp")
			return
		}
		s.mcp.HandleHTTP(w, r, id)
	})

	// Auth endpoints
	m.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	m.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	m.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	m.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	m.HandleFunc("POST /api/v1/auth/totp/setup", s.withAuth(model.ScopeOperator, true, s.handleTOTPSetup))
	m.HandleFunc("POST /api/v1/auth/totp/verify", s.withAuth(model.ScopeOperator, true, s.handleTOTPVerify))
	m.HandleFunc("POST /api/v1/auth/totp/disable", s.withAuth(model.ScopeOperator, true, s.handleTOTPDisable))
	m.HandleFunc("POST /api/v1/auth/password", s.withAuth(model.ScopeOperator, true, s.handleChangePassword))
	m.HandleFunc("GET /api/v1/auth/sessions", s.withAuth(model.ScopeOperator, true, s.handleListSessions))
	m.HandleFunc("DELETE /api/v1/auth/sessions/{id}", s.withAuth(model.ScopeOperator, true, s.handleRevokeSession))
	m.HandleFunc("POST /api/v1/auth/sessions/revoke-others", s.withAuth(model.ScopeOperator, true, s.handleRevokeOtherSessions))

	// Tokens
	m.HandleFunc("GET /api/v1/tokens", s.withAuth(model.ScopeOperator, false, s.handleListTokens))
	m.HandleFunc("POST /api/v1/tokens", s.withAuth(model.ScopeOperator, false, s.handleCreateToken))
	m.HandleFunc("DELETE /api/v1/tokens/{id}", s.withAuth(model.ScopeOperator, false, s.handleRevokeToken))

	// Overview, metrics, history, topology
	m.HandleFunc("GET /api/v1/overview", s.withAuth(model.ScopeReadOnly, false, s.handleOverview))
	m.HandleFunc("GET /api/v1/host/metrics", s.withAuth(model.ScopeReadOnly, false, func(w http.ResponseWriter, r *http.Request, id auth.Identity) {
		writeOK(w, http.StatusOK, s.sampler.Latest())
	}))
	m.HandleFunc("GET /api/v1/host/history", s.withAuth(model.ScopeReadOnly, false, func(w http.ResponseWriter, r *http.Request, id auth.Identity) {
		writeOK(w, http.StatusOK, s.sampler.History())
	}))
	m.HandleFunc("GET /api/v1/topology", s.withAuth(model.ScopeReadOnly, false, s.handleTopology))

	// Sites
	m.HandleFunc("GET /api/v1/sites", s.withAuth(model.ScopeReadOnly, false, s.handleListSites))
	m.HandleFunc("POST /api/v1/sites/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewSite))
	m.HandleFunc("POST /api/v1/sites", s.withAuth(model.ScopeOperator, false, s.handleSaveSite))
	m.HandleFunc("GET /api/v1/sites/{name}", s.withAuth(model.ScopeReadOnly, false, s.handleGetSite))
	m.HandleFunc("PUT /api/v1/sites/{name}", s.withAuth(model.ScopeOperator, false, s.handleSaveSite))
	m.HandleFunc("DELETE /api/v1/sites/{name}", s.withAuth(model.ScopeOperator, false, s.handleDeleteSite))
	m.HandleFunc("POST /api/v1/sites/{name}/probe", s.withAuth(model.ScopeReadOnly, false, s.handleProbeSite))
	m.HandleFunc("GET /api/v1/sites/{name}/revisions", s.withAuth(model.ScopeReadOnly, false, s.handleSiteRevisions))

	// Compose stacks
	m.HandleFunc("GET /api/v1/stacks", s.withAuth(model.ScopeReadOnly, false, s.handleListStacks))
	m.HandleFunc("POST /api/v1/stacks/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewStack))
	m.HandleFunc("POST /api/v1/stacks", s.withAuth(model.ScopeOperator, false, s.handleSaveStack))
	m.HandleFunc("GET /api/v1/stacks/{name}", s.withAuth(model.ScopeReadOnly, false, s.handleGetStack))
	m.HandleFunc("PUT /api/v1/stacks/{name}", s.withAuth(model.ScopeOperator, false, s.handleSaveStack))
	m.HandleFunc("DELETE /api/v1/stacks/{name}", s.withAuth(model.ScopeOperator, false, s.handleDeleteStack))
	m.HandleFunc("POST /api/v1/stacks/{name}/action", s.withAuth(model.ScopeOperator, false, s.handleStackAction))
	m.HandleFunc("POST /api/v1/stacks/{name}/adopt", s.withAuth(model.ScopeOperator, false, s.handleStackAdopt))
	m.HandleFunc("GET /api/v1/stacks/{name}/env", s.withAuth(model.ScopeReadSensitive, false, s.handleGetStackSecretEnv))

	// Native systemd services
	m.HandleFunc("GET /api/v1/services", s.withAuth(model.ScopeReadOnly, false, s.handleListServices))
	m.HandleFunc("POST /api/v1/services/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewService))
	m.HandleFunc("POST /api/v1/services", s.withAuth(model.ScopeOperator, false, s.handleSaveService))
	m.HandleFunc("GET /api/v1/services/{name}", s.withAuth(model.ScopeReadOnly, false, s.handleGetService))
	m.HandleFunc("PUT /api/v1/services/{name}", s.withAuth(model.ScopeOperator, false, s.handleSaveService))
	m.HandleFunc("DELETE /api/v1/services/{name}", s.withAuth(model.ScopeOperator, false, s.handleDeleteService))
	m.HandleFunc("POST /api/v1/services/{name}/action", s.withAuth(model.ScopeOperator, false, s.handleServiceAction))

	// Firewall
	m.HandleFunc("GET /api/v1/firewall", s.withAuth(model.ScopeReadOnly, false, s.handleGetFirewall))
	m.HandleFunc("POST /api/v1/firewall/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewFirewall))
	m.HandleFunc("PUT /api/v1/firewall", s.withAuth(model.ScopeOperator, false, s.handleApplyFirewall))
	m.HandleFunc("POST /api/v1/firewall/confirm", s.withAuth(model.ScopeOperator, false, s.handleConfirmFirewall))
	m.HandleFunc("POST /api/v1/firewall/rollback", s.withAuth(model.ScopeOperator, false, s.handleRollbackFirewall))

	// Change Plans (AI/MCP approval flow)
	m.HandleFunc("GET /api/v1/plans", s.withAuth(model.ScopeReadOnly, false, s.handleListPlans))
	m.HandleFunc("POST /api/v1/plans", s.withAuth(model.ScopeProposeOnly, false, s.handleCreatePlan))
	m.HandleFunc("GET /api/v1/plans/{id}", s.withAuth(model.ScopeReadOnly, false, s.handleGetPlan))
	m.HandleFunc("POST /api/v1/plans/{id}/approve", s.withAuth(model.ScopeOperator, false, s.handleApprovePlan))
	m.HandleFunc("POST /api/v1/plans/{id}/reject", s.withAuth(model.ScopeOperator, false, s.handleRejectPlan))

	// Revisions, Drift, Audit
	m.HandleFunc("GET /api/v1/revisions", s.withAuth(model.ScopeReadOnly, false, s.handleListRevisions))
	m.HandleFunc("GET /api/v1/revisions/{id}", s.withAuth(model.ScopeReadOnly, false, s.handleGetRevision))
	m.HandleFunc("GET /api/v1/revisions/{id}/diff", s.withAuth(model.ScopeReadOnly, false, s.handleDiffRevision))
	m.HandleFunc("POST /api/v1/revisions/{id}/rollback", s.withAuth(model.ScopeOperator, false, s.handleRollbackRevision))
	m.HandleFunc("GET /api/v1/drift", s.withAuth(model.ScopeReadOnly, false, s.handleListDrift))
	m.HandleFunc("POST /api/v1/drift/adopt", s.withAuth(model.ScopeOperator, false, s.handleAdoptDrift))
	m.HandleFunc("GET /api/v1/audit", s.withAuth(model.ScopeReadOnly, false, s.handleListAudit))

	// Backups & Schedules
	m.HandleFunc("GET /api/v1/backups/policies", s.withAuth(model.ScopeReadOnly, false, s.handleListPolicies))
	m.HandleFunc("PUT /api/v1/backups/policies", s.withAuth(model.ScopeOperator, false, s.handleSavePolicies))
	m.HandleFunc("GET /api/v1/backups/archives", s.withAuth(model.ScopeReadOnly, false, s.handleListArchives))
	m.HandleFunc("POST /api/v1/backups/run", s.withAuth(model.ScopeOperator, false, s.handleRunBackup))
	m.HandleFunc("GET /api/v1/backups/archives/{id}/download", s.withAuth(model.ScopeOperator, false, s.handleDownloadArchive))
	m.HandleFunc("POST /api/v1/backups/archives/{id}/verify", s.withAuth(model.ScopeReadOnly, false, s.handleVerifyArchive))
	m.HandleFunc("POST /api/v1/backups/archives/{id}/restore-preview", s.withAuth(model.ScopeOperator, false, s.handleRestorePreview))
	m.HandleFunc("POST /api/v1/backups/archives/{id}/restore", s.withAuth(model.ScopeOperator, true, s.handleRestoreArchive))
	m.HandleFunc("DELETE /api/v1/backups/archives/{id}", s.withAuth(model.ScopeOperator, false, s.handleDeleteArchive))

	m.HandleFunc("GET /api/v1/schedules", s.withAuth(model.ScopeReadOnly, false, s.handleListSchedules))
	m.HandleFunc("POST /api/v1/schedules", s.withAuth(model.ScopeOperator, false, s.handleSaveSchedule))
	m.HandleFunc("PUT /api/v1/schedules/{id}", s.withAuth(model.ScopeOperator, false, s.handleSaveSchedule))
	m.HandleFunc("POST /api/v1/schedules/{id}/run", s.withAuth(model.ScopeOperator, true, s.handleRunSchedule))
	m.HandleFunc("DELETE /api/v1/schedules/{id}", s.withAuth(model.ScopeOperator, false, s.handleDeleteSchedule))

	// Jailed File Browser / Editor
	m.HandleFunc("GET /api/v1/files", s.withAuth(model.ScopeReadOnly, false, s.handleListFiles))
	m.HandleFunc("GET /api/v1/files/content", s.withAuth(model.ScopeReadOnly, false, s.handleReadFile))
	m.HandleFunc("POST /api/v1/files/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewFile))
	m.HandleFunc("PUT /api/v1/files/content", s.withAuth(model.ScopeOperator, false, s.handleWriteFile))

	// Logs & SSE & Console
	m.HandleFunc("GET /api/v1/logs/tail", s.withAuth(model.ScopeReadOnly, false, s.handleTailLogs))
	m.HandleFunc("GET /api/v1/logs/stream", s.withAuth(model.ScopeReadOnly, false, s.handleStreamLogs))
	m.HandleFunc("POST /api/v1/console/exec", s.withAuth(model.ScopeOperator, true, s.handleConsoleExec))

	// Settings
	m.HandleFunc("GET /api/v1/settings", s.withAuth(model.ScopeReadOnly, false, s.handleGetSettings))
	m.HandleFunc("PUT /api/v1/settings", s.withAuth(model.ScopeOperator, false, s.handleSaveSettings))

	// SPA Static files
	m.HandleFunc("GET /", s.handleSPA)
}

type authedHandler func(http.ResponseWriter, *http.Request, auth.Identity)

func (s *Server) withAuth(requiredScope string, sessionOnly bool, next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		isMutation := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		var id auth.Identity
		var ok bool
		if raw := bearerToken(r); raw != "" {
			if sessionOnly {
				writeErr(w, http.StatusForbidden, "session_required", "this action requires an interactive administrator session")
				return
			}
			id, ok = s.auth.ValidateAPIToken(raw)
			if !ok {
				writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid API token")
				return
			}
		} else {
			if c, err := r.Cookie(sessionCookieName); err == nil {
				id, ok = s.auth.ValidateSession(c.Value)
			}
			if !ok {
				writeErr(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			if isMutation {
				gotCSRF := r.Header.Get("X-Keel-CSRF")
				if gotCSRF == "" || subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(id.CSRFToken)) != 1 {
					writeErr(w, http.StatusForbidden, "csrf_invalid", "missing or invalid X-Keel-CSRF header")
					return
				}
			}
		}
		if !auth.ScopeAllows(id.Scope, requiredScope) {
			_ = s.store.AppendAudit(model.AuditEvent{
				Actor:   actorOf(id),
				Source:  id.Kind,
				Action:  "auth.denied",
				Target:  r.Method + " " + r.URL.Path,
				Status:  "denied",
				Summary: fmt.Sprintf("scope %q denied (requires %q)", id.Scope, requiredScope),
			})
			writeErr(w, http.StatusForbidden, "forbidden", fmt.Sprintf("requires scope %s", requiredScope))
			return
		}
		next(w, r, id)
	}
}

// ---- Auth Handlers ----

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	initialized := s.auth.IsInitialized()
	if c, err := r.Cookie(sessionCookieName); err == nil {
		if id, ok := s.auth.ValidateSession(c.Value); ok {
			u, _ := s.auth.UserSummary()
			writeOK(w, http.StatusOK, map[string]any{
				"initialized":   initialized,
				"authenticated": true,
				"user":          u.Username,
				"totp_enabled":  u.TOTPEnabled,
				"csrf_token":    id.CSRFToken,
				"scope":         id.Scope,
			})
			return
		}
	}
	writeOK(w, http.StatusOK, map[string]any{
		"initialized":   initialized,
		"authenticated": false,
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	summary, rawSess, id, err := s.auth.SetupAdmin(req.Username, req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrAlreadyInitialized) {
			writeErr(w, http.StatusConflict, "already_initialized", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "setup_failed", err.Error())
		return
	}
	setSessionCookie(w, rawSess, r)
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: summary.Username, Source: "web", Action: "auth.setup", Target: "admin", Status: "ok", Summary: "initialized administrator account",
	})
	writeOK(w, http.StatusCreated, map[string]any{
		"initialized":   true,
		"authenticated": true,
		"user":          summary.Username,
		"totp_enabled":  summary.TOTPEnabled,
		"csrf_token":    id.CSRFToken,
		"scope":         id.Scope,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.limiter.allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "too many failed attempts; wait before retrying")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		TOTPCode string `json:"totp_code"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	rawSess, id, err := s.auth.Login(req.Username, req.Password, req.TOTPCode)
	if err != nil {
		s.limiter.recordFail(ip)
		code := http.StatusUnauthorized
		errCode := "login_failed"
		if errors.Is(err, auth.ErrTOTPRequired) {
			errCode = "totp_required"
		} else if errors.Is(err, auth.ErrNotInitialized) {
			code = http.StatusConflict
			errCode = "not_initialized"
		}
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: req.Username, Source: "web", Action: "auth.login", Target: ip, Status: "denied", Summary: err.Error(),
		})
		writeErr(w, code, errCode, err.Error())
		return
	}
	s.limiter.reset(ip)
	setSessionCookie(w, rawSess, r)
	u, _ := s.auth.UserSummary()
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: u.Username, Source: "web", Action: "auth.login", Target: ip, Status: "ok", Summary: "admin login succeeded",
	})
	writeOK(w, http.StatusOK, map[string]any{
		"initialized":   true,
		"authenticated": true,
		"user":          u.Username,
		"totp_enabled":  u.TOTPEnabled,
		"csrf_token":    id.CSRFToken,
		"scope":         id.Scope,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		_ = s.auth.Logout(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	writeOK(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	settings, _ := s.store.LoadSettings()
	secret, otpURL, err := s.auth.BeginTOTPSetup(settings.InstanceName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "totp_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"secret": secret, "otpauth_url": otpURL})
}

func (s *Server) handleTOTPVerify(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if err := s.auth.EnableTOTP(req.Code); err != nil {
		writeErr(w, http.StatusBadRequest, "totp_invalid", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: "web", Action: "auth.totp_enable", Target: "admin", Status: "ok", Summary: "enabled TOTP 2FA"})
	writeOK(w, http.StatusOK, map[string]any{"totp_enabled": true})
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if err := s.auth.DisableTOTP(req.Code); err != nil {
		writeErr(w, http.StatusBadRequest, "totp_invalid", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: "web", Action: "auth.totp_disable", Target: "admin", Status: "ok", Summary: "disabled TOTP 2FA"})
	writeOK(w, http.StatusOK, map[string]any{"totp_enabled": false})
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, s.auth.ListAPITokens())
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	pub, secret, err := s.auth.CreateAPIToken(req.Name, req.Scope)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "token_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: id.Kind, Action: "token.create", Target: pub.Name, Status: "ok", Summary: "created token with scope " + pub.Scope})
	writeOK(w, http.StatusCreated, map[string]any{"token": pub, "secret": secret})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	tokID := r.PathValue("id")
	if err := s.auth.RevokeAPIToken(tokID); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: id.Kind, Action: "token.revoke", Target: tokID, Status: "ok", Summary: "revoked API token"})
	writeOK(w, http.StatusOK, map[string]any{"revoked": tokID})
}

// ---- Overview ----

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	metrics := s.sampler.Latest()
	sites, _ := s.proxy.ListSites()
	stacks, _ := s.runtime.ListStacks()
	services, _ := s.runtime.ListServices()
	drifts, _ := s.store.DetectDrift()
	pending := s.plans.CountPending()
	dm := s.firewall.Deadman()
	bindWarn := ""
	if sysinfo.IsNonLoopbackBind(s.cfg.BindAddr) {
		bindWarn = fmt.Sprintf("当前控制面绑定在非回环地址 %s，建议改为 127.0.0.1 并通过 SSH 隧道或 Tailscale 访问。", s.cfg.BindAddr)
	}
	audit, _ := s.store.ListAudit(10, "")
	writeOK(w, http.StatusOK, model.Overview{
		Host:      metrics,
		History:   s.sampler.History(),
		Attention: sysinfo.BuildAttention(metrics, sites, stacks, drifts, pending, dm, s.cfg.BindAddr),
		Counts: map[string]int{
			"sites":         len(sites),
			"stacks":        len(stacks),
			"services":      len(services),
			"drift":         len(drifts),
			"pending_plans": pending,
		},
		ProxyEngine:     s.proxy.DetectEngine(),
		DockerAvailable: s.runtime.DockerAvailable(),
		GitEnabled:      s.store.IsGitEnabled(),
		Deadman:         dm,
		BindWarning:     bindWarn,
		RecentAudit:     audit,
		Version:         s.cfg.Version,
	})
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	sites, _ := s.proxy.ListSites()
	stacks, _ := s.runtime.ListStacks()
	services, _ := s.runtime.ListServices()
	metrics := s.sampler.Latest()
	writeOK(w, http.StatusOK, topology.Build(sites, stacks, services, metrics.Ports, s.proxy.DetectEngine()))
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if err := s.auth.ChangePassword(req.CurrentPassword, req.NewPassword); err != nil {
		writeErr(w, http.StatusBadRequest, "password_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: "web", Action: "auth.password_change", Target: "admin", Status: "ok", Summary: "rotated administrator password"})
	writeOK(w, http.StatusOK, map[string]any{"changed": true})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	cur := ""
	if c, err := r.Cookie(sessionCookieName); err == nil {
		cur = c.Value
	}
	writeOK(w, http.StatusOK, s.auth.ListSessions(cur))
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if err := s.auth.RevokeSession(r.PathValue("id")); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: "web", Action: "auth.session_revoke", Target: r.PathValue("id"), Status: "ok", Summary: "revoked browser session"})
	writeOK(w, http.StatusOK, map[string]any{"revoked": r.PathValue("id")})
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	cur := ""
	if c, err := r.Cookie(sessionCookieName); err == nil {
		cur = c.Value
	}
	count, err := s.auth.RevokeOtherSessions(cur)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "session_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: "web", Action: "auth.sessions_revoke_others", Target: "admin", Status: "ok", Summary: fmt.Sprintf("revoked %d other sessions", count)})
	writeOK(w, http.StatusOK, map[string]any{"revoked_count": count})
}

func (s *Server) handleProbeSite(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	res, err := s.proxy.ProbeSite(r.Context(), r.PathValue("name"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleSiteRevisions(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.store.ListRevisions("site:"+r.PathValue("name"), 30)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "revision_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleRestorePreview(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	prev, err := s.backup.PreviewRestore(r.PathValue("id"), req.Passphrase)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "restore_preview_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, prev)
}

func (s *Server) handleRestoreArchive(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	count, safety, err := s.backup.RestoreArchive(r.PathValue("id"), req.Passphrase, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "restore_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"restored_files": count, "safety_backup": safety})
}

func (s *Server) handleRunSchedule(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	out, err := s.backup.RunScheduleNow(r.Context(), r.PathValue("id"), actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "schedule_run_error", out)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

// ---- Sites ----

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.proxy.ListSites()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleGetSite(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	site, err := s.proxy.GetSite(r.PathValue("name"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, site)
}

func (s *Server) handlePreviewSite(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Site   model.Site `json:"site"`
		Action string     `json:"action"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	prev, err := s.proxy.PreviewSite(req.Site, req.Action)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "preview_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, prev)
}

func (s *Server) handleSaveSite(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var site model.Site
	if !decodeStrict(w, r, &site) {
		return
	}
	if name := r.PathValue("name"); name != "" {
		site.Name = name
	}
	saved, rev, prev, err := s.proxy.SaveSite(site, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "site_invalid", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"site": saved, "revision": rev, "preview": prev})
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rev, err := s.proxy.DeleteSite(r.PathValue("name"), actorOf(id), id.Kind)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": r.PathValue("name"), "revision": rev})
}

// ---- Stacks ----

func (s *Server) handleListStacks(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.runtime.ListStacks()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list_error", err.Error())
		return
	}
	for i := range list {
		list[i].Env = runtime.MaskEnv(list[i].Env)
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleGetStack(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	st, err := s.runtime.GetStack(r.PathValue("name"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	st.Env = runtime.MaskEnv(st.Env)
	writeOK(w, http.StatusOK, st)
}

func (s *Server) handleGetStackSecretEnv(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	st, err := s.runtime.GetStack(r.PathValue("name"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: id.Kind, Action: "stack.read_secret_env", Target: st.Name, Status: "ok", Summary: "read plaintext .env values"})
	writeOK(w, http.StatusOK, st.Env)
}

func (s *Server) handlePreviewStack(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Stack  model.Stack `json:"stack"`
		Action string      `json:"action"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	prev, err := s.runtime.PreviewStack(req.Stack, req.Action)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "preview_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, prev)
}

func (s *Server) handleSaveStack(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var st model.Stack
	if !decodeStrict(w, r, &st) {
		return
	}
	if name := r.PathValue("name"); name != "" {
		st.Name = name
	}
	saved, rev, err := s.runtime.SaveStack(st, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "stack_invalid", err.Error())
		return
	}
	saved.Env = runtime.MaskEnv(saved.Env)
	writeOK(w, http.StatusOK, map[string]any{"stack": saved, "revision": rev})
}

func (s *Server) handleDeleteStack(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rev, err := s.runtime.DeleteStack(r.PathValue("name"), actorOf(id), id.Kind)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": r.PathValue("name"), "revision": rev})
}

func (s *Server) handleStackAction(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Action string `json:"action"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := s.runtime.RunStackAction(r.Context(), r.PathValue("name"), req.Action)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "action_error", err.Error())
		return
	}
	status := "ok"
	if !res.OK {
		status = "error"
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: id.Kind, Action: "stack." + req.Action, Target: r.PathValue("name"), Status: status, Summary: res.Command})
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleStackAdopt(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rev, err := s.runtime.AdoptStack(r.PathValue("name"), actorOf(id), id.Kind)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rev)
}

// ---- Services ----

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.runtime.ListServices()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "list_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleGetService(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	sp, err := s.runtime.GetService(r.PathValue("name"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, sp)
}

func (s *Server) handlePreviewService(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Service model.ServiceSpec `json:"service"`
		Action  string            `json:"action"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	prev, err := s.runtime.PreviewService(req.Service, req.Action)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "preview_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, prev)
}

func (s *Server) handleSaveService(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var sp model.ServiceSpec
	if !decodeStrict(w, r, &sp) {
		return
	}
	if name := r.PathValue("name"); name != "" {
		sp.Name = name
	}
	saved, rev, err := s.runtime.SaveService(sp, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "service_invalid", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"service": saved, "revision": rev})
}

func (s *Server) handleDeleteService(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rev, err := s.runtime.DeleteService(r.PathValue("name"), actorOf(id), id.Kind)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": r.PathValue("name"), "revision": rev})
}

func (s *Server) handleServiceAction(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Action string `json:"action"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := s.runtime.RunServiceAction(r.Context(), r.PathValue("name"), req.Action)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "action_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, res)
}

// ---- Firewall ----

func (s *Server) handleGetFirewall(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	st, err := s.firewall.GetState()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "firewall_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"state":    st,
		"deadman":  s.firewall.Deadman(),
		"nftables": firewall.RenderNFTables(st),
		"ufw":      firewall.RenderUFW(st),
	})
}

func (s *Server) handlePreviewFirewall(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var st model.FirewallState
	if !decodeStrict(w, r, &st) {
		return
	}
	prev, err := s.firewall.Preview(st)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "preview_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, prev)
}

func (s *Server) handleApplyFirewall(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		State            model.FirewallState `json:"state"`
		ExpectedRevision int64               `json:"expected_revision"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	settings, _ := s.store.LoadSettings()
	dur := time.Duration(settings.DeadmanSeconds) * time.Second
	if dur <= 0 {
		dur = time.Duration(s.cfg.DeadmanSeconds) * time.Second
	}
	applied, rev, dm, err := s.firewall.Apply(req.State, req.ExpectedRevision, actorOf(id), id.Kind, dur)
	if err != nil {
		if errors.Is(err, firewall.ErrRuleStale) {
			writeErr(w, http.StatusConflict, "rule_stale", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "firewall_invalid", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"state": applied, "revision": rev, "deadman": dm})
}

func (s *Server) handleConfirmFirewall(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	dm, err := s.firewall.Confirm(actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "firewall_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, dm)
}

func (s *Server) handleRollbackFirewall(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	st, rev, err := s.firewall.RollbackNow(actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "rollback_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"state": st, "revision": rev})
}

// ---- Plans ----

func (s *Server) handleListPlans(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.plans.List(r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "plan_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleCreatePlan(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req plans.CreateRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	req.Source = id.Kind
	if req.Source == "session" {
		req.Source = "manual"
	} else {
		req.Source = "api"
	}
	req.Author = actorOf(id)
	p, err := s.plans.Create(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "plan_error", err.Error())
		return
	}
	writeOK(w, http.StatusCreated, p)
}

func (s *Server) handleGetPlan(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	p, err := s.plans.Get(r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, p)
}

func (s *Server) handleApprovePlan(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	p, err := s.plans.Approve(r.PathValue("id"), actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "approve_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, p)
}

func (s *Server) handleRejectPlan(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	p, err := s.plans.Reject(r.PathValue("id"), actorOf(id), id.Kind, req.Reason)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "reject_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, p)
}

// ---- Revisions, Drift, Audit ----

func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.store.ListRevisions(r.URL.Query().Get("target"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "revision_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleGetRevision(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rev, err := s.store.GetRevision(r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rev)
}

func (s *Server) handleDiffRevision(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	d, err := s.store.DiffRevision(r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"id": r.PathValue("id"), "diff": d})
}

func (s *Server) handleRollbackRevision(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rev, err := s.store.RollbackRevision(r.PathValue("id"), actorOf(id), id.Kind)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rev)
}

func (s *Server) handleListDrift(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	items, err := s.store.DetectDrift()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "drift_error", err.Error())
		return
	}
	if items == nil {
		items = []model.DriftItem{}
	}
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleAdoptDrift(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Path string `json:"path"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	rev, err := s.store.AdoptDrift(req.Path, actorOf(id), id.Kind)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rev)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	events, err := s.store.ListAudit(limit, r.URL.Query().Get("action"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, events)
}

// ---- Backups & Schedules ----

func (s *Server) handleListPolicies(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.backup.ListPolicies()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "backup_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleSavePolicies(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var list []model.BackupPolicy
	if !decodeStrict(w, r, &list) {
		return
	}
	saved, rev, err := s.backup.SavePolicies(list, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "backup_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"policies": saved, "revision": rev})
}

func (s *Server) handleListArchives(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.backup.ListArchives()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "backup_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleRunBackup(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Passphrase string `json:"passphrase"`
		PolicyID   string `json:"policy_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	arch, err := s.backup.RunBackup(req.Passphrase, req.PolicyID, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "backup_error", err.Error())
		return
	}
	writeOK(w, http.StatusCreated, arch)
}

func (s *Server) handleDownloadArchive(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	abs, err := s.backup.ArchivePath(r.PathValue("id"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", path.Base(abs)))
	http.ServeFile(w, r, abs)
}

func (s *Server) handleVerifyArchive(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	ok, msg, err := s.backup.VerifyArchive(r.PathValue("id"), req.Passphrase)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"valid": ok, "message": msg})
}

func (s *Server) handleDeleteArchive(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if err := s.backup.DeleteArchive(r.PathValue("id"), actorOf(id), id.Kind); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": r.PathValue("id")})
}

func (s *Server) handleListSchedules(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.backup.ListSchedules()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "schedule_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleSaveSchedule(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var t model.ScheduleTask
	if !decodeStrict(w, r, &t) {
		return
	}
	if pid := r.PathValue("id"); pid != "" {
		t.ID = pid
	}
	saved, rev, err := s.backup.SaveSchedule(t, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "schedule_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"schedule": saved, "revision": rev})
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if err := s.backup.DeleteSchedule(r.PathValue("id"), actorOf(id), id.Kind); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": r.PathValue("id")})
}

// ---- Files (jailed to DataDir) ----

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rel := r.URL.Query().Get("path")
	entries, err := s.store.ListFiles(rel)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, entries)
}

func (s *Server) handleReadFile(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rel := r.URL.Query().Get("path")
	if strings.HasPrefix(strings.TrimLeft(rel, "/"), "auth") {
		writeErr(w, http.StatusForbidden, "forbidden", "auth credential directory cannot be read via file browser")
		return
	}
	content, err := s.store.ReadFile(rel)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"path": rel, "content": content})
}

func (s *Server) handlePreviewFile(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if strings.HasPrefix(strings.TrimLeft(req.Path, "/"), "auth") {
		writeErr(w, http.StatusForbidden, "forbidden", "auth directory is protected")
		return
	}
	if _, err := s.store.SafePath(req.Path); err != nil {
		writeStoreErr(w, err)
		return
	}
	before, _ := s.store.ReadFile(req.Path)
	writeOK(w, http.StatusOK, model.PreviewResult{
		Valid:      true,
		TargetPath: req.Path,
		Before:     before,
		After:      req.Content,
		Diff:       diff.Unified(req.Path, before, req.Content, 3),
		Risk:       "medium",
	})
}

func (s *Server) handleWriteFile(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if strings.HasPrefix(strings.TrimLeft(req.Path, "/"), "auth") {
		writeErr(w, http.StatusForbidden, "forbidden", "auth directory is protected")
		return
	}
	rev, err := s.store.AtomicWrite(req.Path, req.Content, store.WriteMeta{
		Target:  "file:" + req.Path,
		Summary: "edit file " + req.Path,
		Author:  actorOf(id),
		Source:  id.Kind,
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rev)
}

// ---- Logs, SSE, Console ----

func (s *Server) handleTailLogs(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	entries, err := s.runtime.TailLogs(
		r.URL.Query().Get("source"),
		lines,
		r.URL.Query().Get("q"),
		r.URL.Query().Get("level"),
	)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "logs_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, entries)
}

func (s *Server) handleStreamLogs(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "sse_unsupported", "streaming unsupported")
		return
	}
	source := r.URL.Query().Get("source")
	query := r.URL.Query().Get("q")
	level := r.URL.Query().Get("level")

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	send := func() {
		entries, err := s.runtime.TailLogs(source, 80, query, level)
		if err != nil {
			return
		}
		b, _ := json.Marshal(entries)
		_, _ = fmt.Fprintf(w, "event: logs\ndata: %s\n\n", b)
		flusher.Flush()
	}
	send()
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			send()
		}
	}
}

func (s *Server) handleConsoleExec(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Command string `json:"command"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	settings, _ := s.store.LoadSettings()
	allowShell := s.cfg.AllowShell && settings.AllowShell
	res, err := s.runtime.ExecConsole(r.Context(), req.Command, allowShell)
	if err != nil {
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: actorOf(id), Source: "console", Action: "console.blocked", Target: req.Command, Status: "denied", Summary: err.Error(),
		})
		writeErr(w, http.StatusForbidden, "command_blocked", err.Error())
		return
	}
	status := "ok"
	if res.ExitCode != 0 {
		status = "error"
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: "console", Action: "console.exec", Target: res.Mode, Status: status, Summary: fmt.Sprintf("%s (exit=%d)", req.Command, res.ExitCode),
	})
	writeOK(w, http.StatusOK, res)
}

// ---- Settings ----

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	st, err := s.store.LoadSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "settings_error", err.Error())
		return
	}
	st.BindAddr = s.cfg.BindAddr
	if st.WebhookSecret != "" {
		st.WebhookSecret = "********"
	}
	writeOK(w, http.StatusOK, st)
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var st model.Settings
	if !decodeStrict(w, r, &st) {
		return
	}
	existing, _ := s.store.LoadSettings()
	// Dokploy-inspired protection: refuse reusing masked secret when changing Webhook URL.
	if existing.WebhookSecret != "" {
		if err := store.ValidateSecretTargetChange(existing.WebhookURL, st.WebhookURL, st.WebhookSecret, "********"); err != nil {
			writeErr(w, http.StatusBadRequest, "secret_target_changed", err.Error())
			return
		}
		if st.WebhookSecret == "********" {
			st.WebhookSecret = existing.WebhookSecret
		}
	}
	if !s.cfg.AllowShell {
		st.AllowShell = false
	}
	saved, rev, err := s.store.SaveSettings(st, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "settings_invalid", err.Error())
		return
	}
	if saved.WebhookSecret != "" {
		saved.WebhookSecret = "********"
	}
	writeOK(w, http.StatusOK, map[string]any{"settings": saved, "revision": rev})
}

// ---- SPA static server ----

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeErr(w, http.StatusNotFound, "not_found", "API route not found")
		return
	}
	dist := web.DistFS()
	reqPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if reqPath == "" || reqPath == "." {
		reqPath = "index.html"
	}
	data, err := fs.ReadFile(dist, reqPath)
	if err != nil {
		// Fall back to index.html for client-side routes.
		data, err = fs.ReadFile(dist, "index.html")
		if err != nil {
			http.Error(w, "UI assets missing", http.StatusInternalServerError)
			return
		}
		reqPath = "index.html"
	}
	ext := path.Ext(reqPath)
	etag := s.etagFor(reqPath, data)
	w.Header().Set("ETag", etag)
	switch ext {
	case ".js", ".mjs":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300, must-revalidate")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300, must-revalidate")
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=3600")
	default:
		if mt := mime.TypeByExtension(ext); mt != "" {
			w.Header().Set("Content-Type", mt)
		}
	}
	if reqPath != "index.html" && r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) etagFor(reqPath string, data []byte) string {
	if tag, ok := s.assetSum[reqPath]; ok {
		return tag
	}
	sum := sha256.Sum256(data)
	tag := `W/"` + hex.EncodeToString(sum[:6]) + `"`
	s.assetSum[reqPath] = tag
	return tag
}

// ---- Helpers ----

func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_json", err.Error())
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data")
		return false
	}
	return true
}

func writeOK(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":    false,
		"error": model.APIError{Code: code, Message: msg},
	})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrPathEscape):
		writeErr(w, http.StatusForbidden, "path_escape", err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "resource not found")
	default:
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
	}
}

func setSessionCookie(w http.ResponseWriter, raw string, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    raw,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil,
	})
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return ""
}

func actorOf(id auth.Identity) string {
	if id.Username != "" {
		return id.Username
	}
	if id.TokenName != "" {
		return "token:" + id.TokenName
	}
	return "unknown"
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
