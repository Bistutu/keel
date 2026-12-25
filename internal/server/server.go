package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/firewall"
	"github.com/Bistutu/keel/internal/mcp"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/topology"
	"github.com/Bistutu/keel/web"
)

const sessionCookieName = "keel_session"

type Config struct {
	DataDir        string
	BindAddr       string
	AllowShell     bool
	DeadmanSeconds int
	Version        string
	SetupToken     string
}

type Server struct {
	cfg              Config
	setupToken       string
	store            *store.Store
	auth             *auth.Manager
	proxy            *proxy.Manager
	runtime          *runtime.Manager
	firewall         *firewall.Manager
	backup           *backup.Manager
	alerts           *alerts.Engine
	dbmgr            *dbmgr.Manager
	acme             *acme.Manager
	probes           *probes.Engine
	plans            *plans.Manager
	mcp              *mcp.Server
	sampler          *sysinfo.Sampler
	terminals        *terminalRegistry
	mux              *http.ServeMux
	limiter          *auth.LoginGuard
	logHub           *logFanoutHub
	eventsHub        *eventsFanoutHub
	alertInterval    time.Duration
	alertCancel      context.CancelFunc
	alertWG          sync.WaitGroup
	alertStopOnce    sync.Once
	alertEvalMu      sync.Mutex
	acmeTickInterval time.Duration
	acmeStartDelay   time.Duration
	acmeCancel       context.CancelFunc
	acmeWG           sync.WaitGroup
	acmeStopOnce     sync.Once
	acmeRunMu        sync.Mutex
	acmeCfgMu        sync.Mutex
	settingsCache    atomic.Pointer[model.Settings]
	capsCacheMu      sync.RWMutex
	capsCacheAt      time.Time
	capsCacheVal     model.Capabilities
	capsCacheBins    map[string]bool
	doctorCacheMu    sync.RWMutex
	doctorCacheAt    time.Time
	doctorCacheVal   []doctorCheck
	searchIndex      searchIndex
	respCacheMu      sync.RWMutex
	respCache        map[string]*cachedHTTPResponse
	respCacheGen     atomic.Uint64
	certMetaMu       sync.RWMutex
	certMetaGen      uint64
	certMetaAt       time.Time
	certMeta         []model.CertInfo
	maintCancel      context.CancelFunc
	maintWG          sync.WaitGroup
	maintStopOnce    sync.Once
	s3HTTPClient     atomic.Pointer[http.Client]
}

type ctxKey string

const (
	ctxClientIPKey  ctxKey = "keel_client_ip"
	ctxHTTPSKey     ctxKey = "keel_is_https"
	ctxRequestIDKey ctxKey = "keel_req_id"

	respCacheTTL        = 2 * time.Second
	maxRespCacheEntries = 16
	planPruneInterval   = 6 * time.Hour
	planPruneMaxAge     = 30 * 24 * time.Hour
	planPruneMaxClosed  = 500
)

type apiEnvelope struct {
	OK   bool `json:"ok"`
	Data any  `json:"data"`
}

type apiErrEnvelope struct {
	OK    bool           `json:"ok"`
	Error model.APIError `json:"error"`
}

type responseCacheKey struct {
	kind             string
	rng              string
	storeGen         uint64
	samplerAtNs      int64
	dockerGen        uint64
	alertGen         uint64
	deadmanActive    bool
	deadmanRev       string
	deadmanRemaining int
	respGen          uint64
}

type cachedHTTPResponse struct {
	key       responseCacheKey
	builtAt   time.Time
	etag      string
	etagSlice []string
	clSlice   []string
	body      []byte
}

var (
	reqIDPrefix  = initReqIDPrefix()
	reqIDCounter atomic.Uint64

	hdrNoSniff    = []string{"nosniff"}
	hdrDeny       = []string{"DENY"}
	hdrNoReferrer = []string{"no-referrer"}
	hdrPermPolicy = []string{"camera=(), microphone=(), geolocation=(), payment=()"}
	hdrCSP        = []string{"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"}
	hdrHSTS       = []string{"max-age=31536000; includeSubDomains"}
	hdrJSONCT     = []string{"application/json; charset=utf-8"}
	hdrNoStore    = []string{"no-store"}
	hdrNoCache    = []string{"private, no-cache"}
	hdrCacheImm   = []string{"public, max-age=31536000, immutable"}
	hdrCacheAsset = []string{"public, max-age=300"}
	hdrGzipEnc    = []string{"gzip"}
)

func initReqIDPrefix() [13]byte {
	var seed [4]byte
	_, _ = rand.Read(seed[:])
	var out [13]byte // "req_" + 8 hex + "_"
	copy(out[:4], "req_")
	hex.Encode(out[4:12], seed[:])
	out[12] = '_'
	return out
}

func nextRequestID() string {
	seq := reqIDCounter.Add(1)
	var buf [33]byte
	copy(buf[:13], reqIDPrefix[:])
	out := strconv.AppendUint(buf[:13], seq, 36)
	return string(out)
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
		cfg.Version = "1.3.0"
	}

	st, err := store.New(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	am := auth.New(st)
	if settings, sErr := st.LoadSettings(); sErr == nil {
		ttl := time.Duration(settings.SessionTTLMinutes) * time.Minute
		idle := time.Duration(settings.SessionIdleMinutes) * time.Minute
		if ttl > 0 || idle > 0 {
			am.SetSessionPolicy(ttl, idle)
		}
	}
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	bm := backup.New(st)
	bm.SetAllowShell(cfg.AllowShell)
	pm := plans.New(st, pr, rt, fw)
	mc := mcp.New(st, pr, rt, fw, pm, cfg.Version, cfg.BindAddr)

	al, err := alerts.New(alerts.Options{
		DataDir:        st.DataDir(),
		HTTPClient:     netguard.NewSafeClient(10*time.Second, false),
		SecretResolver: st.GetSecret,
	})
	if err != nil {
		return nil, err
	}
	dm, err := dbmgr.New(dbmgr.Options{
		DataDir:      st.DataDir(),
		GetSecret:    st.GetSecret,
		SetSecret:    st.SetSecret,
		DeleteSecret: st.DeleteSecret,
	})
	if err != nil {
		return nil, err
	}
	ac, err := acme.New(acme.Options{
		DataDir:            st.DataDir(),
		HTTPClient:         netguard.NewSafeClient(30*time.Second, false),
		GetSecret:          st.GetSecret,
		SetSecret:          st.SetSecret,
		DeleteSecret:       st.DeleteSecret,
		DefaultStagingMode: true,
		SaveCert: func(order acme.Order, certPEM, keyPEM string) error {
			return saveACMECertToStore(st, order, certPEM, keyPEM)
		},
	})
	if err != nil {
		return nil, err
	}
	bm.SetTaskHooks(backup.TaskHooks{
		HTTPClient: netguard.NewSafeClient(30*time.Second, false),
		DBDumper: func(ctx context.Context, connID, dbName string) (string, error) {
			res, err := dm.DumpDatabase(ctx, connID, dbName, "backups/databases")
			if err != nil {
				return "", err
			}
			sha := res.SHA256
			if len(sha) > 12 {
				sha = sha[:12]
			}
			return fmt.Sprintf("dumped %s (%d bytes, sha256=%s)", filepath.Base(res.Path), res.SizeBytes, sha), nil
		},
		SSLRenewer: func(ctx context.Context, withinDays int) (string, error) {
			results, err := ac.RenewDue(ctx, withinDays)
			if err != nil {
				return "", err
			}
			renewed := 0
			for _, rr := range results {
				if rr.Renewed {
					renewed++
				}
			}
			return fmt.Sprintf("checked %d due order(s), renewed %d", len(results), renewed), nil
		},
	})
	bm.SetEventCallback(func(kind, target, detail string) {
		if kind == "backup_failed" && al != nil {
			notifyBackupFailedAlert(al)
		}
	})

	sampler := sysinfo.NewSampler()
	sampler.Start(3 * time.Second)
	bm.StartScheduler()

	setupTok := strings.TrimSpace(cfg.SetupToken)
	if setupTok == "" {
		setupTok = strings.TrimSpace(os.Getenv("KEEL_SETUP_TOKEN"))
	}
	if setupTok == "" && sysinfo.IsNonLoopbackBind(cfg.BindAddr) && !am.IsInitialized() {
		var buf [16]byte
		if _, rErr := rand.Read(buf[:]); rErr == nil {
			setupTok = hex.EncodeToString(buf[:])
			fmt.Fprintf(os.Stderr, "[keel] non-loopback bind detected on uninitialized node; one-time setup token: %s\n", setupTok)
		}
	}

	var srv *Server
	prb, err := probes.New(probes.Options{
		Store: st,
		OnTransition: func(status probes.TargetStatus, prevState string) {
			if srv != nil {
				srv.notifyProbeTransition(status, prevState)
			}
		},
	})
	if err != nil {
		return nil, err
	}

	s := &Server{
		cfg:        cfg,
		setupToken: setupTok,
		store:      st,
		auth:       am,
		proxy:      pr,
		runtime:    rt,
		firewall:   fw,
		backup:     bm,
		alerts:     al,
		dbmgr:      dm,
		acme:       ac,
		probes:     prb,
		plans:      pm,
		mcp:        mc,
		sampler:    sampler,
		terminals:  newTerminalRegistry(),
		mux:        http.NewServeMux(),
		limiter:    auth.NewLoginGuard(2048),
		respCache:  make(map[string]*cachedHTTPResponse, 8),
	}
	pr.SetCertResolver(s.resolveCertPaths)
	s.refreshSettingsCache()
	s.wirePlanAppliers()
	s.wireMCPProviders()
	s.initStreamHubs()
	s.registerRoutes()
	s.startAlertsLoop()
	s.startACMELoop()
	s.startMaintenanceLoop()
	srv = s
	s.probes.Start(context.Background())
	return s, nil
}

func (s *Server) startMaintenanceLoop() {
	ctx, cancel := context.WithCancel(context.Background())
	s.maintCancel = cancel
	s.maintWG.Add(1)
	go func() {
		defer s.maintWG.Done()
		tk := time.NewTicker(planPruneInterval)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				if s.plans != nil {
					_, _ = s.plans.Prune(planPruneMaxAge, planPruneMaxClosed)
				}
				if s.auth != nil {
					_ = s.auth.PurgeExpired()
				}
			}
		}
	}()
}

func (s *Server) stopMaintenanceLoop() {
	s.maintStopOnce.Do(func() {
		if s.maintCancel != nil {
			s.maintCancel()
		}
	})
	s.maintWG.Wait()
}

func (s *Server) Store() *store.Store { return s.store }
func (s *Server) SetupToken() string  { return s.setupToken }

// InvalidateResponseCache forces overview/dashboard snapshot responses to rebuild on next request.
func (s *Server) InvalidateResponseCache() {
	if s == nil {
		return
	}
	s.respCacheGen.Add(1)
}

func (s *Server) Close() error {
	s.stopMaintenanceLoop()
	if s.logHub != nil {
		s.logHub.Close()
	}
	if s.eventsHub != nil {
		s.eventsHub.Close()
	}
	if s.probes != nil {
		s.probes.Close()
	}
	s.stopACMELoop()
	s.stopAlertsLoop()
	if s.terminals != nil {
		s.terminals.closeAll()
	}
	if s.sampler != nil {
		s.sampler.Close()
	}
	if s.backup != nil {
		s.backup.Close()
	}
	if s.firewall != nil {
		s.firewall.Close()
	}
	if s.runtime != nil {
		_ = s.runtime.Close()
	}
	if s.auth != nil {
		_ = s.auth.Close()
	}
	if s.store != nil {
		cleanupSysSecState(s.store)
		_ = s.store.Close()
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	return requestIDMiddleware(
		recoverJSON(
			securityHeaders(
				s.trustedProxyMiddleware(
					conditionalGzip(s.mux),
				),
			),
		),
	)
}

func (s *Server) resolveCertPaths(certID string) (certPath, keyPath string, ok bool) {
	if certID == "" || strings.ContainsAny(certID, "/\\.") {
		return "", "", false
	}
	certAbs, err1 := s.store.SafePath("certs/public/" + certID + ".pem")
	keyAbs, err2 := s.store.SafePath("certs/private/" + certID + ".key")
	if err1 != nil || err2 != nil {
		return "", "", false
	}
	if _, err := os.Stat(certAbs); err != nil {
		return "", "", false
	}
	if _, err := os.Stat(keyAbs); err != nil {
		return "", "", false
	}
	return certAbs, keyAbs, true
}

// ---- Middleware ----

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["X-Request-Id"] = []string{nextRequestID()}
		next.ServeHTTP(w, r)
	})
}

func recoverJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				fmt.Fprintf(os.Stderr, "[keel] panic handling %s %s: %v\n", r.Method, r.URL.Path, rec)
				writeErr(w, http.StatusInternalServerError, "internal_error", "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) storeSettingsCache(st model.Settings) model.Settings {
	cp := st
	if len(st.TrustedProxies) > 0 {
		cp.TrustedProxies = append([]string(nil), st.TrustedProxies...)
	}
	s.settingsCache.Store(&cp)
	return cp
}

func (s *Server) refreshSettingsCache() model.Settings {
	st, err := s.store.LoadSettings()
	if err != nil {
		if cur := s.settingsCache.Load(); cur != nil {
			return *cur
		}
		st = store.DefaultSettings()
	}
	return s.storeSettingsCache(st)
}

func (s *Server) cachedSettings() model.Settings {
	if cur := s.settingsCache.Load(); cur != nil {
		return *cur
	}
	return s.refreshSettingsCache()
}

func (s *Server) trustedProxyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		settings := s.cachedSettings()
		if len(settings.TrustedProxies) == 0 {
			if r.TLS != nil {
				w.Header()["Strict-Transport-Security"] = hdrHSTS
			}
			next.ServeHTTP(w, r)
			return
		}
		remoteHost := splitHost(r.RemoteAddr)
		ip := remoteHost
		isHTTPS := r.TLS != nil
		if ipInCIDRs(remoteHost, settings.TrustedProxies) {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				first := strings.TrimSpace(strings.Split(xff, ",")[0])
				if _, pErr := netip.ParseAddr(first); pErr == nil {
					ip = first
				}
			} else if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
				if _, pErr := netip.ParseAddr(xri); pErr == nil {
					ip = xri
				}
			}
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
				isHTTPS = true
			}
		}
		if isHTTPS {
			w.Header()["Strict-Transport-Security"] = hdrHSTS
		}
		ctx := context.WithValue(r.Context(), ctxClientIPKey, ip)
		ctx = context.WithValue(ctx, ctxHTTPSKey, isHTTPS)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

const minGzipBytes = 1024

var gzipPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

var gzipWriterWrapPool = sync.Pool{
	New: func() any {
		return &gzipResponseWriter{}
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	status      int
	wroteHeader bool
	committed   bool
	bypass      bool
	buf         []byte
}

func (g *gzipResponseWriter) shouldBypass(status int) bool {
	if status == http.StatusNoContent || status == http.StatusNotModified || (status >= 100 && status < 200) {
		return true
	}
	if g.Header().Get("Content-Encoding") != "" {
		return true
	}
	if cl := g.Header().Get("Content-Length"); cl != "" {
		if n, err := strconv.Atoi(cl); err == nil && n < minGzipBytes {
			return true
		}
	}
	ct := strings.ToLower(g.Header().Get("Content-Type"))
	switch {
	case strings.HasPrefix(ct, "text/event-stream"),
		strings.HasPrefix(ct, "application/octet-stream"),
		strings.HasPrefix(ct, "application/gzip"),
		strings.HasPrefix(ct, "application/zip"),
		strings.HasPrefix(ct, "image/png"),
		strings.HasPrefix(ct, "image/jpeg"),
		strings.HasPrefix(ct, "image/webp"),
		strings.HasPrefix(ct, "font/"):
		return true
	}
	return false
}

func (g *gzipResponseWriter) commitRaw(setContentLength bool) {
	if g.committed {
		return
	}
	g.committed = true
	g.bypass = true
	if !g.wroteHeader {
		g.wroteHeader = true
		g.status = http.StatusOK
	}
	if setContentLength &&
		g.Header().Get("Content-Length") == "" &&
		g.status != http.StatusNoContent &&
		g.status != http.StatusNotModified &&
		!(g.status >= 100 && g.status < 200) {
		g.Header().Set("Content-Length", strconv.Itoa(len(g.buf)))
	}
	g.ResponseWriter.WriteHeader(g.status)
	if len(g.buf) > 0 {
		_, _ = g.ResponseWriter.Write(g.buf)
		g.buf = nil
	}
}

func (g *gzipResponseWriter) commitGzip() {
	if g.committed {
		return
	}
	g.committed = true
	if !g.wroteHeader {
		g.wroteHeader = true
		g.status = http.StatusOK
	}
	h := g.Header()
	h["Content-Encoding"] = hdrGzipEnc
	h.Add("Vary", "Accept-Encoding")
	h.Del("Content-Length")
	g.ResponseWriter.WriteHeader(g.status)
	g.gz = gzipPool.Get().(*gzip.Writer)
	g.gz.Reset(g.ResponseWriter)
}

func (g *gzipResponseWriter) WriteHeader(status int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	g.status = status
	if g.shouldBypass(status) {
		g.bypass = true
		g.committed = true
		g.ResponseWriter.WriteHeader(status)
		return
	}
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(p))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.bypass {
		if !g.committed {
			g.commitRaw(false)
		}
		return g.ResponseWriter.Write(p)
	}
	if g.gz != nil {
		return g.gz.Write(p)
	}
	if len(g.buf) == 0 && len(p) >= minGzipBytes {
		g.commitGzip()
		return g.gz.Write(p)
	}
	g.buf = append(g.buf, p...)
	if len(g.buf) >= minGzipBytes {
		g.commitGzip()
		_, err := g.gz.Write(g.buf)
		g.buf = nil
		if err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func (g *gzipResponseWriter) Flush() {
	if !g.committed {
		g.commitRaw(false)
	} else if g.gz != nil && !g.bypass {
		_ = g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := g.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking unsupported")
	}
	g.bypass = true
	g.committed = true
	return hj.Hijack()
}

func (g *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return g.ResponseWriter
}

func (g *gzipResponseWriter) close() {
	if !g.committed && (g.wroteHeader || len(g.buf) > 0) {
		g.commitRaw(true)
	}
	if g.gz != nil {
		_ = g.gz.Close()
		gzipPool.Put(g.gz)
		g.gz = nil
	}
	if cap(g.buf) > 4096 {
		g.buf = nil
	} else if g.buf != nil {
		g.buf = g.buf[:0]
	}
	g.ResponseWriter = nil
}

func conditionalGzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.Method == http.MethodHead ||
			!strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			p == "/healthz" ||
			strings.HasPrefix(p, "/.well-known/acme-challenge/") ||
			p == "/api/v1/events" ||
			p == "/api/v1/logs/stream" ||
			p == "/api/v1/terminal/ws" ||
			strings.HasSuffix(p, "/download") ||
			strings.HasSuffix(p, "/upload") ||
			strings.HasSuffix(p, "/export") {
			next.ServeHTTP(w, r)
			return
		}
		gw := gzipWriterWrapPool.Get().(*gzipResponseWriter)
		gw.ResponseWriter = w
		gw.gz = nil
		gw.status = http.StatusOK
		gw.wroteHeader = false
		gw.committed = false
		gw.bypass = false
		gw.buf = gw.buf[:0]
		defer func() {
			gw.close()
			gzipWriterWrapPool.Put(gw)
		}()
		next.ServeHTTP(gw, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h["X-Content-Type-Options"] = hdrNoSniff
		h["X-Frame-Options"] = hdrDeny
		h["Referrer-Policy"] = hdrNoReferrer
		h["Permissions-Policy"] = hdrPermPolicy
		// style-src includes 'unsafe-inline' solely for vendored xterm.js dynamic styles; script-src stays strictly 'self'.
		h["Content-Security-Policy"] = hdrCSP
		next.ServeHTTP(w, r)
	})
}

// ---- Routes ----

func (s *Server) registerRoutes() {
	m := s.mux

	// Liveness & public RFC 8555 ACME HTTP-01 challenge (unauthenticated, un-gzipped)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "ok", "version": s.cfg.Version})
	})
	m.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#0b1020"/><path d="M9 7v18M22 8l-9 8 10 9" stroke="#38bdf8" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/></svg>`))
	})
	m.HandleFunc("GET /.well-known/acme-challenge/{token}", s.handleACMEHTTP01)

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

	// Users (admin-only, session-only)
	m.HandleFunc("GET /api/v1/users", s.withAuth(model.ScopeOperator, true, s.handleListUsers))
	m.HandleFunc("POST /api/v1/users", s.withAuth(model.ScopeOperator, true, s.handleCreateUser))
	m.HandleFunc("DELETE /api/v1/users/{username}", s.withAuth(model.ScopeOperator, true, s.handleDeleteUser))

	// Tokens (session-only so compromised API tokens cannot mint persistent tokens!)
	m.HandleFunc("GET /api/v1/tokens", s.withAuth(model.ScopeOperator, true, s.handleListTokens))
	m.HandleFunc("POST /api/v1/tokens", s.withAuth(model.ScopeOperator, true, s.handleCreateToken))
	m.HandleFunc("DELETE /api/v1/tokens/{id}", s.withAuth(model.ScopeOperator, true, s.handleRevokeToken))

	// UX Batch, Capabilities, Metrics, Search & Topology
	m.HandleFunc("GET /api/v1/meta/capabilities", s.withAuth(model.ScopeReadOnly, false, s.handleCapabilities))
	m.HandleFunc("GET /api/v1/meta/doctor", s.withAuth(model.ScopeReadOnly, false, s.handleMetaDoctor))
	m.HandleFunc("GET /api/v1/dashboard/snapshot", s.withAuth(model.ScopeReadOnly, false, s.handleDashboardSnapshot))
	m.HandleFunc("GET /api/v1/metrics/history", s.withAuth(model.ScopeReadOnly, false, s.handleMetricsHistory))
	m.HandleFunc("GET /api/v1/search", s.withAuth(model.ScopeReadOnly, false, s.handleGlobalSearch))
	m.HandleFunc("GET /api/v1/events", s.withAuth(model.ScopeReadOnly, false, s.handleEventsSSE))
	m.HandleFunc("GET /api/v1/overview", s.withAuth(model.ScopeReadOnly, false, s.handleOverview))
	m.HandleFunc("GET /api/v1/host/metrics", s.withAuth(model.ScopeReadOnly, false, func(w http.ResponseWriter, r *http.Request, id auth.Identity) {
		writeOK(w, http.StatusOK, s.sampler.Latest())
	}))
	m.HandleFunc("GET /api/v1/host/history", s.withAuth(model.ScopeReadOnly, false, s.handleMetricsHistory))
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

	// App Store (offline embedded catalog)
	m.HandleFunc("GET /api/v1/apps", s.withAuth(model.ScopeReadOnly, false, s.handleListApps))
	m.HandleFunc("GET /api/v1/apps/{id}", s.withAuth(model.ScopeReadOnly, false, s.handleGetApp))
	m.HandleFunc("POST /api/v1/apps/{id}/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewApp))
	m.HandleFunc("POST /api/v1/apps/{id}/deploy", s.withAuth(model.ScopeProposeOnly, false, s.handleDeployApp))

	// Docker Explorer & `docker run` converter
	m.HandleFunc("GET /api/v1/docker/info", s.withAuth(model.ScopeReadOnly, false, s.handleDockerInfo))
	m.HandleFunc("GET /api/v1/docker/containers", s.withAuth(model.ScopeReadOnly, false, s.handleDockerContainers))
	m.HandleFunc("GET /api/v1/docker/containers/{id}/inspect", s.withAuth(model.ScopeReadOnly, false, s.handleDockerContainerInspect))
	m.HandleFunc("POST /api/v1/docker/containers/{id}/{action}", s.withAuth(model.ScopeOperator, false, s.handleDockerContainerAction))
	m.HandleFunc("GET /api/v1/docker/stats", s.withAuth(model.ScopeReadOnly, false, s.handleDockerStats))
	m.HandleFunc("GET /api/v1/docker/images", s.withAuth(model.ScopeReadOnly, false, s.handleDockerImages))
	m.HandleFunc("POST /api/v1/docker/images/pull", s.withAuth(model.ScopeOperator, false, s.handleDockerPullImage))
	m.HandleFunc("DELETE /api/v1/docker/images/{id}", s.withAuth(model.ScopeOperator, false, s.handleDockerRemoveImage))
	m.HandleFunc("GET /api/v1/docker/volumes", s.withAuth(model.ScopeReadOnly, false, s.handleDockerVolumes))
	m.HandleFunc("DELETE /api/v1/docker/volumes/{name}", s.withAuth(model.ScopeOperator, false, s.handleDockerRemoveVolume))
	m.HandleFunc("GET /api/v1/docker/networks", s.withAuth(model.ScopeReadOnly, false, s.handleDockerNetworks))
	m.HandleFunc("GET /api/v1/docker/df", s.withAuth(model.ScopeReadOnly, false, s.handleDockerDF))
	m.HandleFunc("POST /api/v1/docker/prune", s.withAuth(model.ScopeOperator, true, s.handleDockerPrune))
	m.HandleFunc("POST /api/v1/docker/convert", s.withAuth(model.ScopeReadOnly, false, s.handleDockerConvert))

	// Native systemd services
	m.HandleFunc("GET /api/v1/services", s.withAuth(model.ScopeReadOnly, false, s.handleListServices))
	m.HandleFunc("POST /api/v1/services/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewService))
	m.HandleFunc("POST /api/v1/services", s.withAuth(model.ScopeOperator, false, s.handleSaveService))
	m.HandleFunc("GET /api/v1/services/{name}", s.withAuth(model.ScopeReadOnly, false, s.handleGetService))
	m.HandleFunc("PUT /api/v1/services/{name}", s.withAuth(model.ScopeOperator, false, s.handleSaveService))
	m.HandleFunc("DELETE /api/v1/services/{name}", s.withAuth(model.ScopeOperator, false, s.handleDeleteService))
	m.HandleFunc("POST /api/v1/services/{name}/action", s.withAuth(model.ScopeOperator, false, s.handleServiceAction))

	// SSL/TLS Certificates
	m.HandleFunc("GET /api/v1/certs", s.withAuth(model.ScopeReadOnly, false, s.handleListCerts))
	m.HandleFunc("POST /api/v1/certs/inspect", s.withAuth(model.ScopeReadOnly, false, s.handleInspectCert))
	m.HandleFunc("POST /api/v1/certs/import", s.withAuth(model.ScopeOperator, true, s.handleImportCert))
	m.HandleFunc("POST /api/v1/certs/self-signed", s.withAuth(model.ScopeOperator, false, s.handleGenerateSelfSignedCert))
	m.HandleFunc("DELETE /api/v1/certs/{id}", s.withAuth(model.ScopeOperator, false, s.handleDeleteCert))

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
	m.HandleFunc("POST /api/v1/plans/{id}/rollback", s.withAuth(model.ScopeOperator, false, s.handleRollbackPlan))

	// Revisions, Drift, Audit & Export
	m.HandleFunc("GET /api/v1/revisions", s.withAuth(model.ScopeReadOnly, false, s.handleListRevisions))
	m.HandleFunc("GET /api/v1/revisions/{id}", s.withAuth(model.ScopeReadOnly, false, s.handleGetRevision))
	m.HandleFunc("GET /api/v1/revisions/{id}/diff", s.withAuth(model.ScopeReadOnly, false, s.handleDiffRevision))
	m.HandleFunc("POST /api/v1/revisions/{id}/rollback", s.withAuth(model.ScopeOperator, false, s.handleRollbackRevision))
	m.HandleFunc("GET /api/v1/drift", s.withAuth(model.ScopeReadOnly, false, s.handleListDrift))
	m.HandleFunc("POST /api/v1/drift/adopt", s.withAuth(model.ScopeOperator, false, s.handleAdoptDrift))
	m.HandleFunc("POST /api/v1/drift/revert", s.withAuth(model.ScopeOperator, true, s.handleRevertDrift))
	m.HandleFunc("GET /api/v1/audit", s.withAuth(model.ScopeReadOnly, false, s.handleListAudit))
	m.HandleFunc("GET /api/v1/audit/verify", s.withAuth(model.ScopeReadOnly, false, s.handleVerifyAuditChain))
	m.HandleFunc("GET /api/v1/audit/export", s.withAuth(model.ScopeOperator, true, s.handleExportAudit))

	// Uptime Probes
	m.HandleFunc("GET /api/v1/probes", s.withAuth(model.ScopeReadOnly, false, withWeakETag(s.handleListProbes)))
	m.HandleFunc("POST /api/v1/probes", s.withAuth(model.ScopeOperator, true, s.handleSaveProbe))
	m.HandleFunc("PUT /api/v1/probes/{id}", s.withAuth(model.ScopeOperator, true, s.handleUpdateProbe))
	m.HandleFunc("DELETE /api/v1/probes/{id}", s.withAuth(model.ScopeOperator, true, s.handleDeleteProbe))
	m.HandleFunc("POST /api/v1/probes/{id}/run", s.withAuth(model.ScopeOperator, false, s.handleRunProbe))
	m.HandleFunc("GET /api/v1/probes/{id}/history", s.withAuth(model.ScopeReadOnly, false, s.handleProbeHistory))

	// Alerts & Notifications
	m.HandleFunc("GET /api/v1/alerts/rules", s.withAuth(model.ScopeReadOnly, false, s.handleListAlertRules))
	m.HandleFunc("POST /api/v1/alerts/rules", s.withAuth(model.ScopeOperator, false, s.handleSaveAlertRule))
	m.HandleFunc("PUT /api/v1/alerts/rules/{id}", s.withAuth(model.ScopeOperator, false, s.handleSaveAlertRule))
	m.HandleFunc("DELETE /api/v1/alerts/rules/{id}", s.withAuth(model.ScopeOperator, false, s.handleDeleteAlertRule))
	m.HandleFunc("GET /api/v1/alerts/channels", s.withAuth(model.ScopeReadOnly, false, s.handleListAlertChannels))
	m.HandleFunc("POST /api/v1/alerts/channels", s.withAuth(model.ScopeOperator, true, s.handleSaveAlertChannel))
	m.HandleFunc("DELETE /api/v1/alerts/channels/{id}", s.withAuth(model.ScopeOperator, true, s.handleDeleteAlertChannel))
	m.HandleFunc("POST /api/v1/alerts/channels/{id}/test", s.withAuth(model.ScopeOperator, true, s.handleTestAlertChannel))
	m.HandleFunc("GET /api/v1/alerts/history", s.withAuth(model.ScopeReadOnly, false, s.handleAlertHistory))
	m.HandleFunc("GET /api/v1/alerts/state", s.withAuth(model.ScopeReadOnly, false, s.handleAlertState))

	// Processes & OS Updates
	m.HandleFunc("GET /api/v1/processes", s.withAuth(model.ScopeReadOnly, false, s.handleListProcesses))
	m.HandleFunc("POST /api/v1/processes/{pid}/signal", s.withAuth(model.ScopeOperator, true, s.handleSignalProcess))
	m.HandleFunc("GET /api/v1/system/updates", s.withAuth(model.ScopeReadOnly, false, s.handleOSUpdates))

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

	m.HandleFunc("GET /api/v1/backups/s3", s.withAuth(model.ScopeReadOnly, false, s.handleGetS3Config))
	m.HandleFunc("PUT /api/v1/backups/s3", s.withAuth(model.ScopeOperator, true, s.handleSaveS3Config))
	m.HandleFunc("POST /api/v1/backups/s3/test", s.withAuth(model.ScopeOperator, true, s.handleTestS3Connection))
	m.HandleFunc("GET /api/v1/backups/s3/objects", s.withAuth(model.ScopeReadOnly, false, s.handleListS3Objects))
	m.HandleFunc("GET /api/v1/backups/s3/objects/download", s.withAuth(model.ScopeOperator, true, s.handleS3DownloadObject))
	m.HandleFunc("DELETE /api/v1/backups/s3/objects", s.withAuth(model.ScopeOperator, true, s.handleS3DeleteObject))
	m.HandleFunc("POST /api/v1/backups/s3/restore", s.withAuth(model.ScopeOperator, true, s.handleS3RestoreObject))
	m.HandleFunc("POST /api/v1/backups/s3/upload", s.withAuth(model.ScopeOperator, true, s.handleUploadS3Archive))
	m.HandleFunc("POST /api/v1/backups/s3/prune", s.withAuth(model.ScopeOperator, true, s.handlePruneS3Archives))

	m.HandleFunc("GET /api/v1/schedules", s.withAuth(model.ScopeReadOnly, false, s.handleListSchedules))
	m.HandleFunc("GET /api/v1/schedules/preview", s.withAuth(model.ScopeReadOnly, false, s.handleSchedulePreview))
	m.HandleFunc("POST /api/v1/schedules", s.withAuth(model.ScopeOperator, false, s.handleSaveSchedule))
	m.HandleFunc("PUT /api/v1/schedules/{id}", s.withAuth(model.ScopeOperator, false, s.handleSaveSchedule))
	m.HandleFunc("GET /api/v1/schedules/{id}/runs", s.withAuth(model.ScopeReadOnly, false, s.handleScheduleRuns))
	m.HandleFunc("POST /api/v1/schedules/{id}/run", s.withAuth(model.ScopeOperator, true, s.handleRunSchedule))
	m.HandleFunc("DELETE /api/v1/schedules/{id}", s.withAuth(model.ScopeOperator, false, s.handleDeleteSchedule))

	// Jailed File Manager
	m.HandleFunc("GET /api/v1/files/roots", s.withAuth(model.ScopeReadOnly, false, s.handleFileRoots))
	m.HandleFunc("GET /api/v1/files", s.withAuth(model.ScopeReadOnly, false, s.handleListFiles))
	m.HandleFunc("GET /api/v1/files/stat", s.withAuth(model.ScopeReadOnly, false, s.handleFileStat))
	m.HandleFunc("GET /api/v1/files/content", s.withAuth(model.ScopeReadOnly, false, s.handleReadFile))
	m.HandleFunc("POST /api/v1/files/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewFile))
	m.HandleFunc("PUT /api/v1/files/content", s.withAuth(model.ScopeOperator, false, s.handleWriteFile))
	m.HandleFunc("POST /api/v1/files/mkdir", s.withAuth(model.ScopeOperator, false, s.handleFileMkdir))
	m.HandleFunc("POST /api/v1/files/rename", s.withAuth(model.ScopeOperator, false, s.handleFileRename))
	m.HandleFunc("POST /api/v1/files/chmod", s.withAuth(model.ScopeOperator, true, s.handleFileChmod))
	m.HandleFunc("DELETE /api/v1/files", s.withAuth(model.ScopeOperator, false, s.handleFileDelete))
	m.HandleFunc("POST /api/v1/files/upload", s.withAuth(model.ScopeOperator, false, s.handleFileUpload))
	m.HandleFunc("GET /api/v1/files/download", s.withAuth(model.ScopeReadOnly, false, s.handleFileDownload))
	m.HandleFunc("GET /api/v1/files/search", s.withAuth(model.ScopeReadOnly, false, s.handleFileSearch))
	m.HandleFunc("POST /api/v1/files/batch", s.withAuth(model.ScopeOperator, true, s.handleFileBatch))
	m.HandleFunc("GET /api/v1/files/trash", s.withAuth(model.ScopeReadOnly, false, s.handleFileTrashList))
	m.HandleFunc("POST /api/v1/files/trash/restore", s.withAuth(model.ScopeOperator, false, s.handleFileTrashRestore))
	m.HandleFunc("DELETE /api/v1/files/trash", s.withAuth(model.ScopeOperator, true, s.handleFileTrashEmpty))
	m.HandleFunc("POST /api/v1/files/archive", s.withAuth(model.ScopeOperator, false, s.handleFileArchive))
	m.HandleFunc("POST /api/v1/files/extract", s.withAuth(model.ScopeOperator, false, s.handleFileExtract))
	m.HandleFunc("POST /api/v1/files/fetch", s.withAuth(model.ScopeOperator, false, s.handleFileFetch))

	// Logs (Delta SSE) & Console & Terminal WS
	m.HandleFunc("GET /api/v1/logs/sources", s.withAuth(model.ScopeReadOnly, false, s.handleLogSources))
	m.HandleFunc("GET /api/v1/logs/tail", s.withAuth(model.ScopeReadOnly, false, s.handleTailLogs))
	m.HandleFunc("GET /api/v1/logs/stream", s.withAuth(model.ScopeReadOnly, false, s.handleStreamLogs))
	m.HandleFunc("GET /api/v1/logs/download", s.withAuth(model.ScopeOperator, false, s.handleDownloadLogs))
	m.HandleFunc("POST /api/v1/console/exec", s.withAuth(model.ScopeOperator, true, s.handleConsoleExec))
	m.HandleFunc("GET /api/v1/terminal/ws", s.withAuth(model.ScopeOperator, true, s.handleTerminalWS))
	m.HandleFunc("GET /api/v1/terminal/sessions", s.withAuth(model.ScopeOperator, true, s.handleTerminalSessions))

	// Databases (PR #6)
	m.HandleFunc("GET /api/v1/databases/drivers", s.withAuth(model.ScopeReadOnly, false, s.handleDBDrivers))
	m.HandleFunc("GET /api/v1/databases/connections", s.withAuth(model.ScopeReadOnly, false, s.handleListDBConnections))
	m.HandleFunc("POST /api/v1/databases/connections", s.withAuth(model.ScopeOperator, true, s.handleSaveDBConnection))
	m.HandleFunc("PUT /api/v1/databases/connections/{id}", s.withAuth(model.ScopeOperator, true, s.handleSaveDBConnection))
	m.HandleFunc("DELETE /api/v1/databases/connections/{id}", s.withAuth(model.ScopeOperator, true, s.handleDeleteDBConnection))
	m.HandleFunc("POST /api/v1/databases/connections/{id}/ping", s.withAuth(model.ScopeReadOnly, false, s.handleDBPing))
	m.HandleFunc("GET /api/v1/databases/connections/{id}/dbs", s.withAuth(model.ScopeReadOnly, false, s.handleDBListDatabases))
	m.HandleFunc("POST /api/v1/databases/connections/{id}/dbs", s.withAuth(model.ScopeOperator, true, s.handleDBCreateDatabase))
	m.HandleFunc("DELETE /api/v1/databases/connections/{id}/dbs/{db}", s.withAuth(model.ScopeOperator, true, s.handleDBDropDatabase))
	m.HandleFunc("GET /api/v1/databases/connections/{id}/dbs/{db}/tables", s.withAuth(model.ScopeReadOnly, false, s.handleDBListTables))
	m.HandleFunc("POST /api/v1/databases/connections/{id}/users", s.withAuth(model.ScopeOperator, true, s.handleDBCreateUser))
	m.HandleFunc("POST /api/v1/databases/connections/{id}/dbs/{db}/dump", s.withAuth(model.ScopeOperator, true, s.handleDBDump))
	m.HandleFunc("POST /api/v1/databases/connections/{id}/query", s.withAuth(model.ScopeOperator, false, s.handleDBQuery))

	// ACME / Let's Encrypt (PR #6)
	m.HandleFunc("GET /api/v1/acme/info", s.withAuth(model.ScopeReadOnly, false, s.handleACMEInfo))
	m.HandleFunc("PUT /api/v1/acme/auto-renew", s.withAuth(model.ScopeOperator, true, s.handleACMESetAutoRenew))
	m.HandleFunc("PUT /api/v1/acme/cloudflare-token", s.withAuth(model.ScopeOperator, true, s.handleACMESetCloudflareToken))
	m.HandleFunc("PUT /api/v1/acme/dns-credentials/{provider}", s.withAuth(model.ScopeOperator, true, s.handleACMESetDNSCredentials))
	m.HandleFunc("DELETE /api/v1/acme/dns-credentials/{provider}", s.withAuth(model.ScopeOperator, true, s.handleACMEDeleteDNSCredentials))
	m.HandleFunc("GET /api/v1/acme/orders", s.withAuth(model.ScopeReadOnly, false, s.handleACMEListOrders))
	m.HandleFunc("POST /api/v1/acme/orders", s.withAuth(model.ScopeOperator, false, s.handleACMECreateOrder))
	m.HandleFunc("GET /api/v1/acme/orders/{id}", s.withAuth(model.ScopeReadOnly, false, s.handleACMEGetOrder))
	m.HandleFunc("POST /api/v1/acme/orders/{id}/verify", s.withAuth(model.ScopeOperator, false, s.handleACMEVerifyOrder))
	m.HandleFunc("DELETE /api/v1/acme/orders/{id}", s.withAuth(model.ScopeOperator, false, s.handleACMEDeleteOrder))
	m.HandleFunc("POST /api/v1/acme/renew-due", s.withAuth(model.ScopeOperator, false, s.handleACMERenewDue))
	m.HandleFunc("GET /api/v1/acme/logs", s.withAuth(model.ScopeReadOnly, false, s.handleACMELogs))

	// SSH Hardening, Fail2ban, Toolbox, Snippets, Site Access-Stats & Docker Create (PR #7)
	s.registerSysSecRoutes(m)

	// Settings (PUT is session-only!)
	m.HandleFunc("GET /api/v1/settings", s.withAuth(model.ScopeReadOnly, false, s.handleGetSettings))
	m.HandleFunc("PUT /api/v1/settings", s.withAuth(model.ScopeOperator, true, s.handleSaveSettings))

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
				writeErr(w, http.StatusForbidden, "session_required", "this action requires an interactive browser session")
				return
			}
			id, ok = s.auth.ValidateAPIToken(raw)
			if !ok {
				writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid or expired API token")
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
			writeErr(w, http.StatusForbidden, "scope_denied", fmt.Sprintf("requires scope %s", requiredScope))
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
			role := id.Role
			if role == "" {
				role = model.RoleAdmin
			}
			writeOK(w, http.StatusOK, map[string]any{
				"initialized":          initialized,
				"authenticated":        true,
				"user":                 id.Username,
				"role":                 role,
				"totp_enabled":         u.TOTPEnabled,
				"csrf_token":           id.CSRFToken,
				"scope":                id.Scope,
				"setup_token_required": !initialized && s.setupToken != "",
			})
			return
		}
	}
	writeOK(w, http.StatusOK, map[string]any{
		"initialized":          initialized,
		"authenticated":        false,
		"setup_token_required": !initialized && s.setupToken != "",
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if s.setupToken != "" {
		got := strings.TrimSpace(req.SetupToken)
		if got == "" {
			got = strings.TrimSpace(r.Header.Get("X-Keel-Setup-Token"))
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.setupToken)) != 1 {
			writeErr(w, http.StatusForbidden, "setup_token_invalid", "valid KEEL_SETUP_TOKEN required to initialize non-loopback panel")
			return
		}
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
	s.setSessionCookie(w, rawSess, r)
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: summary.Username, Source: "web", Action: "auth.setup", Target: "admin", Status: "ok", Summary: "initialized administrator account",
	})
	writeOK(w, http.StatusCreated, map[string]any{
		"initialized":   true,
		"authenticated": true,
		"user":          summary.Username,
		"role":          model.RoleAdmin,
		"totp_enabled":  summary.TOTPEnabled,
		"csrf_token":    id.CSRFToken,
		"scope":         id.Scope,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if allowed, retryAfter := s.limiter.Allow(ip); !allowed {
		secs := int(retryAfter.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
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
	rawSess, id, err := s.auth.LoginWithMeta(req.Username, req.Password, req.TOTPCode, ip, r.UserAgent())
	if err != nil {
		s.limiter.RecordFailure(ip)
		code := http.StatusUnauthorized
		errCode := "login_failed"
		switch {
		case errors.Is(err, auth.ErrTOTPRequired):
			errCode = "totp_required"
		case errors.Is(err, auth.ErrTOTPReplayed):
			errCode = "totp_invalid"
		case errors.Is(err, auth.ErrNotInitialized):
			code = http.StatusConflict
			errCode = "not_initialized"
		}
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: req.Username, Source: "web", Action: "auth.login", Target: ip, Status: "denied", Summary: err.Error(),
		})
		writeErr(w, code, errCode, err.Error())
		return
	}
	s.limiter.RecordSuccess(ip)
	s.setSessionCookie(w, rawSess, r)
	u, _ := s.auth.UserSummary()
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: id.Username, Source: "web", Action: "auth.login", Target: ip, Status: "ok", Summary: "login succeeded",
	})
	role := id.Role
	if role == "" {
		role = model.RoleAdmin
	}
	writeOK(w, http.StatusOK, map[string]any{
		"initialized":   true,
		"authenticated": true,
		"user":          id.Username,
		"role":          role,
		"totp_enabled":  u.TOTPEnabled,
		"csrf_token":    id.CSRFToken,
		"scope":         id.Scope,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		id, ok := s.auth.ValidateSession(c.Value)
		if ok {
			gotCSRF := r.Header.Get("X-Keel-CSRF")
			if gotCSRF == "" || subtle.ConstantTimeCompare([]byte(gotCSRF), []byte(id.CSRFToken)) != 1 {
				writeErr(w, http.StatusForbidden, "csrf_invalid", "missing or invalid X-Keel-CSRF header")
				return
			}
			_ = s.auth.Logout(c.Value)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isHTTPS(r),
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
	cur := currentSessionCookie(r)
	if err := s.auth.EnableTOTP(req.Code, cur); err != nil {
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
	cur := currentSessionCookie(r)
	if err := s.auth.DisableTOTP(req.Code, cur); err != nil {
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
		Name          string `json:"name"`
		Scope         string `json:"scope"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	var ttl time.Duration
	if req.ExpiresInDays > 0 {
		if req.ExpiresInDays > 3650 {
			writeErr(w, http.StatusBadRequest, "validation_failed", "expires_in_days cannot exceed 3650")
			return
		}
		ttl = time.Duration(req.ExpiresInDays) * 24 * time.Hour
	}
	pub, secret, err := s.auth.CreateAPITokenWithExpiry(req.Name, req.Scope, ttl)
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

// ---- Overview & Topology ----

type overviewBundle struct {
	overview model.Overview
	sites    []model.Site
	stacks   []model.Stack
	services []model.ServiceSpec
	caps     model.Capabilities
}

func (s *Server) buildOverview(rng string) model.Overview {
	return s.buildOverviewData(rng).overview
}

func (s *Server) buildOverviewData(rng string) overviewBundle {
	metrics := s.sampler.Latest()
	sites, _ := s.proxy.ListSites()
	stacks, _ := s.runtime.ListStacks()
	services, _ := s.runtime.ListServices()
	drifts, _ := s.store.DetectDrift()
	pending := s.plans.CountPending()
	dm := s.firewall.Deadman()
	caps, _ := s.capabilitiesCached(false)
	bindWarn := ""
	if sysinfo.IsNonLoopbackBind(s.cfg.BindAddr) {
		bindWarn = fmt.Sprintf("Control plane is bound to non-loopback address %s; prefer 127.0.0.1 with SSH tunnel or Tailscale.", s.cfg.BindAddr)
	}
	audit, _ := s.store.ListAudit(10, "")
	history := s.sampler.HistoryRange(rng)
	ov := model.Overview{
		Host:      metrics,
		History:   history,
		Attention: sysinfo.BuildAttention(metrics, sites, stacks, drifts, pending, dm, s.cfg.BindAddr),
		Counts: map[string]int{
			"sites":         len(sites),
			"stacks":        len(stacks),
			"services":      len(services),
			"drift":         len(drifts),
			"pending_plans": pending,
		},
		ProxyEngine:     caps.ProxyEngine,
		DockerAvailable: caps.Docker,
		GitEnabled:      caps.GitEnabled,
		Deadman:         dm,
		BindWarning:     bindWarn,
		RecentAudit:     audit,
		Version:         s.cfg.Version,
	}
	return overviewBundle{
		overview: ov,
		sites:    sites,
		stacks:   stacks,
		services: services,
		caps:     caps,
	}
}

func (s *Server) makeRespCacheKey(kind, rng string) responseCacheKey {
	var samplerAtNs int64
	if s.sampler != nil {
		samplerAtNs = s.sampler.Latest().CollectedAt.UnixNano()
	}
	var storeGen uint64
	if s.store != nil {
		storeGen = s.store.MutationGen()
	}
	var dockerGen uint64
	if s.runtime != nil {
		dockerGen = s.runtime.DockerGen()
	}
	var alertGen uint64
	if s.alerts != nil {
		alertGen = s.alerts.EventsGen()
	}
	var dm model.DeadmanStatus
	if s.firewall != nil {
		dm = s.firewall.Deadman()
	}
	return responseCacheKey{
		kind:             kind,
		rng:              rng,
		storeGen:         storeGen,
		samplerAtNs:      samplerAtNs,
		dockerGen:        dockerGen,
		alertGen:         alertGen,
		deadmanActive:    dm.Active,
		deadmanRev:       dm.RevisionID,
		deadmanRemaining: dm.RemainingSeconds,
		respGen:          s.respCacheGen.Load(),
	}
}

func (s *Server) serveCachedJSON(w http.ResponseWriter, r *http.Request, cacheSlot, kind, rng string, build func() any) {
	key := s.makeRespCacheKey(kind, rng)
	now := time.Now()

	s.respCacheMu.RLock()
	ent := s.respCache[cacheSlot]
	s.respCacheMu.RUnlock()

	if ent != nil && ent.key == key && now.Sub(ent.builtAt) < respCacheTTL {
		h := w.Header()
		h["Content-Type"] = hdrJSONCT
		h["Cache-Control"] = hdrNoCache
		h["Etag"] = ent.etagSlice
		if ifNoneMatchMatches(r.Header.Get("If-None-Match"), ent.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		h["Content-Length"] = ent.clSlice
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ent.body)
		return
	}

	data := build()
	// Re-read key after build so dockerGen/sampler updates performed during build are reflected.
	postKey := s.makeRespCacheKey(kind, rng)

	buf := etagBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	if err := json.NewEncoder(buf).Encode(apiEnvelope{OK: true, Data: data}); err != nil {
		putEtagBuf(buf)
		writeErr(w, http.StatusInternalServerError, "encode_error", err.Error())
		return
	}
	body := make([]byte, buf.Len())
	copy(body, buf.Bytes())
	putEtagBuf(buf)

	etag := weakETag(body)
	rec := &cachedHTTPResponse{
		key:       postKey,
		builtAt:   time.Now(),
		etag:      etag,
		etagSlice: []string{etag},
		clSlice:   []string{strconv.Itoa(len(body))},
		body:      body,
	}

	s.respCacheMu.Lock()
	if s.respCache == nil {
		s.respCache = make(map[string]*cachedHTTPResponse, 8)
	}
	if len(s.respCache) >= maxRespCacheEntries {
		clear(s.respCache)
	}
	s.respCache[cacheSlot] = rec
	s.respCacheMu.Unlock()

	h := w.Header()
	h["Content-Type"] = hdrJSONCT
	h["Cache-Control"] = hdrNoCache
	h["Etag"] = rec.etagSlice
	if ifNoneMatchMatches(r.Header.Get("If-None-Match"), rec.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h["Content-Length"] = rec.clSlice
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(rec.body)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	s.serveCachedJSON(w, r, "overview:1h", "overview", "1h", func() any {
		return s.buildOverview("1h")
	})
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	sites, _ := s.proxy.ListSites()
	stacks, _ := s.runtime.ListStacks()
	services, _ := s.runtime.ListServices()
	metrics := s.sampler.Latest()
	certs := s.loadCertMeta()
	var containers []model.DockerContainer
	if s.runtime.DockerAvailable() {
		if cs, err := s.runtime.ListContainers(r.Context(), true); err == nil {
			containers = cs
		}
	}
	writeOK(w, http.StatusOK, topology.BuildWithOptions(sites, stacks, services, metrics.Ports, s.proxy.DetectEngine(), topology.Options{
		Certs:      certs,
		Containers: containers,
	}))
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	cur := currentSessionCookie(r)
	if err := s.auth.ChangePassword(req.CurrentPassword, req.NewPassword, cur); err != nil {
		writeErr(w, http.StatusBadRequest, "password_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: "web", Action: "auth.password_change", Target: "admin", Status: "ok", Summary: "rotated administrator password (other sessions revoked)"})
	writeOK(w, http.StatusOK, map[string]any{"changed": true})
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, s.auth.ListSessions(currentSessionCookie(r)))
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
	count, err := s.auth.RevokeOtherSessions(currentSessionCookie(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "session_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{Actor: actorOf(id), Source: "web", Action: "auth.sessions_revoke_others", Target: "admin", Status: "ok", Summary: fmt.Sprintf("revoked %d other sessions", count)})
	writeOK(w, http.StatusOK, map[string]any{"revoked_count": count})
}

// ---- Sites ----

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
	name := r.PathValue("name")
	env, err := s.runtime.GetStackEnvValues(name)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "stack.read_secret_env",
		Target:  name,
		Status:  "ok",
		Summary: fmt.Sprintf("read plaintext .env (%d keys)", len(env)),
	})
	writeOK(w, http.StatusOK, env)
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
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: actorOf(id), Source: id.Kind, Action: "service." + req.Action, Target: r.PathValue("name"), Status: "error", Summary: err.Error(),
		})
		writeErr(w, http.StatusBadRequest, "action_error", err.Error())
		return
	}
	status := "ok"
	if !res.OK {
		status = "error"
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "service." + req.Action, Target: r.PathValue("name"), Status: status, Summary: res.Command,
	})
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
		"driver":   s.firewall.DriverName(),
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
		State                  model.FirewallState `json:"state"`
		ExpectedRevision       int                 `json:"expected_revision"`
		AllowProtectedOverride bool                `json:"allow_protected_override"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	settings, _ := s.store.LoadSettings()
	dur := time.Duration(settings.DeadmanSeconds) * time.Second
	if dur <= 0 {
		dur = time.Duration(s.cfg.DeadmanSeconds) * time.Second
	}
	out, err := s.firewall.ApplyWithOptions(req.State, firewall.ApplyOptions{
		ExpectedRevision:       req.ExpectedRevision,
		AllowProtectedOverride: req.AllowProtectedOverride,
		DeadmanDuration:        dur,
	}, actorOf(id), id.Kind)
	if err != nil {
		if errors.Is(err, firewall.ErrRuleStale) {
			writeErr(w, http.StatusConflict, "rule_stale", err.Error())
			return
		}
		if errors.Is(err, firewall.ErrProtectedBlock) {
			writeErr(w, http.StatusForbidden, "protected_port_blocked", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "firewall_invalid", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"state":         out.State,
		"revision":      out.Revision,
		"prev_revision": out.PrevRevision,
		"deadman":       out.Deadman,
		"driver":        out.Driver,
		"applied":       out.Applied,
		"dry_run":       out.DryRun,
	})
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
	if id.Kind == "session" {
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
	var req struct {
		ConfirmHighRisk bool `json:"confirm_high_risk"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	p, err := s.plans.ApproveWithOptions(r.PathValue("id"), actorOf(id), id.Kind, plans.ApproveOptions{
		ConfirmHighRisk: req.ConfirmHighRisk,
	})
	if err != nil {
		writePlanErr(w, "approve_error", err)
		return
	}
	writeOK(w, http.StatusOK, p)
}

func (s *Server) handleRollbackPlan(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		ConfirmHighRisk bool `json:"confirm_high_risk"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	p, err := s.plans.Rollback(r.PathValue("id"), actorOf(id), id.Kind, req.ConfirmHighRisk)
	if err != nil {
		writePlanErr(w, "rollback_error", err)
		return
	}
	writeOK(w, http.StatusOK, p)
}

func writePlanErr(w http.ResponseWriter, fallbackCode string, err error) {
	switch {
	case errors.Is(err, plans.ErrPlanConflict):
		writeErr(w, http.StatusConflict, "plan_conflict", err.Error())
	case errors.Is(err, plans.ErrPlanNotPending):
		writeErr(w, http.StatusConflict, "plan_not_pending", err.Error())
	case errors.Is(err, plans.ErrPlanExpired):
		writeErr(w, http.StatusGone, "plan_expired", err.Error())
	case errors.Is(err, plans.ErrHighRiskConfirmationRequired):
		writeErr(w, http.StatusForbidden, "high_risk_confirmation_required", err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "plan not found")
	default:
		writeErr(w, http.StatusBadRequest, fallbackCode, err.Error())
	}
}

func (s *Server) handleRejectPlan(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Reason string `json:"reason"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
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
	switch {
	case strings.HasPrefix(rev.Path, "sites/"), strings.HasPrefix(rev.Path, "reverse-proxy/"):
		_ = s.proxy.ReconcileRenderedConfig(actorOf(id), id.Kind)
	case strings.HasPrefix(rev.Path, "firewall/"):
		_ = s.firewall.ReconcileRenderedConfig(actorOf(id), id.Kind)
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
	switch {
	case strings.HasPrefix(rev.Path, "sites/"):
		_ = s.proxy.ReconcileRenderedConfig(actorOf(id), id.Kind)
	case strings.HasPrefix(rev.Path, "firewall/"):
		_ = s.firewall.ReconcileRenderedConfig(actorOf(id), id.Kind)
	}
	writeOK(w, http.StatusOK, rev)
}

func (s *Server) handleRevertDrift(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Target  string   `json:"target"`
		Targets []string `json:"targets"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	seen := make(map[string]bool)
	var requested []string
	addReq := func(v string) bool {
		v = strings.TrimSpace(v)
		if v == "" {
			return true
		}
		if strings.HasPrefix(v, "/") || strings.Contains(v, "\\") || strings.Contains(v, "..") {
			writeErr(w, http.StatusBadRequest, "validation_failed", fmt.Sprintf("invalid drift target %q", v))
			return false
		}
		if !seen[v] {
			seen[v] = true
			requested = append(requested, v)
		}
		return true
	}
	if !addReq(req.Target) {
		return
	}
	for _, t := range req.Targets {
		if !addReq(t) {
			return
		}
	}
	if len(requested) == 0 {
		writeErr(w, http.StatusBadRequest, "validation_failed", "target or targets is required")
		return
	}

	drifts, err := s.store.DetectDriftFresh()
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	matches := make([]model.DriftItem, 0, len(requested))
	for _, key := range requested {
		found := false
		for _, item := range drifts {
			if item.Path == key || item.Target == key {
				matches = append(matches, item)
				found = true
				break
			}
		}
		if !found {
			writeErr(w, http.StatusNotFound, "not_found", fmt.Sprintf("drifted managed target %q not found", key))
			return
		}
	}

	reverted := make([]string, 0, len(matches))
	var lastRev model.Revision
	for _, item := range matches {
		revs, rErr := s.store.ListRevisions(item.Target, 20)
		if rErr != nil {
			writeStoreErr(w, rErr)
			return
		}
		var chosen *model.Revision
		for i := range revs {
			if revs[i].Path == item.Path && revs[i].SHA256 == item.ExpectedSHA256 && revs[i].SHA256 != "" {
				chosen = &revs[i]
				break
			}
		}
		if chosen == nil {
			for i := range revs {
				if revs[i].Path == item.Path && revs[i].SHA256 != "" {
					chosen = &revs[i]
					break
				}
			}
		}
		if chosen == nil {
			writeErr(w, http.StatusConflict, "no_snapshot", fmt.Sprintf("no restorable snapshot found for %q", item.Path))
			return
		}
		newRev, rbErr := s.store.RollbackRevision(chosen.ID, actorOf(id), id.Kind)
		if rbErr != nil {
			writeStoreErr(w, rbErr)
			return
		}
		switch {
		case strings.HasPrefix(newRev.Path, "sites/"):
			_ = s.proxy.ReconcileRenderedConfig(actorOf(id), id.Kind)
		case strings.HasPrefix(newRev.Path, "firewall/"):
			_ = s.firewall.ReconcileRenderedConfig(actorOf(id), id.Kind)
		}
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor:   actorOf(id),
			Source:  id.Kind,
			Action:  "drift.reverted",
			Target:  newRev.Path,
			Status:  "ok",
			Summary: "reverted external edit to " + newRev.Path,
		})
		reverted = append(reverted, newRev.Path)
		lastRev = newRev
	}

	if len(reverted) == 1 && len(req.Targets) == 0 {
		writeOK(w, http.StatusOK, map[string]any{
			"reverted": true,
			"target":   reverted[0],
			"revision": lastRev,
		})
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"reverted":         true,
		"target":           reverted[0],
		"reverted_targets": reverted,
		"count":            len(reverted),
	})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	action := r.URL.Query().Get("action")
	events, total, err := s.store.ListAuditPaged(limit, offset, action)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":   true,
		"data": events,
		"meta": map[string]any{"total": total, "limit": limit, "offset": offset},
	})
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
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	pass := req.Passphrase
	if pass == "" {
		if stored, err := s.store.GetSecret("backup_passphrase"); err == nil && stored != "" {
			pass = stored
		}
	}
	arch, err := s.backup.RunBackup(pass, req.PolicyID, actorOf(id), id.Kind)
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
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(abs)))
	http.ServeFile(w, r, abs)
}

func (s *Server) handleVerifyArchive(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	ok, msg, err := s.backup.VerifyArchive(r.PathValue("id"), req.Passphrase)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"valid": ok, "message": msg})
}

func (s *Server) handleRestorePreview(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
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
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	count, safety, err := s.backup.RestoreArchive(r.PathValue("id"), req.Passphrase, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "restore_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"restored_files": count, "safety_backup": safety})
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

func (s *Server) handleRunSchedule(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	out, err := s.backup.RunScheduleNow(r.Context(), r.PathValue("id"), actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "schedule_run_error", out)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handleDeleteSchedule(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if err := s.backup.DeleteSchedule(r.PathValue("id"), actorOf(id), id.Kind); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": r.PathValue("id")})
}

// ---- Logs (Delta SSE) & Console ----

func (s *Server) handleTailLogs(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	source, err := s.validateLogSource(r.URL.Query().Get("source"), r.URL.Query().Get("target"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "logs_error", err.Error())
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	entries, err := s.runtime.TailLogs(
		source,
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

var secretArgRe = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*|bearer\s+|password\s*[:=]\s*|--password\s+|token\s*[:=]\s*|secret\s*[:=]\s*|api[_-]?key\s*[:=]\s*)([^\s"']+)`)

func redactCommand(cmd string) string {
	return secretArgRe.ReplaceAllString(cmd, "${1}[REDACTED]")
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
	safeCmd := redactCommand(req.Command)
	res, err := s.runtime.ExecConsole(r.Context(), req.Command, allowShell)
	if err != nil {
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: actorOf(id), Source: "console", Action: "console.blocked", Target: safeCmd, Status: "denied", Summary: err.Error(),
		})
		writeErr(w, http.StatusForbidden, "command_blocked", err.Error())
		return
	}
	status := "ok"
	if res.ExitCode != 0 {
		status = "error"
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: "console", Action: "console.exec", Target: res.Mode, Status: status, Summary: fmt.Sprintf("%s (exit=%d)", safeCmd, res.ExitCode),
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
	st.WebhookSecretSet = s.store.HasSecret("webhook_secret")
	st.BackupPassphraseSet = s.store.HasSecret("backup_passphrase")
	writeOK(w, http.StatusOK, st)
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		model.Settings
		WebhookSecret    string `json:"webhook_secret"`
		BackupPassphrase string `json:"backup_passphrase"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	existing, _ := s.store.LoadSettings()
	st := req.Settings
	if s.store.HasSecret("webhook_secret") {
		if err := store.ValidateSecretTargetChange(existing.WebhookURL, st.WebhookURL, req.WebhookSecret, "********"); err != nil {
			writeErr(w, http.StatusBadRequest, "secret_target_changed", err.Error())
			return
		}
	}
	if req.WebhookSecret != "" && req.WebhookSecret != "********" {
		if err := s.store.SetSecret("webhook_secret", req.WebhookSecret); err != nil {
			writeStoreErr(w, err)
			return
		}
	}
	if req.BackupPassphrase != "" && req.BackupPassphrase != "********" {
		if err := s.store.SetSecret("backup_passphrase", req.BackupPassphrase); err != nil {
			writeStoreErr(w, err)
			return
		}
	}
	for _, cidr := range st.TrustedProxies {
		if err := model.ValidateCIDR(cidr); err != nil {
			writeErr(w, http.StatusBadRequest, "validation_failed", "invalid trusted_proxies CIDR: "+err.Error())
			return
		}
	}
	if !s.cfg.AllowShell {
		st.AllowShell = false
	}
	st.WebhookSecretSet = s.store.HasSecret("webhook_secret")
	st.BackupPassphraseSet = s.store.HasSecret("backup_passphrase")
	saved, rev, err := s.store.SaveSettings(st, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "settings_invalid", err.Error())
		return
	}
	s.storeSettingsCache(saved)
	s.capsCacheMu.Lock()
	s.capsCacheAt = time.Time{}
	s.capsCacheMu.Unlock()
	s.auth.SetSessionPolicy(
		time.Duration(saved.SessionTTLMinutes)*time.Minute,
		time.Duration(saved.SessionIdleMinutes)*time.Minute,
	)
	saved.BindAddr = s.cfg.BindAddr
	saved.WebhookSecretSet = s.store.HasSecret("webhook_secret")
	saved.BackupPassphraseSet = s.store.HasSecret("backup_passphrase")
	writeOK(w, http.StatusOK, map[string]any{"settings": saved, "revision": rev})
}

// ---- SPA static server ----

var (
	hdrJSCT      = []string{"application/javascript; charset=utf-8"}
	hdrCSSCT     = []string{"text/css; charset=utf-8"}
	hdrHTMLCT    = []string{"text/html; charset=utf-8"}
	hdrSVGCT     = []string{"image/svg+xml"}
	hdrPlainCT   = []string{"text/plain; charset=utf-8"}
	hdrCacheReva = []string{"no-cache"}
	hdrCache1h   = []string{"public, max-age=3600"}
	hdrCache1d   = []string{"public, max-age=86400"}
)

func setAssetHeaders(w http.ResponseWriter, reqPath, etag string, versioned bool) {
	h := w.Header()
	h["Etag"] = []string{etag}
	ext := strings.ToLower(path.Ext(reqPath))
	switch ext {
	case ".js", ".mjs":
		h["Content-Type"] = hdrJSCT
		if versioned {
			h["Cache-Control"] = hdrCacheImm
		} else {
			h["Cache-Control"] = hdrCacheReva
		}
	case ".css":
		h["Content-Type"] = hdrCSSCT
		if versioned {
			h["Cache-Control"] = hdrCacheImm
		} else {
			h["Cache-Control"] = hdrCacheReva
		}
	case ".html":
		h["Content-Type"] = hdrHTMLCT
		h["Cache-Control"] = hdrNoStore
	case ".svg":
		h["Content-Type"] = hdrSVGCT
		if versioned {
			h["Cache-Control"] = hdrCacheImm
		} else {
			h["Cache-Control"] = hdrCache1h
		}
	default:
		base := path.Base(reqPath)
		if strings.HasPrefix(strings.ToUpper(base), "LICENSE") {
			h["Content-Type"] = hdrPlainCT
			h["Cache-Control"] = hdrCache1d
			return
		}
		if mt := mime.TypeByExtension(ext); mt != "" {
			h["Content-Type"] = []string{mt}
		}
		if versioned {
			h["Cache-Control"] = hdrCacheImm
		}
	}
}

// queryParamFast extracts a query parameter without allocating a url.Values map
// when the value contains no percent-encoding or '+' spaces.
func queryParamFast(r *http.Request, key string) string {
	raw := r.URL.RawQuery
	if raw == "" {
		return ""
	}
	for len(raw) > 0 {
		var part string
		if idx := strings.IndexByte(raw, '&'); idx >= 0 {
			part = raw[:idx]
			raw = raw[idx+1:]
		} else {
			part = raw
			raw = ""
		}
		eq := strings.IndexByte(part, '=')
		var k, v string
		if eq >= 0 {
			k, v = part[:eq], part[eq+1:]
		} else {
			k = part
		}
		if k != key {
			if strings.IndexByte(k, '%') >= 0 || strings.IndexByte(k, '+') >= 0 {
				return r.URL.Query().Get(key)
			}
			continue
		}
		if strings.IndexByte(v, '%') >= 0 || strings.IndexByte(v, '+') >= 0 {
			return r.URL.Query().Get(key)
		}
		return v
	}
	return ""
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeErr(w, http.StatusNotFound, "not_found", "API route not found")
		return
	}
	reqPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if reqPath == "" || reqPath == "." {
		reqPath = "index.html"
	}
	versioned := strings.TrimSpace(queryParamFast(r, "v")) != ""
	raw, gz, etag, ct, ok := web.AssetEntry(reqPath)
	if !ok {
		// Never mask missing static assets with 200 index.html.
		if ext := strings.ToLower(path.Ext(reqPath)); ext != "" && ext != ".html" {
			writeErr(w, http.StatusNotFound, "not_found", "asset not found")
			return
		}
		raw, gz, etag, ct, ok = web.AssetEntry("index.html")
		if !ok {
			http.Error(w, "UI assets missing", http.StatusInternalServerError)
			return
		}
		reqPath = "index.html"
		versioned = false
	}
	setAssetHeaders(w, reqPath, etag, versioned)
	h := w.Header()
	if len(h["Content-Type"]) == 0 && ct != "" {
		h["Content-Type"] = []string{ct}
	}
	if reqPath != "index.html" && ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		h["Content-Length"] = []string{strconv.Itoa(len(raw))}
		w.WriteHeader(http.StatusOK)
		return
	}
	if len(gz) > 0 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h["Content-Encoding"] = hdrGzipEnc
		h.Add("Vary", "Accept-Encoding")
		h["Content-Length"] = []string{strconv.Itoa(len(gz))}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gz)
		return
	}
	h["Content-Length"] = []string{strconv.Itoa(len(raw))}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// ---- Helpers ----

func decodeStrict(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON payload: "+err.Error())
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad_request", "unexpected trailing JSON data")
		return false
	}
	return true
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		return true
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid JSON payload: "+err.Error())
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "bad_request", "unexpected trailing JSON data")
		return false
	}
	return true
}

func writeOK(w http.ResponseWriter, status int, data any) {
	h := w.Header()
	h["Content-Type"] = hdrJSONCT
	h["Cache-Control"] = hdrNoStore
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiEnvelope{OK: true, Data: data})
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	h := w.Header()
	h["Content-Type"] = hdrJSONCT
	h["Cache-Control"] = hdrNoStore
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiErrEnvelope{
		OK:    false,
		Error: model.APIError{Code: code, Message: msg},
	})
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrPathEscape):
		writeErr(w, http.StatusForbidden, "path_escape", err.Error())
	case errors.Is(err, store.ErrProtected):
		writeErr(w, http.StatusForbidden, "path_protected", err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "resource not found")
	default:
		writeErr(w, http.StatusBadRequest, "bad_request", err.Error())
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, raw string, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    raw,
		Path:     "/",
		MaxAge:   86400,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPS(r),
	})
}

func currentSessionCookie(r *http.Request) string {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		return c.Value
	}
	return ""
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
	if v, ok := r.Context().Value(ctxClientIPKey).(string); ok && v != "" {
		return v
	}
	return splitHost(r.RemoteAddr)
}

func isHTTPS(r *http.Request) bool {
	if v, ok := r.Context().Value(ctxHTTPSKey).(bool); ok {
		return v
	}
	return r.TLS != nil
}

func splitHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func ipInCIDRs(ipStr string, cidrs []string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, raw := range cidrs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Contains(addr) {
				return true
			}
		} else if a, err := netip.ParseAddr(raw); err == nil && a.Unmap() == addr {
			return true
		}
	}
	return false
}
