package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/store"
)

var headerKeyRe = regexp.MustCompile(`^[A-Za-z0-9-]+$`)

// Driver abstracts real reverse-proxy validation & hot-reload backends.
type Driver interface {
	Name() string // "caddy" | "nginx" | "dryrun"
	Available() bool
	Validate(ctx context.Context, cfgPath string) error
	Reload(ctx context.Context, cfgPath string) error
}

// ApplyResult reports honest validation/reload outcomes (never lies on dry-run).
type ApplyResult struct {
	Driver     string `json:"driver"`
	Applied    bool   `json:"applied"`
	DryRun     bool   `json:"dry_run"`
	Validated  bool   `json:"validated"`
	Reloaded   bool   `json:"reloaded"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	Output     string `json:"output"`
	Error      string `json:"error,omitempty"`
}

// CertPathResolver maps a TLSCertID to on-disk certificate and key PEM paths.
type CertPathResolver func(certID string) (certPath, keyPath string, ok bool)

type caddyDriver struct{}

func (caddyDriver) Name() string { return "caddy" }
func (caddyDriver) Available() bool {
	_, err := exec.LookPath("caddy")
	return err == nil
}
func (caddyDriver) Validate(ctx context.Context, cfgPath string) error {
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(rctx, "caddy", "validate", "--config", cfgPath, "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}
func (caddyDriver) Reload(ctx context.Context, cfgPath string) error {
	rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(rctx, "caddy", "reload", "--config", cfgPath, "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

type nginxDriver struct{}

func (nginxDriver) Name() string { return "nginx" }
func (nginxDriver) Available() bool {
	_, err := exec.LookPath("nginx")
	return err == nil
}

var (
	nginxListenPortRe = regexp.MustCompile(`(?m)^(\s*listen\s+)(?:(?:\[::\]|0\.0\.0\.0|127\.0\.0\.1):)?(\d+)((?:\s+[^;]*)?;)`)
	nginxTempOnce     sync.Once
	nginxTempMods     []string
)

func nginxTempPathDirectives(tmpDir string) string {
	nginxTempOnce.Do(func() {
		out, err := exec.Command("nginx", "-V").CombinedOutput()
		info := string(out)
		if err != nil {
			info = ""
		}
		nginxTempMods = []string{"client_body_temp_path", "proxy_temp_path"}
		for _, opt := range []struct {
			flag string
			dir  string
		}{
			{"--without-http_fastcgi_module", "fastcgi_temp_path"},
			{"--without-http_uwsgi_module", "uwsgi_temp_path"},
			{"--without-http_scgi_module", "scgi_temp_path"},
		} {
			if !strings.Contains(info, opt.flag) {
				nginxTempMods = append(nginxTempMods, opt.dir)
			}
		}
	})
	var sb strings.Builder
	for _, dir := range nginxTempMods {
		fmt.Fprintf(&sb, "    %s %q;\n", dir, tmpDir)
	}
	return sb.String()
}

func (nginxDriver) Validate(ctx context.Context, cfgPath string) error {
	// Wrap single server block snippets inside a minimal events/http harness.
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	target := cfgPath
	if !strings.Contains(string(raw), "events") {
		tmpDir, dErr := os.MkdirTemp("", "kn-*")
		if dErr != nil {
			return dErr
		}
		defer os.RemoveAll(tmpDir)
		cfgFile := filepath.Join(tmpDir, "nginx.conf")
		pidFile := filepath.Join(tmpDir, "nginx.pid")
		errLog := filepath.Join(tmpDir, "error.log")
		// Bind syntax-check listeners to temp unix sockets so non-root runs
		// and live hosts with :80/:443 already bound don't fail on EACCES/EADDRINUSE.
		sockIdx := 0
		body := nginxListenPortRe.ReplaceAllStringFunc(string(raw), func(m string) string {
			sub := nginxListenPortRe.FindStringSubmatch(m)
			if len(sub) != 4 {
				return m
			}
			port, pErr := strconv.Atoi(sub[2])
			if pErr != nil || port <= 0 || port >= 1024 {
				return m
			}
			sockIdx++
			return fmt.Sprintf("%sunix:%s/l%d.sock%s", sub[1], tmpDir, sockIdx, sub[3])
		})
		wrapped := fmt.Sprintf(
			"pid %q;\nerror_log %q;\nevents {}\nhttp {\n    access_log off;\n%s%s\n}\n",
			pidFile,
			errLog,
			nginxTempPathDirectives(tmpDir),
			body,
		)
		if wErr := os.WriteFile(cfgFile, []byte(wrapped), 0o600); wErr != nil {
			return wErr
		}
		target = cfgFile
	}
	rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(rctx, "nginx", "-t", "-c", target).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}
func (nginxDriver) Reload(ctx context.Context, _ string) error {
	rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	out, err := exec.CommandContext(rctx, "nginx", "-s", "reload").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return errors.New(msg)
	}
	return nil
}

type dryRunDriver struct{}

func (dryRunDriver) Name() string                           { return "dryrun" }
func (dryRunDriver) Available() bool                        { return false }
func (dryRunDriver) Validate(context.Context, string) error { return nil }
func (dryRunDriver) Reload(context.Context, string) error   { return nil }

const proxyEngineCacheTTL = 5 * time.Minute

type binCacheEntry struct {
	found     bool
	checkedAt time.Time
}

// Manager manages declarative Site specs, renders Caddyfile and Nginx dialects,
// performs real validation/reload with rollback, and caches upstream probes without revision spam.
type Manager struct {
	store           *store.Store
	mu              sync.RWMutex
	driver          Driver
	certResolver    CertPathResolver
	probes          map[string]model.ProbeResult
	probeClient     *http.Client
	cachedPath      string
	binCache        map[string]binCacheEntry
	sitesCacheGen   uint64
	sitesCacheValid bool
	sitesCache      []model.Site
}

func New(st *store.Store) *Manager {
	return &Manager{
		store:       st,
		probes:      make(map[string]model.ProbeResult),
		probeClient: netguard.NewSafeClient(5*time.Second, true), // allow local loopback upstreams, always block metadata IPs
		binCache:    make(map[string]binCacheEntry),
	}
}

func (m *Manager) SetDriver(d Driver) {
	m.mu.Lock()
	m.driver = d
	m.mu.Unlock()
}

func (m *Manager) SetCertResolver(fn CertPathResolver) {
	m.mu.Lock()
	m.certResolver = fn
	m.mu.Unlock()
}

// InvalidateEngineCache clears cached proxy binary LookPath results.
func (m *Manager) InvalidateEngineCache() {
	m.mu.Lock()
	m.cachedPath = ""
	m.binCache = make(map[string]binCacheEntry)
	m.mu.Unlock()
}

func (m *Manager) hasProxyBinary(name string) bool {
	curPath := os.Getenv("PATH")
	now := time.Now()
	m.mu.RLock()
	if m.cachedPath == curPath {
		if ent, ok := m.binCache[name]; ok && now.Sub(ent.checkedAt) < proxyEngineCacheTTL {
			m.mu.RUnlock()
			return ent.found
		}
	}
	m.mu.RUnlock()

	_, err := exec.LookPath(name)
	found := err == nil

	m.mu.Lock()
	if m.cachedPath != curPath {
		m.cachedPath = curPath
		m.binCache = make(map[string]binCacheEntry)
	}
	if m.binCache == nil {
		m.binCache = make(map[string]binCacheEntry)
	}
	m.binCache[name] = binCacheEntry{found: found, checkedAt: time.Now()}
	m.mu.Unlock()
	return found
}

func (m *Manager) activeDriver(engine string) Driver {
	m.mu.RLock()
	custom := m.driver
	m.mu.RUnlock()
	if custom != nil {
		return custom
	}
	switch engine {
	case "nginx":
		if m.hasProxyBinary("nginx") {
			return nginxDriver{}
		}
		return dryRunDriver{}
	case "caddy":
		if m.hasProxyBinary("caddy") {
			return caddyDriver{}
		}
		return dryRunDriver{}
	default:
		return dryRunDriver{}
	}
}

func (m *Manager) DetectEngine() string {
	if m.hasProxyBinary("caddy") {
		return "caddy"
	}
	if m.hasProxyBinary("nginx") {
		return "nginx"
	}
	if s, err := m.store.LoadSettings(); err == nil && (s.ProxyEngine == "caddy" || s.ProxyEngine == "nginx") {
		return s.ProxyEngine
	}
	return "caddy"
}

func (m *Manager) DriverName() string {
	return m.activeDriver(m.DetectEngine()).Name()
}

// ValidateSite rigorously rejects CRLF, config block delimiters, invalid TLS modes,
// unsafe HealthPath/StaticRoot, and malformed headers or upstreams.
func ValidateSite(s model.Site) []string {
	var msgs []string
	if err := model.ValidateName(s.Name); err != nil {
		msgs = append(msgs, err.Error())
	}
	if len(s.Domains) == 0 {
		msgs = append(msgs, "at least one domain is required")
	}
	for _, d := range s.Domains {
		if err := model.ValidateDomain(d); err != nil {
			msgs = append(msgs, err.Error())
		}
	}
	allUpstreams := collectUpstreams(s)
	hasUpstream := len(allUpstreams) > 0
	hasStatic := strings.TrimSpace(s.StaticRoot) != ""
	if !hasUpstream && !hasStatic {
		msgs = append(msgs, "either upstream/upstreams URL or static_root must be set")
	}
	for _, rawUp := range allUpstreams {
		up := strings.TrimSpace(rawUp)
		if strings.ContainsAny(up, "\r\n\t ;{}'\"`\\") {
			msgs = append(msgs, "upstream contains forbidden characters")
		} else {
			u, err := url.Parse(up)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				msgs = append(msgs, fmt.Sprintf("upstream %q must be a valid http(s):// URL", up))
			}
		}
	}
	for i, rd := range s.Redirects {
		from := strings.TrimSpace(rd.From)
		to := strings.TrimSpace(rd.To)
		if !strings.HasPrefix(from, "/") || strings.ContainsAny(from, "\r\n\t ;{}'\"`\\") {
			msgs = append(msgs, fmt.Sprintf("redirect[%d]: from %q must start with '/' and contain no forbidden characters", i, from))
		}
		if strings.ContainsAny(to, "\r\n\t ;{}'\"`\\") || (!strings.HasPrefix(to, "/") && !strings.HasPrefix(to, "http://") && !strings.HasPrefix(to, "https://")) {
			msgs = append(msgs, fmt.Sprintf("redirect[%d]: to %q must be a relative path or http(s) URL", i, to))
		}
		if rd.Code != 0 && rd.Code != 301 && rd.Code != 302 && rd.Code != 307 && rd.Code != 308 {
			msgs = append(msgs, fmt.Sprintf("redirect[%d]: code must be 301, 302, 307, or 308", i))
		}
	}
	for _, cidr := range s.IPAllow {
		if err := model.ValidateCIDR(cidr); err != nil {
			msgs = append(msgs, "ip_allow: "+err.Error())
		}
	}
	for _, cidr := range s.IPDeny {
		if err := model.ValidateCIDR(cidr); err != nil {
			msgs = append(msgs, "ip_deny: "+err.Error())
		}
	}
	if s.BasicAuthEnabled {
		u := strings.TrimSpace(s.BasicAuthUser)
		if u == "" || strings.ContainsAny(u, "\r\n\t :;{}'\"`\\") {
			msgs = append(msgs, "basic_auth_user is required and cannot contain forbidden characters")
		}
	}
	if s.RateLimitRPS < 0 || s.RateLimitRPS > 100000 {
		msgs = append(msgs, "rate_limit_rps must be between 0 and 100000")
	}
	if lp := strings.TrimSpace(s.AccessLogPath); lp != "" {
		if err := ValidateAccessLogPath(lp); err != nil {
			msgs = append(msgs, fmt.Sprintf("access_log_path %q %s", lp, err.Error()))
		}
	}
	if s.CustomSnippet != "" {
		if err := validateCustomSnippet(s.CustomSnippet); err != nil {
			msgs = append(msgs, err.Error())
		}
	}
	if hasStatic {
		root := strings.TrimSpace(s.StaticRoot)
		if strings.ContainsAny(root, "\r\n\t ;{}'\"`\\") || strings.Contains(root, "..") || !strings.HasPrefix(root, "/") {
			msgs = append(msgs, fmt.Sprintf("static_root %q must be a safe absolute path", root))
		}
	}
	if hp := strings.TrimSpace(s.HealthPath); hp != "" {
		if !strings.HasPrefix(hp, "/") || strings.ContainsAny(hp, "\r\n\t ;{}'\"`\\") {
			msgs = append(msgs, fmt.Sprintf("health_path %q must start with '/' and contain no control characters", hp))
		}
	}
	if s.TLSMode != "" && s.TLSMode != "auto" && s.TLSMode != "custom" && s.TLSMode != "off" {
		msgs = append(msgs, "tls_mode must be auto, custom, or off")
	}
	if s.TLSMode == "custom" && strings.TrimSpace(s.TLSCertID) == "" {
		msgs = append(msgs, "tls_cert_id is required when tls_mode is custom")
	}
	if s.ForceHTTPS && s.TLSMode == "off" {
		msgs = append(msgs, "force_https cannot be enabled when tls_mode is off")
	}
	if s.ForceHTTPS && !s.AutoHTTPS && s.TLSMode != "custom" && s.TLSMode != "auto" {
		msgs = append(msgs, "force_https requires auto_https or custom TLS certificate")
	}
	if s.MaxBodyMB < 0 || s.MaxBodyMB > 10240 {
		msgs = append(msgs, "max_body_mb must be between 0 and 10240")
	}
	for k, v := range s.Headers {
		if !headerKeyRe.MatchString(k) {
			msgs = append(msgs, fmt.Sprintf("invalid header name %q", k))
		}
		if strings.ContainsAny(v, "\r\n;{}\"`\\") {
			msgs = append(msgs, fmt.Sprintf("header %q value contains forbidden characters", k))
		}
	}
	if s.ProxyEngine != "" && s.ProxyEngine != "caddy" && s.ProxyEngine != "nginx" {
		msgs = append(msgs, "proxy_engine must be caddy or nginx")
	}
	return msgs
}

// ValidateDomainsConflict detects duplicate enabled domain bindings across distinct sites.
func ValidateDomainsConflict(existing []model.Site, next model.Site) []string {
	if !next.Enabled {
		return nil
	}
	want := make(map[string]bool, len(next.Domains))
	for _, d := range next.Domains {
		want[strings.ToLower(strings.TrimSpace(d))] = true
	}
	var conflicts []string
	for _, s := range existing {
		if !s.Enabled || s.Name == next.Name {
			continue
		}
		for _, d := range s.Domains {
			ld := strings.ToLower(strings.TrimSpace(d))
			if want[ld] {
				conflicts = append(conflicts, fmt.Sprintf("domain %q is already bound by site %q", d, s.Name))
			}
		}
	}
	sort.Strings(conflicts)
	return conflicts
}

func effectiveTLSMode(s model.Site) string {
	if s.TLSMode != "" {
		return s.TLSMode
	}
	if s.AutoHTTPS {
		return "auto"
	}
	return "off"
}

func RenderCaddyfile(sites []model.Site) string {
	return renderCaddyfileWithResolver(sites, nil)
}

func (m *Manager) renderCaddyfile(sites []model.Site) string {
	m.mu.RLock()
	fn := m.certResolver
	m.mu.RUnlock()
	return renderCaddyfileWithResolver(sites, fn)
}

func renderCaddyfileWithResolver(sites []model.Site, resolver CertPathResolver) string {
	var sb strings.Builder
	sb.WriteString("# Generated by Keel Control Plane — Config-as-Source\n")
	sb.WriteString("# Deleting Keel will NOT break running Caddy sites.\n\n")
	sorted := append([]model.Site(nil), sites...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	enabledCount := 0
	for _, s := range sorted {
		if !s.Enabled {
			continue
		}
		enabledCount++
		tlsMode := effectiveTLSMode(s)
		domains := make([]string, 0, len(s.Domains))
		httpRedirects := make([]string, 0, len(s.Domains))
		for _, d := range s.Domains {
			d = strings.TrimSpace(d)
			if tlsMode == "off" && !strings.HasPrefix(d, "http://") && !strings.HasPrefix(d, "https://") {
				domains = append(domains, "http://"+d)
			} else {
				domains = append(domains, d)
				if s.ForceHTTPS && (tlsMode == "auto" || tlsMode == "custom") && !strings.HasPrefix(d, "http://") {
					httpRedirects = append(httpRedirects, "http://"+strings.TrimPrefix(d, "https://"))
				}
			}
		}
		fmt.Fprintf(&sb, "# site: %s (tls=%s)\n", s.Name, tlsMode)
		if len(httpRedirects) > 0 {
			fmt.Fprintf(&sb, "%s {\n    redir https://{host}{uri} permanent\n}\n", strings.Join(httpRedirects, ", "))
		}
		fmt.Fprintf(&sb, "%s {\n", strings.Join(domains, ", "))
		if tlsMode == "custom" && s.TLSCertID != "" && resolver != nil {
			if certPath, keyPath, ok := resolver(s.TLSCertID); ok {
				fmt.Fprintf(&sb, "    tls %s %s\n", certPath, keyPath)
			} else {
				fmt.Fprintf(&sb, "    # WARNING: custom tls_cert_id %q unresolved\n", s.TLSCertID)
			}
		}
		sb.WriteString("    encode zstd gzip\n")
		if s.AccessLogPath != "" {
			fmt.Fprintf(&sb, "    log {\n        output file %s\n        format json\n    }\n", s.AccessLogPath)
		}
		if s.RateLimitRPS > 0 {
			fmt.Fprintf(&sb, "    # rate_limit %d rps (edge enforcement requires optional caddy-ratelimit plugin)\n", s.RateLimitRPS)
		}
		if len(s.IPDeny) > 0 {
			fmt.Fprintf(&sb, "    @keel_deny remote_ip %s\n    abort @keel_deny\n", strings.Join(s.IPDeny, " "))
		}
		if len(s.IPAllow) > 0 {
			fmt.Fprintf(&sb, "    @keel_not_allow not remote_ip %s\n    abort @keel_not_allow\n", strings.Join(s.IPAllow, " "))
		}
		if s.BasicAuthEnabled && s.BasicAuthUser != "" {
			if s.BasicAuthHash != "" {
				fmt.Fprintf(&sb, "    basic_auth {\n        %s %s\n    }\n", s.BasicAuthUser, s.BasicAuthHash)
			} else {
				fmt.Fprintf(&sb, "    # basic_auth enabled for user %q (attach bcrypt hash from secret vault)\n", s.BasicAuthUser)
			}
		}
		for _, rd := range s.Redirects {
			code := rd.Code
			if code == 0 {
				code = 301
			}
			fmt.Fprintf(&sb, "    redir %s %s %d\n", rd.From, rd.To, code)
		}
		if s.MaxBodyMB > 0 {
			fmt.Fprintf(&sb, "    request_body {\n        max_size %dMB\n    }\n", s.MaxBodyMB)
		}
		if len(s.Headers) > 0 {
			sb.WriteString("    header {\n")
			for _, k := range sortedKeys(s.Headers) {
				fmt.Fprintf(&sb, "        %s %q\n", k, s.Headers[k])
			}
			sb.WriteString("    }\n")
		}
		upstreams := collectUpstreams(s)
		if len(upstreams) > 0 {
			fmt.Fprintf(&sb, "    reverse_proxy %s {\n", strings.Join(upstreams, " "))
			if len(upstreams) > 1 {
				sb.WriteString("        lb_policy round_robin\n")
			}
			if s.WebSocket {
				sb.WriteString("        # WebSocket upgrades handled natively by Caddy\n")
			}
			sb.WriteString("        header_up Host {upstream_hostport}\n")
			sb.WriteString("    }\n")
		} else if s.StaticRoot != "" {
			fmt.Fprintf(&sb, "    root * %s\n", s.StaticRoot)
			sb.WriteString("    file_server\n")
		}
		if strings.TrimSpace(s.CustomSnippet) != "" {
			for _, line := range strings.Split(strings.TrimSpace(s.CustomSnippet), "\n") {
				sb.WriteString("    " + line + "\n")
			}
		}
		sb.WriteString("}\n\n")
	}
	if enabledCount == 0 {
		sb.WriteString("# No enabled sites yet.\n")
	}
	return sb.String()
}

// RenderNginxSite renders an Nginx server block without emitting broken SSL directives
// when certificate/key paths are unavailable.
func RenderNginxSite(s model.Site) string {
	return renderNginxSiteWithResolver(s, nil)
}

// RenderNginx is an alias for RenderNginxSite.
func RenderNginx(s model.Site) string {
	return RenderNginxSite(s)
}

func (m *Manager) renderNginxSite(s model.Site) string {
	m.mu.RLock()
	fn := m.certResolver
	m.mu.RUnlock()
	return renderNginxSiteWithResolver(s, fn)
}

var nonZoneCharRe = regexp.MustCompile(`[^a-z0-9]+`)

// nginxRateLimitZone derives a deterministic, bounded, collision-safe Nginx
// limit_req_zone name strictly matching ^keel_[a-z0-9_]+$.
func nginxRateLimitZone(name string) string {
	raw := strings.TrimSpace(name)
	slug := strings.Trim(nonZoneCharRe.ReplaceAllString(strings.ToLower(raw), "_"), "_")
	if slug == "" {
		slug = "site"
	}
	const maxSlug = 36 // "keel_" (5) + slug (<=36) + "_" (1) + hash6 (6) <= 48
	if len(slug) > maxSlug {
		slug = strings.TrimRight(slug[:maxSlug], "_")
		if slug == "" {
			slug = "site"
		}
	}
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("keel_%s_%x", slug, sum[:3])
}

func nginxRateLimitBurst(rps int) int {
	if b := rps * 2; b > 5 {
		return b
	}
	return 5
}

func renderNginxSiteWithResolver(s model.Site, resolver CertPathResolver) string {
	tlsMode := effectiveTLSMode(s)
	var certPath, keyPath string
	hasCert := false
	if tlsMode == "custom" && s.TLSCertID != "" && resolver != nil {
		certPath, keyPath, hasCert = resolver(s.TLSCertID)
	}

	var rateZone string
	var rateBurst int
	if s.RateLimitRPS > 0 {
		rateZone = nginxRateLimitZone(s.Name)
		rateBurst = nginxRateLimitBurst(s.RateLimitRPS)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "# Generated by Keel Control Plane — site: %s (tls=%s)\n", s.Name, tlsMode)
	if rateZone != "" {
		fmt.Fprintf(&sb, "limit_req_zone $binary_remote_addr zone=%s:10m rate=%dr/s;\n\n", rateZone, s.RateLimitRPS)
	}
	upstreams := collectUpstreams(s)
	upstreamName := "keel_" + strings.ReplaceAll(s.Name, "-", "_")
	if len(upstreams) > 1 {
		fmt.Fprintf(&sb, "upstream %s {\n", upstreamName)
		for _, up := range upstreams {
			if u, err := url.Parse(up); err == nil && u.Host != "" {
				fmt.Fprintf(&sb, "    server %s;\n", u.Host)
			}
		}
		sb.WriteString("}\n\n")
	}
	if hasCert && s.ForceHTTPS {
		sb.WriteString("server {\n")
		sb.WriteString("    listen 80;\n")
		fmt.Fprintf(&sb, "    server_name %s;\n", strings.Join(s.Domains, " "))
		sb.WriteString("    return 301 https://$host$request_uri;\n")
		sb.WriteString("}\n\n")
	}

	sb.WriteString("server {\n")
	if hasCert {
		if !s.ForceHTTPS {
			sb.WriteString("    listen 80;\n")
		}
		sb.WriteString("    listen 443 ssl;\n")
		sb.WriteString("    http2 on;\n")
		fmt.Fprintf(&sb, "    ssl_certificate %s;\n", certPath)
		fmt.Fprintf(&sb, "    ssl_certificate_key %s;\n", keyPath)
	} else {
		if tlsMode == "auto" {
			sb.WriteString("    # NOTE: Nginx requires explicit ssl_certificate/ssl_certificate_key (e.g. Certbot or custom TLS cert).\n")
			sb.WriteString("    # Serving HTTP until certificate paths are attached so `nginx -t` passes cleanly.\n")
		} else if tlsMode == "custom" {
			fmt.Fprintf(&sb, "    # WARNING: custom tls_cert_id %q has no resolved PEM paths; serving HTTP.\n", s.TLSCertID)
		}
		sb.WriteString("    listen 80;\n")
	}
	fmt.Fprintf(&sb, "    server_name %s;\n", strings.Join(s.Domains, " "))
	if s.MaxBodyMB > 0 {
		fmt.Fprintf(&sb, "    client_max_body_size %dm;\n", s.MaxBodyMB)
	}
	if s.Compress {
		sb.WriteString("    gzip on;\n    gzip_min_length 1024;\n    gzip_types text/plain text/css application/json application/javascript;\n")
	}
	if s.AccessLogPath != "" {
		fmt.Fprintf(&sb, "    access_log %s;\n", s.AccessLogPath)
	}
	for _, cidr := range s.IPDeny {
		fmt.Fprintf(&sb, "    deny %s;\n", cidr)
	}
	if len(s.IPAllow) > 0 {
		for _, cidr := range s.IPAllow {
			fmt.Fprintf(&sb, "    allow %s;\n", cidr)
		}
		sb.WriteString("    deny all;\n")
	}
	if s.BasicAuthEnabled && s.BasicAuthUser != "" {
		fmt.Fprintf(&sb, "    # basic_auth enabled for user %q (attach htpasswd file)\n", s.BasicAuthUser)
	}
	for _, rd := range s.Redirects {
		code := rd.Code
		if code == 0 {
			code = 301
		}
		fmt.Fprintf(&sb, "    location = %s { return %d %s; }\n", rd.From, code, rd.To)
	}

	writeHeaders := func(indent string) {
		for _, k := range sortedKeys(s.Headers) {
			fmt.Fprintf(&sb, "%sadd_header %s %q always;\n", indent, k, s.Headers[k])
		}
	}

	if len(upstreams) > 0 {
		target := upstreams[0]
		if len(upstreams) > 1 {
			if u, err := url.Parse(upstreams[0]); err == nil && u.Scheme != "" {
				target = u.Scheme + "://" + upstreamName
			} else {
				target = "http://" + upstreamName
			}
		}
		sb.WriteString("    location / {\n")
		if rateZone != "" {
			fmt.Fprintf(&sb, "        limit_req zone=%s burst=%d nodelay;\n", rateZone, rateBurst)
		}
		writeHeaders("        ")
		fmt.Fprintf(&sb, "        proxy_pass %s;\n", target)
		sb.WriteString("        proxy_set_header Host $host;\n")
		sb.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		sb.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		sb.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		sb.WriteString("        proxy_read_timeout 60s;\n")
		sb.WriteString("        proxy_send_timeout 60s;\n")
		if s.WebSocket {
			sb.WriteString("        proxy_http_version 1.1;\n")
			sb.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			sb.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		}
		sb.WriteString("    }\n")
	} else if s.StaticRoot != "" {
		fmt.Fprintf(&sb, "    root %s;\n", s.StaticRoot)
		sb.WriteString("    index index.html;\n")
		sb.WriteString("    location / {\n")
		if rateZone != "" {
			fmt.Fprintf(&sb, "        limit_req zone=%s burst=%d nodelay;\n", rateZone, rateBurst)
		}
		writeHeaders("        ")
		sb.WriteString("        try_files $uri $uri/ =404;\n")
		sb.WriteString("    }\n")
	}
	if strings.TrimSpace(s.CustomSnippet) != "" {
		for _, line := range strings.Split(strings.TrimSpace(s.CustomSnippet), "\n") {
			sb.WriteString("    " + line + "\n")
		}
	}
	sb.WriteString("}\n")
	return sb.String()
}

func cloneSite(s model.Site) model.Site {
	cp := s
	if len(s.Domains) > 0 {
		cp.Domains = append([]string(nil), s.Domains...)
	}
	if len(s.Upstreams) > 0 {
		cp.Upstreams = append([]string(nil), s.Upstreams...)
	}
	if len(s.Redirects) > 0 {
		cp.Redirects = append([]model.SiteRedirect(nil), s.Redirects...)
	}
	if len(s.IPAllow) > 0 {
		cp.IPAllow = append([]string(nil), s.IPAllow...)
	}
	if len(s.IPDeny) > 0 {
		cp.IPDeny = append([]string(nil), s.IPDeny...)
	}
	if len(s.Headers) > 0 {
		cp.Headers = make(map[string]string, len(s.Headers))
		for k, v := range s.Headers {
			cp.Headers[k] = v
		}
	}
	if s.LastProbe != nil {
		p := *s.LastProbe
		cp.LastProbe = &p
	}
	return cp
}

func cloneSitesWithProbesLocked(base []model.Site, probes map[string]model.ProbeResult) []model.Site {
	out := make([]model.Site, len(base))
	for i := range base {
		s := cloneSite(base[i])
		if p, ok := probes[s.Name]; ok {
			cp := p
			s.LastProbe = &cp
		}
		out[i] = s
	}
	return out
}

func (m *Manager) ListSites() ([]model.Site, error) {
	gen := m.store.MutationGen()
	m.mu.RLock()
	if m.sitesCacheValid && m.sitesCacheGen == gen {
		out := cloneSitesWithProbesLocked(m.sitesCache, m.probes)
		m.mu.RUnlock()
		return out, nil
	}
	m.mu.RUnlock()

	entries, err := m.store.ListFiles("sites")
	if err != nil {
		return nil, err
	}

	base := make([]model.Site, 0, len(entries))
	for _, e := range entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".json") {
			continue
		}
		raw, rErr := m.store.ReadFile(e.Path)
		if rErr != nil {
			continue
		}
		var s model.Site
		if json.Unmarshal([]byte(raw), &s) == nil {
			base = append(base, s)
		}
	}
	sort.Slice(base, func(i, j int) bool { return base[i].Name < base[j].Name })

	m.mu.Lock()
	if m.store.MutationGen() == gen {
		m.sitesCache = base
		m.sitesCacheGen = gen
		m.sitesCacheValid = true
	}
	out := cloneSitesWithProbesLocked(base, m.probes)
	m.mu.Unlock()
	return out, nil
}

func (m *Manager) GetSite(name string) (model.Site, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Site{}, err
	}
	raw, err := m.store.ReadFile("sites/" + name + ".json")
	if err != nil {
		return model.Site{}, err
	}
	var s model.Site
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return model.Site{}, err
	}
	m.mu.RLock()
	if p, ok := m.probes[s.Name]; ok {
		cp := p
		s.LastProbe = &cp
	}
	m.mu.RUnlock()
	return s, nil
}

func (m *Manager) PreviewSite(s model.Site, action string) (model.PreviewResult, error) {
	settings, _ := m.store.LoadSettings()
	var allSites []model.Site
	if action != "delete" {
		allSites, _ = m.ListSites()
	}
	res, _, _, _, err := m.previewSiteWith(s, action, settings, allSites, false)
	return res, err
}

func (m *Manager) previewSiteWith(s model.Site, action string, settings model.Settings, allSites []model.Site, needBothConfigs bool) (res model.PreviewResult, caddyRendered string, nginxRendered string, sOut model.Site, err error) {
	if s.ProxyEngine == "" {
		s.ProxyEngine = settings.ProxyEngine
	}
	if action == "" {
		action = "update"
	}
	res = model.PreviewResult{
		TargetPath: "sites/" + s.Name + ".json",
		Risk:       "medium",
	}
	if action == "delete" {
		res.Risk = "high"
		before, _ := m.store.ReadFile(res.TargetPath)
		res.Before = before
		res.Diff = diff.Unified(res.TargetPath, before, "", 3)
		res.Valid = model.ValidateName(s.Name) == nil
		if !res.Valid {
			res.Messages = append(res.Messages, "invalid site name")
		} else {
			res.Messages = append(res.Messages, "Delete preserves a full snapshot for one-click rollback.")
		}
		res.EquivalentCommands = m.equivCommands(s.ProxyEngine, s.Name)
		return res, "", "", s, nil
	}

	errs := ValidateSite(s)
	errs = append(errs, ValidateDomainsConflict(allSites, s)...)
	res.Valid = len(errs) == 0
	res.Messages = append(res.Messages, errs...)

	before, _ := m.store.ReadFile(res.TargetPath)
	sCopy := s
	sCopy.LastProbe = nil // never persist transient probe cache into Config-as-Source JSON
	if sCopy.UpdatedAt.IsZero() {
		sCopy.UpdatedAt = time.Now().UTC()
	}
	afterBytes, _ := json.MarshalIndent(sCopy, "", "  ")
	after := string(afterBytes) + "\n"
	res.Before = before
	res.After = after
	res.Diff = diff.Unified(res.TargetPath, before, after, 3)

	merged := mergeSite(allSites, sCopy)
	if needBothConfigs || s.ProxyEngine == "nginx" {
		nginxRendered = m.renderNginxSite(sCopy)
	}
	if needBothConfigs || s.ProxyEngine != "nginx" {
		caddyRendered = m.renderCaddyfile(merged)
	}
	if s.ProxyEngine == "nginx" {
		res.RenderedConfig = nginxRendered
		if effectiveTLSMode(sCopy) == "auto" {
			res.Messages = append(res.Messages, "warning: Nginx auto TLS requires certbot/custom PEM paths; serving HTTP until attached")
		}
	} else {
		res.RenderedConfig = caddyRendered
	}
	res.EquivalentCommands = m.equivCommands(s.ProxyEngine, s.Name)

	if s.Upstream == "" && s.StaticRoot != "" {
		res.Risk = "low"
	}
	if res.Valid {
		validOK, msg := m.dryRunEngine(context.Background(), s.ProxyEngine, res.RenderedConfig)
		if !validOK {
			res.Valid = false
		}
		res.Messages = append(res.Messages, msg)
	}
	return res, caddyRendered, nginxRendered, sCopy, nil
}

// SaveSite validates and persists site JSON + rendered Caddyfile + Nginx conf in a single batch write,
// avoiding redundant renders and skipping unchanged Nginx conf rewrites.
func (m *Manager) SaveSite(s model.Site, author, source string) (model.Site, model.Revision, model.PreviewResult, error) {
	settings, _ := m.store.LoadSettings()
	if s.ProxyEngine == "" {
		s.ProxyEngine = settings.ProxyEngine
	}
	s.LastProbe = nil
	s.UpdatedAt = time.Now().UTC()

	allSites, _ := m.ListSites()
	preview, caddyRendered, nginxRendered, savedSite, err := m.previewSiteWith(s, "update", settings, allSites, true)
	if err != nil {
		return savedSite, model.Revision{}, preview, err
	}
	if !preview.Valid {
		return savedSite, model.Revision{}, preview, errors.New(strings.Join(preview.Messages, "; "))
	}

	ops := []store.WriteOp{
		{
			Rel:     "sites/" + savedSite.Name + ".json",
			Content: preview.After,
			Target:  "site:" + savedSite.Name,
			Summary: fmt.Sprintf("save site %s (%s)", savedSite.Name, strings.Join(savedSite.Domains, ", ")),
		},
		{
			Rel:     "reverse-proxy/Caddyfile",
			Content: caddyRendered,
			Target:  "proxy:caddy",
			Summary: "regenerate Caddyfile for " + savedSite.Name,
		},
	}
	nginxRel := "reverse-proxy/nginx/" + savedSite.Name + ".conf"
	if existingNginx, rErr := m.store.ReadFile(nginxRel); rErr != nil || existingNginx != nginxRendered {
		ops = append(ops, store.WriteOp{
			Rel:     nginxRel,
			Content: nginxRendered,
			Target:  "proxy:nginx:" + savedSite.Name,
			Summary: "regenerate Nginx conf for " + savedSite.Name,
		})
	}
	revs, err := m.store.AtomicWriteBatch(ops, store.WriteMeta{
		Author:  author,
		Source:  source,
		Summary: fmt.Sprintf("save site %s", savedSite.Name),
	})
	if err != nil || len(revs) == 0 {
		return savedSite, model.Revision{}, preview, err
	}
	return savedSite, revs[0], preview, nil
}

func (m *Manager) DeleteSite(name, author, source string) (model.Revision, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Revision{}, err
	}
	rev, err := m.store.DeleteFile("sites/"+name+".json", store.WriteMeta{
		Target:  "site:" + name,
		Summary: "delete site " + name,
		Author:  author,
		Source:  source,
	})
	if err != nil {
		return model.Revision{}, err
	}
	_ = m.ReconcileRenderedConfig(author, source)
	if _, delErr := m.store.DeleteFile("reverse-proxy/nginx/"+name+".conf", store.WriteMeta{
		Target:  "proxy:nginx:" + name,
		Summary: "remove Nginx conf for " + name,
		Author:  author,
		Source:  source,
	}); delErr != nil && !errors.Is(delErr, store.ErrNotFound) {
		return rev, delErr
	}
	m.mu.Lock()
	delete(m.probes, name)
	m.mu.Unlock()
	return rev, nil
}

// ReconcileRenderedConfig regenerates Caddyfile and Nginx snippets from current site specs
// (invoked after rollback or drift adoption).
func (m *Manager) ReconcileRenderedConfig(author, source string) error {
	allSites, err := m.ListSites()
	if err != nil {
		return err
	}
	ops := make([]store.WriteOp, 0, len(allSites)+1)
	ops = append(ops, store.WriteOp{
		Rel:     "reverse-proxy/Caddyfile",
		Content: m.renderCaddyfile(allSites),
		Target:  "proxy:caddy",
		Summary: "reconcile Caddyfile",
	})
	for _, s := range allSites {
		ops = append(ops, store.WriteOp{
			Rel:     "reverse-proxy/nginx/" + s.Name + ".conf",
			Content: m.renderNginxSite(s),
			Target:  "proxy:nginx:" + s.Name,
			Summary: "reconcile Nginx conf for " + s.Name,
		})
	}
	_, err = m.store.AtomicWriteBatch(ops, store.WriteMeta{
		Author:  author,
		Source:  source,
		Summary: "reconcile reverse-proxy configs",
	})
	return err
}

// ApplyConfig validates and reloads the live reverse-proxy driver.
// Falls back honestly to DryRun: true / Applied: false when no driver binary is available.
func (m *Manager) ApplyConfig(ctx context.Context, author, source string) (ApplyResult, error) {
	settings, _ := m.store.LoadSettings()
	engine := settings.ProxyEngine
	if engine != "nginx" {
		engine = "caddy"
	}
	drv := m.activeDriver(engine)
	if !drv.Available() {
		return ApplyResult{
			Driver:  "dryrun",
			Applied: false,
			DryRun:  true,
			Output:  fmt.Sprintf("No %s binary detected; configs rendered in %s/reverse-proxy/ for manual apply.", engine, m.store.DataDir()),
		}, nil
	}

	cfgRel := "reverse-proxy/Caddyfile"
	if drv.Name() == "nginx" {
		entries, _ := m.store.ListFiles("reverse-proxy/nginx")
		if len(entries) > 0 {
			cfgRel = entries[0].Path
		}
	}
	cfgPath, err := m.store.SafePath(cfgRel)
	if err != nil {
		return ApplyResult{Driver: drv.Name(), Error: err.Error()}, err
	}

	if err := drv.Validate(ctx, cfgPath); err != nil {
		_ = m.store.AppendAudit(model.AuditEvent{
			Actor:   author,
			Source:  source,
			Action:  "proxy.apply",
			Target:  drv.Name(),
			Status:  "error",
			Summary: "validation failed: " + err.Error(),
		})
		return ApplyResult{Driver: drv.Name(), Validated: false, Error: err.Error(), Output: err.Error()}, err
	}
	if err := drv.Reload(ctx, cfgPath); err != nil {
		rolledBack := false
		if revs, rErr := m.store.ListRevisions("proxy:"+drv.Name(), 2); rErr == nil && len(revs) >= 2 {
			if _, rbErr := m.store.RollbackRevision(revs[1].ID, "proxy-rollback", "system"); rbErr == nil {
				rolledBack = true
			}
		}
		_ = m.store.AppendAudit(model.AuditEvent{
			Actor:   author,
			Source:  source,
			Action:  "proxy.apply",
			Target:  drv.Name(),
			Status:  "error",
			Summary: fmt.Sprintf("reload failed (rolled_back=%v): %s", rolledBack, err.Error()),
		})
		return ApplyResult{Driver: drv.Name(), Validated: true, Reloaded: false, RolledBack: rolledBack, Error: err.Error(), Output: err.Error()}, err
	}
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "proxy.apply",
		Target:  drv.Name(),
		Status:  "ok",
		Summary: "validated and reloaded " + drv.Name(),
	})
	return ApplyResult{
		Driver:    drv.Name(),
		Applied:   true,
		DryRun:    false,
		Validated: true,
		Reloaded:  true,
		Output:    "validated and reloaded " + drv.Name(),
	}, nil
}

// ProbeSite probes Upstream + HealthPath using netguard (allows local loopback upstreams,
// ALWAYS blocks cloud metadata/link-local/unspecified/multicast) and caches LastProbe in memory.
func (m *Manager) ProbeSite(ctx context.Context, name string) (model.ProbeResult, error) {
	s, err := m.GetSite(name)
	if err != nil {
		return model.ProbeResult{}, err
	}
	res := model.ProbeResult{Site: s.Name, Upstream: s.Upstream}
	if strings.TrimSpace(s.Upstream) == "" {
		res.Error = "static site has no upstream URL to probe"
		return res, nil
	}
	probeURL := strings.TrimRight(strings.TrimSpace(s.Upstream), "/")
	if hp := strings.TrimSpace(s.HealthPath); hp != "" {
		probeURL += hp
	}
	res.Upstream = probeURL

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		res.Error = err.Error()
		m.cacheProbe(s.Name, res)
		return res, nil
	}
	start := time.Now()
	resp, err := m.probeClient.Do(req)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		m.cacheProbe(s.Name, res)
		return res, nil
	}
	_ = resp.Body.Close()
	res.Status = resp.StatusCode
	res.OK = resp.StatusCode < 500
	m.cacheProbe(s.Name, res)
	return res, nil
}

func (m *Manager) cacheProbe(name string, res model.ProbeResult) {
	m.mu.Lock()
	m.probes[name] = res
	m.mu.Unlock()
}

func (m *Manager) equivCommands(engine, name string) []string {
	dir := m.store.DataDir()
	if engine == "nginx" {
		return []string{
			fmt.Sprintf("nginx -t -c %s/reverse-proxy/nginx/%s.conf", dir, name),
			"nginx -s reload",
		}
	}
	return []string{
		fmt.Sprintf("caddy validate --config %s/reverse-proxy/Caddyfile", dir),
		fmt.Sprintf("caddy reload --config %s/reverse-proxy/Caddyfile", dir),
	}
}

func (m *Manager) dryRunEngine(ctx context.Context, engine, rendered string) (bool, string) {
	drv := m.activeDriver(engine)
	if !drv.Available() {
		return true, fmt.Sprintf("dryrun: %s binary not installed; passed static syntax and injection checks", engine)
	}
	tmp, err := os.CreateTemp("", "keel-proxy-validate-*")
	if err != nil {
		return true, fmt.Sprintf("%s detected (temp file unavailable for dry-run: %v)", drv.Name(), err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(rendered); err != nil {
		_ = tmp.Close()
		return true, fmt.Sprintf("%s detected (write temp failed: %v)", drv.Name(), err)
	}
	_ = tmp.Close()
	if err := drv.Validate(ctx, tmp.Name()); err != nil {
		return false, fmt.Sprintf("%s validation failed: %s", drv.Name(), err.Error())
	}
	return true, fmt.Sprintf("%s dry-run validation passed", drv.Name())
}

func mergeSite(existing []model.Site, next model.Site) []model.Site {
	out := make([]model.Site, 0, len(existing)+1)
	replaced := false
	for _, s := range existing {
		if s.Name == next.Name {
			out = append(out, next)
			replaced = true
		} else {
			out = append(out, s)
		}
	}
	if !replaced {
		out = append(out, next)
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func collectUpstreams(s model.Site) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(raw string) {
		u := strings.TrimSpace(raw)
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	add(s.Upstream)
	for _, u := range s.Upstreams {
		add(u)
	}
	return out
}

func validateCustomSnippet(snippet string) error {
	if strings.ContainsRune(snippet, 0) || strings.ContainsRune(snippet, '\r') {
		return errors.New("custom_snippet cannot contain NUL or CR characters")
	}
	depth := 0
	for _, r := range snippet {
		if r == '{' {
			depth++
		} else if r == '}' {
			depth--
			if depth < 0 {
				return errors.New("custom_snippet has unbalanced braces")
			}
		}
	}
	if depth != 0 {
		return errors.New("custom_snippet has unbalanced braces")
	}
	return nil
}
