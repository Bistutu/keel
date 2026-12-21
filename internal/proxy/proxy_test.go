package proxy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

type fakeDriver struct {
	name      string
	avail     bool
	valErr    error
	reloadErr error
	reloads   int
}

func (f *fakeDriver) Name() string                           { return f.name }
func (f *fakeDriver) Available() bool                        { return f.avail }
func (f *fakeDriver) Validate(context.Context, string) error { return f.valErr }
func (f *fakeDriver) Reload(context.Context, string) error {
	f.reloads++
	return f.reloadErr
}

func TestValidateSiteBlocksInjectionAndConflicts(t *testing.T) {
	bad := model.Site{
		Name:       "evil",
		Domains:    []string{"example.com; }\nrespond \"pwned\""},
		Upstream:   "http://127.0.0.1:3000",
		Headers:    map[string]string{"X-Test": "ok\nadd_header evil 1"},
		HealthPath: "healthz",
		TLSMode:    "invalid",
		Enabled:    true,
	}
	errs := ValidateSite(bad)
	if len(errs) < 4 {
		t.Fatalf("expected domain/header/health_path/tls_mode errors, got %+v", errs)
	}

	existing := []model.Site{{Name: "a", Domains: []string{"app.example.com"}, Enabled: true}}
	conflicts := ValidateDomainsConflict(existing, model.Site{Name: "b", Domains: []string{"APP.example.com"}, Enabled: true})
	if len(conflicts) != 1 {
		t.Fatalf("expected 1 duplicate domain conflict, got %+v", conflicts)
	}
}

func TestSaveSiteNginxTLSForceHTTPSAndDriver(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mgr := New(st)
	drv := &fakeDriver{name: "caddy", avail: true}
	mgr.SetDriver(drv)
	mgr.SetCertResolver(func(id string) (string, string, bool) {
		if id == "cert-1" {
			return "/etc/keel/cert.pem", "/etc/keel/key.pem", true
		}
		return "", "", false
	})

	site := model.Site{
		Name:       "blog",
		Domains:    []string{"blog.example.com"},
		Upstream:   "http://127.0.0.1:8080",
		AutoHTTPS:  true,
		ForceHTTPS: true,
		TLSMode:    "auto",
		WebSocket:  true,
		HealthPath: "/healthz",
		Enabled:    true,
		Headers:    map[string]string{"X-Frame-Options": "SAMEORIGIN"},
	}
	prev, err := mgr.PreviewSite(site, "create")
	if err != nil || !prev.Valid || !strings.Contains(prev.Diff, "blog.example.com") {
		t.Fatalf("unexpected preview: %+v err=%v", prev, err)
	}
	if _, _, _, err := mgr.SaveSite(site, "admin", "api"); err != nil {
		t.Fatal(err)
	}
	caddy, err := st.ReadFile("reverse-proxy/Caddyfile")
	if err != nil || !strings.Contains(caddy, "reverse_proxy http://127.0.0.1:8080") || !strings.Contains(caddy, "redir https://{host}{uri} permanent") {
		t.Fatalf("unexpected Caddyfile: %q err=%v", caddy, err)
	}
	// Auto TLS on Nginx without cert paths MUST NOT emit broken `listen 443 ssl`.
	ngAuto, err := st.ReadFile("reverse-proxy/nginx/blog.conf")
	if err != nil || strings.Contains(ngAuto, "listen 443 ssl") || !strings.Contains(ngAuto, "proxy_pass http://127.0.0.1:8080;") {
		t.Fatalf("unexpected auto-TLS nginx conf: %q err=%v", ngAuto, err)
	}
	// Custom TLS with resolver emits ssl_certificate and redirect block.
	siteCustom := site
	siteCustom.TLSMode = "custom"
	siteCustom.TLSCertID = "cert-1"
	ngCustom := mgr.renderNginxSite(siteCustom)
	if !strings.Contains(ngCustom, "ssl_certificate /etc/keel/cert.pem;") || !strings.Contains(ngCustom, "return 301 https://$host$request_uri;") {
		t.Fatalf("unexpected custom-TLS nginx conf:\n%s", ngCustom)
	}

	// ApplyConfig reports real success with live driver.
	res, err := mgr.ApplyConfig(context.Background(), "admin", "api")
	if err != nil || !res.Applied || !res.Reloaded || drv.reloads != 1 {
		t.Fatalf("unexpected ApplyConfig result: %+v err=%v", res, err)
	}
	// Validation failure returns error without reload.
	drv.valErr = errors.New("syntax error")
	if _, err := mgr.ApplyConfig(context.Background(), "admin", "api"); err == nil {
		t.Fatal("expected ApplyConfig validation error")
	}
	// Honest dry-run when unavailable.
	mgr.SetDriver(&fakeDriver{name: "dryrun", avail: false})
	dr, err := mgr.ApplyConfig(context.Background(), "admin", "api")
	if err != nil || dr.Applied || !dr.DryRun {
		t.Fatalf("expected honest dryrun result, got %+v err=%v", dr, err)
	}
}

func TestPR7SiteParityRenderingAndAccessLog(t *testing.T) {
	site := model.Site{
		Name:             "api-gw",
		Domains:          []string{"api.example.com"},
		Upstreams:        []string{"http://127.0.0.1:8081", "http://127.0.0.1:8082"},
		Redirects:        []model.SiteRedirect{{From: "/old", To: "/new", Code: 301}},
		IPAllow:          []string{"10.0.0.0/8"},
		IPDeny:           []string{"203.0.113.9"},
		BasicAuthEnabled: true,
		BasicAuthUser:    "ops",
		Compress:         true,
		RateLimitRPS:     50,
		AccessLogPath:    "/var/log/keel/api.log",
		CustomSnippet:    "# custom header\nheader X-Keel \"ok\"",
		Enabled:          true,
		TLSMode:          "off",
	}
	if errs := ValidateSite(site); len(errs) != 0 {
		t.Fatalf("unexpected validation errors: %+v", errs)
	}
	bad := site
	bad.CustomSnippet = "location / { broken"
	bad.IPDeny = []string{"not-a-cidr"}
	if errs := ValidateSite(bad); len(errs) < 2 {
		t.Fatalf("expected brace and CIDR validation errors, got %+v", errs)
	}

	caddy := RenderCaddyfile([]model.Site{site})
	for _, want := range []string{
		"reverse_proxy http://127.0.0.1:8081 http://127.0.0.1:8082",
		"lb_policy round_robin",
		"redir /old /new 301",
		"@keel_deny remote_ip 203.0.113.9",
		"@keel_not_allow not remote_ip 10.0.0.0/8",
		"output file /var/log/keel/api.log",
		"# rate_limit 50 rps (edge enforcement requires optional caddy-ratelimit plugin)",
		"basic_auth enabled for user \"ops\"",
	} {
		if !strings.Contains(caddy, want) {
			t.Errorf("Caddyfile missing %q:\n%s", want, caddy)
		}
	}

	ng := RenderNginxSite(site)
	zone := nginxRateLimitZone(site.Name)
	for _, want := range []string{
		"limit_req_zone $binary_remote_addr zone=" + zone + ":10m rate=50r/s;",
		"upstream keel_api_gw {",
		"server 127.0.0.1:8081;",
		"server 127.0.0.1:8082;",
		"proxy_pass http://keel_api_gw;",
		"gzip on;",
		"deny 203.0.113.9;",
		"allow 10.0.0.0/8;",
		"deny all;",
		"location = /old { return 301 /new; }",
		"access_log /var/log/keel/api.log;",
		"limit_req zone=" + zone + " burst=100 nodelay;",
	} {
		if !strings.Contains(ng, want) {
			t.Errorf("Nginx config missing %q:\n%s", want, ng)
		}
	}

	sample := strings.Join([]string{
		`1.2.3.4 - - [19/Dec/2026:10:00:00 +0000] "GET /home?a=1 HTTP/1.1" 200 100 "-" "curl"`,
		`1.2.3.4 - - [19/Dec/2026:10:00:01 +0000] "GET /miss HTTP/1.1" 404 20 "-" "curl"`,
		`{"ts":1766138402,"status":502,"size":50,"request":{"remote_ip":"5.6.7.8","method":"POST","uri":"/api/v1"}}`,
		`{"ts":1766138403,"status":301,"size":0,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/old"}}`,
		`malformed line should be skipped safely`,
	}, "\n")
	stats := AnalyzeAccessLogReader(strings.NewReader(sample), 5)
	if stats.TotalRequests != 4 || stats.TotalBytes != 170 {
		t.Fatalf("unexpected totals: %+v", stats)
	}
	if stats.Status2xx != 1 || stats.Status3xx != 1 || stats.Status4xx != 1 || stats.Status5xx != 1 {
		t.Fatalf("unexpected status buckets: %+v", stats)
	}
	if len(stats.TopIPs) == 0 || stats.TopIPs[0].Key != "1.2.3.4" || stats.TopIPs[0].Count != 3 {
		t.Fatalf("unexpected TopIPs: %+v", stats.TopIPs)
	}
	if len(stats.RecentErrors) != 2 || stats.RecentErrors[0].Status != 502 {
		t.Fatalf("unexpected RecentErrors: %+v", stats.RecentErrors)
	}
}

func TestAccessLogPathSafety(t *testing.T) {
	// Valid paths (standard log path, temp path, user-specified .log path)
	for _, okPath := range []string{
		"/var/log/keel/api.log",
		"/var/log/nginx/access.log",
		"/tmp/test-access.log",
		"/srv/myapp/logs/access.log",
	} {
		if err := ValidateAccessLogPath(okPath); err != nil {
			t.Errorf("ValidateAccessLogPath(%q) unexpected error: %v", okPath, err)
		}
	}

	// Blocked private/system directories and unsafe syntax
	for _, badPath := range []string{
		"relative/access.log",
		"/var/log/../etc/passwd",
		"/var/log/bad;name.log",
		"/",
		"/etc/passwd",
		"/etc/nginx/nginx.conf",
		"/ETC/passwd",
		"/private/etc/passwd",
		"/proc/self/environ",
		"/sys/kernel/notes",
		"/dev/zero",
		"/boot/config",
		"/root/.ssh/authorized_keys",
		"/root/secret.log",
		"/home/alice/.ssh/id_rsa",
		"/home/alice/.gnupg/pubring.kbx",
		"/home/alice/.aws/credentials",
		"/home/alice/.kube/config",
	} {
		if err := ValidateAccessLogPath(badPath); err == nil {
			t.Errorf("ValidateAccessLogPath(%q) expected rejection", badPath)
		}
		if _, err := AnalyzeAccessLogFile(badPath, 1024, 5); err == nil {
			t.Errorf("AnalyzeAccessLogFile(%q) expected rejection", badPath)
		}
	}

	// ValidateSite enforces private-dir rejection early.
	site := model.Site{
		Name:          "secret-site",
		Domains:       []string{"secret.example.com"},
		Upstream:      "http://127.0.0.1:8080",
		AccessLogPath: "/etc/shadow",
		Enabled:       true,
	}
	if errs := ValidateSite(site); len(errs) == 0 || !strings.Contains(strings.Join(errs, "; "), "access_log_path") {
		t.Fatalf("expected ValidateSite access_log_path error, got %+v", errs)
	}

	// Disk checks: valid regular file, symlink rejection, directory symlink to /etc, directory rejection, missing file.
	tmp := t.TempDir()
	realLog := filepath.Join(tmp, "site.log")
	line := "1.2.3.4 - - [19/Dec/2026:10:00:00 +0000] \"GET /ok HTTP/1.1\" 200 42 \"-\" \"curl\"\n"
	if err := os.WriteFile(realLog, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	stats, err := AnalyzeAccessLogFile(realLog, 4096, 5)
	if err != nil || stats.TotalRequests != 1 || stats.Status2xx != 1 {
		t.Fatalf("expected valid regular log file to parse, got stats=%+v err=%v", stats, err)
	}

	symLog := filepath.Join(tmp, "link.log")
	if err := os.Symlink(realLog, symLog); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeAccessLogFile(symLog, 4096, 5); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	symDir := filepath.Join(tmp, "etc-link")
	if err := os.Symlink("/etc", symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeAccessLogFile(filepath.Join(symDir, "passwd"), 4096, 5); err == nil {
		t.Fatal("expected symlinked directory targeting /etc to be rejected")
	}

	if _, err := AnalyzeAccessLogFile(tmp, 4096, 5); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected directory rejection, got %v", err)
	}

	if _, err := AnalyzeAccessLogFile(filepath.Join(tmp, "missing.log"), 4096, 5); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing file, got %v", err)
	}
}

func TestNginxRateLimitZoneAndPresets(t *testing.T) {
	zoneRe := regexp.MustCompile(`^keel_[a-z0-9_]+$`)

	zDash := nginxRateLimitZone("a-b.com")
	zUnder := nginxRateLimitZone("a_b.com")
	if zDash == zUnder {
		t.Fatalf("expected distinct zone names for a-b.com and a_b.com, both got %q", zDash)
	}
	if !zoneRe.MatchString(zDash) || !zoneRe.MatchString(zUnder) {
		t.Fatalf("zone names must match %s, got %q and %q", zoneRe, zDash, zUnder)
	}

	// Hostile input cannot inject Nginx syntax or exceed bounded zone length.
	zEvil := nginxRateLimitZone("evil; }\nlimit_req_zone foo " + strings.Repeat("x", 80))
	if !zoneRe.MatchString(zEvil) || len(zEvil) > 48 {
		t.Fatalf("unexpected sanitized zone %q (len=%d)", zEvil, len(zEvil))
	}

	// Long names sharing a prefix stay distinct.
	prefix := strings.Repeat("a", 60)
	if nginxRateLimitZone(prefix+"1") == nginxRateLimitZone(prefix+"2") {
		t.Fatal("expected distinct zone names for long names sharing a prefix")
	}

	// Burst math: max(5, rps*2)
	for _, tc := range []struct{ rps, want int }{
		{1, 5},
		{2, 5},
		{3, 6},
		{50, 100},
	} {
		if got := nginxRateLimitBurst(tc.rps); got != tc.want {
			t.Fatalf("nginxRateLimitBurst(%d) = %d, want %d", tc.rps, got, tc.want)
		}
	}

	// Placement: limit_req_zone outside server {}, limit_req inside location / for upstream and static sites.
	for _, tc := range []struct {
		name string
		site model.Site
	}{
		{
			name: "upstream",
			site: model.Site{
				Name:         "app-one",
				Domains:      []string{"one.example.com"},
				Upstream:     "http://127.0.0.1:8080",
				RateLimitRPS: 2,
				Enabled:      true,
				TLSMode:      "off",
			},
		},
		{
			name: "static",
			site: model.Site{
				Name:         "docs-site",
				Domains:      []string{"docs.example.com"},
				StaticRoot:   "/srv/www/docs",
				RateLimitRPS: 2,
				Enabled:      true,
				TLSMode:      "off",
			},
		},
	} {
		ng := RenderNginxSite(tc.site)
		zone := nginxRateLimitZone(tc.site.Name)
		zoneDecl := "limit_req_zone $binary_remote_addr zone=" + zone + ":10m rate=2r/s;"
		reqUse := "limit_req zone=" + zone + " burst=5 nodelay;"
		zoneIdx := strings.Index(ng, zoneDecl)
		serverIdx := strings.Index(ng, "server {")
		locIdx := strings.Index(ng, "location / {")
		reqIdx := strings.Index(ng, reqUse)
		if zoneIdx < 0 || serverIdx < 0 || zoneIdx >= serverIdx {
			t.Fatalf("%s: expected limit_req_zone before server {}, got:\n%s", tc.name, ng)
		}
		if locIdx < 0 || reqIdx <= locIdx {
			t.Fatalf("%s: expected limit_req inside location /, got:\n%s", tc.name, ng)
		}
		if _, err := exec.LookPath("nginx"); err == nil {
			tmpFile := filepath.Join(t.TempDir(), tc.site.Name+".conf")
			if err := os.WriteFile(tmpFile, []byte(ng), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := (nginxDriver{}).Validate(context.Background(), tmpFile); err != nil {
				t.Fatalf("%s: nginx -t failed: %v\n%s", tc.name, err, ng)
			}
		}
	}

	// Ensure UI preset headers & snippets pass ValidateSite cleanly.
	presetHeaders := map[string]string{
		"Strict-Transport-Security":    "max-age=31536000",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "strict-origin-when-cross-origin",
		"Permissions-Policy":           "camera=(), microphone=(), geolocation=()",
		"Access-Control-Allow-Origin":  "https://example.com",
		"Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
		"Access-Control-Allow-Headers": "Content-Type, Authorization",
		"Access-Control-Max-Age":       "86400",
	}
	for _, snip := range []string{
		"# Block sensitive files\nlocation ~* (\\.(env|git|htaccess|htpasswd|ds_store|bak|sql|swp)$|/\\.git/) {\n    deny all;\n    return 404;\n}",
		"# Block sensitive files\n@keel_sensitive path_regexp (?i)(\\.(env|git|htaccess|htpasswd|ds_store|bak|sql|swp)$|/\\.git/)\nrespond @keel_sensitive 404",
	} {
		s := model.Site{
			Name:          "preset-check",
			Domains:       []string{"preset.example.com"},
			Upstream:      "http://127.0.0.1:8080",
			Headers:       presetHeaders,
			CustomSnippet: snip,
			Enabled:       true,
			TLSMode:       "off",
		}
		if errs := ValidateSite(s); len(errs) != 0 {
			t.Fatalf("expected presets to pass ValidateSite, got %+v", errs)
		}
	}
}

func TestEngineCacheAndSaveSiteSkipsUnchangedNginx(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	binDir := t.TempDir()
	t.Setenv("PATH", binDir)
	m.InvalidateEngineCache()
	if got := m.DetectEngine(); got != "caddy" {
		t.Fatalf("expected fallback caddy, got %q", got)
	}
	if err := os.WriteFile(filepath.Join(binDir, "nginx"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Cached negative lookup holds until InvalidateEngineCache.
	if got := m.DetectEngine(); got != "caddy" {
		t.Fatalf("expected cached caddy before invalidate, got %q", got)
	}
	m.InvalidateEngineCache()
	if got := m.DetectEngine(); got != "nginx" {
		t.Fatalf("expected nginx after invalidate, got %q", got)
	}

	m.SetDriver(&fakeDriver{name: "dryrun", avail: false})
	site := model.Site{
		Name:     "docs",
		Domains:  []string{"docs.example.com"},
		Upstream: "http://127.0.0.1:8080",
		Enabled:  true,
		TLSMode:  "off",
		Notes:    "v1",
	}
	if _, _, _, err := m.SaveSite(site, "admin", "api"); err != nil {
		t.Fatal(err)
	}
	ngRevs1, err := st.ListRevisions("proxy:nginx:docs", 20)
	if err != nil || len(ngRevs1) != 1 {
		t.Fatalf("expected 1 nginx revision after first save, got %d err=%v", len(ngRevs1), err)
	}
	site.Notes = "v2"
	if _, _, _, err := m.SaveSite(site, "admin", "api"); err != nil {
		t.Fatal(err)
	}
	siteRevs, err := st.ListRevisions("site:docs", 20)
	if err != nil || len(siteRevs) != 2 {
		t.Fatalf("expected 2 site revisions after second save, got %d err=%v", len(siteRevs), err)
	}
	ngRevs2, err := st.ListRevisions("proxy:nginx:docs", 20)
	if err != nil || len(ngRevs2) != 1 {
		t.Fatalf("expected unchanged nginx conf to be skipped (still 1 rev), got %d err=%v", len(ngRevs2), err)
	}
}
