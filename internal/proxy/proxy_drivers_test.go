package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/testsim"
)

func TestCaddyNginxAndDryRunDriversViaShims(t *testing.T) {
	_, _, traceFile := testsim.ActivateShims(t)
	ctx := context.Background()

	cfgDir := t.TempDir()
	caddyCfg := filepath.Join(cfgDir, "Caddyfile")
	nginxCfg := filepath.Join(cfgDir, "demo.conf")
	if err := os.WriteFile(caddyCfg, []byte("example.com {\n  reverse_proxy 127.0.0.1:8080\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxCfg, []byte("server {\n  listen 80;\n  server_name example.com;\n  location / { proxy_pass http://127.0.0.1:8080; }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. dryRunDriver
	var dr dryRunDriver
	if dr.Name() != "dryrun" || dr.Available() || dr.Validate(ctx, caddyCfg) != nil || dr.Reload(ctx, caddyCfg) != nil {
		t.Fatalf("unexpected dryRunDriver behavior")
	}

	// 2. caddyDriver happy path + KEEL_SIM_FAIL validate & reload
	var cd caddyDriver
	if cd.Name() != "caddy" || !cd.Available() {
		t.Fatalf("expected caddyDriver available via shim")
	}
	if err := cd.Validate(ctx, caddyCfg); err != nil {
		t.Fatalf("caddyDriver.Validate failed: %v", err)
	}
	if err := cd.Reload(ctx, caddyCfg); err != nil {
		t.Fatalf("caddyDriver.Reload failed: %v", err)
	}
	t.Setenv("KEEL_SIM_FAIL", "caddy:validate")
	if err := cd.Validate(ctx, caddyCfg); err == nil {
		t.Fatal("expected caddyDriver.Validate error under KEEL_SIM_FAIL=caddy:validate")
	}
	t.Setenv("KEEL_SIM_FAIL", "caddy:reload")
	if err := cd.Reload(ctx, caddyCfg); err == nil {
		t.Fatal("expected caddyDriver.Reload error under KEEL_SIM_FAIL=caddy:reload")
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// 3. nginxDriver happy path + nginxTempPathDirectives + KEEL_SIM_FAIL validate & reload
	var nd nginxDriver
	if nd.Name() != "nginx" || !nd.Available() {
		t.Fatalf("expected nginxDriver available via shim")
	}
	directives := nginxTempPathDirectives(t.TempDir())
	if !strings.Contains(directives, "client_body_temp_path") || !strings.Contains(directives, "proxy_temp_path") {
		t.Fatalf("unexpected nginxTempPathDirectives:\n%s", directives)
	}
	if err := nd.Validate(ctx, nginxCfg); err != nil {
		t.Fatalf("nginxDriver.Validate failed: %v", err)
	}
	if err := nd.Reload(ctx, nginxCfg); err != nil {
		t.Fatalf("nginxDriver.Reload failed: %v", err)
	}
	t.Setenv("KEEL_SIM_FAIL", "nginx:validate")
	if err := nd.Validate(ctx, nginxCfg); err == nil {
		t.Fatal("expected nginxDriver.Validate error under KEEL_SIM_FAIL=nginx:validate")
	}
	t.Setenv("KEEL_SIM_FAIL", "nginx:reload")
	if err := nd.Reload(ctx, nginxCfg); err == nil {
		t.Fatal("expected nginxDriver.Reload error under KEEL_SIM_FAIL=nginx:reload")
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// Verify shim trace recorded both caddy and nginx invocations.
	trace, err := testsim.ReadTrace(traceFile)
	if err != nil || len(trace) < 4 {
		t.Fatalf("expected >=4 shim trace entries, got len=%d err=%v", len(trace), err)
	}
}

func TestSiteLifecycleRenderNginxReconcileApplyAndProbe(t *testing.T) {
	_, _, _ = testsim.ActivateShims(t)
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	m.SetCertResolver(func(certID string) (string, string, bool) {
		if certID == "crt-custom" {
			return "/etc/ssl/custom.pem", "/etc/ssl/custom.key", true
		}
		return "", "", false
	})

	// DetectEngine & DriverName with shims active
	if eng := m.DetectEngine(); eng == "" {
		t.Fatal("expected non-empty DetectEngine")
	}
	if drv := m.DriverName(); drv == "" {
		t.Fatal("expected non-empty DriverName")
	}
	m.InvalidateEngineCache()

	// Live HTTP upstream + failing/slow probe target
	probeTarget := testsim.NewProbeHTTPTarget(t)
	probeTarget.SetStatus(http.StatusOK)

	// 1. SaveSite + GetSite + RenderNginx (custom cert, redirect, upstreams, ws, rate limit, IP allow/deny, headers, snippet)
	richSite := model.Site{
		Name:          "app-rich",
		Domains:       []string{"rich.example.com", "www.rich.example.com"},
		Upstream:      probeTarget.URL(),
		Upstreams:     []string{probeTarget.URL(), "http://127.0.0.1:8082"},
		TLSMode:       "custom",
		TLSCertID:     "crt-custom",
		ForceHTTPS:    true,
		WebSocket:     true,
		MaxBodyMB:     25,
		RateLimitRPS:  30,
		IPAllow:       []string{"127.0.0.1", "10.0.0.0/8"},
		IPDeny:        []string{"203.0.113.9"},
		Redirects:     []model.SiteRedirect{{From: "/old", To: "/new", Code: 301}},
		Headers:       map[string]string{"X-App": "keel", "X-Frame-Options": "SAMEORIGIN"},
		CustomSnippet: "add_header X-Custom-Tag ok;",
		Enabled:       true,
	}
	renderedNoResolver := RenderNginx(richSite)
	if !strings.Contains(renderedNoResolver, "WARNING: custom tls_cert_id") {
		t.Fatalf("expected unresolved cert warning in standalone RenderNginx:\n%s", renderedNoResolver)
	}
	rendered := m.renderNginxSite(richSite)
	for _, want := range []string{
		"listen 443 ssl",
		"ssl_certificate /etc/ssl/custom.pem;",
		"limit_req_zone",
		"client_max_body_size 25m;",
		"proxy_set_header Upgrade",
		"allow 127.0.0.1;",
		"deny 203.0.113.9;",
		"return 301 /new;",
		"X-Custom-Tag",
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("renderNginxSite missing %q in:\n%s", want, rendered)
		}
	}

	if _, _, _, err := m.SaveSite(richSite, "tester", "unit"); err != nil {
		t.Fatalf("SaveSite richSite: %v", err)
	}
	got, err := m.GetSite("app-rich")
	if err != nil || got.Name != "app-rich" || len(got.Domains) != 2 {
		t.Fatalf("GetSite failed: %+v err=%v", got, err)
	}
	if _, err := m.GetSite("../bad"); err == nil {
		t.Fatal("expected invalid site name error on GetSite")
	}

	// 2. ProbeSite: live 200 OK, 500 failure, timeout, SSRF metadata block, and static-only site
	ctx := context.Background()
	resOK, err := m.ProbeSite(ctx, "app-rich")
	if err != nil || !resOK.OK || resOK.Status != http.StatusOK {
		t.Fatalf("ProbeSite 200 expected OK, got %+v err=%v", resOK, err)
	}
	// Cached probe must now appear on GetSite and ListSites.
	gotAfterProbe, _ := m.GetSite("app-rich")
	if gotAfterProbe.LastProbe == nil || !gotAfterProbe.LastProbe.OK {
		t.Fatalf("expected cached LastProbe on GetSite, got %+v", gotAfterProbe.LastProbe)
	}

	probeTarget.SetStatus(http.StatusBadGateway)
	res502, err := m.ProbeSite(ctx, "app-rich")
	if err != nil || res502.OK || res502.Status != http.StatusBadGateway {
		t.Fatalf("ProbeSite 502 expected !OK status=502, got %+v err=%v", res502, err)
	}

	// Timeout test via cancelled/short context against slow server
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2 * time.Second):
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer slowSrv.Close()
	if _, _, _, err := m.SaveSite(model.Site{
		Name: "slow-site", Domains: []string{"slow.example.com"}, Upstream: slowSrv.URL, Enabled: true,
	}, "tester", "unit"); err != nil {
		t.Fatal(err)
	}
	shortCtx, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
	resSlow, err := m.ProbeSite(shortCtx, "slow-site")
	cancel()
	if err != nil || resSlow.OK || resSlow.Error == "" {
		t.Fatalf("expected timeout probe failure, got %+v err=%v", resSlow, err)
	}

	// SSRF cloud metadata block (169.254.169.254)
	if _, _, _, err := m.SaveSite(model.Site{
		Name: "meta-ssrf", Domains: []string{"meta.example.com"}, Upstream: "http://169.254.169.254/latest/meta-data/", Enabled: true,
	}, "tester", "unit"); err != nil {
		t.Fatal(err)
	}
	resSSRF, err := m.ProbeSite(ctx, "meta-ssrf")
	if err != nil || resSSRF.OK || resSSRF.Error == "" {
		t.Fatalf("expected SSRF metadata probe blocked, got %+v err=%v", resSSRF, err)
	}

	// Static-only site probe + Nginx static render
	staticDir := t.TempDir()
	staticSite := model.Site{
		Name:         "docs-static",
		Domains:      []string{"docs.example.com"},
		StaticRoot:   staticDir,
		RateLimitRPS: 10,
		Enabled:      true,
	}
	if _, _, _, err := m.SaveSite(staticSite, "tester", "unit"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(RenderNginx(staticSite), "try_files $uri $uri/ =404;") {
		t.Fatalf("expected try_files in static RenderNginx")
	}
	resStatic, err := m.ProbeSite(ctx, "docs-static")
	if err != nil || resStatic.OK || !strings.Contains(resStatic.Error, "no upstream") {
		t.Fatalf("expected static site probe no-upstream message, got %+v err=%v", resStatic, err)
	}

	// 3. ApplyConfig (caddy shim success, validate failure, and nginx engine)
	applyOK, err := m.ApplyConfig(ctx, "tester", "unit")
	if err != nil || !applyOK.Applied || !applyOK.Validated || !applyOK.Reloaded {
		t.Fatalf("ApplyConfig caddy expected Applied+Validated+Reloaded, got %+v err=%v", applyOK, err)
	}

	t.Setenv("KEEL_SIM_FAIL", "caddy:validate")
	applyFail, err := m.ApplyConfig(ctx, "tester", "unit")
	t.Setenv("KEEL_SIM_FAIL", "")
	if err == nil || applyFail.Applied {
		t.Fatalf("expected ApplyConfig failure under caddy:validate fault, got %+v err=%v", applyFail, err)
	}

	// Switch preferred engine to nginx and apply + reconcile!
	settings, _ := st.LoadSettings()
	settings.ProxyEngine = "nginx"
	_, _, _ = st.SaveSettings(settings, "tester", "unit")
	if err := m.ReconcileRenderedConfig("tester", "unit"); err != nil {
		t.Fatalf("ReconcileRenderedConfig failed: %v", err)
	}
	applyNgx, err := m.ApplyConfig(ctx, "tester", "unit")
	if err != nil || !applyNgx.Applied || applyNgx.Driver != "nginx" {
		t.Fatalf("ApplyConfig nginx failed: %+v err=%v", applyNgx, err)
	}

	// 4. DeleteSite + preview delete
	prevDel, err := m.PreviewSite(staticSite, "delete")
	if err != nil || !prevDel.Valid || prevDel.Risk != "high" {
		t.Fatalf("PreviewSite delete failed: %+v err=%v", prevDel, err)
	}
	if _, err := m.DeleteSite("docs-static", "tester", "unit"); err != nil {
		t.Fatalf("DeleteSite failed: %v", err)
	}
	if _, err := m.GetSite("docs-static"); err == nil {
		t.Fatal("expected ErrNotFound after DeleteSite")
	}
	if _, err := m.DeleteSite("../bad", "tester", "unit"); err == nil {
		t.Fatal("expected invalid name error on DeleteSite")
	}
}

type fakeRollbackDriver struct {
	name      string
	reloadErr error
	reloads   int
}

func (f *fakeRollbackDriver) Name() string                           { return f.name }
func (f *fakeRollbackDriver) Available() bool                        { return true }
func (f *fakeRollbackDriver) Validate(context.Context, string) error { return nil }
func (f *fakeRollbackDriver) Reload(context.Context, string) error {
	f.reloads++
	if f.reloads == 1 {
		return f.reloadErr
	}
	return nil
}

func TestValidateSiteConflictsRollbackAndAccessLogEscapes(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	// ValidateSite error branches
	badSites := []model.Site{
		{Name: "../bad", Domains: []string{"ok.com"}, Upstream: "http://127.0.0.1:80"},
		{Name: "nodom", Upstream: "http://127.0.0.1:80"},
		{Name: "baddom", Domains: []string{"bad host!"}, Upstream: "http://127.0.0.1:80"},
		{Name: "notarget", Domains: []string{"a.example.com"}},
		{Name: "badup", Domains: []string{"a.example.com"}, Upstream: "ftp://127.0.0.1:21"},
		{Name: "badhdr", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", Headers: map[string]string{"Bad Key!": "v"}},
		{Name: "badip", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", IPAllow: []string{"not-an-ip"}},
		{Name: "badredir", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", Redirects: []model.SiteRedirect{{From: "no-slash", To: "/x", Code: 999}}},
		{Name: "badtls", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", TLSMode: "custom"},
		{Name: "badforce", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", TLSMode: "off", ForceHTTPS: true},
		{Name: "badsnip", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", CustomSnippet: "location / { broken"},
		{Name: "badsnip2", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", CustomSnippet: "bad } brace"},
		{Name: "badhealth", Domains: []string{"a.example.com"}, Upstream: "http://127.0.0.1:80", HealthPath: "no-slash"},
	}
	for _, s := range badSites {
		if errs := ValidateSite(s); len(errs) == 0 {
			t.Fatalf("ValidateSite(%s) expected errors, got none", s.Name)
		}
	}

	// ValidateDomainsConflict + effectiveTLSMode
	existing := []model.Site{{Name: "s1", Domains: []string{"app.example.com"}, Enabled: true}}
	if conflicts := ValidateDomainsConflict(existing, model.Site{Name: "s2", Domains: []string{"APP.EXAMPLE.COM"}, Enabled: true}); len(conflicts) == 0 {
		t.Fatal("expected domain conflict between s1 and s2")
	}
	if effectiveTLSMode(model.Site{TLSMode: "off"}) != "off" || effectiveTLSMode(model.Site{AutoHTTPS: true}) != "auto" {
		t.Fatal("unexpected effectiveTLSMode")
	}

	// ApplyConfig dry-run when PATH has no proxy binaries
	t.Setenv("PATH", t.TempDir())
	m.InvalidateEngineCache()
	if _, _, _, err := m.SaveSite(model.Site{
		Name: "s1", Domains: []string{"s1.example.com"}, Upstream: "http://127.0.0.1:8080", Enabled: true,
	}, "tester", "unit"); err != nil {
		t.Fatal(err)
	}
	drRes, err := m.ApplyConfig(context.Background(), "tester", "unit")
	if err != nil || !drRes.DryRun || drRes.Driver != "dryrun" {
		t.Fatalf("expected dryrun ApplyConfig, got %+v err=%v", drRes, err)
	}

	// ApplyConfig reload failure after a prior valid config triggers automatic rollback.
	fb := &fakeRollbackDriver{name: "caddy", reloadErr: os.ErrPermission}
	m.SetDriver(fb)
	// First apply succeeds? Wait: make first call succeed (reloads==1) then fail on reloads==2!
	fb.reloads = -1
	if okRes, err := m.ApplyConfig(context.Background(), "tester", "unit"); err != nil || !okRes.Applied {
		t.Fatalf("seed ApplyConfig failed: %+v err=%v", okRes, err)
	}
	if _, _, _, err := m.SaveSite(model.Site{
		Name: "s1", Domains: []string{"s1-v2.example.com"}, Upstream: "http://127.0.0.1:8080", Enabled: true,
	}, "tester", "unit"); err != nil {
		t.Fatal(err)
	}
	rbRes, err := m.ApplyConfig(context.Background(), "tester", "unit")
	if err == nil || !rbRes.RolledBack {
		t.Fatalf("expected RolledBack=true on reload failure, got %+v err=%v", rbRes, err)
	}

	// Exercise JSON escapes (\b \f \n \r \t \uXXXX), scientific numbers, negative sizes, and malformed escapes
	lines := strings.Join([]string{
		`{"ts":1.734696001e+09,"status":500,"size":10,"request":{"client_ip":"10.0.0.1","method":"GET","uri":"/esc\b\f\n\r\t\u0041\u002fok"}}`,
		`{"ts":"2026-12-20T00:00:00Z","status":200,"size":0,"bytes_written":99,"request":{"remote_ip":"10.0.0.2","method":null,"uri":"/null-method"}}`,
		`{"ts":0,"status":200,"size":18446744073709551615,"request":{"remote_ip":"10.0.0.3","method":"GET","uri":"/overflow"}}`,
		`{"ts":1e,"status":200,"request":{"uri":"/bad-exp"}}`,
		`{"ts":1.,"status":200,"request":{"uri":"/bad-dot"}}`,
		`{"ts":-0,"status":404,"size":-1,"request":{"client_ip":"10.0.0.4","method":"GET","uri":"/neg"}}`,
	}, "\n") + "\n"
	stLog := AnalyzeAccessLogReader(strings.NewReader(lines), 10)
	if stLog.TotalRequests < 2 {
		t.Fatalf("expected valid parsed lines from JSON edge cases, got %+v", stLog)
	}
}
