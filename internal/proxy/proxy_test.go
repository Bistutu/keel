package proxy

import (
	"context"
	"errors"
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
