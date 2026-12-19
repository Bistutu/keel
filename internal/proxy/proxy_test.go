package proxy

import (
	"strings"
	"testing"

	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

func TestValidateSiteBlocksInjection(t *testing.T) {
	bad := model.Site{
		Name:     "evil",
		Domains:  []string{"example.com; }\nrespond \"pwned\""},
		Upstream: "http://127.0.0.1:3000",
		Headers:  map[string]string{"X-Test": "ok\nadd_header evil 1"},
		Enabled:  true,
	}
	errs := ValidateSite(bad)
	if len(errs) < 2 {
		t.Fatalf("expected domain and header injection errors, got %+v", errs)
	}
}

func TestSaveSiteRendersBothDialects(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := New(st)
	site := model.Site{
		Name:       "blog",
		Domains:    []string{"blog.example.com"},
		Upstream:   "http://127.0.0.1:8080",
		AutoHTTPS:  true,
		ForceHTTPS: true,
		WebSocket:  true,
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
	if err != nil || !strings.Contains(caddy, "reverse_proxy http://127.0.0.1:8080") {
		t.Fatalf("unexpected Caddyfile: %q err=%v", caddy, err)
	}
	ng, err := st.ReadFile("reverse-proxy/nginx/blog.conf")
	if err != nil || !strings.Contains(ng, "proxy_pass http://127.0.0.1:8080;") {
		t.Fatalf("unexpected nginx conf: %q err=%v", ng, err)
	}
}
