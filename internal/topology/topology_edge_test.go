package topology

import (
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/model"
)

func TestBuildWithOptionsStaticSitesCertVariantsStacksAndServices(t *testing.T) {
	sites := []model.Site{
		{
			Name:       "docs",
			Domains:    []string{"docs.example.com", "www.docs.example.com"},
			StaticRoot: "/var/www/docs",
			TLSMode:    "auto",
			Enabled:    true,
		},
		{
			Name:     "disabled-http",
			Domains:  []string{"old.example.com"},
			Upstream: "http://127.0.0.1:8081",
			TLSMode:  "off",
			Enabled:  false,
		},
		{
			Name:     "expired-site",
			Domains:  []string{"exp.example.com"},
			Upstream: "https://backend.internal",
			TLSMode:  "",
			Enabled:  true,
			LastProbe: &model.ProbeResult{
				OK:     false,
				Status: 502,
			},
		},
		{
			Name:     "err-probe",
			Domains:  []string{"wild.apps.example.com"},
			Upstream: "http://[::1]:8091",
			Enabled:  true,
			LastProbe: &model.ProbeResult{
				OK:    false,
				Error: "dial tcp refused",
			},
		},
		{
			Name:     "soon-cert",
			Domains:  []string{"soon.example.com"},
			Upstream: "http://upstream.local",
			Enabled:  true,
		},
		{
			Name:     "healthy-cert",
			Domains:  []string{"ok.example.com"},
			Upstream: "unix:///tmp/app.sock",
			Enabled:  true,
		},
		{
			Name:     "orphan-link",
			Domains:  []string{"orphan.example.com"},
			Upstream: "http://127.0.0.1:9200",
			Enabled:  true,
		},
		{
			Name:     "bad-url",
			Domains:  []string{"badurl.example.com"},
			Upstream: "://invalid-url",
			Enabled:  true,
		},
	}

	stacks := []model.Stack{
		{Name: "all-ok", Status: "running", Enabled: true},
		{Name: "partial", Status: "running", Enabled: true, Drifted: true},
		{Name: "all-down", Status: "running", Enabled: true},
		{Name: "noctr-err", Status: "error", Enabled: true},
		{Name: "noctr-unhealthy", Status: "unhealthy", Enabled: true},
		{Name: "noctr-drift", Status: "stopped", Drifted: true, Enabled: true},
		{Name: "noctr-ok", Status: "running", Enabled: true},
	}

	services := []model.ServiceSpec{
		{Name: "svc-active", Status: "active", PID: 4321, Enabled: true},
		{Name: "svc-running-nopid", Status: "running", PID: 0, Enabled: true},
		{Name: "svc-inactive-en", Status: "inactive", Enabled: true},
		{Name: "svc-stopped-dis", Status: "stopped", Enabled: false},
		{Name: "svc-failed", Status: "failed", Enabled: true},
		{Name: "svc-error", Status: "error", Enabled: true},
	}

	opts := Options{
		Certs: []model.CertInfo{
			{Host: "exp.example.com", Status: "expired", DaysRemaining: -3},
			{Host: "primary.example.com", SANs: []string{"*.apps.example.com"}, Status: "error", DaysRemaining: 0},
			{Host: "soon.example.com", Status: "ok", DaysRemaining: 12},
			{Host: "ok.example.com", Status: "ok", DaysRemaining: 65},
		},
		Containers: []model.DockerContainer{
			{ID: "c-ok-1", Project: "keel-all-ok", State: "running", Ports: []string{"0.0.0.0:8081->80/tcp"}},
			{ID: "c-part-1", Project: "keel-partial", State: "running", Ports: []string{"bad-port-spec", "no-colon->80/tcp"}},
			{ID: "c-part-2", Project: "keel-partial", State: "exited"},
			{ID: "c-down-1", Project: "keel-all-down", State: "exited"},
			{ID: "c-orphan", Project: "", State: "exited", Ports: []string{"127.0.0.1:9200->9200/tcp"}},
		},
	}

	ports := []model.ListeningPort{
		{Proto: "tcp", Port: 80, Process: "caddy"},
		{Proto: "tcp", Port: 8081, Process: ""},
	}

	g := BuildWithOptions(sites, stacks, services, ports, "", opts)

	nodesByID := make(map[string]model.TopologyNode, len(g.Nodes))
	for _, n := range g.Nodes {
		nodesByID[n.ID] = n
	}

	if n := nodesByID["proxy:caddy"]; n.Label != "CADDY" {
		t.Fatalf("expected default proxy:caddy node, got %+v", n)
	}
	if n := nodesByID["static:docs"]; n.Sub != "static files" || n.Label != "/var/www/docs" {
		t.Fatalf("expected static:docs node, got %+v", n)
	}
	if n := nodesByID["domain:disabled-http:old.example.com"]; n.Status != "info" || n.Sub != "HTTP" {
		t.Fatalf("expected disabled HTTP domain node, got %+v", n)
	}
	if n := nodesByID["domain:expired-site:exp.example.com"]; n.Status != "danger" || !strings.Contains(n.Sub, "expired") {
		t.Fatalf("expected expired cert danger node, got %+v", n)
	}
	if n := nodesByID["domain:err-probe:wild.apps.example.com"]; n.Status != "danger" {
		t.Fatalf("expected wildcard SAN error cert danger node, got %+v", n)
	}
	if n := nodesByID["domain:soon-cert:soon.example.com"]; n.Status != "warn" || !strings.Contains(n.Sub, "12d") {
		t.Fatalf("expected <30d ok cert warn node, got %+v", n)
	}
	if n := nodesByID["domain:healthy-cert:ok.example.com"]; n.Status != "ok" || !strings.Contains(n.Sub, "65d") {
		t.Fatalf("expected healthy cert node, got %+v", n)
	}
	if n := nodesByID["upstream:expired-site"]; n.Status != "danger" || !strings.Contains(n.Sub, "HTTP 502") {
		t.Fatalf("expected failed probe HTTP 502 upstream node, got %+v", n)
	}
	if n := nodesByID["upstream:err-probe"]; n.Status != "danger" || !strings.Contains(n.Sub, "dial tcp refused") {
		t.Fatalf("expected failed probe error upstream node, got %+v", n)
	}
	if n := nodesByID["stack:all-ok"]; n.Status != "ok" || n.Sub != "compose · 1/1 running" {
		t.Fatalf("unexpected stack:all-ok: %+v", n)
	}
	if n := nodesByID["stack:partial"]; n.Status != "warn" || !strings.Contains(n.Sub, "1/2 running (drift)") {
		t.Fatalf("unexpected stack:partial: %+v", n)
	}
	if n := nodesByID["stack:all-down"]; n.Status != "danger" {
		t.Fatalf("unexpected stack:all-down: %+v", n)
	}
	if n := nodesByID["stack:noctr-err"]; n.Status != "danger" {
		t.Fatalf("unexpected stack:noctr-err: %+v", n)
	}
	if n := nodesByID["stack:noctr-drift"]; n.Status != "warn" || !strings.Contains(n.Sub, "(drift)") {
		t.Fatalf("unexpected stack:noctr-drift: %+v", n)
	}
	if n := nodesByID["service:svc-active"]; n.Status != "ok" || !strings.Contains(n.Sub, "PID 4321") {
		t.Fatalf("unexpected service:svc-active: %+v", n)
	}
	if n := nodesByID["service:svc-inactive-en"]; n.Status != "warn" {
		t.Fatalf("unexpected service:svc-inactive-en: %+v", n)
	}
	if n := nodesByID["service:svc-stopped-dis"]; n.Status != "info" {
		t.Fatalf("unexpected service:svc-stopped-dis: %+v", n)
	}
	if n := nodesByID["service:svc-failed"]; n.Status != "danger" {
		t.Fatalf("unexpected service:svc-failed: %+v", n)
	}

	// Orphan container edge exists and increments stack_down because exited.
	foundOrphanEdge := false
	for _, e := range g.Edges {
		if e.From == "upstream:orphan-link" && e.To == "container:c-orphan" && !e.OK {
			foundOrphanEdge = true
		}
	}
	if !foundOrphanEdge {
		t.Fatalf("expected upstream:orphan-link -> container:c-orphan edge, got %+v", g.Edges)
	}
	if g.Stats["cert_warnings"] != 3 || g.Stats["stack_down"] < 4 || g.Stats["broken"] < 3 {
		t.Fatalf("unexpected graph stats: %+v", g.Stats)
	}
}
