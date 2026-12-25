package topology

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/model"
)

func TestBuildTopologyDetectsListeningAndUnlisteningPorts(t *testing.T) {
	sites := []model.Site{
		{Name: "web", Domains: []string{"web.example.com"}, Upstream: "http://127.0.0.1:8080", AutoHTTPS: true, Enabled: true},
		{Name: "down", Domains: []string{"down.example.com"}, Upstream: "http://127.0.0.1:9999", Enabled: true},
	}
	stacks := []model.Stack{{Name: "kuma", Status: "running", Enabled: true}}
	services := []model.ServiceSpec{{Name: "worker", ExecStart: "/bin/worker", Enabled: true}}
	ports := []model.ListeningPort{{Proto: "tcp", Port: 8080, Process: "node"}}

	g := Build(sites, stacks, services, ports, "caddy")
	if g.Stats["broken"] != 1 {
		t.Fatalf("expected 1 broken upstream port, got %+v", g.Stats)
	}
	if len(g.Nodes) < 6 || len(g.Edges) < 4 {
		t.Fatalf("unexpected graph size: nodes=%d edges=%d", len(g.Nodes), len(g.Edges))
	}
}

func TestBuildWithOptionsCertsAndContainers(t *testing.T) {
	sites := []model.Site{
		{Name: "api", Domains: []string{"api.example.com"}, Upstream: "http://127.0.0.1:8080", TLSMode: "custom", Enabled: true},
	}
	stacks := []model.Stack{{Name: "api", Status: "unknown", Enabled: true}}
	services := []model.ServiceSpec{{Name: "cron", ExecStart: "/bin/cron", Status: "failed", Enabled: true}}
	opts := Options{
		Certs: []model.CertInfo{
			{Host: "api.example.com", Status: "expiring", DaysRemaining: 10},
		},
		Containers: []model.DockerContainer{
			{ID: "c1", Project: "keel-api", State: "exited", Ports: []string{"127.0.0.1:8080->8080/tcp"}},
		},
	}
	g := BuildWithOptions(sites, stacks, services, []model.ListeningPort{{Port: 8080, Process: "docker"}}, "caddy", opts)
	if g.Stats["cert_warnings"] != 1 {
		t.Fatalf("expected cert_warnings=1, got %+v", g.Stats)
	}
	if g.Stats["stack_down"] < 1 {
		t.Fatalf("expected stack_down>=1, got %+v", g.Stats)
	}
	foundCertWarn := false
	for _, n := range g.Nodes {
		if n.ID == "domain:api:api.example.com" && n.Status == "warn" && strings.Contains(n.Sub, "10d") {
			foundCertWarn = true
		}
	}
	if !foundCertWarn {
		t.Fatalf("expected domain node to show expiring cert warning, got %+v", g.Nodes)
	}
	for _, n := range g.Nodes {
		if n.Kind == "stack" && n.Route != "containers" {
			t.Fatalf("expected stack node Route=containers, got %q (%+v)", n.Route, n)
		}
		if n.Route == "docker" {
			t.Fatalf("stale route 'docker' found on node %+v", n)
		}
	}
}

func TestIndexContainersByPortIPv6AndRange(t *testing.T) {
	sites := []model.Site{
		{Name: "v6", Domains: []string{"v6.example.com"}, Upstream: "http://127.0.0.1:9000", Enabled: true},
		{Name: "rng", Domains: []string{"rng.example.com"}, Upstream: "http://127.0.0.1:9102", Enabled: true},
	}
	opts := Options{
		Containers: []model.DockerContainer{
			{ID: "c-v6", State: "running", Ports: []string{"[::]:9000->9000/tcp", "80/tcp"}},
			{ID: "c-rng", Project: "keel-media", State: "running", Ports: []string{"0.0.0.0:9100-9104->9100-9104/tcp"}},
		},
	}
	g := BuildWithOptions(sites, nil, nil, nil, "caddy", opts)
	edges := make(map[string]string)
	for _, e := range g.Edges {
		edges[e.From] = e.To
	}
	if edges["upstream:v6"] != "container:c-v6" {
		t.Fatalf("expected upstream:v6 -> container:c-v6, got %q", edges["upstream:v6"])
	}
	if edges["upstream:rng"] != "stack:media" {
		t.Fatalf("expected upstream:rng -> stack:media, got %q", edges["upstream:rng"])
	}
}

func BenchmarkBuildWithOptions(b *testing.B) {
	sites := make([]model.Site, 50)
	ctrs := make([]model.DockerContainer, 100)
	ports := make([]model.ListeningPort, 100)
	stacks := make([]model.Stack, 25)
	for i := range ctrs {
		p := 8000 + i
		ctrs[i] = model.DockerContainer{
			ID:      fmt.Sprintf("ctr-%03d", i),
			Project: fmt.Sprintf("keel-st-%02d", i%25),
			State:   "running",
			Ports:   []string{fmt.Sprintf("127.0.0.1:%d->80/tcp", p)},
		}
		ports[i] = model.ListeningPort{Proto: "tcp", Port: p, Process: "docker-proxy"}
	}
	for i := range sites {
		sites[i] = model.Site{
			Name:     fmt.Sprintf("site-%02d", i),
			Domains:  []string{fmt.Sprintf("app%02d.example.com", i)},
			Upstream: fmt.Sprintf("http://127.0.0.1:%d", 8000+i*2),
			Enabled:  true,
		}
	}
	for i := range stacks {
		stacks[i] = model.Stack{Name: fmt.Sprintf("st-%02d", i), Status: "running", Enabled: true}
	}
	opts := Options{Containers: ctrs}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = BuildWithOptions(sites, stacks, nil, ports, "caddy", opts)
	}
}
