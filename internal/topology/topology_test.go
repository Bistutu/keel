package topology

import (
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
}
