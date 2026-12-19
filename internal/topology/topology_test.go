package topology

import (
	"testing"

	"github.com/keel-panel/keel/internal/model"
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
