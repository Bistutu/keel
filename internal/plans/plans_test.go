package plans

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/keel-panel/keel/internal/firewall"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/proxy"
	"github.com/keel-panel/keel/internal/runtime"
	"github.com/keel-panel/keel/internal/store"
)

func TestPlanProposalDoesNotMutateUntilApproved(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	defer fw.Close()
	pm := New(st, pr, rt, fw)

	site := model.Site{
		Name:      "docs",
		Domains:   []string{"docs.example.com"},
		Upstream:  "http://127.0.0.1:4000",
		AutoHTTPS: true,
		Enabled:   true,
	}
	raw, _ := json.Marshal(site)
	p, err := pm.Create(CreateRequest{
		Title:        "Add docs site",
		Rationale:    "Expose internal docs",
		Source:       "mcp",
		Author:       "claude-agent",
		ResourceType: "site",
		ResourceName: "docs",
		Action:       "create",
		Payload:      raw,
	})
	if err != nil || p.Status != "pending" || !p.ValidationOK || p.Diff == "" {
		t.Fatalf("unexpected plan: %+v err=%v", p, err)
	}
	// Must NOT exist on disk yet!
	if _, err := pr.GetSite("docs"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("site must not exist before approval, got err=%v", err)
	}
	applied, err := pm.Approve(p.ID, "admin", "web")
	if err != nil || applied.Status != "applied" || applied.RollbackRevisionID == "" {
		t.Fatalf("unexpected approve: %+v err=%v", applied, err)
	}
	got, err := pr.GetSite("docs")
	if err != nil || got.Upstream != "http://127.0.0.1:4000" {
		t.Fatalf("expected site saved after approve, got %+v err=%v", got, err)
	}
}
