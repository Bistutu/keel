package plans

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

// Minimal fake managers keep plans tests self-contained and decoupled from OS drivers.
type fakeSiteMgr struct {
	st    *store.Store
	sites map[string]model.Site
}

func newFakeSiteMgr(st *store.Store) *fakeSiteMgr {
	return &fakeSiteMgr{st: st, sites: make(map[string]model.Site)}
}

func (f *fakeSiteMgr) GetSite(name string) (model.Site, error) {
	s, ok := f.sites[name]
	if !ok {
		return model.Site{}, store.ErrNotFound
	}
	return s, nil
}

func (f *fakeSiteMgr) PreviewSite(s model.Site, action string) (model.PreviewResult, error) {
	rel := "sites/" + s.Name + ".json"
	before, _ := f.st.ReadFile(rel)
	if action == "delete" {
		return model.PreviewResult{Valid: true, TargetPath: rel, Before: before, Diff: diff.Unified(rel, before, "", 3), Risk: "high"}, nil
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	after := string(b) + "\n"
	risk := "medium"
	if s.Upstream == "" && s.StaticRoot != "" {
		risk = "low"
	}
	return model.PreviewResult{Valid: true, TargetPath: rel, Before: before, After: after, Diff: diff.Unified(rel, before, after, 3), Risk: risk}, nil
}

func (f *fakeSiteMgr) SaveSite(s model.Site, author, source string) (model.Site, model.Revision, model.PreviewResult, error) {
	if s.Name == "fail-site" {
		return s, model.Revision{}, model.PreviewResult{}, errors.New("simulated site failure")
	}
	prev, _ := f.PreviewSite(s, "update")
	rev, err := f.st.AtomicWrite("sites/"+s.Name+".json", prev.After, store.WriteMeta{Target: "site:" + s.Name, Author: author, Source: source})
	if err != nil {
		return s, model.Revision{}, prev, err
	}
	_, _ = f.st.AtomicWrite("reverse-proxy/Caddyfile", "# site "+s.Name+"\n", store.WriteMeta{Target: "proxy:caddy", Author: author, Source: source})
	_, _ = f.st.AtomicWrite("reverse-proxy/nginx/"+s.Name+".conf", "# nginx "+s.Name+"\n", store.WriteMeta{Target: "proxy:nginx:" + s.Name, Author: author, Source: source})
	f.sites[s.Name] = s
	return s, rev, prev, nil
}

func (f *fakeSiteMgr) DeleteSite(name, author, source string) (model.Revision, error) {
	rev, err := f.st.DeleteFile("sites/"+name+".json", store.WriteMeta{Target: "site:" + name, Author: author, Source: source})
	if err == nil {
		delete(f.sites, name)
	}
	return rev, err
}

func (f *fakeSiteMgr) ReconcileRenderedConfig(author, source string) error {
	var sb strings.Builder
	for name := range f.sites {
		sb.WriteString("# reconciled " + name + "\n")
	}
	_, err := f.st.AtomicWrite("reverse-proxy/Caddyfile", sb.String(), store.WriteMeta{Target: "proxy:caddy", Author: author, Source: source})
	return err
}

type fakeRuntimeMgr struct {
	st     *store.Store
	stacks map[string]model.Stack
	svcs   map[string]model.ServiceSpec
}

func newFakeRuntimeMgr(st *store.Store) *fakeRuntimeMgr {
	return &fakeRuntimeMgr{st: st, stacks: make(map[string]model.Stack), svcs: make(map[string]model.ServiceSpec)}
}

func (f *fakeRuntimeMgr) GetStack(name string) (model.Stack, error) {
	s, ok := f.stacks[name]
	if !ok {
		return model.Stack{}, store.ErrNotFound
	}
	return s, nil
}
func (f *fakeRuntimeMgr) GetService(name string) (model.ServiceSpec, error) {
	s, ok := f.svcs[name]
	if !ok {
		return model.ServiceSpec{}, store.ErrNotFound
	}
	return s, nil
}
func (f *fakeRuntimeMgr) PreviewStack(s model.Stack, action string) (model.PreviewResult, error) {
	rel := "stacks/" + s.Name + "/compose.yaml"
	before, _ := f.st.ReadFile(rel)
	after := s.ComposeYAML
	if action == "delete" {
		after = ""
	}
	return model.PreviewResult{Valid: true, TargetPath: rel, Before: before, After: after, Diff: diff.Unified(rel, before, after, 3), Risk: "medium"}, nil
}
func (f *fakeRuntimeMgr) SaveStack(s model.Stack, author, source string) (model.Stack, model.Revision, error) {
	if s.Name == "boom-stack" {
		return s, model.Revision{}, errors.New("simulated stack failure")
	}
	rev, err := f.st.AtomicWrite("stacks/"+s.Name+"/compose.yaml", s.ComposeYAML, store.WriteMeta{Target: "stack:" + s.Name, Author: author, Source: source})
	if err != nil {
		return s, model.Revision{}, err
	}
	f.stacks[s.Name] = s
	return s, rev, nil
}
func (f *fakeRuntimeMgr) DeleteStack(name, author, source string) (model.Revision, error) {
	rev, err := f.st.DeleteFile("stacks/"+name+"/compose.yaml", store.WriteMeta{Target: "stack:" + name, Author: author, Source: source})
	delete(f.stacks, name)
	return rev, err
}
func (f *fakeRuntimeMgr) PreviewService(s model.ServiceSpec, action string) (model.PreviewResult, error) {
	rel := "services/" + s.Name + ".service"
	before, _ := f.st.ReadFile(rel)
	after := "[Service]\nExecStart=" + s.ExecStart + "\n"
	if action == "delete" {
		after = ""
	}
	return model.PreviewResult{Valid: true, TargetPath: rel, Before: before, After: after, Diff: diff.Unified(rel, before, after, 3), Risk: "medium"}, nil
}
func (f *fakeRuntimeMgr) SaveService(s model.ServiceSpec, author, source string) (model.ServiceSpec, model.Revision, error) {
	rev, err := f.st.AtomicWrite("services/"+s.Name+".service", "[Service]\nExecStart="+s.ExecStart+"\n", store.WriteMeta{Target: "service:" + s.Name, Author: author, Source: source})
	f.svcs[s.Name] = s
	return s, rev, err
}
func (f *fakeRuntimeMgr) DeleteService(name, author, source string) (model.Revision, error) {
	rev, err := f.st.DeleteFile("services/"+name+".service", store.WriteMeta{Target: "service:" + name, Author: author, Source: source})
	delete(f.svcs, name)
	return rev, err
}

type fakeFWMgr struct {
	st    *store.Store
	state model.FirewallState
}

func (f *fakeFWMgr) GetState() (model.FirewallState, error) { return f.state, nil }
func (f *fakeFWMgr) Preview(next model.FirewallState) (model.PreviewResult, error) {
	b, _ := json.MarshalIndent(next, "", "  ")
	return model.PreviewResult{Valid: true, TargetPath: "firewall/rules.json", After: string(b) + "\n", Risk: "high"}, nil
}
func (f *fakeFWMgr) Apply(next model.FirewallState, expectedRev int, author, source string, dur time.Duration) (model.FirewallState, model.Revision, model.DeadmanStatus, error) {
	if expectedRev > 0 && expectedRev != f.state.Revision {
		return f.state, model.Revision{}, model.DeadmanStatus{}, errors.New("stale firewall revision")
	}
	next.Revision = f.state.Revision + 1
	b, _ := json.MarshalIndent(next, "", "  ")
	rev, err := f.st.AtomicWrite("firewall/rules.json", string(b)+"\n", store.WriteMeta{Target: "firewall", Author: author, Source: source})
	f.state = next
	return next, rev, model.DeadmanStatus{Active: true}, err
}

func newTestManager(t *testing.T) (*Manager, *store.Store, *fakeSiteMgr, *fakeRuntimeMgr, *fakeFWMgr) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pr := newFakeSiteMgr(st)
	rt := newFakeRuntimeMgr(st)
	fw := &fakeFWMgr{st: st, state: model.FirewallState{Enabled: true, Revision: 1, DefaultInbound: "deny", DefaultOutbound: "allow", ProtectedPorts: []int{22}}}
	return New(st, pr, rt, fw), st, pr, rt, fw
}

func TestTruePreChangeRollbackRestoresPriorContent(t *testing.T) {
	pm, st, pr, _, _ := newTestManager(t)
	_, _, _, err := pr.SaveSite(model.Site{Name: "docs", Domains: []string{"docs.example.com"}, Upstream: "http://127.0.0.1:4000", AutoHTTPS: true, Enabled: true}, "admin", "test")
	if err != nil {
		t.Fatal(err)
	}
	origRaw, _ := st.ReadFile("sites/docs.json")

	raw, _ := json.Marshal(model.Site{Name: "docs", Domains: []string{"docs.example.com"}, Upstream: "http://127.0.0.1:5000", AutoHTTPS: true, Enabled: true})
	p, err := pm.Create(CreateRequest{Title: "Switch port", Source: "mcp", Author: "agent", ResourceType: "site", ResourceName: "docs", Action: "update", Payload: raw})
	if err != nil {
		t.Fatal(err)
	}
	if pm.CountPending() != 1 {
		t.Fatalf("expected 1 pending plan, got %d", pm.CountPending())
	}
	applied, err := pm.Approve(p.ID, "admin", "web")
	if err != nil {
		t.Fatal(err)
	}
	if applied.PreviousRevisionID == "" || applied.PreviousRevisionID == applied.AppliedRevisionID {
		t.Fatalf("expected distinct pre-change and applied revision IDs: prev=%q applied=%q", applied.PreviousRevisionID, applied.AppliedRevisionID)
	}
	if applied.RollbackRevisionID != applied.PreviousRevisionID {
		t.Fatalf("RollbackRevisionID must equal PreviousRevisionID")
	}

	rb, err := pm.Rollback(p.ID, "admin", "web", false)
	if err != nil || rb.Status != "rolled_back" {
		t.Fatalf("rollback failed: %+v err=%v", rb, err)
	}
	restoredRaw, _ := st.ReadFile("sites/docs.json")
	if restoredRaw != origRaw {
		t.Fatalf("expected exact original content restored;\ngot:  %s\nwant: %s", restoredRaw, origRaw)
	}
}

func TestFilePolicyBlocksProtectedAndSecretPaths(t *testing.T) {
	pm, _, _, _, _ := newTestManager(t)
	blocked := []string{
		"auth/admin.json",
		"auth/tokens.json",
		"secrets/webhook_secret",
		"settings/config.json",
		"plans/plan_fake.json",
		"revisions/manifest.json",
		"audit/events.jsonl",
		"stacks/app/.env",
		"certs/private/site.key",
		"firewall/deadman.json",
		"../etc/passwd",
	}
	for _, path := range blocked {
		_, err := pm.Create(CreateRequest{Title: "bad", ResourceType: "file", TargetPath: path, ProposedContent: "pwned"})
		if err == nil {
			t.Fatalf("expected path %q to be blocked by FilePolicy", path)
		}
	}
}

func TestTOCTOUConflictAndHighRiskConfirmationAndBatchRollback(t *testing.T) {
	pm, st, _, rt, _ := newTestManager(t)
	// TOCTOU precondition conflict.
	_, _ = st.AtomicWrite("docs/note.txt", "v1\n", store.WriteMeta{Target: "docs/note.txt", Author: "admin", Source: "test"})
	p, err := pm.Create(CreateRequest{Title: "Edit note", ResourceType: "file", TargetPath: "docs/note.txt", ProposedContent: "v2\n"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.AtomicWrite("docs/note.txt", "v1-ssh-edit\n", store.WriteMeta{Target: "docs/note.txt", Author: "ssh", Source: "manual"})
	if _, err := pm.Approve(p.ID, "admin", "web"); !errors.Is(err, ErrPlanConflict) {
		t.Fatalf("expected ErrPlanConflict, got %v", err)
	}

	// High-risk confirmation required for privileged stack / delete / firewall.
	stackRaw, _ := json.Marshal(model.Stack{Name: "priv", ComposeYAML: "services:\n  app:\n    image: alpine\n    privileged: true\n", Env: map[string]string{"DB_PASSWORD": "super-secret-value"}})
	hp, err := pm.Create(CreateRequest{Title: "Priv stack", ResourceType: "stack", ResourceName: "priv", Action: "create", Payload: stackRaw})
	if err != nil {
		t.Fatal(err)
	}
	if hp.Risk != "high" || len(hp.RiskReasons) == 0 {
		t.Fatalf("expected high risk with reasons, got %q %+v", hp.Risk, hp.RiskReasons)
	}
	if strings.Contains(string(hp.Payload), "super-secret-value") || strings.Contains(hp.Diff, "super-secret-value") {
		t.Fatalf("plan leaked stack env secret value!")
	}
	if _, err := pm.Approve(hp.ID, "admin", "web"); !errors.Is(err, ErrHighRiskConfirmationRequired) {
		t.Fatalf("expected high-risk confirmation error, got %v", err)
	}
	if _, err := pm.ApproveWithOptions(hp.ID, "admin", "web", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("expected confirmed high-risk approve to succeed, got %v", err)
	}
	if got := rt.stacks["priv"].Env["DB_PASSWORD"]; got != "super-secret-value" {
		t.Fatalf("expected vaulted secret restored on apply, got %q", got)
	}

	// Multi-step batch failure triggers LIFO compensating rollback.
	siteRaw, _ := json.Marshal(model.Site{Name: "alpha", Domains: []string{"alpha.local"}, StaticRoot: "/var/www", Enabled: true})
	badStackRaw, _ := json.Marshal(model.Stack{Name: "boom-stack", ComposeYAML: "services:\n  a:\n    image: alpine\n"})
	bp, err := pm.Create(CreateRequest{
		Title: "Batch",
		Steps: []StepRequest{
			{ResourceType: "site", ResourceName: "alpha", Action: "create", Payload: siteRaw},
			{ResourceType: "stack", ResourceName: "boom-stack", Action: "create", Payload: badStackRaw},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Approve(bp.ID, "admin", "web"); err == nil {
		t.Fatalf("expected batch plan failure on boom-stack")
	}
	if _, err := st.ReadFile("sites/alpha.json"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected alpha site rolled back after step 1 failure, err=%v", err)
	}
}

func TestDeleteRevisionRollbackPreviewShowsRestoredContent(t *testing.T) {
	pm, st, _, _, _ := newTestManager(t)
	_, err := st.AtomicWrite("docs/hello.txt", "hello world\n", store.WriteMeta{Target: "docs/hello.txt", Author: "admin", Source: "test"})
	if err != nil {
		t.Fatal(err)
	}
	delRev, err := st.DeleteFile("docs/hello.txt", store.WriteMeta{Target: "docs/hello.txt", Author: "admin", Source: "test"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := pm.Create(CreateRequest{Title: "Restore hello", ResourceType: "rollback", ResourceName: delRev.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.ProposedContent, "hello world") || !strings.Contains(p.Diff, "+hello world") {
		t.Fatalf("expected delete-revision preview to restore content, got content=%q diff=%q", p.ProposedContent, p.Diff)
	}
}
