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

type fakeExtApplier struct {
	kind     string
	items    map[string]string
	failKey  string
	ops      *[]string
	errOnGet bool
}

func newFakeExtApplier(kind string, ops *[]string) *fakeExtApplier {
	return &fakeExtApplier{kind: kind, items: make(map[string]string), ops: ops}
}

func (f *fakeExtApplier) get(key string) (string, bool, error) {
	if f.errOnGet {
		return "", false, errors.New("simulated get error")
	}
	v, ok := f.items[key]
	return v, ok, nil
}

func (f *fakeExtApplier) apply(action, key, payload string) error {
	if f.ops != nil {
		*f.ops = append(*f.ops, f.kind+":"+action+":"+key)
	}
	if key == f.failKey && action != "delete" {
		return errors.New("simulated " + f.kind + " apply failure")
	}
	if action == "delete" {
		delete(f.items, key)
		return nil
	}
	f.items[key] = payload
	return nil
}

func (f *fakeExtApplier) GetRuleJSON(id string) (string, bool, error)        { return f.get(id) }
func (f *fakeExtApplier) ApplyRuleJSON(a, id, p, _, _ string) error          { return f.apply(a, id, p) }
func (f *fakeExtApplier) GetScheduleJSON(id string) (string, bool, error)    { return f.get(id) }
func (f *fakeExtApplier) ApplyScheduleJSON(a, id, p, _, _ string) error      { return f.apply(a, id, p) }
func (f *fakeExtApplier) GetHostsEntryJSON(key string) (string, bool, error) { return f.get(key) }
func (f *fakeExtApplier) ApplyHostsEntryJSON(a, key, p, _, _ string) error   { return f.apply(a, key, p) }

func TestExtendedResourcesPreviewApplyRollback(t *testing.T) {
	pm, _, _, _, _ := newTestManager(t)
	var ops []string
	ar := newFakeExtApplier("alert_rule", &ops)
	sc := newFakeExtApplier("schedule", &ops)
	ho := newFakeExtApplier("hosts", &ops)
	pm.SetAlertRuleApplier(ar)
	pm.SetScheduleApplier(sc)
	pm.SetHostsApplier(ho)

	// 1. alert_rule: create -> update -> delete, each rolled back cleanly.
	r1, _ := json.Marshal(AlertRulePayload{ID: "r-cpu", Name: "CPU High", Type: "cpu_high", Threshold: 85, Severity: "warning", Enabled: true})
	pCreate, err := pm.Create(CreateRequest{Title: "Add CPU rule", ResourceType: "alert_rule", Action: "create", Payload: r1})
	if err != nil {
		t.Fatalf("create alert_rule plan: %v", err)
	}
	if pCreate.Risk != "low" || !strings.Contains(pCreate.Diff, "CPU High") {
		t.Fatalf("unexpected alert_rule create plan: risk=%s diff=%s", pCreate.Risk, pCreate.Diff)
	}
	if _, err := pm.Approve(pCreate.ID, "admin", "web"); err != nil {
		t.Fatalf("approve alert_rule create: %v", err)
	}
	if _, ok := ar.items["r-cpu"]; !ok {
		t.Fatalf("expected r-cpu created")
	}
	if _, err := pm.Rollback(pCreate.ID, "admin", "web", false); err != nil {
		t.Fatalf("rollback alert_rule create: %v", err)
	}
	if _, ok := ar.items["r-cpu"]; ok {
		t.Fatalf("expected r-cpu deleted on rollback")
	}

	origRule := `{"id":"r-cpu","name":"CPU Old","type":"cpu_high","threshold":80,"severity":"info","enabled":true}`
	ar.items["r-cpu"] = origRule
	r2, _ := json.Marshal(AlertRulePayload{ID: "r-cpu", Name: "CPU New", Type: "cpu_high", Threshold: 95, Severity: "critical", Enabled: true})
	pUpd, err := pm.Create(CreateRequest{Title: "Update CPU rule", ResourceType: "alert_rule", Action: "update", Payload: r2})
	if err != nil || !strings.Contains(pUpd.Diff, "-  \"name\": \"CPU Old\"") || !strings.Contains(pUpd.Diff, "+  \"name\": \"CPU New\"") {
		t.Fatalf("unexpected alert_rule update diff: err=%v diff=%s", err, pUpd.Diff)
	}
	if _, err := pm.Approve(pUpd.ID, "admin", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Rollback(pUpd.ID, "admin", "web", false); err != nil {
		t.Fatal(err)
	}
	if ar.items["r-cpu"] != origRule {
		t.Fatalf("expected exact original rule restored, got %s", ar.items["r-cpu"])
	}

	pDel, err := pm.Create(CreateRequest{Title: "Delete CPU rule", ResourceType: "alert_rule", ResourceName: "r-cpu", Action: "delete"})
	if err != nil || pDel.Risk != "high" {
		t.Fatalf("expected high-risk delete plan: err=%v risk=%s", err, pDel.Risk)
	}
	if _, err := pm.Approve(pDel.ID, "admin", "web"); !errors.Is(err, ErrHighRiskConfirmationRequired) {
		t.Fatalf("expected high-risk gate on alert_rule delete, got %v", err)
	}
	if _, err := pm.ApproveWithOptions(pDel.ID, "admin", "web", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := ar.items["r-cpu"]; ok {
		t.Fatalf("expected r-cpu deleted")
	}
	if _, err := pm.Rollback(pDel.ID, "admin", "web", true); err != nil {
		t.Fatal(err)
	}
	if ar.items["r-cpu"] != origRule {
		t.Fatalf("expected deleted rule restored on rollback")
	}

	// 2. schedule: backup_site (medium) + shell (high) + rollback.
	sBackup, _ := json.Marshal(SchedulePayload{ID: "s-bak", Name: "Nightly backup", TaskType: "backup_site", CronExpr: "0 3 * * *", Enabled: true})
	ps, err := pm.Create(CreateRequest{Title: "Add backup cron", ResourceType: "schedule", Action: "create", Payload: sBackup})
	if err != nil || ps.Risk != "medium" {
		t.Fatalf("expected medium-risk backup schedule: err=%v risk=%s", err, ps.Risk)
	}
	if _, err := pm.Approve(ps.ID, "admin", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Rollback(ps.ID, "admin", "web", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := sc.items["s-bak"]; ok {
		t.Fatalf("expected schedule deleted on rollback")
	}

	sShell, _ := json.Marshal(SchedulePayload{ID: "s-sh", Name: "Shell task", TaskType: "shell", CronExpr: "*/5 * * * *", Command: "echo ok", Enabled: true})
	psShell, err := pm.Create(CreateRequest{Title: "Shell cron", ResourceType: "schedule", Action: "create", Payload: sShell})
	if err != nil || psShell.Risk != "high" {
		t.Fatalf("expected high-risk shell schedule: err=%v risk=%s", err, psShell.Risk)
	}

	// 3. hosts: IPv4 + IPv6 create/update/delete + rollback.
	h1, _ := json.Marshal(HostsEntryPayload{IP: "10.0.0.5", Hostnames: []string{"api.internal", "svc.internal"}, Comment: "internal API", Enabled: true})
	ph, err := pm.Create(CreateRequest{Title: "Add host", ResourceType: "hosts", Action: "create", Payload: h1})
	if err != nil || ph.ResourceName != "api.internal" || ph.Risk != "medium" {
		t.Fatalf("unexpected hosts create plan: err=%v name=%s risk=%s", err, ph.ResourceName, ph.Risk)
	}
	if _, err := pm.Approve(ph.ID, "admin", "web"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ho.items["api.internal"], "10.0.0.5") {
		t.Fatalf("expected hosts entry created")
	}
	if _, err := pm.Rollback(ph.ID, "admin", "web", false); err != nil {
		t.Fatal(err)
	}
	if _, ok := ho.items["api.internal"]; ok {
		t.Fatalf("expected hosts entry removed on rollback")
	}

	h6, _ := json.Marshal(HostsEntryPayload{IP: "::1", Hostnames: []string{"ipv6.local"}, Enabled: true})
	if _, err := pm.Create(CreateRequest{Title: "Add IPv6 host", ResourceType: "hosts", Action: "create", Payload: h6}); err != nil {
		t.Fatalf("expected IPv6 host entry valid: %v", err)
	}
}

func TestExtendedResourcesValidationNilAppliersAndTOCTOU(t *testing.T) {
	pm, _, _, _, _ := newTestManager(t)

	// Nil appliers: preview succeeds with message, approve fails cleanly before mutating anything.
	rRaw, _ := json.Marshal(AlertRulePayload{ID: "r1", Name: "Mem", Type: "mem_high", Threshold: 90, Enabled: true})
	dryPlan, err := pm.Create(CreateRequest{Title: "Dry rule", ResourceType: "alert_rule", Action: "create", Payload: rRaw})
	if err != nil || !dryPlan.ValidationOK || len(dryPlan.ValidationMessages) == 0 {
		t.Fatalf("expected dry-run plan with nil applier: err=%v plan=%+v", err, dryPlan)
	}
	if _, err := pm.Approve(dryPlan.ID, "admin", "web"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("expected not configured error on approve, got %v", err)
	}

	// Validation error matrix across alert_rule, schedule, hosts.
	for name, req := range map[string]CreateRequest{
		"alert_bad_action":     {ResourceType: "alert_rule", ResourceName: "r1", Action: "adopt"},
		"alert_bad_id":         {ResourceType: "alert_rule", ResourceName: "../evil", Action: "delete"},
		"alert_missing_name":   {ResourceType: "alert_rule", ResourceName: "r1", Action: "create", Payload: json.RawMessage(`{"type":"cpu_high"}`)},
		"alert_bad_type":       {ResourceType: "alert_rule", ResourceName: "r1", Action: "create", Payload: json.RawMessage(`{"name":"x","type":"bogus"}`)},
		"alert_bad_severity":   {ResourceType: "alert_rule", ResourceName: "r1", Action: "create", Payload: json.RawMessage(`{"name":"x","type":"cpu_high","severity":"urgent"}`)},
		"alert_neg_threshold":  {ResourceType: "alert_rule", ResourceName: "r1", Action: "create", Payload: json.RawMessage(`{"name":"x","type":"cpu_high","threshold":-1}`)},
		"sched_missing_name":   {ResourceType: "schedule", ResourceName: "s1", Action: "create", Payload: json.RawMessage(`{"cron_expr":"* * * * *","command":"ls"}`)},
		"sched_bad_cron":       {ResourceType: "schedule", ResourceName: "s1", Action: "create", Payload: json.RawMessage(`{"name":"x","cron_expr":"nope","command":"ls"}`)},
		"sched_bad_type":       {ResourceType: "schedule", ResourceName: "s1", Action: "create", Payload: json.RawMessage(`{"name":"x","cron_expr":"0 1 * * *","task_type":"bogus"}`)},
		"sched_shell_no_cmd":   {ResourceType: "schedule", ResourceName: "s1", Action: "create", Payload: json.RawMessage(`{"name":"x","cron_expr":"0 1 * * *","task_type":"shell"}`)},
		"hosts_bad_ip":         {ResourceType: "hosts", Action: "create", Payload: json.RawMessage(`{"ip":"not-an-ip","hostnames":["a.local"]}`)},
		"hosts_no_hostnames":   {ResourceType: "hosts", Action: "create", Payload: json.RawMessage(`{"ip":"127.0.0.1"}`)},
		"hosts_bad_hostname":   {ResourceType: "hosts", Action: "create", Payload: json.RawMessage(`{"ip":"127.0.0.1","hostnames":["bad host!"]}`)},
		"hosts_dash_label":     {ResourceType: "hosts", Action: "create", Payload: json.RawMessage(`{"ip":"127.0.0.1","hostnames":["-bad.local"]}`)},
		"hosts_newline_cmt":    {ResourceType: "hosts", Action: "create", Payload: json.RawMessage(`{"ip":"127.0.0.1","hostnames":["ok.local"],"comment":"line1\nline2"}`)},
		"hosts_bad_delete_key": {ResourceType: "hosts", ResourceName: ".bad", Action: "delete"},
	} {
		if _, err := pm.Create(req); err == nil {
			t.Errorf("case %s: expected validation error, got nil", name)
		}
	}

	// Delete of nonexistent alert_rule fails validation; TOCTOU detects out-of-band modification.
	ar := newFakeExtApplier("alert_rule", nil)
	pm.SetAlertRuleApplier(ar)
	delMissing, err := pm.Create(CreateRequest{Title: "Del missing", ResourceType: "alert_rule", ResourceName: "missing", Action: "delete"})
	if err != nil || delMissing.ValidationOK {
		t.Fatalf("expected invalid delete plan for missing rule: err=%v ok=%v", err, delMissing.ValidationOK)
	}
	if _, err := pm.Approve(delMissing.ID, "admin", "web"); !errors.Is(err, ErrPlanInvalid) {
		t.Fatalf("expected ErrPlanInvalid, got %v", err)
	}

	pConflict, err := pm.Create(CreateRequest{Title: "Conflict rule", ResourceType: "alert_rule", Action: "create", Payload: rRaw})
	if err != nil {
		t.Fatal(err)
	}
	ar.items["r1"] = `{"id":"r1","name":"Out-of-band","type":"mem_high","threshold":50,"enabled":true}`
	if _, err := pm.Approve(pConflict.ID, "admin", "web"); !errors.Is(err, ErrPlanConflict) {
		t.Fatalf("expected ErrPlanConflict on out-of-band rule edit, got %v", err)
	}
}

func TestExtendedMixedBatchLIFORollback(t *testing.T) {
	pm, st, _, _, _ := newTestManager(t)
	var ops []string
	ar := newFakeExtApplier("alert_rule", &ops)
	sc := newFakeExtApplier("schedule", &ops)
	ho := newFakeExtApplier("hosts", &ops)
	pm.SetAlertRuleApplier(ar)
	pm.SetScheduleApplier(sc)
	pm.SetHostsApplier(ho)

	origSched := `{"id":"s1","name":"Old backup","task_type":"backup_site","cron_expr":"0 1 * * *","enabled":true}`
	sc.items["s1"] = origSched

	siteRaw, _ := json.Marshal(model.Site{Name: "mix", Domains: []string{"mix.local"}, StaticRoot: "/var/www", Enabled: true})
	ruleRaw, _ := json.Marshal(AlertRulePayload{ID: "r1", Name: "Disk", Type: "disk_high", Threshold: 80, Enabled: true})
	schedRaw, _ := json.Marshal(SchedulePayload{ID: "s1", Name: "New backup", TaskType: "backup_site", CronExpr: "0 2 * * *", Enabled: true})
	hostRaw, _ := json.Marshal(HostsEntryPayload{IP: "10.1.2.3", Hostnames: []string{"mix.local"}, Enabled: true})

	// 1. Mid-batch failure on step 3 (hosts) triggers LIFO rollback of schedule -> alert_rule -> site.
	ho.failKey = "mix.local"
	failBatch, err := pm.Create(CreateRequest{
		Title: "Mixed failing batch",
		Steps: []StepRequest{
			{ResourceType: "site", ResourceName: "mix", Action: "create", Payload: siteRaw},
			{ResourceType: "alert_rule", Action: "create", Payload: ruleRaw},
			{ResourceType: "schedule", Action: "update", Payload: schedRaw},
			{ResourceType: "hosts", Action: "create", Payload: hostRaw},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// 4 steps => automatically elevated to high risk.
	if failBatch.Risk != "high" {
		t.Fatalf("expected 4-step batch to be high risk, got %q", failBatch.Risk)
	}
	ops = nil
	if _, err := pm.ApproveWithOptions(failBatch.ID, "admin", "web", ApproveOptions{ConfirmHighRisk: true}); err == nil {
		t.Fatalf("expected mid-batch failure on hosts step")
	}
	if _, err := st.ReadFile("sites/mix.json"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected mix site rolled back, err=%v", err)
	}
	if _, ok := ar.items["r1"]; ok {
		t.Fatalf("expected alert_rule r1 rolled back")
	}
	if sc.items["s1"] != origSched {
		t.Fatalf("expected schedule s1 restored to %s, got %s", origSched, sc.items["s1"])
	}
	// Assert exact LIFO order of extended compensating operations after the failing hosts apply.
	gotOps := strings.Join(ops, ",")
	wantSuffix := "schedule:update:s1,alert_rule:delete:r1"
	if !strings.HasSuffix(gotOps, wantSuffix) {
		t.Fatalf("expected LIFO rollback suffix %q, got %q", wantSuffix, gotOps)
	}

	// 2. Successful mixed batch followed by explicit Rollback replays LIFO across all 4 types.
	ho.failKey = ""
	okBatch, err := pm.Create(CreateRequest{
		Title: "Mixed ok batch",
		Steps: []StepRequest{
			{ResourceType: "site", ResourceName: "mix", Action: "create", Payload: siteRaw},
			{ResourceType: "alert_rule", Action: "create", Payload: ruleRaw},
			{ResourceType: "schedule", Action: "update", Payload: schedRaw},
			{ResourceType: "hosts", Action: "create", Payload: hostRaw},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(okBatch.ID, "admin", "web", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("approve ok mixed batch: %v", err)
	}
	ops = nil
	if _, err := pm.Rollback(okBatch.ID, "admin", "web", true); err != nil {
		t.Fatalf("rollback ok mixed batch: %v", err)
	}
	wantRB := "hosts:delete:mix.local,schedule:update:s1,alert_rule:delete:r1"
	if strings.Join(ops, ",") != wantRB {
		t.Fatalf("expected LIFO explicit rollback %q, got %q", wantRB, strings.Join(ops, ","))
	}
	if _, err := st.ReadFile("sites/mix.json"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected mix site removed on rollback")
	}
	if sc.items["s1"] != origSched {
		t.Fatalf("expected schedule s1 restored on explicit rollback")
	}
}

func TestPlansLifecycleServiceFirewallFileAndPrune(t *testing.T) {
	pm, st, _, _, _ := newTestManager(t)

	// Service create -> approve -> rollback.
	svcRaw, _ := json.Marshal(model.ServiceSpec{Name: "runner", ExecStart: "/usr/bin/true", User: "nobody", Enabled: true})
	pSvc, err := pm.Create(CreateRequest{Title: "Add runner", ResourceType: "service", Action: "create", Payload: svcRaw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Approve(pSvc.ID, "admin", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Rollback(pSvc.ID, "admin", "web", false); err != nil {
		t.Fatal(err)
	}

	// Firewall update (high risk) -> approve -> rollback.
	fwRaw, _ := json.Marshal(model.FirewallState{Enabled: true, DefaultInbound: "deny", DefaultOutbound: "allow", ProtectedPorts: []int{22, 8090}})
	pFW, err := pm.Create(CreateRequest{Title: "Update fw", ResourceType: "firewall", Payload: fwRaw})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pFW.ID, "admin", "web", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Rollback(pFW.ID, "admin", "web", false); !errors.Is(err, ErrHighRiskConfirmationRequired) {
		t.Fatalf("expected high-risk confirm on firewall rollback, got %v", err)
	}
	if _, err := pm.Rollback(pFW.ID, "admin", "web", true); err != nil {
		t.Fatal(err)
	}

	// File create -> delete -> rollback, plus adopt_drift.
	pFile, err := pm.Create(CreateRequest{Title: "Write doc", ResourceType: "file", TargetPath: "docs/a.txt", ProposedContent: "hello\n"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Approve(pFile.ID, "admin", "web"); err != nil {
		t.Fatal(err)
	}
	pDel, err := pm.Create(CreateRequest{Title: "Del doc", ResourceType: "file", TargetPath: "docs/a.txt", Action: "delete"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pDel.ID, "admin", "web", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Rollback(pDel.ID, "admin", "web", true); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.ReadFile("docs/a.txt"); got != "hello\n" {
		t.Fatalf("expected file restored, got %q", got)
	}

	// Reject, List, ListSummaries, Get, Prune, duplicate target & max step errors.
	pRej, err := pm.Create(CreateRequest{Title: "To reject", ResourceType: "file", TargetPath: "docs/b.txt", ProposedContent: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Reject(pRej.ID, "admin", "web", "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Approve(pRej.ID, "admin", "web"); !errors.Is(err, ErrPlanNotPending) {
		t.Fatalf("expected ErrPlanNotPending, got %v", err)
	}
	if list, err := pm.List("all"); err != nil || len(list) < 4 {
		t.Fatalf("List(all) failed: len=%d err=%v", len(list), err)
	}
	if sums, err := pm.ListSummaries("all", 2); err != nil || len(sums) != 2 {
		t.Fatalf("ListSummaries failed: len=%d err=%v", len(sums), err)
	}
	if got, err := pm.Get(pRej.ID); err != nil || got.Status != "rejected" {
		t.Fatalf("Get failed: %+v err=%v", got, err)
	}
	if removed, err := pm.Prune(0, 1); err != nil || removed == 0 {
		t.Fatalf("Prune failed: removed=%d err=%v", removed, err)
	}

	// Duplicate target rejection and >maxBatchSteps rejection.
	if _, err := pm.Create(CreateRequest{Title: "Dup", Steps: []StepRequest{
		{ResourceType: "file", TargetPath: "docs/dup.txt", ProposedContent: "a"},
		{ResourceType: "file", TargetPath: "docs/dup.txt", ProposedContent: "b"},
	}}); err == nil {
		t.Fatalf("expected duplicate target error")
	}
	tooMany := make([]StepRequest, maxBatchSteps+1)
	for i := range tooMany {
		tooMany[i] = StepRequest{ResourceType: "file", TargetPath: "docs/f" + string(rune('a'+i)) + ".txt", ProposedContent: "x"}
	}
	if _, err := pm.Create(CreateRequest{Title: "Too many", Steps: tooMany}); err == nil {
		t.Fatalf("expected maxBatchSteps error")
	}
}

func TestPlansListCacheFullFieldsIsolationAndInvalidation(t *testing.T) {
	pm, _, _, _, _ := newTestManager(t)

	siteRaw, _ := json.Marshal(model.Site{Name: "cache-site", Domains: []string{"cache.example.com"}, Upstream: "http://127.0.0.1:8080", AutoHTTPS: true, Enabled: true})
	p1, err := pm.Create(CreateRequest{
		Title:        "Rich cached plan",
		Rationale:    "verify full fields stay intact in cache",
		Source:       "mcp",
		Author:       "agent",
		ResourceType: "site",
		ResourceName: "cache-site",
		Action:       "create",
		Payload:      siteRaw,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Populate cache and verify full fields match persisted plan (note saveLocked pretty-prints RawJSON).
	diskPlan, err := pm.Get(p1.ID)
	if err != nil {
		t.Fatal(err)
	}
	list, err := pm.List("")
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 plan, got len=%d err=%v", len(list), err)
	}
	got := list[0]
	if got.ID != diskPlan.ID || got.Title != diskPlan.Title || got.Rationale != diskPlan.Rationale ||
		got.ProposedContent != diskPlan.ProposedContent || got.Diff != diskPlan.Diff ||
		string(got.Payload) != string(diskPlan.Payload) || len(got.Steps) != len(diskPlan.Steps) ||
		len(got.RiskReasons) == 0 || got.ExpiresAt == nil {
		t.Fatalf("cached List() lost fields:\ngot:  %+v\nwant: %+v", got, diskPlan)
	}

	// Mutating returned slices/pointers must not corrupt cached state.
	origReason := got.RiskReasons[0]
	origPayload := string(got.Payload)
	origStepPayload := string(got.Steps[0].Payload)
	origExp := *got.ExpiresAt
	got.RiskReasons[0] = "MUTATED"
	got.Payload[0] = 'X'
	got.Steps[0].Payload[0] = 'X'
	*got.ExpiresAt = origExp.Add(-48 * time.Hour)
	got.Status = "tampered"

	list2, err := pm.List("pending")
	if err != nil || len(list2) != 1 {
		t.Fatalf("expected 1 pending plan after caller mutation, got len=%d err=%v", len(list2), err)
	}
	if list2[0].RiskReasons[0] != origReason || string(list2[0].Payload) != origPayload ||
		string(list2[0].Steps[0].Payload) != origStepPayload || !list2[0].ExpiresAt.Equal(origExp) ||
		list2[0].Status != "pending" {
		t.Fatalf("cache was corrupted by caller mutation: %+v", list2[0])
	}

	// Approve -> cache immediately reflects applied status.
	if _, err := pm.Approve(p1.ID, "admin", "web"); err != nil {
		t.Fatal(err)
	}
	if pend, _ := pm.List("pending"); len(pend) != 0 {
		t.Fatalf("expected 0 pending after Approve, got %d", len(pend))
	}
	if app, _ := pm.List("applied"); len(app) != 1 || app[0].ID != p1.ID || app[0].DecidedBy != "admin" {
		t.Fatalf("expected applied plan immediately after Approve, got %+v", app)
	}

	// Rollback -> cache immediately reflects rolled_back status.
	if _, err := pm.Rollback(p1.ID, "admin", "web", false); err != nil {
		t.Fatal(err)
	}
	if rb, _ := pm.List("rolled_back"); len(rb) != 1 || rb[0].ID != p1.ID {
		t.Fatalf("expected rolled_back plan immediately after Rollback, got %+v", rb)
	}

	// Create + Reject -> cache immediately reflects rejected status.
	p2, err := pm.Create(CreateRequest{Title: "Reject me", ResourceType: "file", TargetPath: "docs/rj.txt", ProposedContent: "v1\n"})
	if err != nil {
		t.Fatal(err)
	}
	if all, _ := pm.List(""); len(all) != 2 {
		t.Fatalf("expected 2 plans after Create, got %d", len(all))
	}
	if _, err := pm.Reject(p2.ID, "admin", "web", "no"); err != nil {
		t.Fatal(err)
	}
	if rej, _ := pm.List("rejected"); len(rej) != 1 || rej[0].ID != p2.ID {
		t.Fatalf("expected rejected plan immediately after Reject, got %+v", rej)
	}
}
