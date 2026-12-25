package plans

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/firewall"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
)

func newPlansTestEnv(t *testing.T) (*store.Store, *proxy.Manager, *runtime.Manager, *firewall.Manager, *Manager) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pr := proxy.New(st)
	rt := runtime.New(st)
	t.Cleanup(func() { _ = rt.Close() })
	fw := firewall.NewWithOptions(st, true)
	t.Cleanup(fw.Close)
	pm := New(st, pr, rt, fw)
	return st, pr, rt, fw, pm
}

func TestRiskHelpersAndClassifiers(t *testing.T) {
	// riskRank & maxRisk
	if riskRank("critical") != 3 || riskRank("high") != 3 || riskRank("medium") != 2 || riskRank("low") != 1 || riskRank("unknown") != 2 {
		t.Fatal("unexpected riskRank values")
	}
	if maxRisk("", "low") != "medium" {
		t.Fatalf("maxRisk('', 'low') = %q, want medium", maxRisk("", "low"))
	}
	if maxRisk("low", "high") != "high" || maxRisk("high", "low") != "high" {
		t.Fatal("maxRisk comparison failed")
	}

	// isLikelyEnvKey & redactEnvMap & redactDiffEnvLines & sanitizePreviewText
	for _, secretKey := range []string{"API_SECRET", "AUTH_TOKEN", "DB_PASS", "PRIVATE_KEY", "CREDENTIAL_ID", "POSTGRES_DSN", "MONGO_URI"} {
		if !isLikelyEnvKey(secretKey) {
			t.Fatalf("expected isLikelyEnvKey(%q) == true", secretKey)
		}
	}
	for _, nonSecret := range []string{"", strings.Repeat("A", 81), "BAD-KEY", "APP_ENV", "PORT", "LOG_LEVEL"} {
		if isLikelyEnvKey(nonSecret) {
			t.Fatalf("expected isLikelyEnvKey(%q) == false", nonSecret)
		}
	}
	if redactEnvMap(nil) != nil {
		t.Fatal("expected nil for empty redactEnvMap")
	}
	redacted := redactDiffEnvLines("--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n-API_SECRET=old\n+API_SECRET=new\n PORT=8080\n noequals\n")
	if strings.Contains(redacted, "old") || strings.Contains(redacted, "new") || !strings.Contains(redacted, "PORT=8080") {
		t.Fatalf("unexpected redactDiffEnvLines output:\n%s", redacted)
	}
	if redactDiffEnvLines("") != "" {
		t.Fatal("expected empty redactDiffEnvLines for empty input")
	}
	envPreview := sanitizePreviewText("stacks/app/.env", "# comment\n\nB_KEY=secret1\nA_TOKEN=secret2\n")
	if strings.Contains(envPreview, "secret1") || strings.Contains(envPreview, "secret2") || !strings.Contains(envPreview, "A_TOKEN="+redactedPlaceholder) {
		t.Fatalf("unexpected .env sanitizePreviewText:\n%s", envPreview)
	}
	if got := sanitizePreviewText("sites/a.json", "plain"); got != "plain" {
		t.Fatalf("non-env sanitizePreviewText changed content: %q", got)
	}

	// classifyFileRisk
	if r, _ := classifyFileRisk("firewall/rules.json"); r != "high" {
		t.Fatalf("firewall file risk = %q", r)
	}
	if r, _ := classifyFileRisk("sites/a.json"); r != "medium" {
		t.Fatalf("sites file risk = %q", r)
	}
	if r, _ := classifyFileRisk("www/index.html"); r != "low" {
		t.Fatalf("www file risk = %q", r)
	}
	if r, _ := classifyFileRisk("misc/custom.conf"); r != "medium" {
		t.Fatalf("default file risk = %q", r)
	}

	// assessSiteRisk
	if r, _ := assessSiteRisk(model.Site{Name: "a"}, "delete", ""); r != "high" {
		t.Fatalf("site delete risk = %q", r)
	}
	if r, _ := assessSiteRisk(model.Site{Name: "s", StaticRoot: "/srv/www/s", Domains: []string{"127.0.0.1"}, Enabled: true}, "create", ""); r != "low" {
		t.Fatalf("local static site risk = %q, want low", r)
	}
	if r, reasons := assessSiteRisk(model.Site{Name: "pub", Domains: []string{"pub.example.com"}, Upstream: "http://127.0.0.1:8080", TLSMode: "off", AutoHTTPS: false, Enabled: true}, "create", ""); r != "high" || len(reasons) < 2 {
		t.Fatalf("public tls off risk = %q reasons=%v", r, reasons)
	}

	// assessStackRisk & exposesPublicPort
	if r, _ := assessStackRisk(model.Stack{Name: "s"}, "delete", ""); r != "high" {
		t.Fatalf("stack delete risk = %q", r)
	}
	riskyYAML := `services:
  app:
    image: alpine
    privileged: true
    network_mode: host
    pid: host
    cap_add:
      - SYS_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    ports:
      - "127.0.0.1:3306:3306"
      - "0.0.0.0:5432:5432"
      - "6379:6379"
`
	r, reasons := assessStackRisk(model.Stack{Name: "risky", ComposeYAML: riskyYAML}, "create", "")
	if r != "high" || len(reasons) < 6 {
		t.Fatalf("expected high risk with >=6 reasons, got r=%q reasons=%v", r, reasons)
	}

	// assessServiceRisk
	if r, _ := assessServiceRisk(model.ServiceSpec{Name: "svc"}, "delete", ""); r != "high" {
		t.Fatalf("service delete risk = %q", r)
	}
	if r, reasons := assessServiceRisk(model.ServiceSpec{Name: "svc", User: "root", ExecStart: "/bin/sh -c 'echo hi'"}, "create", ""); r != "high" || len(reasons) != 2 {
		t.Fatalf("service root+shell risk = %q reasons=%v", r, reasons)
	}
	if r, _ := assessServiceRisk(model.ServiceSpec{Name: "svc", User: "www-data", ExecStart: "/usr/bin/app"}, "create", ""); r != "medium" {
		t.Fatalf("normal service risk = %q", r)
	}

	// assessFirewallRisk
	fwDisabled := model.FirewallState{Enabled: false}
	if r, reasons := assessFirewallRisk(fwDisabled, ""); r != "high" || len(reasons) == 0 {
		t.Fatalf("disabled fw risk = %q reasons=%v", r, reasons)
	}
	fwRisky := model.FirewallState{
		Enabled:        true,
		DockerGuard:    false,
		DefaultInbound: "deny",
		Rules: []model.FirewallRule{
			{Enabled: true, Action: "deny", Direction: "in", Protocol: "tcp", Port: "22"},
			{Enabled: true, Action: "allow", Direction: "in", Protocol: "tcp", Port: "3306", Source: "0.0.0.0/0"},
			{Enabled: true, Action: "allow", Direction: "in", Protocol: "tcp", Port: "5432", Source: "10.0.0.0/8"},
		},
	}
	if _, reasons := assessFirewallRisk(fwRisky, ""); len(reasons) < 3 {
		t.Fatalf("expected >=3 firewall risk reasons, got %v", reasons)
	}
	fwDenyMissingSSH := model.FirewallState{
		Enabled:        true,
		DockerGuard:    true,
		DefaultInbound: "deny",
		ProtectedPorts: []int{22},
		Rules: []model.FirewallRule{
			{Enabled: true, Action: "allow", Direction: "in", Protocol: "tcp", Port: "443"},
		},
	}
	if _, reasons := assessFirewallRisk(fwDenyMissingSSH, ""); !strings.Contains(strings.Join(reasons, " "), "without allow rule") {
		t.Fatalf("expected missing protected port reason, got %v", reasons)
	}
}

type fwCompatInt struct{}

func (fwCompatInt) GetState() (model.FirewallState, error) { return model.FirewallState{}, nil }
func (fwCompatInt) Preview(model.FirewallState) (model.PreviewResult, error) {
	return model.PreviewResult{Valid: true}, nil
}
func (fwCompatInt) Apply(st model.FirewallState, exp int, a, s string, d time.Duration) (model.FirewallState, model.Revision, model.DeadmanStatus, error) {
	return st, model.Revision{ID: "rev_int"}, model.DeadmanStatus{}, nil
}

type fwCompatInt64 struct{}

func (fwCompatInt64) GetState() (model.FirewallState, error) { return model.FirewallState{}, nil }
func (fwCompatInt64) Preview(model.FirewallState) (model.PreviewResult, error) {
	return model.PreviewResult{Valid: true}, nil
}
func (fwCompatInt64) Apply(st model.FirewallState, exp int64, a, s string, d time.Duration) (model.FirewallState, model.Revision, model.DeadmanStatus, error) {
	return st, model.Revision{ID: "rev_int64"}, model.DeadmanStatus{}, nil
}

type fwCompatInvalid struct{}

func (fwCompatInvalid) GetState() (model.FirewallState, error) { return model.FirewallState{}, nil }
func (fwCompatInvalid) Preview(model.FirewallState) (model.PreviewResult, error) {
	return model.PreviewResult{Valid: true}, nil
}

type failingSiteApplyProxy struct {
	*proxy.Manager
	failSave bool
}

func (f *failingSiteApplyProxy) SaveSite(s model.Site, author, source string) (model.Site, model.Revision, model.PreviewResult, error) {
	if f.failSave {
		return model.Site{}, model.Revision{}, model.PreviewResult{}, errors.New("simulated proxy reload failure")
	}
	return f.Manager.SaveSite(s, author, source)
}

func TestPlansBatchFailureRollbackDriftPruneAndCompat(t *testing.T) {
	st, pr, rt, fw, pm := newPlansTestEnv(t)

	// 1. Precondition conflict detection (ErrPlanConflict) when target changes between Create and Approve.
	if _, err := st.AtomicWrite("www/step0.txt", "before-v0\n", store.WriteMeta{Target: "www/step0.txt"}); err != nil {
		t.Fatal(err)
	}
	pDrift, err := pm.Create(CreateRequest{
		Title:           "Edit step0",
		ResourceType:    "file",
		TargetPath:      "www/step0.txt",
		Action:          "update",
		ProposedContent: "after-v1\n",
	})
	if err != nil {
		t.Fatalf("Create pDrift: %v", err)
	}
	step0Abs, _ := st.SafePath("www/step0.txt")
	if err := os.WriteFile(step0Abs, []byte("ssh-modified\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pDrift.ID, "admin", "api", ApproveOptions{}); !errors.Is(err, ErrPlanConflict) {
		t.Fatalf("expected ErrPlanConflict on out-of-band edit, got %v", err)
	}
	// Restore file so subsequent tests start cleanly.
	if _, err := st.AtomicWrite("www/step0.txt", "before-v0\n", store.WriteMeta{Target: "www/step0.txt"}); err != nil {
		t.Fatal(err)
	}

	// 2. Partial batch apply failure automatically rolls back earlier steps.
	failProxy := &failingSiteApplyProxy{Manager: pr, failSave: true}
	pmFail := New(st, failProxy, rt, fw)
	failSitePayload, _ := json.Marshal(model.Site{
		Name: "boom", Domains: []string{"boom.example.com"}, Upstream: "http://127.0.0.1:9090",
		AutoHTTPS: true, Enabled: true,
	})
	pBatch, err := pmFail.Create(CreateRequest{
		Title: "Batch with step1 failure",
		Steps: []StepRequest{
			{ResourceType: "file", TargetPath: "www/step0.txt", Action: "update", ProposedContent: "after-batch-step0\n"},
			{ResourceType: "site", ResourceName: "boom", Action: "create", Payload: failSitePayload},
		},
	})
	if err != nil {
		t.Fatalf("Create batch plan: %v", err)
	}
	failedPlan, err := pmFail.ApproveWithOptions(pBatch.ID, "admin", "api", ApproveOptions{ConfirmHighRisk: true})
	if err == nil || failedPlan.Status != "failed" {
		t.Fatalf("expected failed batch plan, got status=%q err=%v", failedPlan.Status, err)
	}
	gotStep0, err := st.ReadFile("www/step0.txt")
	if err != nil || gotStep0 != "before-v0\n" {
		t.Fatalf("expected step0 rolled back to before-v0, got %q (err=%v)", gotStep0, err)
	}

	// 3. Site create -> delete -> rollback (verifies delete steps + proxy config reconciliation on rollback).
	sitePayload, _ := json.Marshal(model.Site{
		Name: "shop", Domains: []string{"shop.example.com"}, Upstream: "http://127.0.0.1:9000",
		AutoHTTPS: true, Enabled: true,
	})
	pCreateSite, err := pm.Create(CreateRequest{
		Title: "Create shop site", ResourceType: "site", ResourceName: "shop", Action: "create", Payload: sitePayload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Approve(pCreateSite.ID, "admin", "api"); err != nil {
		t.Fatalf("Approve create site: %v", err)
	}
	pDelSite, err := pm.Create(CreateRequest{
		Title: "Delete shop site", ResourceType: "site", ResourceName: "shop", Action: "delete",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pDelSite.ID, "admin", "api", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("Approve delete site: %v", err)
	}
	if _, err := pr.GetSite("shop"); err == nil {
		t.Fatal("expected shop site deleted")
	}
	// Rollback high-risk delete plan without confirmHighRisk must fail, then succeed with confirm=true.
	if _, err := pm.Rollback(pDelSite.ID, "admin", "api", false); !errors.Is(err, ErrHighRiskConfirmationRequired) {
		t.Fatalf("expected ErrHighRiskConfirmationRequired on high-risk rollback, got %v", err)
	}
	if _, err := pm.Rollback(pDelSite.ID, "admin", "api", true); err != nil {
		t.Fatalf("Rollback delete site: %v", err)
	}
	if _, err := pr.GetSite("shop"); err != nil {
		t.Fatalf("expected shop site restored after rollback, err=%v", err)
	}

	// 4. Stack & Service create/delete + AdoptDrift + Rollback step plans.
	stkPayload, _ := json.Marshal(model.Stack{
		Name: "cache", ComposeYAML: "services:\n  redis:\n    image: redis:7\n",
		Env: map[string]string{"REDIS_PASS": "s3cr3t"}, Enabled: true,
	})
	pStk, err := pm.Create(CreateRequest{
		Title: "Create stack", ResourceType: "stack", ResourceName: "cache", Action: "create", Payload: stkPayload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pStk.ID, "admin", "api", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("Approve create stack: %v", err)
	}
	pDelStk, err := pm.Create(CreateRequest{
		Title: "Delete stack", ResourceType: "stack", ResourceName: "cache", Action: "delete",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pDelStk.ID, "admin", "api", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("Approve delete stack: %v", err)
	}

	svcPayload, _ := json.Marshal(model.ServiceSpec{
		Name: "worker", ExecStart: "/usr/bin/worker", User: "www-data", Enabled: true,
	})
	pSvc, err := pm.Create(CreateRequest{
		Title: "Create service", ResourceType: "service", ResourceName: "worker", Action: "create", Payload: svcPayload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pSvc.ID, "admin", "api", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("Approve create service: %v", err)
	}
	pDelSvc, err := pm.Create(CreateRequest{
		Title: "Delete service", ResourceType: "service", ResourceName: "worker", Action: "delete",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pDelSvc.ID, "admin", "api", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("Approve delete service: %v", err)
	}
	if _, err := rt.GetService("worker"); err == nil {
		t.Fatal("expected worker service deleted")
	}

	// Drift adopt plan + revision rollback plan + file delete plan.
	revFile1, err := st.AtomicWrite("www/doc.txt", "v1\n", store.WriteMeta{Target: "www/doc.txt"})
	if err != nil {
		t.Fatal(err)
	}
	docAbs, _ := st.SafePath("www/doc.txt")
	if err := os.WriteFile(docAbs, []byte("v2-ssh\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	pAdopt, err := pm.Create(CreateRequest{
		Title: "Adopt doc drift", ResourceType: "adopt_drift", TargetPath: "www/doc.txt", Action: "adopt",
	})
	if err != nil {
		t.Fatalf("Create adopt_drift plan: %v", err)
	}
	if _, err := pm.Approve(pAdopt.ID, "admin", "api"); err != nil {
		t.Fatalf("Approve adopt_drift: %v", err)
	}
	pRb, err := pm.Create(CreateRequest{
		Title: "Rollback doc to v1", ResourceType: "rollback", ResourceName: revFile1.ID, Action: "rollback",
	})
	if err != nil {
		t.Fatalf("Create rollback plan: %v", err)
	}
	if _, err := pm.Approve(pRb.ID, "admin", "api"); err != nil {
		t.Fatalf("Approve rollback plan: %v", err)
	}
	if got, _ := st.ReadFile("www/doc.txt"); got != "v1\n" {
		t.Fatalf("expected www/doc.txt rolled back to v1, got %q", got)
	}

	// Legacy rollback fallback (delete .rollback.json and roll back using PreviousRevisionID).
	pLegacy, err := pm.Create(CreateRequest{
		Title: "Edit doc legacy", ResourceType: "file", TargetPath: "www/doc.txt", Action: "update", ProposedContent: "v3\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Approve(pLegacy.ID, "admin", "api"); err != nil {
		t.Fatal(err)
	}
	_ = st.RemovePrivate("plans/" + pLegacy.ID + ".rollback.json")
	if _, err := pm.Rollback(pLegacy.ID, "admin", "api", false); err != nil {
		t.Fatalf("legacy Rollback failed: %v", err)
	}
	if got, _ := st.ReadFile("www/doc.txt"); got != "v1\n" {
		t.Fatalf("expected legacy rollback to restore v1, got %q", got)
	}
	// Rolling back non-applied plan must error.
	if _, err := pm.Rollback(pLegacy.ID, "admin", "api", false); err == nil {
		t.Fatal("expected error rolling back already rolled_back plan")
	}

	// File delete plan + rollback restores deleted file.
	pDelFile, err := pm.Create(CreateRequest{
		Title: "Delete doc", ResourceType: "file", TargetPath: "www/doc.txt", Action: "delete",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.ApproveWithOptions(pDelFile.ID, "admin", "api", ApproveOptions{ConfirmHighRisk: true}); err != nil {
		t.Fatalf("Approve delete file: %v", err)
	}
	if _, err := st.ReadFile("www/doc.txt"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected www/doc.txt deleted, err=%v", err)
	}
	if _, err := pm.Rollback(pDelFile.ID, "admin", "api", true); err != nil {
		t.Fatalf("Rollback delete file: %v", err)
	}
	if got, _ := st.ReadFile("www/doc.txt"); got != "v1\n" {
		t.Fatalf("expected www/doc.txt restored after delete rollback, got %q", got)
	}

	// Reject pending plan + rejecting again errors with ErrPlanNotPending + Get invalid ID.
	pRej, err := pm.Create(CreateRequest{
		Title: "To reject", ResourceType: "file", TargetPath: "www/rej.txt", Action: "create", ProposedContent: "hi\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Reject(pRej.ID, "admin", "api", "not needed"); err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Reject(pRej.ID, "admin", "api", "again"); !errors.Is(err, ErrPlanNotPending) {
		t.Fatalf("expected ErrPlanNotPending, got %v", err)
	}
	if _, err := pm.Get("../evil"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on invalid plan ID, got %v", err)
	}

	// Prune: keeps pending plans, removes old closed plans and excess closed plans beyond maxClosed.
	pPending, err := pm.Create(CreateRequest{
		Title: "Keep pending", ResourceType: "file", TargetPath: "www/keep.txt", Action: "create", ProposedContent: "keep\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Backdate one closed plan so maxAge pruning removes it.
	oldPath := filepath.Join(st.DataDir(), "plans", pRej.ID+".json")
	if raw, err := os.ReadFile(oldPath); err == nil {
		var p model.Plan
		if json.Unmarshal(raw, &p) == nil {
			oldTime := time.Now().UTC().Add(-48 * time.Hour)
			p.DecidedAt = &oldTime
			if b, err := json.Marshal(p); err == nil {
				_ = os.WriteFile(oldPath, b, 0o600)
			}
		}
	}
	removed, err := pm.Prune(24*time.Hour, 2)
	if err != nil || removed < 3 {
		t.Fatalf("Prune expected >=3 removed, got %d err=%v", removed, err)
	}
	if _, err := pm.Get(pPending.ID); err != nil {
		t.Fatalf("expected pending plan preserved after Prune, err=%v", err)
	}
	if pm.CountPending() < 1 {
		t.Fatalf("expected CountPending >= 1, got %d", pm.CountPending())
	}

	// applyFirewallCompat branches (Int, Int64, Invalid).
	pmInt := &Manager{firewall: fwCompatInt{}}
	if id, err := pmInt.applyFirewallCompat(model.FirewallState{}, 1, "a", "api", time.Minute); err != nil || id != "rev_int" {
		t.Fatalf("fwCompatInt failed: id=%q err=%v", id, err)
	}
	pmInt64 := &Manager{firewall: fwCompatInt64{}}
	if id, err := pmInt64.applyFirewallCompat(model.FirewallState{}, 1, "a", "api", time.Minute); err != nil || id != "rev_int64" {
		t.Fatalf("fwCompatInt64 failed: id=%q err=%v", id, err)
	}
	pmBad := &Manager{firewall: fwCompatInvalid{}}
	if _, err := pmBad.applyFirewallCompat(model.FirewallState{}, 1, "a", "api", time.Minute); err == nil {
		t.Fatal("expected error for invalid firewall applier")
	}

	// affectedPathsForStep + readBlob + resolveRevisionRestoreContent + decodeStrictJSON edges.
	if paths := affectedPathsForStep(model.PlanStep{ResourceType: "rollback", TargetPath: "sites/a.json"}); len(paths) != 2 {
		t.Fatalf("unexpected rollback site affected paths: %v", paths)
	}
	if paths := affectedPathsForStep(model.PlanStep{ResourceType: "rollback", TargetPath: "firewall/rules.json"}); len(paths) != 2 {
		t.Fatalf("unexpected rollback firewall affected paths: %v", paths)
	}
	if paths := affectedPathsForStep(model.PlanStep{ResourceType: "unknown"}); paths != nil {
		t.Fatalf("expected nil affected paths for unknown step, got %v", paths)
	}
	if _, err := pm.readBlob("short"); err == nil {
		t.Fatal("expected readBlob short hash error")
	}
	if _, err := pm.readBlob(strings.Repeat("Z", 64)); err == nil {
		t.Fatal("expected readBlob non-hex hash error")
	}
	if _, err := pm.resolveRevisionRestoreContent(model.Revision{}); err == nil {
		t.Fatal("expected resolveRevisionRestoreContent error on empty rev")
	}
	if got, err := pm.resolveRevisionRestoreContent(model.Revision{SHA256: revFile1.SHA256}); err != nil || got != "v1\n" {
		t.Fatalf("resolveRevisionRestoreContent via blob failed: %q err=%v", got, err)
	}
	if got, err := pm.resolveRevisionRestoreContent(model.Revision{PrevSHA256: revFile1.SHA256}); err != nil || got != "v1\n" {
		t.Fatalf("resolveRevisionRestoreContent via PrevSHA256 failed: %q err=%v", got, err)
	}
	var dst struct{ A int }
	if err := decodeStrictJSON([]byte(`{"A":1,"extra":2}`), &dst); err == nil {
		t.Fatal("expected decodeStrictJSON unknown field error")
	}

	// Extended applier unconfigured error paths.
	if err := pm.extendedApplierConfiguredLocked("alert_rule"); err == nil {
		t.Fatal("expected alert_rule applier unconfigured error")
	}
	if err := pm.extendedApplierConfiguredLocked("schedule"); err == nil {
		t.Fatal("expected schedule applier unconfigured error")
	}
	if err := pm.extendedApplierConfiguredLocked("hosts"); err == nil {
		t.Fatal("expected hosts applier unconfigured error")
	}
	if _, _, _, err := pm.getExtendedSnapshotLocked("bogus", "k"); err == nil {
		t.Fatal("expected unsupported extended resource_type error")
	}
	if h, err := pm.extendedHashOrAbsentLocked("alert_rule", "r1"); err != nil || h != "" {
		t.Fatalf("unconfigured extendedHashOrAbsentLocked: %q err=%v", h, err)
	}
}

func TestValidateSchedulePayloadCanonicalAndLegacyTaskTypes(t *testing.T) {
	validTypes := []string{
		"shell",
		"backup_site_config",
		"backup_site",
		"backup_db",
		"url_curl",
		"clean_keel_logs",
		"clean_logs",
		"renew_ssl",
	}
	for _, tt := range validTypes {
		p := SchedulePayload{
			Name:     "sched-" + tt,
			CronExpr: "0 3 * * *",
			TaskType: tt,
			Command:  "echo ok",
			Enabled:  true,
		}
		if err := validateSchedulePayload(&p); err != nil {
			t.Fatalf("expected schedule task_type %q accepted, got error: %v", tt, err)
		}
	}
	bad := SchedulePayload{
		Name:     "sched-bad",
		CronExpr: "0 3 * * *",
		TaskType: "unknown_task_type",
	}
	if err := validateSchedulePayload(&bad); err == nil {
		t.Fatal("expected unknown schedule task_type rejected")
	}
}
