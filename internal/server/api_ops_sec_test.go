package server

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/syssec"
	"github.com/Bistutu/keel/internal/testsim"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

func generateTestEd25519SSHPubKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	const keyType = "ssh-ed25519"
	buf := make([]byte, 0, 4+len(keyType)+4+len(pub))
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(keyType)))
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, keyType...)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(pub)))
	buf = append(buf, lenBuf[:]...)
	buf = append(buf, pub...)
	return keyType + " " + base64.StdEncoding.EncodeToString(buf) + " " + comment
}

type acmeRewriteTransport struct {
	caBase *url.URL
	inner  http.RoundTripper
}

func (rt *acmeRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	host := strings.ToLower(clone.URL.Hostname())
	if host == "acme-staging-v02.api.letsencrypt.org" || host == "acme-v02.api.letsencrypt.org" {
		clone.URL.Scheme = rt.caBase.Scheme
		clone.URL.Host = rt.caBase.Host
		clone.Host = rt.caBase.Host
	}
	return rt.inner.RoundTrip(clone)
}

func TestAPIFirewallDeadmanPlansAndRevisions(t *testing.T) {
	fwDrv := &fakeFirewallDriver{name: "nftables", available: true}
	hostsFile := filepath.Join(t.TempDir(), "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	srv := newFastTestServer(t, nil)
	srv.SetFirewallDriverForTest(fwDrv)
	srv.SetSyssecOptionsForTest(syssec.Options{HostsPath: hostsFile})
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")
	_, propTok := createTokenWithScope(t, h, sess, csrf, "plan-proposer", model.ScopeProposeOnly)

	// 1. Firewall GET, Preview, Add/Update/Delete Rule, Deadman Confirm, Stale Revision, Protected Port Guard, Rollback
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/firewall", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK || !strings.Contains(string(resp.Data), `"driver":"nftables"`) {
		t.Fatalf("GET /firewall failed: %d %s", rec.Code, rec.Body.String())
	}
	var fwGet struct {
		State model.FirewallState `json:"state"`
	}
	_ = json.Unmarshal(resp.Data, &fwGet)

	// Preview valid + invalid
	nextState := fwGet.State
	nextState.Enabled = true
	nextState.Rules = append(nextState.Rules, model.FirewallRule{
		ID: "r-https", Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", Comment: "HTTPS", Enabled: true,
	})
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/firewall/preview", nextState, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /firewall/preview failed: %d %s", rec.Code, rec.Body.String())
	}
	badState := nextState
	badState.DefaultInbound = "invalid-policy"
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/firewall/preview", badState, sess, csrf, "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected firewall preview status for invalid policy: %d", rec.Code)
	}

	// Apply (add rule) -> deadman active
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/firewall", map[string]any{
		"state":             nextState,
		"expected_revision": fwGet.State.Revision,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("PUT /firewall add rule failed: %d %s", rec.Code, rec.Body.String())
	}
	var applyOut struct {
		State   model.FirewallState `json:"state"`
		Deadman model.DeadmanStatus `json:"deadman"`
	}
	_ = json.Unmarshal(resp.Data, &applyOut)
	if !applyOut.Deadman.Active {
		t.Fatalf("expected active deadman after firewall apply, got %+v", applyOut.Deadman)
	}
	applies, _ := fwDrv.counts()
	if applies < 1 {
		t.Fatalf("expected fakeFirewallDriver.Apply called, got %d", applies)
	}

	// Confirm deadman
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/firewall/confirm", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"active":false`) {
		t.Fatalf("POST /firewall/confirm failed: %d %s", rec.Code, rec.Body.String())
	}

	// Stale expected_revision -> 409 rule_stale
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/firewall", map[string]any{
		"state":             applyOut.State,
		"expected_revision": 999,
	}, sess, csrf, "")
	if rec.Code != http.StatusConflict || resp.Error.Code != "rule_stale" {
		t.Fatalf("expected 409 rule_stale, got %d %s", rec.Code, rec.Body.String())
	}

	// Protected port block without override -> 403 protected_port_blocked
	denySSH := applyOut.State
	denySSH.Rules = []model.FirewallRule{
		{ID: "r-deny-ssh", Action: "deny", Direction: "in", Protocol: "tcp", Port: "22", Enabled: true},
	}
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/firewall", map[string]any{
		"state":             denySSH,
		"expected_revision": applyOut.State.Revision,
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "protected_port_blocked" {
		t.Fatalf("expected 403 protected_port_blocked, got %d %s", rec.Code, rec.Body.String())
	}

	// Update rule in-place (preserving protected SSH allow rule), then rollback via POST /firewall/rollback
	updatedState := applyOut.State
	updatedState.Rules = append([]model.FirewallRule(nil), applyOut.State.Rules...)
	for i := range updatedState.Rules {
		if updatedState.Rules[i].ID == "r-https" {
			updatedState.Rules[i].Port = "8443"
			updatedState.Rules[i].Comment = "Alt HTTPS"
		}
	}
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/firewall", map[string]any{
		"state":             updatedState,
		"expected_revision": applyOut.State.Revision,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /firewall update rule failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/firewall/rollback", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /firewall/rollback failed: %d %s", rec.Code, rec.Body.String())
	}
	_, restores := fwDrv.counts()
	if restores < 1 {
		t.Fatalf("expected fakeFirewallDriver.Restore called, got %d", restores)
	}
	// Rollback on a fresh server with no prior firewall revisions -> 400 rollback_error
	freshSrv := newFastTestServer(t, nil)
	freshH := freshSrv.Handler()
	fSess, fCSRF := setupAdmin(t, freshH, "")
	rec, _ = doJSON(t, freshH, http.MethodPost, "/api/v1/firewall/rollback", nil, fSess, fCSRF, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rollback on fresh server with no prior firewall revision, got %d", rec.Code)
	}

	// 2. Plans: ALL 6 HTTP routes (list, create, get, approve, rollback, reject) + high-risk + appliers
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/plans", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /plans failed: %d %s", rec.Code, rec.Body.String())
	}

	// Invalid plan -> 400
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans", map[string]any{"title": ""}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid plan, got %d", rec.Code)
	}

	// Create site plan via propose_only Bearer token (source="api")
	sitePayload, _ := json.Marshal(model.Site{
		Name: "planned-site", Domains: []string{"planned.example.com"}, Upstream: "http://127.0.0.1:9001", AutoHTTPS: true, Enabled: true,
	})
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans", map[string]any{
		"title":         "Add planned-site",
		"rationale":     "Provision via AI proposal",
		"resource_type": "site",
		"resource_name": "planned-site",
		"action":        "create",
		"payload":       json.RawMessage(sitePayload),
	}, nil, "", propTok)
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /plans (propose_only) failed: %d %s", rec.Code, rec.Body.String())
	}
	var sitePlan model.Plan
	_ = json.Unmarshal(resp.Data, &sitePlan)
	if sitePlan.ID == "" || sitePlan.Diff == "" || sitePlan.Source != "api" {
		t.Fatalf("unexpected site plan: %+v", sitePlan)
	}

	// GET /plans/{id} (200 + 404) & GET /plans?status=pending
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/plans/"+sitePlan.ID, nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /plans/%s failed: %d", sitePlan.ID, rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/plans/pln_missing", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown plan, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/plans?status=pending", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), sitePlan.ID) {
		t.Fatalf("GET /plans?status=pending missing plan: %d %s", rec.Code, rec.Body.String())
	}

	// Approve site plan -> applies site; re-approve -> 409 plan_not_pending; rollback -> reverts
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+sitePlan.ID+"/approve", map[string]any{}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /plans/%s/approve failed: %d %s", sitePlan.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/sites/planned-site", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("approved plan did not create site: %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+sitePlan.ID+"/approve", map[string]any{}, sess, csrf, "")
	if rec.Code != http.StatusConflict || resp.Error.Code != "plan_not_pending" {
		t.Fatalf("expected 409 plan_not_pending on re-approve, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+sitePlan.ID+"/rollback", map[string]any{}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /plans/%s/rollback failed: %d %s", sitePlan.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/pln_missing/approve", map[string]any{}, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 approving missing plan, got %d", rec.Code)
	}

	// High-risk firewall plan: without confirm_high_risk -> 403; with confirm_high_risk -> 200
	fwCur, _ := srv.firewall.GetState()
	fwPayload, _ := json.Marshal(fwCur)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans", map[string]any{
		"title":         "Firewall rule update",
		"rationale":     "Test high risk confirmation",
		"resource_type": "firewall",
		"resource_name": "default",
		"action":        "update",
		"payload":       json.RawMessage(fwPayload),
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /plans firewall failed: %d %s", rec.Code, rec.Body.String())
	}
	var fwPlan model.Plan
	_ = json.Unmarshal(resp.Data, &fwPlan)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+fwPlan.ID+"/approve", map[string]any{"confirm_high_risk": false}, sess, csrf, "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "high_risk_confirmation_required" {
		t.Fatalf("expected 403 high_risk_confirmation_required, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+fwPlan.ID+"/approve", map[string]any{"confirm_high_risk": true}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("approve high-risk plan with confirmation failed: %d %s", rec.Code, rec.Body.String())
	}
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/firewall/confirm", nil, sess, csrf, "")

	// Reject a pending plan
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans", map[string]any{
		"title":         "Rejectable site",
		"rationale":     "Will be rejected",
		"resource_type": "site",
		"resource_name": "planned-site",
		"action":        "create",
		"payload":       json.RawMessage(sitePayload),
	}, sess, csrf, "")
	var rejPlan model.Plan
	_ = json.Unmarshal(resp.Data, &rejPlan)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+rejPlan.ID+"/reject", map[string]string{"reason": "not needed"}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"status":"rejected"`) {
		t.Fatalf("POST /plans/%s/reject failed: %d %s", rejPlan.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+rejPlan.ID+"/reject", map[string]string{"reason": "again"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting already-rejected plan, got %d", rec.Code)
	}

	// Exercise plans_appliers.go Get*JSON + Apply*JSON via HTTP for existing alert_rule, schedule, and hosts entries
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/alerts/rules", map[string]any{
		"id": "ar-plan-1", "name": "Plan CPU", "type": alerts.TypeCPUHigh, "threshold": 80, "severity": "warning", "enabled": true,
	}, sess, csrf, "")
	arPayload, _ := json.Marshal(map[string]any{
		"id": "ar-plan-1", "name": "Plan CPU Tighter", "type": alerts.TypeCPUHigh, "threshold": 70, "severity": "critical", "enabled": true,
	})
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans", map[string]any{
		"title": "Tighten CPU alert", "rationale": "Earlier alert", "resource_type": "alert_rule", "resource_name": "ar-plan-1", "action": "update", "payload": json.RawMessage(arPayload),
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create alert_rule update plan failed: %d %s", rec.Code, rec.Body.String())
	}
	var arPlan model.Plan
	_ = json.Unmarshal(resp.Data, &arPlan)
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+arPlan.ID+"/approve", map[string]any{"confirm_high_risk": true}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+arPlan.ID+"/rollback", map[string]any{"confirm_high_risk": true}, sess, csrf, "")

	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/schedules", map[string]any{
		"id": "sch-plan-1", "name": "Clean Logs", "task_type": "clean_logs", "cron_expr": "0 4 * * *", "enabled": true,
	}, sess, csrf, "")
	schPayload, _ := json.Marshal(map[string]any{
		"id": "sch-plan-1", "name": "Clean Logs Daily", "task_type": "clean_logs", "cron_expr": "30 4 * * *", "enabled": true,
	})
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans", map[string]any{
		"title": "Adjust clean logs cron", "rationale": "Off-peak", "resource_type": "schedule", "resource_name": "sch-plan-1", "action": "update", "payload": json.RawMessage(schPayload),
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create schedule update plan failed: %d %s", rec.Code, rec.Body.String())
	}
	var schPlan model.Plan
	_ = json.Unmarshal(resp.Data, &schPlan)
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+schPlan.ID+"/approve", map[string]any{"confirm_high_risk": true}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+schPlan.ID+"/rollback", map[string]any{"confirm_high_risk": true}, sess, csrf, "")

	hostPayload, _ := json.Marshal(map[string]any{
		"ip": "127.0.0.1", "hostnames": []string{"localhost", "keel.local"}, "comment": "updated", "enabled": true,
	})
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/plans", map[string]any{
		"title": "Update localhost entry", "rationale": "Add alias", "resource_type": "hosts", "resource_name": "localhost", "action": "update", "payload": json.RawMessage(hostPayload),
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create hosts update plan failed: %d %s", rec.Code, rec.Body.String())
	}
	var hostPlan model.Plan
	_ = json.Unmarshal(resp.Data, &hostPlan)
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+hostPlan.ID+"/approve", map[string]any{"confirm_high_risk": true}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/plans/"+hostPlan.ID+"/rollback", map[string]any{"confirm_high_risk": true}, sess, csrf, "")

	// 3. Revisions: list, get, diff, rollback
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/revisions?limit=20", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /revisions failed: %d %s", rec.Code, rec.Body.String())
	}
	var revList []model.Revision
	_ = json.Unmarshal(resp.Data, &revList)
	if len(revList) == 0 {
		t.Fatal("expected non-empty revisions list")
	}
	revID := revList[0].ID
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/revisions/"+revID, nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), revID) {
		t.Fatalf("GET /revisions/%s failed: %d %s", revID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/revisions/rev_missing", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown revision, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/revisions/"+revID+"/diff", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /revisions/%s/diff failed: %d %s", revID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/revisions/rev_missing/diff", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 diffing unknown revision, got %d", rec.Code)
	}
	// Rollback a firewall revision to exercise firewall.ReconcileRenderedConfig
	for _, r := range revList {
		if strings.HasPrefix(r.Path, "firewall/") {
			rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/revisions/"+r.ID+"/rollback", nil, sess, csrf, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("POST /revisions/%s/rollback failed: %d %s", r.ID, rec.Code, rec.Body.String())
			}
			break
		}
	}
}

func TestAPIAuditAlertsAndWebhookDelivery(t *testing.T) {
	wh := testsim.NewWebhookServer(t)
	srv := newFastTestServer(t, nil)
	if err := srv.SetAlertsHTTPClientForTest(&http.Client{Timeout: 5 * time.Second}); err != nil {
		t.Fatalf("SetAlertsHTTPClientForTest: %v", err)
	}
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Append an audit event with spreadsheet formula prefix to verify CSV sanitization
	_ = srv.Store().AppendAudit(model.AuditEvent{
		Actor: "admin", Source: "web", Action: "test.csv", Target: "cell", Status: "ok", Summary: `=CMD("calc")`,
	})

	// 1. Audit list/paged, verify, export (jsonl, csv, invalid format)
	rec, _ := doJSON(t, h, http.MethodGet, "/api/v1/audit?limit=5&offset=0", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"meta":{"limit":5,"offset":0`) {
		t.Fatalf("GET /audit paged failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/audit?limit=2&offset=0&action=test.csv", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "test.csv") {
		t.Fatalf("GET /audit filtered failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/audit/verify?full=1", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"ok":true`) {
		t.Fatalf("GET /audit/verify?full=1 failed: %d %s", rec.Code, rec.Body.String())
	}

	reqCSV := httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=csv", nil)
	reqCSV.AddCookie(sess)
	recCSV := httptest.NewRecorder()
	h.ServeHTTP(recCSV, reqCSV)
	if recCSV.Code != http.StatusOK || !strings.Contains(recCSV.Body.String(), "'=CMD") {
		t.Fatalf("GET /audit/export?format=csv failed or missed formula escaping: %d %s", recCSV.Code, recCSV.Body.String())
	}
	reqJL := httptest.NewRequest(http.MethodGet, "/api/v1/audit/export?format=jsonl", nil)
	reqJL.AddCookie(sess)
	recJL := httptest.NewRecorder()
	h.ServeHTTP(recJL, reqJL)
	if recJL.Code != http.StatusOK || !strings.Contains(recJL.Body.String(), "test.csv") {
		t.Fatalf("GET /audit/export?format=jsonl failed: %d %s", recJL.Code, recJL.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/audit/export?format=xml", nil, sess, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid audit export format, got %d", rec.Code)
	}

	// 2. Alert Channels CRUD + HMAC-verified test delivery + secret-target-change guard
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/alerts/channels", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /alerts/channels failed: %d", rec.Code)
	}
	const whSecret = "keel-alert-hmac-secret-77"
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/alerts/channels", map[string]any{
		"name":       "Primary Webhook",
		"type":       alerts.ChannelWebhook,
		"target_url": wh.URL() + "/hook",
		"secret":     whSecret,
		"enabled":    true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK || strings.Contains(rec.Body.String(), whSecret) {
		t.Fatalf("POST /alerts/channels failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}
	var ch alerts.Channel
	_ = json.Unmarshal(resp.Data, &ch)

	// Guard against changing target_url while reusing stored secret
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/alerts/channels", map[string]any{
		"id":         ch.ID,
		"name":       "Primary Webhook",
		"type":       alerts.ChannelWebhook,
		"target_url": wh.URL() + "/evil-hook",
		"secret":     "********",
		"enabled":    true,
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest || resp.Error.Code != "secret_target_changed" {
		t.Fatalf("expected 400 secret_target_changed on channel URL swap, got %d %s", rec.Code, rec.Body.String())
	}

	// Test delivery against testsim.WebhookServer + verify HMAC-SHA256 signature!
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/alerts/channels/"+ch.ID+"/test", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK || !strings.Contains(string(resp.Data), `"ok":true`) {
		t.Fatalf("POST /alerts/channels/%s/test failed: %d %s", ch.ID, rec.Code, rec.Body.String())
	}
	deliveries := wh.Deliveries()
	if len(deliveries) != 1 || !testsim.VerifyKeelHMAC(deliveries[0], whSecret) {
		t.Fatalf("expected 1 HMAC-verified webhook delivery, got %d deliveries", len(deliveries))
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/alerts/channels/ach_missing/test", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 testing nonexistent channel, got %d", rec.Code)
	}

	// 3. Alert Rules CRUD + Evaluation + History + State ETag
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/alerts/rules", map[string]any{
		"name":             "High CPU Rule",
		"type":             alerts.TypeCPUHigh,
		"threshold":        75,
		"for_seconds":      0,
		"cooldown_minutes": 5,
		"severity":         "critical",
		"channel_ids":      []string{ch.ID},
		"enabled":          true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /alerts/rules failed: %d %s", rec.Code, rec.Body.String())
	}
	var rule alerts.Rule
	_ = json.Unmarshal(resp.Data, &rule)

	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/alerts/rules/"+rule.ID, map[string]any{
		"name":             "High CPU Rule Updated",
		"type":             alerts.TypeCPUHigh,
		"threshold":        80,
		"for_seconds":      0,
		"cooldown_minutes": 5,
		"severity":         "critical",
		"channel_ids":      []string{ch.ID},
		"enabled":          true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /alerts/rules/%s failed: %d %s", rule.ID, rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/alerts/rules", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "High CPU Rule Updated") {
		t.Fatalf("GET /alerts/rules failed: %d %s", rec.Code, rec.Body.String())
	}

	// Trigger evaluation so alert history + state are populated
	_, _ = srv.alerts.Evaluate(context.Background(), alerts.Snapshot{CPU: 95})
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/alerts/history?limit=10", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), rule.ID) {
		t.Fatalf("GET /alerts/history missing fired event: %d %s", rec.Code, rec.Body.String())
	}
	reqSt1 := httptest.NewRequest(http.MethodGet, "/api/v1/alerts/state", nil)
	reqSt1.AddCookie(sess)
	recSt1 := httptest.NewRecorder()
	h.ServeHTTP(recSt1, reqSt1)
	if recSt1.Code != http.StatusOK || recSt1.Header().Get("ETag") == "" {
		t.Fatalf("GET /alerts/state failed: %d", recSt1.Code)
	}
	reqSt2 := httptest.NewRequest(http.MethodGet, "/api/v1/alerts/state", nil)
	reqSt2.AddCookie(sess)
	reqSt2.Header.Set("If-None-Match", recSt1.Header().Get("ETag"))
	recSt2 := httptest.NewRecorder()
	h.ServeHTTP(recSt2, reqSt2)
	if recSt2.Code != http.StatusNotModified {
		t.Fatalf("expected 304 on /alerts/state with matching ETag, got %d", recSt2.Code)
	}

	// Delete rule & channel (200 + 404)
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/alerts/rules/"+rule.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /alerts/rules/%s failed: %d", rule.ID, rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/alerts/rules/"+rule.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing alert rule, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/alerts/channels/"+ch.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /alerts/channels/%s failed: %d", ch.ID, rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/alerts/channels/"+ch.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing alert channel, got %d", rec.Code)
	}

	// 4. Invalid alert rule/channel + Uptime Probe 400/404 error paths
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/alerts/rules", map[string]any{"name": "", "type": "bogus"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid alert rule, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/probes", map[string]any{"name": "", "type": "bogus"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid probe target, got %d", rec.Code)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/api/v1/probes/prb_missing"},
		{http.MethodDelete, "/api/v1/probes/prb_missing"},
		{http.MethodPost, "/api/v1/probes/prb_missing/run"},
		{http.MethodGet, "/api/v1/probes/prb_missing/history"},
	} {
		r, _ := doJSON(t, h, tc.method, tc.path, map[string]any{}, sess, csrf, "")
		if r.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on %s %s, got %d %s", tc.method, tc.path, r.Code, r.Body.String())
		}
	}
}

func TestAPIBackupsS3AndSchedules(t *testing.T) {
	s3srv := testsim.NewS3Server(t)
	s3srv.EnsureBucket("keel-bkp")
	s3srv.SetStrictSigV4("AKIAKEEL123", "SecretS3Key!456", "us-east-1")

	srv := newFastTestServer(t, nil)
	srv.SetS3HTTPClientForTest(&http.Client{Timeout: 10 * time.Second})
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Seed a site so backup archives contain real config files
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "bkp-site", "domains": []string{"bkp.example.com"}, "upstream": "http://127.0.0.1:8080", "enabled": true,
	}, sess, csrf, "")

	// 1. Policies GET/PUT
	rec, _ := doJSON(t, h, http.MethodGet, "/api/v1/backups/policies", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /backups/policies failed: %d", rec.Code)
	}
	rec, resp := doJSON(t, h, http.MethodPut, "/api/v1/backups/policies", []map[string]any{
		{
			"id":              "pol-daily",
			"name":            "Daily Config",
			"target":          "local",
			"schedule_cron":   "0 2 * * *",
			"include_paths":   []string{"sites", "stacks", "firewall"},
			"retention_count": 7,
			"encrypt":         true,
			"enabled":         true,
		},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("PUT /backups/policies failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Run encrypted + unencrypted backups, list, download, verify, restore-preview, restore
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/run", map[string]string{
		"passphrase": "backup-enc-pass-2026",
		"policy_id":  "pol-daily",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /backups/run (encrypted) failed: %d %s", rec.Code, rec.Body.String())
	}
	var encArch model.BackupArchive
	_ = json.Unmarshal(resp.Data, &encArch)

	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/run", map[string]string{}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /backups/run (plain) failed: %d %s", rec.Code, rec.Body.String())
	}
	var plainArch model.BackupArchive
	_ = json.Unmarshal(resp.Data, &plainArch)

	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/backups/archives", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), encArch.ID) {
		t.Fatalf("GET /backups/archives failed: %d %s", rec.Code, rec.Body.String())
	}

	// Download archive
	dlReq := httptest.NewRequest(http.MethodGet, "/api/v1/backups/archives/"+encArch.ID+"/download", nil)
	dlReq.AddCookie(sess)
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || dlRec.Body.Len() == 0 {
		t.Fatalf("GET /backups/archives/%s/download failed: %d len=%d", encArch.ID, dlRec.Code, dlRec.Body.Len())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/backups/archives/bkp_missing/download", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 downloading missing archive, got %d", rec.Code)
	}

	// Verify archive (good & wrong passphrase)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/archives/"+encArch.ID+"/verify", map[string]string{
		"passphrase": "backup-enc-pass-2026",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"valid":true`) {
		t.Fatalf("POST /backups/archives/%s/verify failed: %d %s", encArch.ID, rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/archives/"+encArch.ID+"/verify", map[string]string{
		"passphrase": "wrong-passphrase",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"valid":false`) {
		t.Fatalf("expected valid=false with wrong passphrase, got %d %s", rec.Code, rec.Body.String())
	}

	// Restore preview & restore
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/archives/"+encArch.ID+"/restore-preview", map[string]string{
		"passphrase": "backup-enc-pass-2026",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /backups/archives/%s/restore-preview failed: %d %s", encArch.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/archives/"+encArch.ID+"/restore-preview", map[string]string{
		"passphrase": "wrong-passphrase",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on restore-preview with bad passphrase, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/archives/"+encArch.ID+"/restore", map[string]string{
		"passphrase": "backup-enc-pass-2026",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"restored_files"`) {
		t.Fatalf("POST /backups/archives/%s/restore failed: %d %s", encArch.ID, rec.Code, rec.Body.String())
	}

	// 3. S3 unconfigured error paths (400 via writeS3Err), then full lifecycle against testsim.NewS3Server(t) with strict SigV4
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/backups/s3", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"has_secret":false`) {
		t.Fatalf("GET /backups/s3 initial failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "/api/v1/backups/s3/test", nil},
		{http.MethodGet, "/api/v1/backups/s3/objects", nil},
		{http.MethodPost, "/api/v1/backups/s3/prune", map[string]int{"keep": 2}},
		{http.MethodDelete, "/api/v1/backups/s3/objects", map[string]string{"key": "prod/a.tar.gz"}},
		{http.MethodPost, "/api/v1/backups/s3/restore", map[string]any{"key": "prod/a.tar.gz", "dry_run": true}},
	} {
		r, _ := doJSON(t, h, tc.method, tc.path, tc.body, sess, csrf, "")
		if r.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on unconfigured S3 %s %s, got %d %s", tc.method, tc.path, r.Code, r.Body.String())
		}
	}
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/backups/s3", map[string]any{
		"endpoint":        s3srv.URL(),
		"region":          "us-east-1",
		"bucket":          "keel-bkp",
		"access_key_id":   "AKIAKEEL123",
		"secret_key_name": "s3_secret_key",
		"enabled":         true,
		// missing allow_insecure_http for http:// -> 400
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for http:// S3 endpoint without allow_insecure_http, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/backups/s3", map[string]any{
		"endpoint":            s3srv.URL(),
		"region":              "us-east-1",
		"bucket":              "keel-bkp",
		"prefix":              "prod",
		"access_key_id":       "AKIAKEEL123",
		"secret_key_name":     "s3_secret_key",
		"secret_key":          "SecretS3Key!456",
		"use_path_style":      true,
		"allow_insecure_http": true,
		"enabled":             true,
		"retention_count":     5,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"has_secret":true`) {
		t.Fatalf("PUT /backups/s3 failed: %d %s", rec.Code, rec.Body.String())
	}

	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/test", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /backups/s3/test failed: %d %s", rec.Code, rec.Body.String())
	}

	// Upload plain archive to S3 + invalid/missing name checks
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/upload", map[string]string{"name": "../bad.tar.gz"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on traversal archive upload name, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/upload", map[string]string{"name": "missing.tar.gz"}, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 uploading missing archive, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/upload", map[string]string{"name": plainArch.Filename}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /backups/s3/upload failed: %d %s", rec.Code, rec.Body.String())
	}
	var uploadedObj struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(resp.Data, &uploadedObj)
	if uploadedObj.Key == "" {
		t.Fatalf("expected non-empty S3 key, got %s", rec.Body.String())
	}

	// List, Download, Restore (dry_run + confirm), Prune, Delete on S3
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/backups/s3/objects", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), uploadedObj.Key) {
		t.Fatalf("GET /backups/s3/objects missing uploaded key: %d %s", rec.Code, rec.Body.String())
	}

	s3DL := httptest.NewRequest(http.MethodGet, "/api/v1/backups/s3/objects/download?key="+url.QueryEscape(uploadedObj.Key), nil)
	s3DL.AddCookie(sess)
	s3DLRec := httptest.NewRecorder()
	h.ServeHTTP(s3DLRec, s3DL)
	if s3DLRec.Code != http.StatusOK || s3DLRec.Body.Len() == 0 {
		t.Fatalf("GET /backups/s3/objects/download failed: %d len=%d", s3DLRec.Code, s3DLRec.Body.Len())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/backups/s3/objects/download", nil, sess, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when S3 download key missing, got %d", rec.Code)
	}

	// Restore validation (no confirm), dry_run, and confirmed restore
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/restore", map[string]any{
		"key": uploadedObj.Key, "dry_run": false, "confirm": false,
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for S3 restore without confirm, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/restore", map[string]any{
		"key": uploadedObj.Key, "dry_run": true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /backups/s3/restore dry_run failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/restore", map[string]any{
		"key": uploadedObj.Key, "dry_run": false, "confirm": true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /backups/s3/restore confirm failed: %d %s", rec.Code, rec.Body.String())
	}

	// Prune & Delete S3 object
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/prune", map[string]int{"keep": -1}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for negative S3 prune keep, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/prune", map[string]int{"keep": 5}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /backups/s3/prune failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/backups/s3/objects", map[string]string{"key": ""}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting empty S3 key, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/backups/s3/objects", map[string]string{"key": uploadedObj.Key}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /backups/s3/objects failed: %d %s", rec.Code, rec.Body.String())
	}

	// Delete local archive
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/backups/archives/"+encArch.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /backups/archives/%s failed: %d %s", encArch.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/backups/archives/"+encArch.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-deleted archive, got %d", rec.Code)
	}

	// 4. Schedules CRUD + Preview + Run + Runs
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/schedules/preview?expr=0+3+*+*+*", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"valid":true`) {
		t.Fatalf("GET /schedules/preview valid failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/schedules/preview?expr=bad+cron", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"valid":false`) {
		t.Fatalf("GET /schedules/preview invalid failed: %d %s", rec.Code, rec.Body.String())
	}

	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/schedules", map[string]any{
		"name":        "Nightly Backup",
		"task_type":   "backup_site_config",
		"task_params": map[string]string{"site": "bkp-site"},
		"cron_expr":   "0 3 * * *",
		"enabled":     true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /schedules failed: %d %s", rec.Code, rec.Body.String())
	}
	var schedOut struct {
		Schedule model.ScheduleTask `json:"schedule"`
	}
	_ = json.Unmarshal(resp.Data, &schedOut)

	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/schedules/"+schedOut.Schedule.ID, map[string]any{
		"name":        "Nightly Backup Updated",
		"task_type":   "backup_site_config",
		"task_params": map[string]string{"site": "bkp-site"},
		"cron_expr":   "30 3 * * *",
		"enabled":     true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /schedules/%s failed: %d %s", schedOut.Schedule.ID, rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/schedules", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "Nightly Backup Updated") {
		t.Fatalf("GET /schedules failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/schedules/"+schedOut.Schedule.ID+"/run", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /schedules/%s/run failed: %d %s", schedOut.Schedule.ID, rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/schedules/"+schedOut.Schedule.ID+"/runs?limit=10", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /schedules/%s/runs failed: %d %s", schedOut.Schedule.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/schedules/"+schedOut.Schedule.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /schedules/%s failed: %d", schedOut.Schedule.ID, rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/schedules/"+schedOut.Schedule.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing schedule, got %d", rec.Code)
	}
	// Run invalid/missing schedule -> 400; run renew_ssl & backup_db schedules -> exercises wireBackupHooks!
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/schedules/sch_missing/run", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 running missing schedule, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/schedules", map[string]any{
		"name": "Auto Renew SSL", "task_type": "renew_ssl", "task_params": map[string]string{"within_days": "30"}, "cron_expr": "0 5 * * *", "enabled": true,
	}, sess, csrf, "")
	if rec.Code == http.StatusOK {
		var sslSch struct {
			Schedule model.ScheduleTask `json:"schedule"`
		}
		_ = json.Unmarshal(resp.Data, &sslSch)
		rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/schedules/"+sslSch.Schedule.ID+"/run", nil, sess, csrf, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("run renew_ssl schedule failed: %d %s", rec.Code, rec.Body.String())
		}
	}
	if _, err := exec.LookPath("sqlite3"); err == nil {
		dbFile := filepath.Join(t.TempDir(), "sched_bkp.db")
		_ = exec.Command("sqlite3", dbFile, "CREATE TABLE t(x INT); INSERT INTO t VALUES(1);").Run()
		_, cResp := doJSON(t, h, http.MethodPost, "/api/v1/databases/connections", map[string]any{
			"name": "sched-sqlite", "engine": "sqlite", "file_path": dbFile,
		}, sess, csrf, "")
		var c dbmgr.Connection
		_ = json.Unmarshal(cResp.Data, &c)
		if c.ID != "" {
			rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/schedules", map[string]any{
				"name": "Dump SQLite", "task_type": "backup_db", "task_params": map[string]string{"conn_id": c.ID, "db": "main"}, "cron_expr": "0 6 * * *", "enabled": true,
			}, sess, csrf, "")
			if rec.Code == http.StatusOK {
				var dbSch struct {
					Schedule model.ScheduleTask `json:"schedule"`
				}
				_ = json.Unmarshal(resp.Data, &dbSch)
				rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/schedules/"+dbSch.Schedule.ID+"/run", nil, sess, csrf, "")
				if rec.Code != http.StatusOK {
					t.Fatalf("run backup_db schedule failed: %d %s", rec.Code, rec.Body.String())
				}
			}
		}
	}
	// Trigger S3 fault -> 502 s3_error via writeS3Err
	s3srv.SetFault(func(r *http.Request) (int, string, string) {
		return http.StatusInternalServerError, "InternalError", "injected s3 fault"
	})
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/test", nil, sess, csrf, "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on faulted S3 test, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/backups/s3/objects", nil, sess, "", "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 on faulted S3 list, got %d", rec.Code)
	}
}

func TestAPIDatabasesSQLiteAndShims(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 binary not available on PATH")
	}
	testsim.ActivateShims(t)

	srv := newFastTestServer(t, nil)
	if err := srv.SetDBMgrOptionsForTest(dbmgr.Options{}); err != nil {
		t.Fatalf("SetDBMgrOptionsForTest: %v", err)
	}
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")
	_, opTok := createTokenWithScope(t, h, sess, csrf, "db-op", model.ScopeOperator)

	// 1. Seed real SQLite database via local sqlite3 CLI
	dbPath := filepath.Join(t.TempDir(), "keel_test.sqlite3")
	initSQL := "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL); INSERT INTO users (name) VALUES ('alice'), ('bob');"
	if out, err := exec.Command("sqlite3", dbPath, initSQL).CombinedOutput(); err != nil {
		t.Fatalf("init sqlite3 db: %v (%s)", err, string(out))
	}

	// Drivers check
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/databases/drivers", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"sqlite3":true`) {
		t.Fatalf("GET /databases/drivers failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. SQLite connection CRUD, Ping, DBs, Tables, Query (read-only OK, write blocked, write allowed with session), Dump (.sql.gz verified!)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections", map[string]any{
		"name":      "real-sqlite",
		"engine":    "sqlite",
		"file_path": dbPath,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /databases/connections sqlite failed: %d %s", rec.Code, rec.Body.String())
	}
	var sqlConn dbmgr.Connection
	_ = json.Unmarshal(resp.Data, &sqlConn)

	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/databases/connections/"+sqlConn.ID, map[string]any{
		"name":      "real-sqlite-updated",
		"engine":    "sqlite",
		"file_path": dbPath,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /databases/connections sqlite failed: %d %s", rec.Code, rec.Body.String())
	}

	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+sqlConn.ID+"/ping", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"ok":true`) {
		t.Fatalf("POST sqlite ping failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/databases/connections/"+sqlConn.ID+"/dbs", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "keel_test.sqlite3") {
		t.Fatalf("GET sqlite dbs failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/databases/connections/"+sqlConn.ID+"/dbs/main/tables", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "users") {
		t.Fatalf("GET sqlite tables failed: %d %s", rec.Code, rec.Body.String())
	}

	// Read-only SELECT succeeds
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+sqlConn.ID+"/query", map[string]any{
		"db": "main", "query": "SELECT id, name FROM users ORDER BY id;", "allow_write": false, "max_rows": 50,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "alice") || !strings.Contains(string(resp.Data), "bob") {
		t.Fatalf("sqlite SELECT failed: %d %s", rec.Code, rec.Body.String())
	}
	// Write query blocked in read-only mode
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+sqlConn.ID+"/query", map[string]any{
		"db": "main", "query": "INSERT INTO users (name) VALUES ('eve');", "allow_write": false,
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "query_blocked" {
		t.Fatalf("expected 403 query_blocked for INSERT with allow_write=false, got %d %s", rec.Code, rec.Body.String())
	}
	// Write query with API token -> 403 session_required
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+sqlConn.ID+"/query", map[string]any{
		"db": "main", "query": "INSERT INTO users (name) VALUES ('eve');", "allow_write": true,
	}, nil, "", opTok)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required for allow_write via API token, got %d %s", rec.Code, rec.Body.String())
	}
	// Write query with browser session succeeds
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+sqlConn.ID+"/query", map[string]any{
		"db": "main", "query": "INSERT INTO users (name) VALUES ('charlie');", "allow_write": true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("sqlite INSERT with session allow_write=true failed: %d %s", rec.Code, rec.Body.String())
	}

	// Dump SQLite database & verify non-truncated .sql.gz content!
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+sqlConn.ID+"/dbs/main/dump", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST sqlite dump failed: %d %s", rec.Code, rec.Body.String())
	}
	var dumpRes dbmgr.DumpResult
	_ = json.Unmarshal(resp.Data, &dumpRes)
	if dumpRes.Path == "" || dumpRes.SizeBytes == 0 || !strings.HasSuffix(dumpRes.Path, ".sql.gz") {
		t.Fatalf("unexpected dump result: %+v", dumpRes)
	}
	dumpAbs := dumpRes.Path
	if !filepath.IsAbs(dumpAbs) {
		dumpAbs = filepath.Join(srv.Store().DataDir(), dumpRes.Path)
	}
	gzFile, err := os.Open(dumpAbs)
	if err != nil {
		t.Fatalf("open dump file %s: %v", dumpAbs, err)
	}
	defer gzFile.Close()
	gr, err := gzip.NewReader(gzFile)
	if err != nil {
		t.Fatalf("gzip.NewReader(%s): %v", dumpAbs, err)
	}
	sqlBytes, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("read gzip dump: %v", err)
	}
	sqlDump := string(sqlBytes)
	if !strings.Contains(sqlDump, "CREATE TABLE users") || !strings.Contains(sqlDump, "charlie") || !strings.Contains(sqlDump, "COMMIT;") {
		t.Fatalf("sqlite .sql.gz dump looks truncated or missing rows: %s", sqlDump)
	}

	// 3. MySQL connection backed by testsim shims: ping, dbs, create db, tables, create user, drop db (confirm guard + drop)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections", map[string]any{
		"name": "sim-mysql", "engine": "mysql", "host": "127.0.0.1", "port": 3306, "username": "root", "password": "sim-mysql-password",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST mysql connection failed: %d %s", rec.Code, rec.Body.String())
	}
	var myConn dbmgr.Connection
	_ = json.Unmarshal(resp.Data, &myConn)

	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+myConn.ID+"/ping", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("mysql ping failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+myConn.ID+"/dbs", map[string]string{
		"name": "sim_app_db", "charset": "utf8mb4",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("mysql create database failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/databases/connections/"+myConn.ID+"/dbs", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "sim_app_db") {
		t.Fatalf("mysql list dbs missing sim_app_db: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/databases/connections/"+myConn.ID+"/dbs/sim_app_db/tables", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("mysql list tables failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/"+myConn.ID+"/users", map[string]string{
		"username": "app_svc", "password": "StrongDbUser!2026", "db": "sim_app_db",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("mysql create user failed: %d %s", rec.Code, rec.Body.String())
	}
	// Drop without confirm -> 400 confirm_required; drop with confirm -> 200
	rec, resp = doJSON(t, h, http.MethodDelete, "/api/v1/databases/connections/"+myConn.ID+"/dbs/sim_app_db", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest || resp.Error.Code != "confirm_required" {
		t.Fatalf("expected 400 confirm_required on drop db without confirm, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/databases/connections/"+myConn.ID+"/dbs/sim_app_db", map[string]bool{"confirm": true}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("mysql drop db with confirm failed: %d %s", rec.Code, rec.Body.String())
	}
	// Not found connection error path
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/databases/connections/dbc_missing/ping", nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 pinging unknown connection, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/databases/connections/"+myConn.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE mysql connection failed: %d", rec.Code)
	}
}

func TestAPIACMEAllRoutesAndCerts(t *testing.T) {
	ca := testsim.NewACMEServer(t)
	caURL, err := url.Parse(ca.URL())
	if err != nil {
		t.Fatalf("parse CA URL: %v", err)
	}

	srv := newFastTestServer(t, nil)
	liveSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(liveSrv.Close)
	ca.SetHTTP01CallbackBase(liveSrv.URL, liveSrv.Client())

	acmeClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &acmeRewriteTransport{
			caBase: caURL,
			inner:  http.DefaultTransport,
		},
	}
	if err := srv.SetACMEOptionsForTest(acme.Options{
		HTTPClient:        acmeClient,
		CloudflareAPIBase: ca.CloudflareAPIBase(),
		AliDNSAPIBase:     ca.AliDNSAPIBase(),
		DNSPodAPIBase:     ca.DNSPodAPIBase(),
		AllowInsecureHTTP: true,
		PollInterval:      5 * time.Millisecond,
		PollAttempts:      10,
	}); err != nil {
		t.Fatalf("SetACMEOptionsForTest: %v", err)
	}

	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// 1. Info & DNS credentials (Cloudflare + AliDNS)
	rec, _ := doJSON(t, h, http.MethodGet, "/api/v1/acme/info", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /acme/info failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/acme/cloudflare-token", map[string]string{"token": "cf-sim-token-999"}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /acme/cloudflare-token failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Create HTTP-01 order -> List -> Get -> Public HTTP-01 endpoint -> Verify (issues real ECDSA cert & saves to store!)
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/acme/orders", map[string]any{
		"domains":        []string{"app.example.com"},
		"email":          "ops@example.com",
		"challenge_type": "http-01",
		"staging":        true,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /acme/orders http-01 failed: %d %s", rec.Code, rec.Body.String())
	}
	var httpOrd acme.Order
	_ = json.Unmarshal(resp.Data, &httpOrd)
	if httpOrd.ID == "" || len(httpOrd.Challenges) == 0 {
		t.Fatalf("expected ACME order with HTTP-01 challenge, got %+v", httpOrd)
	}

	// Direct check on public RFC 8555 HTTP-01 endpoint
	tok := httpOrd.Challenges[0].Token
	reqChall := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/"+tok, nil)
	recChall := httptest.NewRecorder()
	h.ServeHTTP(recChall, reqChall)
	if recChall.Code != http.StatusOK || strings.TrimSpace(recChall.Body.String()) != httpOrd.Challenges[0].KeyAuth {
		t.Fatalf("GET /.well-known/acme-challenge/%s failed: %d body=%q", tok, recChall.Code, recChall.Body.String())
	}

	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/acme/orders", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), httpOrd.ID) {
		t.Fatalf("GET /acme/orders missing created order: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/acme/orders/"+httpOrd.ID, nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /acme/orders/%s failed: %d", httpOrd.ID, rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/acme/orders/ord_missing", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown ACME order, got %d", rec.Code)
	}

	// Verify HTTP-01 order (CA performs live callback to liveSrv /.well-known/acme-challenge/...)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/acme/orders/"+httpOrd.ID+"/verify", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"status":"valid"`) {
		t.Fatalf("POST /acme/orders/%s/verify failed: %d %s", httpOrd.ID, rec.Code, rec.Body.String())
	}
	if len(ca.HTTP01VerifiedTokens()) == 0 {
		t.Fatal("expected testsim.ACMEServer to verify HTTP-01 callback token against Keel")
	}

	// 3. Create & verify DNS-01 Cloudflare order with short NotAfter so renew-due renews it!
	ca.SetCertNotAfter(time.Now().UTC().Add(5 * 24 * time.Hour))
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/acme/orders", map[string]any{
		"domains":        []string{"*.example.com"},
		"email":          "ops@example.com",
		"challenge_type": "dns-01",
		"dns_provider":   "cloudflare",
		"staging":        true,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /acme/orders dns-01 cloudflare failed: %d %s", rec.Code, rec.Body.String())
	}
	var dnsOrd acme.Order
	_ = json.Unmarshal(resp.Data, &dnsOrd)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/acme/orders/"+dnsOrd.ID+"/verify", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"status":"valid"`) {
		t.Fatalf("POST /acme/orders/%s/verify dns-01 failed: %d %s", dnsOrd.ID, rec.Code, rec.Body.String())
	}

	// Renew-due & Renewal Logs
	ca.SetCertNotAfter(time.Now().UTC().Add(90 * 24 * time.Hour))
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/acme/renew-due", map[string]int{"within_days": 30}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"renewed":true`) {
		t.Fatalf("POST /acme/renew-due failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/acme/logs?limit=20", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), httpOrd.ID) {
		t.Fatalf("GET /acme/logs failed: %d %s", rec.Code, rec.Body.String())
	}

	// Invalid domain -> 400; Delete order -> 200 then 404; Clear CF token -> 200
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/acme/orders", map[string]any{
		"domains": []string{"not a valid domain!"}, "challenge_type": "http-01", "staging": true,
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid ACME domain, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/acme/orders/"+httpOrd.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /acme/orders/%s failed: %d %s", httpOrd.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/acme/orders/"+httpOrd.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-deleted ACME order, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/acme/cloudflare-token", map[string]string{"token": ""}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"has_cloudflare_token":false`) {
		t.Fatalf("clear cloudflare token failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Certs: List (includes ACME cert!), Import (valid + overwrite + invalid PEM), Inspect (local TLS server + invalid host), Delete
	certPEM, keyPEM, _, err := tlsinfo.GenerateSelfSigned([]string{"custom.example.com"}, 180)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/certs/import", map[string]string{
		"name": "custom-api", "cert_pem": certPEM, "key_pem": keyPEM,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !strings.Contains(string(resp.Data), "crt_custom-api") {
		t.Fatalf("POST /certs/import failed: %d %s", rec.Code, rec.Body.String())
	}
	// Overwrite existing imported cert + invalid PEM (422) + invalid name (400)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/certs/import", map[string]string{
		"name": "custom-api", "cert_pem": certPEM, "key_pem": keyPEM,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /certs/import overwrite failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/certs/import", map[string]string{
		"name": "bad-pem", "cert_pem": "not-pem", "key_pem": "not-key",
	}, sess, csrf, "")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for invalid PEM pair, got %d", rec.Code)
	}

	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/certs", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "crt_custom-api") || !strings.Contains(string(resp.Data), `"source":"acme"`) {
		t.Fatalf("GET /certs missing imported/acme certs: %d %s", rec.Code, rec.Body.String())
	}

	// Inspect local httptest TLS server
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsHost, tlsPortStr, _ := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	tlsPort, _ := strconv.Atoi(tlsPortStr)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/certs/inspect", map[string]any{
		"host": tlsHost, "port": tlsPort,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /certs/inspect local TLS failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/certs/inspect", map[string]any{"host": "bad host name"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 inspecting invalid host, got %d", rec.Code)
	}

	// Delete certs (forbidden local_, missing 404, managed 200)
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/certs/local_abc", nil, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting local discovered cert, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/certs/crt_custom-api", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /certs/crt_custom-api failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/certs/crt_custom-api", nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-deleted cert, got %d", rec.Code)
	}
}

func TestAPISysSecSSHKeysHostsAndFail2ban(t *testing.T) {
	testsim.ActivateShims(t)
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	sshCfgPath := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(sshCfgPath, []byte("Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n"), 0o600); err != nil {
		t.Fatalf("write temp sshd_config: %v", err)
	}
	hostsPath := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatalf("write temp hosts: %v", err)
	}

	srv := newFastTestServer(t, nil)
	srv.SetSyssecOptionsForTest(syssec.Options{
		SSHConfigPath: sshCfgPath,
		HostsPath:     hostsPath,
	})
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// 1. SSH get / preview / save
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/security/ssh", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"available":true`) {
		t.Fatalf("GET /security/ssh failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/security/ssh/preview", map[string]any{
		"port":                    2222,
		"permit_root_login":       "no",
		"password_authentication": "no",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "2222") {
		t.Fatalf("POST /security/ssh/preview failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/security/ssh", map[string]any{
		"settings": map[string]any{
			"port":                    2222,
			"permit_root_login":       "no",
			"password_authentication": "no",
		},
		"dry_run": false,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"applied":true`) {
		t.Fatalf("PUT /security/ssh save failed: %d %s", rec.Code, rec.Body.String())
	}
	updatedSSH, _ := os.ReadFile(sshCfgPath)
	if !strings.Contains(string(updatedSSH), "Port 2222") {
		t.Fatalf("expected temp sshd_config to contain Port 2222, got:\n%s", string(updatedSSH))
	}

	// 2. SSH authorized_keys add, duplicate conflict (409), list, remove (200 + 404)
	pubKey := generateTestEd25519SSHPubKey(t, "ops@keel-test")
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/security/ssh/keys", map[string]string{"key": pubKey}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /security/ssh/keys failed: %d %s", rec.Code, rec.Body.String())
	}
	var addedKey syssec.SSHKey
	_ = json.Unmarshal(resp.Data, &addedKey)
	if addedKey.ID == "" {
		t.Fatalf("expected non-empty SSH key ID, got %s", rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/security/ssh/keys", map[string]string{"key": pubKey}, sess, csrf, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 adding duplicate SSH key, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/security/ssh/keys", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), addedKey.ID) {
		t.Fatalf("GET /security/ssh/keys missing added key: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/security/ssh/keys/"+addedKey.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /security/ssh/keys/%s failed: %d %s", addedKey.ID, rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/security/ssh/keys/"+addedKey.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting already-removed SSH key, got %d", rec.Code)
	}

	// 3. Hosts get / preview / save
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/toolbox/hosts", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "localhost") {
		t.Fatalf("GET /toolbox/hosts failed: %d %s", rec.Code, rec.Body.String())
	}
	newHosts := []map[string]any{
		{"ip": "127.0.0.1", "hostnames": []string{"localhost"}, "enabled": true},
		{"ip": "10.0.0.5", "hostnames": []string{"db.internal"}, "comment": "primary db", "enabled": true},
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/toolbox/hosts/preview", map[string]any{"entries": newHosts}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /toolbox/hosts/preview failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/toolbox/hosts", map[string]any{
		"entries": newHosts, "dry_run": false,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"applied":true`) {
		t.Fatalf("PUT /toolbox/hosts failed: %d %s", rec.Code, rec.Body.String())
	}
	savedHosts, _ := os.ReadFile(hostsPath)
	if !strings.Contains(string(savedHosts), "db.internal") {
		t.Fatalf("expected temp hosts file to contain db.internal, got:\n%s", string(savedHosts))
	}

	// 4. Fail2ban status / ban / unban & Active sessions (via testsim shims)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/security/fail2ban", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"available":true`) {
		t.Fatalf("GET /security/fail2ban failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/security/fail2ban/ban", map[string]string{
		"jail": "sshd", "ip": "203.0.113.77",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"banned":true`) {
		t.Fatalf("POST /security/fail2ban/ban failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/security/fail2ban/unban", map[string]string{
		"jail": "sshd", "ip": "203.0.113.77",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"unbanned":true`) {
		t.Fatalf("POST /security/fail2ban/unban failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/security/sessions", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /security/sessions failed: %d %s", rec.Code, rec.Body.String())
	}
}
