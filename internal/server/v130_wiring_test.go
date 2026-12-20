package server

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/syssec"
)

func createOperatorToken(t *testing.T, h http.Handler, sess *http.Cookie, csrf string) string {
	t.Helper()
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name": "op-v130", "scope": "operator",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("create operator token failed: %d %s", rec.Code, rec.Body.String())
	}
	var tokOut struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(resp.Data, &tokOut); err != nil || tokOut.Secret == "" {
		t.Fatalf("unmarshal operator token: %v %s", err, rec.Body.String())
	}
	return tokOut.Secret
}

func TestV130AuditVerifyEndpoint(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, _ := setupAdmin(t, h, "")

	// Clean chain verifies ok=true.
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/audit/verify", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/audit/verify failed: %d %s", rec.Code, rec.Body.String())
	}
	var rep store.AuditChainReport
	if err := json.Unmarshal(resp.Data, &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if !rep.OK || rep.TotalEvents == 0 || rep.ChainedEvents != rep.TotalEvents || rep.HeadHash == "" {
		t.Fatalf("expected clean chained audit report, got %+v", rep)
	}

	// Tamper with audit/events.jsonl and verify failure is reported.
	auditPath := filepath.Join(srv.Store().DataDir(), "audit", "events.jsonl")
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	tampered := strings.Replace(string(raw), "initialized administrator account", "TAMPERED administrator account", 1)
	if tampered == string(raw) {
		t.Fatal("expected to tamper with audit line")
	}
	if err := os.WriteFile(auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered audit: %v", err)
	}

	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/audit/verify", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/audit/verify tampered failed: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(resp.Data, &rep); err != nil {
		t.Fatalf("unmarshal tampered report: %v", err)
	}
	if rep.OK || rep.FirstBrokenLine < 1 || rep.Reason == "" {
		t.Fatalf("expected tampered chain failure, got %+v", rep)
	}
}

func TestV130ProbesRoutesAndCloseUnderRace(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")
	opTok := createOperatorToken(t, h, sess, csrf)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	// Empty list initially.
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/probes", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/probes failed: %d %s", rec.Code, rec.Body.String())
	}
	var listOut struct {
		Targets []probes.TargetStatus `json:"targets"`
	}
	if err := json.Unmarshal(resp.Data, &listOut); err != nil {
		t.Fatalf("unmarshal probes list: %v", err)
	}
	if len(listOut.Targets) != 0 {
		t.Fatalf("expected empty probes list, got %+v", listOut.Targets)
	}

	// POST /api/v1/probes is session-only.
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/probes", map[string]any{
		"name": "tok-probe", "type": "http", "url_or_addr": targetSrv.URL, "allow_private": true, "enabled": true,
	}, nil, "", opTok)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required on POST /api/v1/probes, got %d %s", rec.Code, rec.Body.String())
	}

	// Create probe via session.
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/probes", map[string]any{
		"name":             "local-http",
		"type":             "http",
		"url_or_addr":      targetSrv.URL,
		"allow_private":    true,
		"interval_seconds": 60,
		"enabled":          true,
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !resp.OK {
		t.Fatalf("POST /api/v1/probes failed: %d %s", rec.Code, rec.Body.String())
	}
	var created probes.Target
	if err := json.Unmarshal(resp.Data, &created); err != nil || created.ID == "" {
		t.Fatalf("unmarshal created probe: %v %s", err, rec.Body.String())
	}

	// POST /api/v1/probes/{id}/run allows operator Bearer token (sessionOnly=false).
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/probes/"+created.ID+"/run", nil, nil, "", opTok)
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /api/v1/probes/{id}/run failed: %d %s", rec.Code, rec.Body.String())
	}
	var runOut probes.TargetStatus
	if err := json.Unmarshal(resp.Data, &runOut); err != nil {
		t.Fatalf("unmarshal run status: %v", err)
	}
	if runOut.State != probes.StateUp || runOut.Latest == nil || runOut.Latest.StatusCode != 200 {
		t.Fatalf("expected probe up/200, got %+v", runOut)
	}

	// OnTransition audit event recorded for unknown -> up.
	audits, err := srv.Store().ListAudit(20, "probe.state_changed")
	if err != nil || len(audits) != 1 || audits[0].Target != created.ID {
		t.Fatalf("expected 1 probe.state_changed audit event, got %+v err=%v", audits, err)
	}

	// GET /api/v1/probes/{id}/history returns recorded result.
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/probes/"+created.ID+"/history?limit=10", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/probes/{id}/history failed: %d %s", rec.Code, rec.Body.String())
	}
	var histOut struct {
		Results []probes.Result `json:"results"`
	}
	if err := json.Unmarshal(resp.Data, &histOut); err != nil || len(histOut.Results) != 1 {
		t.Fatalf("expected 1 history result, got %+v err=%v", histOut, err)
	}

	// DELETE /api/v1/probes/{id} is session-only.
	rec, resp = doJSON(t, h, http.MethodDelete, "/api/v1/probes/"+created.ID, nil, nil, "", opTok)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required on DELETE /api/v1/probes, got %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodDelete, "/api/v1/probes/"+created.ID, nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("DELETE /api/v1/probes/{id} failed: %d %s", rec.Code, rec.Body.String())
	}

	// Concurrent Close() must cleanly shut down probes + loops before store.Close() under -race.
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = srv.Close()
		}()
	}
	wg.Wait()
}

func TestV130S3BackupRoutes(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")
	opTok := createOperatorToken(t, h, sess, csrf)

	// Fake loopback S3 server supporting HEAD bucket, PUT object, GET ListObjectsV2, DELETE object.
	type fakeObj struct {
		data []byte
		mod  time.Time
	}
	var mu sync.Mutex
	objs := map[string]fakeObj{
		"keel-backups/old-1.tar.gz": {data: []byte("old1"), mod: time.Now().UTC().Add(-3 * time.Hour)},
		"keel-backups/old-2.tar.gz": {data: []byte("old2"), mod: time.Now().UTC().Add(-2 * time.Hour)},
	}
	const bucket = "keel-test"
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bucketPrefix := "/" + bucket
		if r.Method == http.MethodHead && (r.URL.Path == bucketPrefix || r.URL.Path == bucketPrefix+"/") {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodGet && (r.URL.Path == bucketPrefix || r.URL.Path == bucketPrefix+"/") {
			type xmlItem struct {
				Key          string `xml:"Key"`
				LastModified string `xml:"LastModified"`
				ETag         string `xml:"ETag"`
				Size         int64  `xml:"Size"`
			}
			mu.Lock()
			resp := struct {
				XMLName     xml.Name  `xml:"ListBucketResult"`
				IsTruncated bool      `xml:"IsTruncated"`
				Contents    []xmlItem `xml:"Contents"`
			}{}
			for k, o := range objs {
				resp.Contents = append(resp.Contents, xmlItem{
					Key:          k,
					LastModified: o.mod.Format(time.RFC3339),
					ETag:         `"etag-1"`,
					Size:         int64(len(o.data)),
				})
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_ = xml.NewEncoder(w).Encode(resp)
			return
		}
		if strings.HasPrefix(r.URL.Path, bucketPrefix+"/") {
			key := strings.TrimPrefix(r.URL.Path, bucketPrefix+"/")
			switch r.Method {
			case http.MethodPut:
				data, _ := io.ReadAll(r.Body)
				mu.Lock()
				objs[key] = fakeObj{data: data, mod: time.Now().UTC()}
				mu.Unlock()
				w.Header().Set("ETag", `"etag-put"`)
				w.WriteHeader(http.StatusOK)
				return
			case http.MethodDelete:
				mu.Lock()
				delete(objs, key)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3Srv.Close()

	// 1. Default GET /api/v1/backups/s3 returns has_secret=false.
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/backups/s3", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/backups/s3 failed: %d %s", rec.Code, rec.Body.String())
	}
	var cfgOut struct {
		Config    backup.S3Config `json:"config"`
		HasSecret bool            `json:"has_secret"`
	}
	if err := json.Unmarshal(resp.Data, &cfgOut); err != nil || cfgOut.HasSecret {
		t.Fatalf("expected default has_secret=false, got %s", rec.Body.String())
	}

	// 2. PUT /api/v1/backups/s3 rejects API tokens (sessionOnly=true).
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/backups/s3", map[string]any{
		"endpoint": s3Srv.URL, "bucket": bucket, "access_key_id": "ak", "secret_key_name": "s3_secret",
	}, nil, "", opTok)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required on PUT /api/v1/backups/s3, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Invalid config MUST NOT persist secret_key into the secret vault.
	const vaultKey = "s3_v130_secret"
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/backups/s3", map[string]any{
		"endpoint":            s3Srv.URL,
		"region":              "us-east-1",
		"bucket":              "../invalid",
		"access_key_id":       "AKIA1234",
		"secret_key_name":     vaultKey,
		"allow_insecure_http": true,
		"secret_key":          "should-not-be-saved",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest || resp.Error.Code != "validation_failed" {
		t.Fatalf("expected 400 validation_failed, got %d %s", rec.Code, rec.Body.String())
	}
	if srv.Store().HasSecret(vaultKey) {
		t.Fatal("secret vault was written even though S3 config validation failed")
	}

	// 4. Valid config writes secret without ever returning it.
	const secretVal = "SuperSecretS3Key_998877"
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/backups/s3", map[string]any{
		"endpoint":            s3Srv.URL,
		"region":              "us-east-1",
		"bucket":              bucket,
		"prefix":              "keel-backups",
		"access_key_id":       "AKIA1234",
		"secret_key_name":     vaultKey,
		"use_path_style":      true,
		"enabled":             true,
		"retention_count":     2,
		"allow_insecure_http": true,
		"secret_key":          secretVal,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("PUT /api/v1/backups/s3 failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretVal) {
		t.Fatal("S3 secret leaked in PUT response")
	}
	if err := json.Unmarshal(resp.Data, &cfgOut); err != nil || !cfgOut.HasSecret {
		t.Fatalf("expected has_secret=true, got %s", rec.Body.String())
	}

	// 5. Test connection succeeds against loopback S3 server.
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/test", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /api/v1/backups/s3/test failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Traversal rejected on upload.
	for _, bad := range []string{"../x.tar.gz", "sub/x.tar.gz", `sub\x.tar.gz`, "", "."} {
		rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/upload", map[string]any{"name": bad}, sess, csrf, "")
		if rec.Code != http.StatusBadRequest || resp.Error.Code != "validation_failed" {
			t.Fatalf("upload %q: expected 400 validation_failed, got %d %s", bad, rec.Code, rec.Body.String())
		}
	}

	// 7. Create a real local backup archive and upload it by filename.
	arch, err := srv.backup.RunBackup("", "", "admin", "test")
	if err != nil {
		t.Fatalf("RunBackup: %v", err)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/upload", map[string]any{"name": arch.Filename}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /api/v1/backups/s3/upload failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. List objects returns 3 objects (2 seeded + 1 uploaded).
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/backups/s3/objects", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/backups/s3/objects failed: %d %s", rec.Code, rec.Body.String())
	}
	var listObjs struct {
		Objects []backup.S3Object `json:"objects"`
	}
	if err := json.Unmarshal(resp.Data, &listObjs); err != nil || len(listObjs.Objects) != 3 {
		t.Fatalf("expected 3 S3 objects, got %+v err=%v", listObjs, err)
	}

	// 9. Prune with keep=0 falls back to retention_count=2 and deletes oldest object.
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/prune", map[string]any{"keep": 0}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /api/v1/backups/s3/prune failed: %d %s", rec.Code, rec.Body.String())
	}
	var pruneOut struct {
		Deleted []string `json:"deleted"`
	}
	if err := json.Unmarshal(resp.Data, &pruneOut); err != nil || len(pruneOut.Deleted) != 1 || pruneOut.Deleted[0] != "keel-backups/old-1.tar.gz" {
		t.Fatalf("expected old-1.tar.gz pruned, got %+v err=%v", pruneOut, err)
	}
}

func TestV130PlansV2AppliersPreviewApplyRollback(t *testing.T) {
	srv := newTestServer(t, nil)

	// Redirect syssec hosts manager to an isolated temp file (never touch /etc/hosts).
	tmpHosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(tmpHosts, []byte("127.0.0.1 localhost\n"), 0o600); err != nil {
		t.Fatalf("write temp hosts: %v", err)
	}
	syssecReg.mu.Lock()
	syssecReg.byStore[srv.store] = syssec.New(syssec.Options{HostsPath: tmpHosts})
	syssecReg.mu.Unlock()

	ruleJSON, _ := json.Marshal(plans.AlertRulePayload{
		ID:        "cpu-plan-rule",
		Name:      "Plan CPU Alert",
		Type:      "cpu_high",
		Threshold: 85,
		Severity:  "warning",
		Enabled:   true,
	})
	schedJSON, _ := json.Marshal(plans.SchedulePayload{
		ID:       "plan-sched-1",
		Name:     "Nightly Clean",
		TaskType: "clean_logs",
		CronExpr: "0 3 * * *",
		Enabled:  true,
	})
	hostsJSON, _ := json.Marshal(plans.HostsEntryPayload{
		IP:        "10.0.0.42",
		Hostnames: []string{"api.internal"},
		Comment:   "managed-by-plan",
		Enabled:   true,
	})

	// Create mixed plan with alert_rule + schedule + hosts.
	plan, err := srv.plans.Create(plans.CreateRequest{
		Title:  "Sprint 3 mixed plan",
		Author: "agent",
		Source: "mcp",
		Steps: []plans.StepRequest{
			{Action: "create", ResourceType: "alert_rule", ResourceName: "cpu-plan-rule", Payload: ruleJSON},
			{Action: "create", ResourceType: "schedule", ResourceName: "plan-sched-1", Payload: schedJSON},
			{Action: "create", ResourceType: "hosts", ResourceName: "api.internal", Payload: hostsJSON},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(plan.Steps) != 3 {
		t.Fatalf("expected 3 steps, got %d", len(plan.Steps))
	}
	for i, st := range plan.Steps {
		if st.Diff == "" {
			t.Fatalf("step %d (%s) expected non-empty preview diff", i, st.ResourceType)
		}
	}

	// Approve/apply plan.
	applied, err := srv.plans.Approve(plan.ID, "admin", "web")
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if applied.Status != "applied" {
		t.Fatalf("expected plan status applied, got %s", applied.Status)
	}
	if len(srv.alerts.ListRules()) != 1 {
		t.Fatalf("expected 1 alert rule after apply, got %+v", srv.alerts.ListRules())
	}
	scheds, err := srv.backup.ListSchedules()
	if err != nil || len(scheds) != 1 {
		t.Fatalf("expected 1 schedule after apply, got %+v err=%v", scheds, err)
	}
	entries, _, err := srv.syssecManager().LoadHosts()
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 hosts entries after apply, got %+v err=%v", entries, err)
	}

	// LIFO rollback restores all three resources cleanly.
	rolled, err := srv.plans.Rollback(plan.ID, "admin", "web", true)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rolled.Status != "rolled_back" {
		t.Fatalf("expected plan status rolled_back, got %s", rolled.Status)
	}
	if len(srv.alerts.ListRules()) != 0 {
		t.Fatalf("expected 0 alert rules after rollback, got %+v", srv.alerts.ListRules())
	}
	scheds, err = srv.backup.ListSchedules()
	if err != nil || len(scheds) != 0 {
		t.Fatalf("expected 0 schedules after rollback, got %+v err=%v", scheds, err)
	}
	entries, _, err = srv.syssecManager().LoadHosts()
	if err != nil || len(entries) != 1 || entries[0].Hostnames[0] != "localhost" {
		t.Fatalf("expected only localhost after rollback, got %+v err=%v", entries, err)
	}
}
