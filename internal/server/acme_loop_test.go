package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/acme"
)

func seedACMEOrders(t *testing.T, srv *Server, orders []acme.Order, allowInsecureHTTP bool) {
	t.Helper()
	acmeDir := filepath.Join(srv.Store().DataDir(), "acme")
	if err := os.MkdirAll(acmeDir, 0o700); err != nil {
		t.Fatalf("MkdirAll acme: %v", err)
	}
	raw, err := json.MarshalIndent(orders, "", "  ")
	if err != nil {
		t.Fatalf("marshal orders: %v", err)
	}
	if err := os.WriteFile(filepath.Join(acmeDir, "orders.json"), append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write orders.json: %v", err)
	}
	mgr, err := acme.New(acme.Options{
		DataDir:           srv.Store().DataDir(),
		HTTPClient:        &http.Client{Timeout: 500 * time.Millisecond},
		GetSecret:         srv.Store().GetSecret,
		SetSecret:         srv.Store().SetSecret,
		DeleteSecret:      srv.Store().DeleteSecret,
		AllowInsecureHTTP: allowInsecureHTTP,
	})
	if err != nil {
		t.Fatalf("acme.New: %v", err)
	}
	srv.acme = mgr
}

func TestACMEAutoRenewDefaultConfigAndFallback(t *testing.T) {
	srv := newTestServer(t, nil)
	cfg := srv.loadACMEAutoRenewConfig()
	want := ACMEAutoRenewConfig{
		Enabled:       true,
		WithinDays:    30,
		IntervalHours: 24,
		LastRunAt:     "",
		LastSummary:   "",
	}
	if cfg != want {
		t.Fatalf("default config = %+v, want %+v", cfg, want)
	}
	// Read-only fallback must not materialize acme/auto_renew.json on disk.
	if _, err := srv.Store().ReadPrivate(acmeAutoRenewConfigRel); err == nil {
		t.Fatal("expected read-only default fallback not to create acme/auto_renew.json")
	}

	// Corrupt JSON falls back to defaults.
	if err := srv.Store().WritePrivate(acmeAutoRenewConfigRel, "{not-json"); err != nil {
		t.Fatalf("WritePrivate corrupt: %v", err)
	}
	if got := srv.loadACMEAutoRenewConfig(); got != want {
		t.Fatalf("corrupt fallback = %+v, want %+v", got, want)
	}

	// Out-of-bounds stored values normalize to defaults while preserving enabled/last fields.
	if err := srv.Store().WritePrivate(acmeAutoRenewConfigRel, `{"enabled":false,"within_days":999,"interval_hours":0,"last_run_at":"2026-01-01T00:00:00Z","last_summary":"ok"}`); err != nil {
		t.Fatalf("WritePrivate out-of-bounds: %v", err)
	}
	got := srv.loadACMEAutoRenewConfig()
	if got.Enabled || got.WithinDays != 30 || got.IntervalHours != 24 || got.LastRunAt != "2026-01-01T00:00:00Z" || got.LastSummary != "ok" {
		t.Fatalf("normalized config = %+v", got)
	}
}

func TestACMEAutoRenewEndpointsValidationAndPersistence(t *testing.T) {
	srv := newTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// GET /api/v1/acme/info includes default auto_renew object.
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/acme/info", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /api/v1/acme/info failed: %d %s", rec.Code, rec.Body.String())
	}
	var info struct {
		AutoRenew ACMEAutoRenewConfig `json:"auto_renew"`
	}
	if err := json.Unmarshal(resp.Data, &info); err != nil {
		t.Fatalf("unmarshal info: %v", err)
	}
	if !info.AutoRenew.Enabled || info.AutoRenew.WithinDays != 30 || info.AutoRenew.IntervalHours != 24 || info.AutoRenew.LastRunAt != "" || info.AutoRenew.LastSummary != "" {
		t.Fatalf("unexpected default auto_renew in /acme/info: %+v", info.AutoRenew)
	}

	// Operator API token MUST be rejected from session-only PUT /api/v1/acme/auto-renew.
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/tokens", map[string]any{
		"name": "op-acme", "scope": "operator",
	}, sess, csrf, "")
	var tokOut struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(resp.Data, &tokOut); err != nil || tokOut.Secret == "" {
		t.Fatalf("create operator token failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/acme/auto-renew", map[string]any{
		"enabled": false,
	}, nil, "", tokOut.Secret)
	if rec.Code != http.StatusForbidden || resp.Error.Code != "session_required" {
		t.Fatalf("expected 403 session_required, got %d %s", rec.Code, rec.Body.String())
	}

	// Validation bounds checks.
	badPayloads := []map[string]any{
		{"within_days": 0},
		{"within_days": -5},
		{"within_days": 91},
		{"interval_hours": 0},
		{"interval_hours": -1},
		{"interval_hours": 169},
	}
	for _, payload := range badPayloads {
		rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/acme/auto-renew", payload, sess, csrf, "")
		if rec.Code != http.StatusBadRequest || resp.Error.Code != "validation_failed" {
			t.Fatalf("payload %v: expected 400 validation_failed, got %d %s", payload, rec.Code, rec.Body.String())
		}
	}

	// Unknown JSON field rejected by decodeStrict.
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/acme/auto-renew", map[string]any{
		"enabled": true,
		"bogus":   1,
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d %s", rec.Code, rec.Body.String())
	}

	// Seed prior last_run_at/last_summary and ensure PUT preserves them.
	srv.acmeCfgMu.Lock()
	err := srv.saveACMEAutoRenewConfigLocked(ACMEAutoRenewConfig{
		Enabled:       true,
		WithinDays:    30,
		IntervalHours: 24,
		LastRunAt:     "2026-12-19T12:00:00Z",
		LastSummary:   "no orders due for renewal",
	})
	srv.acmeCfgMu.Unlock()
	if err != nil {
		t.Fatalf("seed config: %v", err)
	}

	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/acme/auto-renew", map[string]any{
		"enabled":        false,
		"within_days":    14,
		"interval_hours": 12,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("PUT /api/v1/acme/auto-renew failed: %d %s", rec.Code, rec.Body.String())
	}
	var updated ACMEAutoRenewConfig
	if err := json.Unmarshal(resp.Data, &updated); err != nil {
		t.Fatalf("unmarshal updated: %v", err)
	}
	if updated.Enabled || updated.WithinDays != 14 || updated.IntervalHours != 12 || updated.LastRunAt != "2026-12-19T12:00:00Z" || updated.LastSummary != "no orders due for renewal" {
		t.Fatalf("unexpected updated config: %+v", updated)
	}

	// Verify persistence on disk and in GET /api/v1/acme/info.
	raw, err := srv.Store().ReadPrivate(acmeAutoRenewConfigRel)
	if err != nil {
		t.Fatalf("ReadPrivate after PUT: %v", err)
	}
	if !strings.Contains(raw, `"within_days": 14`) || !strings.Contains(raw, `"interval_hours": 12`) {
		t.Fatalf("unexpected persisted file: %s", raw)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/acme/info", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/acme/info after PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(resp.Data, &info)
	if info.AutoRenew != updated {
		t.Fatalf("info.AutoRenew = %+v, want %+v", info.AutoRenew, updated)
	}

	// Partial update flips only enabled.
	rec, resp = doJSON(t, h, http.MethodPut, "/api/v1/acme/auto-renew", map[string]any{
		"enabled": true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("partial PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(resp.Data, &updated)
	if !updated.Enabled || updated.WithinDays != 14 || updated.IntervalHours != 12 {
		t.Fatalf("partial update did not preserve fields: %+v", updated)
	}

	// Verify audit events recorded for updates.
	audits, err := srv.Store().ListAudit(20, "acme.auto_renew_updated")
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(audits) != 2 {
		t.Fatalf("expected 2 acme.auto_renew_updated audit events, got %d (%+v)", len(audits), audits)
	}
}

func TestACMEAutoRenewDisabledAndThrottle(t *testing.T) {
	srv := newTestServer(t, nil)

	// Disabled config skips completely without touching last_run_at / last_summary / audit.
	srv.acmeCfgMu.Lock()
	_ = srv.saveACMEAutoRenewConfigLocked(ACMEAutoRenewConfig{
		Enabled:       false,
		WithinDays:    30,
		IntervalHours: 24,
	})
	srv.acmeCfgMu.Unlock()

	results, err := srv.runACMEAutoRenewOnce(context.Background())
	if err != nil || len(results) != 0 {
		t.Fatalf("disabled run = (%+v, %v), want (nil, nil)", results, err)
	}
	cfg := srv.loadACMEAutoRenewConfig()
	if cfg.LastRunAt != "" || cfg.LastSummary != "" {
		t.Fatalf("disabled run mutated config: %+v", cfg)
	}

	// Enabled + recent last_run_at throttles without updating config.
	recent := time.Now().UTC().Add(-30 * time.Minute).Format(time.RFC3339)
	srv.acmeCfgMu.Lock()
	_ = srv.saveACMEAutoRenewConfigLocked(ACMEAutoRenewConfig{
		Enabled:       true,
		WithinDays:    30,
		IntervalHours: 24,
		LastRunAt:     recent,
		LastSummary:   "previous run",
	})
	srv.acmeCfgMu.Unlock()

	results, err = srv.runACMEAutoRenewOnce(context.Background())
	if err != nil || len(results) != 0 {
		t.Fatalf("throttled run = (%+v, %v), want (nil, nil)", results, err)
	}
	cfg = srv.loadACMEAutoRenewConfig()
	if cfg.LastRunAt != recent || cfg.LastSummary != "previous run" {
		t.Fatalf("throttled run mutated config: %+v", cfg)
	}

	// Enabled + expired interval executes, updates last_run_at/last_summary, no audit when 0 due.
	stale := time.Now().UTC().Add(-25 * time.Hour).Format(time.RFC3339)
	srv.acmeCfgMu.Lock()
	_ = srv.saveACMEAutoRenewConfigLocked(ACMEAutoRenewConfig{
		Enabled:       true,
		WithinDays:    30,
		IntervalHours: 24,
		LastRunAt:     stale,
		LastSummary:   "previous run",
	})
	srv.acmeCfgMu.Unlock()

	results, err = srv.runACMEAutoRenewOnce(context.Background())
	if err != nil || len(results) != 0 {
		t.Fatalf("due run (no orders) = (%+v, %v), want (empty, nil)", results, err)
	}
	cfg = srv.loadACMEAutoRenewConfig()
	if cfg.LastRunAt == stale || cfg.LastRunAt == "" || cfg.LastSummary != "no orders due for renewal" {
		t.Fatalf("expected updated last_run_at and summary, got %+v", cfg)
	}
	audits, err := srv.Store().ListAudit(20, "acme.auto_renew")
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(audits) != 0 {
		t.Fatalf("expected no acme.auto_renew audit when 0 orders due, got %+v", audits)
	}
}

func TestACMEAutoRenewManualSkipAndAttemptAudit(t *testing.T) {
	srv := newTestServer(t, nil)
	soon := time.Now().UTC().Add(5 * 24 * time.Hour)

	// 1. Expiring manual DNS-01 order is skipped without appending acme.auto_renew audit.
	seedACMEOrders(t, srv, []acme.Order{
		{
			ID:            "ord_manual",
			Domains:       []string{"wildcard.example.com"},
			DirectoryURL:  acme.DirectoryLetsEncryptStaging,
			Staging:       true,
			ChallengeType: acme.ChallengeDNS01,
			DNSProvider:   acme.DNSProviderManual,
			Status:        "valid",
			NotAfter:      &soon,
			CreatedAt:     time.Now().UTC(),
		},
	}, false)

	results, err := srv.runACMEAutoRenewOnce(context.Background())
	if err != nil {
		t.Fatalf("runACMEAutoRenewOnce manual: %v", err)
	}
	if len(results) != 1 || results[0].Status != "manual_action_required" || results[0].Renewed {
		t.Fatalf("expected manual_action_required skip, got %+v", results)
	}
	cfg := srv.loadACMEAutoRenewConfig()
	if !strings.Contains(cfg.LastSummary, "1 manual") {
		t.Fatalf("expected manual count in summary, got %q", cfg.LastSummary)
	}
	audits, err := srv.Store().ListAudit(20, "acme.auto_renew")
	if err != nil {
		t.Fatalf("ListAudit manual: %v", err)
	}
	if len(audits) != 0 {
		t.Fatalf("expected no acme.auto_renew audit for manual-only skip, got %+v", audits)
	}

	// 2. Expiring HTTP-01 order is attempted (against a closed local httptest URL) and audited.
	deadCA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadCA.URL + "/directory"
	deadCA.Close()

	seedACMEOrders(t, srv, []acme.Order{
		{
			ID:            "ord_http",
			Domains:       []string{"app.example.com"},
			DirectoryURL:  deadURL,
			Staging:       true,
			ChallengeType: acme.ChallengeHTTP01,
			Status:        "valid",
			NotAfter:      &soon,
			CreatedAt:     time.Now().UTC(),
		},
	}, true)
	srv.acmeCfgMu.Lock()
	_ = srv.saveACMEAutoRenewConfigLocked(ACMEAutoRenewConfig{
		Enabled:       true,
		WithinDays:    30,
		IntervalHours: 24,
		LastRunAt:     "",
	})
	srv.acmeCfgMu.Unlock()

	results, err = srv.runACMEAutoRenewOnce(context.Background())
	if err != nil {
		t.Fatalf("runACMEAutoRenewOnce http-01: %v", err)
	}
	if len(results) != 1 || results[0].Status != "error" || results[0].Renewed {
		t.Fatalf("expected attempted error result, got %+v", results)
	}
	cfg = srv.loadACMEAutoRenewConfig()
	if !strings.Contains(cfg.LastSummary, "1 failed") {
		t.Fatalf("expected failed count in summary, got %q", cfg.LastSummary)
	}
	audits, err = srv.Store().ListAudit(20, "acme.auto_renew")
	if err != nil {
		t.Fatalf("ListAudit http-01: %v", err)
	}
	if len(audits) != 1 || audits[0].Status != "error" || audits[0].Source != "scheduler" {
		t.Fatalf("expected 1 error acme.auto_renew audit event, got %+v", audits)
	}
}

func TestACMEAutoRenewNilSafeAndOverlapGuard(t *testing.T) {
	var nilSrv *Server
	if res, err := nilSrv.runACMEAutoRenewOnce(context.Background()); err != nil || len(res) != 0 {
		t.Fatalf("nil server run = (%+v, %v), want (nil, nil)", res, err)
	}
	nilSrv.startACMELoop()
	nilSrv.stopACMELoop()

	srv := newTestServer(t, nil)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := srv.runACMEAutoRenewOnce(canceled); err == nil {
		t.Fatal("expected error on canceled context")
	}

	// Simulate in-flight run holding acmeRunMu.
	srv.acmeRunMu.Lock()
	res, err := srv.runACMEAutoRenewOnce(context.Background())
	srv.acmeRunMu.Unlock()
	if err != nil || len(res) != 0 {
		t.Fatalf("overlapping run = (%+v, %v), want (nil, nil)", res, err)
	}
	if cfg := srv.loadACMEAutoRenewConfig(); cfg.LastRunAt != "" {
		t.Fatalf("overlapping run must not mutate config, got %+v", cfg)
	}
}

func TestACMEAutoRenewCloseUnderRace(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), Version: "1.1.2-test"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Stop default loop, reconfigure rapid startup + tick, and restart to stress
	// concurrent Close() against active scheduler runs under -race.
	srv.stopACMELoop()
	srv.acmeStopOnce = sync.Once{}
	srv.acmeStartDelay = 2 * time.Millisecond
	srv.acmeTickInterval = 5 * time.Millisecond
	srv.startACMELoop()

	time.Sleep(25 * time.Millisecond)

	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	wg.Wait()
}
