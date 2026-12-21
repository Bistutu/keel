package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
)

func callSearch(t *testing.T, srv *Server, q string) ([]model.SearchHit, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/search?q="+q, nil)
	srv.handleGlobalSearch(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeOperator})
	if rec.Code != http.StatusOK {
		t.Fatalf("search %q returned %d: %s", q, rec.Code, rec.Body.String())
	}
	var env struct {
		OK   bool              `json:"ok"`
		Data []model.SearchHit `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode search response: %v\n%s", err, rec.Body.String())
	}
	return env.Data, rec.Body.String()
}

func TestGlobalSearchNewKindsAndNoSecretLeak(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	// 1. Seed DB connection with a secret password.
	const dbSecret = "SuperSecretDBPass9876"
	conn, err := srv.dbmgr.SaveConnection(dbmgr.Connection{
		Name:     "Primary-PG",
		Engine:   dbmgr.EnginePostgres,
		Host:     "127.0.0.1",
		Port:     5432,
		Username: "appuser",
		Database: "ordersdb",
		Notes:    "billing cluster",
	}, dbSecret)
	if err != nil {
		t.Fatalf("SaveConnection: %v", err)
	}

	// 2. Seed ACME order with sensitive token/key-auth fields.
	const acmeSecret = "SuperSecretACMEToken5432"
	acmeDir := filepath.Join(srv.Store().DataDir(), "acme")
	if err := os.MkdirAll(acmeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	orders := []acme.Order{{
		ID:                 "ord-edge-1",
		Domains:            []string{"edge.example.org"},
		Status:             "valid",
		ChallengeType:      "dns-01",
		DNSProvider:        "cloudflare",
		CloudflareTokenKey: acmeSecret,
		Challenges: []acme.Challenge{{
			Domain:   "edge.example.org",
			Type:     "dns-01",
			Token:    acmeSecret,
			KeyAuth:  acmeSecret,
			DNSValue: acmeSecret,
		}},
		CreatedAt: time.Now().UTC(),
	}}
	rawOrders, err := json.Marshal(orders)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(acmeDir, "orders.json"), rawOrders, 0o600); err != nil {
		t.Fatal(err)
	}
	ac, err := acme.New(acme.Options{
		DataDir:            srv.Store().DataDir(),
		GetSecret:          srv.Store().GetSecret,
		SetSecret:          srv.Store().SetSecret,
		DeleteSecret:       srv.Store().DeleteSecret,
		DefaultStagingMode: true,
	})
	if err != nil {
		t.Fatalf("acme.New: %v", err)
	}
	srv.acme = ac

	// 3. Seed Alert rule & Alert channel (with secret bot token in URL).
	const botSecret = "BOTTOKEN_TOPSECRET_1122"
	rule, err := srv.alerts.SaveRule(alerts.Rule{
		Name:      "High-CPU-Prod",
		Type:      alerts.TypeCPUHigh,
		Threshold: 85,
		Severity:  "critical",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	if err := srv.Store().SetSecret("tg_bot_sec", botSecret); err != nil {
		t.Fatal(err)
	}
	ch, err := srv.alerts.SaveChannel(alerts.Channel{
		Name:      "Ops-Telegram",
		Type:      alerts.ChannelTelegram,
		TargetURL: "https://api.telegram.org/bot" + botSecret + "/sendMessage",
		SecretKey: "tg_bot_sec",
		ChatID:    "999888777",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("SaveChannel: %v", err)
	}

	// 4. Seed Firewall rule.
	fwState, err := srv.firewall.GetState()
	if err != nil {
		t.Fatalf("firewall.GetState: %v", err)
	}
	fwState, _, err = srv.firewall.AddRule(model.FirewallRule{
		Action:    "allow",
		Direction: "in",
		Protocol:  "tcp",
		Port:      "8443",
		Source:    "10.20.30.0/24",
		Comment:   "Partner-Gateway",
		Enabled:   true,
	}, fwState.Revision, "test", "unit")
	if err != nil {
		t.Fatalf("firewall.AddRule: %v", err)
	}
	if len(fwState.Rules) == 0 {
		t.Fatal("expected firewall rule to be persisted")
	}

	// 5. Seed Backup archive & Schedule.
	arch, err := srv.backup.RunBackup("", "pol-default", "test", "unit")
	if err != nil {
		t.Fatalf("RunBackup: %v", err)
	}
	sched, _, err := srv.backup.SaveSchedule(model.ScheduleTask{
		Name:     "Nightly-Cleanup",
		CronExpr: "0 3 * * *",
		Command:  "echo ok",
		Enabled:  true,
	}, "test", "unit")
	if err != nil {
		t.Fatalf("SaveSchedule: %v", err)
	}

	// Verify each new kind matches case-insensitively and routes to a valid view/tab.
	cases := []struct {
		query     string
		wantKind  string
		wantID    string
		wantRoute string
	}{
		{"primary-pg", "database", conn.ID, "databases"},
		{"ordersdb", "database", conn.ID, "databases"},
		{"EDGE.EXAMPLE.ORG", "acme", "ord-edge-1", "sites?tab=acme"},
		{"high-cpu-prod", "alert", rule.ID, "alerts?tab=rules"},
		{"ops-telegram", "alert", ch.ID, "alerts?tab=channels"},
		{"partner-gateway", "firewall", fwState.Rules[len(fwState.Rules)-1].ID, "firewall"},
		{"8443", "firewall", fwState.Rules[len(fwState.Rules)-1].ID, "firewall"},
		{"10.20.30.0/24", "firewall", fwState.Rules[len(fwState.Rules)-1].ID, "firewall"},
		{strings.ToLower(arch.Filename[:12]), "backup", arch.ID, "automation?tab=backups"},
		{"nightly-cleanup", "schedule", sched.ID, "automation?tab=cron"},
	}
	for _, tc := range cases {
		hits, raw := callSearch(t, srv, tc.query)
		found := false
		for _, h := range hits {
			if h.Kind == tc.wantKind && h.ID == tc.wantID && h.Route == tc.wantRoute {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("query %q: expected hit {kind:%s id:%s route:%s}, got %+v (raw=%s)", tc.query, tc.wantKind, tc.wantID, tc.wantRoute, hits, raw)
		}
		for _, secret := range []string{dbSecret, acmeSecret, botSecret, "tg_bot_sec", "999888777"} {
			if strings.Contains(raw, secret) {
				t.Fatalf("query %q leaked secret %q in response: %s", tc.query, secret, raw)
			}
		}
	}

	// Verify searching directly by secrets returns zero hits.
	for _, secret := range []string{dbSecret, acmeSecret, botSecret, "999888777"} {
		hits, raw := callSearch(t, srv, secret)
		if len(hits) != 0 {
			t.Fatalf("searching secret %q returned unexpected hits: %s", secret, raw)
		}
	}
}

func TestGlobalSearchCap40(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	fwState, err := srv.firewall.GetState()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 48; i++ {
		fwState, _, err = srv.firewall.AddRule(model.FirewallRule{
			Action:    "allow",
			Direction: "in",
			Protocol:  "tcp",
			Port:      fmt.Sprintf("%d", 10000+i),
			Comment:   fmt.Sprintf("captest-rule-%02d", i),
			Enabled:   true,
		}, fwState.Revision, "test", "unit")
		if err != nil {
			t.Fatalf("AddRule %d: %v", i, err)
		}
	}
	hits, _ := callSearch(t, srv, "captest-rule")
	if len(hits) != 40 {
		t.Fatalf("expected 40-hit cap, got %d", len(hits))
	}
}

func TestLogSourcesDockerContainersAndFallback(t *testing.T) {
	// 1. Graceful fallback when docker is unavailable.
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)
	srv := newTestServer(t, nil)
	defer srv.Close()

	fetchSources := func(s *Server) []map[string]string {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/logs/sources", nil)
		s.handleLogSources(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeReadOnly})
		if rec.Code != http.StatusOK {
			t.Fatalf("handleLogSources status %d: %s", rec.Code, rec.Body.String())
		}
		var env struct {
			Data []map[string]string `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode log sources: %v\n%s", err, rec.Body.String())
		}
		return env.Data
	}

	sources := fetchSources(srv)
	for _, src := range sources {
		if strings.HasPrefix(src["source"], "container:") {
			t.Fatalf("unexpected container source when docker missing: %+v", src)
		}
	}

	// 2. With fake docker CLI returning two running containers (plus one invalid entry skipped).
	fakeBin := t.TempDir()
	dockerScript := `#!/bin/sh
if [ "$1" = "info" ]; then
  echo "27.1.0"
  exit 0
fi
if [ "$1" = "ps" ]; then
  printf '%s\n' '{"ID":"abc123def456","Names":"web-api","Image":"nginx:alpine","State":"running","Status":"Up 2m"}'
  printf '%s\n' '{"ID":"../badid","Names":"bad container!","Image":"alpine","State":"running","Status":"Up 1m"}'
  printf '%s\n' '{"ID":"fed654cba321","Names":"worker","Image":"busybox","State":"running","Status":"Up 5m"}'
  exit 0
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(fakeBin, "docker"), []byte(dockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin)
	srvWithDocker := newTestServer(t, nil)
	defer srvWithDocker.Close()

	sources = fetchSources(srvWithDocker)
	got := make(map[string]string)
	for _, src := range sources {
		got[src["source"]] = src["label"]
		if _, err := srvWithDocker.validateLogSource(src["source"], ""); err != nil {
			t.Fatalf("emitted source %q failed validateLogSource: %v", src["source"], err)
		}
	}
	if got["container:abc123def456"] != "Container: web-api" {
		t.Fatalf("missing web-api container source: %+v", got)
	}
	if got["container:fed654cba321"] != "Container: worker" {
		t.Fatalf("missing worker container source: %+v", got)
	}
	for k := range got {
		if strings.Contains(k, "badid") || strings.Contains(k, "bad container") {
			t.Fatalf("invalid container source leaked: %q", k)
		}
	}
}

func TestSaveAlertChannelNoOrphanSecretOnInvalid(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	postChannel := func(body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/channels", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		srv.handleSaveAlertChannel(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeOperator})
		return rec
	}

	// 1. Invalid target_url rejected by ValidateChannel before SetSecret.
	rec := postChannel(`{"id":"ach-bad-url","name":"BadURL","type":"dingtalk","target_url":"ftp://example.com/hook","secret":"orphan-1","enabled":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid target_url, got %d: %s", rec.Code, rec.Body.String())
	}
	if srv.Store().HasSecret("alert_channel_ach-bad-url") {
		t.Fatal("expected no orphaned secret after ValidateChannel failure")
	}

	// 2. Invalid channel ID rejected by SaveChannel rolls back newly written secret.
	rec = postChannel(`{"id":"BAD ID!","name":"BadID","type":"webhook","target_url":"https://example.com/hook","secret":"orphan-2","enabled":true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid id, got %d: %s", rec.Code, rec.Body.String())
	}
	if srv.Store().HasSecret("alert_channel_BAD ID!") {
		t.Fatal("expected no orphaned secret after SaveChannel failure rollback")
	}

	// 3. Valid channel persists secret cleanly.
	rec = postChannel(`{"id":"ach-valid","name":"ValidHook","type":"webhook","target_url":"https://example.com/hook","secret":"keep-me","enabled":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid channel, got %d: %s", rec.Code, rec.Body.String())
	}
	if got, err := srv.Store().GetSecret("alert_channel_ach-valid"); err != nil || got != "keep-me" {
		t.Fatalf("expected stored secret keep-me, got %q (err=%v)", got, err)
	}
}

func TestDashboardSnapshotDeduplicatedAndNoTopLevelHistory(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/snapshot?range=1h", nil)
	srv.handleDashboardSnapshot(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeReadOnly})
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard/snapshot status=%d body=%s", rec.Code, rec.Body.String())
	}

	var env struct {
		OK   bool                       `json:"ok"`
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if !env.OK {
		t.Fatalf("expected ok=true, body=%s", rec.Body.String())
	}
	if _, dup := env.Data["history"]; dup {
		t.Fatalf("top-level duplicate history field must be omitted")
	}
	for _, key := range []string{"overview", "sites_count", "stacks_count", "pending_plans", "drift_count", "cert_warnings", "topology", "active_alerts", "capabilities", "collected_at"} {
		if _, ok := env.Data[key]; !ok {
			t.Fatalf("missing snapshot field %q", key)
		}
	}
	var ov map[string]json.RawMessage
	if err := json.Unmarshal(env.Data["overview"], &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if _, ok := ov["history"]; !ok {
		t.Fatalf("expected overview.history to be present")
	}
}

func TestMetaDoctorAndCapabilitiesCacheFreshBypass(t *testing.T) {
	binEmpty := t.TempDir()
	binWithGit := t.TempDir()
	if err := os.WriteFile(filepath.Join(binWithGit, "git"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binEmpty)
	srv := newTestServer(t, nil)
	defer srv.Close()

	checkDoctorGit := func(target string) string {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		srv.handleMetaDoctor(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeReadOnly})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		var env struct {
			Data struct {
				Checks []doctorCheck `json:"checks"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode doctor: %v", err)
		}
		for _, c := range env.Data.Checks {
			if c.Name == "git" {
				return c.Status
			}
		}
		t.Fatalf("missing git check in %s", rec.Body.String())
		return ""
	}

	checkCapsGit := func(target string) bool {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		srv.handleCapabilities(rec, req, auth.Identity{Kind: "session", Username: "admin", Scope: model.ScopeReadOnly})
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		var env struct {
			Data struct {
				Git bool `json:"git"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode caps: %v", err)
		}
		return env.Data.Git
	}

	if got := checkDoctorGit("/api/v1/meta/doctor"); got != "warn" {
		t.Fatalf("initial doctor git status=%q, want warn", got)
	}
	if got := checkCapsGit("/api/v1/meta/capabilities"); got {
		t.Fatalf("initial capabilities git=true, want false")
	}

	// Switch PATH: cached responses should keep previous probe result until ?fresh=1.
	t.Setenv("PATH", binWithGit)
	if got := checkDoctorGit("/api/v1/meta/doctor"); got != "warn" {
		t.Fatalf("cached doctor git status=%q, want warn", got)
	}
	if got := checkCapsGit("/api/v1/meta/capabilities"); got {
		t.Fatalf("cached capabilities git=true, want false")
	}

	if got := checkDoctorGit("/api/v1/meta/doctor?fresh=1"); got != "ok" {
		t.Fatalf("fresh doctor git status=%q, want ok", got)
	}
	if got := checkCapsGit("/api/v1/meta/capabilities?fresh=1"); !got {
		t.Fatalf("fresh capabilities git=false, want true")
	}
}
