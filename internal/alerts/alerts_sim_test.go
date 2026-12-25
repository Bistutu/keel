package alerts

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/testsim"
)

func TestAlertsCRUDAllRuleTypesAllChannelsAndWebhookSim(t *testing.T) {
	wh := testsim.NewWebhookServer(t)

	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	secrets := map[string]string{
		"wh_sec":   "super-secret-hmac-key",
		"tg_tok":   "999888:SECRET_TG_TOKEN",
		"dt_sec":   "SEC_DT_SIM",
		"fs_sec":   "SEC_FS_SIM",
		"bark_tok": "BARK_SIM_TOK",
		"ntfy_tok": "NTFY_SIM_TOK",
	}
	dataDir := t.TempDir()
	eng, err := New(Options{
		DataDir:    dataDir,
		HTTPClient: &http.Client{Timeout: 3 * time.Second},
		SecretResolver: func(key string) (string, error) {
			v, ok := secrets[key]
			if !ok {
				return "", errors.New("missing secret")
			}
			return v, nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Constructor validation error.
	if _, err := New(Options{}); err == nil {
		t.Fatal("expected error for empty DataDir")
	}

	// Save all 9 supported channel types + 1 disabled channel.
	chDefs := []Channel{
		{ID: "ch-wh", Name: "Webhook", Type: ChannelWebhook, TargetURL: wh.URL() + "/webhook", SecretKey: "wh_sec", Enabled: true},
		{ID: "ch-sl", Name: "Slack", Type: ChannelSlack, TargetURL: wh.URL() + "/slack", Enabled: true},
		{ID: "ch-dc", Name: "Discord", Type: ChannelDiscord, TargetURL: wh.URL() + "/discord", Enabled: true},
		{ID: "ch-tg", Name: "Telegram", Type: ChannelTelegram, TargetURL: wh.URL() + "/telegram", ChatID: "-10099", SecretKey: "tg_tok", Enabled: true},
		{ID: "ch-dt", Name: "DingTalk", Type: ChannelDingTalk, TargetURL: wh.URL() + "/dingtalk", SecretKey: "dt_sec", Enabled: true},
		{ID: "ch-fs", Name: "Feishu", Type: ChannelFeishu, TargetURL: wh.URL() + "/feishu", SecretKey: "fs_sec", Enabled: true},
		{ID: "ch-wc", Name: "WeCom", Type: ChannelWeCom, TargetURL: wh.URL() + "/wecom", Enabled: true},
		{ID: "ch-bk", Name: "Bark", Type: ChannelBark, TargetURL: wh.URL() + "/bark", SecretKey: "bark_tok", Enabled: true},
		{ID: "ch-nf", Name: "Ntfy", Type: ChannelNtfy, TargetURL: wh.URL() + "/ntfy", SecretKey: "ntfy_tok", Enabled: true},
		{ID: "ch-dis", Name: "Disabled", Type: ChannelWebhook, TargetURL: wh.URL() + "/disabled", Enabled: false},
	}
	var allChIDs []string
	for _, c := range chDefs {
		saved, err := eng.SaveChannel(c)
		if err != nil {
			t.Fatalf("SaveChannel(%s): %v", c.ID, err)
		}
		allChIDs = append(allChIDs, saved.ID)
	}
	// Update existing channel & list channels.
	if _, err := eng.SaveChannel(Channel{ID: "ch-sl", Name: "Slack Updated", Type: ChannelSlack, TargetURL: wh.URL() + "/slack", Enabled: true}); err != nil {
		t.Fatalf("update SaveChannel failed: %v", err)
	}
	chList := eng.ListChannels()
	if len(chList) != len(chDefs) {
		t.Fatalf("expected %d channels, got %d", len(chDefs), len(chList))
	}
	// DeleteChannel found + ErrNotFound.
	if err := eng.DeleteChannel("ch-dis"); err != nil {
		t.Fatalf("DeleteChannel failed: %v", err)
	}
	if err := eng.DeleteChannel("ch-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing channel, got %v", err)
	}
	// Channel validation failures.
	for _, bad := range []Channel{
		{Name: "", Type: ChannelWebhook, TargetURL: "https://example.com"},
		{Name: "bad-type", Type: "pagerduty", TargetURL: "https://example.com"},
		{Name: "bad-tg-chat", Type: ChannelTelegram, ChatID: ""},
		{Name: "bad-tg-url", Type: ChannelTelegram, ChatID: "123", TargetURL: "ftp://bad"},
	} {
		c := bad
		if err := ValidateChannel(&c); err == nil {
			t.Errorf("ValidateChannel(%+v) expected error", bad)
		}
	}

	// Save rules covering all 9 rule types + all 3 severities (critical, warning, info).
	ruleDefs := []Rule{
		{ID: "r-cpu", Name: "CPU", Type: TypeCPUHigh, Threshold: 80, Severity: "critical", ChannelIDs: allChIDs, Enabled: true},
		{ID: "r-mem", Name: "Mem", Type: TypeMemHigh, Threshold: 85, Severity: "warning", ChannelIDs: []string{"ch-bk", "ch-nf"}, Enabled: true},
		{ID: "r-disk", Name: "Disk", Type: TypeDiskHigh, Threshold: 90, Severity: "info", ChannelIDs: []string{"ch-bk", "ch-nf"}, Enabled: true},
		{ID: "r-inode", Name: "Inode", Type: TypeInodeHigh, Threshold: 90, Severity: "warning", Enabled: true},
		{ID: "r-svc-any", Name: "Any Svc Down", Type: TypeServiceDown, Severity: "critical", Enabled: true},
		{ID: "r-svc-ngx", Name: "Nginx Down", Type: TypeServiceDown, Target: "nginx", Severity: "critical", Enabled: true},
		{ID: "r-cert-any", Name: "Cert Exp", Type: TypeCertExpiring, Threshold: 0, Severity: "warning", Enabled: true},
		{ID: "r-cert-tgt", Name: "Cert Target", Type: TypeCertExpiring, Target: "api.test", Threshold: 15, Severity: "warning", Enabled: true},
		{ID: "r-drift", Name: "Drift", Type: TypeDriftDetected, Threshold: 0, Severity: "info", Enabled: true},
		{ID: "r-bkp", Name: "Backup", Type: TypeBackupFailed, Severity: "critical", Enabled: true},
		{ID: "r-probe", Name: "Probe", Type: TypeProbeDown, Target: "p1", Severity: "warning", Enabled: true},
	}
	for _, r := range ruleDefs {
		if _, err := eng.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}
	// Update rule + ListRules + DeleteRule found & ErrNotFound.
	if _, err := eng.SaveRule(Rule{ID: "r-inode", Name: "Inode Updated", Type: TypeInodeHigh, Threshold: 92, Severity: "warning", Enabled: true}); err != nil {
		t.Fatalf("update SaveRule failed: %v", err)
	}
	if got := eng.ListRules(); len(got) != len(ruleDefs) {
		t.Fatalf("expected %d rules, got %d", len(ruleDefs), len(got))
	}
	if err := eng.DeleteRule("r-inode"); err != nil {
		t.Fatalf("DeleteRule failed: %v", err)
	}
	if err := eng.DeleteRule("r-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing rule, got %v", err)
	}

	// Rule & QuietHours validation negative cases.
	for _, bad := range []Rule{
		{Name: "", Type: TypeCPUHigh},
		{Name: "bad-type", Type: "bogus"},
		{Name: "bad-sev", Type: TypeCPUHigh, Severity: "urgent"},
		{Name: "neg-for", Type: TypeCPUHigh, ForSeconds: -1},
		{Name: "neg-cd", Type: TypeCPUHigh, CooldownMinutes: -1},
		{Name: "bad-qh", Type: TypeCPUHigh, QuietHours: "25:00-07:00"},
	} {
		r := bad
		if err := ValidateRule(&r); err == nil {
			t.Errorf("ValidateRule(%+v) expected error", bad)
		}
	}
	for _, badQH := range []string{"bad", "10:00", "24:00-01:00", "10:60-12:00", "aa:bb-12:00"} {
		if err := ValidateQuietHours(badQH); err == nil {
			t.Errorf("ValidateQuietHours(%q) expected error", badQH)
		}
	}
	if !inQuietHours("09:00-17:00", time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("expected 12:00 inside daytime quiet hours 09:00-17:00")
	}
	if inQuietHours("10:00-10:00", time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)) {
		t.Fatal("expected zero-length quiet window false")
	}

	ctx := context.Background()

	// Trigger all remaining rules simultaneously to exercise all evalCondition & delivery paths!
	fireSnap := Snapshot{
		CPU:           95,
		Mem:           92,
		Disk:          96,
		Inode:         95,
		DownServices:  []string{"nginx", "redis"},
		ExpiringCerts: map[string]int{"api.test": 5, "web.test": 20},
		DriftCount:    2,
		BackupFailed:  true,
		DownProbes:    []string{"p1"},
	}
	evs, err := eng.Evaluate(ctx, fireSnap)
	if err != nil || len(evs) != 10 {
		t.Fatalf("expected 10 firing events, got %d err=%v", len(evs), err)
	}

	// Verify HMAC-SHA256 webhook delivery via testsim.VerifyKeelHMAC.
	deliveries := wh.Deliveries()
	foundSigned := false
	for _, d := range deliveries {
		if d.Path == "/webhook" {
			if !testsim.VerifyKeelHMAC(d, "super-secret-hmac-key") {
				t.Fatalf("webhook HMAC signature verification failed: sig=%q", d.Signature)
			}
			foundSigned = true
		}
	}
	if !foundSigned {
		t.Fatalf("expected signed /webhook delivery in %d deliveries", len(deliveries))
	}

	// Recover everything -> emits resolved events across Bark/ntfy/Webhook/etc.
	now = now.Add(time.Minute)
	resEvs, err := eng.Evaluate(ctx, Snapshot{
		CPU:           10,
		Mem:           20,
		Disk:          30,
		ExpiringCerts: map[string]int{"api.test": 60, "web.test": 60},
	})
	if err != nil || len(resEvs) != 10 {
		t.Fatalf("expected 10 resolved events, got %d err=%v", len(resEvs), err)
	}

	// HTTP 500 error handling & TestChannel error paths.
	wh.SetResponse("/webhook", http.StatusInternalServerError, "upstream down")
	tRes, err := eng.TestChannel(ctx, "ch-wh")
	if err != nil || tRes.OK || tRes.StatusCode != 500 {
		t.Fatalf("expected HTTP 500 failure from TestChannel, got %+v err=%v", tRes, err)
	}
	wh.ClearResponses()
	if _, err := eng.TestChannel(ctx, "ch-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing TestChannel, got %v", err)
	}

	// Reload persisted rules, channels, state, and recent events on a new Engine instance.
	engReloaded, err := New(Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if len(engReloaded.ListRules()) != 10 || len(engReloaded.ListChannels()) != 9 || len(engReloaded.ListEvents(50)) < 20 {
		t.Fatalf("reload mismatch: rules=%d channels=%d events=%d",
			len(engReloaded.ListRules()), len(engReloaded.ListChannels()), len(engReloaded.ListEvents(50)))
	}
}
