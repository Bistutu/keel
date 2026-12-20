package alerts

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type capturedReq struct {
	URL     string
	Headers http.Header
	Body    []byte
}

type mockRoundTripper struct {
	mu   sync.Mutex
	reqs []capturedReq
	code int
}

func (m *mockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	m.reqs = append(m.reqs, capturedReq{URL: r.URL.String(), Headers: r.Header.Clone(), Body: b})
	code := m.code
	if code == 0 {
		code = 200
	}
	m.mu.Unlock()
	return &http.Response{
		StatusCode: code,
		Body:       io.NopCloser(strings.NewReader("ok")),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func (m *mockRoundTripper) take() []capturedReq {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := append([]capturedReq(nil), m.reqs...)
	m.reqs = nil
	return cp
}

func TestSustainCooldownResolveAndHMACWebhook(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	rt := &mockRoundTripper{}
	secrets := map[string]string{
		"ch_wh_secret": "super-hmac-key",
		"ch_tg_token":  "12345:SECRET_BOT_TOKEN",
	}
	dataDir := t.TempDir()
	eng, err := New(Options{
		DataDir:    dataDir,
		HTTPClient: &http.Client{Transport: rt},
		SecretResolver: func(key string) (string, error) {
			return secrets[key], nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	wh, err := eng.SaveChannel(Channel{ID: "wh1", Name: "Ops Webhook", Type: ChannelWebhook, TargetURL: "https://hooks.example/alert", SecretKey: "ch_wh_secret", Enabled: true})
	if err != nil || !wh.HasSecret {
		t.Fatalf("save webhook failed: err=%v ch=%+v", err, wh)
	}
	if _, err := eng.SaveChannel(Channel{ID: "sl1", Name: "Slack", Type: ChannelSlack, TargetURL: "https://hooks.slack.example/test", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveChannel(Channel{ID: "dc1", Name: "Discord", Type: ChannelDiscord, TargetURL: "https://discord.example/webhook", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveChannel(Channel{ID: "tg1", Name: "Telegram", Type: ChannelTelegram, ChatID: "-100123", SecretKey: "ch_tg_token", Enabled: true}); err != nil {
		t.Fatal(err)
	}

	// Ensure raw secrets are NEVER persisted in channels.json.
	chRaw, _ := os.ReadFile(filepath.Join(dataDir, "alerts", "channels.json"))
	if strings.Contains(string(chRaw), "super-hmac-key") || strings.Contains(string(chRaw), "SECRET_BOT_TOKEN") {
		t.Fatal("channels.json leaked plaintext secrets!")
	}

	_, err = eng.SaveRule(Rule{
		ID: "cpu-hi", Name: "High CPU", Type: TypeCPUHigh, Threshold: 80,
		ForSeconds: 30, CooldownMinutes: 10, Severity: "critical",
		ChannelIDs: []string{"wh1", "sl1", "dc1", "tg1"}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	// t=0: first breach enters pending, does NOT fire yet.
	evs, err := eng.Evaluate(ctx, Snapshot{CPU: 92})
	if err != nil || len(evs) != 0 {
		t.Fatalf("expected 0 events during sustain window, got %d err=%v", len(evs), err)
	}
	// t=29s: still within 30s sustain window.
	now = now.Add(29 * time.Second)
	evs, err = eng.Evaluate(ctx, Snapshot{CPU: 93})
	if err != nil || len(evs) != 0 {
		t.Fatalf("expected 0 events at 29s, got %d err=%v", len(evs), err)
	}
	// t=31s: fires across all 4 channels.
	now = now.Add(2 * time.Second)
	evs, err = eng.Evaluate(ctx, Snapshot{CPU: 95})
	if err != nil || len(evs) != 1 || evs[0].Status != "firing" {
		t.Fatalf("expected 1 firing event, got %+v err=%v", evs, err)
	}
	reqs := rt.take()
	if len(reqs) != 4 {
		t.Fatalf("expected 4 channel deliveries, got %d", len(reqs))
	}
	// Verify HMAC signature on webhook, slack text, discord content, telegram payload.
	wantSig := SignPayload(reqs[0].Body, "super-hmac-key")
	if reqs[0].Headers.Get("X-Keel-Signature") != wantSig {
		t.Fatalf("webhook signature mismatch: got %q want %q", reqs[0].Headers.Get("X-Keel-Signature"), wantSig)
	}
	var slBody, dcBody, tgBody map[string]string
	_ = json.Unmarshal(reqs[1].Body, &slBody)
	_ = json.Unmarshal(reqs[2].Body, &dcBody)
	_ = json.Unmarshal(reqs[3].Body, &tgBody)
	if !strings.Contains(slBody["text"], "FIRING") || !strings.Contains(dcBody["content"], "FIRING") || tgBody["chat_id"] != "-100123" {
		t.Fatalf("unexpected formatted bodies: slack=%v discord=%v tg=%v", slBody, dcBody, tgBody)
	}

	// t+2m: cooldown suppresses repeat notification.
	now = now.Add(2 * time.Minute)
	evs, err = eng.Evaluate(ctx, Snapshot{CPU: 97})
	if err != nil || len(evs) != 0 || len(rt.take()) != 0 {
		t.Fatalf("expected cooldown dedup, got evs=%d", len(evs))
	}

	// t+12m: cooldown elapsed -> re-notifies.
	now = now.Add(10 * time.Minute)
	evs, err = eng.Evaluate(ctx, Snapshot{CPU: 91})
	if err != nil || len(evs) != 1 || len(rt.take()) != 4 {
		t.Fatalf("expected re-fire after cooldown, got evs=%d err=%v", len(evs), err)
	}

	// Recovery -> emits resolved event.
	now = now.Add(30 * time.Second)
	evs, err = eng.Evaluate(ctx, Snapshot{CPU: 20})
	if err != nil || len(evs) != 1 || evs[0].Status != "resolved" {
		t.Fatalf("expected resolved event, got %+v err=%v", evs, err)
	}
	hist := eng.ListEvents(10)
	if len(hist) != 3 || hist[0].Status != "resolved" {
		t.Fatalf("unexpected event history: %+v", hist)
	}
}

func TestQuietHoursAndTelegramRedaction(t *testing.T) {
	now := time.Date(2026, 12, 19, 23, 30, 0, 0, time.UTC)
	rt := &mockRoundTripper{}
	eng, err := New(Options{
		DataDir:    t.TempDir(),
		HTTPClient: &http.Client{Transport: rt},
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveChannel(Channel{ID: "whq", Name: "WH", Type: ChannelWebhook, TargetURL: "https://hooks.example/q", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveRule(Rule{
		ID: "drift-q", Name: "Drift", Type: TypeDriftDetected, Threshold: 1,
		Severity: "warning", QuietHours: "22:00-07:00", ChannelIDs: []string{"whq"}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	evs, err := eng.Evaluate(context.Background(), Snapshot{DriftCount: 2})
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 recorded event during quiet hours, got %d err=%v", len(evs), err)
	}
	if len(evs[0].ChannelResults) != 1 || !evs[0].ChannelResults[0].Suppressed {
		t.Fatalf("expected delivery suppressed during quiet hours: %+v", evs[0].ChannelResults)
	}
	if len(rt.take()) != 0 {
		t.Fatal("expected zero outbound HTTP calls during quiet hours")
	}

	// Verify bot token redaction helper.
	red := redactBotToken(`Post "https://api.telegram.org/bot123456:ABCDEF/sendMessage": timeout`)
	if strings.Contains(red, "ABCDEF") || !strings.Contains(red, "[REDACTED]") {
		t.Fatalf("bot token not redacted: %q", red)
	}
}

func TestEvaluateTypesIsolation(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	eng, err := New(Options{
		DataDir: t.TempDir(),
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveRule(Rule{
		ID: "cpu-hi", Name: "High CPU", Type: TypeCPUHigh, Threshold: 80, Severity: "warning", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveRule(Rule{
		ID: "bk-fail", Name: "Backup Failed", Type: TypeBackupFailed, Severity: "critical", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Fire backup_failed only.
	evs, err := eng.EvaluateTypes(ctx, Snapshot{BackupFailed: true}, map[string]bool{TypeBackupFailed: true})
	if err != nil || len(evs) != 1 || evs[0].RuleID != "bk-fail" || evs[0].Status != "firing" {
		t.Fatalf("expected bk-fail firing, got %+v err=%v", evs, err)
	}

	// Evaluate cpu_high above threshold; bk-fail must stay firing even though BackupFailed=false.
	evs, err = eng.EvaluateTypes(ctx, Snapshot{CPU: 95}, map[string]bool{TypeCPUHigh: true})
	if err != nil || len(evs) != 1 || evs[0].RuleID != "cpu-hi" || evs[0].Status != "firing" {
		t.Fatalf("expected cpu-hi firing only, got %+v err=%v", evs, err)
	}
	st := eng.State()
	if !st["bk-fail"].Firing || !st["cpu-hi"].Firing {
		t.Fatalf("expected both rules firing, got %+v", st)
	}

	// Re-evaluate backup_failed with zeroed metrics; cpu-hi must stay firing.
	evs, err = eng.EvaluateTypes(ctx, Snapshot{BackupFailed: true}, map[string]bool{TypeBackupFailed: true})
	if err != nil || len(evs) != 0 {
		t.Fatalf("expected 0 events (no spurious resolve), got %+v err=%v", evs, err)
	}
	st = eng.State()
	if !st["cpu-hi"].Firing || !st["bk-fail"].Firing {
		t.Fatalf("expected both rules still firing, got %+v", st)
	}

	// Empty non-nil map evaluates nothing.
	evs, err = eng.EvaluateTypes(ctx, Snapshot{}, map[string]bool{})
	if err != nil || len(evs) != 0 {
		t.Fatalf("expected 0 events for empty type filter, got %+v err=%v", evs, err)
	}

	// Recovery on cpu_high alone resolves cpu-hi without touching bk-fail.
	evs, err = eng.EvaluateTypes(ctx, Snapshot{CPU: 10}, map[string]bool{TypeCPUHigh: true})
	if err != nil || len(evs) != 1 || evs[0].RuleID != "cpu-hi" || evs[0].Status != "resolved" {
		t.Fatalf("expected cpu-hi resolved only, got %+v err=%v", evs, err)
	}
	st = eng.State()
	if st["cpu-hi"].Firing || !st["bk-fail"].Firing {
		t.Fatalf("expected cpu-hi resolved and bk-fail firing, got %+v", st)
	}
}
