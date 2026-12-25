package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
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

func TestNewAlertChannelValidation(t *testing.T) {
	for _, ct := range []string{ChannelDingTalk, ChannelFeishu, ChannelWeCom, ChannelBark, ChannelNtfy} {
		ch := Channel{Name: "test-" + ct, Type: ct, TargetURL: "ftp://invalid.example"}
		if err := ValidateChannel(&ch); err == nil {
			t.Errorf("%s: expected error for non-http(s) URL", ct)
		}
		ch.TargetURL = "  https://hooks.example/" + ct + "  "
		if err := ValidateChannel(&ch); err != nil {
			t.Errorf("%s: expected valid URL, got %v", ct, err)
		}
		if strings.HasPrefix(ch.TargetURL, " ") || strings.HasSuffix(ch.TargetURL, " ") {
			t.Errorf("%s: expected trimmed TargetURL, got %q", ct, ch.TargetURL)
		}
	}
}

type failingRoundTripper struct{ err error }

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, f.err
}

func TestNewAlertChannelsPayloadsSignaturesAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	tsMs := strconv.FormatInt(now.UnixMilli(), 10)
	tsSec := strconv.FormatInt(now.Unix(), 10)

	type recorded struct {
		path    string
		query   map[string]string
		headers http.Header
		body    []byte
	}
	var mu sync.Mutex
	var got []recorded
	respMap := map[string]string{
		"/dingtalk": `{"errcode":0,"errmsg":"ok"}`,
		"/feishu":   `{"code":0,"msg":"success"}`,
		"/wecom":    `{"errcode":0,"errmsg":"ok"}`,
		"/bark":     `{"code":200,"message":"success"}`,
		"/ntfy":     `{"id":"abc"}`,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		qm := make(map[string]string, len(r.URL.Query()))
		for k, v := range r.URL.Query() {
			if len(v) > 0 {
				qm[k] = v[0]
			}
		}
		mu.Lock()
		got = append(got, recorded{path: r.URL.Path, query: qm, headers: r.Header.Clone(), body: b})
		body := respMap[r.URL.Path]
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()

	secrets := map[string]string{
		"dt_sec":   "SEC_DINGTALK_TEST_KEY",
		"fs_sec":   "FEISHU_SIGN_SECRET",
		"bark_tok": "BARK_BEARER_TOKEN",
		"ntfy_tok": "tk_ntfy_secret_token",
	}
	eng, err := New(Options{
		DataDir:    t.TempDir(),
		HTTPClient: srv.Client(),
		SecretResolver: func(key string) (string, error) {
			return secrets[key], nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	channels := []Channel{
		{ID: "dt1", Name: "DingTalk", Type: ChannelDingTalk, TargetURL: srv.URL + "/dingtalk?access_token=abc", SecretKey: "dt_sec", Enabled: true},
		{ID: "fs1", Name: "Feishu", Type: ChannelFeishu, TargetURL: srv.URL + "/feishu", SecretKey: "fs_sec", Enabled: true},
		{ID: "wc1", Name: "WeCom", Type: ChannelWeCom, TargetURL: srv.URL + "/wecom", Enabled: true},
		{ID: "bk1", Name: "Bark", Type: ChannelBark, TargetURL: srv.URL + "/bark", SecretKey: "bark_tok", Enabled: true},
		{ID: "nf1", Name: "ntfy", Type: ChannelNtfy, TargetURL: srv.URL + "/ntfy", SecretKey: "ntfy_tok", Enabled: true},
	}
	for _, ch := range channels {
		if _, err := eng.SaveChannel(ch); err != nil {
			t.Fatalf("SaveChannel(%s): %v", ch.ID, err)
		}
	}

	if _, err := eng.SaveRule(Rule{
		ID: "cpu-new", Name: "High CPU", Type: TypeCPUHigh, Threshold: 80,
		Severity: "critical", ChannelIDs: []string{"dt1", "fs1", "wc1", "bk1", "nf1"}, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	evs, err := eng.Evaluate(context.Background(), Snapshot{CPU: 91.5})
	if err != nil || len(evs) != 1 || len(evs[0].ChannelResults) != 5 {
		t.Fatalf("expected 1 event with 5 channel results, got evs=%+v err=%v", evs, err)
	}
	for _, cr := range evs[0].ChannelResults {
		if !cr.OK {
			t.Fatalf("channel %s (%s) failed: %+v", cr.ChannelID, cr.Type, cr)
		}
	}

	byPath := make(map[string]recorded, len(got))
	for _, r := range got {
		byPath[r.path] = r
	}

	// 1. DingTalk HMAC-SHA256 query signature + payload.
	dt := byPath["/dingtalk"]
	dtMAC := hmac.New(sha256.New, []byte("SEC_DINGTALK_TEST_KEY"))
	dtMAC.Write([]byte(tsMs + "\nSEC_DINGTALK_TEST_KEY"))
	wantDTSign := base64.StdEncoding.EncodeToString(dtMAC.Sum(nil))
	if dt.query["access_token"] != "abc" || dt.query["timestamp"] != tsMs || dt.query["sign"] != wantDTSign {
		t.Fatalf("dingtalk query mismatch: got=%v want ts=%s sign=%s", dt.query, tsMs, wantDTSign)
	}
	var dtBody struct {
		MsgType string            `json:"msgtype"`
		Text    map[string]string `json:"text"`
	}
	if err := json.Unmarshal(dt.body, &dtBody); err != nil || dtBody.MsgType != "text" || !strings.Contains(dtBody.Text["content"], "FIRING") {
		t.Fatalf("unexpected dingtalk body: %s err=%v", dt.body, err)
	}

	// 2. Feishu HMAC-SHA256 body signature + payload.
	fs := byPath["/feishu"]
	fsMAC := hmac.New(sha256.New, []byte(tsSec+"\nFEISHU_SIGN_SECRET"))
	wantFSSign := base64.StdEncoding.EncodeToString(fsMAC.Sum(nil))
	var fsBody struct {
		MsgType   string            `json:"msg_type"`
		Timestamp string            `json:"timestamp"`
		Sign      string            `json:"sign"`
		Content   map[string]string `json:"content"`
	}
	if err := json.Unmarshal(fs.body, &fsBody); err != nil || fsBody.MsgType != "text" || fsBody.Timestamp != tsSec || fsBody.Sign != wantFSSign || !strings.Contains(fsBody.Content["text"], "FIRING") {
		t.Fatalf("unexpected feishu body: %s want ts=%s sign=%s err=%v", fs.body, tsSec, wantFSSign, err)
	}

	// 3. WeCom markdown payload.
	wc := byPath["/wecom"]
	var wcBody struct {
		MsgType  string            `json:"msgtype"`
		Markdown map[string]string `json:"markdown"`
	}
	if err := json.Unmarshal(wc.body, &wcBody); err != nil || wcBody.MsgType != "markdown" || !strings.Contains(wcBody.Markdown["content"], "**[FIRING][CRITICAL] High CPU**") {
		t.Fatalf("unexpected wecom body: %s err=%v", wc.body, err)
	}

	// 4. Bark JSON payload + Bearer auth.
	bk := byPath["/bark"]
	if bk.headers.Get("Authorization") != "Bearer BARK_BEARER_TOKEN" {
		t.Fatalf("bark Authorization = %q", bk.headers.Get("Authorization"))
	}
	var bkBody map[string]string
	if err := json.Unmarshal(bk.body, &bkBody); err != nil || bkBody["group"] != "keel" || bkBody["level"] != "critical" || !strings.Contains(bkBody["title"], "High CPU") || !strings.Contains(bkBody["body"], "91.5") {
		t.Fatalf("unexpected bark body: %s err=%v", bk.body, err)
	}

	// 5. ntfy plain text + headers + Bearer auth.
	nf := byPath["/ntfy"]
	if nf.headers.Get("Authorization") != "Bearer tk_ntfy_secret_token" ||
		!strings.HasPrefix(nf.headers.Get("Content-Type"), "text/plain") ||
		nf.headers.Get("Priority") != "urgent" ||
		nf.headers.Get("Tags") != "rotating_light" ||
		!strings.Contains(nf.headers.Get("Title"), "High CPU") ||
		!strings.Contains(string(nf.body), "FIRING") {
		t.Fatalf("unexpected ntfy req: headers=%v body=%q", nf.headers, nf.body)
	}

	// Provider-level error detection (HTTP 200 with non-zero errcode/code/StatusCode).
	mu.Lock()
	respMap["/dingtalk"] = `{"errcode":310000,"errmsg":"sign not match SEC_DINGTALK_TEST_KEY"}`
	respMap["/feishu"] = `{"code":19021,"msg":"sign match fail FEISHU_SIGN_SECRET"}`
	respMap["/wecom"] = `{"errcode":93000,"errmsg":"invalid webhook"}`
	respMap["/bark"] = `{"code":400,"message":"bad token BARK_BEARER_TOKEN"}`
	mu.Unlock()

	for _, tc := range []struct {
		id     string
		wantIn string
		noLeak string
	}{
		{"dt1", "dingtalk error 310000", "SEC_DINGTALK_TEST_KEY"},
		{"fs1", "feishu error 19021", "FEISHU_SIGN_SECRET"},
		{"wc1", "wecom error 93000", ""},
		{"bk1", "bark error 400", "BARK_BEARER_TOKEN"},
	} {
		res, err := eng.TestChannel(context.Background(), tc.id)
		if err != nil {
			t.Fatalf("TestChannel(%s): %v", tc.id, err)
		}
		if res.OK || !strings.Contains(res.Error, tc.wantIn) {
			t.Fatalf("TestChannel(%s) expected error containing %q, got %+v", tc.id, tc.wantIn, res)
		}
		if tc.noLeak != "" && strings.Contains(res.Error, tc.noLeak) {
			t.Fatalf("TestChannel(%s) leaked secret in error: %q", tc.id, res.Error)
		}
	}

	// Feishu v1 StatusCode error path.
	mu.Lock()
	respMap["/feishu"] = `{"StatusCode":19001,"StatusMessage":"param invalid"}`
	mu.Unlock()
	res, err := eng.TestChannel(context.Background(), "fs1")
	if err != nil || res.OK || !strings.Contains(res.Error, "feishu error 19001") {
		t.Fatalf("expected feishu StatusCode error, got %+v err=%v", res, err)
	}

	// Redact secrets & sign query param in transport errors.
	errEng, err := New(Options{
		DataDir: t.TempDir(),
		HTTPClient: &http.Client{
			Transport: failingRoundTripper{
				err: errors.New(`Post "https://oapi.dingtalk.com/robot/send?timestamp=1&sign=abc%2Bdef%3D": leaked SEC_DINGTALK_TEST_KEY`),
			},
		},
		SecretResolver: func(key string) (string, error) { return "SEC_DINGTALK_TEST_KEY", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := errEng.SaveChannel(Channel{ID: "dt-err", Name: "DT Err", Type: ChannelDingTalk, TargetURL: "https://oapi.dingtalk.com/robot/send", SecretKey: "dt_sec", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	res, err = errEng.TestChannel(context.Background(), "dt-err")
	if err != nil || res.OK {
		t.Fatalf("expected failed transport result, got %+v err=%v", res, err)
	}
	if strings.Contains(res.Error, "SEC_DINGTALK_TEST_KEY") || strings.Contains(res.Error, "abc%2Bdef%3D") || !strings.Contains(res.Error, "sign=[REDACTED]") {
		t.Fatalf("expected secret and sign redacted, got %q", res.Error)
	}
}

func TestProbeDownRuleAndIsolation(t *testing.T) {
	now := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)
	eng, err := New(Options{
		DataDir: t.TempDir(),
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	rules := []Rule{
		{ID: "p-any", Name: "Any Probe Down", Type: TypeProbeDown, Severity: "critical", Enabled: true},
		{ID: "p-star", Name: "Star Probe Down", Type: TypeProbeDown, Target: "*", Severity: "warning", Enabled: true},
		{ID: "p-api", Name: "API Probe Down", Type: TypeProbeDown, Target: "prb-api", Severity: "critical", Enabled: true},
		{ID: "p-db", Name: "DB Probe Down", Type: TypeProbeDown, Target: "prb-db", Severity: "warning", Enabled: true},
		{ID: "cpu-hi", Name: "High CPU", Type: TypeCPUHigh, Threshold: 80, Severity: "warning", Enabled: true},
		{ID: "bk-fail", Name: "Backup Failed", Type: TypeBackupFailed, Severity: "critical", Enabled: true},
	}
	for _, r := range rules {
		if _, err := eng.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}

	ctx := context.Background()
	// Fire cpu_high and backup_failed first.
	if _, err := eng.EvaluateTypes(ctx, Snapshot{CPU: 95}, map[string]bool{TypeCPUHigh: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.EvaluateTypes(ctx, Snapshot{BackupFailed: true}, map[string]bool{TypeBackupFailed: true}); err != nil {
		t.Fatal(err)
	}

	// Probe prb-api goes down: p-any, p-star, p-api fire; p-db stays clear; cpu-hi and bk-fail remain firing.
	evs, err := eng.EvaluateTypes(ctx, Snapshot{DownProbes: []string{"prb-api"}}, map[string]bool{TypeProbeDown: true})
	if err != nil {
		t.Fatal(err)
	}
	fired := make(map[string]Event, len(evs))
	for _, ev := range evs {
		fired[ev.RuleID] = ev
	}
	for _, id := range []string{"p-any", "p-star", "p-api"} {
		ev, ok := fired[id]
		if !ok || ev.Status != "firing" || !strings.Contains(ev.Message, "prb-api") {
			t.Fatalf("expected %s firing mentioning prb-api, got %+v ok=%v", id, ev, ok)
		}
	}
	if _, ok := fired["p-db"]; ok {
		t.Fatalf("expected p-db not to fire, got %+v", fired["p-db"])
	}
	st := eng.State()
	if !st["cpu-hi"].Firing || !st["bk-fail"].Firing {
		t.Fatalf("expected cpu-hi and bk-fail to remain firing, got %+v", st)
	}

	// Recovery resolves p-any, p-star, p-api without touching cpu-hi or bk-fail.
	evs, err = eng.EvaluateTypes(ctx, Snapshot{DownProbes: nil}, map[string]bool{TypeProbeDown: true})
	if err != nil {
		t.Fatal(err)
	}
	resolved := make(map[string]Event, len(evs))
	for _, ev := range evs {
		resolved[ev.RuleID] = ev
	}
	for _, id := range []string{"p-any", "p-star", "p-api"} {
		if ev, ok := resolved[id]; !ok || ev.Status != "resolved" {
			t.Fatalf("expected %s resolved, got %+v ok=%v", id, ev, ok)
		}
	}
	st = eng.State()
	if !st["cpu-hi"].Firing || !st["bk-fail"].Firing {
		t.Fatalf("expected cpu-hi and bk-fail still firing after probe recovery, got %+v", st)
	}
}

func TestEvaluateNoWriteOnValueJitter(t *testing.T) {
	now := time.Date(2026, 12, 20, 17, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	eng, err := New(Options{
		DataDir: dataDir,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SaveRule(Rule{
		ID: "cpu-jit", Name: "CPU Jitter", Type: TypeCPUHigh, Threshold: 80,
		ForSeconds: 60, CooldownMinutes: 30, Severity: "warning", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	stateFile := filepath.Join(dataDir, "alerts", "state.json")
	ctx := context.Background()

	// Normal float jitter below threshold must NOT create or rewrite state.json.
	for _, cpu := range []float64{10.1, 22.4, 35.9, 41.2, 18.7} {
		if _, err := eng.Evaluate(ctx, Snapshot{CPU: cpu}); err != nil {
			t.Fatal(err)
		}
		if _, statErr := os.Stat(stateFile); !os.IsNotExist(statErr) {
			t.Fatalf("expected no state.json write on non-transition jitter cpu=%.1f, statErr=%v", cpu, statErr)
		}
	}
	if got := eng.State()["cpu-jit"].LastValue; got != 18.7 {
		t.Fatalf("expected in-memory LastValue=18.7, got %v", got)
	}

	// Entering PendingSince MUST persist state.json.
	if _, err := eng.Evaluate(ctx, Snapshot{CPU: 85.0}); err != nil {
		t.Fatal(err)
	}
	info1, err := os.Stat(stateFile)
	if err != nil {
		t.Fatalf("expected state.json persisted on pending transition: %v", err)
	}
	// Additional jitter while pending (before sustain window elapses) must NOT rewrite state.json.
	sentinel := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(stateFile, sentinel, sentinel); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	for _, cpu := range []float64{86.1, 88.4, 83.2} {
		if _, err := eng.Evaluate(ctx, Snapshot{CPU: cpu}); err != nil {
			t.Fatal(err)
		}
	}
	info2, err := os.Stat(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !info2.ModTime().Equal(sentinel) {
		t.Fatalf("state.json was rewritten during pending jitter (before=%v after=%v size1=%d size2=%d)", sentinel, info2.ModTime(), info1.Size(), info2.Size())
	}
	// Live memory value still tracks latest jitter.
	if got := eng.State()["cpu-jit"].LastValue; got != 83.2 {
		t.Fatalf("expected live LastValue=83.2 while pending, got %v", got)
	}

	// Firing transition MUST rewrite state.json.
	now = now.Add(60 * time.Second)
	evs, err := eng.Evaluate(ctx, Snapshot{CPU: 90.5})
	if err != nil || len(evs) != 1 || evs[0].Status != "firing" {
		t.Fatalf("expected firing event, got evs=%+v err=%v", evs, err)
	}
	info3, err := os.Stat(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if info3.ModTime().Equal(sentinel) {
		t.Fatal("expected state.json rewritten on firing transition")
	}
}

func TestListEventsTailSeekOrderAndChunking(t *testing.T) {
	dataDir := t.TempDir()
	eng, err := New(Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	// Seed >64 KiB of events so tail-seek spans multiple 32 KiB chunks cleanly.
	const total = 220
	pad := strings.Repeat("x", 320)
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	for i := 0; i < total; i++ {
		eng.appendEvent(Event{
			ID:        "alt-" + strconv.Itoa(i),
			RuleID:    "r1",
			RuleName:  "Rule",
			RuleType:  TypeCPUHigh,
			Status:    "firing",
			Severity:  "warning",
			Message:   pad + "-" + strconv.Itoa(i),
			Timestamp: base.Add(time.Duration(i) * time.Second),
		})
	}
	info, err := os.Stat(eng.eventsPath())
	if err != nil || info.Size() <= 64*1024 {
		t.Fatalf("expected >64 KiB events file, stat=%v err=%v", info, err)
	}

	// Small limit hits single tail chunk.
	top10 := eng.ListEvents(10)
	if len(top10) != 10 {
		t.Fatalf("expected 10 events, got %d", len(top10))
	}
	for i := 0; i < 10; i++ {
		want := "alt-" + strconv.Itoa(total-1-i)
		if top10[i].ID != want {
			t.Fatalf("top10[%d].ID = %s, want %s", i, top10[i].ID, want)
		}
	}

	// Larger limit spans multiple growing chunks and returns exact newest-first order.
	top150 := eng.ListEvents(150)
	if len(top150) != 150 {
		t.Fatalf("expected 150 events, got %d", len(top150))
	}
	for i := 0; i < 150; i++ {
		want := "alt-" + strconv.Itoa(total-1-i)
		if top150[i].ID != want {
			t.Fatalf("top150[%d].ID = %s, want %s", i, top150[i].ID, want)
		}
	}

	// Limit larger than total returns all events newest-first.
	all := eng.ListEvents(500)
	if len(all) != total || all[0].ID != "alt-219" || all[total-1].ID != "alt-0" {
		t.Fatalf("unexpected full list: len=%d first=%s last=%s", len(all), all[0].ID, all[len(all)-1].ID)
	}
}

func TestEventsGenAndRecentRingZeroDiskIO(t *testing.T) {
	dataDir := t.TempDir()
	eng, err := New(Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	if gen := eng.EventsGen(); gen != 0 {
		t.Fatalf("expected initial EventsGen=0, got %d", gen)
	}

	base := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 150; i++ {
		eng.appendEvent(Event{
			ID:        "ring-" + strconv.Itoa(i),
			RuleID:    "r1",
			RuleName:  "Rule",
			RuleType:  TypeCPUHigh,
			Status:    "firing",
			Severity:  "warning",
			Message:   "msg-" + strconv.Itoa(i),
			Timestamp: base.Add(time.Duration(i) * time.Second),
			ChannelResults: []DeliveryResult{
				{ChannelID: "c1", OK: true},
			},
		})
	}
	if gen := eng.EventsGen(); gen != 150 {
		t.Fatalf("expected EventsGen=150, got %d", gen)
	}

	// Reloading from disk hydrates the 128-entry ring buffer immediately.
	eng2, err := New(Options{DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	// Remove events.jsonl on disk to prove ListEvents(<=128) performs ZERO disk I/O.
	if err := os.Remove(eng2.eventsPath()); err != nil {
		t.Fatal(err)
	}
	got := eng2.ListEvents(128)
	if len(got) != 128 || got[0].ID != "ring-149" || got[127].ID != "ring-22" {
		t.Fatalf("expected 128 newest events served purely from ring, got len=%d first=%v last=%v",
			len(got), got[0].ID, got[len(got)-1].ID)
	}
	// Mutating returned slice must not corrupt ring cache.
	got[0].ChannelResults[0].ChannelID = "mutated"
	gotAgain := eng2.ListEvents(1)
	if len(gotAgain) != 1 || gotAgain[0].ChannelResults[0].ChannelID != "c1" {
		t.Fatalf("ring buffer was mutated by caller: %+v", gotAgain)
	}

	// Small engine (<128 events) serves ListEvents(100) from ring with zero disk I/O too.
	smallEng, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		smallEng.appendEvent(Event{ID: "sm-" + strconv.Itoa(i), Timestamp: base.Add(time.Duration(i) * time.Second)})
	}
	if err := os.Remove(smallEng.eventsPath()); err != nil {
		t.Fatal(err)
	}
	smGot := smallEng.ListEvents(100)
	if len(smGot) != 5 || smGot[0].ID != "sm-4" || smGot[4].ID != "sm-0" {
		t.Fatalf("expected 5 events from ring with recentHasAll=true, got %+v", smGot)
	}
}
