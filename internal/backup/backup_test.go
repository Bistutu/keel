package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

func TestStreamingEncryptedBackupRoundTripAndTruncation(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	// Write > 128 KiB so KEELENC2 spans multiple 64 KiB chunks.
	bigContent := strings.Repeat("server_block {\n  proxy_pass http://127.0.0.1:8080;\n}\n", 3500)
	if _, err := st.AtomicWrite("sites/big.conf", bigContent, store.WriteMeta{Target: "site:big", Summary: "big", Author: "test", Source: "unit"}); err != nil {
		t.Fatal(err)
	}
	// Plant a symlink pointing outside DataDir — backup MUST skip it.
	outside := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(outside, []byte("OUTSIDE"), 0o600)
	linkPath, _ := st.SafePath("sites/escape-link")
	_ = os.Symlink(outside, linkPath)

	arch, err := m.RunBackup("StrongPass!2026", "pol-default", "tester", "unit")
	if err != nil {
		t.Fatalf("RunBackup failed: %v", err)
	}
	if !arch.Encrypted {
		t.Fatal("expected encrypted archive")
	}

	abs, err := m.ArchivePath(arch.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(abs)
	if !bytes.HasPrefix(raw, []byte(encMagicV2)) {
		t.Fatalf("expected KEELENC2 header, got %q", raw[:8])
	}

	// Valid passphrase succeeds; wrong passphrase rejected.
	if ok, msg, err := m.VerifyArchive(arch.ID, "StrongPass!2026"); err != nil || !ok {
		t.Fatalf("VerifyArchive valid failed: ok=%v msg=%q err=%v", ok, msg, err)
	}
	if ok, _, _ := m.VerifyArchive(arch.ID, "WrongPass!"); ok {
		t.Fatal("VerifyArchive accepted wrong passphrase")
	}

	// Symlink must not appear in PreviewRestore.
	prev, err := m.PreviewRestore(arch.ID, "StrongPass!2026")
	if err != nil {
		t.Fatalf("PreviewRestore failed: %v", err)
	}
	for _, f := range prev.Files {
		if strings.Contains(f, "escape-link") || strings.Contains(f, "auth/") {
			t.Fatalf("archive included forbidden entry %q", f)
		}
	}

	// Legacy KEELENC1 compatibility check.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "sites/legacy.txt", Mode: 0o640, Size: 2})
	_, _ = tw.Write([]byte("ok"))
	_ = tw.Close()
	_ = gw.Close()
	v1Blob, err := encryptAESGCMV1(gzBuf.Bytes(), "LegacyPass")
	if err != nil {
		t.Fatal(err)
	}
	v1Plain, err := decryptAESGCMV1(v1Blob, "LegacyPass")
	if err != nil || !bytes.Equal(v1Plain, gzBuf.Bytes()) {
		t.Fatalf("KEELENC1 compat failed: %v", err)
	}

	// Truncation (stripped EOF marker) must be rejected by chunkedDecryptReader.
	if _, err := newChunkedDecryptReader(bytes.NewReader(raw[len(encMagicV2):len(raw)-4]), "StrongPass!2026"); err == nil {
		// Header still valid; reading stream must fail at EOF marker.
		dr, _ := newChunkedDecryptReader(bytes.NewReader(raw[len(encMagicV2):len(raw)-4]), "StrongPass!2026")
		buf := make([]byte, 1024)
		var readErr error
		for readErr == nil {
			_, readErr = dr.Read(buf)
		}
		if !strings.Contains(readErr.Error(), "truncated") {
			t.Fatalf("expected truncated error, got %v", readErr)
		}
	}
}

func TestScheduledEncryptFailsLoudlyWithoutSecret(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	var failedKind string
	m.SetEventCallback(func(kind, target, detail string) {
		failedKind = kind
	})
	if _, _, err := m.SavePolicies([]model.BackupPolicy{
		{ID: "pol-enc", Name: "Encrypted", Target: "local", ScheduleCron: "0 3 * * *", IncludePaths: []string{"sites"}, Encrypt: true, Enabled: true},
	}, "admin", "unit"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEEL_BACKUP_KEY", "")
	if _, err := m.RunBackup("", "pol-enc", "scheduler", "system"); err == nil {
		t.Fatal("expected encrypted policy to fail loudly when no passphrase exists")
	}
	if failedKind != "backup_failed" {
		t.Fatalf("expected backup_failed event callback, got %q", failedKind)
	}
}

func TestCronBoundsNextRunAllowShellAndZeroDrift(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	if err := ValidateCron("61 * * * *"); err == nil {
		t.Fatal("expected minute 61 rejected")
	}
	if err := ValidateCron("0 24 * * *"); err == nil {
		t.Fatal("expected hour 24 rejected")
	}
	if err := ValidateCron("0 3 * * 7"); err != nil {
		t.Fatalf("expected Sunday=7 accepted, got %v", err)
	}
	base := time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC)
	next, err := NextRun("30 3 * * *", base)
	if err != nil || next.Hour() != 3 || next.Minute() != 30 {
		t.Fatalf("unexpected NextRun: %v err=%v", next, err)
	}

	// Shell interpreter & script eval must be blocked when AllowShell is false.
	for _, cmd := range []string{"/bin/sh -c id", "bash -c whoami", "python3 -c 'print(1)'", "node -e 1", "uptime; id"} {
		if err := validateScheduleCommand(cmd, false); err == nil {
			t.Fatalf("expected %q blocked when AllowShell=false", cmd)
		}
	}

	task, _, err := m.SaveSchedule(model.ScheduleTask{
		ID: "cron-date", Name: "Date check", CronExpr: "0 4 * * *", Command: "date -u", Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.RunScheduleNow(context.Background(), task.ID, "admin", "unit"); err != nil {
		t.Fatalf("RunScheduleNow failed: %v", err)
	}
	drifts, err := st.DetectDriftFresh()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range drifts {
		if strings.Contains(d.Path, "schedules/tasks.json") {
			t.Fatalf("schedule execution caused false drift on tasks.json: %+v", d)
		}
	}
	runs, err := m.ListScheduleRuns(task.ID, 10)
	if err != nil || len(runs) != 1 || runs[0].Status != "ok" {
		t.Fatalf("expected 1 ok run log, got err=%v runs=%+v", err, runs)
	}
}

type mockCronRT struct {
	gotMethod string
	gotURL    string
	status    int
}

func (rt *mockCronRT) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.gotMethod = r.Method
	rt.gotURL = r.URL.String()
	return &http.Response{
		StatusCode: rt.status,
		Body:       io.NopCloser(strings.NewReader("pong")),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func TestSixCronTaskTypes(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	// Seed a site for backup_site fallback archive.
	if _, err := st.AtomicWrite("sites/blog.json", `{"name":"blog"}`, store.WriteMeta{
		Target: "site:blog", Summary: "seed", Author: "test", Source: "unit",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed an old rotated log file for clean_logs fallback.
	oldLog, _ := st.SafePath("audit/events.jsonl.1")
	_ = os.WriteFile(oldLog, []byte("old-log-data"), 0o600)
	past := time.Now().Add(-45 * 24 * time.Hour)
	_ = os.Chtimes(oldLog, past, past)

	rt := &mockCronRT{status: 200}
	m.SetTaskHooks(TaskHooks{
		HTTPClient: &http.Client{Transport: rt},
		DBDumper: func(ctx context.Context, connID, dbName string) (string, error) {
			return "dumped " + connID + "/" + dbName, nil
		},
		SSLRenewer: func(ctx context.Context, withinDays int) (string, error) {
			return "renewed certs within 30d", nil
		},
	})

	ctx := context.Background()

	// 1. Validation rejections.
	badCases := []model.ScheduleTask{
		{Name: "bad-type", TaskType: "bogus", CronExpr: "0 3 * * *"},
		{Name: "bad-site", TaskType: TaskTypeBackupSite, CronExpr: "0 3 * * *", TaskParams: map[string]string{"site": "../etc"}},
		{Name: "bad-db", TaskType: TaskTypeBackupDB, CronExpr: "0 3 * * *", TaskParams: map[string]string{"conn_id": "c1"}},
		{Name: "bad-url", TaskType: TaskTypeURLCurl, CronExpr: "0 3 * * *", TaskParams: map[string]string{"url": "ftp://example.com"}},
		{Name: "bad-days", TaskType: TaskTypeCleanLogs, CronExpr: "0 3 * * *", TaskParams: map[string]string{"max_age_days": "0"}},
		{Name: "bad-ssl", TaskType: TaskTypeRenewSSL, CronExpr: "0 3 * * *", TaskParams: map[string]string{"within_days": "365"}},
	}
	for _, tc := range badCases {
		if _, _, err := m.SaveSchedule(tc, "admin", "unit"); err == nil {
			t.Fatalf("expected SaveSchedule rejection for %s", tc.Name)
		}
	}

	// 2. backup_site (fallback archive)
	tSite, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Backup blog", TaskType: TaskTypeBackupSite, CronExpr: "0 2 * * *",
		TaskParams: map[string]string{"site": "blog"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save backup_site: %v", err)
	}
	if out, err := m.RunScheduleNow(ctx, tSite.ID, "admin", "unit"); err != nil || !strings.Contains(out, "keel-site-blog-") {
		t.Fatalf("run backup_site: out=%q err=%v", out, err)
	}

	// 3. backup_db
	tDB, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Backup DB", TaskType: TaskTypeBackupDB, CronExpr: "0 3 * * *",
		TaskParams: map[string]string{"conn_id": "pg1", "db": "app"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save backup_db: %v", err)
	}
	if out, err := m.RunScheduleNow(ctx, tDB.ID, "admin", "unit"); err != nil || out != "dumped pg1/app" {
		t.Fatalf("run backup_db: out=%q err=%v", out, err)
	}

	// 4. url_curl (POST)
	tURL, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Ping hook", TaskType: TaskTypeURLCurl, CronExpr: "*/5 * * * *",
		TaskParams: map[string]string{"url": "https://example.com/health", "method": "POST", "body": "{}"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save url_curl: %v", err)
	}
	if out, err := m.RunScheduleNow(ctx, tURL.ID, "admin", "unit"); err != nil || !strings.Contains(out, "HTTP 200 pong") || rt.gotMethod != "POST" {
		t.Fatalf("run url_curl: out=%q method=%q err=%v", out, rt.gotMethod, err)
	}

	// 5. clean_logs removes aged rotated file.
	tClean, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Clean logs", TaskType: TaskTypeCleanLogs, CronExpr: "0 4 * * *",
		TaskParams: map[string]string{"max_age_days": "30"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save clean_logs: %v", err)
	}
	if out, err := m.RunScheduleNow(ctx, tClean.ID, "admin", "unit"); err != nil || !strings.Contains(out, "Cleaned Keel rotated logs only (*.1, *.gz, *.old): 1 files") {
		t.Fatalf("run clean_logs: out=%q err=%v", out, err)
	}
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatal("expected old rotated log file to be deleted")
	}

	// 6. renew_ssl
	tSSL, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Renew SSL", TaskType: TaskTypeRenewSSL, CronExpr: "0 5 * * *",
		TaskParams: map[string]string{"within_days": "30"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save renew_ssl: %v", err)
	}
	if out, err := m.RunScheduleNow(ctx, tSSL.ID, "admin", "unit"); err != nil || !strings.Contains(out, "renewed certs") {
		t.Fatalf("run renew_ssl: out=%q err=%v", out, err)
	}

	// 7. url_curl SSRF block using default netguard client.
	m.SetTaskHooks(TaskHooks{})
	tSSRF, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "SSRF probe", TaskType: TaskTypeURLCurl, CronExpr: "0 6 * * *",
		TaskParams: map[string]string{"url": "http://169.254.169.254/latest/meta-data/"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save ssrf task: %v", err)
	}
	if _, err := m.RunScheduleNow(ctx, tSSRF.ID, "admin", "unit"); err == nil {
		t.Fatal("expected default netguard client to block metadata SSRF URL")
	}
}

func TestCanonicalTruthfulTaskTypes(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.AtomicWrite("sites/demo.json", `{"name":"demo","domains":["demo.example.com"]}`, store.WriteMeta{Target: "sites/demo.json"}); err != nil {
		t.Fatal(err)
	}
	oldLogAbs, _ := st.SafePath("logs/old.log.gz")
	_ = os.MkdirAll(filepath.Dir(oldLogAbs), 0o700)
	_ = os.WriteFile(oldLogAbs, []byte("gz"), 0o600)
	oldTime := time.Now().Add(-45 * 24 * time.Hour)
	_ = os.Chtimes(oldLogAbs, oldTime, oldTime)

	m := New(st)
	ctx := context.Background()

	tSite, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Backup demo config", TaskType: TaskTypeBackupSiteConfig, CronExpr: "0 2 * * *",
		TaskParams: map[string]string{"site": "demo"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save backup_site_config: %v", err)
	}
	out, err := m.RunScheduleNow(ctx, tSite.ID, "admin", "unit")
	if err != nil || !strings.Contains(out, "webroot/DB not included") {
		t.Fatalf("expected honest site config summary, got out=%q err=%v", out, err)
	}

	tClean, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Clean Keel rotated logs", TaskType: TaskTypeCleanKeelLogs, CronExpr: "0 4 * * *",
		TaskParams: map[string]string{"max_age_days": "30"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatalf("save clean_keel_logs: %v", err)
	}
	out, err = m.RunScheduleNow(ctx, tClean.ID, "admin", "unit")
	if err != nil || !strings.Contains(out, "Cleaned Keel rotated logs only (*.1, *.gz, *.old): 1 files") {
		t.Fatalf("expected honest clean_keel_logs summary, got out=%q err=%v", out, err)
	}
}

func TestChunkBufferReuseAndSinglePassRestoreIntegrity(t *testing.T) {
	// 1. Multi-chunk KEELENC2 buffer reuse across odd partial reads.
	var enc bytes.Buffer
	ew, err := newChunkedEncryptWriter(&enc, "ChunkPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("0123456789abcdef-KEELENC2-REUSE-"), 9000) // ~288 KB (>4 chunks)
	if _, err := ew.Write(payload[:10000]); err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(payload[10000:]); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	encBytes := enc.Bytes()
	if !bytes.HasPrefix(encBytes, []byte(encMagicV2)) {
		t.Fatal("missing KEELENC2 magic")
	}
	dr, err := newChunkedDecryptReader(bytes.NewReader(encBytes[len(encMagicV2):]), "ChunkPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	var dec bytes.Buffer
	small := make([]byte, 1337)
	for {
		n, rErr := dr.Read(small)
		if n > 0 {
			dec.Write(small[:n])
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			t.Fatalf("partial read failed: %v", rErr)
		}
	}
	if !bytes.Equal(dec.Bytes(), payload) {
		t.Fatalf("decrypted payload mismatch: got %d bytes want %d bytes", dec.Len(), len(payload))
	}

	// 2. Plain + KEELENC2 single-pass restore via AtomicWriteBatch.
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	origFiles := map[string]string{
		"sites/a.json": `{"name":"a","v":1}` + "\n",
		"sites/b.json": strings.Repeat(`{"name":"b","line":"value"}`+"\n", 5000),
		"sites/c.json": `{"name":"c","v":1}` + "\n",
	}
	for rel, content := range origFiles {
		if _, err := st.AtomicWrite(rel, content, store.WriteMeta{Target: rel}); err != nil {
			t.Fatal(err)
		}
	}
	archEnc, err := m.RunBackup("RestorePass!2026", "pol-default", "tester", "unit")
	if err != nil {
		t.Fatal(err)
	}
	// Mutate live files before restoring.
	for rel := range origFiles {
		if _, err := st.AtomicWrite(rel, "MODIFIED\n", store.WriteMeta{Target: rel}); err != nil {
			t.Fatal(err)
		}
	}
	restored, safety, err := m.RestoreArchive(archEnc.ID, "RestorePass!2026", "tester", "unit")
	if err != nil || restored < 3 || safety.ID == "" {
		t.Fatalf("RestoreArchive failed: restored=%d safety=%+v err=%v", restored, safety, err)
	}
	for rel, want := range origFiles {
		got, rErr := st.ReadFile(rel)
		if rErr != nil || got != want {
			t.Fatalf("file %s mismatch after restore: err=%v len=%d want=%d", rel, rErr, len(got), len(want))
		}
	}
	// No leftover .restore-stage-* directories.
	bDir, _ := st.SafePath("backups")
	if entries, rErr := os.ReadDir(bDir); rErr == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".restore-stage-") {
				t.Fatalf("leaked restore staging dir: %s", e.Name())
			}
		}
	}

	// 3. Tampered archive MUST fail BEFORE mutating live files or creating pre-restore backup.
	archPlain, err := m.RunBackup("", "pol-default", "tester", "unit")
	if err != nil {
		t.Fatal(err)
	}
	absPlain, _ := m.ArchivePath(archPlain.ID)
	rawPlain, _ := os.ReadFile(absPlain)
	rawPlain[len(rawPlain)-1] ^= 0xFF
	if err := os.WriteFile(absPlain, rawPlain, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AtomicWrite("sites/a.json", "SENTINEL\n", store.WriteMeta{Target: "sites/a.json"}); err != nil {
		t.Fatal(err)
	}
	beforeCount, _ := m.ListArchives()
	if _, _, err := m.RestoreArchive(archPlain.ID, "", "tester", "unit"); err == nil {
		t.Fatal("expected RestoreArchive to reject tampered archive")
	}
	if got, _ := st.ReadFile("sites/a.json"); got != "SENTINEL\n" {
		t.Fatalf("live file modified on failed restore: %q", got)
	}
	afterCount, _ := m.ListArchives()
	if len(afterCount) != len(beforeCount) {
		t.Fatalf("expected no pre-restore backup created on rejected archive: before=%d after=%d", len(beforeCount), len(afterCount))
	}

	// 4. Tar-slip traversal entry MUST fail BEFORE touching live files and clean up staging dir.
	var slipBuf bytes.Buffer
	gw := gzip.NewWriter(&slipBuf)
	tw := tar.NewWriter(gw)
	_ = tw.WriteHeader(&tar.Header{Name: "sites/a.json", Mode: 0o640, Size: 4})
	_, _ = tw.Write([]byte("good"))
	_ = tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o640, Size: 3})
	_, _ = tw.Write([]byte("bad"))
	_ = tw.Close()
	_ = gw.Close()
	slipPath := filepath.Join(bDir, "archives", "slip.tar.gz")
	if err := os.WriteFile(slipPath, slipBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := m.stageValidatedArchive(model.BackupArchive{ID: "slip", Filename: "slip.tar.gz"}, slipPath, ""); err == nil {
		t.Fatal("expected stageValidatedArchive to reject tar-slip entry")
	}
	if got, _ := st.ReadFile("sites/a.json"); got != "SENTINEL\n" {
		t.Fatalf("live file modified on rejected tar-slip archive: %q", got)
	}
}

func TestBitmaskCronNextRunEdgeCasesAndImpossibleDates(t *testing.T) {
	cases := []struct {
		name    string
		expr    string
		from    time.Time
		want    time.Time
		wantErr bool
	}{
		{
			name: "standard_daily",
			expr: "30 3 * * *",
			from: time.Date(2026, 12, 19, 2, 0, 0, 0, time.UTC),
			want: time.Date(2026, 12, 19, 3, 30, 0, 0, time.UTC),
		},
		{
			name: "minute_wrap_to_next_day",
			expr: "30 23 * * *",
			from: time.Date(2026, 12, 19, 23, 45, 0, 0, time.UTC),
			want: time.Date(2026, 12, 20, 23, 30, 0, 0, time.UTC),
		},
		{
			name: "year_rollover",
			expr: "* * * * *",
			from: time.Date(2026, 12, 31, 23, 59, 30, 0, time.UTC),
			want: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		},
		{
			name: "sunday_as_7",
			expr: "0 12 * * 7",
			from: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC),  // Saturday
			want: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), // Sunday
		},
		{
			name: "step_and_range_list",
			expr: "5-15/5,45 2,14 * * 1-5",
			from: time.Date(2026, 12, 20, 23, 0, 0, 0, time.UTC), // Sunday
			want: time.Date(2026, 12, 21, 2, 5, 0, 0, time.UTC),  // Monday
		},
		{
			name: "leap_day_within_year",
			expr: "0 0 29 2 *",
			from: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
			want: time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:    "leap_day_outside_year",
			expr:    "0 0 29 2 *",
			from:    time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
			wantErr: true,
		},
		{
			name:    "impossible_feb_31",
			expr:    "0 0 31 2 *",
			from:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			wantErr: true,
		},
		{
			name:    "impossible_apr_31",
			expr:    "0 0 31 4,6,9,11 *",
			from:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			wantErr: true,
		},
		{
			name: "sparse_dom_and_dow_and_month",
			expr: "15 4 25 12 5", // Dec 25, 2026 is a Friday (dow=5)
			from: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			want: time.Date(2026, 12, 25, 4, 15, 0, 0, time.UTC),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NextRun(tc.expr, tc.from)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NextRun(%q) expected error, got %v", tc.expr, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NextRun(%q) unexpected error: %v", tc.expr, err)
			}
			if !got.Equal(tc.want) {
				t.Fatalf("NextRun(%q) = %v, want %v", tc.expr, got, tc.want)
			}
			if !CronMatches(tc.expr, got) {
				t.Fatalf("CronMatches(%q, %v) returned false", tc.expr, got)
			}
		})
	}

	// Invalid syntax edge cases must still be rejected.
	for _, bad := range []string{"", "* * * *", "* * * * * *", "1, * * * *", ",1 * * * *", "*/0 * * * *", "5-2 * * * *", "0 0 0 * *", "0 0 * 13 *", "0 0 * * 8"} {
		if err := ValidateCron(bad); err == nil {
			t.Errorf("ValidateCron(%q) expected error", bad)
		}
	}
}

func TestRunDueJobsAsyncNonBlockingAndInFlightGuard(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()

	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	fastDone := make(chan struct{}, 2)
	slowCalls := make(chan struct{}, 4)

	m.SetTaskHooks(TaskHooks{
		DBDumper: func(ctx context.Context, connID, dbName string) (string, error) {
			if connID == "slow" {
				slowCalls <- struct{}{}
				select {
				case <-slowStarted:
				default:
					close(slowStarted)
				}
				select {
				case <-releaseSlow:
				case <-ctx.Done():
				}
				return "slow ok", nil
			}
			fastDone <- struct{}{}
			return "fast ok", nil
		},
	})

	if _, _, err := m.SaveSchedule(model.ScheduleTask{
		ID: "sched-slow", Name: "Slow DB", TaskType: TaskTypeBackupDB, CronExpr: "* * * * *",
		TaskParams: map[string]string{"conn_id": "slow", "db": "app"}, Enabled: true,
	}, "admin", "unit"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.SaveSchedule(model.ScheduleTask{
		ID: "sched-fast", Name: "Fast DB", TaskType: TaskTypeBackupDB, CronExpr: "* * * * *",
		TaskParams: map[string]string{"conn_id": "fast", "db": "app"}, Enabled: true,
	}, "admin", "unit"); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	start := time.Now()
	m.runDueJobs(now)
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("runDueJobs blocked for %v instead of dispatching asynchronously", time.Since(start))
	}

	select {
	case <-slowStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for slow schedule to start")
	}
	select {
	case <-fastDone:
	case <-time.After(2 * time.Second):
		t.Fatal("fast schedule was stalled by slow schedule")
	}

	// Wait for the first fast schedule goroutine to finish persisting state/audit and clear its in-flight guard.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		m.mu.Lock()
		busy := m.inFlight["schedule:sched-fast"]
		m.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Second tick while slow schedule is still in-flight must NOT start a duplicate slow run,
	// while the completed fast schedule runs again immediately.
	m.runDueJobs(now.Add(time.Minute))
	select {
	case <-fastDone:
	case <-time.After(2 * time.Second):
		t.Fatal("second fast schedule tick failed to run")
	}
	close(releaseSlow)
	m.Close()

	if len(slowCalls) != 1 {
		t.Fatalf("expected in-flight guard to allow exactly 1 concurrent slow call, got %d", len(slowCalls))
	}
}

func TestShellTaskOutputBoundedAndSetEncIterationsForTest(t *testing.T) {
	// Verify SetEncIterationsForTest overrides and cleanly restores production default 120,000.
	if got := encIterCount(); got != 120_000 {
		t.Fatalf("expected production default encIterCount=120000, got %d", got)
	}
	restore := SetEncIterationsForTest(1000)
	if got := encIterCount(); got != 1000 {
		t.Fatalf("expected encIterCount=1000 while overridden, got %d", got)
	}
	restore()
	if got := encIterCount(); got != 120_000 {
		t.Fatalf("expected encIterCount restored to 120000, got %d", got)
	}

	// Verify limitedOutputBuffer caps memory strictly at maxShellOutputBytes (1 MiB).
	lb := &limitedOutputBuffer{max: maxShellOutputBytes}
	chunk := bytes.Repeat([]byte("A"), 64*1024)
	for i := 0; i < 32; i++ { // 2 MiB written
		n, err := lb.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("limitedOutputBuffer.Write failed: n=%d err=%v", n, err)
		}
	}
	if len(lb.Bytes()) != maxShellOutputBytes || !lb.truncated {
		t.Fatalf("expected buffer capped at %d bytes (truncated=true), got len=%d truncated=%v",
			maxShellOutputBytes, len(lb.Bytes()), lb.truncated)
	}
}

func BenchmarkNextRun(b *testing.B) {
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	b.Run("Standard", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := NextRun("30 3 * * *", base); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Sparse", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := NextRun("15 4 25 12 5", base); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Impossible_Feb31", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := NextRun("0 0 31 2 *", base); err == nil {
				b.Fatal("expected error for impossible date 0 0 31 2 *")
			}
		}
	})
}
