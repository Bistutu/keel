package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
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
