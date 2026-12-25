package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/testsim"
)

func TestBackupS3LifecyclePaginationFaultsAndSchedulerWithTestSim(t *testing.T) {
	restore := SetEncIterationsForTest(1000)
	defer restore()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()

	// Seed site data + backup passphrase + S3 secret.
	if _, err := st.AtomicWrite("sites/shop.json", `{"name":"shop","domains":["shop.test"]}`+"\n", store.WriteMeta{
		Target: "site:shop", Summary: "seed shop", Author: "test", Source: "unit",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSecret(defaultPassSecretKey, "SimPass!2026"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSecret("s3_sim_secret", "SIM_SECRET_KEY_456"); err != nil {
		t.Fatal(err)
	}

	s3srv := testsim.NewS3Server(t)
	s3srv.SetStrictSigV4("SIM_ACCESS_KEY_123", "SIM_SECRET_KEY_456", "us-east-1")
	s3srv.SetMaxKeysPerPage(2) // Force multi-page ListObjectsV2 continuation-token loop.
	s3srv.EnsureBucket("keel-backups")

	ctx := context.Background()
	httpCl := &http.Client{Timeout: 5 * time.Second}

	// Unconfigured S3 returns ErrS3NotConfigured.
	if err := m.TestS3Connection(ctx, httpCl); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured before saving config, got %v", err)
	}

	// Save & Load S3 config.
	cfg, err := m.SaveS3Config(S3Config{
		Enabled:           true,
		Endpoint:          s3srv.URL(),
		Region:            "us-east-1",
		Bucket:            "keel-backups",
		Prefix:            "prod/keel",
		AccessKeyID:       "SIM_ACCESS_KEY_123",
		SecretKeyName:     "s3_sim_secret",
		UsePathStyle:      true,
		AllowInsecureHTTP: true,
		AutoUploadS3:      false,
		RetentionCount:    2,
	})
	if err != nil {
		t.Fatalf("SaveS3Config failed: %v", err)
	}
	loadedCfg, err := m.LoadS3Config()
	if err != nil || !loadedCfg.Enabled || loadedCfg.Bucket != cfg.Bucket {
		t.Fatalf("LoadS3Config mismatch: %+v err=%v", loadedCfg, err)
	}

	if err := m.TestS3Connection(ctx, httpCl); err != nil {
		t.Fatalf("TestS3Connection with strict SigV4 failed: %v", err)
	}

	// Create 4 archives (mix encrypted + plain) and upload to S3 to exercise pagination & pruning.
	var lastEnc model.BackupArchive
	var lastPlain model.BackupArchive
	for i := 0; i < 4; i++ {
		pass := "SimPass!2026"
		if i == 3 {
			pass = ""
		}
		arch, err := m.RunBackup(pass, "pol-default", "tester", "unit")
		if err != nil {
			t.Fatalf("RunBackup #%d failed: %v", i, err)
		}
		if pass != "" {
			lastEnc = arch
		} else {
			lastPlain = arch
		}
		if _, err := m.UploadArchiveToS3(ctx, arch.ID, httpCl); err != nil {
			t.Fatalf("UploadArchiveToS3 #%d failed: %v", i, err)
		}
	}

	// Multi-page ListS3Archives should return all 4 objects across 2 pages.
	objs, err := m.ListS3Archives(ctx, httpCl)
	if err != nil || len(objs) != 4 {
		t.Fatalf("expected 4 S3 objects across paginated listing, got len=%d err=%v", len(objs), err)
	}

	// DownloadS3Archive streams remote object cleanly.
	var dlBuf bytes.Buffer
	if n, err := m.DownloadS3Archive(ctx, objs[0].Key, &dlBuf, 10<<20, httpCl); err != nil || n == 0 {
		t.Fatalf("DownloadS3Archive failed: n=%d err=%v", n, err)
	}

	// RestoreFromS3WithOptions dry-run + live restore on encrypted archive.
	encKey := "prod/keel/" + lastEnc.Filename
	dryRes, err := m.RestoreFromS3WithOptions(ctx, encKey, "", true, "admin", "unit", httpCl)
	if err != nil || !dryRes.DryRun || !dryRes.Encrypted || dryRes.FileCount == 0 {
		t.Fatalf("RestoreFromS3WithOptions dryRun failed: %+v err=%v", dryRes, err)
	}
	if _, err := st.AtomicWrite("sites/shop.json", "CORRUPTED\n", store.WriteMeta{Target: "site:shop"}); err != nil {
		t.Fatal(err)
	}
	liveRes, err := m.RestoreFromS3WithOptions(ctx, encKey, "SimPass!2026", false, "admin", "unit", httpCl)
	if err != nil || liveRes.DryRun || liveRes.Restored == 0 || liveRes.SafetyArchive == nil {
		t.Fatalf("RestoreFromS3WithOptions live failed: %+v err=%v", liveRes, err)
	}
	if got, _ := st.ReadFile("sites/shop.json"); !strings.Contains(got, `"shop"`) {
		t.Fatalf("expected shop.json restored from S3, got %q", got)
	}

	// Direct PutObject + bad format rejection during S3 restore.
	cl, _, err := m.s3Client(httpCl)
	if err != nil {
		t.Fatal(err)
	}
	badBody := []byte("NOT_GZIP_OR_KENC")
	if _, err := cl.PutObject(ctx, "bad-format.bin", bytes.NewReader(badBody), int64(len(badBody)), "application/octet-stream"); err != nil {
		t.Fatalf("PutObject failed: %v", err)
	}
	if _, err := m.RestoreFromS3WithOptions(ctx, "prod/keel/bad-format.bin", "", true, "admin", "unit", httpCl); err == nil {
		t.Fatal("expected bad-format S3 archive rejected")
	}

	// DeleteS3Object + PruneS3Archives (retain default RetentionCount=2).
	if err := m.DeleteS3Object(ctx, "prod/keel/bad-format.bin", httpCl); err != nil {
		t.Fatalf("DeleteS3Object failed: %v", err)
	}
	pruned, err := m.PruneS3Archives(ctx, 0, httpCl)
	if err != nil || len(pruned) != 2 {
		t.Fatalf("expected 2 remote archives pruned (keeping 2 of 4), got pruned=%v err=%v", pruned, err)
	}

	// S3 fault injection error handling (HEAD, LIST, PUT, GET, DELETE).
	s3srv.SetFault(func(r *http.Request) (int, string, string) {
		return http.StatusForbidden, "AccessDenied", "simulated access denied"
	})
	if err := m.TestS3Connection(ctx, httpCl); err == nil {
		t.Fatal("expected TestS3Connection error under S3 fault injection")
	}
	if _, err := m.ListS3Archives(ctx, httpCl); err == nil {
		t.Fatal("expected ListS3Archives error under S3 fault injection")
	}
	if _, err := m.UploadArchiveToS3(ctx, lastEnc.ID, httpCl); err == nil {
		t.Fatal("expected UploadArchiveToS3 error under S3 fault injection")
	}
	if _, err := m.DownloadS3Archive(ctx, encKey, &dlBuf, 10<<20, httpCl); err == nil {
		t.Fatal("expected DownloadS3Archive error under S3 fault injection")
	}
	if err := m.DeleteS3Object(ctx, encKey, httpCl); err == nil {
		t.Fatal("expected DeleteS3Object error under S3 fault injection")
	}
	s3srv.SetFault(nil)

	// DeleteArchive + ArchivePath + VerifyArchive checksum mismatch.
	if _, err := m.ArchivePath("missing-id"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing ArchivePath, got %v", err)
	}
	if err := m.DeleteArchive(lastPlain.ID, "admin", "unit"); err != nil {
		t.Fatalf("DeleteArchive failed: %v", err)
	}
	if err := m.DeleteArchive(lastPlain.ID, "admin", "unit"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting already-deleted archive, got %v", err)
	}

	// StartScheduler + runDueJobs policy retention pruning.
	m.StartScheduler()
	if _, _, err := m.SavePolicies([]model.BackupPolicy{
		{
			ID:             "pol-prune",
			Name:           "Prune Policy",
			Target:         "local",
			ScheduleCron:   "* * * * *",
			IncludePaths:   []string{"sites"},
			RetentionCount: 1,
			Encrypt:        true,
			Enabled:        true,
		},
	}, "admin", "unit"); err != nil {
		t.Fatal(err)
	}
	// Seed 2 existing archives under pol-prune so runDueJobs creates a 3rd and prunes down to 1!
	if _, err := m.RunBackup("SimPass!2026", "pol-prune", "test", "unit"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RunBackup("SimPass!2026", "pol-prune", "test", "unit"); err != nil {
		t.Fatal(err)
	}
	m.runDueJobs(time.Now().UTC())
	testsim.Eventually(t, 3*time.Second, func() bool {
		list, _ := m.ListArchives()
		cnt := 0
		for _, a := range list {
			if a.PolicyID == "pol-prune" {
				cnt++
			}
		}
		return cnt == 1
	}, "expected runDueJobs + pruneArchives to retain exactly 1 archive for pol-prune")
}

func TestHumanizeCronSchedulesAndShellAllowPaths(t *testing.T) {
	restore := SetEncIterationsForTest(1000)
	defer restore()

	// Exercise all HumanizeCron branches.
	for _, tc := range []struct {
		expr string
		want string
	}{
		{"* * * * *", "每分钟"},
		{"*/5 * * * *", "每 5 分钟"},
		{"0 */2 * * *", "每 2 小时"},
		{"0 * * * *", "每小时整点"},
		{"30 3 * * *", "每天 03:30 UTC"},
		{"0 3 * * 1", "0 3 * * 1 (UTC)"},
		{"bad", "bad"},
	} {
		if got := HumanizeCron(tc.expr); got != tc.want {
			t.Errorf("HumanizeCron(%q) = %q, want %q", tc.expr, got, tc.want)
		}
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()

	// Enable shell tasks (both startup flag and settings.AllowShell).
	m.SetAllowShell(true)
	settings, err := st.LoadSettings()
	if err != nil {
		t.Fatal(err)
	}
	settings.AllowShell = true
	if _, _, err := st.SaveSettings(settings, "admin", "unit"); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// 1. Shell pipeline command with AllowShell=true.
	tPipe, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Pipe echo", TaskType: TaskTypeShell, CronExpr: "0 * * * *", Command: "echo keel-ok | cat", Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := m.RunScheduleNow(ctx, tPipe.ID, "admin", "unit"); err != nil || out != "keel-ok" {
		t.Fatalf("shell pipeline failed: out=%q err=%v", out, err)
	}

	// 2. Built-in `keel backup` shell command.
	tKeelBkp, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Built-in backup", TaskType: TaskTypeShell, CronExpr: "0 2 * * *", Command: "keel backup", Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := m.RunScheduleNow(ctx, tKeelBkp.ID, "admin", "unit"); err != nil || !strings.Contains(out, "created backup") {
		t.Fatalf("keel backup task failed: out=%q err=%v", out, err)
	}

	// 3. Failing shell command records non-zero exit code.
	tFail, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Failing cmd", TaskType: TaskTypeShell, CronExpr: "0 2 * * *", Command: "false", Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.RunScheduleNow(ctx, tFail.ID, "admin", "unit"); err == nil {
		t.Fatal("expected error from failing shell task")
	}

	// 4. ListSchedules merges runtime state & NextRunAt, then DeleteSchedule removes cleanly.
	scheds, err := m.ListSchedules()
	if err != nil || len(scheds) != 3 {
		t.Fatalf("ListSchedules failed: len=%d err=%v", len(scheds), err)
	}
	if scheds[0].RunCount != 1 || scheds[0].NextRunAt == nil {
		t.Fatalf("expected runtime state & NextRunAt merged: %+v", scheds[0])
	}
	if err := m.DeleteSchedule(tFail.ID, "admin", "unit"); err != nil {
		t.Fatalf("DeleteSchedule failed: %v", err)
	}
	if err := m.DeleteSchedule("nonexistent-sched", "admin", "unit"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting unknown schedule, got %v", err)
	}

	// 5. Missing hooks return clear errors for backup_db & renew_ssl.
	tDB, _, _ := m.SaveSchedule(model.ScheduleTask{
		Name: "DB no hook", TaskType: TaskTypeBackupDB, CronExpr: "0 3 * * *",
		TaskParams: map[string]string{"conn_id": "c1", "db": "app"}, Enabled: true,
	}, "admin", "unit")
	if _, err := m.RunScheduleNow(ctx, tDB.ID, "admin", "unit"); err == nil {
		t.Fatal("expected error when DBDumper hook is nil")
	}
	tSSL, _, _ := m.SaveSchedule(model.ScheduleTask{
		Name: "SSL no hook", TaskType: TaskTypeRenewSSL, CronExpr: "0 3 * * *", Enabled: true,
	}, "admin", "unit")
	if _, err := m.RunScheduleNow(ctx, tSSL.ID, "admin", "unit"); err == nil {
		t.Fatal("expected error when SSLRenewer hook is nil")
	}
	if _, err := m.RunScheduleNow(ctx, "missing-sched", "admin", "unit"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown schedule, got %v", err)
	}

	// 6. ValidateS3Config negative edge cases.
	for _, bad := range []S3Config{
		{Enabled: true, Endpoint: "ftp://bad", Bucket: "b", AccessKeyID: "ak", SecretKeyName: "sk"},
		{Enabled: true, Endpoint: "https://s3.example.com", Bucket: "BAD_BUCKET!", AccessKeyID: "ak", SecretKeyName: "sk"},
		{Enabled: true, Endpoint: "https://s3.example.com", Bucket: "valid-bucket", AccessKeyID: "", SecretKeyName: "sk"},
		{Enabled: true, Endpoint: "https://s3.example.com", Bucket: "valid-bucket", AccessKeyID: "ak", SecretKeyName: ""},
	} {
		c := bad
		if err := ValidateS3Config(&c); err == nil {
			t.Errorf("ValidateS3Config(%+v) expected error", bad)
		}
	}

	// Verify restore archive rejects missing passphrase cleanly.
	encArch, err := m.RunBackup("Pass123!", "pol-default", "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PreviewRestore(encArch.ID, ""); err == nil {
		t.Fatal("expected PreviewRestore without passphrase to fail on encrypted archive")
	}
	if _, err := os.Stat(filepath.Join(st.DataDir(), "backups", "archives", encArch.Filename)); err != nil {
		t.Fatal(err)
	}
}

func TestBackupTarValidationLegacyV1HooksAndS3EdgeCases(t *testing.T) {
	restore := SetEncIterationsForTest(1000)
	defer restore()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()

	// Seed a single file and a subdirectory for streamTarGz single-file & excluded-path coverage.
	if _, err := st.AtomicWrite("sites/keep.json", `{"name":"keep"}`+"\n", store.WriteMeta{Target: "sites/keep.json"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.SavePolicies([]model.BackupPolicy{
		{
			ID:           "pol-mixed",
			Name:         "Mixed Paths",
			Target:       "local",
			ScheduleCron: "0 3 * * *",
			IncludePaths: []string{"sites/keep.json", "auth", "backups", "does-not-exist"},
			Enabled:      true,
		},
	}, "admin", "unit"); err != nil {
		t.Fatal(err)
	}
	plainArch, err := m.RunBackup("", "pol-mixed", "admin", "unit")
	if err != nil || plainArch.ID == "" {
		t.Fatalf("RunBackup pol-mixed failed: %+v err=%v", plainArch, err)
	}
	// Restore plain archive via RestoreArchive.
	if _, err := st.AtomicWrite("sites/keep.json", "CHANGED\n", store.WriteMeta{Target: "sites/keep.json"}); err != nil {
		t.Fatal(err)
	}
	if n, _, err := m.RestoreArchive(plainArch.ID, "", "admin", "unit"); err != nil || n < 1 {
		t.Fatalf("RestoreArchive plain failed: n=%d err=%v", n, err)
	}
	if got, _ := st.ReadFile("sites/keep.json"); got != "{\"name\":\"keep\"}\n" {
		t.Fatalf("plain restore content mismatch: %q", got)
	}

	// Legacy KEELENC1 archive opened via openArchiveTarGzReader & PreviewRestore / VerifyArchive / stageValidatedArchive.
	var gzBuf bytes.Buffer
	gw := newGzipTarForTest(t, []testTarEntry{
		{Name: "sites/", Typeflag: '5'},
		{Name: "sites/v1.json", Body: `{"v":1}` + "\n"},
	})
	gzBuf.Write(gw)
	v1Blob, err := encryptAESGCMV1(gzBuf.Bytes(), "V1Pass!")
	if err != nil {
		t.Fatal(err)
	}
	bDir, _ := st.SafePath("backups/archives")
	_ = os.MkdirAll(bDir, 0o700)
	v1Path := filepath.Join(bDir, "legacy-v1.kenc")
	if err := os.WriteFile(v1Path, v1Blob, 0o600); err != nil {
		t.Fatal(err)
	}
	v1Arch := model.BackupArchive{ID: "v1-id", Filename: "legacy-v1.kenc", Encrypted: true}
	r, closeFn, err := openArchiveTarGzReader(v1Arch, v1Path, "V1Pass!")
	if err != nil {
		t.Fatalf("openArchiveTarGzReader KEELENC1 failed: %v", err)
	}
	files, valErr := m.validateTarGzStream(r)
	closeFn()
	if valErr != nil || len(files) != 1 || files[0] != "sites/v1.json" {
		t.Fatalf("validateTarGzStream KEELENC1 failed: files=%v err=%v", files, valErr)
	}
	// Wrong passphrase / empty passphrase / bad header on encrypted archive.
	if _, _, err := openArchiveTarGzReader(v1Arch, v1Path, ""); err == nil {
		t.Fatal("expected error for empty passphrase")
	}
	if _, _, err := openArchiveTarGzReader(v1Arch, v1Path, "WrongPass"); err == nil {
		t.Fatal("expected error for wrong V1 passphrase")
	}
	badMagicPath := filepath.Join(bDir, "bad-magic.kenc")
	_ = os.WriteFile(badMagicPath, []byte("BADMAGIC12345678"), 0o600)
	if _, _, err := openArchiveTarGzReader(model.BackupArchive{Encrypted: true}, badMagicPath, "Pass"); err == nil {
		t.Fatal("expected error for invalid encrypted magic")
	}

	// Reject forbidden tar entries in both validateTarGzStream and stageValidatedArchive:
	// symlink, absolute path, auth/, secrets/, backups/archives/, traversal, and corrupt gzip.
	badTars := []struct {
		name    string
		entries []testTarEntry
	}{
		{"symlink", []testTarEntry{{Name: "sites/link", Typeflag: '2', Linkname: "/etc/passwd"}}},
		{"absolute", []testTarEntry{{Name: "/etc/passwd", Body: "x"}}},
		{"auth_dir", []testTarEntry{{Name: "auth/users.json", Body: "{}"}}},
		{"secrets_dir", []testTarEntry{{Name: "secrets/vault.enc", Body: "{}"}}},
		{"backups_archives", []testTarEntry{{Name: "backups/archives/evil.tar.gz", Body: "x"}}},
		{"traversal", []testTarEntry{{Name: "sites/../../etc/shadow", Body: "x"}}},
	}
	for _, bt := range badTars {
		blob := newGzipTarForTest(t, bt.entries)
		p := filepath.Join(bDir, "bad-"+bt.name+".tar.gz")
		if err := os.WriteFile(p, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := m.validateTarGzStream(bytes.NewReader(blob)); err == nil {
			t.Errorf("validateTarGzStream(%s) expected rejection", bt.name)
		}
		if _, _, _, err := m.stageValidatedArchive(model.BackupArchive{ID: bt.name, Filename: filepath.Base(p)}, p, ""); err == nil {
			t.Errorf("stageValidatedArchive(%s) expected rejection", bt.name)
		}
	}
	// Corrupt gzip & missing archive file rejected in both validateTarGzStream and stageValidatedArchive.
	if _, err := m.validateTarGzStream(bytes.NewReader([]byte("not-gzip"))); err == nil {
		t.Fatal("expected corrupt gzip rejected")
	}
	corruptGzPath := filepath.Join(bDir, "corrupt.tar.gz")
	_ = os.WriteFile(corruptGzPath, []byte("not-gzip"), 0o600)
	if _, _, _, err := m.stageValidatedArchive(model.BackupArchive{ID: "cg", Filename: "corrupt.tar.gz"}, corruptGzPath, ""); err == nil {
		t.Fatal("expected corrupt gzip rejected in stageValidatedArchive")
	}
	// Stage & restore a valid KEELENC1 archive end-to-end.
	if staged, stagedFiles, clean, err := m.stageValidatedArchive(v1Arch, v1Path, "V1Pass!"); err != nil || len(stagedFiles) != 1 {
		t.Fatalf("stageValidatedArchive KEELENC1 failed: files=%v err=%v", stagedFiles, err)
	} else {
		nRestored, cErr := m.commitStagedRestore(v1Arch, staged, "admin", "unit")
		clean()
		if cErr != nil || nRestored != 1 {
			t.Fatalf("commitStagedRestore KEELENC1 failed: n=%d err=%v", nRestored, cErr)
		}
	}

	// Batch restore with 38 files (> batchOpLimit=32) exercises multi-batch flush in commitStagedRestore.
	batchEntries := make([]testTarEntry, 0, 38)
	for i := 0; i < 38; i++ {
		batchEntries = append(batchEntries, testTarEntry{
			Name: "sites/batch-" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + ".json",
			Body: `{"ok":true}` + "\n",
		})
	}
	batchBlob := newGzipTarForTest(t, batchEntries)
	batchPath := filepath.Join(bDir, "batch38.tar.gz")
	if err := os.WriteFile(batchPath, batchBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	batchArch := model.BackupArchive{ID: "batch38", Filename: "batch38.tar.gz"}
	if staged, stagedFiles, clean, err := m.stageValidatedArchive(batchArch, batchPath, ""); err != nil || len(stagedFiles) != 38 {
		t.Fatalf("stageValidatedArchive batch38 failed: len=%d err=%v", len(stagedFiles), err)
	} else {
		nRestored, cErr := m.commitStagedRestore(batchArch, staged, "admin", "unit")
		clean()
		if cErr != nil || nRestored != 38 {
			t.Fatalf("commitStagedRestore batch38 failed: n=%d err=%v", nRestored, cErr)
		}
	}

	// VerifyArchive / PreviewRestore / RestoreArchive error branches + idempotent encrypt Close.
	if ok, _, err := m.VerifyArchive("nonexistent-id", ""); err == nil || ok {
		t.Fatalf("expected error on VerifyArchive missing ID, got ok=%v err=%v", ok, err)
	}
	if _, err := m.PreviewRestore("nonexistent-id", ""); err == nil {
		t.Fatal("expected error on PreviewRestore missing ID")
	}
	if _, _, err := m.RestoreArchive("nonexistent-id", "", "admin", "unit"); err == nil {
		t.Fatal("expected error on RestoreArchive missing ID")
	}
	if _, _, err := m.SavePolicies([]model.BackupPolicy{{ID: "bad-pol", Name: "Bad", ScheduleCron: "not-a-cron", Enabled: true}}, "admin", "unit"); err == nil {
		t.Fatal("expected SavePolicies invalid cron error")
	}
	var ewBuf bytes.Buffer
	ew, err := newChunkedEncryptWriter(&ewBuf, "CloseTwice!")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ew.Write([]byte("hi"))
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatalf("expected second chunkedEncryptWriter.Close() idempotent, got %v", err)
	}

	// Custom SiteBackupper & LogCleaner hooks + ListScheduleRuns edge cases.
	m.SetTaskHooks(TaskHooks{
		SiteBackupper: func(ctx context.Context, siteName string) (string, error) {
			return "hook backed up " + siteName, nil
		},
		LogCleaner: func(ctx context.Context, maxAgeDays int) (string, error) {
			return "hook cleaned logs", nil
		},
	})
	tSite, _, _ := m.SaveSchedule(model.ScheduleTask{
		Name: "Hook site", TaskType: TaskTypeBackupSiteConfig, CronExpr: "0 2 * * *",
		TaskParams: map[string]string{"site": "keep"}, Enabled: true,
	}, "admin", "unit")
	if out, err := m.RunScheduleNow(context.Background(), tSite.ID, "admin", "unit"); err != nil || out != "hook backed up keep" {
		t.Fatalf("SiteBackupper hook failed: out=%q err=%v", out, err)
	}
	tClean, _, _ := m.SaveSchedule(model.ScheduleTask{
		Name: "Hook clean", TaskType: TaskTypeCleanKeelLogs, CronExpr: "0 3 * * *",
		TaskParams: map[string]string{"max_age_days": "14"}, Enabled: true,
	}, "admin", "unit")
	if out, err := m.RunScheduleNow(context.Background(), tClean.ID, "admin", "unit"); err != nil || out != "hook cleaned logs" {
		t.Fatalf("LogCleaner hook failed: out=%q err=%v", out, err)
	}
	if runs, err := m.ListScheduleRuns("no-such-task", 0); err != nil || len(runs) != 0 {
		t.Fatalf("expected empty runs for unknown task, got %+v err=%v", runs, err)
	}
	if runs, err := m.ListScheduleRuns(tSite.ID, 1); err != nil || len(runs) != 1 {
		t.Fatalf("expected 1 run for tSite, got %+v err=%v", runs, err)
	}

	// Fallback execBackupSiteTask on nonexistent site returns error.
	m.SetTaskHooks(TaskHooks{})
	tMissSite, _, _ := m.SaveSchedule(model.ScheduleTask{
		Name: "Miss site", TaskType: TaskTypeBackupSiteConfig, CronExpr: "0 2 * * *",
		TaskParams: map[string]string{"site": "ghost-site"}, Enabled: true,
	}, "admin", "unit")
	if _, err := m.RunScheduleNow(context.Background(), tMissSite.ID, "admin", "unit"); err == nil {
		t.Fatal("expected error backing up nonexistent site config")
	}

	// S3 client helpers: empty prefix, invalid keys, NewS3Client errors, redactErr, RestoreFromS3 wrapper error.
	if _, err := NewS3Client(S3Config{Enabled: false}, "sec", nil); err == nil {
		t.Fatal("expected error for incomplete disabled S3Config")
	}
	if _, err := NewS3Client(S3Config{Enabled: true, Endpoint: "https://s3.example.com", Bucket: "bkt", AccessKeyID: "ak", SecretKeyName: "sk"}, "", nil); err == nil {
		t.Fatal("expected error for empty secret")
	}
	clNoPrefix, err := NewS3Client(S3Config{
		Enabled: true, Endpoint: "https://s3.example.com", Region: "us-east-1",
		Bucket: "bkt", AccessKeyID: "AK1", SecretKeyName: "sk", UsePathStyle: true,
	}, "SUPER_SECRET_KEY", &http.Client{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if k := clNoPrefix.fullKey("file.tar.gz"); k != "file.tar.gz" {
		t.Fatalf("fullKey empty prefix unexpected: %q", k)
	}
	if p := clNoPrefix.fullPrefix(""); p != "" {
		t.Fatalf("fullPrefix empty unexpected: %q", p)
	}
	if p := clNoPrefix.fullPrefix("sub"); p != "sub" {
		t.Fatalf("fullPrefix sub unexpected: %q", p)
	}
	if _, err := clNoPrefix.validateObjectKey("../escape"); !errors.Is(err, ErrInvalidS3Key) {
		t.Fatalf("expected ErrInvalidS3Key for traversal key, got %v", err)
	}
	if err := clNoPrefix.DeleteObject(context.Background(), "../escape"); !errors.Is(err, ErrInvalidS3Key) {
		t.Fatalf("expected ErrInvalidS3Key on DeleteObject traversal, got %v", err)
	}
	if pruned, err := clNoPrefix.PruneRemoteArchives(context.Background(), 0); err != nil || len(pruned) != 0 {
		t.Fatalf("expected no-op PruneRemoteArchives(0), got %v err=%v", pruned, err)
	}
	if red := clNoPrefix.redactErr(errors.New("AWS4-HMAC-SHA256 Credential=AK1/date Signature=deadbeef SUPER_SECRET_KEY")).Error(); strings.Contains(red, "SUPER_SECRET_KEY") || strings.Contains(red, "deadbeef") {
		t.Fatalf("redactErr leaked secret/signature: %q", red)
	}
	if _, err := m.RestoreFromS3(context.Background(), "bad-key", true); err == nil {
		t.Fatal("expected RestoreFromS3 error when unconfigured")
	}

	// Extra ValidateS3Config branches (http disallowed without AllowInsecureHTTP, prefix traversal, malformed URL).
	for _, bad := range []S3Config{
		{Enabled: true, Endpoint: "http://plain.example.com", Bucket: "bkt", AccessKeyID: "ak", SecretKeyName: "sk"},
		{Enabled: true, Endpoint: "https://s3.example.com", Bucket: "bkt", Prefix: "../bad", AccessKeyID: "ak", SecretKeyName: "sk"},
		{Enabled: true, Endpoint: "://bad", Bucket: "bkt", AccessKeyID: "ak", SecretKeyName: "sk"},
		{Enabled: true, Endpoint: "https://", Bucket: "bkt", AccessKeyID: "ak", SecretKeyName: "sk"},
	} {
		c := bad
		if err := ValidateS3Config(&c); err == nil {
			t.Errorf("ValidateS3Config(%+v) expected error", bad)
		}
	}
	if _, err := m.SaveS3Config(S3Config{Enabled: true, Endpoint: "ftp://bad"}); err == nil {
		t.Fatal("expected SaveS3Config validation error")
	}

	// Extra schedule validation & url_curl error path (HTTP 503 + invalid method + oversized body).
	for _, badTask := range []model.ScheduleTask{
		{Name: "bad-method", TaskType: TaskTypeURLCurl, CronExpr: "0 3 * * *", TaskParams: map[string]string{"url": "https://example.com", "method": "TRACE"}},
		{Name: "big-body", TaskType: TaskTypeURLCurl, CronExpr: "0 3 * * *", TaskParams: map[string]string{"url": "https://example.com", "method": "POST", "body": strings.Repeat("x", 65*1024)}},
		{Name: "empty-site", TaskType: TaskTypeBackupSiteConfig, CronExpr: "0 3 * * *", TaskParams: map[string]string{"site": ""}},
		{Name: "empty-cmd", TaskType: TaskTypeShell, CronExpr: "0 3 * * *", Command: ""},
	} {
		if _, _, err := m.SaveSchedule(badTask, "admin", "unit"); err == nil {
			t.Errorf("expected SaveSchedule rejection for %s", badTask.Name)
		}
	}
	m.SetTaskHooks(TaskHooks{HTTPClient: &http.Client{Transport: &mockCronRT{status: 503}}})
	t503, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Hook 503", TaskType: TaskTypeURLCurl, CronExpr: "0 3 * * *",
		TaskParams: map[string]string{"url": "https://example.com/down", "method": "GET"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.RunScheduleNow(context.Background(), t503.ID, "admin", "unit"); err == nil {
		t.Fatal("expected url_curl HTTP 503 error")
	}

	// VerifyArchive + PreviewRestore + verifyFileSHA256 mismatch detection + tampered archive check.
	if err := verifyFileSHA256(batchPath, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected verifyFileSHA256 mismatch error")
	}
	if err := verifyFileSHA256(filepath.Join(bDir, "missing.tar.gz"), "abc"); err == nil {
		t.Fatal("expected verifyFileSHA256 missing file error")
	}
	// Chunked decrypt & legacy V1 negative branches.
	if _, err := newChunkedDecryptReader(bytes.NewReader([]byte("short")), "pass"); err == nil {
		t.Fatal("expected truncated KEELENC2 header error")
	}
	var zeroChunkHdr [encSaltSize + encNoncePrefix + 4]byte
	if _, err := newChunkedDecryptReader(bytes.NewReader(zeroChunkHdr[:]), "pass"); err == nil {
		t.Fatal("expected invalid chunk size 0 error")
	}
	if _, err := decryptAESGCMV1([]byte("short"), "pass"); err == nil {
		t.Fatal("expected invalid KEELENC1 header error")
	}

	// AutoUploadS3 end-to-end during RunBackup against testsim S3 server (with AllowInsecureHTTP).
	s3Auto := testsim.NewS3Server(t)
	s3Auto.EnsureBucket("auto-bkt")
	_ = st.SetSecret("s3_auto_sec", "AUTO_SECRET")
	if _, err := m.SaveS3Config(S3Config{
		Enabled:           true,
		Endpoint:          s3Auto.URL(),
		Region:            "us-east-1",
		Bucket:            "auto-bkt",
		Prefix:            "auto",
		AccessKeyID:       "AUTO_AK",
		SecretKeyName:     "s3_auto_sec",
		UsePathStyle:      true,
		AllowInsecureHTTP: true,
		AutoUploadS3:      true,
		RetentionCount:    1,
	}); err != nil {
		t.Fatal(err)
	}
	// RunBackup with clean default paths invokes maybeAutoUploadS3 internally.
	autoArch, err := m.RunBackup("", "", "admin", "unit")
	if err != nil {
		t.Fatalf("RunBackup with AutoUploadS3 failed: %v", err)
	}
	if prev, err := m.PreviewRestore(autoArch.ID, ""); err != nil || prev.FileCount == 0 {
		t.Fatalf("PreviewRestore plain failed: %+v err=%v", prev, err)
	}
	// DownloadS3ArchiveToFile size cap rejection + plain archive S3 dry-run & live restore.
	httpCl := &http.Client{Timeout: 5 * time.Second}
	autoObjs, err := m.ListS3Archives(context.Background(), httpCl)
	if err != nil || len(autoObjs) == 0 {
		t.Fatalf("expected auto-uploaded object in S3, got %v err=%v", autoObjs, err)
	}
	var tinyBuf bytes.Buffer
	if _, err := m.DownloadS3Archive(context.Background(), autoObjs[0].Key, &tinyBuf, 8, httpCl); err == nil {
		t.Fatal("expected DownloadS3Archive maxBytes exceeded error")
	}
	if tmpFile, sz, sha, clean, dlErr := m.DownloadS3ArchiveToFile(context.Background(), autoObjs[0].Key, httpCl); dlErr != nil || sz == 0 || len(sha) != 64 {
		t.Fatalf("DownloadS3ArchiveToFile failed: path=%q sz=%d sha=%q err=%v", tmpFile, sz, sha, dlErr)
	} else {
		clean()
	}
	if resPlain, err := m.RestoreFromS3WithOptions(context.Background(), autoObjs[0].Key, "", true, "admin", "unit", httpCl); err != nil || resPlain.Encrypted {
		t.Fatalf("plain S3 dryRun restore failed: %+v err=%v", resPlain, err)
	}
	if resLive, err := m.RestoreFromS3WithOptions(context.Background(), autoObjs[0].Key, "", false, "admin", "unit", httpCl); err != nil || resLive.Restored == 0 {
		t.Fatalf("plain S3 live restore failed: %+v err=%v", resLive, err)
	}
	// Tamper local archive on disk -> VerifyArchive returns ok=false with checksum mismatch detail.
	if abs, err := m.ArchivePath(autoArch.ID); err == nil {
		_ = os.WriteFile(abs, []byte("TAMPERED"), 0o600)
		if ok, detail, err := m.VerifyArchive(autoArch.ID, ""); err != nil || ok || !strings.Contains(strings.ToLower(detail), "mismatch") {
			t.Fatalf("expected VerifyArchive tamper failure (ok=false), got ok=%v detail=%q err=%v", ok, detail, err)
		}
		if _, _, _, err := m.stageValidatedArchive(autoArch, abs, ""); err == nil {
			t.Fatal("expected stageValidatedArchive SHA256 mismatch error")
		}
	}

	// execBackupSiteTask fallback with both site JSON and reverse-proxy config.
	if _, err := st.AtomicWrite("reverse-proxy/sites/keep.conf", "keep.test {}\n", store.WriteMeta{Target: "proxy:keep"}); err != nil {
		t.Fatal(err)
	}
	tSiteConf, _, _ := m.SaveSchedule(model.ScheduleTask{
		Name: "Fallback site backup", TaskType: TaskTypeBackupSiteConfig, CronExpr: "0 2 * * *",
		TaskParams: map[string]string{"site": "keep"}, Enabled: true,
	}, "admin", "unit")
	if out, err := m.RunScheduleNow(context.Background(), tSiteConf.ID, "admin", "unit"); err != nil || !strings.Contains(out, "keep") {
		t.Fatalf("execBackupSiteTask fallback failed: out=%q err=%v", out, err)
	}

	// resolveScheduledPassphrase KEEL_BACKUP_KEY env fallback when vault secret absent.
	_ = st.DeleteSecret(defaultPassSecretKey)
	t.Setenv("KEEL_BACKUP_KEY", "EnvPass!2026")
	if got := m.resolveScheduledPassphrase(); got != "EnvPass!2026" {
		t.Fatalf("expected KEEL_BACKUP_KEY fallback, got %q", got)
	}

	// S3 GetObject invalid key + httpError XML/plain formatting + firstNonNil.
	if _, err := clNoPrefix.GetObject(context.Background(), "../escape", &tinyBuf, 1024); !errors.Is(err, ErrInvalidS3Key) {
		t.Fatalf("expected ErrInvalidS3Key on GetObject traversal, got %v", err)
	}
	if xmlErr := clNoPrefix.httpError("GET", 404, []byte("<Error><Code>NoSuchKey</Code><Message>missing key</Message></Error>")); !strings.Contains(xmlErr.Error(), "NoSuchKey") {
		t.Fatalf("expected parsed XML S3 error, got %v", xmlErr)
	}
	if plainErr := clNoPrefix.httpError("PUT", 500, []byte("plain error")); !strings.Contains(plainErr.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 S3 error, got %v", plainErr)
	}
	if firstNonNil(nil, errors.New("boom")) == nil || firstNonNil(nil, nil) != nil {
		t.Fatal("firstNonNil edge case failed")
	}

	// chunkedDecryptReader read-time error branches: missing EOF, oversized ctLen, truncated chunk, wrong passphrase.
	var validEnc bytes.Buffer
	ew2, _ := newChunkedEncryptWriter(&validEnc, "GoodPass!")
	_, _ = ew2.Write([]byte("payload-bytes"))
	_ = ew2.Close()
	encRaw := validEnc.Bytes()
	// Strip 8-byte KEELENC2 magic for newChunkedDecryptReader.
	if dr, err := newChunkedDecryptReader(bytes.NewReader(encRaw[8:]), "WrongPass!"); err == nil {
		var tmp [64]byte
		if _, rErr := dr.Read(tmp[:]); rErr == nil {
			t.Fatal("expected wrong passphrase decrypt error")
		}
	}
	// Truncate right after header (missing EOF length marker).
	hdrEnd := 8 + encSaltSize + encNoncePrefix + 4
	if dr, err := newChunkedDecryptReader(bytes.NewReader(encRaw[8:hdrEnd]), "GoodPass!"); err == nil {
		var tmp [64]byte
		if _, rErr := dr.Read(tmp[:]); rErr == nil {
			t.Fatal("expected missing EOF marker error")
		}
	}
	// Truncate mid-chunk ciphertext.
	if dr, err := newChunkedDecryptReader(bytes.NewReader(encRaw[8:len(encRaw)-6]), "GoodPass!"); err == nil {
		var tmp [64]byte
		if _, rErr := dr.Read(tmp[:]); rErr == nil {
			t.Fatal("expected truncated encrypted chunk error")
		}
	}

	// Fresh store LoadS3Config default (missing file) + UploadArchiveToS3 missing archive ID + closed scheduler guard.
	stEmpty, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stEmpty.Close()
	mEmpty := New(stEmpty)
	if cfgDef, err := mEmpty.LoadS3Config(); err != nil || cfgDef.Enabled {
		t.Fatalf("expected disabled default LoadS3Config on fresh store, got %+v err=%v", cfgDef, err)
	}
	if _, err := mEmpty.UploadArchiveToS3(context.Background(), "no-such-arch", httpCl); err == nil {
		t.Fatal("expected error uploading missing archive ID")
	}
	if _, err := mEmpty.PruneS3Archives(context.Background(), 2, httpCl); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured on PruneS3Archives, got %v", err)
	}
	if err := mEmpty.DeleteS3Object(context.Background(), "k", httpCl); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured on DeleteS3Object, got %v", err)
	}
	if _, err := mEmpty.DownloadS3Archive(context.Background(), "k", &tinyBuf, 1024, httpCl); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured on DownloadS3Archive, got %v", err)
	}
	mEmpty.Close()
	mEmpty.StartScheduler() // closed guard no-op
	if mEmpty.dispatchAsync("closed-job", func(context.Context) {}) {
		t.Fatal("expected dispatchAsync false after Close()")
	}

	// EventCallback + disallowed shell/eval rejection + task validation negative branches.
	var emittedKinds []string
	m.SetEventCallback(func(kind, target, detail string) {
		emittedKinds = append(emittedKinds, kind)
	})
	m.SetAllowShell(false)
	for _, badCmd := range []string{"sh -c id", "python3 -c 'print(1)'", "echo hi; rm -rf /", "line1\nline2"} {
		if err := validateScheduleCommand(badCmd, false); err == nil {
			t.Errorf("validateScheduleCommand(%q, false) expected error", badCmd)
		}
	}
	for _, badT := range []model.ScheduleTask{
		{Name: "bad-db", TaskType: TaskTypeBackupDB, CronExpr: "0 3 * * *", TaskParams: map[string]string{"db": "app"}},
		{Name: "bad-logs", TaskType: TaskTypeCleanKeelLogs, CronExpr: "0 3 * * *", TaskParams: map[string]string{"max_age_days": "0"}},
		{Name: "bad-ssl", TaskType: TaskTypeRenewSSL, CronExpr: "0 3 * * *", TaskParams: map[string]string{"within_days": "500"}},
		{Name: "bad-url", TaskType: TaskTypeURLCurl, CronExpr: "0 3 * * *", TaskParams: map[string]string{"url": "https://a.com\nX-Inject: 1"}},
		{Name: "bad-type", TaskType: "unknown_task_type", CronExpr: "0 3 * * *"},
	} {
		if _, _, err := m.SaveSchedule(badT, "admin", "unit"); err == nil {
			t.Errorf("SaveSchedule(%s) expected error", badT.Name)
		}
	}
	if pols, _, err := m.SavePolicies([]model.BackupPolicy{{Name: "AutoID", ScheduleCron: "0 4 * * *"}}, "admin", "unit"); err != nil || len(pols) != 1 || pols[0].ID == "" {
		t.Fatalf("expected SavePolicies to auto-assign ID, got %+v err=%v", pols, err)
	}
	// Run a previously-saved shell pipeline with AllowShell disabled -> triggers exitCode 126 + emitEvent.
	m.SetAllowShell(true)
	tBlocked, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Blocked later", TaskType: TaskTypeShell, CronExpr: "0 3 * * *", Command: "sh -c true", Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	m.SetAllowShell(false)
	if _, err := m.RunScheduleNow(context.Background(), tBlocked.ID, "admin", "unit"); err == nil {
		t.Fatal("expected exitCode 126 error when AllowShell disabled")
	}
	// Trigger emitEvent via failing schedule run (t503 returns HTTP 503).
	_, _ = m.RunScheduleNow(context.Background(), t503.ID, "admin", "unit")
	if len(emittedKinds) == 0 {
		t.Fatal("expected EventCallback invoked on schedule failure")
	}

	// Fallback execCleanLogsTask (no hook) prunes stale >maxAgeDays files under logs/.
	logsDir, _ := st.SafePath("logs")
	_ = os.MkdirAll(logsDir, 0o700)
	staleLog := filepath.Join(logsDir, "old.log")
	_ = os.WriteFile(staleLog, []byte("stale\n"), 0o600)
	oldTime := time.Now().Add(-60 * 24 * time.Hour)
	_ = os.Chtimes(staleLog, oldTime, oldTime)
	tCleanFallback, _, err := m.SaveSchedule(model.ScheduleTask{
		Name: "Fallback clean logs", TaskType: TaskTypeCleanKeelLogs, CronExpr: "0 4 * * *",
		TaskParams: map[string]string{"max_age_days": "30"}, Enabled: true,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := m.RunScheduleNow(context.Background(), tCleanFallback.ID, "admin", "unit"); err != nil || out == "" {
		t.Fatalf("fallback execCleanLogsTask failed: out=%q err=%v", out, err)
	}

	// Update existing schedule in-place (SaveSchedule update branch) & encrypted RunBackup without passphrase.
	tCleanFallback.Name = "Fallback clean logs (updated)"
	if _, _, err := m.SaveSchedule(tCleanFallback, "admin", "unit"); err != nil {
		t.Fatalf("SaveSchedule update failed: %v", err)
	}
	t.Setenv("KEEL_BACKUP_KEY", "")
	if _, _, err := m.SavePolicies([]model.BackupPolicy{{ID: "pol-enc-req", Name: "EncReq", ScheduleCron: "0 1 * * *", Encrypt: true, Enabled: true}}, "admin", "unit"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RunBackup("", "pol-enc-req", "admin", "unit"); err == nil {
		t.Fatal("expected error running encrypted backup without passphrase")
	}

	// SignS3Request with query params and default payload hash + virtual-host S3Client URL builder.
	reqSig, _ := http.NewRequest(http.MethodGet, "https://s3.example.com/bkt?list-type=2&prefix=a%20b", nil)
	SignS3Request(reqSig, "AK1", "SK1", "us-east-1", "", time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	if reqSig.Header.Get("Authorization") == "" || reqSig.Header.Get("X-Amz-Content-Sha256") != s3EmptyPayloadHash {
		t.Fatalf("unexpected SignS3Request headers: %+v", reqSig.Header)
	}
	if clVH, err := NewS3Client(S3Config{
		Enabled: true, Endpoint: "https://s3.amazonaws.com", Region: "us-east-1",
		Bucket: "my-bucket", AccessKeyID: "AK1", SecretKeyName: "sk", UsePathStyle: false,
	}, "SK1", httpCl); err != nil || !strings.Contains(clVH.buildURL("a/b.tar.gz", nil), "my-bucket.s3.amazonaws.com") {
		t.Fatalf("unexpected virtual-host S3Client: err=%v", err)
	}

	// S3 missing secret in vault path.
	_ = st.DeleteSecret("s3_auto_sec")
	if _, err := m.ListS3Archives(context.Background(), httpCl); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured when S3 vault secret missing, got %v", err)
	}

	// Cron invalid expressions & SetEncIterationsForTest(0) branch & beforeLimit day/hour/min paths.
	if CronMatches("bad expr", time.Now()) {
		t.Fatal("expected CronMatches false on invalid expression")
	}
	if _, err := NextRun("bad expr", time.Now()); err == nil {
		t.Fatal("expected NextRun error on invalid expression")
	}
	// Trigger month/day/hour/minute rollover paths in cron next().
	if _, err := NextRun("0 0 1 1 *", time.Date(2026, 6, 15, 12, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := NextRun("59 23 31 12 *", time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := NextRun("5 0 2 1 *", time.Date(2026, 1, 1, 23, 55, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	r0 := SetEncIterationsForTest(0)
	if encIterCount() != encIterations {
		t.Fatalf("expected SetEncIterationsForTest(0) to use default %d", encIterations)
	}
	r0()
}

type testTarEntry struct {
	Name     string
	Typeflag byte
	Linkname string
	Body     string
}

func newGzipTarForTest(t *testing.T, entries []testTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.Typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.Name,
			Typeflag: tf,
			Linkname: e.Linkname,
			Mode:     0o640,
			Size:     int64(len(e.Body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.Body) > 0 {
			if _, err := tw.Write([]byte(e.Body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
