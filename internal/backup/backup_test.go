package backup

import (
	"context"
	"testing"
	"time"

	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

func TestEncryptedBackupRoundTripAndRestore(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AtomicWrite("sites/demo.json", `{"name":"demo","v":1}`, store.WriteMeta{Target: "site:demo", Author: "t", Source: "api"}); err != nil {
		t.Fatal(err)
	}
	mgr := New(st)
	arch, err := mgr.RunBackup("CorrectHorseBatteryStaple!", "pol-default", "admin", "cli")
	if err != nil || !arch.Encrypted {
		t.Fatalf("expected encrypted backup, got %+v err=%v", arch, err)
	}
	ok, msg, err := mgr.VerifyArchive(arch.ID, "CorrectHorseBatteryStaple!")
	if err != nil || !ok {
		t.Fatalf("expected valid verify, got ok=%v msg=%q err=%v", ok, msg, err)
	}
	ok, _, err = mgr.VerifyArchive(arch.ID, "WrongPassword")
	if err != nil || ok {
		t.Fatalf("expected wrong passphrase rejected, got ok=%v err=%v", ok, err)
	}

	// Mutate file, preview restore, then restore and confirm original content is back + safety backup exists.
	_, _ = st.AtomicWrite("sites/demo.json", `{"name":"demo","v":2}`, store.WriteMeta{Target: "site:demo", Author: "t", Source: "api"})
	prev, err := mgr.PreviewRestore(arch.ID, "CorrectHorseBatteryStaple!")
	if err != nil || prev.FileCount == 0 {
		t.Fatalf("unexpected restore preview: %+v err=%v", prev, err)
	}
	count, safety, err := mgr.RestoreArchive(arch.ID, "CorrectHorseBatteryStaple!", "admin", "web")
	if err != nil || count == 0 || safety.ID == "" {
		t.Fatalf("restore failed: count=%d safety=%+v err=%v", count, safety, err)
	}
	got, err := st.ReadFile("sites/demo.json")
	if err != nil || got != `{"name":"demo","v":1}` {
		t.Fatalf("expected restored v:1, got %q err=%v", got, err)
	}
}

func TestValidateCronAndMatchesAndRun(t *testing.T) {
	if err := ValidateCron("0 3 * * *"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCron("bad cron"); err == nil {
		t.Fatal("expected error for invalid cron")
	}
	ts := time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)
	if !CronMatches("0 3 * * *", ts) {
		t.Fatal("expected 0 3 * * * to match 03:00")
	}
	if !CronMatches("*/15 * * * *", ts) {
		t.Fatal("expected */15 * * * * to match :00")
	}
	if CronMatches("5 3 * * *", ts) {
		t.Fatal("expected 5 3 * * * not to match 03:00")
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := New(st)
	task, _, err := mgr.SaveSchedule(model.ScheduleTask{
		Name: "daily-backup", CronExpr: "0 3 * * *", Command: "keel backup", Enabled: true,
	}, "admin", "api")
	if err != nil {
		t.Fatal(err)
	}
	out, err := mgr.RunScheduleNow(context.Background(), task.ID, "admin", "api")
	if err != nil || out == "" {
		t.Fatalf("RunScheduleNow failed: out=%q err=%v", out, err)
	}
}
