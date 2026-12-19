package backup

import (
	"testing"

	"github.com/keel-panel/keel/internal/store"
)

func TestEncryptedBackupRoundTripAndWrongPassphrase(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AtomicWrite("sites/demo.json", `{"name":"demo"}`, store.WriteMeta{Target: "site:demo", Author: "t", Source: "api"}); err != nil {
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
}

func TestValidateCron(t *testing.T) {
	if err := ValidateCron("0 3 * * *"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCron("bad cron"); err == nil {
		t.Fatal("expected error for invalid cron")
	}
}
