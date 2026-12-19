package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafePathRejectsTraversalAndSymlinkEscape(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(s.DataDir(), "sites", "escape")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{"../etc/passwd", "/etc/passwd", "sites/../../etc/passwd", "sites/escape/secret.txt", "a\x00b"} {
		if _, err := s.SafePath(bad); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("SafePath(%q) expected ErrPathEscape, got %v", bad, err)
		}
	}
}

func TestAtomicWriteRevisionDriftAdoptRollback(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	rev1, err := s.AtomicWrite("sites/demo.json", `{"name":"demo","v":1}`, WriteMeta{
		Target: "site:demo", Summary: "create demo", Author: "tester", Source: "api",
	})
	if err != nil {
		t.Fatal(err)
	}
	rev2, err := s.AtomicWrite("sites/demo.json", `{"name":"demo","v":2}`, WriteMeta{
		Target: "site:demo", Summary: "update demo", Author: "tester", Source: "api",
	})
	if err != nil {
		t.Fatal(err)
	}

	diffText, err := s.DiffRevision(rev2.ID)
	if err != nil || !strings.Contains(diffText, `-"v":1`) && !strings.Contains(diffText, `"v":1`) {
		t.Fatalf("expected unified diff showing change, got %q (err=%v)", diffText, err)
	}

	// Simulate manual SSH edit outside Keel.
	abs, _ := s.SafePath("sites/demo.json")
	if err := os.WriteFile(abs, []byte(`{"name":"demo","v":99}`), 0o640); err != nil {
		t.Fatal(err)
	}
	drifted, err := s.DetectDrift()
	if err != nil || len(drifted) != 1 || drifted[0].Path != "sites/demo.json" {
		t.Fatalf("expected 1 drift item, got %+v (err=%v)", drifted, err)
	}

	if _, err := s.AdoptDrift("sites/demo.json", "ssh-admin", "ssh"); err != nil {
		t.Fatal(err)
	}
	drifted, err = s.DetectDrift()
	if err != nil || len(drifted) != 0 {
		t.Fatalf("expected zero drift after adopt, got %+v (err=%v)", drifted, err)
	}

	// Roll back to rev1.
	if _, err := s.RollbackRevision(rev1.ID, "tester", "api"); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadFile("sites/demo.json")
	if err != nil || got != `{"name":"demo","v":1}` {
		t.Fatalf("expected rollback content v:1, got %q (err=%v)", got, err)
	}

	// Delete preserves rollback snapshot.
	delRev, err := s.DeleteFile("sites/demo.json", WriteMeta{Target: "site:demo", Summary: "delete demo", Author: "tester", Source: "api"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadFile("sites/demo.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	if _, err := s.RollbackRevision(delRev.ID, "tester", "api"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.ReadFile("sites/demo.json")
	if got != `{"name":"demo","v":1}` {
		t.Fatalf("expected delete rollback to restore v:1, got %q", got)
	}

	audit, err := s.ListAudit(20, "")
	if err != nil || len(audit) < 4 {
		t.Fatalf("expected audit events recorded, got %d (err=%v)", len(audit), err)
	}
}

func TestValidateSecretTargetChange(t *testing.T) {
	if err := ValidateSecretTargetChange("https://a.example", "https://b.example", "********", "********"); err == nil {
		t.Fatal("expected error when changing target URL with masked secret")
	}
	if err := ValidateSecretTargetChange("https://a.example", "https://a.example", "********", "********"); err != nil {
		t.Fatalf("unexpected error keeping same URL: %v", err)
	}
	if err := ValidateSecretTargetChange("https://a.example", "https://b.example", "new-secret", "********"); err != nil {
		t.Fatalf("unexpected error supplying new secret: %v", err)
	}
}
