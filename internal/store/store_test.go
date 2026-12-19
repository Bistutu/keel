package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/model"
)

func TestSafePathRejectsTraversalAndSymlinkEscape(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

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

func TestFilePolicyAndListFilesHidesInternalDirs(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	for _, bad := range []string{
		"./auth/admin.json",
		"sites/../auth/tokens.json",
		"secrets/webhook.secret",
		"plans/p1.json",
		"revisions/manifest.json",
		"audit/events.jsonl",
		"settings/config.json",
		"../outside.txt",
	} {
		if !IsProtectedRel(bad) {
			t.Errorf("expected IsProtectedRel(%q) == true", bad)
		}
		if IsEditableRel(bad) {
			t.Errorf("expected IsEditableRel(%q) == false", bad)
		}
	}
	if !IsSecretRel("stacks/app/.env") || !IsSecretRel("./auth/admin.json") || !IsSecretRel("certs/private/site.key") {
		t.Fatal("expected env/auth/key paths to be marked secret")
	}
	if !IsEditableRel("sites/demo.json") || !IsEditableRel("stacks/web/compose.yaml") {
		t.Fatal("expected normal site/stack configs to be editable")
	}

	entries, err := s.ListFiles("")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name == "auth" || e.Name == "secrets" || e.Name == "revisions" || e.Name == ".git" {
			t.Fatalf("ListFiles leaked internal dir %q", e.Name)
		}
	}
}

func TestSecretVaultAndNoSecretBlobs(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.SetSecret("webhook_secret", "super-secret-value"); err != nil {
		t.Fatal(err)
	}
	if !s.HasSecret("webhook_secret") {
		t.Fatal("expected HasSecret true")
	}
	got, err := s.GetSecret("webhook_secret")
	if err != nil || got != "super-secret-value" {
		t.Fatalf("GetSecret mismatch: %q err=%v", got, err)
	}
	if err := s.SetSecret("../evil", "x"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey, got %v", err)
	}

	// Secret .env files must NOT produce revision blobs or manifest entries.
	if _, err := s.AtomicWrite("stacks/demo/.env", "API_KEY=topsecret\n", WriteMeta{Target: "stack:demo"}); err != nil {
		t.Fatal(err)
	}
	blobs, _ := os.ReadDir(filepath.Join(s.DataDir(), "revisions", "blobs"))
	if len(blobs) != 0 {
		t.Fatalf("expected 0 revision blobs for .env secret, got %d", len(blobs))
	}
	if err := s.DeleteSecret("webhook_secret"); err != nil {
		t.Fatal(err)
	}
	if s.HasSecret("webhook_secret") {
		t.Fatal("expected HasSecret false after delete")
	}
}

func TestAtomicWriteRevisionDriftAdoptRollbackAndPrune(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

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
	if err != nil || !strings.Contains(diffText, `"v":1`) {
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

	if _, err := s.RollbackRevision(rev1.ID, "tester", "api"); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadFile("sites/demo.json")
	if err != nil || got != `{"name":"demo","v":1}` {
		t.Fatalf("expected rollback content v:1, got %q (err=%v)", got, err)
	}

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

	// Prune keeps newest per target and GCs orphan blobs safely.
	deleted, err := s.PruneRevisions(1)
	if err != nil || deleted < 1 {
		t.Fatalf("expected pruned revisions >= 1, got %d err=%v", deleted, err)
	}
	revs, err := s.ListRevisions("site:demo", 20)
	if err != nil || len(revs) != 1 {
		t.Fatalf("expected 1 revision kept after prune, got %d err=%v", len(revs), err)
	}

	// Batch write + paged audit + rotation.
	if _, err := s.AtomicWriteBatch([]WriteOp{
		{Rel: "sites/a.json", Content: `{"a":1}`, Target: "site:a"},
		{Rel: "sites/b.json", Content: `{"b":2}`, Target: "site:b"},
	}, WriteMeta{Author: "tester", Source: "api", Summary: "batch sites"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		_ = s.AppendAudit(model.AuditEvent{Actor: "tester", Action: "test.ev", Target: fmt.Sprintf("t-%d", i), Summary: strings.Repeat("x", 200)})
	}
	page1, total, err := s.ListAuditPaged(3, 0, "test.ev")
	if err != nil || total != 10 || len(page1) != 3 {
		t.Fatalf("unexpected paged audit: len=%d total=%d err=%v", len(page1), total, err)
	}
	tail, _, err := s.ListAuditPaged(3, 0, "")
	if err != nil || len(tail) != 3 {
		t.Fatalf("unexpected tail audit: len=%d err=%v", len(tail), err)
	}
	rotated, err := s.RotateAudit(1024)
	if err != nil || !rotated {
		t.Fatalf("expected audit log rotation, got rotated=%v err=%v", rotated, err)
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
