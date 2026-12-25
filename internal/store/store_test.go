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

func TestStoreComprehensiveCoverage(t *testing.T) {
	// Empty dataDir error & NewID / shortHash helpers.
	if _, err := New("   "); err == nil {
		t.Fatal("expected error for empty dataDir")
	}
	if id := NewID("tst"); !strings.HasPrefix(id, "tst_") {
		t.Fatalf("unexpected NewID: %q", id)
	}
	if got := shortHash("abc"); got != "abc" {
		t.Fatalf("shortHash(abc) = %q", got)
	}

	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Git status & IsGitEnabled.
	gitEnabled := st.IsGitEnabled()
	enabled2, lastAt, lastErr := st.GitStatus()
	if enabled2 != gitEnabled {
		t.Fatalf("GitStatus enabled=%v != IsGitEnabled=%v (lastAt=%v lastErr=%q)", enabled2, gitEnabled, lastAt, lastErr)
	}

	// Settings: default load, invalid JSON fallback, clamping, validation errors, and SaveSettings toggling GitSync.
	def, err := st.LoadSettings()
	if err != nil || def.ProxyEngine != "caddy" || def.DeadmanSeconds != 60 {
		t.Fatalf("LoadSettings defaults: %+v err=%v", def, err)
	}
	if _, _, err := st.SaveSettings(model.Settings{ProxyEngine: "haproxy", DeadmanSeconds: 60, Language: "en"}, "a", "api"); err == nil {
		t.Fatal("expected invalid proxy_engine error")
	}
	if _, _, err := st.SaveSettings(model.Settings{ProxyEngine: "caddy", DeadmanSeconds: 5, Language: "en"}, "a", "api"); err == nil {
		t.Fatal("expected invalid deadman_seconds error")
	}
	if _, _, err := st.SaveSettings(model.Settings{ProxyEngine: "caddy", DeadmanSeconds: 60, Language: "en", TrustedProxies: []string{"not-a-cidr"}}, "a", "api"); err == nil {
		t.Fatal("expected invalid trusted_proxies CIDR error")
	}
	// SaveSettings with unknown language and <=0 session TTLs clamps gracefully, and toggles GitSync off then on.
	saved, _, err := st.SaveSettings(model.Settings{
		ProxyEngine: "nginx", DeadmanSeconds: 90, Language: "fr",
		BindAddr: "127.0.0.1:8091", GitSync: false, SessionTTLMinutes: 0, SessionIdleMinutes: 0,
	}, "admin", "api")
	if err != nil || saved.Language != "zh" || saved.SessionTTLMinutes != 24*60 || saved.SessionIdleMinutes != 120 {
		t.Fatalf("unexpected clamped SaveSettings: %+v err=%v", saved, err)
	}
	if st.IsGitEnabled() {
		t.Fatal("expected git disabled after SaveSettings(GitSync=false)")
	}
	// Manually write out-of-range settings JSON to exercise loadSettingsUnlocked clamping branches.
	cfgPath := filepath.Join(st.DataDir(), settingsRelPath)
	if err := os.WriteFile(cfgPath, []byte(`{"proxy_engine":"bogus","deadman_seconds":999,"language":"xx","bind_addr":"","session_ttl_minutes":-1,"session_idle_minutes":-1}`), 0o640); err != nil {
		t.Fatal(err)
	}
	clamped, err := st.LoadSettings()
	if err != nil || clamped.ProxyEngine != "caddy" || clamped.DeadmanSeconds != 60 || clamped.Language != "zh" || clamped.BindAddr != "127.0.0.1:8090" {
		t.Fatalf("loadSettingsUnlocked clamping failed: %+v err=%v", clamped, err)
	}
	if err := os.WriteFile(cfgPath, []byte(`{bad-json`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadSettings(); err == nil {
		t.Fatal("expected LoadSettings error on corrupt JSON")
	}
	// Re-save valid settings with GitSync=true.
	validSet := DefaultSettings()
	validSet.GitSync = true
	if _, _, err := st.SaveSettings(validSet, "admin", "api"); err != nil {
		t.Fatalf("SaveSettings restore: %v", err)
	}

	// WritePrivate / ReadPrivate / RemovePrivate & path escape errors.
	if err := st.WritePrivate("../escape", "x"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on WritePrivate, got %v", err)
	}
	if err := st.RemovePrivate("../escape"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on RemovePrivate, got %v", err)
	}
	if err := st.WritePrivate("certs/private/test.key", "SECRET-KEY"); err != nil {
		t.Fatal(err)
	}
	if got, err := st.ReadPrivate("certs/private/test.key"); err != nil || got != "SECRET-KEY" {
		t.Fatalf("ReadPrivate mismatch: %q err=%v", got, err)
	}
	if err := st.RemovePrivate("certs/private/test.key"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReadPrivate("certs/private/test.key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after RemovePrivate, got %v", err)
	}

	// Secret errors.
	if _, err := st.GetSecret("../bad"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey on GetSecret, got %v", err)
	}
	if _, err := st.GetSecret("missing_key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on GetSecret(missing), got %v", err)
	}
	if err := st.DeleteSecret("../bad"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey on DeleteSecret, got %v", err)
	}
	if st.HasSecret("../bad") {
		t.Fatal("expected HasSecret false on invalid key")
	}

	// AtomicWriteBatchBytes: secret + large (>256 KiB) + regular + no-op elision + overwrite + path escape.
	if _, err := st.AtomicWriteBatchBytes([]WriteOpBytes{{Rel: "../bad", Content: []byte("x")}}, WriteMeta{}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on batch, got %v", err)
	}
	largeContent := []byte(strings.Repeat("L", maxCachedFileBytes+1024))
	batchOps := []WriteOpBytes{
		{Rel: "sites/batch1.json", Content: []byte(`{"b":1}`), Target: "site:batch1"},
		{Rel: "sites/large.txt", Content: largeContent, Target: "site:large"},
		{Rel: "stacks/s1/.env", Content: []byte("K=V\n"), Target: "stack:s1"},
	}
	revs, err := st.AtomicWriteBatchBytes(batchOps, WriteMeta{Author: "tester", Source: "api", Summary: "batch test"})
	if err != nil || len(revs) != 3 {
		t.Fatalf("AtomicWriteBatchBytes failed: len=%d err=%v", len(revs), err)
	}
	// Repeat exact same non-secret write to exercise batch no-op elision.
	revs2, err := st.AtomicWriteBatchBytes([]WriteOpBytes{{Rel: "sites/batch1.json", Content: []byte(`{"b":1}`), Target: "site:batch1"}}, WriteMeta{})
	if err != nil || len(revs2) != 1 || revs2[0].ID != revs[0].ID {
		t.Fatalf("expected batch no-op elision to reuse rev ID %q, got %+v err=%v", revs[0].ID, revs2, err)
	}
	// Overwrite batch1 to exercise prevBlob archival in writeOneBytesNoSync.
	revs3, err := st.AtomicWriteBatchBytes([]WriteOpBytes{{Rel: "sites/batch1.json", Content: []byte(`{"b":2}`), Target: "site:batch1"}}, WriteMeta{})
	if err != nil || len(revs3) != 1 || revs3[0].PrevSHA256 == "" {
		t.Fatalf("expected overwrite prev sha, got %+v err=%v", revs3, err)
	}

	// GetRevision (valid, invalid ID, missing ID), ListRevisions (limit clamp + filter), RollbackRevision errors.
	gotRev, err := st.GetRevision(revs3[0].ID)
	if err != nil || gotRev.Content != `{"b":2}` {
		t.Fatalf("GetRevision mismatch: %+v err=%v", gotRev, err)
	}
	if _, err := st.GetRevision("../evil"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on invalid rev ID, got %v", err)
	}
	if _, err := st.GetRevision("rev_does_not_exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing rev ID, got %v", err)
	}
	if _, err := st.RollbackRevision("rev_does_not_exist", "a", "api"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on RollbackRevision(missing), got %v", err)
	}
	if allRevs, err := st.ListRevisions("", 0); err != nil || len(allRevs) == 0 {
		t.Fatalf("ListRevisions(limit=0): len=%d err=%v", len(allRevs), err)
	}
	if _, err := st.readBlob("not-64-hex"); err == nil {
		t.Fatal("expected readBlob error on short hash")
	}
	if _, err := st.readBlob(strings.Repeat("Z", 64)); err == nil {
		t.Fatal("expected readBlob error on non-lower-hex hash")
	}

	// ListFiles: missing subdir returns empty, existing subdir lists files, path escape rejected.
	if empty, err := st.ListFiles("nonexistent-dir"); err != nil || len(empty) != 0 {
		t.Fatalf("ListFiles(nonexistent): %+v err=%v", empty, err)
	}
	if entries, err := st.ListFiles("sites"); err != nil || len(entries) < 2 {
		t.Fatalf("ListFiles(sites): %+v err=%v", entries, err)
	}
	if _, err := st.ListFiles("../etc"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on ListFiles(../etc), got %v", err)
	}

	// DeleteFile: secret file, missing secret, missing regular, path escape.
	if _, err := st.DeleteFile("../bad", WriteMeta{}); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on DeleteFile, got %v", err)
	}
	if _, err := st.DeleteFile("stacks/s1/.env", WriteMeta{Target: "stack:s1"}); err != nil {
		t.Fatalf("DeleteFile secret failed: %v", err)
	}
	if _, err := st.DeleteFile("stacks/s1/.env", WriteMeta{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing secret, got %v", err)
	}
	if _, err := st.DeleteFile("sites/missing.json", WriteMeta{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing file, got %v", err)
	}

	// DetectDrift cached hit + external deletion drift + AdoptDrift deletion + SyncExpectedHash deletion & secret no-op.
	if _, err := st.DetectDrift(); err != nil {
		t.Fatal(err)
	}
	// Second immediate DetectDrift hits 5s cache.
	if _, err := st.DetectDrift(); err != nil {
		t.Fatal(err)
	}
	batch1Abs, _ := st.SafePath("sites/batch1.json")
	if err := os.Remove(batch1Abs); err != nil {
		t.Fatal(err)
	}
	drifts, err := st.DetectDriftFresh()
	if err != nil || len(drifts) != 1 || drifts[0].ActualSHA256 != "DELETED" {
		t.Fatalf("expected DELETED drift for batch1.json, got %+v err=%v", drifts, err)
	}
	if _, err := st.AdoptDrift("../bad", "a", "ssh"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on AdoptDrift, got %v", err)
	}
	if _, err := st.AdoptDrift("stacks/s1/.env", "a", "ssh"); !errors.Is(err, ErrProtected) {
		t.Fatalf("expected ErrProtected on AdoptDrift secret, got %v", err)
	}
	if delRev, err := st.AdoptDrift("sites/batch1.json", "admin", "ssh"); err != nil || delRev.SHA256 != "" {
		t.Fatalf("AdoptDrift deletion failed: %+v err=%v", delRev, err)
	}
	if err := st.SyncExpectedHash("../bad"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("expected ErrPathEscape on SyncExpectedHash, got %v", err)
	}
	if err := st.SyncExpectedHash("stacks/s1/.env"); err != nil {
		t.Fatalf("SyncExpectedHash secret should be no-op, got %v", err)
	}
	largeAbs, _ := st.SafePath("sites/large.txt")
	if err := os.Remove(largeAbs); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncExpectedHash("sites/large.txt"); err != nil {
		t.Fatalf("SyncExpectedHash deleted file failed: %v", err)
	}

	// Audit edge cases: escaped quotes in metadata/summary, corrupt .index.bin recovery, cold read, RotateAudit no-op & archive pruning.
	if err := st.AppendAudit(model.AuditEvent{
		Actor:    `admin"quoted`,
		Source:   "api",
		Action:   "escape.test",
		Target:   "site:esc",
		Summary:  "line with \"quotes\" and \\backslash\\ and \n newline",
		Metadata: map[string]string{"k\"1": "v\\1", "k2": "v2"},
	}); err != nil {
		t.Fatal(err)
	}
	if rep, err := st.VerifyAuditChainFull(); err != nil || !rep.OK {
		t.Fatalf("VerifyAuditChainFull with escaped JSON failed: %+v err=%v", rep, err)
	}
	// Corrupt .index.bin and verify clean recovery on next store open.
	if err := os.WriteFile(filepath.Join(st.DataDir(), auditIndexRelPath), []byte("corrupt-index-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	st2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if evs, total, err := st2.ListAuditPaged(0, -5, "   "); err != nil || total == 0 || len(evs) == 0 {
		t.Fatalf("reopened ListAuditPaged with clamped limit/offset failed: len=%d total=%d err=%v", len(evs), total, err)
	}
	// RotateAudit below threshold returns false, nil.
	if rotated, err := st2.RotateAudit(100 << 20); err != nil || rotated {
		t.Fatalf("expected RotateAudit below threshold to return false, got %v err=%v", rotated, err)
	}
	// Cold read on fresh store with externally written audit log (no prior AppendAudit).
	dirCold := t.TempDir()
	stCold, err := New(dirCold)
	if err != nil {
		t.Fatal(err)
	}
	defer stCold.Close()
	if rotated, err := stCold.RotateAudit(1); err != nil || rotated {
		t.Fatalf("RotateAudit on missing file expected false/nil, got %v err=%v", rotated, err)
	}
	if evs, total, err := stCold.ListAuditPaged(10, 0, ""); err != nil || total != 0 || len(evs) != 0 {
		t.Fatalf("ListAuditPaged on missing file expected empty, got len=%d total=%d err=%v", len(evs), total, err)
	}
	if err := os.WriteFile(filepath.Join(stCold.DataDir(), auditRelPath), []byte("{\"id\":\"aud_ext\",\"actor\":\"ext\",\"action\":\"ext.op\",\"target\":\"t\",\"status\":\"ok\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if evs, total, err := stCold.ListAuditPaged(10, 0, ""); err != nil || total != 1 || len(evs) != 1 || evs[0].ID != "aud_ext" {
		t.Fatalf("cold load ListAuditPaged failed: %+v total=%d err=%v", evs, total, err)
	}
}
