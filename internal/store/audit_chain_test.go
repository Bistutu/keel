package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

func readAuditLines(t *testing.T, st *Store) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(st.DataDir(), auditRelPath))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	trimmed := strings.TrimRight(string(raw), "\n")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func writeAuditLines(t *testing.T, st *Store, lines []string) {
	t.Helper()
	abs := filepath.Join(st.DataDir(), auditRelPath)
	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
		t.Fatalf("write audit log: %v", err)
	}
}

func TestAuditChainEmptyAndLegacyPrefix(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Empty/missing log is OK.
	rep, err := st.VerifyAuditChain()
	if err != nil || !rep.OK || rep.TotalEvents != 0 || rep.ChainedEvents != 0 || rep.LegacyUnhashedEvents != 0 || rep.HeadHash != "" {
		t.Fatalf("expected OK empty report, got rep=%+v err=%v", rep, err)
	}

	// Write two legacy unhashed events.
	legacy1, _ := json.Marshal(model.AuditEvent{
		ID: "aud-leg-1", Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Actor: "admin", Source: "web", Action: "login", Target: "admin", Status: "ok", Summary: "legacy 1",
	})
	legacy2, _ := json.Marshal(model.AuditEvent{
		ID: "aud-leg-2", Timestamp: time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC),
		Actor: "admin", Source: "web", Action: "site.save", Target: "blog", Status: "ok", Summary: "legacy 2",
	})
	writeAuditLines(t, st, []string{string(legacy1), string(legacy2)})

	// Append 3 chained events after legacy prefix.
	for i := 1; i <= 3; i++ {
		if err := st.AppendAudit(model.AuditEvent{
			Actor: "admin", Source: "web", Action: "test.chained", Target: fmt.Sprintf("item-%d", i),
			Summary: fmt.Sprintf("chained %d", i), Metadata: map[string]string{"k": "v", "n": fmt.Sprintf("%d", i)},
		}); err != nil {
			t.Fatalf("AppendAudit %d: %v", i, err)
		}
	}

	rep, err = st.VerifyAuditChain()
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.TotalEvents != 5 || rep.LegacyUnhashedEvents != 2 || rep.ChainedEvents != 3 || len(rep.HeadHash) != 64 {
		t.Fatalf("unexpected report after legacy+chained: %+v", rep)
	}

	// First chained line must start with empty prev_hash.
	lines := readAuditLines(t, st)
	var first chainedAuditEvent
	if err := json.Unmarshal([]byte(lines[2]), &first); err != nil {
		t.Fatal(err)
	}
	if first.PrevHash != "" || len(first.Hash) != 64 {
		t.Fatalf("expected first chained event to have empty prev_hash and sha256 hash: %+v", first)
	}

	// Existing ListAudit remains backwards-compatible.
	listed, err := st.ListAudit(10, "")
	if err != nil || len(listed) != 5 {
		t.Fatalf("expected 5 events from ListAudit, got %d (err=%v)", len(listed), err)
	}
}

func TestAuditChainRestartAndRotation(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := st.AppendAudit(model.AuditEvent{Actor: "a", Action: "pre.restart", Target: fmt.Sprintf("t-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	preRep, err := st.VerifyAuditChain()
	if err != nil || !preRep.OK || preRep.ChainedEvents != 3 {
		t.Fatalf("pre-restart verify failed: %+v err=%v", preRep, err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen Store and continue appending — chain must seed from tail seamlessly.
	st2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	for i := 0; i < 2; i++ {
		if err := st2.AppendAudit(model.AuditEvent{Actor: "b", Action: "post.restart", Target: fmt.Sprintf("r-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	postRep, err := st2.VerifyAuditChain()
	if err != nil || !postRep.OK || postRep.ChainedEvents != 5 || postRep.HeadHash == preRep.HeadHash {
		t.Fatalf("post-restart verify failed: %+v err=%v", postRep, err)
	}

	// RotateAudit resets the active file so subsequent events start a fresh valid chain.
	rotated, err := st2.RotateAudit(1)
	if err != nil || !rotated {
		t.Fatalf("expected rotation, got rotated=%v err=%v", rotated, err)
	}
	if err := st2.AppendAudit(model.AuditEvent{Actor: "c", Action: "post.rotate", Target: "fresh"}); err != nil {
		t.Fatal(err)
	}
	rotRep, err := st2.VerifyAuditChain()
	if err != nil || !rotRep.OK || rotRep.TotalEvents != 1 || rotRep.ChainedEvents != 1 {
		t.Fatalf("post-rotate verify failed: %+v err=%v", rotRep, err)
	}
}

func TestAuditChainTamperDetection(t *testing.T) {
	setup := func(t *testing.T) (*Store, []string) {
		t.Helper()
		st, err := New(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		for i := 1; i <= 4; i++ {
			if err := st.AppendAudit(model.AuditEvent{
				Actor: "admin", Source: "web", Action: "test.op", Target: fmt.Sprintf("res-%d", i),
				Summary: fmt.Sprintf("summary-%d", i),
			}); err != nil {
				t.Fatal(err)
			}
		}
		return st, readAuditLines(t, st)
	}

	t.Run("tampered_payload", func(t *testing.T) {
		st, lines := setup(t)
		lines[1] = strings.Replace(lines[1], "summary-2", "summary-EVIL", 1)
		writeAuditLines(t, st, lines)
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 2 {
			t.Fatalf("expected broken at line 2, got %+v err=%v", rep, err)
		}
	})

	t.Run("deleted_middle_line", func(t *testing.T) {
		st, lines := setup(t)
		writeAuditLines(t, st, []string{lines[0], lines[2], lines[3]})
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 2 {
			t.Fatalf("expected broken at line 2 after delete, got %+v err=%v", rep, err)
		}
	})

	t.Run("deleted_head_line", func(t *testing.T) {
		st, lines := setup(t)
		writeAuditLines(t, st, lines[1:])
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 1 {
			t.Fatalf("expected broken at line 1 after head delete, got %+v err=%v", rep, err)
		}
	})

	t.Run("reordered_lines", func(t *testing.T) {
		st, lines := setup(t)
		writeAuditLines(t, st, []string{lines[0], lines[2], lines[1], lines[3]})
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 2 {
			t.Fatalf("expected broken at line 2 after reorder, got %+v err=%v", rep, err)
		}
	})

	t.Run("swapped_hashes", func(t *testing.T) {
		st, lines := setup(t)
		var r1, r2 chainedAuditEvent
		_ = json.Unmarshal([]byte(lines[1]), &r1)
		_ = json.Unmarshal([]byte(lines[2]), &r2)
		r1.Hash, r2.Hash = r2.Hash, r1.Hash
		b1, _ := json.Marshal(r1)
		b2, _ := json.Marshal(r2)
		lines[1], lines[2] = string(b1), string(b2)
		writeAuditLines(t, st, lines)
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 2 {
			t.Fatalf("expected broken at line 2 after hash swap, got %+v err=%v", rep, err)
		}
	})

	t.Run("unhashed_after_chain_started", func(t *testing.T) {
		st, lines := setup(t)
		unhashed, _ := json.Marshal(model.AuditEvent{
			ID: "aud-inj", Timestamp: time.Now().UTC(), Actor: "mallory", Action: "inject", Target: "x", Status: "ok",
		})
		writeAuditLines(t, st, append(lines, string(unhashed)))
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 5 {
			t.Fatalf("expected broken at line 5 for unhashed event after chain, got %+v err=%v", rep, err)
		}
	})

	t.Run("injected_unknown_field", func(t *testing.T) {
		st, lines := setup(t)
		lines[0] = strings.TrimSuffix(lines[0], "}") + `,"extra":"tamper"}`
		writeAuditLines(t, st, lines)
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 1 {
			t.Fatalf("expected broken at line 1 for unknown field, got %+v err=%v", rep, err)
		}
	})

	t.Run("corrupt_json_line", func(t *testing.T) {
		st, lines := setup(t)
		lines[2] = "{not-json"
		writeAuditLines(t, st, lines)
		rep, err := st.VerifyAuditChain()
		if err != nil || rep.OK || rep.FirstBrokenLine != 3 {
			t.Fatalf("expected broken at line 3 for corrupt json, got %+v err=%v", rep, err)
		}
	})
}

func TestAuditChainConcurrentAppends(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const workers = 16
	const perWorker = 15
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if err := st.AppendAudit(model.AuditEvent{
					Actor:   fmt.Sprintf("worker-%d", id),
					Source:  "test",
					Action:  "concurrent.append",
					Target:  fmt.Sprintf("w%d-i%d", id, i),
					Summary: "race test",
				}); err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent AppendAudit failed: %v", err)
	}

	rep, err := st.VerifyAuditChain()
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.TotalEvents != workers*perWorker || rep.ChainedEvents != workers*perWorker {
		t.Fatalf("expected intact chain of %d events, got %+v", workers*perWorker, rep)
	}
}
