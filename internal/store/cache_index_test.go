package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

func TestDriftSameMillisecondSSHEditAndStatCache(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.AtomicWrite("sites/rapid.json", `{"name":"rapid","v":1}`, WriteMeta{Target: "site:rapid"}); err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(st.DataDir(), "sites", "rapid.json")

	// Immediate same-ms out-of-band SSH overwrite (same byte length!).
	if err := os.WriteFile(abs, []byte(`{"name":"rapid","v":2}`), 0o640); err != nil {
		t.Fatal(err)
	}
	drifts, err := st.DetectDriftFresh()
	if err != nil || len(drifts) != 1 || drifts[0].Path != "sites/rapid.json" {
		t.Fatalf("expected immediate same-ms drift detection, got %+v err=%v", drifts, err)
	}

	// Restore matching content, wait past recentWriteWindowNs (10ms) to exercise stat cache hit.
	if err := os.WriteFile(abs, []byte(`{"name":"rapid","v":1}`), 0o640); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	drifts, err = st.DetectDriftFresh()
	if err != nil || len(drifts) != 0 {
		t.Fatalf("expected zero drift after restore, got %+v err=%v", drifts, err)
	}
	// Second scan should hit statCache cleanly.
	drifts, err = st.DetectDriftFresh()
	if err != nil || len(drifts) != 0 {
		t.Fatalf("expected zero drift on cached scan, got %+v err=%v", drifts, err)
	}

	// Tamper again (same size, new mtime/ctime) — must still detect drift immediately.
	if err := os.WriteFile(abs, []byte(`{"name":"rapid","v":9}`), 0o640); err != nil {
		t.Fatal(err)
	}
	drifts, err = st.DetectDriftFresh()
	if err != nil || len(drifts) != 1 {
		t.Fatalf("expected drift after second SSH edit, got %+v err=%v", drifts, err)
	}

	// No-op write elision: writing identical content returns existing revision ID.
	origRev, err := st.AtomicWrite("sites/noop.json", `{"k":1}`, WriteMeta{Target: "site:noop"})
	if err != nil {
		t.Fatal(err)
	}
	againRev, err := st.AtomicWrite("sites/noop.json", `{"k":1}`, WriteMeta{Target: "site:noop"})
	if err != nil {
		t.Fatal(err)
	}
	if againRev.ID != origRev.ID {
		t.Fatalf("expected no-op write elision to reuse rev ID %q, got %q", origRev.ID, againRev.ID)
	}
}

func TestAuditIncrementalVerifyOfflineTamperAndFullVerify(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Write enough events (>8 KB) so head4KB, middle bytes, and boundary line are distinct.
	for i := 0; i < 60; i++ {
		if err := st.AppendAudit(model.AuditEvent{
			Actor:   "admin",
			Source:  "api",
			Action:  "write",
			Target:  fmt.Sprintf("site:s-%03d", i),
			Summary: fmt.Sprintf("event payload number %03d %s", i, strings.Repeat("a", 80)),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Warm incremental checkpoint.
	rep1, err := st.VerifyAuditChain()
	if err != nil || !rep1.OK || rep1.TotalEvents != 60 || rep1.ChainedEvents != 60 {
		t.Fatalf("initial verify failed: %+v err=%v", rep1, err)
	}

	// Append 5 more events; incremental verify resumes from checkpoint.
	for i := 60; i < 65; i++ {
		if err := st.AppendAudit(model.AuditEvent{
			Actor:   "admin",
			Source:  "api",
			Action:  "write",
			Target:  fmt.Sprintf("site:s-%03d", i),
			Summary: fmt.Sprintf("event payload number %03d %s", i, strings.Repeat("b", 80)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	rep2, err := st.VerifyAuditChain()
	if err != nil || !rep2.OK || rep2.TotalEvents != 65 || rep2.ChainedEvents != 65 || rep2.HeadHash == rep1.HeadHash {
		t.Fatalf("incremental verify failed: %+v err=%v", rep2, err)
	}

	// Same-size offline prefix tamper inside first 4KB MUST be caught by incremental VerifyAuditChain().
	abs := filepath.Join(st.DataDir(), auditRelPath)
	raw, err := os.ReadFile(abs)
	if err != nil {
		t.Fatal(err)
	}
	tamperedHead := append([]byte(nil), raw...)
	idx := bytes.Index(tamperedHead, []byte("number 000"))
	if idx < 0 || idx > 4000 {
		t.Fatalf("expected target text in head 4KB, idx=%d", idx)
	}
	tamperedHead[idx+len("number 00")] = '9' // exact same byte length!
	if err := os.WriteFile(abs, tamperedHead, 0o600); err != nil {
		t.Fatal(err)
	}
	badHead, err := st.VerifyAuditChain()
	if err != nil || badHead.OK || badHead.FirstBrokenLine != 1 {
		t.Fatalf("expected incremental verify to catch offline head 4KB tamper at line 1, got %+v err=%v", badHead, err)
	}

	// Restore clean file, re-warm checkpoint, then perform same-size middle tamper (>4KB, <boundary).
	if err := os.WriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, err := st.VerifyAuditChain(); err != nil || !rep.OK {
		t.Fatalf("expected OK after restore, got %+v err=%v", rep, err)
	}
	tamperedMid := append([]byte(nil), raw...)
	midIdx := bytes.Index(tamperedMid, []byte("number 035"))
	if midIdx <= auditHeadCheckLen {
		t.Fatalf("expected middle event past 4KB, idx=%d", midIdx)
	}
	tamperedMid[midIdx+len("number 03")] = 'X'
	if err := os.WriteFile(abs, tamperedMid, 0o600); err != nil {
		t.Fatal(err)
	}
	badFull, err := st.VerifyAuditChainFull()
	if err != nil || badFull.OK || badFull.FirstBrokenLine != 36 {
		t.Fatalf("expected VerifyAuditChainFull to catch middle tamper at line 36, got %+v err=%v", badFull, err)
	}

	// Restore clean file, re-warm, then perform same-size boundary-line tamper.
	if err := os.WriteFile(abs, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if rep, err := st.VerifyAuditChain(); err != nil || !rep.OK {
		t.Fatalf("expected OK after restore 2, got %+v err=%v", rep, err)
	}
	tamperedBnd := append([]byte(nil), raw...)
	bndIdx := bytes.LastIndex(tamperedBnd, []byte("number 064"))
	if bndIdx < 0 {
		t.Fatal("missing boundary event")
	}
	tamperedBnd[bndIdx+len("number 06")] = 'Z'
	if err := os.WriteFile(abs, tamperedBnd, 0o600); err != nil {
		t.Fatal(err)
	}
	badBnd, err := st.VerifyAuditChain()
	if err != nil || badBnd.OK || badBnd.FirstBrokenLine != 65 {
		t.Fatalf("expected incremental verify to catch boundary-line tamper at line 65, got %+v err=%v", badBnd, err)
	}
}

func TestAuditSparsePaginationAndRealTotal(t *testing.T) {
	st, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	const n = 250
	for i := 0; i < n; i++ {
		if err := st.AppendAudit(model.AuditEvent{
			ID:     fmt.Sprintf("aud_%04d", i),
			Actor:  "admin",
			Action: "test.page",
			Target: fmt.Sprintf("t-%04d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// offset=0 must report TRUE total (250), not len(events) (20).
	p0, total, err := st.ListAuditPaged(20, 0, "")
	if err != nil || len(p0) != 20 || total != n {
		t.Fatalf("offset=0 expected len=20 total=%d, got len=%d total=%d err=%v", n, len(p0), total, err)
	}
	if p0[0].ID != "aud_0249" || p0[19].ID != "aud_0230" {
		t.Fatalf("unexpected newest-first order on page 0: first=%s last=%s", p0[0].ID, p0[19].ID)
	}

	// Stride-crossing offset=100 (stride=64).
	pMid, total, err := st.ListAuditPaged(30, 100, "")
	if err != nil || len(pMid) != 30 || total != n {
		t.Fatalf("offset=100 expected len=30 total=%d, got len=%d total=%d err=%v", n, len(pMid), total, err)
	}
	if pMid[0].ID != "aud_0149" || pMid[29].ID != "aud_0120" {
		t.Fatalf("unexpected page at offset=100: first=%s last=%s", pMid[0].ID, pMid[29].ID)
	}

	// Near oldest boundary.
	pEnd, total, err := st.ListAuditPaged(50, 240, "")
	if err != nil || len(pEnd) != 10 || total != n {
		t.Fatalf("offset=240 expected len=10 total=%d, got len=%d total=%d err=%v", n, len(pEnd), total, err)
	}
	if pEnd[0].ID != "aud_0009" || pEnd[9].ID != "aud_0000" {
		t.Fatalf("unexpected tail end page: first=%s last=%s", pEnd[0].ID, pEnd[9].ID)
	}

	// Beyond total.
	pEmpty, total, err := st.ListAuditPaged(10, 300, "")
	if err != nil || len(pEmpty) != 0 || total != n {
		t.Fatalf("offset=300 expected empty total=%d, got len=%d total=%d err=%v", n, len(pEmpty), total, err)
	}
}

func TestManifestWALReplayCompactionAndRevIndexFallback(t *testing.T) {
	dir := t.TempDir()
	settings := DefaultSettings()
	settings.GitSync = false
	_ = os.MkdirAll(filepath.Join(dir, "settings"), 0o750)
	sraw, _ := json.Marshal(settings)
	_ = os.WriteFile(filepath.Join(dir, "settings", "config.json"), sraw, 0o640)

	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := st.AtomicWrite(fmt.Sprintf("sites/wal-%d.json", i), fmt.Sprintf(`{"i":%d}`, i), WriteMeta{Target: fmt.Sprintf("site:wal-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate crash before Close(): open a second store reading manifest.json + manifest.jsonl WAL.
	walAbs := filepath.Join(dir, manifestWALRelPath)
	if _, err := os.Stat(walAbs); err != nil {
		t.Fatalf("expected manifest WAL file to exist before compaction: %v", err)
	}
	st2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if drifts, err := st2.DetectDriftFresh(); err != nil || len(drifts) != 0 {
		t.Fatalf("expected WAL-replayed manifest to show 0 drift, got %+v err=%v", drifts, err)
	}
	revs, err := st2.ListRevisions("", 10)
	if err != nil || len(revs) != 5 {
		t.Fatalf("expected 5 revisions from index.jsonl, got %d err=%v", len(revs), err)
	}

	// Corrupt revisions/index.jsonl and confirm fallback rebuild from meta/*.json.
	idxAbs := filepath.Join(dir, revIndexRelPath)
	if err := os.WriteFile(idxAbs, []byte("{corrupt-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st3, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st3.Close()
	revs, err = st3.ListRevisions("", 10)
	if err != nil || len(revs) != 5 {
		t.Fatalf("expected fallback rebuild to recover 5 revisions, got %d err=%v", len(revs), err)
	}

	// Trigger automatic WAL compaction past manifestWALThreshold (100).
	for i := 0; i < manifestWALThreshold+5; i++ {
		if _, err := st3.AtomicWrite("sites/compact.json", fmt.Sprintf(`{"n":%d}`, i), WriteMeta{Target: "site:compact"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st2.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st3.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(walAbs); !errorsIsNotExist(err) {
		t.Fatalf("expected WAL removed after compaction on Close, err=%v", err)
	}
	mRaw, err := os.ReadFile(filepath.Join(dir, manifestRelPath))
	if err != nil || !strings.Contains(string(mRaw), "sites/compact.json") {
		t.Fatalf("expected compacted manifest.json to include sites/compact.json, err=%v", err)
	}
}

func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}

func TestConcurrentStoreShardedLocksAndRotation(t *testing.T) {
	dir := t.TempDir()
	settings := DefaultSettings()
	settings.GitSync = false
	_ = os.MkdirAll(filepath.Join(dir, "settings"), 0o750)
	sraw, _ := json.Marshal(settings)
	_ = os.WriteFile(filepath.Join(dir, "settings", "config.json"), sraw, 0o640)

	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for i := 0; i < 20; i++ {
		_, _ = st.AtomicWrite(fmt.Sprintf("sites/c-%02d.json", i), fmt.Sprintf(`{"c":%d}`, i), WriteMeta{Target: fmt.Sprintf("site:c-%02d", i)})
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	// Concurrent drift scans.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if _, err := st.DetectDriftFresh(); err != nil {
				t.Errorf("DetectDriftFresh: %v", err)
			}
		}
	}()
	// Concurrent audit verify scans.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if _, err := st.VerifyAuditChain(); err != nil {
				t.Errorf("VerifyAuditChain: %v", err)
			}
		}
	}()
	// Concurrent audit appends across 16 goroutines.
	var wwg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wwg.Add(1)
		go func(id int) {
			defer wwg.Done()
			for i := 0; i < 20; i++ {
				if err := st.AppendAudit(model.AuditEvent{
					Actor:   fmt.Sprintf("w-%d", id),
					Action:  "race.test",
					Target:  fmt.Sprintf("t-%d-%d", id, i),
					Summary: "concurrent sharded test",
				}); err != nil {
					t.Errorf("AppendAudit: %v", err)
				}
			}
		}(g)
	}
	// Concurrent atomic writes on distinct paths.
	for g := 0; g < 4; g++ {
		wwg.Add(1)
		go func(id int) {
			defer wwg.Done()
			for i := 0; i < 10; i++ {
				_, err := st.AtomicWrite(fmt.Sprintf("sites/c-%02d.json", id), fmt.Sprintf(`{"c":%d,"i":%d}`, id, i), WriteMeta{Target: fmt.Sprintf("site:c-%02d", id)})
				if err != nil {
					t.Errorf("AtomicWrite: %v", err)
				}
			}
		}(g)
	}
	wwg.Wait()
	stop.Store(true)
	wg.Wait()

	rep, err := st.VerifyAuditChainFull()
	if err != nil || !rep.OK {
		t.Fatalf("expected intact audit chain after concurrent storm, got %+v err=%v", rep, err)
	}
	if _, err := st.RotateAudit(1); err != nil {
		t.Fatalf("RotateAudit failed: %v", err)
	}
	if err := st.AppendAudit(model.AuditEvent{Actor: "post", Action: "after.rotate", Target: "ok"}); err != nil {
		t.Fatalf("AppendAudit after rotate failed: %v", err)
	}
	post, err := st.VerifyAuditChain()
	if err != nil || !post.OK || post.ChainedEvents != 1 {
		t.Fatalf("expected clean 1-event chain after rotate, got %+v err=%v", post, err)
	}
}
