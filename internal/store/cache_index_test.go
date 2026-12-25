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
	"github.com/Bistutu/keel/internal/testsim"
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

	// Restore matching content, wait deterministically until statKey passes recentWriteWindowNs.
	if err := os.WriteFile(abs, []byte(`{"name":"rapid","v":1}`), 0o640); err != nil {
		t.Fatal(err)
	}
	testsim.Eventually(t, 500*time.Millisecond, func() bool {
		fi, lErr := os.Lstat(abs)
		if lErr != nil {
			return false
		}
		k, ok := fileStatKey(fi)
		return ok && k.isFresh(time.Now().UnixNano())
	}, "file statKey did not age past recentWriteWindowNs")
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

func TestMutationGenAndCloseIdempotent(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	assertBumped := func(label string, prev uint64) uint64 {
		t.Helper()
		cur := st.MutationGen()
		if cur <= prev {
			t.Fatalf("%s did not increment MutationGen: prev=%d cur=%d", label, prev, cur)
		}
		return cur
	}

	g := st.MutationGen()
	if _, err := st.AtomicWrite("sites/g.json", `{"v":1}`, WriteMeta{Target: "site:g"}); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("AtomicWrite", g)

	if _, err := st.AtomicWriteBatch([]WriteOp{{Rel: "sites/g2.json", Content: `{"v":1}`, Target: "site:g2"}}, WriteMeta{}); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("AtomicWriteBatch", g)

	if err := st.WritePrivate("certs/meta.json", `{}`); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("WritePrivate", g)

	if err := st.RemovePrivate("certs/meta.json"); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("RemovePrivate", g)

	if err := st.SetSecret("k1", "v1"); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("SetSecret", g)

	if err := st.DeleteSecret("k1"); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("DeleteSecret", g)

	settings := DefaultSettings()
	settings.GitSync = false
	settings.InstanceName = "Gen Test"
	if _, _, err := st.SaveSettings(settings, "tester", "api"); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("SaveSettings", g)

	if err := st.AppendAudit(model.AuditEvent{Actor: "tester", Action: "gen.audit", Target: "t1"}); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("AppendAudit", g)

	if _, err := st.AtomicWrite("sites/g.json", `{"v":2}`, WriteMeta{Target: "site:g"}); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("AtomicWrite v2", g)

	if _, err := st.PruneRevisions(1); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("PruneRevisions", g)

	abs, _ := st.SafePath("sites/g.json")
	if err := os.WriteFile(abs, []byte(`{"v":3}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AdoptDrift("sites/g.json", "tester", "ssh"); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("AdoptDrift", g)

	if err := os.WriteFile(abs, []byte(`{"v":4}`), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncExpectedHash("sites/g.json"); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("SyncExpectedHash", g)

	if _, err := st.DeleteFile("sites/g.json", WriteMeta{Target: "site:g"}); err != nil {
		t.Fatal(err)
	}
	g = assertBumped("DeleteFile", g)

	if rotated, err := st.RotateAudit(1); err != nil || !rotated {
		t.Fatalf("RotateAudit: rotated=%v err=%v", rotated, err)
	}
	assertBumped("RotateAudit", g)

	// Close must be safely idempotent.
	if err := st.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestAuditRecentRingAndNoReadPathIndexFlush(t *testing.T) {
	dir := t.TempDir()
	st, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}

	idxPath := filepath.Join(dir, auditIndexRelPath)

	// Append 20 events (< auditIndexStride=64) with metadata mutation check.
	for i := 0; i < 20; i++ {
		meta := map[string]string{"idx": fmt.Sprintf("%d", i)}
		action := "normal.op"
		if i%5 == 0 {
			action = "special.op"
		}
		if err := st.AppendAudit(model.AuditEvent{
			ID:       fmt.Sprintf("ev_%04d", i),
			Actor:    "admin",
			Action:   action,
			Target:   fmt.Sprintf("tgt-%04d", i),
			Metadata: meta,
		}); err != nil {
			t.Fatal(err)
		}
		// Mutate caller's map after AppendAudit; ring copy must stay immutable.
		meta["idx"] = "mutated"
	}

	// Reads must NEVER create/fsync .index.bin.
	tail, total, err := st.ListAuditPaged(10, 0, "")
	if err != nil || len(tail) != 10 || total != 20 {
		t.Fatalf("ListAuditPaged(10,0): len=%d total=%d err=%v", len(tail), total, err)
	}
	if tail[0].ID != "ev_0019" || tail[0].Metadata["idx"] != "19" {
		t.Fatalf("unexpected newest event or mutated metadata: %+v", tail[0])
	}
	if _, statErr := os.Stat(idxPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected .index.bin NOT to be written on read path before stride threshold, statErr=%v", statErr)
	}

	// Filtered query when ring holds entire log must return exact matches & total.
	filt, fTotal, err := st.ListAuditPaged(2, 1, "special.op")
	if err != nil || fTotal != 4 || len(filt) != 2 || filt[0].ID != "ev_0010" || filt[1].ID != "ev_0005" {
		t.Fatalf("ring-full filtered query mismatch: len=%d total=%d items=%+v err=%v", len(filt), fTotal, filt, err)
	}

	// Append 200 more events (total 220 > ring cap 128 and > stride 64).
	for i := 20; i < 220; i++ {
		action := "normal.op"
		if i%5 == 0 {
			action = "special.op"
		}
		if err := st.AppendAudit(model.AuditEvent{
			ID:     fmt.Sprintf("ev_%04d", i),
			Actor:  "admin",
			Action: action,
			Target: fmt.Sprintf("tgt-%04d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Periodic write-path flush should have written .index.bin at stride multiples.
	idxInfoBefore, err := os.Stat(idxPath)
	if err != nil {
		t.Fatalf("expected .index.bin after >=64 appends: %v", err)
	}

	// Read older page crossing ring boundary (offset=120, limit=30 -> disk/sparse-index fallback).
	page, total, err := st.ListAuditPaged(30, 120, "")
	if err != nil || total != 220 || len(page) != 30 || page[0].ID != "ev_0099" || page[29].ID != "ev_0070" {
		t.Fatalf("cross-boundary page mismatch: len=%d total=%d first=%v err=%v", len(page), total, page, err)
	}
	// Verify read path did NOT rewrite .index.bin.
	idxInfoAfter, err := os.Stat(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	if !idxInfoAfter.ModTime().Equal(idxInfoBefore.ModTime()) || idxInfoAfter.Size() != idxInfoBefore.Size() {
		t.Fatalf("read path unexpectedly rewrote .index.bin")
	}

	// ListAudit with filter satisfied from ring (newest 5 special.op in [92..219]: 215, 210, 205, 200, 195).
	fRing, err := st.ListAudit(5, "special.op")
	if err != nil || len(fRing) != 5 || fRing[0].ID != "ev_0215" || fRing[4].ID != "ev_0195" {
		t.Fatalf("ListAudit filtered ring mismatch: len=%d items=%+v err=%v", len(fRing), fRing, err)
	}
	// ListAudit with filter requiring more matches than present in ring falls back cleanly to disk.
	fMore, err := st.ListAudit(40, "special.op")
	if err != nil || len(fMore) != 40 || fMore[0].ID != "ev_0215" || fMore[39].ID != "ev_0020" {
		t.Fatalf("ListAudit filtered fallback mismatch: len=%d err=%v", len(fMore), err)
	}
	// ListAuditPaged with filter returns true total (220/5 = 44).
	fPaged, fPagedTotal, err := st.ListAuditPaged(5, 0, "special.op")
	if err != nil || fPagedTotal != 44 || len(fPaged) != 5 || fPaged[0].ID != "ev_0215" {
		t.Fatalf("ListAuditPaged filtered mismatch: len=%d total=%d err=%v", len(fPaged), fPagedTotal, err)
	}

	// Close persists final dirty index; reopen warms recent ring automatically.
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	reopened, rTotal, err := st2.ListAuditPaged(10, 0, "")
	if err != nil || rTotal != 220 || len(reopened) != 10 || reopened[0].ID != "ev_0219" || reopened[9].ID != "ev_0210" {
		t.Fatalf("reopened ring warm mismatch: len=%d total=%d first=%+v err=%v", len(reopened), rTotal, reopened, err)
	}

	// Rotation resets ring cleanly.
	if rotated, err := st2.RotateAudit(1); err != nil || !rotated {
		t.Fatalf("RotateAudit: rotated=%v err=%v", rotated, err)
	}
	empty, eTotal, err := st2.ListAuditPaged(10, 0, "")
	if err != nil || eTotal != 0 || len(empty) != 0 {
		t.Fatalf("expected empty ring after rotate, got len=%d total=%d err=%v", len(empty), eTotal, err)
	}
}

func BenchmarkListAuditTail(b *testing.B) {
	dir := b.TempDir()
	st, err := New(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	for i := 0; i < 250; i++ {
		if err := st.AppendAudit(model.AuditEvent{
			ID:      fmt.Sprintf("aud_%04d", i),
			Actor:   "admin",
			Source:  "api",
			Action:  "site.save",
			Target:  fmt.Sprintf("site:app-%04d", i),
			Summary: "updated site configuration",
		}); err != nil {
			b.Fatal(err)
		}
	}

	b.Run("ListAudit_10_Ring", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			evs, err := st.ListAudit(10, "")
			if err != nil || len(evs) != 10 {
				b.Fatalf("unexpected ListAudit: len=%d err=%v", len(evs), err)
			}
		}
	})

	b.Run("ListAuditPaged_10_0_Ring", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			evs, total, err := st.ListAuditPaged(10, 0, "")
			if err != nil || len(evs) != 10 || total != 250 {
				b.Fatalf("unexpected ListAuditPaged: len=%d total=%d err=%v", len(evs), total, err)
			}
		}
	})

	b.Run("DiskBaseline_ReadTailJSONL_10", func(b *testing.B) {
		abs := filepath.Join(st.DataDir(), auditRelPath)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			f, err := os.Open(abs)
			if err != nil {
				b.Fatal(err)
			}
			evs := readTailJSONL(f, 10)
			_ = f.Close()
			if len(evs) != 10 {
				b.Fatalf("unexpected disk tail len=%d", len(evs))
			}
		}
	})
}
