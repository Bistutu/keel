package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/testsim"
	"github.com/Bistutu/keel/web"
)

func TestLogFanoutHubSingleTailerAndZeroLeak(t *testing.T) {
	var tailCalls atomic.Int64
	var mu sync.Mutex
	curEntries := []runtime.LogEntry{
		{Timestamp: "2026-12-20T10:00:00Z", Level: "info", Source: "audit", Message: "boot ok"},
		{Timestamp: "2026-12-20T10:00:01Z", Level: "error", Source: "audit", Message: "disk warn"},
	}

	hub := newLogFanoutHub(25*time.Millisecond, func(source string, lines int) ([]runtime.LogEntry, error) {
		tailCalls.Add(1)
		mu.Lock()
		cp := append([]runtime.LogEntry(nil), curEntries...)
		mu.Unlock()
		return cp, nil
	})
	defer hub.Close()

	const numSubs = 10
	subs := make([]*logSubscriber, numSubs)
	unsubs := make([]func(), numSubs)
	var sharedStream *logStream
	for i := 0; i < numSubs; i++ {
		q := ""
		lvl := ""
		if i%2 == 0 {
			lvl = "error"
		} else {
			q = "boot"
		}
		sub, st, unsub, err := hub.subscribe("audit", q, lvl, "")
		if err != nil {
			t.Fatalf("subscribe %d: %v", i, err)
		}
		sharedStream = st
		subs[i] = sub
		unsubs[i] = unsub
	}

	if got := hub.activeStreams(); got != 1 {
		t.Fatalf("expected exactly 1 shared stream for %d subscribers, got %d", numSubs, got)
	}

	// Each subscriber receives its filtered initial batch.
	for i, sub := range subs {
		select {
		case b := <-sub.ch:
			if len(b.entries) != 1 {
				t.Fatalf("sub %d initial batch len=%d, want 1 (%+v)", i, len(b.entries), b.entries)
			}
			if i%2 == 0 && b.entries[0].Level != "error" {
				t.Fatalf("sub %d expected error entry, got %+v", i, b.entries[0])
			}
			if i%2 == 1 && !strings.Contains(b.entries[0].Message, "boot") {
				t.Fatalf("sub %d expected boot entry, got %+v", i, b.entries[0])
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("sub %d timed out waiting for initial batch", i)
		}
	}

	// Push new entries once; verify fan-out reaches matching subscribers.
	mu.Lock()
	curEntries = append(curEntries,
		runtime.LogEntry{Timestamp: "2026-12-20T10:00:02Z", Level: "error", Source: "audit", Message: "boom"},
		runtime.LogEntry{Timestamp: "2026-12-20T10:00:03Z", Level: "info", Source: "audit", Message: "boot again"},
	)
	mu.Unlock()

	for i, sub := range subs {
		select {
		case b := <-sub.ch:
			if len(b.entries) != 1 {
				t.Fatalf("sub %d delta len=%d, want 1 (%+v)", i, len(b.entries), b.entries)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("sub %d timed out waiting for delta batch", i)
		}
	}

	callsBeforeStop := tailCalls.Load()
	if callsBeforeStop > 8 {
		t.Fatalf("expected shared tailer to poll sparingly, got %d calls", callsBeforeStop)
	}

	for _, unsub := range unsubs {
		unsub()
	}
	testsim.Eventually(t, 2*time.Second, func() bool {
		if hub.activeStreams() != 0 {
			return false
		}
		select {
		case <-sharedStream.done:
			return true
		default:
			return false
		}
	}, "shared log stream goroutine should exit after last unsubscribe")

	callsAfterStop := tailCalls.Load()
	if callsAfterStop < callsBeforeStop {
		t.Fatalf("unexpected tail call regression: before=%d after=%d", callsBeforeStop, callsAfterStop)
	}
}

func TestLogFanoutHubSlowSubscriberDrop(t *testing.T) {
	var seq atomic.Int64
	hub := newLogFanoutHub(time.Hour, func(source string, lines int) ([]runtime.LogEntry, error) {
		n := seq.Add(1)
		return []runtime.LogEntry{{
			Timestamp: fmt.Sprintf("2026-12-20T10:00:%02dZ", n),
			Level:     "info",
			Source:    "audit",
			Message:   fmt.Sprintf("msg-%d", n),
		}}, nil
	})
	defer hub.Close()

	slowSub, st, unsubSlow, err := hub.subscribe("audit", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer unsubSlow()
	fastSub, _, unsubFast, err := hub.subscribe("audit", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer unsubFast()

	// Drain initial frame only for fastSub.
	select {
	case <-fastSub.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("fastSub timed out on initial frame")
	}

	const pushes = logSubBufCap + 10
	for i := 0; i < pushes; i++ {
		hub.pollStream(st, false)
		select {
		case <-fastSub.ch:
		default:
			t.Fatalf("fastSub missed push %d", i)
		}
	}

	if len(slowSub.ch) != logSubBufCap {
		t.Fatalf("expected slowSub buffer capped at %d, got %d", logSubBufCap, len(slowSub.ch))
	}
	sawTruncated := false
	for len(slowSub.ch) > 0 {
		b := <-slowSub.ch
		if b.truncated {
			sawTruncated = true
		}
	}
	if !sawTruncated {
		t.Fatal("expected slowSub to receive truncated overflow marker")
	}
}

func TestEventsSSEAuthInitialFrameDeltaAndClose(t *testing.T) {
	srv := newTestServer(t, nil)
	srv.eventsHub.tickEvery = 25 * time.Millisecond
	srv.eventsHub.countsEvery = 25 * time.Millisecond

	h := srv.Handler()
	ts := httptest.NewServer(h)
	defer ts.Close()

	// Unauthenticated request must return 401.
	unauthResp, err := http.Get(ts.URL + "/api/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /api/v1/events status=%d, want 401", unauthResp.StatusCode)
	}

	sess, csrf := setupAdmin(t, h, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events?range=1h", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(sess)
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/events status=%d", resp.StatusCode)
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" {
		t.Fatalf("/api/v1/events must bypass gzip, got Content-Encoding=%q", enc)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}

	br := bufio.NewReader(resp.Body)
	readSSEEvent := func() (string, string) {
		t.Helper()
		var ev, data string
		for {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				t.Fatalf("read SSE line failed: %v", rErr)
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				if ev != "" || data != "" {
					return ev, data
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if strings.HasPrefix(line, "event: ") {
				ev = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				data = strings.TrimPrefix(line, "data: ")
			}
		}
	}

	ev, data := readSSEEvent()
	if ev != "snapshot" {
		t.Fatalf("expected initial snapshot event, got %q (%s)", ev, data)
	}
	var snap eventsSnapshotPayload
	if err := json.Unmarshal([]byte(data), &snap); err != nil {
		t.Fatalf("decode snapshot payload: %v", err)
	}
	if snap.Counts == nil || snap.Metric.CollectedAt.IsZero() {
		t.Fatalf("incomplete snapshot payload: %+v", snap)
	}

	// Mutate site count and confirm a state delta frame arrives.
	rec, _ := doJSON(t, h, http.MethodPost, "/api/v1/sites", model.Site{
		Name:     "sse-site",
		Domains:  []string{"sse.example.com"},
		Upstream: "http://127.0.0.1:8099",
		Enabled:  true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
		t.Fatalf("create site failed: %d %s", rec.Code, rec.Body.String())
	}

	sawState := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ev, data = readSSEEvent()
		if ev == "state" {
			var st eventsStatePayload
			if err := json.Unmarshal([]byte(data), &st); err == nil && st.Counts["sites"] == 1 {
				sawState = true
				break
			}
		}
	}
	if !sawState {
		t.Fatal("did not receive state delta event with sites=1")
	}

	// Server.Close must cleanly drain active SSE subscriber without hanging.
	done := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("srv.Close() hung with active SSE subscriber")
	}
}

func TestPrecompressedStaticAssetServing(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()
	h := srv.Handler()

	for _, tc := range []struct {
		urlPath string
		key     string
		wantCC  string
	}{
		{"/css/app.css?v=2.1.0", "css/app.css", "public, max-age=31536000, immutable"},
		{"/vendor/xterm/xterm.js?v=6.0.0", "vendor/xterm/xterm.js", "public, max-age=31536000, immutable"},
	} {
		raw, gz, etag, _, ok := web.AssetEntry(tc.key)
		if !ok || len(gz) == 0 {
			t.Fatalf("expected pre-compressed gzip entry for %s", tc.key)
		}

		req := httptest.NewRequest(http.MethodGet, tc.urlPath, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d", tc.urlPath, rec.Code)
		}
		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("GET %s missing Content-Encoding: gzip", tc.urlPath)
		}
		if !strings.Contains(rec.Header().Get("Vary"), "Accept-Encoding") {
			t.Fatalf("GET %s missing Vary: Accept-Encoding", tc.urlPath)
		}
		if gotCL := rec.Header().Get("Content-Length"); gotCL != strconv.Itoa(len(gz)) {
			t.Fatalf("GET %s Content-Length=%q, want pre-compressed %d", tc.urlPath, gotCL, len(gz))
		}
		if gotCC := rec.Header().Get("Cache-Control"); gotCC != tc.wantCC {
			t.Fatalf("GET %s Cache-Control=%q, want %q", tc.urlPath, gotCC, tc.wantCC)
		}
		if !bytes.Equal(rec.Body.Bytes(), gz) {
			t.Fatalf("GET %s did not serve exact pre-compressed gz bytes", tc.urlPath)
		}

		gr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
		if err != nil {
			t.Fatalf("gzip reader %s: %v", tc.urlPath, err)
		}
		plain, err := io.ReadAll(gr)
		_ = gr.Close()
		if err != nil || !bytes.Equal(plain, raw) {
			t.Fatalf("decompressed %s mismatch (err=%v)", tc.urlPath, err)
		}

		req304 := httptest.NewRequest(http.MethodGet, tc.urlPath, nil)
		req304.Header.Set("Accept-Encoding", "gzip")
		req304.Header.Set("If-None-Match", etag)
		rec304 := httptest.NewRecorder()
		h.ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 || rec304.Header().Get("Content-Encoding") != "" {
			t.Fatalf("GET %s 304 unexpected: code=%d len=%d enc=%q", tc.urlPath, rec304.Code, rec304.Body.Len(), rec304.Header().Get("Content-Encoding"))
		}
	}
}

func TestPolledAPIsWeakETag304(t *testing.T) {
	srv := newTestServer(t, nil)
	defer srv.Close()
	h := srv.Handler()
	sess, _ := setupAdmin(t, h, "")

	endpoints := []string{
		"/api/v1/overview",
		"/api/v1/dashboard/snapshot?range=1h",
		"/api/v1/alerts/state",
		"/api/v1/probes",
	}
	for _, ep := range endpoints {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		req.AddCookie(sess)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", ep, rec.Code, rec.Body.String())
		}
		etag := rec.Header().Get("ETag")
		if !strings.HasPrefix(etag, `W/"`) || !strings.HasSuffix(etag, `"`) {
			t.Fatalf("GET %s expected weak ETag, got %q", ep, etag)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "private, no-cache" {
			t.Fatalf("GET %s Cache-Control=%q, want private, no-cache", ep, cc)
		}

		req304 := httptest.NewRequest(http.MethodGet, ep, nil)
		req304.AddCookie(sess)
		req304.Header.Set("Accept-Encoding", "gzip")
		req304.Header.Set("If-None-Match", etag)
		rec304 := httptest.NewRecorder()
		h.ServeHTTP(rec304, req304)
		if rec304.Code != http.StatusNotModified {
			t.Fatalf("GET %s with If-None-Match=%s returned %d, want 304", ep, etag, rec304.Code)
		}
		if rec304.Body.Len() != 0 {
			t.Fatalf("GET %s 304 must have empty body, got %d B", ep, rec304.Body.Len())
		}
		if enc := rec304.Header().Get("Content-Encoding"); enc != "" {
			t.Fatalf("GET %s 304 must not set Content-Encoding, got %q", ep, enc)
		}
	}
}

func BenchmarkStaticAssetPrecompressedGzip(b *testing.B) {
	srv, h, _ := setupBenchServer(b)
	defer srv.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/vendor/xterm/xterm.js?v=6.0.0", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "gzip" {
			b.Fatalf("unexpected response: %d enc=%q", w.Code, w.Header().Get("Content-Encoding"))
		}
	}
}
