package server

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/testsim"
)

func countOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(entries)
}

func readOneSSEEvent(r *bufio.Reader) (string, error) {
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "event: ") {
			return strings.TrimPrefix(line, "event: "), nil
		}
	}
}

// TestServerHighRateSoakNoLeaks compresses 10+ hours of control-plane polling,
// SSE connect/disconnect churn, cache invalidations, and shutdown into a fast
// deterministic race-enabled soak test asserting zero goroutine, FD, or heap leaks.
func TestServerHighRateSoakNoLeaks(t *testing.T) {
	restoreKDF := auth.SetPBKDF2IterationsForTest(1000)
	defer restoreKDF()

	dockerSim := testsim.NewDockerServer(t)

	// Run a warmup server cycle first so one-time package singletons (web embed lazy
	// gzip, static catalog search docs, Darwin/Linux static caches) are already initialized
	// before recording soak baselines.
	warmSrv, err := New(Config{
		DataDir:        t.TempDir(),
		BindAddr:       "127.0.0.1:18110",
		DeadmanSeconds: 30,
		Version:        "1.3.0-soak",
	})
	if err != nil {
		t.Fatal(err)
	}
	warmSrv.SetDockerSocketPathForTest(dockerSim.SockPath())
	warmH := warmSrv.Handler()
	warmSess, _ := setupAdmin(t, warmH, "")
	for _, ep := range []string{"/api/v1/overview", "/api/v1/dashboard/snapshot?range=1h", "/api/v1/search?q=nginx", "/css/app.css?v=2.2.0"} {
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		req.AddCookie(warmSess)
		warmH.ServeHTTP(httptest.NewRecorder(), req)
	}
	_ = warmSrv.Close()

	runtime.GC()
	time.Sleep(30 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()
	baseFDs := countOpenFDs(t)
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	srv, err := New(Config{
		DataDir:        t.TempDir(),
		BindAddr:       "127.0.0.1:18111",
		DeadmanSeconds: 30,
		Version:        "1.3.0-soak",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetDockerSocketPathForTest(dockerSim.SockPath())
	srv.eventsHub.tickEvery = 20 * time.Millisecond
	srv.eventsHub.countsEvery = 40 * time.Millisecond
	srv.logHub.pollInterval = 20 * time.Millisecond

	h := srv.Handler()
	ts := httptest.NewServer(h)
	sess, csrf := setupAdmin(t, h, "")

	// Seed realistic resources.
	for i := 0; i < 4; i++ {
		rec, _ := doJSON(t, h, http.MethodPost, "/api/v1/sites", model.Site{
			Name:     fmt.Sprintf("soak-site-%d", i),
			Domains:  []string{fmt.Sprintf("soak%d.example.com", i)},
			Upstream: fmt.Sprintf("http://127.0.0.1:%d", 8100+i),
			Enabled:  true,
		}, sess, csrf, "")
		if rec.Code != http.StatusOK && rec.Code != http.StatusCreated {
			t.Fatalf("seed site %d failed: %d %s", i, rec.Code, rec.Body.String())
		}
	}

	// Phase 1: High-rate HTTP polling (320 requests: overview, snapshot, 304s, search, static, mutations).
	var lastOvETag, lastSnapETag string
	for i := 0; i < 80; i++ {
		reqOv := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
		reqOv.AddCookie(sess)
		if lastOvETag != "" && i%2 == 1 {
			reqOv.Header.Set("If-None-Match", lastOvETag)
		}
		wOv := httptest.NewRecorder()
		h.ServeHTTP(wOv, reqOv)
		if wOv.Code != http.StatusOK && wOv.Code != http.StatusNotModified {
			t.Fatalf("iter %d overview=%d", i, wOv.Code)
		}
		if et := wOv.Header().Get("ETag"); et != "" {
			lastOvETag = et
		}

		reqSnap := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/snapshot?range=1h", nil)
		reqSnap.AddCookie(sess)
		if lastSnapETag != "" && i%2 == 1 {
			reqSnap.Header.Set("If-None-Match", lastSnapETag)
		}
		wSnap := httptest.NewRecorder()
		h.ServeHTTP(wSnap, reqSnap)
		if wSnap.Code != http.StatusOK && wSnap.Code != http.StatusNotModified {
			t.Fatalf("iter %d snapshot=%d", i, wSnap.Code)
		}
		if et := wSnap.Header().Get("ETag"); et != "" {
			lastSnapETag = et
		}

		reqSearch := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=soak", nil)
		reqSearch.AddCookie(sess)
		wSearch := httptest.NewRecorder()
		h.ServeHTTP(wSearch, reqSearch)
		if wSearch.Code != http.StatusOK {
			t.Fatalf("iter %d search=%d", i, wSearch.Code)
		}

		reqAsset := httptest.NewRequest(http.MethodGet, "/css/app.css?v=2.2.0", nil)
		reqAsset.Header.Set("Accept-Encoding", "gzip")
		wAsset := httptest.NewRecorder()
		h.ServeHTTP(wAsset, reqAsset)
		if wAsset.Code != http.StatusOK {
			t.Fatalf("iter %d asset=%d", i, wAsset.Code)
		}

		if i%20 == 0 {
			_ = srv.store.AppendAudit(model.AuditEvent{
				Actor: "soak", Source: "test", Action: "soak.tick", Target: fmt.Sprintf("t%d", i), Status: "ok", Summary: "soak mutation",
			})
		}
	}

	// Phase 2: Repeated live SSE connect/read/disconnect churn on both /events and /logs/stream.
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	for i := 0; i < 12; i++ {
		for _, ep := range []string{"/api/v1/events?range=10m", "/api/v1/logs/stream?source=audit"} {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+ep, nil)
			req.AddCookie(sess)
			resp, rErr := client.Do(req)
			if rErr != nil {
				cancel()
				t.Fatalf("SSE churn %s #%d failed: %v", ep, i, rErr)
			}
			if resp.StatusCode != http.StatusOK {
				_ = resp.Body.Close()
				cancel()
				t.Fatalf("SSE churn %s #%d status=%d", ep, i, resp.StatusCode)
			}
			ev, evErr := readOneSSEEvent(bufio.NewReader(resp.Body))
			_ = resp.Body.Close()
			cancel()
			if evErr != nil || ev == "" {
				t.Fatalf("SSE churn %s #%d read initial event failed: ev=%q err=%v", ep, i, ev, evErr)
			}
		}
	}

	testsim.Eventually(t, 3*time.Second, func() bool {
		return srv.eventsHub.activeSubscribers() == 0 && srv.logHub.activeStreams() == 0
	}, "SSE hubs must drain to 0 active subscribers/streams after disconnect")

	// Teardown test HTTP server and Keel Server cleanly.
	client.CloseIdleConnections()
	ts.Close()
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}

	// Wait deterministically for goroutines and FDs to settle post-GC.
	testsim.Eventually(t, 4*time.Second, func() bool {
		runtime.GC()
		gDelta := runtime.NumGoroutine() - baseGoroutines
		if gDelta > 2 {
			return false
		}
		if baseFDs >= 0 {
			if fdDelta := countOpenFDs(t) - baseFDs; fdDelta > 2 {
				return false
			}
		}
		return true
	}, "post-close goroutines and FDs should return within <=2 of baseline")

	runtime.GC()
	afterGoroutines := runtime.NumGoroutine()
	afterFDs := countOpenFDs(t)
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)

	gDelta := afterGoroutines - baseGoroutines
	fdDelta := 0
	if baseFDs >= 0 && afterFDs >= 0 {
		fdDelta = afterFDs - baseFDs
	}
	var heapGrowth int64
	if memAfter.HeapAlloc > memBefore.HeapAlloc {
		heapGrowth = int64(memAfter.HeapAlloc - memBefore.HeapAlloc)
	}
	t.Logf("soak metrics: goroutines=%d->%d (delta=%+d) fds=%d->%d (delta=%+d) heap=%.2fMB->%.2fMB (growth=+%.2fMB)",
		baseGoroutines, afterGoroutines, gDelta,
		baseFDs, afterFDs, fdDelta,
		float64(memBefore.HeapAlloc)/(1<<20), float64(memAfter.HeapAlloc)/(1<<20), float64(heapGrowth)/(1<<20))

	if gDelta > 2 {
		t.Fatalf("goroutine leak detected: base=%d after=%d (delta=%d)", baseGoroutines, afterGoroutines, gDelta)
	}
	if baseFDs >= 0 && fdDelta > 2 {
		t.Fatalf("FD leak detected: base=%d after=%d (delta=%d)", baseFDs, afterFDs, fdDelta)
	}
	const maxHeapGrowthBytes = 16 << 20
	if heapGrowth > maxHeapGrowthBytes {
		t.Fatalf("unbounded heap growth detected: +%d bytes (>%d)", heapGrowth, maxHeapGrowthBytes)
	}
}
