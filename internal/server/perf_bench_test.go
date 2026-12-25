package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/syssec"
)

func setupPerfTestServer(t *testing.T) (*Server, http.Handler, *http.Cookie, string) {
	t.Helper()
	srv, err := New(Config{
		DataDir:        t.TempDir(),
		BindAddr:       "127.0.0.1:18099",
		AllowShell:     false,
		DeadmanSeconds: 30,
		Version:        "1.3.0-perf",
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	h := srv.Handler()

	raw, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "PerfPassword!2026",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("setup failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			CSRFToken string `json:"csrf_token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	var sess *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sess = c
			break
		}
	}
	if sess == nil {
		t.Fatal("missing session cookie")
	}
	return srv, h, sess, env.Data.CSRFToken
}

func BenchmarkOverview304(b *testing.B) {
	_, h, sess := setupBenchServer(b)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	req.AddCookie(sess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("warmup failed: %d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		b.Fatal("missing ETag on /api/v1/overview")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
		r.AddCookie(sess)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotModified {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func BenchmarkDashboardSnapshot304(b *testing.B) {
	_, h, sess := setupBenchServer(b)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/snapshot?range=1h", nil)
	req.AddCookie(sess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("warmup failed: %d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		b.Fatal("missing ETag on /api/v1/dashboard/snapshot")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/snapshot?range=1h", nil)
		r.AddCookie(sess)
		r.Header.Set("If-None-Match", etag)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotModified {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func TestResponseCacheHit304AndInvalidationOnMutation(t *testing.T) {
	srv, h, sess, _ := setupPerfTestServer(t)

	for _, path := range []string{"/api/v1/overview", "/api/v1/dashboard/snapshot?range=1h"} {
		r1 := httptest.NewRequest(http.MethodGet, path, nil)
		r1.AddCookie(sess)
		w1 := httptest.NewRecorder()
		h.ServeHTTP(w1, r1)
		if w1.Code != http.StatusOK {
			t.Fatalf("%s first GET = %d", path, w1.Code)
		}
		etag1 := w1.Header().Get("ETag")
		if etag1 == "" || w1.Header().Get("X-Request-Id") == "" {
			t.Fatalf("%s missing ETag=%q or X-Request-Id=%q", path, etag1, w1.Header().Get("X-Request-Id"))
		}

		// Conditional GET hits pre-serialized cache -> 304 Not Modified.
		r2 := httptest.NewRequest(http.MethodGet, path, nil)
		r2.AddCookie(sess)
		r2.Header.Set("If-None-Match", etag1)
		w2 := httptest.NewRecorder()
		h.ServeHTTP(w2, r2)
		if w2.Code != http.StatusNotModified {
			t.Fatalf("%s cached 304 got %d", path, w2.Code)
		}

		// Mutate store -> MutationGen bumps -> cache invalidates immediately -> 200 with new ETag.
		_ = srv.store.AppendAudit(model.AuditEvent{
			Actor: "tester", Source: "unit", Action: "cache.invalidate", Target: path, Status: "ok", Summary: "bump",
		})
		r3 := httptest.NewRequest(http.MethodGet, path, nil)
		r3.AddCookie(sess)
		r3.Header.Set("If-None-Match", etag1)
		w3 := httptest.NewRecorder()
		h.ServeHTTP(w3, r3)
		if w3.Code != http.StatusOK {
			t.Fatalf("%s after mutation expected 200, got %d", path, w3.Code)
		}
		if etag3 := w3.Header().Get("ETag"); etag3 == "" || etag3 == etag1 {
			t.Fatalf("%s expected fresh ETag after mutation, got %q vs %q", path, etag3, etag1)
		}
	}
}

type failingSSEWriter struct {
	header http.Header
	code   int
}

func (f *failingSSEWriter) Header() http.Header        { return f.header }
func (f *failingSSEWriter) WriteHeader(statusCode int) { f.code = statusCode }
func (f *failingSSEWriter) Write([]byte) (int, error)  { return 0, errors.New("broken pipe") }
func (f *failingSSEWriter) Flush()                     {}

func TestSSEMaxSubscribersAndWriteErrorCleanup(t *testing.T) {
	srv, h, sess, _ := setupPerfTestServer(t)

	// 1. Events hub subscriber cap -> 65th returns errTooManySubscribers (HTTP 429).
	unsubs := make([]func(), 0, maxSSESubscribers)
	for i := 0; i < maxSSESubscribers; i++ {
		_, _, _, unsub, err := srv.eventsHub.subscribe("")
		if err != nil {
			t.Fatalf("events subscribe #%d failed: %v", i, err)
		}
		unsubs = append(unsubs, unsub)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	req.AddCookie(sess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when events hub is at cap, got %d body=%s", rec.Code, rec.Body.String())
	}
	for _, fn := range unsubs {
		fn()
	}

	// 2. Failing SSE writer terminates immediately and cleans up subscriber count to 0.
	fw := &failingSSEWriter{header: make(http.Header)}
	reqFail := httptest.NewRequest(http.MethodGet, "/api/v1/events", nil)
	reqFail.AddCookie(sess)
	h.ServeHTTP(fw, reqFail)
	if got := srv.eventsHub.activeSubscribers(); got != 0 {
		t.Fatalf("expected 0 active events subscribers after write error, got %d", got)
	}

	// 3. Log hub subscriber cap -> 65th returns HTTP 429.
	logUnsubs := make([]func(), 0, maxSSESubscribers)
	for i := 0; i < maxSSESubscribers; i++ {
		_, _, unsub, err := srv.logHub.subscribe("audit", "", "", "")
		if err != nil {
			t.Fatalf("log subscribe #%d failed: %v", i, err)
		}
		logUnsubs = append(logUnsubs, unsub)
	}
	reqLog := httptest.NewRequest(http.MethodGet, "/api/v1/logs/stream?source=audit", nil)
	reqLog.AddCookie(sess)
	recLog := httptest.NewRecorder()
	h.ServeHTTP(recLog, reqLog)
	if recLog.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when log hub is at cap, got %d body=%s", recLog.Code, recLog.Body.String())
	}
	for _, fn := range logUnsubs {
		fn()
	}

	// 4. etagBufPool cap discards oversized buffers cleanly.
	big := bytes.NewBuffer(make([]byte, 0, maxPooledEtagBufBytes+4096))
	putEtagBuf(big)
	small := bytes.NewBuffer(make([]byte, 0, 1024))
	putEtagBuf(small)
}

func TestServerTestHooksAndSoakClose(t *testing.T) {
	beforeG := runtime.NumGoroutine()

	srv, err := New(Config{
		DataDir:        t.TempDir(),
		BindAddr:       "127.0.0.1:18100",
		AllowShell:     false,
		DeadmanSeconds: 30,
		Version:        "1.3.0-hooks",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv.SetDockerSocketPathForTest("")
	srv.SetProcRootForTest(t.TempDir())
	srv.SetS3HTTPClientForTest(http.DefaultClient)
	srv.SetSyssecOptionsForTest(syssec.Options{
		SSHConfigPath: filepath.Join(t.TempDir(), "sshd_config"),
		HostsPath:     filepath.Join(t.TempDir(), "hosts"),
	})
	if err := srv.SetACMEOptionsForTest(acme.Options{
		HTTPClient:        http.DefaultClient,
		AllowInsecureHTTP: true,
	}); err != nil {
		t.Fatalf("SetACMEOptionsForTest: %v", err)
	}
	if err := srv.SetAlertsHTTPClientForTest(http.DefaultClient); err != nil {
		t.Fatalf("SetAlertsHTTPClientForTest: %v", err)
	}
	if err := srv.SetDBMgrOptionsForTest(dbmgr.Options{
		Runner: func(context.Context, []string, string, ...string) ([]byte, error) {
			return []byte("ok\n"), nil
		},
	}); err != nil {
		t.Fatalf("SetDBMgrOptionsForTest: %v", err)
	}

	// Exercise search index (verifying embedded searchIndex + no global leak).
	hits := srv.querySearchIndex(context.Background(), "nginx", true)
	if len(hits) == 0 {
		t.Fatal("expected catalog hits from embedded searchIndex")
	}
	if !strings.Contains(strings.ToLower(hits[0].Title+hits[0].Subtitle+hits[0].ID), "nginx") {
		t.Fatalf("unexpected hit: %+v", hits[0])
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Give runtime a brief beat to reclaim exited goroutines.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= beforeG+4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if afterG := runtime.NumGoroutine(); afterG > beforeG+6 {
		t.Fatalf("potential goroutine leak after Server.Close: before=%d after=%d", beforeG, afterG)
	}
}
