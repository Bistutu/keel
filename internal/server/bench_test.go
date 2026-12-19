package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func setupBenchServer(b *testing.B) (*Server, http.Handler, *http.Cookie) {
	b.Helper()
	srv, err := New(Config{
		DataDir:        b.TempDir(),
		BindAddr:       "127.0.0.1:18090",
		AllowShell:     false,
		DeadmanSeconds: 30,
		Version:        "1.0.1-bench",
	})
	if err != nil {
		b.Fatalf("server.New: %v", err)
	}
	b.Cleanup(func() { _ = srv.Close() })
	h := srv.Handler()

	raw, _ := json.Marshal(map[string]string{
		"username": "admin",
		"password": "BenchPassword!2026",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/setup", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		b.Fatalf("setup failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var sess *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sess = c
			break
		}
	}
	if sess == nil {
		b.Fatal("missing session cookie")
	}
	return srv, h, sess
}

func BenchmarkOverviewCached(b *testing.B) {
	_, h, sess := setupBenchServer(b)
	// Warm caches once before timing.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
	req.AddCookie(sess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("warmup failed: %d", rec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
		r.AddCookie(sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func BenchmarkDashboardSnapshot(b *testing.B) {
	_, h, sess := setupBenchServer(b)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/snapshot?range=1h", nil)
	req.AddCookie(sess)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("warmup failed: %d", rec.Code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/snapshot?range=1h", nil)
		r.AddCookie(sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func BenchmarkSearch(b *testing.B) {
	_, h, sess := setupBenchServer(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/search?q=nginx", nil)
		r.AddCookie(sess)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func BenchmarkStaticAssetETag(b *testing.B) {
	_, h, _ := setupBenchServer(b)
	req := httptest.NewRequest(http.MethodGet, "/css/app.css", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("warmup failed: %d", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		b.Fatal("expected ETag header on /css/app.css")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := httptest.NewRequest(http.MethodGet, "/css/app.css", nil)
		r.Header.Set("If-None-Match", etag)
		r.Header.Set("Accept-Encoding", "gzip")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotModified {
			b.Fatalf("unexpected status %d", w.Code)
		}
	}
}
