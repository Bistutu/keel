package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

func TestDistFS(t *testing.T) {
	fsys := DistFS()
	if fsys == nil {
		t.Fatal("DistFS returned nil")
	}
	raw, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		t.Fatalf("read index.html from DistFS: %v", err)
	}
	if len(raw) == 0 || !bytes.Contains(bytes.ToLower(raw), []byte("<!doctype html")) {
		t.Fatalf("unexpected index.html content (len=%d)", len(raw))
	}
}

func TestAssetEntryMIMEETagGzipAndLazyCache(t *testing.T) {
	cache := newAssetCache(DistFS())

	// Requesting index.html (< 1024 B) must NOT eagerly compress vendor/xterm/xterm.js.
	rawHTML, gzHTML, etagHTML, ctHTML, ok := cache.entry("index.html")
	if !ok {
		t.Fatal("expected index.html to exist")
	}
	if ctHTML != "text/html; charset=utf-8" {
		t.Fatalf("index.html content type = %q, want text/html; charset=utf-8", ctHTML)
	}
	sumHTML := sha256.Sum256(rawHTML)
	wantETag := `W/"` + hex.EncodeToString(sumHTML[:8]) + `"`
	if etagHTML != wantETag {
		t.Fatalf("index.html ETag = %q, want %q", etagHTML, wantETag)
	}
	if len(rawHTML) < minPrecompressBytes && gzHTML != nil {
		t.Fatalf("expected nil gzip for small index.html (%d B), got %d B", len(rawHTML), len(gzHTML))
	}

	// Verify per-asset laziness: unrelated large asset remains uninitialized until accessed.
	if xtermSlot := cache.slots["vendor/xterm/xterm.js"]; xtermSlot == nil {
		t.Fatal("expected vendor/xterm/xterm.js in slot table")
	} else if xtermSlot.rec.raw != nil || xtermSlot.rec.gz != nil {
		t.Fatal("expected vendor/xterm/xterm.js to remain lazily unmaterialized until requested")
	}

	// Compressible large JS asset (>= 1024 B) must produce valid gzip-9 bytes smaller than raw.
	rawJS, gzJS, etagJS, ctJS, ok := AssetEntry("js/app.js")
	if !ok {
		t.Fatal("expected js/app.js to exist")
	}
	if ctJS != "application/javascript; charset=utf-8" {
		t.Fatalf("js/app.js content type = %q", ctJS)
	}
	if len(rawJS) < minPrecompressBytes {
		t.Fatalf("expected js/app.js >= %d B, got %d", minPrecompressBytes, len(rawJS))
	}
	if len(gzJS) == 0 || len(gzJS) >= len(rawJS) {
		t.Fatalf("expected valid smaller gzip for js/app.js: raw=%d gz=%d", len(rawJS), len(gzJS))
	}
	gr, err := gzip.NewReader(bytes.NewReader(gzJS))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	decoded, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || !bytes.Equal(decoded, rawJS) {
		t.Fatalf("gunzipped js/app.js mismatch (err=%v, len=%d vs %d)", err, len(decoded), len(rawJS))
	}

	// Cache hit returns identical backing slice & metadata across repeated and normalized calls.
	for _, alias := range []string{"js/app.js", "/js/app.js", "./js/app.js", "js//app.js"} {
		r2, g2, e2, c2, ok2 := AssetEntry(alias)
		if !ok2 || e2 != etagJS || c2 != ctJS || &r2[0] != &rawJS[0] || &g2[0] != &gzJS[0] {
			t.Fatalf("AssetEntry(%q) did not return cached entry", alias)
		}
	}

	// CSS MIME type check.
	_, gzCSS, _, ctCSS, ok := AssetEntry("css/app.css")
	if !ok || ctCSS != "text/css; charset=utf-8" || len(gzCSS) == 0 {
		t.Fatalf("css/app.css unexpected result: ok=%v ct=%q gzLen=%d", ok, ctCSS, len(gzCSS))
	}

	// Extensionless file >= 1024 B must not be gzipped.
	rawLic, gzLic, _, _, ok := AssetEntry("vendor/xterm/LICENSE")
	if !ok || len(rawLic) < minPrecompressBytes || gzLic != nil {
		t.Fatalf("vendor/xterm/LICENSE unexpected result: ok=%v raw=%d gz=%d", ok, len(rawLic), len(gzLic))
	}

	// Root/empty/dot aliases resolve to index.html.
	for _, rootAlias := range []string{"", "/", ".", "/index.html", "./index.html"} {
		r, _, e, _, ok := AssetEntry(rootAlias)
		if !ok || e != etagHTML || !bytes.Equal(r, rawHTML) {
			t.Fatalf("AssetEntry(%q) did not resolve to index.html", rootAlias)
		}
	}
}

func TestAssetEntryGzipThresholdAndMIMESynthetic(t *testing.T) {
	compressible1023 := bytes.Repeat([]byte("a"), minPrecompressBytes-1)
	compressible1024 := bytes.Repeat([]byte("a"), minPrecompressBytes)
	// Pseudo-random incompressible bytes >= 1024 B (deterministic LCG).
	incompressible := make([]byte, 2048)
	var x uint32 = 0x12345678
	for i := range incompressible {
		x = x*1664525 + 1013904223
		incompressible[i] = byte(x >> 24)
	}

	mfs := fstest.MapFS{
		"small.js":    &fstest.MapFile{Data: compressible1023},
		"exact.mjs":   &fstest.MapFile{Data: compressible1024},
		"icon.svg":    &fstest.MapFile{Data: compressible1024},
		"data.json":   &fstest.MapFile{Data: compressible1024},
		"notes.txt":   &fstest.MapFile{Data: compressible1024},
		"random.txt":  &fstest.MapFile{Data: incompressible},
		"picture.png": &fstest.MapFile{Data: compressible1024},
	}
	c := newAssetCache(mfs)

	if _, gz, _, ct, ok := c.entry("small.js"); !ok || gz != nil || ct != "application/javascript; charset=utf-8" {
		t.Fatalf("small.js: ok=%v gzLen=%d ct=%q", ok, len(gz), ct)
	}
	if _, gz, _, ct, ok := c.entry("exact.mjs"); !ok || len(gz) == 0 || ct != "application/javascript; charset=utf-8" {
		t.Fatalf("exact.mjs: ok=%v gzLen=%d ct=%q", ok, len(gz), ct)
	}
	if _, gz, _, ct, ok := c.entry("icon.svg"); !ok || len(gz) == 0 || ct != "image/svg+xml" {
		t.Fatalf("icon.svg: ok=%v gzLen=%d ct=%q", ok, len(gz), ct)
	}
	if _, gz, _, ct, ok := c.entry("data.json"); !ok || len(gz) == 0 || ct != "application/json; charset=utf-8" {
		t.Fatalf("data.json: ok=%v gzLen=%d ct=%q", ok, len(gz), ct)
	}
	if _, gz, _, ct, ok := c.entry("notes.txt"); !ok || len(gz) == 0 || ct != "text/plain; charset=utf-8" {
		t.Fatalf("notes.txt: ok=%v gzLen=%d ct=%q", ok, len(gz), ct)
	}
	if _, gz, _, _, ok := c.entry("random.txt"); !ok || gz != nil {
		t.Fatalf("incompressible random.txt should drop gz: ok=%v gzLen=%d", ok, len(gz))
	}
	if _, gz, _, ct, ok := c.entry("picture.png"); !ok || gz != nil || !strings.HasPrefix(ct, "image/png") {
		t.Fatalf("picture.png should not gzip: ok=%v gzLen=%d ct=%q", ok, len(gz), ct)
	}
}

func TestAssetEntryRejectsPathTraversalAndMissing(t *testing.T) {
	badPaths := []string{
		"..",
		"../index.html",
		"/../index.html",
		"js/../index.html",
		"js/../../etc/passwd",
		"js/..",
		`js\app.js`,
		`..\index.html`,
		"index.html\x00",
		"js/does-not-exist.js",
		"js", // directory, not a file
	}
	for _, bad := range badPaths {
		if raw, gz, etag, ct, ok := AssetEntry(bad); ok || raw != nil || gz != nil || etag != "" || ct != "" {
			t.Fatalf("AssetEntry(%q) expected rejection, got ok=%v rawLen=%d etag=%q ct=%q", bad, ok, len(raw), etag, ct)
		}
	}
}

func TestAssetEntryConcurrentColdAccess(t *testing.T) {
	cache := newAssetCache(DistFS())
	targets := []string{"index.html", "js/app.js", "css/app.css", "js/i18n.js"}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 32; i++ {
				target := targets[(id+i)%len(targets)]
				raw, _, etag, ct, ok := cache.entry(target)
				if !ok || len(raw) == 0 || etag == "" || ct == "" {
					t.Errorf("concurrent entry(%q) failed: ok=%v len=%d etag=%q ct=%q", target, ok, len(raw), etag, ct)
				}
			}
		}(g)
	}
	wg.Wait()
}

func BenchmarkAssetEntryCold(b *testing.B) {
	b.Run("index_html", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c := newAssetCache(DistFS())
			raw, _, _, _, ok := c.entry("index.html")
			if !ok || len(raw) == 0 {
				b.Fatal("index.html missing")
			}
		}
	})
	b.Run("js_app", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c := newAssetCache(DistFS())
			raw, gz, _, _, ok := c.entry("js/app.js")
			if !ok || len(raw) == 0 || len(gz) == 0 {
				b.Fatal("js/app.js missing")
			}
		}
	})
}

func BenchmarkAssetEntryWarm(b *testing.B) {
	if _, _, _, _, ok := AssetEntry("js/app.js"); !ok {
		b.Fatal("warm-up failed")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, gz, etag, ct, ok := AssetEntry("js/app.js")
		if !ok || len(raw) == 0 || len(gz) == 0 || etag == "" || ct == "" {
			b.Fatal("warm lookup failed")
		}
	}
}
