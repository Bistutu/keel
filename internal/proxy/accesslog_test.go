package proxy

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnalyzeAccessLogEdgeCases(t *testing.T) {
	longURI := "/search?q=" + strings.Repeat("a", 70*1024) // >64 KiB line
	lines := []string{
		// Standard Nginx combined IPv4
		`192.0.2.10 - - [20/Dec/2026:12:00:01 +0000] "GET /api/v1/sites?page=2 HTTP/1.1" 200 1234 "https://example.com/" "Mozilla/5.0"`,
		// IPv6 + empty bytes "-" + no proto in quotes
		`2001:db8::1 - admin [20/Dec/2026:12:00:02 +0000] "POST /upload" 201 -`,
		// Escaped quote in user-agent + 502 error
		`192.0.2.10 - - [20/Dec/2026:12:00:03 +0000] "GET /broken HTTP/2.0" 502 512 "-" "Bot \"v1\""`,
		// 404 error
		`198.51.100.7 - - [20/Dec/2026:12:00:04 +0000] "DELETE /gone?x=1 HTTP/1.1" 404 98 "-" "curl/8.0"`,
		// 301 redirect
		`198.51.100.7 - - [20/Dec/2026:12:00:05 +0000] "GET /old HTTP/1.1" 301 0 "-" "curl/8.0"`,
		// Malformed lines (must be ignored)
		``,
		`   `,
		`not a valid log line`,
		`192.0.2.1 - - [unterminated "GET /x HTTP/1.1" 200 10`,
		`192.0.2.1 - - [20/Dec/2026:12:00:06 +0000] "get /lower HTTP/1.1" 200 10`,
		`192.0.2.1 - - [20/Dec/2026:12:00:06 +0000] "GET /badstatus HTTP/1.1" 20 10`,
		`{not valid json`,
		`{"ts":1700000000.5,"status":200,"size":10} trailing`,
		`{"ts":1700000000.5,"status":99,"size":10}`,
		`{"ts":1700000000.5,"status":600,"size":10}`,
		// Caddy JSON with float ts, client_ip precedence, nested headers & User-Agent array
		`{"level":"info","ts":1734696001.1234,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"10.0.0.1","client_ip":"203.0.113.5","method":"GET","uri":"/api/v1/sites?limit=10","headers":{"User-Agent":["Mozilla/5.0 \"quoted\""],"Accept":["application/json"]},"tls":{"resumed":true,"version":772}},"size":4096,"status":200}`,
		// Caddy JSON with string ts, remote_ip fallback, bytes_written, escaped URI, 500 error
		`{"ts":"2026-12-20T12:00:07Z","status":500,"bytes_written":256,"request":{"remote_ip":"10.0.0.9","method":"POST","uri":"/api\/err?msg=a\"b\u0026c","headers":{"X-Nested":{"a":[1,true,false,null,{},"x"]}}}}`,
		// Caddy JSON with escaped unicode surrogate pair in unused field + duplicate status (last wins: 403)
		`{"ts":1734696002,"status":200,"status":403,"size":64,"extra":"\uD83D\uDE00","request":{"client_ip":"203.0.113.5","method":"GET","uri":"/admin"}}`,
		// Caddy JSON with >64 KiB line
		fmt.Sprintf(`{"ts":1734696003.5,"status":200,"size":12,"request":{"remote_ip":"10.0.0.2","method":"GET","uri":%q}}`, longURI),
		// Nginx with >64 KiB line
		fmt.Sprintf(`10.0.0.3 - - [20/Dec/2026:12:00:09 +0000] "GET %s HTTP/1.1" 200 7 "-" "bench"`, longURI),
	}

	input := strings.Join(lines, "\n") + "\n"
	stats := AnalyzeAccessLogReader(strings.NewReader(input), 10)

	if stats.TotalRequests != 10 {
		t.Fatalf("TotalRequests = %d, want 10 (recent=%+v topPaths=%+v)", stats.TotalRequests, stats.RecentErrors, stats.TopPaths)
	}
	wantBytes := int64(1234 + 0 + 512 + 98 + 0 + 4096 + 256 + 64 + 12 + 7)
	if stats.TotalBytes != wantBytes {
		t.Fatalf("TotalBytes = %d, want %d", stats.TotalBytes, wantBytes)
	}
	if stats.Status2xx != 5 || stats.Status3xx != 1 || stats.Status4xx != 2 || stats.Status5xx != 2 {
		t.Fatalf("statuses = (2xx=%d 3xx=%d 4xx=%d 5xx=%d), want (5 1 2 2)", stats.Status2xx, stats.Status3xx, stats.Status4xx, stats.Status5xx)
	}
	if len(stats.TopPaths) == 0 || stats.TopPaths[0].Key != "/api/v1/sites" || stats.TopPaths[0].Count != 2 {
		t.Fatalf("unexpected TopPaths[0]: %+v", stats.TopPaths)
	}
	if len(stats.TopIPs) == 0 || (stats.TopIPs[0].Key != "192.0.2.10" && stats.TopIPs[0].Key != "198.51.100.7" && stats.TopIPs[0].Key != "203.0.113.5") || stats.TopIPs[0].Count != 2 {
		t.Fatalf("unexpected TopIPs[0]: %+v", stats.TopIPs)
	}
	// Newest errors first: 403, 500, 404, 502
	wantErrStatuses := []int{403, 500, 404, 502}
	if len(stats.RecentErrors) != len(wantErrStatuses) {
		t.Fatalf("len(RecentErrors) = %d, want %d", len(stats.RecentErrors), len(wantErrStatuses))
	}
	for i, want := range wantErrStatuses {
		if stats.RecentErrors[i].Status != want {
			t.Fatalf("RecentErrors[%d].Status = %d, want %d", i, stats.RecentErrors[i].Status, want)
		}
	}
	// Verify unescaped Caddy URI & string TS
	if stats.RecentErrors[1].Path != `/api/err?msg=a"b&c` {
		t.Fatalf("unescaped Caddy URI = %q, want %q", stats.RecentErrors[1].Path, `/api/err?msg=a"b&c`)
	}
	if stats.RecentErrors[1].Time != "2026-12-20T12:00:07Z" {
		t.Fatalf("Caddy string TS = %q", stats.RecentErrors[1].Time)
	}
	if stats.RecentErrors[0].Time != "1734696002.000" {
		t.Fatalf("Caddy float TS = %q, want 1734696002.000", stats.RecentErrors[0].Time)
	}
	if stats.RecentErrors[0].ClientIP != "203.0.113.5" {
		t.Fatalf("Caddy client_ip = %q, want 203.0.113.5", stats.RecentErrors[0].ClientIP)
	}
}

func TestAnalyzeAccessLogFileSecurityAndTail(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	var b strings.Builder
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "127.0.0.1 - - [20/Dec/2026:12:00:00 +0000] \"GET /item/%d HTTP/1.1\" 200 100 \"-\" \"agent\"\n", i)
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	// Reject symlinks
	linkPath := filepath.Join(dir, "link.log")
	if err := os.Symlink(logPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := AnalyzeAccessLogFile(linkPath, 1024, 5); err == nil {
		t.Fatal("expected symlink rejection")
	}
	// Reject private dir
	if _, err := AnalyzeAccessLogFile("/etc/passwd", 1024, 5); err == nil {
		t.Fatal("expected /etc rejection")
	}
	// Tail truncation
	stats, err := AnalyzeAccessLogFile(logPath, 512, 5)
	if err != nil {
		t.Fatalf("AnalyzeAccessLogFile failed: %v", err)
	}
	if !stats.Truncated || stats.TotalRequests == 0 || stats.TotalRequests >= 100 {
		t.Fatalf("expected truncated partial tail stats, got %+v", stats)
	}
}

func TestAnalyzeAccessLogCardinalityCap(t *testing.T) {
	// Emit >maxAccessLogCardinality unique paths and IPs to prove memory stays bounded
	// while total request counters remain exact.
	total := maxAccessLogCardinality + 500
	var b bytes.Buffer
	b.Grow(total * 96)
	for i := 0; i < total; i++ {
		fmt.Fprintf(&b, `{"ts":1734696001,"status":200,"size":10,"request":{"client_ip":"10.%d.%d.%d","method":"GET","uri":"/scan/%d"}}`+"\n",
			(i>>16)&0xff, (i>>8)&0xff, i&0xff, i)
	}
	// Repeat the first entry 5 extra times so it clearly wins TopPaths/TopIPs.
	for i := 0; i < 5; i++ {
		b.WriteString(`{"ts":1734696001,"status":200,"size":10,"request":{"client_ip":"10.0.0.0","method":"GET","uri":"/scan/0"}}` + "\n")
	}

	stats := AnalyzeAccessLogReader(&b, 100)
	if stats.TotalRequests != int64(total+5) {
		t.Fatalf("TotalRequests = %d, want %d", stats.TotalRequests, total+5)
	}
	if len(stats.TopPaths) != 100 || stats.TopPaths[0].Key != "/scan/0" || stats.TopPaths[0].Count != 6 {
		t.Fatalf("unexpected TopPaths under cardinality cap: len=%d top0=%+v", len(stats.TopPaths), stats.TopPaths[0])
	}
	if len(stats.TopIPs) != 100 || stats.TopIPs[0].Key != "10.0.0.0" || stats.TopIPs[0].Count != 6 {
		t.Fatalf("unexpected TopIPs under cardinality cap: len=%d top0=%+v", len(stats.TopIPs), stats.TopIPs[0])
	}
}

func buildNginxLog20MB() []byte {
	var b bytes.Buffer
	b.Grow(20<<20 + 4096)
	statuses := [5]int{200, 200, 200, 304, 502}
	for i := 0; b.Len() < 20<<20; i++ {
		fmt.Fprintf(&b, "198.51.100.%d - - [20/Dec/2026:12:%02d:%02d +0000] \"GET /api/v1/sites/%d?tab=certs HTTP/1.1\" %d %d \"https://example.com/\" \"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36\"\n",
			i%250, (i/60)%60, i%60, i%40, statuses[i%5], 512+(i%4096))
	}
	return b.Bytes()
}

func buildCaddyLog20MB() []byte {
	var b bytes.Buffer
	b.Grow(20<<20 + 4096)
	statuses := [5]int{200, 200, 200, 304, 502}
	for i := 0; b.Len() < 20<<20; i++ {
		fmt.Fprintf(&b, "{\"level\":\"info\",\"ts\":1734696001.%03d,\"logger\":\"http.log.access\",\"msg\":\"handled request\",\"request\":{\"remote_ip\":\"198.51.100.%d\",\"client_ip\":\"203.0.113.%d\",\"method\":\"GET\",\"uri\":\"/api/v1/sites/%d?tab=certs\",\"headers\":{\"User-Agent\":[\"Mozilla/5.0\"]}},\"size\":%d,\"status\":%d}\n",
			i%1000, i%250, i%100, i%40, 512+(i%4096), statuses[i%5])
	}
	return b.Bytes()
}

func BenchmarkAnalyzeNginxLog20MB(b *testing.B) {
	data := buildNginxLog20MB()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := AnalyzeAccessLogReader(bytes.NewReader(data), 10)
		if s.TotalRequests == 0 {
			b.Fatal("empty stats")
		}
	}
}

func BenchmarkAnalyzeCaddyLog20MB(b *testing.B) {
	data := buildCaddyLog20MB()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := AnalyzeAccessLogReader(bytes.NewReader(data), 10)
		if s.TotalRequests == 0 {
			b.Fatal("empty stats")
		}
	}
}
