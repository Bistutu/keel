package diff

import (
	"fmt"
	"strings"
	"testing"
)

func TestSHA256Hex(t *testing.T) {
	got := SHA256Hex("hello")
	want := "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if got != want {
		t.Fatalf("SHA256Hex(hello) = %q, want %q", got, want)
	}
}

func TestUnifiedIdenticalAndHasChanges(t *testing.T) {
	if HasChanges("a", "a") {
		t.Fatal("expected HasChanges false")
	}
	if !HasChanges("a", "b") {
		t.Fatal("expected HasChanges true")
	}
	if d := Unified("a.txt", "same\nline\n", "same\nline\n", 3); d != "" {
		t.Fatalf("expected empty diff, got:\n%s", d)
	}
}

func TestUnifiedCreateDeleteModifyAndDoublePlusMinus(t *testing.T) {
	created := Unified("new.conf", "", "line1\nline2\n", 3)
	if !strings.Contains(created, "--- /dev/null") || !strings.Contains(created, "+++ b/new.conf") {
		t.Fatalf("unexpected create header:\n%s", created)
	}
	add, rem := SummarizeStats(created)
	if add != 2 || rem != 0 {
		t.Fatalf("create stats = (+%d -%d), want (+2 -0)", add, rem)
	}

	deleted := Unified("old.conf", "alpha\nbeta\n", "", 3)
	if !strings.Contains(deleted, "--- a/old.conf") || !strings.Contains(deleted, "+++ /dev/null") {
		t.Fatalf("unexpected delete header:\n%s", deleted)
	}
	add, rem = SummarizeStats(deleted)
	if add != 0 || rem != 2 {
		t.Fatalf("delete stats = (+%d -%d), want (+0 -2)", add, rem)
	}

	before := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	after := "a\nb\nc\nD\ne\nf\ng\nh\ni\nJ\nk\n"
	mod := Unified("app.yaml", before, after, 1)
	if !strings.Contains(mod, "-d\n+D\n") || !strings.Contains(mod, "-j\n+J\n+k\n") {
		t.Fatalf("unexpected modify diff:\n%s", mod)
	}
	if strings.Count(mod, "@@") != 4 {
		t.Fatalf("expected 2 hunks, got:\n%s", mod)
	}
	add, rem = SummarizeStats(mod)
	if add != 3 || rem != 2 {
		t.Fatalf("modify stats = (+%d -%d), want (+3 -2)", add, rem)
	}

	// Content lines beginning with ++ or -- must be counted accurately.
	pp := Unified("c.txt", "--comment\n", "++inc\n", 3)
	add, rem = SummarizeStats(pp)
	if add != 1 || rem != 1 {
		t.Fatalf("expected (+1 -1) for ++/-- lines, got (+%d -%d) in:\n%s", add, rem, pp)
	}
}

func TestUnifiedLargeInputAndByteCap(t *testing.T) {
	var b1, b2 strings.Builder
	for i := 0; i < 2500; i++ {
		fmt.Fprintf(&b1, "old-%d\n", i)
		fmt.Fprintf(&b2, "new-%d\n", i)
	}
	out := Unified("huge.txt", b1.String(), b2.String(), 3)
	if !strings.Contains(out, "Diff truncated for large input") {
		t.Fatalf("expected truncation marker for huge input")
	}
	add, rem := SummarizeStats(out)
	if add != 500 || rem != 500 {
		t.Fatalf("expected capped stats (+500 -500), got (+%d -%d)", add, rem)
	}

	capped, trunc := UnifiedLimited("huge.txt", "a\n"+strings.Repeat("x\n", 100), "b\n"+strings.Repeat("y\n", 100), 3, 64)
	if !trunc || !strings.Contains(capped, "Diff truncated") {
		t.Fatalf("expected byte cap truncation, got trunc=%v:\n%s", trunc, capped)
	}
}

func makeConfigLines(n int) []string {
	lines := make([]string, n)
	for i := 0; i < n; i++ {
		lines[i] = fmt.Sprintf("    location /api/v1/resource-%05d { proxy_pass http://127.0.0.1:%d; }", i, 8000+(i%1000))
	}
	return lines
}

func makeDiffPair(mode string, n int) (string, string) {
	a := makeConfigLines(n)
	b := make([]string, len(a))
	copy(b, a)
	switch mode {
	case "small_mid":
		b[n/2] = "    location /api/v1/resource-mid-changed { proxy_pass http://127.0.0.1:9999; }"
	case "top_and_bottom":
		b[5] = "    location /api/v1/resource-top-changed { proxy_pass http://127.0.0.1:9001; }"
		b[n-6] = "    location /api/v1/resource-bot-changed { proxy_pass http://127.0.0.1:9002; }"
	case "scattered_10pct":
		for i := 0; i < n; i += 10 {
			b[i] = fmt.Sprintf("    location /api/v1/resource-%05d-v2 { proxy_pass http://127.0.0.1:9100; }", i)
		}
	case "full_rewrite":
		for i := 0; i < n; i++ {
			b[i] = fmt.Sprintf("    server_name changed-%05d.example.com;", i)
		}
	}
	return strings.Join(a, "\n") + "\n", strings.Join(b, "\n") + "\n"
}

func TestUnifiedTopAndBottomNoFallback(t *testing.T) {
	for _, n := range []int{2000, 10000} {
		before, after := makeDiffPair("top_and_bottom", n)
		out, truncated := UnifiedLimited("nginx.conf", before, after, 3, 0)
		if truncated {
			t.Fatalf("n=%d: expected non-truncated exact diff, got truncated (len=%d)", n, len(out))
		}
		if len(out) > 2048 {
			t.Fatalf("n=%d: expected tiny diff (<2048 B), got %d B:\n%.400s", n, len(out), out)
		}
		add, rem := SummarizeStats(out)
		if add != 2 || rem != 2 {
			t.Fatalf("n=%d: stats = (+%d -%d), want (+2 -2)\n%s", n, add, rem, out)
		}
		if strings.Count(out, "@@") != 4 {
			t.Fatalf("n=%d: expected 2 hunks, got:\n%s", n, out)
		}
	}
}

func TestUnifiedSmallMidAndScattered(t *testing.T) {
	before, after := makeDiffPair("small_mid", 10000)
	out, trunc := UnifiedLimited("nginx.conf", before, after, 3, 0)
	if trunc || len(out) > 1024 {
		t.Fatalf("small_mid 10k: trunc=%v len=%d", trunc, len(out))
	}
	if add, rem := SummarizeStats(out); add != 1 || rem != 1 {
		t.Fatalf("small_mid 10k stats = (+%d -%d), want (+1 -1)", add, rem)
	}

	b2, a2 := makeDiffPair("scattered_10pct", 2000)
	out2, trunc2 := UnifiedLimited("nginx.conf", b2, a2, 1, 0)
	if trunc2 {
		t.Fatalf("scattered_10pct 2k unexpectedly truncated")
	}
	if add, rem := SummarizeStats(out2); add != 200 || rem != 200 {
		t.Fatalf("scattered_10pct 2k stats = (+%d -%d), want (+200 -200)", add, rem)
	}
}

func BenchmarkDiffModes(b *testing.B) {
	cases := []struct {
		name string
		mode string
		n    int
	}{
		{"small_mid_10k", "small_mid", 10000},
		{"top_and_bottom_2k", "top_and_bottom", 2000},
		{"top_and_bottom_10k", "top_and_bottom", 10000},
		{"scattered_10pct_2k", "scattered_10pct", 2000},
		{"scattered_10pct_10k", "scattered_10pct", 10000},
		{"full_rewrite_2500", "full_rewrite", 2500},
	}
	for _, tc := range cases {
		before, after := makeDiffPair(tc.mode, tc.n)
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				out := Unified("nginx.conf", before, after, 3)
				if out == "" {
					b.Fatal("empty diff")
				}
			}
		})
	}
}
