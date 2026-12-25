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

func TestUnifiedGoldenMatrix(t *testing.T) {
	smA, smB := makeDiffPair("small_mid", 10000)
	tbA, tbB := makeDiffPair("top_and_bottom", 10000)
	scA, scB := makeDiffPair("scattered_10pct", 2000)
	sc10A, sc10B := makeDiffPair("scattered_10pct", 10000)
	frA, frB := makeDiffPair("full_rewrite", 2500)

	var reA, reB []string
	for i := 0; i < 1200; i++ {
		if i%20 == 0 {
			reA = append(reA, "DUP_LINE")
			reB = append(reB, "DUP_LINE")
		} else {
			reA = append(reA, fmt.Sprintf("uniq-%04d", i))
			reB = append(reB, fmt.Sprintf("uniq-%04d", i))
		}
	}
	for i := 100; i < 200; i++ {
		reB[i], reB[i+500] = reB[i+500], reB[i]
	}
	reAStr, reBStr := strings.Join(reA, "\n")+"\n", strings.Join(reB, "\n")+"\n"

	cases := []struct {
		name      string
		a, b      string
		ctx, capB int
		wantLen   int
		wantTrunc bool
		wantAdd   int
		wantRem   int
		wantSHA   string
	}{
		{name: "trailing_nl_only", a: "a\nb\n", b: "a\nb", ctx: 3, wantLen: 0, wantTrunc: false, wantAdd: 0, wantRem: 0, wantSHA: "e3b0c44298fc1c14"},
		{name: "add_empty_tail", a: "a\nb\n", b: "a\nb\n\n", ctx: 3, wantLen: 50, wantTrunc: false, wantAdd: 1, wantRem: 0, wantSHA: "ed53cc3d47029582"},
		{name: "del_empty_tail", a: "a\nb\n\n", b: "a\nb\n", ctx: 0, wantLen: 44, wantTrunc: false, wantAdd: 0, wantRem: 1, wantSHA: "d2831f2be6d6d828"},
		{name: "empty_line_change", a: "a\n\n", b: "a\nx\n", ctx: 0, wantLen: 47, wantTrunc: false, wantAdd: 1, wantRem: 1, wantSHA: "618365364592bab5"},
		{name: "single_nl_vs_empty", a: "\n", b: "", ctx: 3, wantLen: 45, wantTrunc: false, wantAdd: 0, wantRem: 1, wantSHA: "550ac4813f8dd92c"},
		{name: "empty_vs_single_nl", a: "", b: "\n", ctx: 3, wantLen: 45, wantTrunc: false, wantAdd: 1, wantRem: 0, wantSHA: "262d1363b1c2485e"},
		{name: "insert_at_start_ctx0", a: "L6\nL7\nL8\n", b: "new\nL6\nL7\nL8\n", ctx: 0, wantLen: 47, wantTrunc: false, wantAdd: 1, wantRem: 0, wantSHA: "d0a7af5d7dae772f"},
		{name: "insert_at_start_ctx1", a: "L6\nL7\nL8\n", b: "new\nL6\nL7\nL8\n", ctx: 1, wantLen: 51, wantTrunc: false, wantAdd: 1, wantRem: 0, wantSHA: "927e51f4828821e6"},
		{name: "insert_at_end_ctx0", a: "a\nb\n", b: "a\nb\nc\n", ctx: 0, wantLen: 45, wantTrunc: false, wantAdd: 1, wantRem: 0, wantSHA: "db284f4a64b35fc9"},
		{name: "insert_at_end_ctx3", a: "a\nb\n", b: "a\nb\nc\n", ctx: 3, wantLen: 51, wantTrunc: false, wantAdd: 1, wantRem: 0, wantSHA: "3d0f2aada1b3b272"},
		{name: "partial_line_match", a: "L1\nL2\nprefix_old_suffix\nL4\nL5\n", b: "L1\nL2\nprefix_new_suffix\nL4\nL5\n", ctx: 1, wantLen: 88, wantTrunc: false, wantAdd: 1, wantRem: 1, wantSHA: "c2d984f9160d8681"},
		{name: "crlf_mid", a: "a\r\nb\r\nc\r\nd\r\n", b: "a\r\nb\r\nC\r\nd\r\n", ctx: 1, wantLen: 54, wantTrunc: false, wantAdd: 1, wantRem: 1, wantSHA: "3f9aee5e026cd662"},
		{name: "cr_only", a: "a\rb\rc", b: "a\rB\rc", ctx: 1, wantLen: 54, wantTrunc: false, wantAdd: 1, wantRem: 1, wantSHA: "aae0ef11fd4f4924"},
		{name: "crlf_vs_lf", a: "a\r\nb\n", b: "a\nb\n", ctx: 1, wantLen: 0, wantTrunc: false, wantAdd: 0, wantRem: 0, wantSHA: "e3b0c44298fc1c14"},
		{name: "small_mid_10k_ctx3", a: smA, b: smB, ctx: 3, wantLen: 654, wantTrunc: false, wantAdd: 1, wantRem: 1, wantSHA: "6316831d32dc9128"},
		{name: "small_mid_10k_ctx0", a: smA, b: smB, ctx: 0, wantLen: 204, wantTrunc: false, wantAdd: 1, wantRem: 1, wantSHA: "6f195c71af8925ba"},
		{name: "top_and_bottom_10k", a: tbA, b: tbB, ctx: 3, wantLen: 1276, wantTrunc: false, wantAdd: 2, wantRem: 2, wantSHA: "ebb6529379cf3eff"},
		{name: "scattered_2k_ctx1", a: scA, b: scB, ctx: 1, wantLen: 64729, wantTrunc: false, wantAdd: 200, wantRem: 200, wantSHA: "111a28cc48148df3"},
		{name: "scattered_10k_ctx3", a: sc10A, b: sc10B, ctx: 3, wantLen: 624573, wantTrunc: false, wantAdd: 1000, wantRem: 1000, wantSHA: "dfd2d0310c2c885b"},
		{name: "full_rewrite_2500", a: frA, b: frB, ctx: 3, wantLen: 59579, wantTrunc: true, wantAdd: 500, wantRem: 500, wantSHA: "84deac68f9cd128a"},
		{name: "patience_reordered_dups", a: reAStr, b: reBStr, ctx: 2, wantLen: 4418, wantTrunc: false, wantAdd: 190, wantRem: 190, wantSHA: "d8e064601b8d71e5"},
		{name: "byte_cap_64", a: scA, b: scB, ctx: 3, capB: 64, wantLen: 150, wantTrunc: true, wantAdd: 0, wantRem: 1, wantSHA: "47626f45ef148fe8"},
		{name: "byte_cap_512", a: scA, b: scB, ctx: 3, capB: 512, wantLen: 619, wantTrunc: true, wantAdd: 1, wantRem: 1, wantSHA: "d74591cec72fa6be"},
	}

	for _, c := range cases {
		out, trunc := UnifiedLimited("f.conf", c.a, c.b, c.ctx, c.capB)
		add, rem := SummarizeStats(out)
		sha := SHA256Hex(out)[:16]
		if len(out) != c.wantLen || trunc != c.wantTrunc || add != c.wantAdd || rem != c.wantRem || sha != c.wantSHA {
			t.Fatalf("%s mismatch: got len=%d trunc=%v add=%d rem=%d sha=%s; want len=%d trunc=%v add=%d rem=%d sha=%s",
				c.name, len(out), trunc, add, rem, sha, c.wantLen, c.wantTrunc, c.wantAdd, c.wantRem, c.wantSHA)
		}
	}
}

func BenchmarkSummarizeStats(b *testing.B) {
	before, after := makeDiffPair("scattered_10pct", 10000)
	unified := Unified("nginx.conf", before, after, 3)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		add, rem := SummarizeStats(unified)
		if add != 1000 || rem != 1000 {
			b.Fatalf("unexpected stats (+%d -%d)", add, rem)
		}
	}
}
