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
