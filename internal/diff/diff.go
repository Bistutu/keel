package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

const (
	maxDiffLines    = 2000
	maxMyersD       = 600
	maxPatienceDep  = 16
	fallbackCapSide = 500
)

// SHA256Hex returns the lowercase hexadecimal SHA-256 digest of content.
func SHA256Hex(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// HasChanges reports whether before and after differ.
func HasChanges(before, after string) bool {
	return before != after
}

type opKind byte

const (
	opEqual opKind = iota
	opDelete
	opInsert
)

// diffSpan compactly represents a contiguous run of equal, deleted, or inserted lines
// without copying unchanged prefix/suffix lines into per-line op structs.
type diffSpan struct {
	kind   opKind
	aStart int
	bStart int
	length int
}

// Unified computes a unified diff between before and after for path.
// It returns an empty string when before and after are identical.
func Unified(path, before, after string, contextLines int) string {
	out, _ := UnifiedLimited(path, before, after, contextLines, 0)
	return out
}

// UnifiedLimited computes a unified diff and optionally caps total output bytes.
func UnifiedLimited(path, before, after string, contextLines, maxOutputBytes int) (string, bool) {
	if before == after {
		return "", false
	}
	if contextLines < 0 {
		contextLines = 3
	}

	a := splitLines(before)
	b := splitLines(after)

	headerA := "--- a/" + path
	headerB := "+++ b/" + path
	if before == "" {
		headerA = "--- /dev/null"
	}
	if after == "" {
		headerB = "+++ /dev/null"
	}

	spans := make([]diffSpan, 0, 16)
	truncated := false
	diffSegment(a, b, 0, 0, 0, &spans, &truncated)

	hunks := buildHunks(spans, contextLines)
	if len(hunks) == 0 {
		return "", false
	}

	var sb strings.Builder
	sb.WriteString(headerA)
	sb.WriteByte('\n')
	sb.WriteString(headerB)
	sb.WriteByte('\n')

	for _, h := range hunks {
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", h.oldStart, h.oldCount, h.newStart, h.newCount)
		for _, sp := range h.spans {
			switch sp.kind {
			case opEqual:
				for i := 0; i < sp.length; i++ {
					if maxOutputBytes > 0 && sb.Len() >= maxOutputBytes {
						sb.WriteString("\\ Diff truncated for large input\n")
						return sb.String(), true
					}
					sb.WriteByte(' ')
					sb.WriteString(a[sp.aStart+i])
					sb.WriteByte('\n')
				}
			case opDelete:
				for i := 0; i < sp.length; i++ {
					if maxOutputBytes > 0 && sb.Len() >= maxOutputBytes {
						sb.WriteString("\\ Diff truncated for large input\n")
						return sb.String(), true
					}
					sb.WriteByte('-')
					sb.WriteString(a[sp.aStart+i])
					sb.WriteByte('\n')
				}
			case opInsert:
				for i := 0; i < sp.length; i++ {
					if maxOutputBytes > 0 && sb.Len() >= maxOutputBytes {
						sb.WriteString("\\ Diff truncated for large input\n")
						return sb.String(), true
					}
					sb.WriteByte('+')
					sb.WriteString(b[sp.bStart+i])
					sb.WriteByte('\n')
				}
			}
		}
	}
	if truncated {
		sb.WriteString("\\ Diff truncated for large input\n")
	}
	return sb.String(), truncated
}

// SummarizeStats counts added and removed lines in a unified diff string,
// distinguishing file headers from content lines beginning with "++" or "--".
func SummarizeStats(unified string) (added, removed int) {
	if unified == "" {
		return 0, 0
	}
	inHunk := false
	for _, line := range strings.Split(unified, "\n") {
		if strings.HasPrefix(line, "@@ ") {
			inHunk = true
			continue
		}
		if !inHunk {
			continue
		}
		if strings.HasPrefix(line, "\\ ") {
			continue
		}
		if strings.HasPrefix(line, "+") {
			added++
		} else if strings.HasPrefix(line, "-") {
			removed++
		}
	}
	return added, removed
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	if strings.IndexByte(s, '\r') >= 0 {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func appendSpan(out *[]diffSpan, kind opKind, aStart, bStart, length int) {
	if length <= 0 {
		return
	}
	s := *out
	if len(s) > 0 {
		last := &s[len(s)-1]
		if last.kind == kind && last.aStart+last.length == aStart && last.bStart+last.length == bStart {
			last.length += length
			return
		}
	}
	*out = append(s, diffSpan{kind: kind, aStart: aStart, bStart: bStart, length: length})
}

// diffSegment trims common prefix/suffix, handles tiny replacements without
// allocating, runs a small-D Myers probe even on large segments (turning 10k-line
// top_and_bottom edits into ~50 us exact diffs), and falls back to unique
// Patience anchors (O(N + K log K)) before bounded Myers / block fallback.
func diffSegment(a, b []string, aOff, bOff, depth int, out *[]diffSpan, truncated *bool) {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	if prefix > 0 {
		appendSpan(out, opEqual, aOff, bOff, prefix)
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]
	midAOff := aOff + prefix
	midBOff := bOff + prefix

	const (
		myersProbeD    = 32
		maxMyersProbeN = 200000
	)

	if len(midA) == 0 {
		if len(midB) > 0 {
			appendSpan(out, opInsert, midAOff, midBOff, len(midB))
		}
	} else if len(midB) == 0 {
		appendSpan(out, opDelete, midAOff, midBOff, len(midA))
	} else if len(midA) == 1 && len(midB) == 1 {
		// Prefix/suffix trimming guarantees midA[0] != midB[0].
		appendSpan(out, opDelete, midAOff, midBOff, 1)
		appendSpan(out, opInsert, midAOff+1, midBOff, 1)
	} else if len(midA)+len(midB) <= maxDiffLines {
		if !myersDiffSpans(midA, midB, midAOff, midBOff, maxMyersD, out) {
			appendFallback(midAOff, midBOff, len(midA), len(midB), out, truncated)
		}
	} else if len(midA)+len(midB) <= maxMyersProbeN && myersDiffSpans(midA, midB, midAOff, midBOff, myersProbeD, out) {
		// Solved exactly in tiny D without hashing lines for Patience anchors.
	} else if depth < maxPatienceDep {
		anchors := patienceAnchors(midA, midB)
		if len(anchors) == 0 {
			appendFallback(midAOff, midBOff, len(midA), len(midB), out, truncated)
		} else {
			prevA, prevB := 0, 0
			for i := 0; i < len(anchors); i++ {
				an := anchors[i]
				if an.a > prevA || an.b > prevB {
					diffSegment(midA[prevA:an.a], midB[prevB:an.b], midAOff+prevA, midBOff+prevB, depth+1, out, truncated)
				}
				// Coalesce consecutive matching anchors without recursing per line.
				runLen := 1
				for i+1 < len(anchors) && anchors[i+1].a == an.a+runLen && anchors[i+1].b == an.b+runLen {
					runLen++
					i++
				}
				appendSpan(out, opEqual, midAOff+an.a, midBOff+an.b, runLen)
				prevA = an.a + runLen
				prevB = an.b + runLen
			}
			if prevA < len(midA) || prevB < len(midB) {
				diffSegment(midA[prevA:], midB[prevB:], midAOff+prevA, midBOff+prevB, depth+1, out, truncated)
			}
		}
	} else {
		appendFallback(midAOff, midBOff, len(midA), len(midB), out, truncated)
	}

	if suffix > 0 {
		appendSpan(out, opEqual, len(a)-suffix+aOff, len(b)-suffix+bOff, suffix)
	}
}

type lineAnchor struct {
	a int
	b int
}

// patienceAnchors returns the longest increasing common subsequence of lines
// that appear exactly once in both a and b using a single packed map (O(N + K log K)).
func patienceAnchors(a, b []string) []lineAnchor {
	const dupMark uint32 = 0xffffffff
	// Low 32 bits: aIdx+1 (0=absent, dupMark=dup); high 32 bits: bIdx+1 (0=absent, dupMark=dup).
	seen := make(map[string]uint64, len(a))
	for i, line := range a {
		if _, exists := seen[line]; exists {
			seen[line] = uint64(dupMark)
		} else {
			seen[line] = uint64(uint32(i + 1))
		}
	}
	uniqueMatches := 0
	for j, line := range b {
		v, ok := seen[line]
		if !ok {
			continue
		}
		lo := uint32(v)
		if lo == dupMark {
			continue
		}
		hi := uint32(v >> 32)
		if hi == 0 {
			seen[line] = uint64(lo) | (uint64(uint32(j+1)) << 32)
			uniqueMatches++
		} else if hi != dupMark {
			seen[line] = uint64(lo) | (uint64(dupMark) << 32)
			uniqueMatches--
		}
	}
	if uniqueMatches == 0 {
		return nil
	}

	// Collect unique matching pairs in ascending order of b index.
	pairs := make([]lineAnchor, 0, uniqueMatches)
	for j, line := range b {
		v, ok := seen[line]
		if !ok {
			continue
		}
		lo := uint32(v)
		hi := uint32(v >> 32)
		if lo > 0 && lo != dupMark && hi > 0 && hi != dupMark && int(hi-1) == j {
			pairs = append(pairs, lineAnchor{a: int(lo - 1), b: j})
		}
	}
	if len(pairs) == 0 {
		return nil
	}

	// Patience sorting LIS on pairs[i].a (pairs already sorted strictly by b).
	tailsIdx := make([]int, 0, min(len(pairs), 64))
	prev := make([]int, len(pairs))
	for i, p := range pairs {
		var pos int
		if n := len(tailsIdx); n == 0 || pairs[tailsIdx[n-1]].a < p.a {
			pos = n
		} else {
			pos = sort.Search(n, func(k int) bool {
				return pairs[tailsIdx[k]].a >= p.a
			})
		}
		if pos > 0 {
			prev[i] = tailsIdx[pos-1]
		} else {
			prev[i] = -1
		}
		if pos == len(tailsIdx) {
			tailsIdx = append(tailsIdx, i)
		} else {
			tailsIdx[pos] = i
		}
	}

	lisLen := len(tailsIdx)
	res := make([]lineAnchor, lisLen)
	for cur, k := tailsIdx[lisLen-1], lisLen-1; cur >= 0; cur, k = prev[cur], k-1 {
		res[k] = pairs[cur]
	}
	return res
}

func appendFallback(aOff, bOff, lenA, lenB int, out *[]diffSpan, truncated *bool) {
	delLen := lenA
	if delLen > fallbackCapSide {
		delLen = fallbackCapSide
		*truncated = true
	}
	insLen := lenB
	if insLen > fallbackCapSide {
		insLen = fallbackCapSide
		*truncated = true
	}
	appendSpan(out, opDelete, aOff, bOff, delLen)
	appendSpan(out, opInsert, aOff+delLen, bOff, insLen)
}

// myersDiffSpans computes a shortest edit script using Myers O((N+M)D) algorithm
// with compact int32 triangular snapshots and emits coalesced diffSpans directly.
func myersDiffSpans(a, b []string, aOff, bOff, maxD int, out *[]diffSpan) bool {
	n := len(a)
	m := len(b)
	limit := n + m
	if limit > maxD {
		limit = maxD
	}
	offset := limit + 1
	v := make([]int32, 2*offset+1)
	trace := make([][]int32, 0, min(limit+1, 64))

	found := false
	for d := 0; d <= limit; d++ {
		snap := make([]int32, 2*d+1)
		copy(snap, v[offset-d:offset+d+1])
		trace = append(trace, snap)

		for k := -d; k <= d; k += 2 {
			var x int32
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - int32(k)
			for int(x) < n && int(y) < m && a[x] == b[y] {
				x++
				y++
			}
			v[offset+k] = x
			if int(x) >= n && int(y) >= m {
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		return false
	}

	getV := func(d, k int) int32 {
		return trace[d][k+d]
	}

	x, y := n, m
	rev := make([]diffSpan, 0, min(n+m, 64))
	pushRev := func(kind opKind, aIdx, bIdx int) {
		if len(rev) > 0 {
			last := &rev[len(rev)-1]
			if last.kind == kind && last.aStart-1 == aIdx && last.bStart-1 == bIdx {
				last.aStart = aIdx
				last.bStart = bIdx
				last.length++
				return
			}
		}
		rev = append(rev, diffSpan{kind: kind, aStart: aIdx, bStart: bIdx, length: 1})
	}

	for d := len(trace) - 1; d >= 0; d-- {
		k := x - y
		var prevK int
		if d == 0 {
			prevK = 0
		} else if k == -d || (k != d && getV(d, k-1) < getV(d, k+1)) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := int(getV(d, prevK))
		prevY := prevX - prevK

		for x > prevX && y > prevY {
			x--
			y--
			pushRev(opEqual, aOff+x, bOff+y)
		}
		if d > 0 {
			if x == prevX {
				y--
				pushRev(opInsert, aOff+x, bOff+y)
			} else {
				x--
				pushRev(opDelete, aOff+x, bOff+y)
			}
		}
	}

	for i := len(rev) - 1; i >= 0; i-- {
		sp := rev[i]
		appendSpan(out, sp.kind, sp.aStart, sp.bStart, sp.length)
	}
	return true
}

type hunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	spans    []diffSpan
}

// buildHunks constructs unified diff hunks directly from coalesced spans,
// slicing only ±context equal lines adjacent to real changes (never copying
// unchanged prefix/suffix arrays).
func buildHunks(spans []diffSpan, context int) []hunk {
	var hunks []hunk
	var cur *hunk
	var pendingGap diffSpan
	hasPendingGap := false

	oldPos, newPos := 1, 1

	for _, sp := range spans {
		if sp.kind == opEqual {
			if cur == nil {
				pendingGap = sp
				hasPendingGap = true
			} else {
				if sp.length <= context*2 {
					// Potential bridge; hold until we see whether another change follows.
					pendingGap = sp
					hasPendingGap = true
				} else {
					// Close current hunk with trailing context.
					if context > 0 {
						appendSpan(&cur.spans, opEqual, sp.aStart, sp.bStart, context)
						cur.oldCount += context
						cur.newCount += context
					}
					finalizeHunk(cur)
					hunks = append(hunks, *cur)
					cur = nil
					pendingGap = sp
					hasPendingGap = true
				}
			}
			oldPos += sp.length
			newPos += sp.length
			continue
		}

		// Non-equal (change) span.
		if cur == nil {
			h := hunk{oldStart: oldPos, newStart: newPos}
			if hasPendingGap && context > 0 {
				lead := min(context, pendingGap.length)
				lStartA := pendingGap.aStart + pendingGap.length - lead
				lStartB := pendingGap.bStart + pendingGap.length - lead
				h.oldStart = oldPos - lead
				h.newStart = newPos - lead
				h.oldCount += lead
				h.newCount += lead
				appendSpan(&h.spans, opEqual, lStartA, lStartB, lead)
			}
			cur = &h
			hasPendingGap = false
		} else if hasPendingGap {
			// Bridge gap <= 2*context inside the same hunk.
			appendSpan(&cur.spans, opEqual, pendingGap.aStart, pendingGap.bStart, pendingGap.length)
			cur.oldCount += pendingGap.length
			cur.newCount += pendingGap.length
			hasPendingGap = false
		}

		appendSpan(&cur.spans, sp.kind, sp.aStart, sp.bStart, sp.length)
		if sp.kind == opDelete {
			cur.oldCount += sp.length
			oldPos += sp.length
		} else {
			cur.newCount += sp.length
			newPos += sp.length
		}
	}

	if cur != nil {
		if hasPendingGap && context > 0 {
			trail := min(context, pendingGap.length)
			appendSpan(&cur.spans, opEqual, pendingGap.aStart, pendingGap.bStart, trail)
			cur.oldCount += trail
			cur.newCount += trail
		}
		finalizeHunk(cur)
		hunks = append(hunks, *cur)
	}
	return hunks
}

func finalizeHunk(h *hunk) {
	if h.oldCount == 0 {
		h.oldStart--
	}
	if h.newCount == 0 {
		h.newStart--
	}
}
