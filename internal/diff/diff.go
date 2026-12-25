package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"sort"
	"strconv"
	"strings"
)

var patienceHashSeed = maphash.MakeSeed()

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

// myersScratch reuses scratch slices across myersDiffSpans calls within a single diff.
type myersScratch struct {
	v     []int32
	trace []int32
	rev   []diffSpan
}

// Unified computes a unified diff between before and after for path.
// It returns an empty string when before and after are identical.
func Unified(path, before, after string, contextLines int) string {
	out, _ := UnifiedLimited(path, before, after, contextLines, 0)
	return out
}

// UnifiedLimited computes a unified diff and optionally caps total output bytes.
func UnifiedLimited(path, before, after string, contextLines, maxOutputBytes int) (string, bool) {
	if len(before) == 0 && len(after) == 0 {
		return "", false
	}
	if contextLines < 0 {
		contextLines = 3
	}

	a, b, baseLine, identical := preTrimLines(before, after, contextLines)
	if identical {
		return "", false
	}

	spans := make([]diffSpan, 0, 16)
	var scratch myersScratch
	truncated := false
	diffSegment(a, b, 0, 0, 0, &spans, &truncated, &scratch)

	hunks, arena := buildHunks(spans, contextLines, baseLine)
	if len(hunks) == 0 {
		return "", false
	}

	const truncMsg = "\\ Diff truncated for large input\n"

	// Pre-size strings.Builder tightly to avoid repeated reallocations and memmove.
	est := 0
	if before == "" {
		est += len("--- /dev/null\n")
	} else {
		est += len("--- a/\n") + len(path)
	}
	if after == "" {
		est += len("+++ /dev/null\n")
	} else {
		est += len("+++ b/\n") + len(path)
	}
	for _, h := range hunks {
		est += 32 // "@@ -old,cnt +new,cnt @@\n"
		for _, sp := range arena[h.spanStart:h.spanEnd] {
			switch sp.kind {
			case opEqual, opDelete:
				for i := 0; i < sp.length; i++ {
					est += len(a[sp.aStart+i]) + 2
				}
			case opInsert:
				for i := 0; i < sp.length; i++ {
					est += len(b[sp.bStart+i]) + 2
				}
			}
		}
		if maxOutputBytes > 0 && est > maxOutputBytes+len(truncMsg)+64 {
			est = maxOutputBytes + len(truncMsg) + 64
			break
		}
	}
	if truncated {
		est += len(truncMsg)
	}

	var sb strings.Builder
	sb.Grow(est)
	if before == "" {
		sb.WriteString("--- /dev/null\n")
	} else {
		sb.WriteString("--- a/")
		sb.WriteString(path)
		sb.WriteByte('\n')
	}
	if after == "" {
		sb.WriteString("+++ /dev/null\n")
	} else {
		sb.WriteString("+++ b/")
		sb.WriteString(path)
		sb.WriteByte('\n')
	}

	var hdrBuf [64]byte
	if maxOutputBytes <= 0 {
		for _, h := range hunks {
			hdr := hdrBuf[:0]
			hdr = append(hdr, "@@ -"...)
			hdr = strconv.AppendInt(hdr, int64(h.oldStart), 10)
			hdr = append(hdr, ',')
			hdr = strconv.AppendInt(hdr, int64(h.oldCount), 10)
			hdr = append(hdr, " +"...)
			hdr = strconv.AppendInt(hdr, int64(h.newStart), 10)
			hdr = append(hdr, ',')
			hdr = strconv.AppendInt(hdr, int64(h.newCount), 10)
			hdr = append(hdr, " @@\n"...)
			sb.Write(hdr)

			for _, sp := range arena[h.spanStart:h.spanEnd] {
				switch sp.kind {
				case opEqual:
					for i := 0; i < sp.length; i++ {
						sb.WriteByte(' ')
						sb.WriteString(a[sp.aStart+i])
						sb.WriteByte('\n')
					}
				case opDelete:
					for i := 0; i < sp.length; i++ {
						sb.WriteByte('-')
						sb.WriteString(a[sp.aStart+i])
						sb.WriteByte('\n')
					}
				case opInsert:
					for i := 0; i < sp.length; i++ {
						sb.WriteByte('+')
						sb.WriteString(b[sp.bStart+i])
						sb.WriteByte('\n')
					}
				}
			}
		}
	} else {
		for _, h := range hunks {
			hdr := hdrBuf[:0]
			hdr = append(hdr, "@@ -"...)
			hdr = strconv.AppendInt(hdr, int64(h.oldStart), 10)
			hdr = append(hdr, ',')
			hdr = strconv.AppendInt(hdr, int64(h.oldCount), 10)
			hdr = append(hdr, " +"...)
			hdr = strconv.AppendInt(hdr, int64(h.newStart), 10)
			hdr = append(hdr, ',')
			hdr = strconv.AppendInt(hdr, int64(h.newCount), 10)
			hdr = append(hdr, " @@\n"...)
			sb.Write(hdr)

			for _, sp := range arena[h.spanStart:h.spanEnd] {
				switch sp.kind {
				case opEqual:
					for i := 0; i < sp.length; i++ {
						if sb.Len() >= maxOutputBytes {
							sb.WriteString(truncMsg)
							return sb.String(), true
						}
						sb.WriteByte(' ')
						sb.WriteString(a[sp.aStart+i])
						sb.WriteByte('\n')
					}
				case opDelete:
					for i := 0; i < sp.length; i++ {
						if sb.Len() >= maxOutputBytes {
							sb.WriteString(truncMsg)
							return sb.String(), true
						}
						sb.WriteByte('-')
						sb.WriteString(a[sp.aStart+i])
						sb.WriteByte('\n')
					}
				case opInsert:
					for i := 0; i < sp.length; i++ {
						if sb.Len() >= maxOutputBytes {
							sb.WriteString(truncMsg)
							return sb.String(), true
						}
						sb.WriteByte('+')
						sb.WriteString(b[sp.bStart+i])
						sb.WriteByte('\n')
					}
				}
			}
		}
	}
	if truncated {
		sb.WriteString(truncMsg)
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
	for rest := unified; ; {
		nl := strings.IndexByte(rest, '\n')
		var line string
		if nl < 0 {
			line = rest
		} else {
			line = rest[:nl]
		}
		if len(line) >= 3 && line[0] == '@' && line[1] == '@' && line[2] == ' ' {
			inHunk = true
		} else if inHunk && len(line) > 0 {
			switch line[0] {
			case '+':
				added++
			case '-':
				removed++
			}
		}
		if nl < 0 {
			break
		}
		rest = rest[nl+1:]
	}
	return added, removed
}

func commonPrefixLen(a, b string) int {
	n := min(len(a), len(b))
	i := 0
	const chunk = 4096
	for i+chunk <= n && a[i:i+chunk] == b[i:i+chunk] {
		i += chunk
	}
	for i+64 <= n && a[i:i+64] == b[i:i+64] {
		i += 64
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func commonSuffixLen(a, b string) int {
	la, lb := len(a), len(b)
	n := min(la, lb)
	i := 0
	const chunk = 4096
	for i+chunk <= n && a[la-i-chunk:la-i] == b[lb-i-chunk:lb-i] {
		i += chunk
	}
	for i+64 <= n && a[la-i-64:la-i] == b[lb-i-64:lb-i] {
		i += 64
	}
	for i < n && a[la-1-i] == b[lb-1-i] {
		i++
	}
	return i
}

// preTrimLines trims line-aligned common prefix and suffix bytes before calling strings.Split,
// preserving exact line numbers (baseLine) and ±contextLines leading/trailing lines.
// Falls back to full CR-normalizing splitLines whenever any CR byte is encountered.
func preTrimLines(before, after string, contextLines int) (a, b []string, baseLine int, identical bool) {
	if before == "" {
		return nil, splitLines(after), 1, false
	}
	if after == "" {
		return splitLines(before), nil, 1, false
	}

	bStr := before
	if bStr[len(bStr)-1] == '\n' {
		bStr = bStr[:len(bStr)-1]
	}
	aStr := after
	if aStr[len(aStr)-1] == '\n' {
		aStr = aStr[:len(aStr)-1]
	}

	// 1. Single-pass common byte prefix (also detects identical inputs without a second scan).
	pref := commonPrefixLen(bStr, aStr)
	if pref == len(bStr) && len(bStr) == len(aStr) {
		if len(before) == len(after) || strings.IndexByte(bStr, '\r') < 0 {
			return nil, nil, 1, true
		}
		return splitLines(before), splitLines(after), 1, false
	}

	trimStart := 0
	skippedLines := 0
	if pref > 0 {
		if nl := strings.LastIndexByte(bStr[:pref], '\n'); nl >= 0 {
			trimStart = nl + 1
			cur := trimStart - 1
			for k := 0; k < contextLines; k++ {
				prev := strings.LastIndexByte(bStr[:cur], '\n')
				if prev < 0 {
					trimStart = 0
					break
				}
				trimStart = prev + 1
				cur = prev
			}
		}
	}
	if trimStart > 0 {
		// Check CR and count skipped prefix lines while bStr[:trimStart] is still hot in L2 cache.
		prefSlice := bStr[:trimStart]
		if strings.IndexByte(prefSlice, '\r') >= 0 {
			return splitLines(before), splitLines(after), 1, false
		}
		skippedLines = strings.Count(prefSlice, "\n")
	}

	bRem := bStr[trimStart:]
	aRem := aStr[trimStart:]

	// 2. Common byte suffix snapped to a complete line boundary, keeping contextLines trailing lines.
	suff := commonSuffixLen(bRem, aRem)
	if suff > 0 {
		bTailStart := len(bRem) - suff
		aTailStart := len(aRem) - suff
		tail := bRem[bTailStart:]
		lineSuff := 0
		if bTailStart > 0 && bRem[bTailStart-1] == '\n' && aTailStart > 0 && aRem[aTailStart-1] == '\n' {
			lineSuff = suff
		} else if nl := strings.IndexByte(tail, '\n'); nl >= 0 {
			lineSuff = suff - (nl + 1)
		}
		if lineSuff > 0 {
			suffSlice := bRem[len(bRem)-lineSuff:]
			dropBytes := 0
			if contextLines == 0 {
				dropBytes = lineSuff + 1
			} else {
				pos := 0
				kept := 0
				for kept < contextLines {
					nl := strings.IndexByte(suffSlice[pos:], '\n')
					if nl < 0 {
						break
					}
					pos += nl
					kept++
					if kept == contextLines {
						dropBytes = lineSuff - pos
						break
					}
					pos++
				}
			}
			if dropBytes > 0 {
				bRem = bRem[:len(bRem)-dropBytes]
				aRem = aRem[:len(aRem)-dropBytes]
			}
		}
	}

	if strings.IndexByte(bRem, '\r') >= 0 || strings.IndexByte(aRem, '\r') >= 0 {
		return splitLines(before), splitLines(after), 1, false
	}

	return strings.Split(bRem, "\n"), strings.Split(aRem, "\n"), 1 + skippedLines, false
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

func appendSpanFrom(out *[]diffSpan, base int, kind opKind, aStart, bStart, length int) {
	if length <= 0 {
		return
	}
	s := *out
	if len(s) > base {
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
func diffSegment(a, b []string, aOff, bOff, depth int, out *[]diffSpan, truncated *bool, scratch *myersScratch) {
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
		if !myersDiffSpans(midA, midB, midAOff, midBOff, maxMyersD, out, scratch) {
			appendFallback(midAOff, midBOff, len(midA), len(midB), out, truncated)
		}
	} else if len(midA)+len(midB) <= maxMyersProbeN && myersDiffSpans(midA, midB, midAOff, midBOff, myersProbeD, out, scratch) {
		// Solved exactly in tiny D without hashing lines for Patience anchors.
	} else if depth < maxPatienceDep {
		anchors := patienceAnchors(midA, midB)
		if len(anchors) == 0 {
			appendFallback(midAOff, midBOff, len(midA), len(midB), out, truncated)
		} else {
			prevA, prevB := 0, 0
			for i := 0; i < len(anchors); i++ {
				anA := int(anchors[i].a)
				anB := int(anchors[i].b)
				if anA > prevA || anB > prevB {
					diffSegment(midA[prevA:anA], midB[prevB:anB], midAOff+prevA, midBOff+prevB, depth+1, out, truncated, scratch)
				}
				// Coalesce consecutive matching anchors without recursing per line.
				runLen := 1
				for i+1 < len(anchors) && int(anchors[i+1].a) == anA+runLen && int(anchors[i+1].b) == anB+runLen {
					runLen++
					i++
				}
				appendSpan(out, opEqual, midAOff+anA, midBOff+anB, runLen)
				prevA = anA + runLen
				prevB = anB + runLen
			}
			if prevA < len(midA) || prevB < len(midB) {
				diffSegment(midA[prevA:], midB[prevB:], midAOff+prevA, midBOff+prevB, depth+1, out, truncated, scratch)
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
	a int32
	b int32
}

// patienceSlot is a pointer-free open-addressed hash table slot (12 bytes, GC noscan).
type patienceSlot struct {
	h       uint32
	aIdx    int32 // 0 = empty; >0 = 1-based index in a (always preserved for equality check)
	candIdx int32 // 0 = unique in a; >0 = 1-based index in pairs; -1 = duplicate in a or b
}

// patienceAnchors returns the longest increasing common subsequence of lines
// that appear exactly once in both a and b using a single-pass pointer-free
// open-addressed hash table (O(N + K log K)).
func patienceAnchors(a, b []string) []lineAnchor {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	tabSize := 16
	need := len(a) + len(a)/2
	for tabSize < need {
		tabSize <<= 1
	}
	mask := uint64(tabSize - 1)
	tab := make([]patienceSlot, tabSize)

	for i, line := range a {
		h64 := maphash.String(patienceHashSeed, line)
		h32 := uint32(h64)
		for pos := h64 & mask; ; pos = (pos + 1) & mask {
			sl := &tab[pos]
			if sl.aIdx == 0 {
				sl.h = h32
				sl.aIdx = int32(i + 1)
				break
			}
			if sl.h == h32 && a[sl.aIdx-1] == line {
				sl.candIdx = -1
				break
			}
		}
	}

	pairs := make([]lineAnchor, 0, min(len(a), len(b)))
	uniqueMatches := 0
	for j, line := range b {
		h64 := maphash.String(patienceHashSeed, line)
		h32 := uint32(h64)
		for pos := h64 & mask; ; pos = (pos + 1) & mask {
			sl := &tab[pos]
			if sl.aIdx == 0 {
				break
			}
			if sl.h == h32 && a[sl.aIdx-1] == line {
				if sl.candIdx == 0 {
					candIdx := len(pairs)
					pairs = append(pairs, lineAnchor{a: sl.aIdx - 1, b: int32(j)})
					sl.candIdx = int32(candIdx + 1)
					uniqueMatches++
				} else if sl.candIdx > 0 {
					pairs[sl.candIdx-1].a = -1
					sl.candIdx = -1
					uniqueMatches--
				}
				break
			}
		}
	}
	if uniqueMatches == 0 {
		return nil
	}
	if uniqueMatches != len(pairs) {
		w := 0
		for _, p := range pairs {
			if p.a >= 0 {
				pairs[w] = p
				w++
			}
		}
		pairs = pairs[:w]
	}

	// Fast path: when unique matching lines remain strictly monotonic, skip LIS allocations.
	increasing := true
	for i := 1; i < len(pairs); i++ {
		if pairs[i].a <= pairs[i-1].a {
			increasing = false
			break
		}
	}
	if increasing {
		return pairs
	}

	// Patience sorting LIS on pairs[i].a (pairs already sorted strictly by b).
	tailsIdx := make([]int32, 0, min(len(pairs), 64))
	prev := make([]int32, len(pairs))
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
			tailsIdx = append(tailsIdx, int32(i))
		} else {
			tailsIdx[pos] = int32(i)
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
// with a flat reusable triangular int32 arena (index d*d + k + d) and emits coalesced diffSpans directly.
func myersDiffSpans(a, b []string, aOff, bOff, maxD int, out *[]diffSpan, scratch *myersScratch) bool {
	n := len(a)
	m := len(b)
	diffLen := n - m
	if diffLen < 0 {
		diffLen = -diffLen
	}
	if diffLen > maxD {
		return false
	}

	limit := n + m
	if limit > maxD {
		limit = maxD
	}
	offset := limit + 1
	vNeed := 2*offset + 1
	if cap(scratch.v) < vNeed {
		scratch.v = make([]int32, vNeed)
	} else {
		scratch.v = scratch.v[:vNeed]
		clear(scratch.v)
	}
	v := scratch.v

	initTrace := min((limit+1)*(limit+1), 1024)
	if cap(scratch.trace) < initTrace {
		scratch.trace = make([]int32, 0, initTrace)
	} else {
		scratch.trace = scratch.trace[:0]
	}
	trace := scratch.trace

	found := false
	foundD := 0
	for d := 0; d <= limit; d++ {
		trace = append(trace, v[offset-d:offset+d+1]...)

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
				foundD = d
				break
			}
		}
		if found {
			break
		}
	}
	scratch.trace = trace
	if !found {
		return false
	}

	x, y := n, m
	rev := scratch.rev[:0]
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

	for d := foundD; d >= 0; d-- {
		base := d*d + d
		k := x - y
		var prevK int
		if d == 0 {
			prevK = 0
		} else if k == -d || (k != d && trace[base+k-1] < trace[base+k+1]) {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevX := int(trace[base+prevK])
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
	scratch.rev = rev

	for i := len(rev) - 1; i >= 0; i-- {
		sp := rev[i]
		appendSpan(out, sp.kind, sp.aStart, sp.bStart, sp.length)
	}
	return true
}

type hunk struct {
	oldStart  int
	oldCount  int
	newStart  int
	newCount  int
	spanStart int
	spanEnd   int
}

// buildHunks constructs unified diff hunks directly from coalesced spans into a single
// flat diffSpan arena, slicing only ±context equal lines adjacent to real changes.
func buildHunks(spans []diffSpan, context, baseLine int) ([]hunk, []diffSpan) {
	hunks := make([]hunk, 0, min(len(spans)/2+1, 256))
	arena := make([]diffSpan, 0, len(spans)*2)

	var cur hunk
	hasCur := false
	var pendingGap diffSpan
	hasPendingGap := false

	oldPos, newPos := baseLine, baseLine

	for _, sp := range spans {
		if sp.kind == opEqual {
			if !hasCur {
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
						appendSpanFrom(&arena, cur.spanStart, opEqual, sp.aStart, sp.bStart, context)
						cur.oldCount += context
						cur.newCount += context
					}
					cur.spanEnd = len(arena)
					finalizeHunk(&cur)
					hunks = append(hunks, cur)
					hasCur = false
					pendingGap = sp
					hasPendingGap = true
				}
			}
			oldPos += sp.length
			newPos += sp.length
			continue
		}

		// Non-equal (change) span.
		if !hasCur {
			cur = hunk{oldStart: oldPos, newStart: newPos, spanStart: len(arena)}
			if hasPendingGap && context > 0 {
				lead := min(context, pendingGap.length)
				lStartA := pendingGap.aStart + pendingGap.length - lead
				lStartB := pendingGap.bStart + pendingGap.length - lead
				cur.oldStart = oldPos - lead
				cur.newStart = newPos - lead
				cur.oldCount += lead
				cur.newCount += lead
				appendSpanFrom(&arena, cur.spanStart, opEqual, lStartA, lStartB, lead)
			}
			hasCur = true
			hasPendingGap = false
		} else if hasPendingGap {
			// Bridge gap <= 2*context inside the same hunk.
			appendSpanFrom(&arena, cur.spanStart, opEqual, pendingGap.aStart, pendingGap.bStart, pendingGap.length)
			cur.oldCount += pendingGap.length
			cur.newCount += pendingGap.length
			hasPendingGap = false
		}

		appendSpanFrom(&arena, cur.spanStart, sp.kind, sp.aStart, sp.bStart, sp.length)
		if sp.kind == opDelete {
			cur.oldCount += sp.length
			oldPos += sp.length
		} else {
			cur.newCount += sp.length
			newPos += sp.length
		}
	}

	if hasCur {
		if hasPendingGap && context > 0 {
			trail := min(context, pendingGap.length)
			appendSpanFrom(&arena, cur.spanStart, opEqual, pendingGap.aStart, pendingGap.bStart, trail)
			cur.oldCount += trail
			cur.newCount += trail
		}
		cur.spanEnd = len(arena)
		finalizeHunk(&cur)
		hunks = append(hunks, cur)
	}
	return hunks, arena
}

func finalizeHunk(h *hunk) {
	if h.oldCount == 0 {
		h.oldStart--
	}
	if h.newCount == 0 {
		h.newStart--
	}
}
