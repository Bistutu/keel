package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	maxDiffLines = 2000
	maxMyersD    = 600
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

type diffOp struct {
	kind opKind
	text string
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

	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]

	var midOps []diffOp
	truncated := false
	if len(midA) == 0 {
		for _, line := range midB {
			midOps = append(midOps, diffOp{kind: opInsert, text: line})
		}
	} else if len(midB) == 0 {
		for _, line := range midA {
			midOps = append(midOps, diffOp{kind: opDelete, text: line})
		}
	} else if len(midA)+len(midB) <= maxDiffLines {
		var ok bool
		midOps, ok = myersDiff(midA, midB, maxMyersD)
		if !ok {
			midOps, truncated = fallbackBlockDiff(midA, midB)
		}
	} else {
		midOps, truncated = fallbackBlockDiff(midA, midB)
	}

	ops := make([]diffOp, 0, prefix+len(midOps)+suffix)
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: opEqual, text: a[i]})
	}
	ops = append(ops, midOps...)
	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: opEqual, text: a[i]})
	}

	hunks := buildHunks(ops, contextLines)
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
		for _, op := range h.ops {
			if maxOutputBytes > 0 && sb.Len() >= maxOutputBytes {
				sb.WriteString("\\ Diff truncated for large input\n")
				return sb.String(), true
			}
			switch op.kind {
			case opEqual:
				sb.WriteByte(' ')
			case opDelete:
				sb.WriteByte('-')
			case opInsert:
				sb.WriteByte('+')
			}
			sb.WriteString(op.text)
			sb.WriteByte('\n')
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
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// myersDiff computes a shortest edit script using Myers O((N+M)D) algorithm
// with compact int32 triangular snapshots (storing only [-d..d] per step).
func myersDiff(a, b []string, maxD int) ([]diffOp, bool) {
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
		return nil, false
	}

	getV := func(d, k int) int32 {
		return trace[d][k+d]
	}

	x, y := n, m
	rev := make([]diffOp, 0, n+m)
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
			rev = append(rev, diffOp{kind: opEqual, text: a[x]})
		}
		if d > 0 {
			if x == prevX {
				y--
				rev = append(rev, diffOp{kind: opInsert, text: b[y]})
			} else {
				x--
				rev = append(rev, diffOp{kind: opDelete, text: a[x]})
			}
		}
	}

	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, true
}

func fallbackBlockDiff(midA, midB []string) ([]diffOp, bool) {
	capPerSide := 500
	truncated := false
	aSlice := midA
	bSlice := midB
	if len(aSlice) > capPerSide {
		aSlice = aSlice[:capPerSide]
		truncated = true
	}
	if len(bSlice) > capPerSide {
		bSlice = bSlice[:capPerSide]
		truncated = true
	}
	ops := make([]diffOp, 0, len(aSlice)+len(bSlice))
	for _, line := range aSlice {
		ops = append(ops, diffOp{kind: opDelete, text: line})
	}
	for _, line := range bSlice {
		ops = append(ops, diffOp{kind: opInsert, text: line})
	}
	return ops, truncated
}

type hunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	ops      []diffOp
}

func buildHunks(ops []diffOp, context int) []hunk {
	var changes []int
	for i, op := range ops {
		if op.kind != opEqual {
			changes = append(changes, i)
		}
	}
	if len(changes) == 0 {
		return nil
	}

	oldPos := make([]int, len(ops)+1)
	newPos := make([]int, len(ops)+1)
	o, n := 1, 1
	for i, op := range ops {
		oldPos[i] = o
		newPos[i] = n
		if op.kind == opEqual || op.kind == opDelete {
			o++
		}
		if op.kind == opEqual || op.kind == opInsert {
			n++
		}
	}
	oldPos[len(ops)] = o
	newPos[len(ops)] = n

	var hunks []hunk
	startIdx := changes[0] - context
	if startIdx < 0 {
		startIdx = 0
	}
	endIdx := changes[0] + context + 1
	if endIdx > len(ops) {
		endIdx = len(ops)
	}

	flush := func(s, e int) {
		oldCount, newCount := 0, 0
		for i := s; i < e; i++ {
			if ops[i].kind == opEqual || ops[i].kind == opDelete {
				oldCount++
			}
			if ops[i].kind == opEqual || ops[i].kind == opInsert {
				newCount++
			}
		}
		os := oldPos[s]
		ns := newPos[s]
		if oldCount == 0 {
			os = oldPos[s] - 1
		}
		if newCount == 0 {
			ns = newPos[s] - 1
		}
		hunks = append(hunks, hunk{
			oldStart: os,
			oldCount: oldCount,
			newStart: ns,
			newCount: newCount,
			ops:      ops[s:e],
		})
	}

	for _, c := range changes[1:] {
		nextStart := c - context
		if nextStart < 0 {
			nextStart = 0
		}
		nextEnd := c + context + 1
		if nextEnd > len(ops) {
			nextEnd = len(ops)
		}
		if nextStart <= endIdx {
			endIdx = nextEnd
		} else {
			flush(startIdx, endIdx)
			startIdx = nextStart
			endIdx = nextEnd
		}
	}
	flush(startIdx, endIdx)
	return hunks
}
