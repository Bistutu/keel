package store

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Bistutu/keel/internal/model"
)

const (
	auditIndexRelPath = "audit/.index.bin"
	auditIndexMagic   = "KAIX0001"
	auditIndexStride  = 64
	auditHeadCheckLen = 4096
)

var (
	auditNLBytes         = []byte("\n")
	auditPrevHashPrefix  = []byte(`,"prev_hash":"`)
	auditHashFieldPrefix = []byte(`,"hash":"`)
	auditCloseBrace      = []byte("}")
)

// AuditChainReport summarizes tamper-evidence verification of audit/events.jsonl.
type AuditChainReport struct {
	OK                   bool   `json:"ok"`
	TotalEvents          int    `json:"total_events"`
	ChainedEvents        int    `json:"chained_events"`
	LegacyUnhashedEvents int    `json:"legacy_unhashed_events"`
	HeadHash             string `json:"head_hash,omitempty"`
	FirstBrokenLine      int    `json:"first_broken_line,omitempty"`
	Reason               string `json:"reason,omitempty"`
}

type chainedAuditEvent struct {
	model.AuditEvent
	PrevHash string `json:"prev_hash,omitempty"`
	Hash     string `json:"hash,omitempty"`
}

type auditSparseIndex struct {
	loaded               bool
	dirty                bool
	unsavedLines         int64
	dev                  uint64
	ino                  uint64
	indexedOffset        int64
	totalLines           int64
	offsets              []int64
	verifiedOK           bool
	verifiedOffset       int64
	verifiedLineNum      int64
	verifiedTotal        int64
	verifiedChained      int64
	verifiedLegacy       int64
	verifiedChainStarted bool
	verifiedHeadHash     [32]byte
	head4KBSHA256        [32]byte
	boundaryLineSHA256   [32]byte
}

func (idx *auditSparseIndex) reset(dev, ino uint64) {
	idx.loaded = true
	idx.dirty = false
	idx.unsavedLines = 0
	idx.dev = dev
	idx.ino = ino
	idx.indexedOffset = 0
	idx.totalLines = 0
	idx.offsets = idx.offsets[:0]
	idx.verifiedOK = false
	idx.verifiedOffset = 0
	idx.verifiedLineNum = 0
	idx.verifiedTotal = 0
	idx.verifiedChained = 0
	idx.verifiedLegacy = 0
	idx.verifiedChainStarted = false
	idx.verifiedHeadHash = [32]byte{}
	idx.head4KBSHA256 = [32]byte{}
	idx.boundaryLineSHA256 = [32]byte{}
}

// computeAuditEventHash computes SHA-256(prevHash + "\n" + canonical JSON of ev without hash fields).
func computeAuditEventHash(prevHash string, ev model.AuditEvent) (string, error) {
	canonical, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write(auditNLBytes)
	h.Write(canonical)
	var sum [32]byte
	return hex.EncodeToString(h.Sum(sum[:0])), nil
}

// encodeAndHashAuditEvent marshals ev once, computes the chained SHA-256 using reusable h,
// and splices prev_hash/hash directly onto the canonical JSON object.
func encodeAndHashAuditEvent(prevHash string, ev model.AuditEvent, h hash.Hash) ([]byte, string, error) {
	canonical, err := json.Marshal(ev)
	if err != nil {
		return nil, "", err
	}
	if len(canonical) < 2 || canonical[len(canonical)-1] != '}' {
		return nil, "", errors.New("unexpected canonical audit JSON")
	}
	h.Reset()
	_, _ = h.Write([]byte(prevHash))
	_, _ = h.Write(auditNLBytes)
	_, _ = h.Write(canonical)
	var sum [32]byte
	h.Sum(sum[:0])
	var hexBuf [64]byte
	hex.Encode(hexBuf[:], sum[:])

	extra := len(auditHashFieldPrefix) + 64 + 3 // ,"hash":"<64>"}\n
	if prevHash != "" {
		extra += len(auditPrevHashPrefix) + len(prevHash) + 1
	}
	line := make([]byte, 0, len(canonical)-1+extra)
	line = append(line, canonical[:len(canonical)-1]...)
	if prevHash != "" {
		line = append(line, auditPrevHashPrefix...)
		line = append(line, prevHash...)
		line = append(line, '"')
	}
	line = append(line, auditHashFieldPrefix...)
	line = append(line, hexBuf[:]...)
	line = append(line, '"', '}', '\n')
	return line, string(hexBuf[:]), nil
}

// auditLastHashLocked returns the cached head hash for audit/events.jsonl, seeding
// from the tail line on first append after opening a Store. Caller must hold s.auditAppendMu.
func (s *Store) auditLastHashLocked() (string, error) {
	if s.auditHashReady {
		return s.auditLastHash, nil
	}
	abs := filepath.Join(s.root, auditRelPath)
	last, err := readLastAuditHash(abs)
	if err != nil {
		return "", err
	}
	s.auditLastHash = last
	s.auditHashReady = true
	return last, nil
}

func readLastAuditHash(abs string) (string, error) {
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() == 0 {
		return "", nil
	}

	// Read from the tail in growing windows so restarts on large logs stay fast.
	var chunkSize int64 = 64 * 1024
	for {
		if chunkSize > info.Size() {
			chunkSize = info.Size()
		}
		offset := info.Size() - chunkSize
		buf := make([]byte, chunkSize)
		if _, err := f.ReadAt(buf, offset); err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		trimmed := bytes.TrimRight(buf, "\r\n")
		if len(trimmed) == 0 {
			if offset == 0 {
				return "", nil
			}
			chunkSize *= 2
			continue
		}
		idx := bytes.LastIndexByte(trimmed, '\n')
		if idx < 0 && offset > 0 {
			chunkSize *= 2
			continue
		}
		lastLine := trimmed
		if idx >= 0 {
			lastLine = trimmed[idx+1:]
		}
		var rec chainedAuditEvent
		if err := json.Unmarshal(lastLine, &rec); err != nil {
			// Treat corrupt tail as unchained; VerifyAuditChain will flag it explicitly.
			return "", nil
		}
		return strings.TrimSpace(rec.Hash), nil
	}
}

func decodeChainedAuditLine(raw []byte) (chainedAuditEvent, error) {
	var rec chainedAuditEvent
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return chainedAuditEvent{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return chainedAuditEvent{}, errors.New("unexpected trailing JSON data")
	}
	return rec, nil
}

// VerifyAuditChain verifies audit/events.jsonl incrementally using a persisted checkpoint
// guarded by (dev, ino, size >= verifiedOffset, head4KBSHA256, boundaryLineSHA256).
// Falls back to a full scan from byte 0 on any mismatch, rotation, or missing index.
func (s *Store) VerifyAuditChain() (AuditChainReport, error) {
	return s.verifyAuditChain(false)
}

// VerifyAuditChainFull always scans audit/events.jsonl from byte 0 without trusting any checkpoint.
func (s *Store) VerifyAuditChainFull() (AuditChainReport, error) {
	return s.verifyAuditChain(true)
}

func (s *Store) verifyAuditChain(forceFull bool) (AuditChainReport, error) {
	s.auditRotateMu.RLock()
	defer s.auditRotateMu.RUnlock()

	abs := filepath.Join(s.root, auditRelPath)
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AuditChainReport{OK: true}, nil
		}
		return AuditChainReport{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return AuditChainReport{}, err
	}
	size := info.Size()
	if size == 0 {
		return AuditChainReport{OK: true}, nil
	}
	stat, statOK := fileStatKey(info)

	// Attempt incremental checkpoint resume when not forced full.
	var (
		startOffset  int64
		lineNum      int
		report       AuditChainReport
		chainStarted bool
		expectedPrev [64]byte
		hasPrev      bool
	)
	if !forceFull && statOK {
		s.auditMetaMu.Lock()
		s.ensureAuditIndexLoadedLocked()
		cp := s.auditIdx
		s.auditMetaMu.Unlock()

		if cp.verifiedOK && cp.dev == stat.dev && cp.ino == stat.ino &&
			size >= cp.verifiedOffset && cp.verifiedOffset > 0 &&
			verifyCheckpointIntegrity(f, cp.verifiedOffset, cp.head4KBSHA256, cp.boundaryLineSHA256) {
			if size == cp.verifiedOffset {
				rep := AuditChainReport{
					OK:                   true,
					TotalEvents:          int(cp.verifiedTotal),
					ChainedEvents:        int(cp.verifiedChained),
					LegacyUnhashedEvents: int(cp.verifiedLegacy),
				}
				if cp.verifiedChainStarted {
					rep.HeadHash = hex.EncodeToString(cp.verifiedHeadHash[:])
				}
				return rep, nil
			}
			startOffset = cp.verifiedOffset
			lineNum = int(cp.verifiedLineNum)
			report.TotalEvents = int(cp.verifiedTotal)
			report.ChainedEvents = int(cp.verifiedChained)
			report.LegacyUnhashedEvents = int(cp.verifiedLegacy)
			chainStarted = cp.verifiedChainStarted
			if chainStarted {
				hex.Encode(expectedPrev[:], cp.verifiedHeadHash[:])
				hasPrev = true
			}
		}
	}

	if startOffset > 0 {
		if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
			return AuditChainReport{}, err
		}
	}

	h := sha256.New()
	var (
		sumBuf    [32]byte
		hexBuf    [64]byte
		lastEndNL bool
	)

	// Check trailing newline at snapshot size to decide whether to persist a checkpoint.
	var tailByte [1]byte
	if _, err := f.ReadAt(tailByte[:], size-1); err == nil && tailByte[0] == '\n' {
		lastEndNL = true
	}

	// Bound scan to snapshot size so concurrent AppendAudit writes never expose half-written lines.
	sc := bufio.NewScanner(io.LimitReader(f, size-startOffset))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lineNum++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		report.TotalEvents++

		// Zero-alloc canonical fast path with strict JSON/key/hash verification.
		if hasHash, recHashHex := tryVerifyCanonicalAuditLine(raw, h, expectedPrev[:], chainStarted, &sumBuf, &hexBuf); hasHash {
			chainStarted = true
			copy(expectedPrev[:], recHashHex[:])
			hasPrev = true
			report.ChainedEvents++
			continue
		}

		// Strict fallback handles legacy unhashed prefix, whitespace, reordered keys, and exact error reporting.
		rec, decErr := decodeChainedAuditLine(raw)
		if decErr != nil {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("invalid audit JSON: %v", decErr)
			if hasPrev {
				report.HeadHash = string(expectedPrev[:])
			}
			s.clearAuditCheckpointIfMatch(stat)
			return report, nil
		}

		if rec.Hash == "" && rec.PrevHash == "" {
			if chainStarted {
				report.OK = false
				report.FirstBrokenLine = lineNum
				report.Reason = "unhashed event appears after hash chain started"
				if hasPrev {
					report.HeadHash = string(expectedPrev[:])
				}
				s.clearAuditCheckpointIfMatch(stat)
				return report, nil
			}
			report.LegacyUnhashedEvents++
			continue
		}

		if !chainStarted && rec.PrevHash != "" {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("chain start has unexpected prev_hash %q (possible deleted head event)", rec.PrevHash)
			s.clearAuditCheckpointIfMatch(stat)
			return report, nil
		}
		prevStr := ""
		if hasPrev {
			prevStr = string(expectedPrev[:])
		}
		if chainStarted && rec.PrevHash != prevStr {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("prev_hash mismatch: got %q, want %q", rec.PrevHash, prevStr)
			report.HeadHash = prevStr
			s.clearAuditCheckpointIfMatch(stat)
			return report, nil
		}
		wantHash, hErr := computeAuditEventHash(rec.PrevHash, rec.AuditEvent)
		if hErr != nil {
			return AuditChainReport{}, hErr
		}
		if rec.Hash != wantHash {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("hash mismatch: got %q, want %q", rec.Hash, wantHash)
			report.HeadHash = prevStr
			s.clearAuditCheckpointIfMatch(stat)
			return report, nil
		}

		chainStarted = true
		copy(expectedPrev[:], rec.Hash)
		hasPrev = true
		report.ChainedEvents++
	}
	if err := sc.Err(); err != nil {
		return AuditChainReport{}, err
	}

	report.OK = true
	if hasPrev {
		report.HeadHash = string(expectedPrev[:])
	}

	if statOK && lastEndNL {
		headSHA, bndSHA, cErr := computeCheckpointDigests(f, size)
		if cErr == nil {
			var headRaw [32]byte
			if hasPrev {
				_, _ = hex.Decode(headRaw[:], expectedPrev[:])
			}
			s.auditMetaMu.Lock()
			s.ensureAuditIndexLoadedLocked()
			if s.auditIdx.dev != stat.dev || s.auditIdx.ino != stat.ino {
				s.auditIdx.reset(stat.dev, stat.ino)
			}
			if size >= s.auditIdx.verifiedOffset {
				s.auditIdx.verifiedOK = true
				s.auditIdx.verifiedOffset = size
				s.auditIdx.verifiedLineNum = int64(lineNum)
				s.auditIdx.verifiedTotal = int64(report.TotalEvents)
				s.auditIdx.verifiedChained = int64(report.ChainedEvents)
				s.auditIdx.verifiedLegacy = int64(report.LegacyUnhashedEvents)
				s.auditIdx.verifiedChainStarted = chainStarted
				s.auditIdx.verifiedHeadHash = headRaw
				s.auditIdx.head4KBSHA256 = headSHA
				s.auditIdx.boundaryLineSHA256 = bndSHA
				s.saveAuditIndexLocked()
			}
			s.auditMetaMu.Unlock()
		}
	}
	return report, nil
}

func (s *Store) clearAuditCheckpointIfMatch(stat statKey) {
	s.auditMetaMu.Lock()
	if s.auditIdx.loaded && s.auditIdx.dev == stat.dev && s.auditIdx.ino == stat.ino {
		s.auditIdx.verifiedOK = false
		s.auditIdx.verifiedOffset = 0
		s.saveAuditIndexLocked()
	}
	s.auditMetaMu.Unlock()
}

// tryVerifyCanonicalAuditLine verifies lines written in Keel's canonical JSON format
// with zero heap allocations. Returns (false, zero) on any deviation so the caller
// falls back to strict encoding/json decoding for compatibility and error reporting.
func tryVerifyCanonicalAuditLine(raw []byte, h hash.Hash, expectedPrev []byte, chainStarted bool, sumBuf *[32]byte, hexBuf *[64]byte) (bool, [64]byte) {
	var zero [64]byte
	// Shortest possible chained line: {"hash":"<64>"}
	if len(raw) < 77 || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return false, zero
	}
	// Match tail: ,"hash":"<64 lower hex>"}
	hashStart := len(raw) - 66
	hashPrefixStart := hashStart - len(auditHashFieldPrefix)
	if hashPrefixStart <= 1 || raw[len(raw)-2] != '"' {
		return false, zero
	}
	if !bytes.Equal(raw[hashPrefixStart:hashStart], auditHashFieldPrefix) {
		return false, zero
	}
	recHash := raw[hashStart : hashStart+64]
	if !isLowerHex64(recHash) {
		return false, zero
	}

	prefixEnd := hashPrefixStart
	var prevHash []byte
	// Match optional ,"prev_hash":"<64 lower hex>" right before ,"hash"
	if prefixEnd > len(auditPrevHashPrefix)+65 && raw[prefixEnd-1] == '"' {
		prevStart := prefixEnd - 65
		prevPrefixStart := prevStart - len(auditPrevHashPrefix)
		if prevPrefixStart > 1 && bytes.Equal(raw[prevPrefixStart:prevStart], auditPrevHashPrefix) {
			candPrev := raw[prevStart : prevStart+64]
			if !isLowerHex64(candPrev) {
				return false, zero
			}
			prevHash = candPrev
			prefixEnd = prevPrefixStart
		}
	}

	if !chainStarted && len(prevHash) != 0 {
		return false, zero
	}
	if chainStarted && !bytes.Equal(prevHash, expectedPrev) {
		return false, zero
	}

	// Validate the event prefix (everything before ,"prev_hash" / ,"hash") strictly:
	// valid JSON syntax, allowed AuditEvent keys only, no duplicate keys, no unknown fields.
	prefix := raw[:prefixEnd]
	if !validateCanonicalAuditPrefix(prefix) {
		return false, zero
	}

	h.Reset()
	if len(prevHash) > 0 {
		_, _ = h.Write(prevHash)
	}
	_, _ = h.Write(auditNLBytes)
	_, _ = h.Write(prefix)
	_, _ = h.Write(auditCloseBrace)
	h.Sum(sumBuf[:0])
	hex.Encode(hexBuf[:], sumBuf[:])
	if !bytes.Equal(hexBuf[:], recHash) {
		return false, zero
	}
	return true, *hexBuf
}

func isLowerHex64(b []byte) bool {
	if len(b) != 64 {
		return false
	}
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// validateCanonicalAuditPrefix strictly checks that prefix is the opening portion of a
// compact canonical model.AuditEvent JSON object (missing only the final '}'), with
// only the 9 allowed fields and zero duplicate keys.
func validateCanonicalAuditPrefix(b []byte) bool {
	n := len(b)
	if n < 2 || b[0] != '{' {
		return false
	}
	i := 1
	var seen uint16
	for {
		if i >= n || b[i] != '"' {
			return false
		}
		kStart := i + 1
		i = skipSimpleJSONString(b, i)
		if i < 0 {
			return false
		}
		key := b[kStart : i-1]
		if i >= n || b[i] != ':' {
			return false
		}
		i++
		var bit uint16
		isMeta := false
		switch len(key) {
		case 2:
			if key[0] == 'i' && key[1] == 'd' {
				bit = 1 << 0
			}
		case 5:
			if string(key) == "actor" {
				bit = 1 << 2
			}
		case 6:
			switch key[0] {
			case 's':
				if key[1] == 'o' && string(key) == "source" {
					bit = 1 << 3
				} else if key[1] == 't' && string(key) == "status" {
					bit = 1 << 6
				}
			case 'a':
				if string(key) == "action" {
					bit = 1 << 4
				}
			case 't':
				if string(key) == "target" {
					bit = 1 << 5
				}
			}
		case 7:
			if string(key) == "summary" {
				bit = 1 << 7
			}
		case 8:
			if string(key) == "metadata" {
				bit = 1 << 8
				isMeta = true
			}
		case 9:
			if string(key) == "timestamp" {
				bit = 1 << 1
			}
		}
		if bit == 0 || seen&bit != 0 {
			return false
		}
		seen |= bit

		if isMeta {
			if i+4 <= n && string(b[i:i+4]) == "null" {
				i += 4
			} else {
				i = skipStringMapJSON(b, i)
				if i < 0 {
					return false
				}
			}
		} else {
			i = skipSimpleJSONString(b, i)
			if i < 0 {
				return false
			}
		}

		if i == n {
			return true
		}
		if i < n && b[i] == ',' {
			i++
			continue
		}
		return false
	}
}

func skipSimpleJSONString(b []byte, start int) int {
	n := len(b)
	if start >= n || b[start] != '"' {
		return -1
	}
	for i := start + 1; i < n; i++ {
		c := b[i]
		if c == '"' {
			return i + 1
		}
		if c < 0x20 {
			return -1
		}
		if c == '\\' {
			// Bail to encoding/json for \u escapes to guarantee exact RFC 8259/UTF-16 handling.
			i++
			if i >= n {
				return -1
			}
			switch b[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			default:
				return -1
			}
		}
	}
	return -1
}

func skipStringMapJSON(b []byte, start int) int {
	n := len(b)
	if start >= n || b[start] != '{' {
		return -1
	}
	i := start + 1
	if i < n && b[i] == '}' {
		return i + 1
	}
	for {
		i = skipSimpleJSONString(b, i)
		if i < 0 || i >= n || b[i] != ':' {
			return -1
		}
		i++
		i = skipSimpleJSONString(b, i)
		if i < 0 || i >= n {
			return -1
		}
		if b[i] == '}' {
			return i + 1
		}
		if b[i] == ',' {
			i++
			continue
		}
		return -1
	}
}

// ---- Checkpoint digests & sparse byte-offset index persistence ----

func computeCheckpointDigests(f *os.File, verifiedOffset int64) (headSHA, boundarySHA [32]byte, err error) {
	headLen := int64(auditHeadCheckLen)
	if verifiedOffset < headLen {
		headLen = verifiedOffset
	}
	headBuf := make([]byte, headLen)
	if _, err := f.ReadAt(headBuf, 0); err != nil && !errors.Is(err, io.EOF) {
		return headSHA, boundarySHA, err
	}
	headSHA = sha256.Sum256(headBuf)

	bnd, err := readBoundaryLine(f, verifiedOffset)
	if err != nil {
		return headSHA, boundarySHA, err
	}
	boundarySHA = sha256.Sum256(bnd)
	return headSHA, boundarySHA, nil
}

func verifyCheckpointIntegrity(f *os.File, verifiedOffset int64, wantHead, wantBoundary [32]byte) bool {
	gotHead, gotBnd, err := computeCheckpointDigests(f, verifiedOffset)
	if err != nil {
		return false
	}
	return gotHead == wantHead && gotBnd == wantBoundary
}

func readBoundaryLine(f *os.File, endOffset int64) ([]byte, error) {
	if endOffset <= 0 {
		return nil, nil
	}
	var chunk int64 = 16 * 1024
	for {
		if chunk > endOffset {
			chunk = endOffset
		}
		start := endOffset - chunk
		buf := make([]byte, chunk)
		if _, err := f.ReadAt(buf, start); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		trimmed := bytes.TrimRight(buf, "\r\n")
		if len(trimmed) == 0 {
			if start == 0 {
				return nil, nil
			}
			chunk *= 2
			continue
		}
		idx := bytes.LastIndexByte(trimmed, '\n')
		if idx < 0 && start > 0 {
			chunk *= 2
			continue
		}
		if idx >= 0 {
			return trimmed[idx+1:], nil
		}
		return trimmed, nil
	}
}

func (s *Store) ensureAuditIndexLoadedLocked() {
	if s.auditIdx.loaded {
		return
	}
	s.auditIdx.loaded = true
	raw, err := os.ReadFile(filepath.Join(s.root, auditIndexRelPath))
	if err != nil || len(raw) < 200 {
		return
	}
	if string(raw[:8]) != auditIndexMagic {
		return
	}
	body := raw[:len(raw)-4]
	wantCRC := binary.LittleEndian.Uint32(raw[len(raw)-4:])
	if crc32.ChecksumIEEE(body) != wantCRC {
		return
	}
	p := 8
	var idx auditSparseIndex
	idx.loaded = true
	idx.dev = binary.LittleEndian.Uint64(body[p:])
	p += 8
	idx.ino = binary.LittleEndian.Uint64(body[p:])
	p += 8
	idx.indexedOffset = int64(binary.LittleEndian.Uint64(body[p:]))
	p += 8
	idx.totalLines = int64(binary.LittleEndian.Uint64(body[p:]))
	p += 8
	idx.verifiedOK = body[p] == 1
	p += 8
	idx.verifiedOffset = int64(binary.LittleEndian.Uint64(body[p:]))
	p += 8
	idx.verifiedLineNum = int64(binary.LittleEndian.Uint64(body[p:]))
	p += 8
	idx.verifiedTotal = int64(binary.LittleEndian.Uint64(body[p:]))
	p += 8
	idx.verifiedChained = int64(binary.LittleEndian.Uint64(body[p:]))
	p += 8
	idx.verifiedLegacy = int64(binary.LittleEndian.Uint64(body[p:]))
	p += 8
	idx.verifiedChainStarted = body[p] == 1
	p += 8
	copy(idx.verifiedHeadHash[:], body[p:p+32])
	p += 32
	copy(idx.head4KBSHA256[:], body[p:p+32])
	p += 32
	copy(idx.boundaryLineSHA256[:], body[p:p+32])
	p += 32
	numOffsets := int(binary.LittleEndian.Uint32(body[p:]))
	p += 4
	if numOffsets < 0 || p+numOffsets*8 != len(body) {
		return
	}
	idx.offsets = make([]int64, numOffsets)
	for i := 0; i < numOffsets; i++ {
		idx.offsets[i] = int64(binary.LittleEndian.Uint64(body[p:]))
		p += 8
	}
	s.auditIdx = idx
}

func (s *Store) encodeAuditIndexLocked() []byte {
	idx := &s.auditIdx
	headerLen := 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 8 + 32 + 32 + 32 + 4
	buf := make([]byte, headerLen+len(idx.offsets)*8+4)
	copy(buf[:8], auditIndexMagic)
	p := 8
	binary.LittleEndian.PutUint64(buf[p:], idx.dev)
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], idx.ino)
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], uint64(idx.indexedOffset))
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], uint64(idx.totalLines))
	p += 8
	if idx.verifiedOK {
		buf[p] = 1
	}
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], uint64(idx.verifiedOffset))
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], uint64(idx.verifiedLineNum))
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], uint64(idx.verifiedTotal))
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], uint64(idx.verifiedChained))
	p += 8
	binary.LittleEndian.PutUint64(buf[p:], uint64(idx.verifiedLegacy))
	p += 8
	if idx.verifiedChainStarted {
		buf[p] = 1
	}
	p += 8
	copy(buf[p:p+32], idx.verifiedHeadHash[:])
	p += 32
	copy(buf[p:p+32], idx.head4KBSHA256[:])
	p += 32
	copy(buf[p:p+32], idx.boundaryLineSHA256[:])
	p += 32
	binary.LittleEndian.PutUint32(buf[p:], uint32(len(idx.offsets)))
	p += 4
	for _, off := range idx.offsets {
		binary.LittleEndian.PutUint64(buf[p:], uint64(off))
		p += 8
	}
	crc := crc32.ChecksumIEEE(buf[:p])
	binary.LittleEndian.PutUint32(buf[p:], crc)
	idx.dirty = false
	idx.unsavedLines = 0
	return buf
}

func (s *Store) writeAuditIndexBytes(buf []byte) {
	if len(buf) == 0 {
		return
	}
	_ = writeFileAtomic(filepath.Join(s.root, auditIndexRelPath), buf, 0o600)
}

func (s *Store) saveAuditIndexLocked() {
	s.writeAuditIndexBytes(s.encodeAuditIndexLocked())
}

// syncAuditSparseIndex incrementally indexes new non-empty lines since indexedOffset
// strictly in memory without performing fsyncs on the read path.
// Persistence of .index.bin is debounced on writes (every auditIndexStride appends) and Close().
// Returns (totalLines, offsetsSnapshot). Caller holds auditRotateMu.RLock().
func (s *Store) syncAuditSparseIndex(f *os.File, stat statKey) (int64, []int64, error) {
	s.auditMetaMu.Lock()
	s.ensureAuditIndexLoadedLocked()
	if !stat.valid() || s.auditIdx.dev != stat.dev || s.auditIdx.ino != stat.ino || stat.size < s.auditIdx.indexedOffset {
		s.auditIdx.reset(stat.dev, stat.ino)
	}
	startOff := s.auditIdx.indexedOffset
	curTotal := s.auditIdx.totalLines
	curOffsets := s.auditIdx.offsets
	if startOff == stat.size {
		snap := append([]int64(nil), curOffsets...)
		s.auditMetaMu.Unlock()
		return curTotal, snap, nil
	}
	s.auditMetaMu.Unlock()

	// Scan only bytes [startOff .. stat.size) outside locks.
	buf := make([]byte, 64*1024)
	pos := startOff
	lineStart := startOff
	hasNonSpace := false
	newOffsets := make([]int64, 0, 16)
	total := curTotal
	for pos < stat.size {
		toRead := int64(len(buf))
		if stat.size-pos < toRead {
			toRead = stat.size - pos
		}
		n, rErr := f.ReadAt(buf[:toRead], pos)
		if n > 0 {
			for i := 0; i < n; i++ {
				b := buf[i]
				if b == '\n' {
					if hasNonSpace {
						if total%auditIndexStride == 0 {
							newOffsets = append(newOffsets, lineStart)
						}
						total++
					}
					lineStart = pos + int64(i) + 1
					hasNonSpace = false
				} else if b != ' ' && b != '\t' && b != '\r' {
					hasNonSpace = true
				}
			}
			pos += int64(n)
		}
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return 0, nil, rErr
		}
		if n == 0 {
			break
		}
	}
	indexedEnd := lineStart
	// Handle a final non-empty line lacking a trailing newline without advancing indexedOffset past it.
	if hasNonSpace {
		if total%auditIndexStride == 0 {
			newOffsets = append(newOffsets, lineStart)
		}
		total++
	}

	s.auditMetaMu.Lock()
	if s.auditIdx.dev == stat.dev && s.auditIdx.ino == stat.ino && s.auditIdx.indexedOffset == startOff {
		added := total - s.auditIdx.totalLines
		s.auditIdx.offsets = append(s.auditIdx.offsets, newOffsets...)
		s.auditIdx.totalLines = total
		s.auditIdx.indexedOffset = indexedEnd
		if indexedEnd > startOff || added > 0 {
			s.auditIdx.dirty = true
			if added > 0 {
				s.auditIdx.unsavedLines += added
			}
		}
		snap := append([]int64(nil), s.auditIdx.offsets...)
		s.auditMetaMu.Unlock()
		return total, snap, nil
	}
	// Another goroutine already advanced the index; return latest snapshot.
	latestTotal := s.auditIdx.totalLines
	snap := append([]int64(nil), s.auditIdx.offsets...)
	s.auditMetaMu.Unlock()
	if latestTotal > total {
		return latestTotal, snap, nil
	}
	return total, append(append([]int64(nil), curOffsets...), newOffsets...), nil
}
