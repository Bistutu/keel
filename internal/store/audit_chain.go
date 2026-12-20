package store

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Bistutu/keel/internal/model"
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

// computeAuditEventHash computes SHA-256(prevHash + "\n" + canonical JSON of ev without hash fields).
func computeAuditEventHash(prevHash string, ev model.AuditEvent) (string, error) {
	canonical, err := json.Marshal(ev)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write([]byte("\n"))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// auditLastHashLocked returns the cached head hash for audit/events.jsonl, seeding
// from the tail line on first append after opening a Store. Caller must hold s.mu.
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
			// Single line spans more than chunkSize; widen the window.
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

// VerifyAuditChain scans audit/events.jsonl and verifies the SHA-256 hash chain.
// Legacy unhashed lines are allowed only as a contiguous prefix before chaining starts.
func (s *Store) VerifyAuditChain() (AuditChainReport, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	abs := filepath.Join(s.root, auditRelPath)
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return AuditChainReport{OK: true}, nil
		}
		return AuditChainReport{}, err
	}
	defer f.Close()

	var report AuditChainReport
	chainStarted := false
	expectedPrev := ""
	lineNum := 0

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lineNum++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		report.TotalEvents++

		rec, err := decodeChainedAuditLine(raw)
		if err != nil {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("invalid audit JSON: %v", err)
			report.HeadHash = expectedPrev
			return report, nil
		}

		if rec.Hash == "" && rec.PrevHash == "" {
			if chainStarted {
				report.OK = false
				report.FirstBrokenLine = lineNum
				report.Reason = "unhashed event appears after hash chain started"
				report.HeadHash = expectedPrev
				return report, nil
			}
			report.LegacyUnhashedEvents++
			continue
		}

		if !chainStarted && rec.PrevHash != "" {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("chain start has unexpected prev_hash %q (possible deleted head event)", rec.PrevHash)
			report.HeadHash = expectedPrev
			return report, nil
		}
		if chainStarted && rec.PrevHash != expectedPrev {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("prev_hash mismatch: got %q, want %q", rec.PrevHash, expectedPrev)
			report.HeadHash = expectedPrev
			return report, nil
		}
		wantHash, err := computeAuditEventHash(rec.PrevHash, rec.AuditEvent)
		if err != nil {
			return AuditChainReport{}, err
		}
		if rec.Hash != wantHash {
			report.OK = false
			report.FirstBrokenLine = lineNum
			report.Reason = fmt.Sprintf("hash mismatch: got %q, want %q", rec.Hash, wantHash)
			report.HeadHash = expectedPrev
			return report, nil
		}

		chainStarted = true
		expectedPrev = rec.Hash
		report.ChainedEvents++
	}
	if err := sc.Err(); err != nil {
		return AuditChainReport{}, err
	}
	report.OK = true
	report.HeadHash = expectedPrev
	return report, nil
}
