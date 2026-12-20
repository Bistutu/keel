package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

const (
	manifestWALRelPath   = "revisions/manifest.jsonl"
	revIndexRelPath      = "revisions/index.jsonl"
	manifestWALThreshold = 100
	maxStatCacheEntries  = 4096
	maxCachedFileBytes   = 256 * 1024
	recentWriteWindowNs  = int64(10 * time.Millisecond)
	pathLockShards       = 64
)

// statKey captures filesystem identity and nanosecond timestamps for read-through caching.
type statKey struct {
	dev     uint64
	ino     uint64
	size    int64
	mtimeNs int64
	ctimeNs int64
}

func (k statKey) valid() bool {
	return k.dev != 0 || k.ino != 0
}

func (k statKey) isFresh(nowNs int64) bool {
	if !k.valid() {
		return false
	}
	latest := k.mtimeNs
	if k.ctimeNs > latest {
		latest = k.ctimeNs
	}
	// Re-hash if timestamp is within the recent-write granularity window or in the future.
	return latest <= nowNs && nowNs-latest >= recentWriteWindowNs
}

type statCacheEntry struct {
	key     statKey
	sha256  string
	hasData bool
	data    string
}

func (s *Store) pathLockFor(key string) *sync.Mutex {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	idx := h.Sum64() % pathLockShards
	return &s.pathLocks[idx]
}

// safePathWithStat resolves norm inside the already-canonicalized s.root by walking only
// relative path components, avoiding redundant EvalSymlinks calls over s.root's ancestors.
// If any relative component is a symlink, it falls back to full s.SafePath validation.
func (s *Store) safePathWithStat(norm string, checkedDirs map[string]bool) (string, os.FileInfo, error) {
	if norm == "" {
		fi, err := os.Lstat(s.root)
		return s.root, fi, err
	}
	candidate := filepath.Join(s.root, filepath.FromSlash(norm))
	relCheck, err := filepath.Rel(s.root, candidate)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", nil, ErrPathEscape
	}

	// Verify no intermediate relative directory is a symlink (cached per scan when provided).
	cur := s.root
	rest := norm
	for {
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			break
		}
		seg := rest[:slash]
		rest = rest[slash+1:]
		cur = filepath.Join(cur, seg)
		if checkedDirs != nil && checkedDirs[cur] {
			continue
		}
		fi, lErr := os.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				// Let final stat/caller handle missing parent dir cleanly.
				return candidate, nil, lErr
			}
			return "", nil, lErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			resolved, sErr := s.SafePath(norm)
			if sErr != nil {
				return "", nil, sErr
			}
			rfi, rErr := os.Lstat(resolved)
			return resolved, rfi, rErr
		}
		if checkedDirs != nil {
			checkedDirs[cur] = true
		}
	}

	fi, lErr := os.Lstat(candidate)
	if lErr != nil {
		return candidate, nil, lErr
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		resolved, sErr := s.SafePath(norm)
		if sErr != nil {
			return "", nil, sErr
		}
		rfi, rErr := os.Stat(resolved)
		return resolved, rfi, rErr
	}
	return candidate, fi, nil
}

func (s *Store) cacheLookup(norm string, key statKey, nowNs int64, needData bool) (sha, data string, ok bool) {
	if !key.isFresh(nowNs) {
		return "", "", false
	}
	s.cacheMu.Lock()
	ent, exists := s.statCache[norm]
	s.cacheMu.Unlock()
	if !exists || ent.key != key {
		return "", "", false
	}
	if needData && !ent.hasData {
		return "", "", false
	}
	return ent.sha256, ent.data, true
}

func (s *Store) cacheStore(norm string, key statKey, sha string, data string, storeData bool) {
	if !key.valid() {
		return
	}
	ent := statCacheEntry{
		key:    key,
		sha256: sha,
	}
	if storeData && len(data) <= maxCachedFileBytes {
		ent.hasData = true
		ent.data = data
	}
	s.cacheMu.Lock()
	if len(s.statCache) >= maxStatCacheEntries {
		if _, exists := s.statCache[norm]; !exists {
			// Bounded memory eviction: drop one entry deterministically via Go map iteration.
			for k := range s.statCache {
				delete(s.statCache, k)
				break
			}
		}
	}
	s.statCache[norm] = ent
	s.cacheMu.Unlock()
}

func (s *Store) cacheDelete(norm string) {
	s.cacheMu.Lock()
	delete(s.statCache, norm)
	s.cacheMu.Unlock()
}

// ---- Manifest WAL & Compaction (caller must hold s.manifestMu) ----

func (s *Store) loadManifestWithWALLocked() map[string]manifestEntry {
	out := s.readManifestFromDisk()
	walAbs := filepath.Join(s.root, manifestWALRelPath)
	f, err := os.Open(walAbs)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 1024*1024)
	deltas := 0
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var me manifestEntry
		if json.Unmarshal(line, &me) != nil || me.Path == "" {
			// Ignore torn trailing line gracefully; manifest.json stays canonical on compaction.
			continue
		}
		out[me.Path] = me
		deltas++
	}
	s.manifestDeltas = deltas
	return out
}

func (s *Store) appendManifestWALLocked(entries []manifestEntry) error {
	if len(entries) == 0 {
		return nil
	}
	if s.manifestWALFile == nil {
		abs := filepath.Join(s.root, manifestWALRelPath)
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			return err
		}
		f, err := os.OpenFile(abs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		s.manifestWALFile = f
	}
	var buf []byte
	for _, me := range entries {
		raw, err := json.Marshal(me)
		if err != nil {
			return err
		}
		buf = append(buf, raw...)
		buf = append(buf, '\n')
	}
	if _, err := s.manifestWALFile.Write(buf); err != nil {
		return err
	}
	if err := s.manifestWALFile.Sync(); err != nil {
		return err
	}
	s.manifestDeltas += len(entries)
	s.manifestGen++
	if s.manifestDeltas >= manifestWALThreshold {
		return s.compactManifestLocked()
	}
	return nil
}

func (s *Store) compactManifestLocked() error {
	if err := s.flushManifestLocked(); err != nil {
		return err
	}
	if s.manifestWALFile != nil {
		_ = s.manifestWALFile.Close()
		s.manifestWALFile = nil
	}
	walAbs := filepath.Join(s.root, manifestWALRelPath)
	if err := os.Remove(walAbs); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	syncDir(filepath.Dir(walAbs))
	s.manifestDeltas = 0
	return nil
}

// ---- Circular Revision Index & revisions/index.jsonl (caller must hold s.revMu) ----

func (s *Store) initRevRingLocked(revs []model.Revision) {
	if cap(s.revBuf) < maxRevIndexSize {
		s.revBuf = make([]model.Revision, maxRevIndexSize)
	} else {
		s.revBuf = s.revBuf[:maxRevIndexSize]
	}
	s.revHead = 0
	s.revCount = 0
	// revs is newest-first; push oldest -> newest into circular ring buffer.
	if len(revs) > maxRevIndexSize {
		revs = revs[:maxRevIndexSize]
	}
	for i := len(revs) - 1; i >= 0; i-- {
		s.pushRevRingLocked(revs[i])
	}
}

func (s *Store) pushRevRingLocked(rev model.Revision) {
	if len(s.revBuf) == 0 {
		s.revBuf = make([]model.Revision, maxRevIndexSize)
	}
	s.revBuf[s.revHead] = rev
	s.revHead = (s.revHead + 1) % len(s.revBuf)
	if s.revCount < len(s.revBuf) {
		s.revCount++
	}
}

func (s *Store) appendRevIndexFileLocked(rev model.Revision) {
	if s.revIndexFile == nil {
		abs := filepath.Join(s.root, revIndexRelPath)
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
			return
		}
		f, err := os.OpenFile(abs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		s.revIndexFile = f
	}
	raw, err := json.Marshal(rev)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	_, _ = s.revIndexFile.Write(raw)
}

func (s *Store) rewriteRevIndexFileLocked(revs []model.Revision) {
	if s.revIndexFile != nil {
		_ = s.revIndexFile.Close()
		s.revIndexFile = nil
	}
	var buf []byte
	// Persist oldest -> newest so appends preserve chronological order.
	for i := len(revs) - 1; i >= 0; i-- {
		raw, err := json.Marshal(revs[i])
		if err != nil {
			continue
		}
		buf = append(buf, raw...)
		buf = append(buf, '\n')
	}
	_ = writeFileAtomic(filepath.Join(s.root, revIndexRelPath), buf, 0o600)
}

func (s *Store) loadRevIndexFastOrRebuild() []model.Revision {
	idxAbs := filepath.Join(s.root, revIndexRelPath)
	if revs, ok := readRevIndexJSONL(idxAbs); ok {
		return revs
	}
	revs := s.loadRevisionIndexFromDisk()
	if len(revs) > 0 {
		s.rewriteRevIndexFileLocked(revs)
	}
	return revs
}

func readRevIndexJSONL(abs string) ([]model.Revision, bool) {
	f, err := os.Open(abs)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	// Tail-bounded ring while reading forward avoids keeping >maxRevIndexSize items in RAM.
	ring := make([]model.Revision, maxRevIndexSize)
	head := 0
	count := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 32*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rev model.Revision
		if err := json.Unmarshal(line, &rev); err != nil || rev.ID == "" {
			// Corrupt index file: fall back to authoritative revisions/meta/*.json rebuild.
			return nil, false
		}
		ring[head] = rev
		head = (head + 1) % maxRevIndexSize
		if count < maxRevIndexSize {
			count++
		}
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) {
		return nil, false
	}
	out := make([]model.Revision, 0, count)
	for i := 0; i < count; i++ {
		idx := (head - 1 - i + maxRevIndexSize) % maxRevIndexSize
		out = append(out, ring[idx])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, true
}
