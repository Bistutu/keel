package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
)

const (
	manifestRelPath   = "revisions/manifest.json"
	auditRelPath      = "audit/events.jsonl"
	settingsRelPath   = "settings/config.json"
	secretsDirRel     = "secrets"
	maxRevIndexSize   = 2000
	auditRecentCap    = 128
	defaultAuditKeep  = 10
	gitDebounceWindow = 2 * time.Second
)

var (
	ErrPathEscape  = errors.New("path escapes data directory")
	ErrNotFound    = errors.New("not found")
	ErrProtected   = errors.New("path is protected")
	ErrInvalidKey  = errors.New("invalid secret key")
	validSecretKey = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
)

type WriteMeta struct {
	Target  string
	Summary string
	Author  string
	Source  string
	Mode    fs.FileMode
}

type WriteOp struct {
	Rel     string
	Content string
	Mode    fs.FileMode
	Target  string
	Summary string
}

// WriteOpBytes avoids string conversions for binary or large buffered batch writes.
type WriteOpBytes struct {
	Rel     string
	Content []byte
	Mode    fs.FileMode
	Target  string
	Summary string
}

type FileEntry struct {
	Path      string    `json:"path"`
	Name      string    `json:"name"`
	IsDir     bool      `json:"is_dir"`
	SizeBytes int64     `json:"size_bytes"`
	ModTime   time.Time `json:"mod_time"`
}

type manifestEntry struct {
	Target         string    `json:"target"`
	Path           string    `json:"path"`
	SHA256         string    `json:"sha256"`
	LastRevisionID string    `json:"last_revision_id"`
	Deleted        bool      `json:"deleted,omitempty"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type gitJob struct {
	summary string
	paths   []string
}

// Store is the Config-as-Source filesystem store with sharded per-domain locks,
// stat-fingerprint read-through caching, manifest delta WAL, circular revision index,
// unified file policy, encrypted-mode secret vault, non-blocking drift detection,
// debounced async coalesced local git sync, and indexed tamper-evident JSONL audit logging.
//
// Strict lock hierarchy (never acquire an earlier lock while holding a later one):
//  1. pathLocks[0..63] (always acquired in ascending shard index order for batches)
//  2. manifestMu       (protects manifest map, manifestWALFile, manifestDeltas, manifestGen)
//  3. revMu            (protects revBuf/revHead/revCount circular ring & revIndexFile)
//  4. driftMu          (protects driftCached, driftAt, driftItems — never held during I/O)
//  5. auditRotateMu    (RLock for append/read/verify; Lock only for rename+reopen in RotateAudit)
//  6. auditAppendMu    (serializes persistent auditFile writes & auditLastHash/auditHasher)
//  7. auditMetaMu      (RWMutex leaf: protects sparse auditIdx, recent audit ring buffer & incremental verify checkpoint)
//  8. cacheMu          (leaf: protects bounded statCache map)
//  9. settingsMu       (leaf: protects settings reads/writes)
//
// 10. gitStateMu       (leaf: protects gitEnabled, gitClosed, gitLastErr, gitLastAt, gitCh)
// 11. gitMu            (serializes git subprocess execution inside gitWorker; only calls gitStateMu)
//
// Disk atomic writes (writeFileAtomic with parent-dir fsync) run outside all global domain locks.
type Store struct {
	root        string
	mutationGen atomic.Uint64
	pathLocks   [pathLockShards]sync.Mutex

	manifestMu      sync.RWMutex
	manifest        map[string]manifestEntry
	manifestWALFile *os.File
	manifestDeltas  int
	manifestGen     uint64

	revMu        sync.RWMutex
	revBuf       []model.Revision
	revHead      int
	revCount     int
	revIndexFile *os.File

	driftMu     sync.RWMutex
	driftCached bool
	driftAt     time.Time
	driftItems  []model.DriftItem

	auditRotateMu   sync.RWMutex
	auditAppendMu   sync.Mutex
	auditMetaMu     sync.RWMutex
	auditFile       *os.File
	auditFileDev    uint64
	auditFileIno    uint64
	auditFileSize   int64
	auditLastHash   string
	auditHashReady  bool
	auditHasher     hash.Hash
	auditIdx        auditSparseIndex
	auditRingLoaded bool
	auditRingDev    uint64
	auditRingIno    uint64
	auditRingSize   int64
	auditRingTotal  int64
	auditRingBuf    []model.AuditEvent
	auditRingHead   int
	auditRingCount  int

	cacheMu   sync.Mutex
	statCache map[string]statCacheEntry

	settingsMu sync.RWMutex

	gitStateMu sync.Mutex
	gitEnabled bool
	gitClosed  bool
	gitLastErr string
	gitLastAt  time.Time
	gitCh      chan gitJob

	gitMu     sync.Mutex
	gitWG     sync.WaitGroup
	closeOnce sync.Once
}

// New initializes the Keel directory tree rooted at dataDir and warms caches.
func New(dataDir string) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data directory is required")
	}
	absRoot, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	subdirs := []string{
		"sites",
		"stacks",
		"services",
		"reverse-proxy/nginx",
		"firewall",
		"schedules/runs",
		"backups/archives",
		"plans",
		"revisions/blobs",
		"revisions/meta",
		"audit",
		"auth",
		"secrets",
		"settings",
		"alerts",
		"certs",
		"logs",
	}
	for _, sub := range subdirs {
		if err := os.MkdirAll(filepath.Join(absRoot, sub), 0o750); err != nil {
			return nil, fmt.Errorf("create %s: %w", sub, err)
		}
	}
	_ = os.Chmod(filepath.Join(absRoot, "auth"), 0o700)
	_ = os.Chmod(filepath.Join(absRoot, "secrets"), 0o700)

	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}

	s := &Store{
		root:        realRoot,
		manifest:    make(map[string]manifestEntry),
		statCache:   make(map[string]statCacheEntry),
		auditHasher: sha256.New(),
		gitCh:       make(chan gitJob, 64),
	}

	s.manifestMu.Lock()
	s.manifest = s.loadManifestWithWALLocked()
	s.manifestMu.Unlock()

	revs := s.loadRevIndexFastOrRebuild()
	s.revMu.Lock()
	s.initRevRingLocked(revs)
	s.revMu.Unlock()

	s.warmAuditRecent()

	settings, err := s.loadSettingsUnlocked()
	if err != nil {
		return nil, err
	}
	if settings.GitSync {
		s.initGit()
	}
	s.gitWG.Add(1)
	go s.gitWorker()
	return s, nil
}

// Close flushes pending async git commits, compacts manifest WAL, persists audit index,
// and closes open append descriptors cleanly. Safe to call multiple times (idempotent).
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.gitStateMu.Lock()
		s.gitClosed = true
		close(s.gitCh)
		s.gitStateMu.Unlock()
		s.gitWG.Wait()

		s.manifestMu.Lock()
		if s.manifestDeltas > 0 {
			_ = s.compactManifestLocked()
		} else if s.manifestWALFile != nil {
			_ = s.manifestWALFile.Close()
			s.manifestWALFile = nil
		}
		s.manifestMu.Unlock()

		s.revMu.Lock()
		if s.revIndexFile != nil {
			_ = s.revIndexFile.Close()
			s.revIndexFile = nil
		}
		s.revMu.Unlock()

		s.auditRotateMu.Lock()
		s.auditAppendMu.Lock()
		if s.auditFile != nil {
			_ = s.auditFile.Close()
			s.auditFile = nil
		}
		s.auditMetaMu.Lock()
		if s.auditIdx.loaded && s.auditIdx.totalLines > 0 && s.auditIdx.dirty {
			s.saveAuditIndexLocked()
		}
		s.auditMetaMu.Unlock()
		s.auditAppendMu.Unlock()
		s.auditRotateMu.Unlock()
	})
	return nil
}

func (s *Store) DataDir() string {
	return s.root
}

// MutationGen returns a monotonically increasing generation counter incremented
// after every durable store mutation (writes, deletes, secrets, settings,
// revisions, drift adoption, and audit appends/rotations).
func (s *Store) MutationGen() uint64 {
	return s.mutationGen.Load()
}

func (s *Store) bumpMutationGen() {
	s.mutationGen.Add(1)
}

func (s *Store) IsGitEnabled() bool {
	s.gitStateMu.Lock()
	defer s.gitStateMu.Unlock()
	return s.gitEnabled
}

// GitStatus returns git sync status and last commit error/timestamp without blocking on git.
func (s *Store) GitStatus() (enabled bool, lastErr string, lastCommitAt time.Time) {
	s.gitStateMu.Lock()
	defer s.gitStateMu.Unlock()
	return s.gitEnabled, s.gitLastErr, s.gitLastAt
}

// CanonicalRel validates and normalizes a relative path into clean slash notation.
// Rejects NUL bytes, absolute paths, and parent-directory traversals.
func CanonicalRel(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." {
		return "", nil
	}
	if strings.ContainsRune(rel, 0) {
		return "", ErrPathEscape
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") || filepath.IsAbs(rel) {
		return "", ErrPathEscape
	}
	replaced := strings.ReplaceAll(rel, "\\", "/")
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(replaced)))
	if cleaned == "." {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", ErrPathEscape
	}
	return cleaned, nil
}

// IsProtectedRel reports whether rel belongs to internal control-plane paths blocked
// from generic File Manager writes and Change Plan file operations.
func IsProtectedRel(rel string) bool {
	norm, err := CanonicalRel(rel)
	if err != nil {
		return true // fail closed
	}
	if norm == "" {
		return true
	}
	return hasPathPrefix(norm, ".git") ||
		hasPathPrefix(norm, "auth") ||
		hasPathPrefix(norm, "secrets") ||
		hasPathPrefix(norm, "plans") ||
		hasPathPrefix(norm, "revisions") ||
		hasPathPrefix(norm, "audit") ||
		hasPathPrefix(norm, "backups/archives") ||
		hasPathPrefix(norm, "schedules/runs") ||
		norm == "backups/archives.json" ||
		norm == "schedules/state.json" ||
		norm == settingsRelPath
}

// IsSecretRel reports whether rel may hold credentials or private key material.
// Secret paths NEVER enter revision blobs, manifest tracking, or git history.
func IsSecretRel(rel string) bool {
	norm, err := CanonicalRel(rel)
	if err != nil {
		return true // fail closed
	}
	if norm == "" {
		return false
	}
	lower := strings.ToLower(norm)
	return hasPathPrefix(lower, "auth") ||
		hasPathPrefix(lower, "secrets") ||
		hasPathPrefix(lower, "audit") ||
		hasPathPrefix(lower, "revisions") ||
		hasPathPrefix(lower, "backups/archives") ||
		hasPathPrefix(lower, "certs/private") ||
		hasPathPrefix(lower, ".git") ||
		strings.HasSuffix(lower, ".env") ||
		strings.HasSuffix(lower, ".key") ||
		strings.HasSuffix(lower, ".kenc")
}

// IsEditableRel reports whether rel can be safely edited through generic file APIs/plans.
func IsEditableRel(rel string) bool {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return false
	}
	return !IsProtectedRel(norm) && !IsSecretRel(norm)
}

func hasPathPrefix(norm, prefix string) bool {
	return norm == prefix || strings.HasPrefix(norm, prefix+"/")
}

// SafePath resolves a relative path inside DataDir and rejects absolute paths,
// dot-dot traversal, and symlink escapes pointing outside DataDir.
func (s *Store) SafePath(rel string) (string, error) {
	norm, err := CanonicalRel(rel)
	if err != nil {
		return "", err
	}
	if norm == "" {
		return s.root, nil
	}
	candidate := filepath.Join(s.root, filepath.FromSlash(norm))
	relCheck, err := filepath.Rel(s.root, candidate)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}

	probe := candidate
	var tail []string
	for {
		_, lstatErr := os.Lstat(probe)
		if lstatErr == nil {
			resolved, evalErr := filepath.EvalSymlinks(probe)
			if evalErr != nil {
				return "", ErrPathEscape
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			resolvedRel, rErr := filepath.Rel(s.root, resolved)
			if rErr != nil || resolvedRel == ".." || strings.HasPrefix(resolvedRel, ".."+string(filepath.Separator)) {
				return "", ErrPathEscape
			}
			return resolved, nil
		}
		if !errors.Is(lstatErr, os.ErrNotExist) {
			return "", lstatErr
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", ErrPathEscape
		}
		tail = append(tail, filepath.Base(probe))
		probe = parent
	}
}

// ---- Secret Vault (0600, zero revisions, zero git, zero file API) ----

func (s *Store) secretPath(key string) (string, error) {
	if !validSecretKey.MatchString(key) {
		return "", fmt.Errorf("%w: %q", ErrInvalidKey, key)
	}
	return s.SafePath(secretsDirRel + "/" + key + ".secret")
}

func (s *Store) SetSecret(key, val string) error {
	abs, err := s.secretPath(key)
	if err != nil {
		return err
	}
	pl := s.pathLockFor(secretsDirRel + "/" + key + ".secret")
	pl.Lock()
	defer pl.Unlock()
	if err := writeFileAtomic(abs, []byte(val), 0o600); err != nil {
		return err
	}
	s.bumpMutationGen()
	return nil
}

func (s *Store) GetSecret(key string) (string, error) {
	abs, err := s.secretPath(key)
	if err != nil {
		return "", err
	}
	pl := s.pathLockFor(secretsDirRel + "/" + key + ".secret")
	pl.Lock()
	defer pl.Unlock()
	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNotFound
		}
		return "", err
	}
	return string(data), nil
}

func (s *Store) DeleteSecret(key string) error {
	abs, err := s.secretPath(key)
	if err != nil {
		return err
	}
	pl := s.pathLockFor(secretsDirRel + "/" + key + ".secret")
	pl.Lock()
	defer pl.Unlock()
	if err := os.Remove(abs); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.bumpMutationGen()
	return nil
}

func (s *Store) HasSecret(key string) bool {
	abs, err := s.secretPath(key)
	if err != nil {
		return false
	}
	info, err := os.Stat(abs)
	return err == nil && info.Size() > 0
}

// ---- Atomic writes, batches & private files ----

func (s *Store) AtomicWrite(rel, content string, meta WriteMeta) (model.Revision, error) {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return model.Revision{}, ErrPathEscape
	}
	pl := s.pathLockFor(norm)
	pl.Lock()
	var walEntries []manifestEntry
	var auditEvents []model.AuditEvent
	rev, norm, changed, err := s.writeOneWithPathLocked(norm, content, meta, &walEntries, &auditEvents)
	if err != nil {
		pl.Unlock()
		return model.Revision{}, err
	}
	if len(walEntries) > 0 {
		s.manifestMu.Lock()
		for _, me := range walEntries {
			s.manifest[me.Path] = me
		}
		wErr := s.appendManifestWALLocked(walEntries)
		s.manifestMu.Unlock()
		s.invalidateDrift()
		if wErr != nil {
			pl.Unlock()
			return model.Revision{}, wErr
		}
	}
	pl.Unlock()

	if changed || len(walEntries) > 0 || len(auditEvents) > 0 {
		s.bumpMutationGen()
	}
	for _, ev := range auditEvents {
		_ = s.AppendAudit(ev)
	}
	if changed && !IsSecretRel(norm) {
		s.enqueueGit(rev.Summary, []string{norm})
	}
	return rev, nil
}

// AtomicWriteBatch writes multiple files under sorted per-path locks with parallel
// per-file fsync-before-rename, deduplicated blob writes, one syncDir per unique
// directory, one manifest WAL fsync, and one coalesced git commit.
func (s *Store) AtomicWriteBatch(ops []WriteOp, meta WriteMeta) ([]model.Revision, error) {
	if len(ops) == 0 {
		return []model.Revision{}, nil
	}
	bops := make([]WriteOpBytes, len(ops))
	for i, op := range ops {
		bops[i] = WriteOpBytes{
			Rel:     op.Rel,
			Content: []byte(op.Content),
			Mode:    op.Mode,
			Target:  op.Target,
			Summary: op.Summary,
		}
	}
	return s.AtomicWriteBatchBytes(bops, meta)
}

const batchWriteWorkers = 16

type batchOpResult struct {
	rev      model.Revision
	norm     string
	changed  bool
	hasWAL   bool
	walEntry manifestEntry
	hasRev   bool
	audit    model.AuditEvent
	dirs     []string
	err      error
}

// AtomicWriteBatchBytes writes multiple byte-slice files without string copies,
// preserving full POSIX crash durability (tmp.Sync before os.Rename per file,
// followed by one syncDir per unique touched directory before returning).
func (s *Store) AtomicWriteBatchBytes(ops []WriteOpBytes, meta WriteMeta) ([]model.Revision, error) {
	if len(ops) == 0 {
		return []model.Revision{}, nil
	}
	norms := make([]string, len(ops))
	shards := make([]int, 0, len(ops))
	seenNorms := make(map[string]bool, len(ops))
	hasDup := false
	for i, op := range ops {
		norm, err := CanonicalRel(op.Rel)
		if err != nil || norm == "" {
			return nil, ErrPathEscape
		}
		if seenNorms[norm] {
			hasDup = true
		} else {
			seenNorms[norm] = true
		}
		norms[i] = norm
		shards = append(shards, pathShardIndex(norm))
	}
	slices.Sort(shards)
	shards = slices.Compact(shards)
	for _, idx := range shards {
		s.pathLocks[idx].Lock()
	}
	unlockAll := func() {
		for i := len(shards) - 1; i >= 0; i-- {
			s.pathLocks[shards[i]].Unlock()
		}
	}

	results := make([]batchOpResult, len(ops))
	var claimedBlobs sync.Map

	runOne := func(i int) {
		op := ops[i]
		m := meta
		if op.Mode != 0 {
			m.Mode = op.Mode
		}
		if op.Target != "" {
			m.Target = op.Target
		}
		if op.Summary != "" {
			m.Summary = op.Summary
		}
		results[i] = s.writeOneBytesNoSync(norms[i], op.Content, m, &claimedBlobs)
	}

	if hasDup || len(ops) == 1 {
		for i := range ops {
			runOne(i)
			if results[i].err != nil {
				break
			}
		}
	} else {
		workers := min(batchWriteWorkers, len(ops))
		ch := make(chan int, len(ops))
		for i := range ops {
			ch <- i
		}
		close(ch)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range ch {
					runOne(idx)
				}
			}()
		}
		wg.Wait()
	}

	// Collect unique touched directories and sync each directory ONCE.
	touchedDirs := make(map[string]struct{}, 8)
	revs := make([]model.Revision, 0, len(ops))
	newRevs := make([]model.Revision, 0, len(ops))
	walEntries := make([]manifestEntry, 0, len(ops))
	auditEvents := make([]model.AuditEvent, 0, len(ops))
	gitPaths := make([]string, 0, len(ops))
	var firstErr error
	for i := range results {
		r := &results[i]
		for _, d := range r.dirs {
			touchedDirs[d] = struct{}{}
		}
		if r.err != nil {
			if firstErr == nil {
				firstErr = r.err
			}
			continue
		}
		revs = append(revs, r.rev)
		if r.hasRev {
			newRevs = append(newRevs, r.rev)
		}
		if r.hasWAL {
			walEntries = append(walEntries, r.walEntry)
		}
		if r.audit.Action != "" {
			auditEvents = append(auditEvents, r.audit)
		}
		if r.changed && !IsSecretRel(r.norm) {
			gitPaths = append(gitPaths, r.norm)
		}
	}
	for d := range touchedDirs {
		syncDir(d)
	}

	var wErr error
	if len(walEntries) > 0 {
		s.manifestMu.Lock()
		for _, me := range walEntries {
			s.manifest[me.Path] = me
		}
		wErr = s.appendManifestWALLocked(walEntries)
		s.manifestMu.Unlock()
		s.invalidateDrift()
	}
	if len(newRevs) > 0 {
		s.recordRevIndexBatch(newRevs)
	}
	unlockAll()

	if len(revs) > 0 || len(walEntries) > 0 || len(auditEvents) > 0 {
		s.bumpMutationGen()
	}
	for _, ev := range auditEvents {
		_ = s.AppendAudit(ev)
	}
	if len(gitPaths) > 0 {
		s.enqueueGit(defaultStr(meta.Summary, fmt.Sprintf("batch update (%d files)", len(gitPaths))), gitPaths)
	}
	if firstErr != nil {
		return revs, firstErr
	}
	if wErr != nil {
		return revs, wErr
	}
	return revs, nil
}

func (s *Store) writeOneBytesNoSync(norm string, content []byte, meta WriteMeta, claimedBlobs *sync.Map) batchOpResult {
	var res batchOpResult
	res.norm = norm
	abs, _, err := s.safePathWithStat(norm, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		res.err = err
		return res
	}
	secret := IsSecretRel(norm)
	if secret {
		mode := meta.Mode
		if mode == 0 {
			mode = 0o600
		}
		if err := writeFileAtomicNoDirSync(abs, content, mode); err != nil {
			res.err = err
			return res
		}
		res.dirs = append(res.dirs, filepath.Dir(abs))
		s.cacheDelete(norm)
		rev := model.Revision{
			ID:        newID("rev"),
			Target:    defaultStr(meta.Target, norm),
			Path:      norm,
			Summary:   defaultStr(meta.Summary, "update private file"),
			Author:    defaultStr(meta.Author, "system"),
			Source:    defaultStr(meta.Source, "api"),
			SizeBytes: int64(len(content)),
			CreatedAt: time.Now().UTC(),
		}
		res.rev = rev
		res.audit = model.AuditEvent{
			ID:        newID("aud"),
			Timestamp: rev.CreatedAt,
			Actor:     rev.Author,
			Source:    rev.Source,
			Action:    "write.private",
			Target:    rev.Target,
			Status:    "ok",
			Summary:   rev.Summary,
			Metadata:  map[string]string{"path": norm},
		}
		return res
	}

	newSHA := sha256HexBytes(content)
	var (
		prevSHA string
		prevRaw []byte
		hadPrev bool
	)
	if raw, readErr := os.ReadFile(abs); readErr == nil {
		hadPrev = true
		prevRaw = raw
		prevSHA = sha256HexBytes(raw)
	} else if !errors.Is(readErr, os.ErrNotExist) {
		res.err = readErr
		return res
	}

	if hadPrev && prevSHA == newSHA {
		if me, ok := s.getManifestEntry(norm); ok && !me.Deleted && me.SHA256 == newSHA && me.LastRevisionID != "" {
			if _, statErr := os.Stat(filepath.Join(s.root, "revisions", "blobs", newSHA)); statErr == nil {
				res.rev = model.Revision{
					ID:         me.LastRevisionID,
					Target:     defaultStr(meta.Target, me.Target),
					Path:       norm,
					SHA256:     newSHA,
					PrevSHA256: prevSHA,
					Summary:    defaultStr(meta.Summary, "unchanged "+norm),
					Author:     defaultStr(meta.Author, "system"),
					Source:     defaultStr(meta.Source, "api"),
					SizeBytes:  int64(len(content)),
					CreatedAt:  me.UpdatedAt,
				}
				return res
			}
		}
	}

	blobsDir := filepath.Join(s.root, "revisions", "blobs")
	if hadPrev {
		if _, loaded := claimedBlobs.LoadOrStore(prevSHA, struct{}{}); !loaded {
			if err := s.writeBlobBytesNoDirSync(prevSHA, prevRaw); err != nil {
				res.err = err
				return res
			}
			res.dirs = append(res.dirs, blobsDir)
		}
	}

	mode := meta.Mode
	if mode == 0 {
		mode = 0o640
	}
	if err := writeFileAtomicNoDirSync(abs, content, mode); err != nil {
		res.err = err
		return res
	}
	res.dirs = append(res.dirs, filepath.Dir(abs))
	if fi, stErr := os.Lstat(abs); stErr == nil {
		if key, ok := fileStatKey(fi); ok {
			if len(content) <= maxCachedFileBytes {
				s.cacheStore(norm, key, newSHA, string(content), true)
			} else {
				s.cacheStore(norm, key, newSHA, "", false)
			}
		}
	} else {
		s.cacheDelete(norm)
	}

	if _, loaded := claimedBlobs.LoadOrStore(newSHA, struct{}{}); !loaded {
		if err := s.writeBlobBytesNoDirSync(newSHA, content); err != nil {
			res.err = err
			return res
		}
		res.dirs = append(res.dirs, blobsDir)
	}

	rev := model.Revision{
		ID:         newID("rev"),
		Target:     defaultStr(meta.Target, norm),
		Path:       norm,
		SHA256:     newSHA,
		PrevSHA256: prevSHA,
		Summary:    defaultStr(meta.Summary, "update "+norm),
		Author:     defaultStr(meta.Author, "system"),
		Source:     defaultStr(meta.Source, "api"),
		SizeBytes:  int64(len(content)),
		CreatedAt:  time.Now().UTC(),
	}
	if err := s.writeRevisionMetaNoDirSync(rev); err != nil {
		res.err = err
		return res
	}
	res.dirs = append(res.dirs, filepath.Join(s.root, "revisions", "meta"))
	res.rev = rev
	res.changed = true
	res.hasRev = true
	res.hasWAL = true
	res.walEntry = manifestEntry{
		Target:         rev.Target,
		Path:           norm,
		SHA256:         newSHA,
		LastRevisionID: rev.ID,
		Deleted:        false,
		UpdatedAt:      rev.CreatedAt,
	}
	res.audit = model.AuditEvent{
		ID:        newID("aud"),
		Timestamp: rev.CreatedAt,
		Actor:     rev.Author,
		Source:    rev.Source,
		Action:    "write",
		Target:    rev.Target,
		Status:    "ok",
		Summary:   rev.Summary,
		Metadata: map[string]string{
			"path":        norm,
			"revision_id": rev.ID,
			"sha256":      shortHash(newSHA),
		},
	}
	return res
}

func pathShardIndex(norm string) int {
	// FNV-1a inline to avoid heap allocation for hash.Hash64.
	var h uint64 = 14695981039346656037
	for i := 0; i < len(norm); i++ {
		h ^= uint64(norm[i])
		h *= 1099511628211
	}
	return int(h % pathLockShards)
}

// WritePrivate writes sensitive files (auth, tokens, sessions, runtime state) with 0600
// permissions without creating revision blobs, manifest entries, or git commits.
func (s *Store) WritePrivate(rel, content string) error {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return ErrPathEscape
	}
	abs, _, err := s.safePathWithStat(norm, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pl := s.pathLockFor(norm)
	pl.Lock()
	defer pl.Unlock()
	if err := writeFileAtomic(abs, []byte(content), 0o600); err != nil {
		return err
	}
	s.cacheDelete(norm)
	s.bumpMutationGen()
	return nil
}

func (s *Store) ReadPrivate(rel string) (string, error) {
	return s.ReadFile(rel)
}

func (s *Store) RemovePrivate(rel string) error {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return ErrPathEscape
	}
	abs, _, err := s.safePathWithStat(norm, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pl := s.pathLockFor(norm)
	pl.Lock()
	defer pl.Unlock()
	if err := os.Remove(abs); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.cacheDelete(norm)
	s.bumpMutationGen()
	return nil
}

func (s *Store) getManifestEntry(norm string) (manifestEntry, bool) {
	s.manifestMu.RLock()
	me, ok := s.manifest[norm]
	s.manifestMu.RUnlock()
	return me, ok
}

// writeOneWithPathLocked performs a single file write while caller holds pathLock(norm).
// Returns changed=false when content matches both disk and manifest (no-op elision).
func (s *Store) writeOneWithPathLocked(norm, content string, meta WriteMeta, walEntries *[]manifestEntry, auditEvents *[]model.AuditEvent) (model.Revision, string, bool, error) {
	abs, _, err := s.safePathWithStat(norm, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return model.Revision{}, "", false, err
	}
	secret := IsSecretRel(norm)

	// Guard secret files BEFORE touching revision blobs or metadata.
	if secret {
		mode := meta.Mode
		if mode == 0 {
			mode = 0o600
		}
		if err := writeFileAtomic(abs, []byte(content), mode); err != nil {
			return model.Revision{}, "", false, err
		}
		s.cacheDelete(norm)
		rev := model.Revision{
			ID:        newID("rev"),
			Target:    defaultStr(meta.Target, norm),
			Path:      norm,
			Summary:   defaultStr(meta.Summary, "update private file"),
			Author:    defaultStr(meta.Author, "system"),
			Source:    defaultStr(meta.Source, "api"),
			SizeBytes: int64(len(content)),
			CreatedAt: time.Now().UTC(),
		}
		*auditEvents = append(*auditEvents, model.AuditEvent{
			ID:        newID("aud"),
			Timestamp: rev.CreatedAt,
			Actor:     rev.Author,
			Source:    rev.Source,
			Action:    "write.private",
			Target:    rev.Target,
			Status:    "ok",
			Summary:   rev.Summary,
			Metadata:  map[string]string{"path": norm},
		})
		return rev, norm, false, nil
	}

	newSHA := diff.SHA256Hex(content)
	var (
		prevSHA     string
		prevContent string
		hadPrev     bool
	)
	if raw, readErr := os.ReadFile(abs); readErr == nil {
		hadPrev = true
		prevContent = string(raw)
		prevSHA = sha256HexBytes(raw)
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return model.Revision{}, "", false, readErr
	}

	// No-op elision: skip target write, blob write, revision meta, manifest WAL, and git
	// when content matches both disk and tracked manifest state.
	if hadPrev && prevSHA == newSHA {
		if me, ok := s.getManifestEntry(norm); ok && !me.Deleted && me.SHA256 == newSHA && me.LastRevisionID != "" {
			if _, statErr := os.Stat(filepath.Join(s.root, "revisions", "blobs", newSHA)); statErr == nil {
				return model.Revision{
					ID:         me.LastRevisionID,
					Target:     defaultStr(meta.Target, me.Target),
					Path:       norm,
					SHA256:     newSHA,
					PrevSHA256: prevSHA,
					Summary:    defaultStr(meta.Summary, "unchanged "+norm),
					Author:     defaultStr(meta.Author, "system"),
					Source:     defaultStr(meta.Source, "api"),
					SizeBytes:  int64(len(content)),
					CreatedAt:  me.UpdatedAt,
				}, norm, false, nil
			}
		}
	}

	if hadPrev {
		if err := s.writeBlob(prevSHA, prevContent); err != nil {
			return model.Revision{}, "", false, err
		}
	}

	mode := meta.Mode
	if mode == 0 {
		mode = 0o640
	}
	if err := writeFileAtomic(abs, []byte(content), mode); err != nil {
		return model.Revision{}, "", false, err
	}
	if fi, stErr := os.Lstat(abs); stErr == nil {
		if key, ok := fileStatKey(fi); ok {
			s.cacheStore(norm, key, newSHA, content, true)
		}
	} else {
		s.cacheDelete(norm)
	}

	if err := s.writeBlob(newSHA, content); err != nil {
		return model.Revision{}, "", false, err
	}

	rev := model.Revision{
		ID:         newID("rev"),
		Target:     defaultStr(meta.Target, norm),
		Path:       norm,
		SHA256:     newSHA,
		PrevSHA256: prevSHA,
		Summary:    defaultStr(meta.Summary, "update "+norm),
		Author:     defaultStr(meta.Author, "system"),
		Source:     defaultStr(meta.Source, "api"),
		SizeBytes:  int64(len(content)),
		CreatedAt:  time.Now().UTC(),
	}
	if err := s.writeRevisionMeta(rev); err != nil {
		return model.Revision{}, "", false, err
	}
	s.recordRevIndex(rev)

	*walEntries = append(*walEntries, manifestEntry{
		Target:         rev.Target,
		Path:           norm,
		SHA256:         newSHA,
		LastRevisionID: rev.ID,
		Deleted:        false,
		UpdatedAt:      rev.CreatedAt,
	})
	*auditEvents = append(*auditEvents, model.AuditEvent{
		ID:        newID("aud"),
		Timestamp: rev.CreatedAt,
		Actor:     rev.Author,
		Source:    rev.Source,
		Action:    "write",
		Target:    rev.Target,
		Status:    "ok",
		Summary:   rev.Summary,
		Metadata: map[string]string{
			"path":        norm,
			"revision_id": rev.ID,
			"sha256":      shortHash(newSHA),
		},
	})
	return rev, norm, true, nil
}

// DeleteFile archives previous content (for non-secret files) into revisions before removing.
func (s *Store) DeleteFile(rel string, meta WriteMeta) (model.Revision, error) {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return model.Revision{}, ErrPathEscape
	}
	abs, _, err := s.safePathWithStat(norm, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return model.Revision{}, err
	}
	pl := s.pathLockFor(norm)
	pl.Lock()

	secret := IsSecretRel(norm)
	var prevSHA string
	if !secret {
		raw, rErr := os.ReadFile(abs)
		if rErr != nil {
			pl.Unlock()
			if errors.Is(rErr, os.ErrNotExist) {
				return model.Revision{}, ErrNotFound
			}
			return model.Revision{}, rErr
		}
		prevContent := string(raw)
		prevSHA = sha256HexBytes(raw)
		if err := s.writeBlob(prevSHA, prevContent); err != nil {
			pl.Unlock()
			return model.Revision{}, err
		}
	} else {
		if _, statErr := os.Stat(abs); errors.Is(statErr, os.ErrNotExist) {
			pl.Unlock()
			return model.Revision{}, ErrNotFound
		}
	}
	if err := os.Remove(abs); err != nil {
		pl.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return model.Revision{}, ErrNotFound
		}
		return model.Revision{}, err
	}
	s.cacheDelete(norm)

	rev := model.Revision{
		ID:         newID("rev"),
		Target:     defaultStr(meta.Target, norm),
		Path:       norm,
		SHA256:     "",
		PrevSHA256: prevSHA,
		Summary:    defaultStr(meta.Summary, "delete "+norm),
		Author:     defaultStr(meta.Author, "system"),
		Source:     defaultStr(meta.Source, "api"),
		SizeBytes:  0,
		CreatedAt:  time.Now().UTC(),
	}
	if !secret {
		if err := s.writeRevisionMeta(rev); err != nil {
			pl.Unlock()
			return model.Revision{}, err
		}
		s.recordRevIndex(rev)
		me := manifestEntry{
			Target:         rev.Target,
			Path:           norm,
			SHA256:         "",
			LastRevisionID: rev.ID,
			Deleted:        true,
			UpdatedAt:      rev.CreatedAt,
		}
		s.manifestMu.Lock()
		s.manifest[norm] = me
		_ = s.appendManifestWALLocked([]manifestEntry{me})
		s.manifestMu.Unlock()
		s.invalidateDrift()
	}
	pl.Unlock()

	s.bumpMutationGen()
	if !secret {
		s.enqueueGit(rev.Summary, []string{norm})
	}
	_ = s.AppendAudit(model.AuditEvent{
		ID:        newID("aud"),
		Timestamp: rev.CreatedAt,
		Actor:     rev.Author,
		Source:    rev.Source,
		Action:    "delete",
		Target:    rev.Target,
		Status:    "ok",
		Summary:   rev.Summary,
		Metadata: map[string]string{
			"path":        norm,
			"revision_id": rev.ID,
			"prev_sha256": shortHash(prevSHA),
		},
	})
	return rev, nil
}

func (s *Store) ReadFile(rel string) (string, error) {
	norm, err := CanonicalRel(rel)
	if err != nil {
		return "", err
	}
	abs, fi, err := s.safePathWithStat(norm, nil)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNotFound
		}
		return "", err
	}
	secret := IsSecretRel(norm)
	nowNs := time.Now().UnixNano()
	var (
		key    statKey
		statOK bool
	)
	if !secret && fi != nil {
		key, statOK = fileStatKey(fi)
		if statOK {
			if _, cachedData, hit := s.cacheLookup(norm, key, nowNs, true); hit {
				return cachedData, nil
			}
		}
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNotFound
		}
		return "", err
	}
	str := string(data)
	if !secret && statOK && len(data) <= maxCachedFileBytes {
		s.cacheStore(norm, key, sha256HexBytes(data), str, true)
	}
	return str, nil
}

// ListFiles lists directory contents while hiding internal credential/control directories.
func (s *Store) ListFiles(relDir string) ([]FileEntry, error) {
	normDir, err := CanonicalRel(relDir)
	if err != nil {
		return nil, err
	}
	abs, _, err := s.safePathWithStat(normDir, nil)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []FileEntry{}, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []FileEntry{}, nil
		}
		return nil, err
	}
	out := make([]FileEntry, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		relPath := name
		if normDir != "" {
			relPath = normDir + "/" + name
		}
		if name == ".git" || hasPathPrefix(relPath, "auth") || hasPathPrefix(relPath, "secrets") || hasPathPrefix(relPath, "revisions") {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		out = append(out, FileEntry{
			Path:      relPath,
			Name:      name,
			IsDir:     e.IsDir(),
			SizeBytes: info.Size(),
			ModTime:   info.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// ---- Revisions & GC ----

func (s *Store) GetRevision(id string) (model.Revision, error) {
	return s.getRevision(id)
}

func (s *Store) getRevision(id string) (model.Revision, error) {
	if err := validateID(id); err != nil {
		return model.Revision{}, err
	}
	abs := filepath.Join(s.root, "revisions", "meta", id+".json")
	raw, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.Revision{}, ErrNotFound
		}
		return model.Revision{}, err
	}
	var rev model.Revision
	if err := json.Unmarshal(raw, &rev); err != nil {
		return model.Revision{}, err
	}
	if rev.SHA256 != "" {
		if content, bErr := s.readBlob(rev.SHA256); bErr == nil {
			rev.Content = content
		}
	}
	return rev, nil
}

func (s *Store) ListRevisions(target string, limit int) ([]model.Revision, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	s.revMu.RLock()
	defer s.revMu.RUnlock()

	capBuf := len(s.revBuf)
	out := make([]model.Revision, 0, min(limit, s.revCount))
	for i := 0; i < s.revCount; i++ {
		idx := (s.revHead - 1 - i + capBuf) % capBuf
		rev := s.revBuf[idx]
		if target != "" && rev.Target != target && !strings.HasPrefix(rev.Target, target) && rev.Path != target {
			continue
		}
		out = append(out, rev)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *Store) DiffRevision(id string) (string, error) {
	rev, err := s.getRevision(id)
	if err != nil {
		return "", err
	}
	var before, after string
	if rev.PrevSHA256 != "" {
		before, _ = s.readBlob(rev.PrevSHA256)
	}
	if rev.SHA256 != "" {
		after, _ = s.readBlob(rev.SHA256)
	}
	return diff.Unified(rev.Path, before, after, 3), nil
}

// RollbackRevision restores content saved by revision id (or for a delete revision,
// restores the pre-delete blob). Creates a new forward revision so rollback is reversible.
func (s *Store) RollbackRevision(id, author, source string) (model.Revision, error) {
	rev, err := s.getRevision(id)
	if err != nil {
		return model.Revision{}, err
	}
	hashToRestore := rev.SHA256
	if hashToRestore == "" {
		hashToRestore = rev.PrevSHA256
	}
	if hashToRestore == "" {
		return model.Revision{}, errors.New("revision has no restorable snapshot")
	}
	content, err := s.readBlob(hashToRestore)
	if err != nil {
		return model.Revision{}, fmt.Errorf("read snapshot blob: %w", err)
	}
	return s.AtomicWrite(rev.Path, content, WriteMeta{
		Target:  rev.Target,
		Summary: fmt.Sprintf("rollback %s to %s", rev.Path, rev.ID),
		Author:  defaultStr(author, "system"),
		Source:  defaultStr(source, "api"),
	})
}

// PruneRevisions retains the newest keepPerTarget revisions per target (plus any revision
// currently pinned by the manifest), deletes older metadata, compacts the manifest WAL,
// rewrites revisions/index.jsonl, and garbage-collects orphan blobs.
func (s *Store) PruneRevisions(keepPerTarget int) (int, error) {
	if keepPerTarget < 1 {
		keepPerTarget = 1
	}

	s.manifestMu.Lock()
	pinned := make(map[string]bool, len(s.manifest))
	liveBlobs := make(map[string]bool, len(s.manifest))
	for _, me := range s.manifest {
		if me.LastRevisionID != "" {
			pinned[me.LastRevisionID] = true
		}
		if me.SHA256 != "" {
			liveBlobs[me.SHA256] = true
		}
	}
	_ = s.compactManifestLocked()
	s.manifestMu.Unlock()

	metaDir := filepath.Join(s.root, "revisions", "meta")
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}

	all := make([]model.Revision, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(metaDir, e.Name()))
		if rErr != nil {
			continue
		}
		var rev model.Revision
		if json.Unmarshal(raw, &rev) == nil && rev.ID != "" {
			all = append(all, rev)
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].ID > all[j].ID
		}
		return all[i].CreatedAt.After(all[j].CreatedAt)
	})

	counts := make(map[string]int)
	kept := make([]model.Revision, 0, len(all))
	deleted := 0
	for _, rev := range all {
		counts[rev.Target]++
		if counts[rev.Target] <= keepPerTarget || pinned[rev.ID] {
			kept = append(kept, rev)
			if rev.SHA256 != "" {
				liveBlobs[rev.SHA256] = true
			}
			if rev.PrevSHA256 != "" {
				liveBlobs[rev.PrevSHA256] = true
			}
			continue
		}
		if rmErr := os.Remove(filepath.Join(metaDir, rev.ID+".json")); rmErr == nil {
			deleted++
		}
	}

	// GC unreferenced content-addressed blobs.
	blobDir := filepath.Join(s.root, "revisions", "blobs")
	if bEntries, bErr := os.ReadDir(blobDir); bErr == nil {
		for _, e := range bEntries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if len(name) == 64 && !liveBlobs[name] {
				_ = os.Remove(filepath.Join(blobDir, name))
			}
		}
	}

	if len(kept) > maxRevIndexSize {
		kept = kept[:maxRevIndexSize]
	}
	s.revMu.Lock()
	s.initRevRingLocked(kept)
	s.rewriteRevIndexFileLocked(kept)
	s.revMu.Unlock()
	s.bumpMutationGen()
	return deleted, nil
}

// ---- Drift Detection & Adoption ----

func (s *Store) DetectDrift() ([]model.DriftItem, error) {
	s.driftMu.RLock()
	if s.driftCached && time.Since(s.driftAt) < 5*time.Second {
		out := make([]model.DriftItem, len(s.driftItems))
		copy(out, s.driftItems)
		s.driftMu.RUnlock()
		return out, nil
	}
	s.driftMu.RUnlock()
	return s.runDriftScan()
}

func (s *Store) DetectDriftFresh() ([]model.DriftItem, error) {
	return s.runDriftScan()
}

func (s *Store) invalidateDrift() {
	s.driftMu.Lock()
	s.driftCached = false
	s.driftItems = nil
	s.driftMu.Unlock()
}

func (s *Store) runDriftScan() ([]model.DriftItem, error) {
	s.manifestMu.RLock()
	snapGen := s.manifestGen
	entries := make([]manifestEntry, 0, len(s.manifest))
	for rel, entry := range s.manifest {
		if entry.Deleted || entry.SHA256 == "" || IsSecretRel(rel) {
			continue
		}
		entries = append(entries, entry)
	}
	s.manifestMu.RUnlock()

	now := time.Now().UTC()
	nowNs := now.UnixNano()
	checkedDirs := make(map[string]bool)
	var items []model.DriftItem

	for _, entry := range entries {
		rel := entry.Path
		abs, fi, pErr := s.safePathWithStat(rel, checkedDirs)
		var actualContent, actualHash string
		if errors.Is(pErr, os.ErrNotExist) {
			actualHash = "DELETED"
		} else if pErr != nil {
			continue
		} else {
			key, statOK := fileStatKey(fi)
			if statOK {
				if cachedSHA, _, hit := s.cacheLookup(rel, key, nowNs, false); hit {
					actualHash = cachedSHA
				}
			}
			if actualHash == "" {
				raw, rErr := os.ReadFile(abs)
				if errors.Is(rErr, os.ErrNotExist) {
					actualHash = "DELETED"
				} else if rErr != nil {
					continue
				} else {
					actualHash = sha256HexBytes(raw)
					drifted := actualHash != entry.SHA256
					if drifted {
						actualContent = string(raw)
					}
					if statOK {
						if len(raw) <= maxCachedFileBytes {
							s.cacheStore(rel, key, actualHash, string(raw), true)
						} else {
							s.cacheStore(rel, key, actualHash, "", false)
						}
					}
				}
			}
		}
		if actualHash == entry.SHA256 {
			continue
		}
		if actualHash != "DELETED" && actualContent == "" {
			if raw, rErr := os.ReadFile(abs); rErr == nil {
				actualContent = string(raw)
			}
		}
		expectedContent, _ := s.readBlob(entry.SHA256)
		items = append(items, model.DriftItem{
			Target:         entry.Target,
			Path:           rel,
			ExpectedSHA256: entry.SHA256,
			ActualSHA256:   actualHash,
			Diff:           diff.Unified(rel, expectedContent, actualContent, 3),
			DetectedAt:     now,
		})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })

	s.manifestMu.RLock()
	stillCurrent := s.manifestGen == snapGen
	s.manifestMu.RUnlock()

	if stillCurrent {
		s.driftMu.Lock()
		s.driftCached = true
		s.driftAt = now
		s.driftItems = items
		s.driftMu.Unlock()
	}

	out := make([]model.DriftItem, len(items))
	copy(out, items)
	return out, nil
}

// AdoptDrift accepts an out-of-band SSH edit (or external deletion) as the canonical revision.
func (s *Store) AdoptDrift(rel, author, source string) (model.Revision, error) {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return model.Revision{}, ErrPathEscape
	}
	if IsSecretRel(norm) {
		return model.Revision{}, ErrProtected
	}
	abs, _, err := s.safePathWithStat(norm, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return model.Revision{}, err
	}

	pl := s.pathLockFor(norm)
	pl.Lock()

	entry, _ := s.getManifestEntry(norm)
	target := defaultStr(entry.Target, norm)
	prevSHA := entry.SHA256

	raw, err := os.ReadFile(abs)
	if errors.Is(err, os.ErrNotExist) {
		s.cacheDelete(norm)
		rev := model.Revision{
			ID:         newID("rev"),
			Target:     target,
			Path:       norm,
			SHA256:     "",
			PrevSHA256: prevSHA,
			Summary:    "adopt external deletion of " + norm,
			Author:     defaultStr(author, "admin"),
			Source:     defaultStr(source, "api"),
			CreatedAt:  time.Now().UTC(),
		}
		if err := s.writeRevisionMeta(rev); err != nil {
			pl.Unlock()
			return model.Revision{}, err
		}
		s.recordRevIndex(rev)
		me := manifestEntry{
			Target:         target,
			Path:           norm,
			SHA256:         "",
			LastRevisionID: rev.ID,
			Deleted:        true,
			UpdatedAt:      rev.CreatedAt,
		}
		s.manifestMu.Lock()
		s.manifest[norm] = me
		_ = s.appendManifestWALLocked([]manifestEntry{me})
		s.manifestMu.Unlock()
		s.invalidateDrift()
		pl.Unlock()
		s.bumpMutationGen()
		s.enqueueGit(rev.Summary, []string{norm})
		return rev, nil
	}
	if err != nil {
		pl.Unlock()
		return model.Revision{}, err
	}

	content := string(raw)
	newSHA := sha256HexBytes(raw)
	if err := s.writeBlob(newSHA, content); err != nil {
		pl.Unlock()
		return model.Revision{}, err
	}
	if fi, stErr := os.Lstat(abs); stErr == nil {
		if key, ok := fileStatKey(fi); ok {
			s.cacheStore(norm, key, newSHA, content, true)
		}
	}
	rev := model.Revision{
		ID:         newID("rev"),
		Target:     target,
		Path:       norm,
		SHA256:     newSHA,
		PrevSHA256: prevSHA,
		Summary:    "adopt external drift on " + norm,
		Author:     defaultStr(author, "admin"),
		Source:     defaultStr(source, "api"),
		SizeBytes:  int64(len(content)),
		CreatedAt:  time.Now().UTC(),
	}
	if err := s.writeRevisionMeta(rev); err != nil {
		pl.Unlock()
		return model.Revision{}, err
	}
	s.recordRevIndex(rev)
	me := manifestEntry{
		Target:         target,
		Path:           norm,
		SHA256:         newSHA,
		LastRevisionID: rev.ID,
		Deleted:        false,
		UpdatedAt:      rev.CreatedAt,
	}
	s.manifestMu.Lock()
	s.manifest[norm] = me
	wErr := s.appendManifestWALLocked([]manifestEntry{me})
	s.manifestMu.Unlock()
	s.invalidateDrift()
	pl.Unlock()
	if wErr != nil {
		return model.Revision{}, wErr
	}
	s.bumpMutationGen()
	s.enqueueGit(rev.Summary, []string{norm})
	_ = s.AppendAudit(model.AuditEvent{
		ID:        newID("aud"),
		Timestamp: rev.CreatedAt,
		Actor:     rev.Author,
		Source:    rev.Source,
		Action:    "drift.adopt",
		Target:    target,
		Status:    "ok",
		Summary:   rev.Summary,
		Metadata:  map[string]string{"path": norm, "revision_id": rev.ID},
	})
	return rev, nil
}

// SyncExpectedHash aligns the drift manifest entry for rel with current disk state
// (marking Deleted: true if the file no longer exists).
func (s *Store) SyncExpectedHash(rel string) error {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return ErrPathEscape
	}
	if IsSecretRel(norm) {
		return nil
	}
	abs, _, err := s.safePathWithStat(norm, nil)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pl := s.pathLockFor(norm)
	pl.Lock()
	defer pl.Unlock()

	entry, _ := s.getManifestEntry(norm)
	raw, err := os.ReadFile(abs)
	if errors.Is(err, os.ErrNotExist) {
		s.cacheDelete(norm)
		entry.Target = defaultStr(entry.Target, norm)
		entry.Path = norm
		entry.SHA256 = ""
		entry.Deleted = true
		entry.UpdatedAt = time.Now().UTC()
		s.manifestMu.Lock()
		s.manifest[norm] = entry
		wErr := s.appendManifestWALLocked([]manifestEntry{entry})
		s.manifestMu.Unlock()
		s.invalidateDrift()
		if wErr == nil {
			s.bumpMutationGen()
		}
		return wErr
	}
	if err != nil {
		return err
	}
	content := string(raw)
	sum := sha256HexBytes(raw)
	if err := s.writeBlob(sum, content); err != nil {
		return err
	}
	if fi, stErr := os.Lstat(abs); stErr == nil {
		if key, ok := fileStatKey(fi); ok {
			s.cacheStore(norm, key, sum, content, true)
		}
	}
	me := manifestEntry{
		Target:         defaultStr(entry.Target, norm),
		Path:           norm,
		SHA256:         sum,
		LastRevisionID: entry.LastRevisionID,
		Deleted:        false,
		UpdatedAt:      time.Now().UTC(),
	}
	s.manifestMu.Lock()
	s.manifest[norm] = me
	wErr := s.appendManifestWALLocked([]manifestEntry{me})
	s.manifestMu.Unlock()
	s.invalidateDrift()
	if wErr == nil {
		s.bumpMutationGen()
	}
	return wErr
}

// ---- Audit Log (Persistent Append FD + In-Memory Tail Ring + Sparse Index + Non-Blocking Rotation) ----

func cloneAuditEvent(ev model.AuditEvent) model.AuditEvent {
	if len(ev.Metadata) == 0 {
		ev.Metadata = nil
	} else {
		ev.Metadata = maps.Clone(ev.Metadata)
	}
	return ev
}

func auditMatchesFilter(ev model.AuditEvent, filter string) bool {
	return strings.Contains(strings.ToLower(ev.Action), filter) ||
		strings.Contains(strings.ToLower(ev.Target), filter) ||
		strings.Contains(strings.ToLower(ev.Actor), filter)
}

func (s *Store) resetAuditRingLocked(dev, ino uint64, size, total int64) {
	s.auditRingLoaded = true
	s.auditRingDev = dev
	s.auditRingIno = ino
	s.auditRingSize = size
	s.auditRingTotal = total
	s.auditRingHead = 0
	s.auditRingCount = 0
	if len(s.auditRingBuf) > 0 {
		clear(s.auditRingBuf)
	}
}

func (s *Store) pushAuditRingLocked(ev model.AuditEvent) {
	if len(s.auditRingBuf) == 0 {
		s.auditRingBuf = make([]model.AuditEvent, auditRecentCap)
	}
	s.auditRingBuf[s.auditRingHead] = cloneAuditEvent(ev)
	s.auditRingHead = (s.auditRingHead + 1) % len(s.auditRingBuf)
	if s.auditRingCount < len(s.auditRingBuf) {
		s.auditRingCount++
	}
	s.auditRingTotal++
}

// seedAuditRingFromFileLocked populates the sparse index and recent-audit ring buffer
// from f without performing any disk fsyncs. Caller must hold auditRotateMu.RLock()
// and auditAppendMu.Lock() (or be in single-threaded New()).
func (s *Store) seedAuditRingFromFileLocked(f *os.File, stat statKey) {
	totalLines, _, idxErr := s.syncAuditSparseIndex(f, stat)
	events := readTailJSONL(f, auditRecentCap)

	s.auditMetaMu.Lock()
	s.resetAuditRingLocked(stat.dev, stat.ino, stat.size, 0)
	for i := len(events) - 1; i >= 0; i-- {
		s.pushAuditRingLocked(events[i])
	}
	if idxErr == nil {
		s.auditRingTotal = totalLines
	} else {
		s.auditRingTotal = int64(len(events))
	}
	s.auditMetaMu.Unlock()
}

func (s *Store) warmAuditRecent() {
	abs := filepath.Join(s.root, auditRelPath)
	f, err := os.Open(abs)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return
	}
	stat, ok := fileStatKey(info)
	if !ok {
		return
	}
	s.seedAuditRingFromFileLocked(f, stat)
}

func (s *Store) tryListAuditFromRing(limit, offset int, filter string, needTotal bool) ([]model.AuditEvent, int, bool) {
	s.auditMetaMu.RLock()
	defer s.auditMetaMu.RUnlock()

	if !s.auditRingLoaded {
		return nil, 0, false
	}
	total := int(s.auditRingTotal)
	capRing := len(s.auditRingBuf)

	if filter == "" {
		if offset >= total {
			return []model.AuditEvent{}, total, true
		}
		if offset+limit <= s.auditRingCount || int64(s.auditRingCount) == s.auditRingTotal {
			avail := total - offset
			if avail > limit {
				avail = limit
			}
			if rem := s.auditRingCount - offset; avail > rem {
				avail = rem
			}
			if avail <= 0 {
				return []model.AuditEvent{}, total, true
			}
			out := make([]model.AuditEvent, avail)
			for i := 0; i < avail; i++ {
				idx := (s.auditRingHead - 1 - (offset + i) + capRing) % capRing
				out[i] = s.auditRingBuf[idx]
			}
			return out, total, true
		}
		return nil, 0, false
	}

	// Filtered query: exact when the ring holds the entire log.
	if int64(s.auditRingCount) == s.auditRingTotal {
		out := make([]model.AuditEvent, 0, min(limit, s.auditRingCount))
		matchedTotal := 0
		for i := 0; i < s.auditRingCount; i++ {
			idx := (s.auditRingHead - 1 - i + capRing) % capRing
			ev := s.auditRingBuf[idx]
			if !auditMatchesFilter(ev, filter) {
				continue
			}
			if matchedTotal >= offset && len(out) < limit {
				out = append(out, ev)
			}
			matchedTotal++
		}
		return out, matchedTotal, true
	}

	// For ListAudit (total not needed, offset == 0), return directly from the ring
	// if enough matching recent events are already present.
	if !needTotal && offset == 0 {
		out := make([]model.AuditEvent, 0, min(limit, s.auditRingCount))
		for i := 0; i < s.auditRingCount; i++ {
			idx := (s.auditRingHead - 1 - i + capRing) % capRing
			ev := s.auditRingBuf[idx]
			if !auditMatchesFilter(ev, filter) {
				continue
			}
			out = append(out, ev)
			if len(out) == limit {
				return out, 0, true
			}
		}
	}
	return nil, 0, false
}

func (s *Store) AppendAudit(ev model.AuditEvent) error {
	if ev.ID == "" {
		ev.ID = newID("aud")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Status == "" {
		ev.Status = "ok"
	}

	s.auditRotateMu.RLock()
	defer s.auditRotateMu.RUnlock()

	s.auditAppendMu.Lock()
	defer s.auditAppendMu.Unlock()

	prevHash, err := s.auditLastHashLocked()
	if err != nil {
		return err
	}
	line, hashHex, err := encodeAndHashAuditEvent(prevHash, ev, s.auditHasher)
	if err != nil {
		return err
	}

	if s.auditFile == nil {
		abs := filepath.Join(s.root, auditRelPath)
		f, oErr := os.OpenFile(abs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if oErr != nil {
			return oErr
		}
		var (
			sk     statKey
			statOK bool
		)
		if fi, stErr := f.Stat(); stErr == nil {
			if k, ok := fileStatKey(fi); ok {
				sk = k
				statOK = true
				s.auditFileDev = k.dev
				s.auditFileIno = k.ino
			}
			s.auditFileSize = fi.Size()
		}
		s.auditFile = f
		if statOK {
			if s.auditFileSize == 0 {
				s.auditMetaMu.Lock()
				s.auditIdx.reset(sk.dev, sk.ino)
				s.resetAuditRingLocked(sk.dev, sk.ino, 0, 0)
				s.auditMetaMu.Unlock()
			} else {
				s.auditMetaMu.RLock()
				ringMatches := s.auditRingLoaded && s.auditRingDev == sk.dev && s.auditRingIno == sk.ino && s.auditRingSize == s.auditFileSize
				idxMatches := s.auditIdx.loaded && s.auditIdx.dev == sk.dev && s.auditIdx.ino == sk.ino && s.auditIdx.indexedOffset == s.auditFileSize
				s.auditMetaMu.RUnlock()
				if !ringMatches || !idxMatches {
					if rf, rErr := os.Open(abs); rErr == nil {
						s.seedAuditRingFromFileLocked(rf, sk)
						_ = rf.Close()
					}
				}
			}
		}
	}
	startOff := s.auditFileSize
	if _, err := s.auditFile.Write(line); err != nil {
		return err
	}
	s.auditFileSize = startOff + int64(len(line))
	s.auditLastHash = hashHex
	s.auditHashReady = true

	var flushIdxBuf []byte
	s.auditMetaMu.Lock()
	if s.auditIdx.loaded && s.auditIdx.dev == s.auditFileDev && s.auditIdx.ino == s.auditFileIno && s.auditIdx.indexedOffset == startOff {
		if s.auditIdx.totalLines%auditIndexStride == 0 {
			s.auditIdx.offsets = append(s.auditIdx.offsets, startOff)
		}
		s.auditIdx.totalLines++
		s.auditIdx.indexedOffset = s.auditFileSize
		s.auditIdx.dirty = true
		s.auditIdx.unsavedLines++
		if s.auditIdx.unsavedLines >= auditIndexStride {
			flushIdxBuf = s.encodeAuditIndexLocked()
		}
	}
	if s.auditRingLoaded && s.auditRingDev == s.auditFileDev && s.auditRingIno == s.auditFileIno && s.auditRingSize == startOff {
		s.pushAuditRingLocked(ev)
		s.auditRingSize = s.auditFileSize
	}
	s.auditMetaMu.Unlock()

	if len(flushIdxBuf) > 0 {
		s.writeAuditIndexBytes(flushIdxBuf)
	}
	s.bumpMutationGen()
	return nil
}

func (s *Store) ListAudit(limit int, actionFilter string) ([]model.AuditEvent, error) {
	items, _, err := s.listAuditInternal(limit, 0, actionFilter, false)
	return items, err
}

// ListAuditPaged returns newest-first audit events with pagination.
// Serves hot tail reads from the in-memory recent-audit ring buffer with zero syscalls,
// and falls back cleanly to the sparse byte-offset index / file scan for older pages
// or filtered queries requiring more items.
func (s *Store) ListAuditPaged(limit, offset int, actionFilter string) ([]model.AuditEvent, int, error) {
	return s.listAuditInternal(limit, offset, actionFilter, true)
}

func (s *Store) listAuditInternal(limit, offset int, actionFilter string, needTotal bool) ([]model.AuditEvent, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var filter string
	if actionFilter != "" {
		filter = strings.ToLower(strings.TrimSpace(actionFilter))
	}

	if events, total, hit := s.tryListAuditFromRing(limit, offset, filter, needTotal); hit {
		return events, total, nil
	}

	s.auditRotateMu.RLock()
	defer s.auditRotateMu.RUnlock()

	if events, total, hit := s.tryListAuditFromRing(limit, offset, filter, needTotal); hit {
		return events, total, nil
	}

	// Cold load: if the ring hasn't been seeded yet and the log exists on disk, seed it once
	// under auditAppendMu so concurrent AppendAudit calls cannot interleave or duplicate events.
	s.auditMetaMu.RLock()
	ringLoaded := s.auditRingLoaded
	s.auditMetaMu.RUnlock()
	if !ringLoaded {
		s.auditAppendMu.Lock()
		s.auditMetaMu.RLock()
		stillUnloaded := !s.auditRingLoaded
		s.auditMetaMu.RUnlock()
		if stillUnloaded {
			abs := filepath.Join(s.root, auditRelPath)
			if rf, oErr := os.Open(abs); oErr == nil {
				if info, stErr := rf.Stat(); stErr == nil && info.Size() > 0 {
					if stat, statOK := fileStatKey(info); statOK {
						s.seedAuditRingFromFileLocked(rf, stat)
					}
				}
				_ = rf.Close()
			}
		}
		s.auditAppendMu.Unlock()
		if events, total, hit := s.tryListAuditFromRing(limit, offset, filter, needTotal); hit {
			return events, total, nil
		}
	}

	abs := filepath.Join(s.root, auditRelPath)
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.AuditEvent{}, 0, nil
		}
		return nil, 0, err
	}
	defer f.Close()

	if filter == "" {
		info, stErr := f.Stat()
		if stErr != nil {
			return nil, 0, stErr
		}
		if info.Size() == 0 {
			return []model.AuditEvent{}, 0, nil
		}
		stat, statOK := fileStatKey(info)
		if statOK {
			totalLines, offsets, idxErr := s.syncAuditSparseIndex(f, stat)
			if idxErr == nil {
				if offset == 0 {
					events := readTailJSONL(f, limit)
					return events, int(totalLines), nil
				}
				if int64(offset) >= totalLines {
					return []model.AuditEvent{}, int(totalLines), nil
				}
				endLine := totalLines - int64(offset)
				startLine := endLine - int64(limit)
				if startLine < 0 {
					startLine = 0
				}
				bucket := int(startLine / auditIndexStride)
				var seekOff int64
				var curLine int64
				if bucket < len(offsets) {
					seekOff = offsets[bucket]
					curLine = int64(bucket) * auditIndexStride
				}
				if _, sErr := f.Seek(seekOff, io.SeekStart); sErr != nil {
					return nil, 0, sErr
				}
				page := make([]model.AuditEvent, 0, int(endLine-startLine))
				sc := bufio.NewScanner(f)
				sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
				for sc.Scan() && curLine < endLine {
					line := bytes.TrimSpace(sc.Bytes())
					if len(line) == 0 {
						continue
					}
					if curLine >= startLine {
						var ev model.AuditEvent
						if json.Unmarshal(line, &ev) == nil {
							page = append(page, ev)
						}
					}
					curLine++
				}
				for i, j := 0, len(page)-1; i < j; i, j = i+1, j-1 {
					page[i], page[j] = page[j], page[i]
				}
				return page, int(totalLines), nil
			}
		}
		if offset == 0 {
			events := readTailJSONL(f, limit)
			return events, len(events), nil
		}
	}

	var matched []model.AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var ev model.AuditEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			continue
		}
		if filter != "" && !auditMatchesFilter(ev, filter) {
			continue
		}
		matched = append(matched, ev)
	}
	total := len(matched)
	for i, j := 0, total-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}
	if offset >= total {
		return []model.AuditEvent{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total, nil
}

// RotateAudit atomically swaps audit/events.jsonl under a brief lock and compresses
// the rotated snapshot using gzip.BestSpeed outside all locks.
func (s *Store) RotateAudit(maxBytes int64) (bool, error) {
	if maxBytes <= 0 {
		maxBytes = 10 << 20 // 10 MiB
	}
	auditDir := filepath.Join(s.root, "audit")
	abs := filepath.Join(auditDir, "events.jsonl")

	s.auditRotateMu.Lock()
	s.auditAppendMu.Lock()
	info, err := os.Stat(abs)
	if err != nil {
		s.auditAppendMu.Unlock()
		s.auditRotateMu.Unlock()
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Size() < maxBytes {
		s.auditAppendMu.Unlock()
		s.auditRotateMu.Unlock()
		return false, nil
	}

	if s.auditFile != nil {
		_ = s.auditFile.Close()
		s.auditFile = nil
	}
	ts := time.Now().UTC().Format("20060102-150405")
	archName := fmt.Sprintf("events-%s.jsonl.gz", ts)
	archPath := filepath.Join(auditDir, archName)
	for suffix := 1; ; suffix++ {
		if _, statErr := os.Stat(archPath); errors.Is(statErr, os.ErrNotExist) {
			break
		}
		archName = fmt.Sprintf("events-%s-%d.jsonl.gz", ts, suffix)
		archPath = filepath.Join(auditDir, archName)
	}
	snapPath := archPath + ".rotating"
	if err := os.Rename(abs, snapPath); err != nil {
		s.auditAppendMu.Unlock()
		s.auditRotateMu.Unlock()
		return false, err
	}
	s.auditFileDev = 0
	s.auditFileIno = 0
	s.auditFileSize = 0
	s.auditLastHash = ""
	s.auditHashReady = true

	s.auditMetaMu.Lock()
	s.auditIdx.reset(0, 0)
	s.resetAuditRingLocked(0, 0, 0, 0)
	_ = os.Remove(filepath.Join(s.root, auditIndexRelPath))
	s.auditMetaMu.Unlock()

	s.auditAppendMu.Unlock()
	s.auditRotateMu.Unlock()
	s.bumpMutationGen()

	// Compress renamed snapshot strictly outside audit locks.
	in, err := os.Open(snapPath)
	if err != nil {
		return false, err
	}
	out, err := os.OpenFile(archPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		_ = in.Close()
		return false, err
	}
	gw, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	_, copyErr := io.Copy(gw, in)
	_ = in.Close()
	closeGW := gw.Close()
	syncErr := out.Sync()
	closeOut := out.Close()
	if copyErr != nil || closeGW != nil || syncErr != nil || closeOut != nil {
		_ = os.Remove(archPath)
		return false, errors.Join(copyErr, closeGW, syncErr, closeOut)
	}
	_ = os.Remove(snapPath)
	syncDir(auditDir)

	// Prune old rotated archives.
	entries, _ := os.ReadDir(auditDir)
	var archives []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "events-") && strings.HasSuffix(e.Name(), ".jsonl.gz") {
			archives = append(archives, e.Name())
		}
	}
	sort.Strings(archives)
	for len(archives) > defaultAuditKeep {
		_ = os.Remove(filepath.Join(auditDir, archives[0]))
		archives = archives[1:]
	}
	return true, nil
}

func readTailJSONL(f *os.File, limit int) []model.AuditEvent {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return []model.AuditEvent{}
	}
	const chunkSize int64 = 32 * 1024
	var (
		pos    = info.Size()
		carry  []byte
		events = make([]model.AuditEvent, 0, limit)
	)
	for pos > 0 && len(events) < limit {
		readLen := chunkSize
		if pos < readLen {
			readLen = pos
		}
		pos -= readLen
		buf := make([]byte, readLen)
		n, rErr := f.ReadAt(buf, pos)
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			break
		}
		data := append(buf[:n], carry...)
		lines := bytes.Split(data, []byte{'\n'})
		if pos > 0 {
			carry = append([]byte(nil), lines[0]...)
			lines = lines[1:]
		} else {
			carry = nil
		}
		for i := len(lines) - 1; i >= 0 && len(events) < limit; i-- {
			line := bytes.TrimSpace(lines[i])
			if len(line) == 0 {
				continue
			}
			var ev model.AuditEvent
			if json.Unmarshal(line, &ev) == nil {
				events = append(events, ev)
			}
		}
	}
	return events
}

// ---- Settings ----

func DefaultSettings() model.Settings {
	return model.Settings{
		ProxyEngine:        "caddy",
		BindAddr:           "127.0.0.1:8090",
		AllowShell:         false,
		DeadmanSeconds:     60,
		GitSync:            true,
		Language:           "zh",
		SiteBaseDir:        "/srv/www",
		InstanceName:       "Keel Node",
		SessionTTLMinutes:  24 * 60,
		SessionIdleMinutes: 120,
	}
}

func (s *Store) LoadSettings() (model.Settings, error) {
	s.settingsMu.RLock()
	defer s.settingsMu.RUnlock()
	return s.loadSettingsUnlocked()
}

func (s *Store) loadSettingsUnlocked() (model.Settings, error) {
	def := DefaultSettings()
	abs := filepath.Join(s.root, settingsRelPath)
	raw, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return def, nil
		}
		return def, err
	}
	if err := json.Unmarshal(raw, &def); err != nil {
		return DefaultSettings(), err
	}
	if def.ProxyEngine != "caddy" && def.ProxyEngine != "nginx" {
		def.ProxyEngine = "caddy"
	}
	if def.DeadmanSeconds < 10 || def.DeadmanSeconds > 600 {
		def.DeadmanSeconds = 60
	}
	if def.Language != "zh" && def.Language != "en" {
		def.Language = "zh"
	}
	if strings.TrimSpace(def.BindAddr) == "" {
		def.BindAddr = "127.0.0.1:8090"
	}
	if def.SessionTTLMinutes <= 0 {
		def.SessionTTLMinutes = 24 * 60
	}
	if def.SessionIdleMinutes <= 0 {
		def.SessionIdleMinutes = 120
	}
	return def, nil
}

func (s *Store) SaveSettings(settings model.Settings, author, source string) (model.Settings, model.Revision, error) {
	if settings.ProxyEngine != "caddy" && settings.ProxyEngine != "nginx" {
		return settings, model.Revision{}, errors.New("proxy_engine must be caddy or nginx")
	}
	if settings.DeadmanSeconds < 10 || settings.DeadmanSeconds > 600 {
		return settings, model.Revision{}, errors.New("deadman_seconds must be between 10 and 600")
	}
	if settings.Language != "zh" && settings.Language != "en" {
		settings.Language = "zh"
	}
	for _, cidr := range settings.TrustedProxies {
		if err := model.ValidateCIDR(cidr); err != nil {
			return settings, model.Revision{}, err
		}
	}
	if settings.SessionTTLMinutes <= 0 {
		settings.SessionTTLMinutes = 24 * 60
	}
	if settings.SessionIdleMinutes <= 0 {
		settings.SessionIdleMinutes = 120
	}

	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return settings, model.Revision{}, err
	}
	// Update gitEnabled BEFORE writing so turning GitSync off doesn't trigger one trailing commit.
	s.gitStateMu.Lock()
	needInitGit := settings.GitSync && !s.gitEnabled
	if !settings.GitSync {
		s.gitEnabled = false
	}
	s.gitStateMu.Unlock()
	if needInitGit {
		s.initGit()
	}

	s.settingsMu.Lock()
	rev, err := s.AtomicWrite(settingsRelPath, string(raw)+"\n", WriteMeta{
		Target:  "settings",
		Summary: "update instance settings",
		Author:  author,
		Source:  source,
	})
	s.settingsMu.Unlock()
	if err != nil {
		return settings, model.Revision{}, err
	}
	s.bumpMutationGen()
	return settings, rev, nil
}

// ValidateSecretTargetChange refuses to reuse a masked secret when the destination URL changes.
func ValidateSecretTargetChange(oldURL, newURL, incomingSecret, mask string) error {
	if strings.TrimSpace(oldURL) != strings.TrimSpace(newURL) &&
		(incomingSecret == "" || incomingSecret == mask) {
		return errors.New("changing target URL requires re-entering the secret credential")
	}
	return nil
}

// ---- Internal helpers ----

func (s *Store) writeBlob(sha, content string) error {
	if err := s.writeBlobBytesNoDirSync(sha, []byte(content)); err != nil {
		return err
	}
	syncDir(filepath.Join(s.root, "revisions", "blobs"))
	return nil
}

func (s *Store) writeBlobBytesNoDirSync(sha string, data []byte) error {
	if len(sha) != 64 {
		return fmt.Errorf("invalid sha256 %q", sha)
	}
	abs := filepath.Join(s.root, "revisions", "blobs", sha)
	if _, err := os.Stat(abs); err == nil {
		return nil
	}
	return writeFileAtomicNoDirSync(abs, data, 0o600)
}

func (s *Store) readBlob(sha string) (string, error) {
	if len(sha) != 64 {
		return "", fmt.Errorf("invalid sha256 %q", sha)
	}
	for _, r := range sha {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return "", fmt.Errorf("invalid sha256 %q", sha)
		}
	}
	abs := filepath.Join(s.root, "revisions", "blobs", sha)
	raw, err := os.ReadFile(abs)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *Store) writeRevisionMeta(rev model.Revision) error {
	if err := s.writeRevisionMetaNoDirSync(rev); err != nil {
		return err
	}
	syncDir(filepath.Join(s.root, "revisions", "meta"))
	return nil
}

func (s *Store) writeRevisionMetaNoDirSync(rev model.Revision) error {
	raw, err := json.MarshalIndent(rev, "", "  ")
	if err != nil {
		return err
	}
	abs := filepath.Join(s.root, "revisions", "meta", rev.ID+".json")
	return writeFileAtomicNoDirSync(abs, append(raw, '\n'), 0o600)
}

func (s *Store) recordRevIndex(rev model.Revision) {
	s.revMu.Lock()
	s.pushRevRingLocked(rev)
	s.appendRevIndexFileLocked(rev)
	s.revMu.Unlock()
}

func (s *Store) recordRevIndexBatch(revs []model.Revision) {
	if len(revs) == 0 {
		return
	}
	s.revMu.Lock()
	if s.revIndexFile == nil {
		abs := filepath.Join(s.root, revIndexRelPath)
		if err := os.MkdirAll(filepath.Dir(abs), 0o750); err == nil {
			if f, err := os.OpenFile(abs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				s.revIndexFile = f
			}
		}
	}
	var buf []byte
	for _, rev := range revs {
		s.pushRevRingLocked(rev)
		if raw, err := json.Marshal(rev); err == nil {
			buf = append(buf, raw...)
			buf = append(buf, '\n')
		}
	}
	if s.revIndexFile != nil && len(buf) > 0 {
		_, _ = s.revIndexFile.Write(buf)
	}
	s.revMu.Unlock()
}

func (s *Store) loadRevisionIndexFromDisk() []model.Revision {
	metaDir := filepath.Join(s.root, "revisions", "meta")
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		return []model.Revision{}
	}
	revs := make([]model.Revision, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(metaDir, e.Name()))
		if rErr != nil {
			continue
		}
		var rev model.Revision
		if json.Unmarshal(raw, &rev) == nil && rev.ID != "" {
			revs = append(revs, rev)
		}
	}
	sort.Slice(revs, func(i, j int) bool {
		if revs[i].CreatedAt.Equal(revs[j].CreatedAt) {
			return revs[i].ID > revs[j].ID
		}
		return revs[i].CreatedAt.After(revs[j].CreatedAt)
	})
	if len(revs) > maxRevIndexSize {
		revs = revs[:maxRevIndexSize]
	}
	return revs
}

func (s *Store) readManifestFromDisk() map[string]manifestEntry {
	abs := filepath.Join(s.root, manifestRelPath)
	raw, err := os.ReadFile(abs)
	if err != nil {
		return make(map[string]manifestEntry)
	}
	out := make(map[string]manifestEntry)
	if json.Unmarshal(raw, &out) != nil {
		return make(map[string]manifestEntry)
	}
	return out
}

func (s *Store) flushManifestLocked() error {
	raw, err := json.MarshalIndent(s.manifest, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.root, manifestRelPath), append(raw, '\n'), 0o600)
}

func (s *Store) gitEnv() []string {
	parent := filepath.Dir(s.root)
	return append(os.Environ(),
		"GIT_CEILING_DIRECTORIES="+parent,
		"GIT_TERMINAL_PROMPT=0",
	)
}

func (s *Store) initGit() {
	s.gitMu.Lock()
	defer s.gitMu.Unlock()

	if _, err := exec.LookPath("git"); err != nil {
		s.gitStateMu.Lock()
		s.gitEnabled = false
		s.gitStateMu.Unlock()
		return
	}
	gitDir := filepath.Join(s.root, ".git")
	if _, err := os.Stat(gitDir); errors.Is(err, os.ErrNotExist) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, "git", "-C", s.root, "init", "-q")
		cmd.Env = s.gitEnv()
		err := cmd.Run()
		cancel()
		if err != nil {
			s.gitStateMu.Lock()
			s.gitEnabled = false
			s.gitLastErr = err.Error()
			s.gitStateMu.Unlock()
			return
		}
		for _, kv := range [][2]string{
			{"user.name", "Keel Control Plane"},
			{"user.email", "keel@localhost"},
		} {
			cctx, ccancel := context.WithTimeout(context.Background(), 3*time.Second)
			ccmd := exec.CommandContext(cctx, "git", "-C", s.root, "config", kv[0], kv[1])
			ccmd.Env = s.gitEnv()
			_ = ccmd.Run()
			ccancel()
		}
		gitignore := "auth/\nsecrets/\nrevisions/\naudit/\nbackups/archives/\nschedules/runs/\nschedules/state.json\ncerts/private/\n*.env\n*.key\n*.kenc\n"
		_ = writeFileAtomic(filepath.Join(s.root, ".gitignore"), []byte(gitignore), 0o640)
	}
	s.gitStateMu.Lock()
	s.gitEnabled = true
	s.gitStateMu.Unlock()
}

func (s *Store) enqueueGit(summary string, paths []string) {
	if len(paths) == 0 {
		return
	}
	filtered := make([]string, 0, len(paths))
	for _, p := range paths {
		if !IsSecretRel(p) {
			filtered = append(filtered, p)
		}
	}
	if len(filtered) == 0 {
		return
	}
	s.gitStateMu.Lock()
	defer s.gitStateMu.Unlock()
	if s.gitClosed || !s.gitEnabled {
		return
	}
	select {
	case s.gitCh <- gitJob{summary: summary, paths: filtered}:
	default:
		// Queue saturated: record warning instead of blocking store writes.
		s.gitLastErr = "git commit queue saturated"
	}
}

func (s *Store) gitWorker() {
	defer s.gitWG.Done()
	for job := range s.gitCh {
		summary := job.summary
		seen := make(map[string]bool, len(job.paths))
		paths := make([]string, 0, len(job.paths))
		for _, p := range job.paths {
			if !seen[p] {
				seen[p] = true
				paths = append(paths, p)
			}
		}
		// Coalesce additional jobs arriving during the trailing debounce window.
		// Flush immediately if Close() closes gitCh or batch grows large.
		timer := time.NewTimer(gitDebounceWindow)
	debounce:
		for len(paths) < 128 {
			select {
			case next, ok := <-s.gitCh:
				if !ok {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					s.runGitCommit(summary, paths)
					return
				}
				summary = next.summary
				for _, p := range next.paths {
					if !seen[p] {
						seen[p] = true
						paths = append(paths, p)
					}
				}
			case <-timer.C:
				break debounce
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		s.runGitCommit(summary, paths)
	}
}

func (s *Store) runGitCommit(summary string, paths []string) {
	s.gitMu.Lock()
	defer s.gitMu.Unlock()

	s.gitStateMu.Lock()
	enabled := s.gitEnabled
	s.gitStateMu.Unlock()
	if !enabled || len(paths) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addArgs := append([]string{"-C", s.root, "add", "-A", "--"}, paths...)
	addCmd := exec.CommandContext(ctx, "git", addArgs...)
	addCmd.Env = s.gitEnv()
	if out, err := addCmd.CombinedOutput(); err != nil {
		s.gitStateMu.Lock()
		s.gitLastErr = strings.TrimSpace(string(out))
		if s.gitLastErr == "" {
			s.gitLastErr = err.Error()
		}
		s.gitStateMu.Unlock()
		return
	}
	commitCmd := exec.CommandContext(ctx, "git", "-C", s.root, "commit", "--no-verify", "-q", "-m", summary)
	commitCmd.Env = s.gitEnv()
	out, err := commitCmd.CombinedOutput()
	s.gitStateMu.Lock()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "nothing to commit") {
			if msg == "" {
				msg = err.Error()
			}
			s.gitLastErr = msg
		}
	} else {
		s.gitLastErr = ""
		s.gitLastAt = time.Now().UTC()
	}
	s.gitStateMu.Unlock()
}

func writeFileAtomic(dest string, data []byte, mode fs.FileMode) error {
	if err := writeFileAtomicNoDirSync(dest, data, mode); err != nil {
		return err
	}
	syncDir(filepath.Dir(dest))
	return nil
}

// writeFileAtomicNoDirSync writes, chmods, fsyncs file contents, closes, and atomically
// renames tmp onto dest. Callers must call syncDir(filepath.Dir(dest)) before returning.
func writeFileAtomicNoDirSync(dest string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".keel-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validateID(id string) error {
	if id == "" || len(id) > 80 {
		return ErrNotFound
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return ErrNotFound
		}
	}
	return nil
}

func newID(prefix string) string {
	var buf [6]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("%s_%d_%s", prefix, time.Now().UTC().UnixNano(), hex.EncodeToString(buf[:]))
}

func NewID(prefix string) string {
	return newID(prefix)
}

func defaultStr(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
