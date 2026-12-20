package store

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
)

const (
	manifestRelPath  = "revisions/manifest.json"
	auditRelPath     = "audit/events.jsonl"
	settingsRelPath  = "settings/config.json"
	secretsDirRel    = "secrets"
	maxRevIndexSize  = 2000
	defaultAuditKeep = 10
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

// Store is the Config-as-Source filesystem store with split read/write and git locks,
// cached manifest & revision index, unified file policy, encrypted-mode secret vault,
// drift detection, async coalesced local git sync, and rotated JSONL audit logging.
type Store struct {
	mu          sync.RWMutex
	root        string
	gitEnabled  bool
	manifest    map[string]manifestEntry
	revIndex    []model.Revision
	driftCached bool
	driftAt     time.Time
	driftItems  []model.DriftItem

	gitMu          sync.Mutex
	gitCh          chan gitJob
	gitWG          sync.WaitGroup
	gitClosed      bool
	gitLastErr     string
	gitLastAt      time.Time
	auditLastHash  string
	auditHashReady bool
	closeOnce      sync.Once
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
		root:     realRoot,
		manifest: make(map[string]manifestEntry),
		gitCh:    make(chan gitJob, 64),
	}
	s.manifest = s.readManifestFromDisk()
	s.revIndex = s.loadRevisionIndexFromDisk()

	settings, err := s.loadSettingsLocked()
	if err != nil {
		return nil, err
	}
	if settings.GitSync {
		s.initGitLocked()
	}
	s.gitWG.Add(1)
	go s.gitWorker()
	return s, nil
}

// Close flushes pending async git commits and stops the background worker cleanly.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.gitClosed = true
		close(s.gitCh)
		s.mu.Unlock()
		s.gitWG.Wait()
	})
	return nil
}

func (s *Store) DataDir() string {
	return s.root
}

func (s *Store) IsGitEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.gitEnabled
}

// GitStatus returns git sync status and last commit error/timestamp without blocking on git.
func (s *Store) GitStatus() (enabled bool, lastErr string, lastCommitAt time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(abs, []byte(val), 0o600)
}

func (s *Store) GetSecret(key string) (string, error) {
	abs, err := s.secretPath(key)
	if err != nil {
		return "", err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(abs); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) HasSecret(key string) bool {
	abs, err := s.secretPath(key)
	if err != nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	info, err := os.Stat(abs)
	return err == nil && info.Size() > 0
}

// ---- Atomic writes, batches & private files ----

func (s *Store) AtomicWrite(rel, content string, meta WriteMeta) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rev, norm, err := s.atomicWriteLocked(rel, content, meta)
	if err != nil {
		return model.Revision{}, err
	}
	if !IsSecretRel(norm) && s.gitEnabled {
		s.enqueueGitLocked(rev.Summary, []string{norm})
	}
	return rev, nil
}

// AtomicWriteBatch writes multiple files under one lock acquisition with a single
// manifest flush and a single coalesced git commit.
func (s *Store) AtomicWriteBatch(ops []WriteOp, meta WriteMeta) ([]model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	revs := make([]model.Revision, 0, len(ops))
	gitPaths := make([]string, 0, len(ops))
	manifestDirty := false
	for _, op := range ops {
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
		rev, norm, err := s.atomicWriteNoFlushLocked(op.Rel, op.Content, m, &manifestDirty)
		if err != nil {
			if manifestDirty {
				_ = s.flushManifestLocked()
			}
			return revs, err
		}
		revs = append(revs, rev)
		if !IsSecretRel(norm) {
			gitPaths = append(gitPaths, norm)
		}
	}
	if manifestDirty {
		if err := s.flushManifestLocked(); err != nil {
			return revs, err
		}
		s.invalidateDriftLocked()
	}
	if len(gitPaths) > 0 && s.gitEnabled {
		s.enqueueGitLocked(defaultStr(meta.Summary, fmt.Sprintf("batch update (%d files)", len(gitPaths))), gitPaths)
	}
	return revs, nil
}

// WritePrivate writes sensitive files (auth, tokens, sessions, runtime state) with 0600
// permissions without creating revision blobs, manifest entries, or git commits.
func (s *Store) WritePrivate(rel, content string) error {
	abs, err := s.SafePath(rel)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return writeFileAtomic(abs, []byte(content), 0o600)
}

func (s *Store) ReadPrivate(rel string) (string, error) {
	return s.ReadFile(rel)
}

func (s *Store) RemovePrivate(rel string) error {
	abs, err := s.SafePath(rel)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(abs); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) atomicWriteLocked(rel, content string, meta WriteMeta) (model.Revision, string, error) {
	dirty := false
	rev, norm, err := s.atomicWriteNoFlushLocked(rel, content, meta, &dirty)
	if err != nil {
		return model.Revision{}, "", err
	}
	if dirty {
		if err := s.flushManifestLocked(); err != nil {
			return model.Revision{}, "", err
		}
		s.invalidateDriftLocked()
	}
	return rev, norm, nil
}

func (s *Store) atomicWriteNoFlushLocked(rel, content string, meta WriteMeta, manifestDirty *bool) (model.Revision, string, error) {
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return model.Revision{}, "", ErrPathEscape
	}
	abs, err := s.SafePath(norm)
	if err != nil {
		return model.Revision{}, "", err
	}
	secret := IsSecretRel(norm)

	// Guard secret files BEFORE touching revision blobs or metadata.
	if secret {
		mode := meta.Mode
		if mode == 0 {
			mode = 0o600
		}
		if err := writeFileAtomic(abs, []byte(content), mode); err != nil {
			return model.Revision{}, "", err
		}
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
		_ = s.appendAuditLocked(model.AuditEvent{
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
		return rev, norm, nil
	}

	var prevSHA string
	if raw, readErr := os.ReadFile(abs); readErr == nil {
		prevContent := string(raw)
		prevSHA = diff.SHA256Hex(prevContent)
		if err := s.writeBlobLocked(prevSHA, prevContent); err != nil {
			return model.Revision{}, "", err
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return model.Revision{}, "", readErr
	}

	mode := meta.Mode
	if mode == 0 {
		mode = 0o640
	}
	if err := writeFileAtomic(abs, []byte(content), mode); err != nil {
		return model.Revision{}, "", err
	}

	newSHA := diff.SHA256Hex(content)
	if err := s.writeBlobLocked(newSHA, content); err != nil {
		return model.Revision{}, "", err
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
	if err := s.writeRevisionMetaLocked(rev); err != nil {
		return model.Revision{}, "", err
	}
	s.recordRevIndexLocked(rev)

	s.manifest[norm] = manifestEntry{
		Target:         rev.Target,
		Path:           norm,
		SHA256:         newSHA,
		LastRevisionID: rev.ID,
		Deleted:        false,
		UpdatedAt:      rev.CreatedAt,
	}
	*manifestDirty = true

	_ = s.appendAuditLocked(model.AuditEvent{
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
	return rev, norm, nil
}

// DeleteFile archives previous content (for non-secret files) into revisions before removing.
func (s *Store) DeleteFile(rel string, meta WriteMeta) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return model.Revision{}, ErrPathEscape
	}
	abs, err := s.SafePath(norm)
	if err != nil {
		return model.Revision{}, err
	}
	secret := IsSecretRel(norm)
	var prevSHA string
	if !secret {
		raw, rErr := os.ReadFile(abs)
		if rErr != nil {
			if errors.Is(rErr, os.ErrNotExist) {
				return model.Revision{}, ErrNotFound
			}
			return model.Revision{}, rErr
		}
		prevContent := string(raw)
		prevSHA = diff.SHA256Hex(prevContent)
		if err := s.writeBlobLocked(prevSHA, prevContent); err != nil {
			return model.Revision{}, err
		}
	} else {
		if _, statErr := os.Stat(abs); errors.Is(statErr, os.ErrNotExist) {
			return model.Revision{}, ErrNotFound
		}
	}
	if err := os.Remove(abs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.Revision{}, ErrNotFound
		}
		return model.Revision{}, err
	}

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
		if err := s.writeRevisionMetaLocked(rev); err != nil {
			return model.Revision{}, err
		}
		s.recordRevIndexLocked(rev)
		s.manifest[norm] = manifestEntry{
			Target:         rev.Target,
			Path:           norm,
			SHA256:         "",
			LastRevisionID: rev.ID,
			Deleted:        true,
			UpdatedAt:      rev.CreatedAt,
		}
		_ = s.flushManifestLocked()
		s.invalidateDriftLocked()
		if s.gitEnabled {
			s.enqueueGitLocked(rev.Summary, []string{norm})
		}
	}
	_ = s.appendAuditLocked(model.AuditEvent{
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
	abs, err := s.SafePath(rel)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNotFound
		}
		return "", err
	}
	return string(data), nil
}

// ListFiles lists directory contents while hiding internal credential/control directories.
func (s *Store) ListFiles(relDir string) ([]FileEntry, error) {
	normDir, err := CanonicalRel(relDir)
	if err != nil {
		return nil, err
	}
	abs, err := s.SafePath(normDir)
	if err != nil {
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getRevisionLocked(id)
}

func (s *Store) getRevisionLocked(id string) (model.Revision, error) {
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
		if content, bErr := s.readBlobLocked(rev.SHA256); bErr == nil {
			rev.Content = content
		}
	}
	return rev, nil
}

func (s *Store) ListRevisions(target string, limit int) ([]model.Revision, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := make([]model.Revision, 0, min(limit, len(s.revIndex)))
	for _, rev := range s.revIndex {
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	rev, err := s.getRevisionLocked(id)
	if err != nil {
		return "", err
	}
	var before, after string
	if rev.PrevSHA256 != "" {
		before, _ = s.readBlobLocked(rev.PrevSHA256)
	}
	if rev.SHA256 != "" {
		after, _ = s.readBlobLocked(rev.SHA256)
	}
	return diff.Unified(rev.Path, before, after, 3), nil
}

// RollbackRevision restores content saved by revision id (or for a delete revision,
// restores the pre-delete blob). Creates a new forward revision so rollback is reversible.
func (s *Store) RollbackRevision(id, author, source string) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rev, err := s.getRevisionLocked(id)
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
	content, err := s.readBlobLocked(hashToRestore)
	if err != nil {
		return model.Revision{}, fmt.Errorf("read snapshot blob: %w", err)
	}
	newRev, norm, err := s.atomicWriteLocked(rev.Path, content, WriteMeta{
		Target:  rev.Target,
		Summary: fmt.Sprintf("rollback %s to %s", rev.Path, rev.ID),
		Author:  defaultStr(author, "system"),
		Source:  defaultStr(source, "api"),
	})
	if err != nil {
		return model.Revision{}, err
	}
	if !IsSecretRel(norm) && s.gitEnabled {
		s.enqueueGitLocked(newRev.Summary, []string{norm})
	}
	return newRev, nil
}

// PruneRevisions retains the newest keepPerTarget revisions per target (plus any revision
// currently pinned by the manifest), deletes older metadata, and garbage-collects orphan blobs.
func (s *Store) PruneRevisions(keepPerTarget int) (int, error) {
	if keepPerTarget < 1 {
		keepPerTarget = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	metaDir := filepath.Join(s.root, "revisions", "meta")
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}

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
	s.revIndex = kept
	return deleted, nil
}

// ---- Drift Detection & Adoption ----

func (s *Store) DetectDrift() ([]model.DriftItem, error) {
	s.mu.RLock()
	if s.driftCached && time.Since(s.driftAt) < 5*time.Second {
		out := make([]model.DriftItem, len(s.driftItems))
		copy(out, s.driftItems)
		s.mu.RUnlock()
		return out, nil
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.driftCached && time.Since(s.driftAt) < 5*time.Second {
		out := make([]model.DriftItem, len(s.driftItems))
		copy(out, s.driftItems)
		return out, nil
	}
	return s.detectDriftLocked()
}

func (s *Store) DetectDriftFresh() ([]model.DriftItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.detectDriftLocked()
}

func (s *Store) invalidateDriftLocked() {
	s.driftCached = false
	s.driftItems = nil
}

func (s *Store) detectDriftLocked() ([]model.DriftItem, error) {
	now := time.Now().UTC()
	var items []model.DriftItem
	for rel, entry := range s.manifest {
		if entry.Deleted || entry.SHA256 == "" || IsSecretRel(rel) {
			continue
		}
		abs, pErr := s.SafePath(rel)
		if pErr != nil {
			continue
		}
		raw, rErr := os.ReadFile(abs)
		var actualContent, actualHash string
		if errors.Is(rErr, os.ErrNotExist) {
			actualHash = "DELETED"
		} else if rErr != nil {
			continue
		} else {
			actualContent = string(raw)
			actualHash = diff.SHA256Hex(actualContent)
		}
		if actualHash == entry.SHA256 {
			continue
		}
		expectedContent, _ := s.readBlobLocked(entry.SHA256)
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
	s.driftCached = true
	s.driftAt = now
	s.driftItems = items
	out := make([]model.DriftItem, len(items))
	copy(out, items)
	return out, nil
}

// AdoptDrift accepts an out-of-band SSH edit (or external deletion) as the canonical revision.
func (s *Store) AdoptDrift(rel, author, source string) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return model.Revision{}, ErrPathEscape
	}
	if IsSecretRel(norm) {
		return model.Revision{}, ErrProtected
	}
	abs, err := s.SafePath(norm)
	if err != nil {
		return model.Revision{}, err
	}
	entry := s.manifest[norm]
	target := defaultStr(entry.Target, norm)
	prevSHA := entry.SHA256

	raw, err := os.ReadFile(abs)
	if errors.Is(err, os.ErrNotExist) {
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
		if err := s.writeRevisionMetaLocked(rev); err != nil {
			return model.Revision{}, err
		}
		s.recordRevIndexLocked(rev)
		s.manifest[norm] = manifestEntry{
			Target:         target,
			Path:           norm,
			SHA256:         "",
			LastRevisionID: rev.ID,
			Deleted:        true,
			UpdatedAt:      rev.CreatedAt,
		}
		_ = s.flushManifestLocked()
		s.invalidateDriftLocked()
		if s.gitEnabled {
			s.enqueueGitLocked(rev.Summary, []string{norm})
		}
		return rev, nil
	}
	if err != nil {
		return model.Revision{}, err
	}

	content := string(raw)
	newSHA := diff.SHA256Hex(content)
	if err := s.writeBlobLocked(newSHA, content); err != nil {
		return model.Revision{}, err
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
	if err := s.writeRevisionMetaLocked(rev); err != nil {
		return model.Revision{}, err
	}
	s.recordRevIndexLocked(rev)
	s.manifest[norm] = manifestEntry{
		Target:         target,
		Path:           norm,
		SHA256:         newSHA,
		LastRevisionID: rev.ID,
		Deleted:        false,
		UpdatedAt:      rev.CreatedAt,
	}
	if err := s.flushManifestLocked(); err != nil {
		return model.Revision{}, err
	}
	s.invalidateDriftLocked()
	if s.gitEnabled {
		s.enqueueGitLocked(rev.Summary, []string{norm})
	}
	_ = s.appendAuditLocked(model.AuditEvent{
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
	s.mu.Lock()
	defer s.mu.Unlock()
	norm, err := CanonicalRel(rel)
	if err != nil || norm == "" {
		return ErrPathEscape
	}
	if IsSecretRel(norm) {
		return nil
	}
	abs, err := s.SafePath(norm)
	if err != nil {
		return err
	}
	entry := s.manifest[norm]
	raw, err := os.ReadFile(abs)
	if errors.Is(err, os.ErrNotExist) {
		entry.Target = defaultStr(entry.Target, norm)
		entry.Path = norm
		entry.SHA256 = ""
		entry.Deleted = true
		entry.UpdatedAt = time.Now().UTC()
		s.manifest[norm] = entry
		s.invalidateDriftLocked()
		return s.flushManifestLocked()
	}
	if err != nil {
		return err
	}
	sum := diff.SHA256Hex(string(raw))
	if err := s.writeBlobLocked(sum, string(raw)); err != nil {
		return err
	}
	s.manifest[norm] = manifestEntry{
		Target:         defaultStr(entry.Target, norm),
		Path:           norm,
		SHA256:         sum,
		LastRevisionID: entry.LastRevisionID,
		Deleted:        false,
		UpdatedAt:      time.Now().UTC(),
	}
	s.invalidateDriftLocked()
	return s.flushManifestLocked()
}

// ---- Audit Log (Append-Only JSONL + Tail-Seek Paging + Rotation) ----

func (s *Store) AppendAudit(ev model.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendAuditLocked(ev)
}

func (s *Store) appendAuditLocked(ev model.AuditEvent) error {
	if ev.ID == "" {
		ev.ID = newID("aud")
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.Status == "" {
		ev.Status = "ok"
	}
	prevHash, err := s.auditLastHashLocked()
	if err != nil {
		return err
	}
	hash, err := computeAuditEventHash(prevHash, ev)
	if err != nil {
		return err
	}
	rec := chainedAuditEvent{
		AuditEvent: ev,
		PrevHash:   prevHash,
		Hash:       hash,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	abs := filepath.Join(s.root, auditRelPath)
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	s.auditLastHash = hash
	s.auditHashReady = true
	return nil
}

func (s *Store) ListAudit(limit int, actionFilter string) ([]model.AuditEvent, error) {
	items, _, err := s.ListAuditPaged(limit, 0, actionFilter)
	return items, err
}

// ListAuditPaged returns newest-first audit events with pagination.
// Uses a backward tail-seek fast path when offset == 0 and actionFilter == "".
func (s *Store) ListAuditPaged(limit, offset int, actionFilter string) ([]model.AuditEvent, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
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

	if offset == 0 && actionFilter == "" {
		events := readTailJSONL(f, limit)
		return events, len(events), nil
	}

	filter := strings.ToLower(strings.TrimSpace(actionFilter))
	var matched []model.AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev model.AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		if filter != "" &&
			!strings.Contains(strings.ToLower(ev.Action), filter) &&
			!strings.Contains(strings.ToLower(ev.Target), filter) &&
			!strings.Contains(strings.ToLower(ev.Actor), filter) {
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

// RotateAudit gzips audit/events.jsonl when its size exceeds maxBytes, keeping at most 10 archives.
func (s *Store) RotateAudit(maxBytes int64) (bool, error) {
	if maxBytes <= 0 {
		maxBytes = 10 << 20 // 10 MiB
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	abs := filepath.Join(s.root, auditRelPath)
	info, err := os.Stat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Size() < maxBytes {
		return false, nil
	}

	archName := fmt.Sprintf("events-%s.jsonl.gz", time.Now().UTC().Format("20060102-150405"))
	archPath := filepath.Join(s.root, "audit", archName)
	in, err := os.Open(abs)
	if err != nil {
		return false, err
	}
	out, err := os.OpenFile(archPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		_ = in.Close()
		return false, err
	}
	gw := gzip.NewWriter(out)
	_, copyErr := io.Copy(gw, in)
	_ = in.Close()
	closeGW := gw.Close()
	closeOut := out.Close()
	if copyErr != nil || closeGW != nil || closeOut != nil {
		_ = os.Remove(archPath)
		return false, errors.Join(copyErr, closeGW, closeOut)
	}
	// Truncate active file after verified archive write.
	if err := os.Truncate(abs, 0); err != nil {
		return false, err
	}
	s.auditLastHash = ""
	s.auditHashReady = true

	// Prune old rotated archives.
	entries, _ := os.ReadDir(filepath.Join(s.root, "audit"))
	var archives []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "events-") && strings.HasSuffix(e.Name(), ".jsonl.gz") {
			archives = append(archives, e.Name())
		}
	}
	sort.Strings(archives)
	for len(archives) > defaultAuditKeep {
		_ = os.Remove(filepath.Join(s.root, "audit", archives[0]))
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
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadSettingsLocked()
}

func (s *Store) loadSettingsLocked() (model.Settings, error) {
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

	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return settings, model.Revision{}, err
	}
	// Update gitEnabled BEFORE enqueueing so turning GitSync off doesn't trigger one trailing commit.
	if settings.GitSync && !s.gitEnabled {
		s.initGitLocked()
	} else if !settings.GitSync {
		s.gitEnabled = false
	}
	rev, norm, err := s.atomicWriteLocked(settingsRelPath, string(raw)+"\n", WriteMeta{
		Target:  "settings",
		Summary: "update instance settings",
		Author:  author,
		Source:  source,
	})
	if err != nil {
		return settings, model.Revision{}, err
	}
	if s.gitEnabled && !IsSecretRel(norm) {
		s.enqueueGitLocked(rev.Summary, []string{norm})
	}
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

func (s *Store) writeBlobLocked(sha, content string) error {
	if len(sha) != 64 {
		return fmt.Errorf("invalid sha256 %q", sha)
	}
	abs := filepath.Join(s.root, "revisions", "blobs", sha)
	if _, err := os.Stat(abs); err == nil {
		return nil
	}
	return writeFileAtomic(abs, []byte(content), 0o600)
}

func (s *Store) readBlobLocked(sha string) (string, error) {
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

func (s *Store) writeRevisionMetaLocked(rev model.Revision) error {
	raw, err := json.MarshalIndent(rev, "", "  ")
	if err != nil {
		return err
	}
	abs := filepath.Join(s.root, "revisions", "meta", rev.ID+".json")
	return writeFileAtomic(abs, append(raw, '\n'), 0o600)
}

func (s *Store) recordRevIndexLocked(rev model.Revision) {
	s.revIndex = append([]model.Revision{rev}, s.revIndex...)
	if len(s.revIndex) > maxRevIndexSize {
		s.revIndex = s.revIndex[:maxRevIndexSize]
	}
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

func (s *Store) initGitLocked() {
	if _, err := exec.LookPath("git"); err != nil {
		s.gitEnabled = false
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
			s.gitEnabled = false
			s.gitLastErr = err.Error()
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
	s.gitEnabled = true
}

func (s *Store) enqueueGitLocked(summary string, paths []string) {
	if s.gitClosed || !s.gitEnabled || len(paths) == 0 {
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
		// Coalesce any additional jobs already buffered.
	drain:
		for {
			select {
			case next, ok := <-s.gitCh:
				if !ok {
					break drain
				}
				summary = next.summary
				for _, p := range next.paths {
					if !seen[p] {
						seen[p] = true
						paths = append(paths, p)
					}
				}
			default:
				break drain
			}
		}
		s.runGitCommit(summary, paths)
	}
}

func (s *Store) runGitCommit(summary string, paths []string) {
	s.gitMu.Lock()
	defer s.gitMu.Unlock()

	s.mu.RLock()
	enabled := s.gitEnabled
	s.mu.RUnlock()
	if !enabled || len(paths) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	addArgs := append([]string{"-C", s.root, "add", "-A", "--"}, paths...)
	addCmd := exec.CommandContext(ctx, "git", addArgs...)
	addCmd.Env = s.gitEnv()
	if out, err := addCmd.CombinedOutput(); err != nil {
		s.mu.Lock()
		s.gitLastErr = strings.TrimSpace(string(out))
		if s.gitLastErr == "" {
			s.gitLastErr = err.Error()
		}
		s.mu.Unlock()
		return
	}
	commitCmd := exec.CommandContext(ctx, "git", "-C", s.root, "commit", "--no-verify", "-q", "-m", summary)
	commitCmd.Env = s.gitEnv()
	out, err := commitCmd.CombinedOutput()
	s.mu.Lock()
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
	s.mu.Unlock()
}

func writeFileAtomic(dest string, data []byte, mode fs.FileMode) error {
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
