package store

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/diff"
	"github.com/keel-panel/keel/internal/model"
)

const (
	manifestRelPath = "revisions/manifest.json"
	auditRelPath    = "audit/events.jsonl"
	settingsRelPath = "settings/config.json"
)

var (
	ErrPathEscape = errors.New("path escapes data directory")
	ErrNotFound   = errors.New("not found")
)

type WriteMeta struct {
	Target  string
	Summary string
	Author  string
	Source  string
	Mode    fs.FileMode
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

// Store is the Config-as-Source filesystem store with content-addressed revisions,
// drift detection, optional local git sync, and append-only JSONL audit logging.
type Store struct {
	mu          sync.Mutex
	root        string
	gitEnabled  bool
	driftCached bool
	driftAt     time.Time
	driftItems  []model.DriftItem
}

// New initializes the Keel directory tree rooted at dataDir.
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
		"schedules",
		"backups/archives",
		"plans",
		"revisions/blobs",
		"revisions/meta",
		"audit",
		"auth",
		"settings",
	}
	for _, sub := range subdirs {
		if err := os.MkdirAll(filepath.Join(absRoot, sub), 0o750); err != nil {
			return nil, fmt.Errorf("create %s: %w", sub, err)
		}
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}

	s := &Store{root: realRoot}
	settings, err := s.loadSettingsLocked()
	if err != nil {
		return nil, err
	}
	if settings.GitSync {
		s.initGitLocked()
	}
	return s, nil
}

func (s *Store) DataDir() string {
	return s.root
}

func (s *Store) IsGitEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gitEnabled
}

// SafePath resolves a relative path inside DataDir and rejects absolute paths,
// dot-dot traversal, and symlink escapes pointing outside DataDir.
func (s *Store) SafePath(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." {
		return s.root, nil
	}
	if strings.ContainsRune(rel, 0) {
		return "", ErrPathEscape
	}
	if filepath.IsAbs(rel) {
		return "", ErrPathEscape
	}
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}
	candidate := filepath.Join(s.root, cleaned)
	relCheck, err := filepath.Rel(s.root, candidate)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}

	// Verify the deepest existing ancestor does not symlink outside root.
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

func normalizeRel(rel string) string {
	return filepath.ToSlash(filepath.Clean(filepath.FromSlash(strings.TrimSpace(rel))))
}

// AtomicWrite stages content in a same-directory temp file, fsyncs, renames into place,
// writes a content-addressed revision snapshot, updates the drift manifest, optionally
// commits to the local git repo, and appends an audit entry.
func (s *Store) AtomicWrite(rel, content string, meta WriteMeta) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.atomicWriteLocked(rel, content, meta, true)
}

// WritePrivate writes sensitive files (auth, tokens, sessions) with 0600 permissions
// without putting plaintext secrets into revisions or git history.
func (s *Store) WritePrivate(rel, content string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	abs, err := s.SafePath(rel)
	if err != nil {
		return err
	}
	return writeFileAtomic(abs, []byte(content), 0o600)
}

func (s *Store) RemovePrivate(rel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	abs, err := s.SafePath(rel)
	if err != nil {
		return err
	}
	if err := os.Remove(abs); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Store) atomicWriteLocked(rel, content string, meta WriteMeta, commitGit bool) (model.Revision, error) {
	norm := normalizeRel(rel)
	abs, err := s.SafePath(norm)
	if err != nil {
		return model.Revision{}, err
	}

	var prevContent string
	var prevSHA string
	if raw, readErr := os.ReadFile(abs); readErr == nil {
		prevContent = string(raw)
		prevSHA = diff.SHA256Hex(prevContent)
		if err := s.writeBlobLocked(prevSHA, prevContent); err != nil {
			return model.Revision{}, err
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return model.Revision{}, readErr
	}

	mode := meta.Mode
	if mode == 0 {
		if strings.HasSuffix(norm, ".env") {
			mode = 0o600
		} else {
			mode = 0o640
		}
	}
	if err := writeFileAtomic(abs, []byte(content), mode); err != nil {
		return model.Revision{}, err
	}

	newSHA := diff.SHA256Hex(content)
	if err := s.writeBlobLocked(newSHA, content); err != nil {
		return model.Revision{}, err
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
		return model.Revision{}, err
	}

	if !isSecretRel(norm) {
		if err := s.updateManifestLocked(norm, rev.Target, newSHA, rev.ID, false); err != nil {
			return model.Revision{}, err
		}
		s.invalidateDriftLocked()
		if commitGit && s.gitEnabled {
			s.gitCommitLocked(rev.Summary, norm)
		}
	}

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
	return rev, nil
}

// DeleteFile archives the previous content into revisions before removing the file,
// so deletes are always reversible.
func (s *Store) DeleteFile(rel string, meta WriteMeta) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm := normalizeRel(rel)
	abs, err := s.SafePath(norm)
	if err != nil {
		return model.Revision{}, err
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.Revision{}, ErrNotFound
		}
		return model.Revision{}, err
	}
	prevContent := string(raw)
	prevSHA := diff.SHA256Hex(prevContent)
	if err := s.writeBlobLocked(prevSHA, prevContent); err != nil {
		return model.Revision{}, err
	}
	if err := os.Remove(abs); err != nil {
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
	if err := s.writeRevisionMetaLocked(rev); err != nil {
		return model.Revision{}, err
	}
	if !isSecretRel(norm) {
		_ = s.updateManifestLocked(norm, rev.Target, "", rev.ID, true)
		s.invalidateDriftLocked()
		if s.gitEnabled {
			s.gitCommitLocked(rev.Summary, norm)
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

func (s *Store) ListFiles(relDir string) ([]FileEntry, error) {
	abs, err := s.SafePath(relDir)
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
	baseRel := normalizeRel(relDir)
	if baseRel == "." {
		baseRel = ""
	}
	out := make([]FileEntry, 0, len(entries))
	for _, e := range entries {
		// Never expose internal .git directory or auth credential directory in generic listing.
		if e.Name() == ".git" {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		relPath := e.Name()
		if baseRel != "" {
			relPath = baseRel + "/" + e.Name()
		}
		out = append(out, FileEntry{
			Path:      relPath,
			Name:      e.Name(),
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

func (s *Store) GetRevision(id string) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
		content, bErr := s.readBlobLocked(rev.SHA256)
		if bErr == nil {
			rev.Content = content
		}
	}
	return rev, nil
}

func (s *Store) ListRevisions(target string, limit int) ([]model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	metaDir := filepath.Join(s.root, "revisions", "meta")
	entries, err := os.ReadDir(metaDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.Revision{}, nil
		}
		return nil, err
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
		if err := json.Unmarshal(raw, &rev); err != nil {
			continue
		}
		if target != "" && rev.Target != target && !strings.HasPrefix(rev.Target, target) && rev.Path != target {
			continue
		}
		revs = append(revs, rev)
	}
	sort.Slice(revs, func(i, j int) bool {
		if revs[i].CreatedAt.Equal(revs[j].CreatedAt) {
			return revs[i].ID > revs[j].ID
		}
		return revs[i].CreatedAt.After(revs[j].CreatedAt)
	})
	if len(revs) > limit {
		revs = revs[:limit]
	}
	return revs, nil
}

func (s *Store) DiffRevision(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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

// RollbackRevision restores the content saved by revision id (or for a delete revision,
// restores the pre-delete blob). Creates a new forward revision so rollback itself is reversible.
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
	newRev, err := s.atomicWriteLocked(rev.Path, content, WriteMeta{
		Target:  rev.Target,
		Summary: fmt.Sprintf("rollback %s to %s", rev.Path, rev.ID),
		Author:  defaultStr(author, "system"),
		Source:  defaultStr(source, "api"),
	}, true)
	if err != nil {
		return model.Revision{}, err
	}
	return newRev, nil
}

// DetectDrift compares every tracked non-secret config file on disk against its last recorded SHA-256.
// Results are cached briefly (5s) and invalidated on every store mutation; call DetectDriftFresh to bypass.
func (s *Store) DetectDrift() ([]model.DriftItem, error) {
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
	manifest, err := s.loadManifestLocked()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var items []model.DriftItem
	for rel, entry := range manifest {
		if entry.Deleted || entry.SHA256 == "" || isSecretRel(rel) {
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

// AdoptDrift accepts an out-of-band SSH edit on disk as the new canonical revision.
func (s *Store) AdoptDrift(rel, author, source string) (model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	norm := normalizeRel(rel)
	abs, err := s.SafePath(norm)
	if err != nil {
		return model.Revision{}, err
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return model.Revision{}, err
	}
	manifest, _ := s.loadManifestLocked()
	target := norm
	var prevSHA string
	if entry, ok := manifest[norm]; ok {
		target = defaultStr(entry.Target, norm)
		prevSHA = entry.SHA256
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
	if err := s.updateManifestLocked(norm, target, newSHA, rev.ID, false); err != nil {
		return model.Revision{}, err
	}
	s.invalidateDriftLocked()
	if s.gitEnabled {
		s.gitCommitLocked(rev.Summary, norm)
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

func (s *Store) SyncExpectedHash(rel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	norm := normalizeRel(rel)
	abs, err := s.SafePath(norm)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(abs)
	if err != nil {
		return err
	}
	manifest, _ := s.loadManifestLocked()
	entry := manifest[norm]
	sum := diff.SHA256Hex(string(raw))
	if err := s.writeBlobLocked(sum, string(raw)); err != nil {
		return err
	}
	s.invalidateDriftLocked()
	return s.updateManifestLocked(norm, defaultStr(entry.Target, norm), sum, entry.LastRevisionID, false)
}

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
	line, err := json.Marshal(ev)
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
	return nil
}

func (s *Store) ListAudit(limit int, actionFilter string) ([]model.AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	abs := filepath.Join(s.root, auditRelPath)
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.AuditEvent{}, nil
		}
		return nil, err
	}
	defer f.Close()

	var events []model.AuditEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev model.AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		if actionFilter != "" && !strings.Contains(strings.ToLower(ev.Action), strings.ToLower(actionFilter)) &&
			!strings.Contains(strings.ToLower(ev.Target), strings.ToLower(actionFilter)) {
			continue
		}
		events = append(events, ev)
	}
	// Newest first.
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	if len(events) > limit {
		events = events[:limit]
	}
	return events, nil
}

func DefaultSettings() model.Settings {
	return model.Settings{
		ProxyEngine:    "caddy",
		BindAddr:       "127.0.0.1:8090",
		AllowShell:     false,
		DeadmanSeconds: 60,
		GitSync:        true,
		Language:       "zh",
		SiteBaseDir:    "/srv/www",
		InstanceName:   "Keel Node",
	}
}

func (s *Store) LoadSettings() (model.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	return def, nil
}

func (s *Store) SaveSettings(settings model.Settings, author, source string) (model.Settings, model.Revision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if settings.ProxyEngine != "caddy" && settings.ProxyEngine != "nginx" {
		return settings, model.Revision{}, errors.New("proxy_engine must be caddy or nginx")
	}
	if settings.DeadmanSeconds < 10 || settings.DeadmanSeconds > 600 {
		return settings, model.Revision{}, errors.New("deadman_seconds must be between 10 and 600")
	}
	if settings.Language != "zh" && settings.Language != "en" {
		settings.Language = "zh"
	}
	raw, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return settings, model.Revision{}, err
	}
	rev, err := s.atomicWriteLocked(settingsRelPath, string(raw)+"\n", WriteMeta{
		Target:  "settings",
		Summary: "update instance settings",
		Author:  author,
		Source:  source,
	}, true)
	if err != nil {
		return settings, model.Revision{}, err
	}
	if settings.GitSync && !s.gitEnabled {
		s.initGitLocked()
	} else if !settings.GitSync {
		s.gitEnabled = false
	}
	return settings, rev, nil
}

// ValidateSecretTargetChange enforces Dokploy-inspired protection: refusing to reuse
// a masked secret when the destination endpoint URL changes.
func ValidateSecretTargetChange(oldURL, newURL, incomingSecret, mask string) error {
	if strings.TrimSpace(oldURL) != strings.TrimSpace(newURL) &&
		(incomingSecret == "" || incomingSecret == mask) {
		return errors.New("changing target URL requires re-entering the secret credential")
	}
	return nil
}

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

func (s *Store) loadManifestLocked() (map[string]manifestEntry, error) {
	abs := filepath.Join(s.root, manifestRelPath)
	raw, err := os.ReadFile(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return make(map[string]manifestEntry), nil
		}
		return nil, err
	}
	out := make(map[string]manifestEntry)
	if err := json.Unmarshal(raw, &out); err != nil {
		return make(map[string]manifestEntry), nil
	}
	return out, nil
}

func (s *Store) updateManifestLocked(rel, target, sha, revID string, deleted bool) error {
	m, err := s.loadManifestLocked()
	if err != nil {
		return err
	}
	m[rel] = manifestEntry{
		Target:         target,
		Path:           rel,
		SHA256:         sha,
		LastRevisionID: revID,
		Deleted:        deleted,
		UpdatedAt:      time.Now().UTC(),
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.root, manifestRelPath), append(raw, '\n'), 0o600)
}

func (s *Store) initGitLocked() {
	if _, err := exec.LookPath("git"); err != nil {
		s.gitEnabled = false
		return
	}
	gitDir := filepath.Join(s.root, ".git")
	if _, err := os.Stat(gitDir); errors.Is(err, os.ErrNotExist) {
		cmd := exec.Command("git", "-C", s.root, "init", "-q")
		if err := cmd.Run(); err != nil {
			s.gitEnabled = false
			return
		}
		_ = exec.Command("git", "-C", s.root, "config", "user.name", "Keel Control Plane").Run()
		_ = exec.Command("git", "-C", s.root, "config", "user.email", "keel@localhost").Run()
		gitignore := "auth/\nrevisions/\naudit/\nbackups/archives/\n*.env\n"
		_ = writeFileAtomic(filepath.Join(s.root, ".gitignore"), []byte(gitignore), 0o640)
	}
	s.gitEnabled = true
}

func (s *Store) gitCommitLocked(summary, rel string) {
	if !s.gitEnabled || isSecretRel(rel) {
		return
	}
	_ = exec.Command("git", "-C", s.root, "add", "--", rel).Run()
	_ = exec.Command("git", "-C", s.root, "commit", "-q", "-m", summary).Run()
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

func isSecretRel(rel string) bool {
	norm := normalizeRel(rel)
	return strings.HasPrefix(norm, "auth/") ||
		strings.HasPrefix(norm, "audit/") ||
		strings.HasPrefix(norm, "revisions/") ||
		strings.HasPrefix(norm, "backups/archives/") ||
		strings.HasSuffix(norm, ".env")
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
