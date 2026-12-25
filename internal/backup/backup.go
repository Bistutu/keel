package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/bits"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/store"
)

// Supported scheduled task types (BT & 1Panel parity).
// TaskTypeBackupSite and TaskTypeCleanLogs remain accepted as backwards-compatible aliases.
const (
	TaskTypeShell            = "shell"
	TaskTypeBackupSiteConfig = "backup_site_config"
	TaskTypeBackupSite       = "backup_site"
	TaskTypeBackupDB         = "backup_db"
	TaskTypeURLCurl          = "url_curl"
	TaskTypeCleanKeelLogs    = "clean_keel_logs"
	TaskTypeCleanLogs        = "clean_logs"
	TaskTypeRenewSSL         = "renew_ssl"
)

const (
	policiesRelPath  = "backups/policies.json"
	archivesIndexRel = "backups/archives.json"
	schedulesRelPath = "schedules/tasks.json"
	schedStateRel    = "schedules/state.json"

	// KEELENC1 = legacy v1.0.0 whole-buffer AES-256-GCM (read-only compatibility).
	// KEELENC2 = streaming chunked AES-256-GCM (64 KiB chunks + zero-len EOF marker).
	encMagicV1      = "KEELENC1"
	encMagicV2      = "KEELENC2"
	encIterations   = 120_000
	encChunkSize    = 64 * 1024
	encNoncePrefix  = 8
	encSaltSize     = 16
	encMaxChunkSize = 16 * 1024 * 1024

	maxRestoreFileBytes        = 64 << 20  // 64 MiB per file
	maxRestoreTotalBytes       = 512 << 20 // 512 MiB total uncompressed
	maxRestoreEntries          = 10_000
	maxRunLogBytes             = 512 * 1024
	maxShellOutputBytes        = 1 << 20 // 1 MiB cap for TaskTypeShell stdout/stderr
	maxConcurrentScheduledJobs = 4
	defaultPassSecretKey       = "backup_passphrase"
)

var (
	currentEncIterations atomic.Int64
	shellBins            = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "fish": true, "csh": true, "tcsh": true, "cmd": true, "cmd.exe": true, "powershell": true, "pwsh": true}
	scriptEvalBin        = regexp.MustCompile(`^(python[0-9.]*|perl|ruby|node|nodejs|php|lua|deno|bun)$`)
	evalFlags            = map[string]bool{"-c": true, "-e": true, "-r": true, "--eval": true, "--exec": true}
)

func init() {
	currentEncIterations.Store(encIterations)
}

func encIterCount() int {
	if n := int(currentEncIterations.Load()); n > 0 {
		return n
	}
	return encIterations
}

// SetEncIterationsForTest overrides the PBKDF2 iteration count used for backup
// archive encryption/decryption in tests and returns a restore function.
// Production code never calls this and retains the 120,000 iteration default.
func SetEncIterationsForTest(n int) (restore func()) {
	if n <= 0 {
		n = encIterations
	}
	prev := currentEncIterations.Swap(int64(n))
	return func() {
		currentEncIterations.Store(prev)
	}
}

type scheduleRuntimeState struct {
	LastRunAt      *time.Time `json:"last_run_at,omitempty"`
	LastStatus     string     `json:"last_status,omitempty"`
	LastDurationMs int64      `json:"last_duration_ms,omitempty"`
	LastOutput     string     `json:"last_output,omitempty"`
	RunCount       int        `json:"run_count,omitempty"`
}

// EventCallback receives backup/schedule failure notifications (e.g., for alerts.Engine).
type EventCallback func(kind, target, detail string)

// TaskHooks injects optional domain callbacks for structured cron task types
// without introducing circular package imports.
type TaskHooks struct {
	HTTPClient    *http.Client
	SiteBackupper func(ctx context.Context, siteName string) (string, error)
	DBDumper      func(ctx context.Context, connID, dbName string) (string, error)
	LogCleaner    func(ctx context.Context, maxAgeDays int) (string, error)
	SSLRenewer    func(ctx context.Context, withinDays int) (string, error)
}

// Manager handles streaming encrypted backups, two-pass safe restores, and
// drift-free declarative cron scheduling.
type Manager struct {
	store          *store.Store
	mu             sync.Mutex
	allowShellFlag bool
	onEvent        EventCallback
	hooks          TaskHooks
	stopCh         chan struct{}
	stopCtx        context.Context
	stopCancel     context.CancelFunc
	closed         bool
	jobSem         chan struct{}
	inFlight       map[string]bool
	once           sync.Once
	wg             sync.WaitGroup
}

func New(st *store.Store) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		store:      st,
		stopCh:     make(chan struct{}),
		stopCtx:    ctx,
		stopCancel: cancel,
		jobSem:     make(chan struct{}, maxConcurrentScheduledJobs),
		inFlight:   make(map[string]bool),
	}
}

// SetTaskHooks configures optional callbacks for backup_site, backup_db,
// url_curl (HTTPClient), clean_logs, and renew_ssl scheduled task types.
func (m *Manager) SetTaskHooks(h TaskHooks) {
	m.mu.Lock()
	m.hooks = h
	m.mu.Unlock()
}

func (m *Manager) getTaskHooks() TaskHooks {
	m.mu.Lock()
	h := m.hooks
	m.mu.Unlock()
	return h
}

// SetAllowShell sets whether the server startup flag permits shell cron tasks.
// Both this flag AND settings.AllowShell must be true to execute shell/eval cron commands.
func (m *Manager) SetAllowShell(allow bool) {
	m.mu.Lock()
	m.allowShellFlag = allow
	m.mu.Unlock()
}

// SetEventCallback registers a hook invoked on backup_failed or schedule errors.
func (m *Manager) SetEventCallback(fn EventCallback) {
	m.mu.Lock()
	m.onEvent = fn
	m.mu.Unlock()
}

func (m *Manager) emitEvent(kind, target, detail string) {
	m.mu.Lock()
	fn := m.onEvent
	m.mu.Unlock()
	if fn != nil {
		fn(kind, target, detail)
	}
}

// StartScheduler runs due backup policies (with retention pruning) and cron tasks every minute.
func (m *Manager) StartScheduler() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		lastMinute := ""
		for {
			select {
			case <-m.stopCh:
				return
			case now := <-ticker.C:
				key := now.UTC().Format("2006-01-02T15:04")
				if key == lastMinute {
					continue
				}
				lastMinute = key
				m.runDueJobs(now.UTC())
			}
		}
	}()
}

// Close stops the background scheduler and waits for all in-flight jobs to exit cleanly.
func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.once.Do(func() {
		if m.stopCancel != nil {
			m.stopCancel()
		}
		close(m.stopCh)
	})
	m.wg.Wait()
}

func (m *Manager) dispatchAsync(jobKey string, fn func(ctx context.Context)) bool {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return false
	}
	if m.inFlight == nil {
		m.inFlight = make(map[string]bool)
	}
	if m.inFlight[jobKey] {
		m.mu.Unlock()
		return false
	}
	if m.jobSem == nil {
		m.jobSem = make(chan struct{}, maxConcurrentScheduledJobs)
	}
	sem := m.jobSem
	parentCtx := m.stopCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	m.inFlight[jobKey] = true
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.inFlight, jobKey)
			m.mu.Unlock()
			m.wg.Done()
		}()
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		case <-m.stopCh:
			return
		}
		fn(parentCtx)
	}()
	return true
}

func (m *Manager) runDueJobs(now time.Time) {
	policies, _ := m.ListPolicies()
	for _, p := range policies {
		if !p.Enabled || p.ScheduleCron == "" {
			continue
		}
		if CronMatches(p.ScheduleCron, now) {
			pol := p
			m.dispatchAsync("policy:"+pol.ID, func(context.Context) {
				pass := ""
				if pol.Encrypt {
					pass = m.resolveScheduledPassphrase()
				}
				if _, err := m.RunBackup(pass, pol.ID, "scheduler", "system"); err == nil && pol.RetentionCount > 0 {
					m.pruneArchives(pol.ID, pol.RetentionCount)
				}
			})
		}
	}
	// Load declarative schedules directly without computing NextRun on every tick.
	tasks, _ := m.loadDeclarativeSchedules()
	for _, t := range tasks {
		if !t.Enabled || !CronMatches(t.CronExpr, now) {
			continue
		}
		taskID := t.ID
		m.dispatchAsync("schedule:"+taskID, func(parentCtx context.Context) {
			ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
			defer cancel()
			_, _ = m.RunScheduleNow(ctx, taskID, "scheduler", "system")
		})
	}
}

func (m *Manager) resolveScheduledPassphrase() string {
	if secret, err := m.store.GetSecret(defaultPassSecretKey); err == nil && strings.TrimSpace(secret) != "" {
		return secret
	}
	return strings.TrimSpace(os.Getenv("KEEL_BACKUP_KEY"))
}

func (m *Manager) pruneArchives(policyID string, retain int) {
	if retain <= 0 {
		return
	}
	list, err := m.ListArchives()
	if err != nil {
		return
	}
	count := 0
	for _, a := range list {
		if policyID != "" && a.PolicyID != policyID {
			continue
		}
		count++
		if count > retain {
			_ = m.DeleteArchive(a.ID, "scheduler", "system")
		}
	}
}

func (m *Manager) ListPolicies() ([]model.BackupPolicy, error) {
	raw, err := m.store.ReadFile(policiesRelPath)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []model.BackupPolicy{
				{
					ID:             "pol-default",
					Name:           "Daily Config Snapshot",
					Target:         "local",
					ScheduleCron:   "0 3 * * *",
					IncludePaths:   []string{"sites", "reverse-proxy", "stacks", "services", "firewall", "schedules", "settings"},
					RetentionCount: 14,
					Encrypt:        false,
					Enabled:        true,
					UpdatedAt:      time.Now().UTC(),
				},
			}, nil
		}
		return nil, err
	}
	var out []model.BackupPolicy
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (m *Manager) SavePolicies(policies []model.BackupPolicy, author, source string) ([]model.BackupPolicy, model.Revision, error) {
	for i := range policies {
		if policies[i].ID == "" {
			policies[i].ID = store.NewID("pol")
		}
		if policies[i].ScheduleCron != "" {
			if err := ValidateCron(policies[i].ScheduleCron); err != nil {
				return nil, model.Revision{}, err
			}
		}
		policies[i].UpdatedAt = time.Now().UTC()
	}
	raw, _ := json.MarshalIndent(policies, "", "  ")
	rev, err := m.store.AtomicWrite(policiesRelPath, string(raw)+"\n", store.WriteMeta{
		Target:  "backups:policies",
		Summary: fmt.Sprintf("update %d backup policies", len(policies)),
		Author:  author,
		Source:  source,
	})
	return policies, rev, err
}

func (m *Manager) ListArchives() ([]model.BackupArchive, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listArchivesLocked()
}

func (m *Manager) listArchivesLocked() ([]model.BackupArchive, error) {
	raw, err := m.store.ReadPrivate(archivesIndexRel)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []model.BackupArchive{}, nil
		}
		return nil, err
	}
	var out []model.BackupArchive
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// RunBackup streams selected DataDir subdirectories into a .tar.gz or chunked
// AES-256-GCM .tar.gz.kenc (KEELENC2) archive with zero full-archive RAM buffering.
// If the matching policy requires Encrypt=true and no passphrase is available, it
// FAILS loudly instead of silently writing plaintext.
func (m *Manager) RunBackup(passphrase, policyID, author, source string) (model.BackupArchive, error) {
	include := []string{"sites", "reverse-proxy", "stacks", "services", "firewall", "schedules", "settings"}
	requireEncrypt := false
	policies, _ := m.ListPolicies()
	for _, p := range policies {
		if p.ID == policyID {
			if len(p.IncludePaths) > 0 {
				include = p.IncludePaths
			}
			requireEncrypt = p.Encrypt
			break
		}
	}

	effectivePass := strings.TrimSpace(passphrase)
	if requireEncrypt && effectivePass == "" {
		effectivePass = m.resolveScheduledPassphrase()
	}
	if requireEncrypt && effectivePass == "" {
		err := errors.New("backup policy requires encryption, but no passphrase or backup_passphrase secret is configured")
		m.failBackupAudit(policyID, author, source, err)
		return model.BackupArchive{}, err
	}

	encrypted := effectivePass != ""
	ext := ".tar.gz"
	if encrypted {
		ext = ".tar.gz.kenc"
	}

	id := store.NewID("bkp")
	filename := fmt.Sprintf("keel-backup-%s-%s%s", time.Now().UTC().Format("20060102-150405"), id[len(id)-6:], ext)
	abs, err := m.store.SafePath("backups/archives/" + filename)
	if err != nil {
		m.failBackupAudit(policyID, author, source, err)
		return model.BackupArchive{}, err
	}
	tmpAbs := abs + ".tmp"
	f, err := os.OpenFile(tmpAbs, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		m.failBackupAudit(policyID, author, source, err)
		return model.BackupArchive{}, err
	}

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(f, hasher)}

	var encW io.WriteCloser
	dest := io.Writer(cw)
	if encrypted {
		encW, err = newChunkedEncryptWriter(cw, effectivePass)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmpAbs)
			m.failBackupAudit(policyID, author, source, err)
			return model.BackupArchive{}, err
		}
		dest = encW
	}

	tarErr := m.streamTarGz(dest, include)
	var encCloseErr error
	if encW != nil {
		encCloseErr = encW.Close()
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if tarErr != nil || encCloseErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmpAbs)
		firstErr := firstNonNil(tarErr, encCloseErr, syncErr, closeErr)
		m.failBackupAudit(policyID, author, source, firstErr)
		return model.BackupArchive{}, firstErr
	}
	if err := os.Rename(tmpAbs, abs); err != nil {
		_ = os.Remove(tmpAbs)
		m.failBackupAudit(policyID, author, source, err)
		return model.BackupArchive{}, err
	}

	arch := model.BackupArchive{
		ID:        id,
		PolicyID:  policyID,
		Filename:  filename,
		SizeBytes: cw.n,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		Encrypted: encrypted,
		CreatedAt: time.Now().UTC(),
		Verified:  true,
	}

	m.mu.Lock()
	list, _ := m.listArchivesLocked()
	list = append([]model.BackupArchive{arch}, list...)
	saveErr := m.saveArchiveIndexLocked(list)
	m.mu.Unlock()
	if saveErr != nil {
		return arch, saveErr
	}

	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "backup.run",
		Target:  filename,
		Status:  "ok",
		Summary: fmt.Sprintf("created backup %s (encrypted=%v, %d bytes)", filename, encrypted, arch.SizeBytes),
	})
	if policyID != "pre-restore" {
		m.maybeAutoUploadS3(arch)
	}
	return arch, nil
}

func (m *Manager) failBackupAudit(policyID, author, source string, err error) {
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "backup.run",
		Target:  policyID,
		Status:  "error",
		Summary: err.Error(),
	})
	m.emitEvent("backup_failed", policyID, err.Error())
}

// VerifyArchive checks SHA-256 integrity, streaming decryption (KEELENC2 or legacy KEELENC1),
// and tar.gz readability with bounded decompression.
func (m *Manager) VerifyArchive(id, passphrase string) (bool, string, error) {
	arch, abs, err := m.findArchive(id)
	if err != nil {
		return false, "", err
	}
	if err := verifyFileSHA256(abs, arch.SHA256); err != nil {
		return false, "SHA-256 checksum mismatch", nil
	}
	r, closer, err := openArchiveTarGzReader(arch, abs, passphrase)
	if err != nil {
		return false, err.Error(), nil
	}
	defer closer()

	files, err := scanTarGzReader(r)
	if err != nil {
		return false, "invalid tar.gz payload: " + err.Error(), nil
	}
	return true, fmt.Sprintf("verified OK (%d files, SHA-256 matched)", len(files)), nil
}

// PreviewRestore lists all archive files via streaming validation with no 16 MiB truncation.
func (m *Manager) PreviewRestore(id, passphrase string) (model.RestorePreview, error) {
	arch, abs, err := m.findArchive(id)
	if err != nil {
		return model.RestorePreview{}, err
	}
	if err := verifyFileSHA256(abs, arch.SHA256); err != nil {
		return model.RestorePreview{}, err
	}
	r, closer, err := openArchiveTarGzReader(arch, abs, passphrase)
	if err != nil {
		return model.RestorePreview{}, err
	}
	defer closer()

	files, err := scanTarGzReader(r)
	if err != nil {
		return model.RestorePreview{}, err
	}
	return model.RestorePreview{
		ArchiveID:  arch.ID,
		Filename:   arch.Filename,
		FileCount:  len(files),
		Files:      files,
		Encrypted:  arch.Encrypted,
		SafetyNote: "恢复前执行双阶段校验（防 tar slip、符号链接与解压炸弹），并自动创建回滚快照备份。",
	}, nil
}

const maxRestoreBatchBytes = 16 << 20 // 16 MiB peak RAM per AtomicWriteBatch

var backupCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

type stagedRestoreFile struct {
	rel      string
	tmpPath  string
	size     int64
	isSecret bool
}

// RestoreArchive runs a single-pass streaming validation + staging phase (hashing raw
// bytes, deriving PBKDF2 once, decrypting/gunzipping into a private staging dir with
// strict path/symlink/size caps), takes a pre-restore safety snapshot only after every
// check passes, and commits via bounded store.AtomicWriteBatch calls.
func (m *Manager) RestoreArchive(id, passphrase, author, source string) (int, model.BackupArchive, error) {
	arch, abs, err := m.findArchive(id)
	if err != nil {
		return 0, model.BackupArchive{}, err
	}

	staged, _, cleanup, err := m.stageValidatedArchive(arch, abs, passphrase)
	if err != nil {
		return 0, model.BackupArchive{}, err
	}
	defer cleanup()

	// Safety pre-restore backup runs only after staging passes every integrity/security check.
	safety, err := m.RunBackup(passphrase, "pre-restore", author, source)
	if err != nil {
		return 0, model.BackupArchive{}, fmt.Errorf("create safety pre-restore backup: %w", err)
	}

	restored, err := m.commitStagedRestore(arch, staged, author, source)
	if err != nil {
		return restored, safety, err
	}
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "backup.restore",
		Target:  arch.Filename,
		Status:  "ok",
		Summary: fmt.Sprintf("restored %d files (safety backup=%s)", restored, safety.Filename),
	})
	return restored, safety, nil
}

// stageValidatedArchive performs single-pass SHA-256 verification, decryption (1× PBKDF2),
// gunzip, tar security validation, and streaming extraction into a private temp directory.
// Returns the staged file list (last entry wins on duplicate paths), sorted file names,
// and a cleanup callback that deletes the staging directory.
func (m *Manager) stageValidatedArchive(arch model.BackupArchive, abs, passphrase string) ([]stagedRestoreFile, []string, func(), error) {
	f, err := os.Open(abs)
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()

	hasher := sha256.New()
	tee := io.TeeReader(f, hasher)

	var (
		gzSrc io.Reader = tee
		decR  *chunkedDecryptReader
	)
	if arch.Encrypted {
		if strings.TrimSpace(passphrase) == "" {
			return nil, nil, nil, errors.New("encrypted archive requires passphrase")
		}
		var magic [8]byte
		if _, err := io.ReadFull(tee, magic[:]); err != nil {
			return nil, nil, nil, errors.New("invalid encrypted backup header")
		}
		switch string(magic[:]) {
		case encMagicV2:
			decR, err = newChunkedDecryptReader(tee, passphrase)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("decryption failed: %w", err)
			}
			gzSrc = decR
		case encMagicV1:
			rest, err := io.ReadAll(tee)
			if err != nil {
				return nil, nil, nil, err
			}
			if arch.SHA256 != "" && hex.EncodeToString(hasher.Sum(nil)) != arch.SHA256 {
				return nil, nil, nil, errors.New("SHA-256 checksum mismatch")
			}
			blob := append(magic[:], rest...)
			plain, err := decryptAESGCMV1(blob, passphrase)
			if err != nil {
				return nil, nil, nil, errors.New("decryption failed: invalid passphrase or corrupted archive")
			}
			gzSrc = bytes.NewReader(plain)
		default:
			return nil, nil, nil, errors.New("invalid encrypted backup header")
		}
	}

	gr, err := gzip.NewReader(gzSrc)
	if err != nil {
		return nil, nil, nil, err
	}

	backupDir, err := m.store.SafePath("backups")
	if err != nil {
		_ = gr.Close()
		return nil, nil, nil, err
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		_ = gr.Close()
		return nil, nil, nil, err
	}
	stageDir, err := os.MkdirTemp(backupDir, ".restore-stage-*")
	if err != nil {
		_ = gr.Close()
		return nil, nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(stageDir) }

	bufPtr := backupCopyBufPool.Get().(*[]byte)
	copyBuf := *bufPtr
	defer backupCopyBufPool.Put(bufPtr)

	tr := tar.NewReader(gr)
	var (
		staged     []stagedRestoreFile
		seen       = make(map[string]int)
		files      []string
		totalBytes int64
		seq        int
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, err
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, fmt.Errorf("unsafe tar entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
		rel, err := m.validateRestoreEntryPath(hdr.Name)
		if err != nil {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, err
		}
		if hdr.Size < 0 || hdr.Size > maxRestoreFileBytes {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, fmt.Errorf("entry %q exceeds %d MiB per-file limit", rel, maxRestoreFileBytes>>20)
		}
		seq++
		if seq > maxRestoreEntries {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, errors.New("archive exceeds maximum entry count")
		}
		tmpPath := filepath.Join(stageDir, fmt.Sprintf("f_%06d", seq))
		out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, err
		}
		n, copyErr := io.CopyBuffer(out, io.LimitReader(tr, maxRestoreFileBytes+1), copyBuf)
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, firstNonNil(copyErr, closeErr)
		}
		if n > maxRestoreFileBytes {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, fmt.Errorf("entry %q exceeded per-file decompression limit", rel)
		}
		totalBytes += n
		if totalBytes > maxRestoreTotalBytes {
			_ = gr.Close()
			cleanup()
			return nil, nil, nil, fmt.Errorf("archive exceeded %d MiB total restore limit", maxRestoreTotalBytes>>20)
		}
		entry := stagedRestoreFile{
			rel:      rel,
			tmpPath:  tmpPath,
			size:     n,
			isSecret: store.IsSecretRel(rel),
		}
		if prevIdx, dup := seen[rel]; dup {
			_ = os.Remove(staged[prevIdx].tmpPath)
			staged[prevIdx] = entry
		} else {
			seen[rel] = len(staged)
			staged = append(staged, entry)
			files = append(files, rel)
		}
	}
	if err := gr.Close(); err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	// Drain KEELENC2 stream so the explicit zero-length EOF marker is verified and hashed.
	if decR != nil {
		if _, err := io.CopyBuffer(io.Discard, decR, copyBuf); err != nil {
			cleanup()
			return nil, nil, nil, err
		}
	}
	// Consume any remaining bytes in f so SHA-256 covers the full archive file.
	if _, err := io.CopyBuffer(io.Discard, tee, copyBuf); err != nil {
		cleanup()
		return nil, nil, nil, err
	}
	if arch.SHA256 != "" && hex.EncodeToString(hasher.Sum(nil)) != arch.SHA256 {
		cleanup()
		return nil, nil, nil, errors.New("SHA-256 checksum mismatch")
	}
	sort.Strings(files)
	return staged, files, cleanup, nil
}

func (m *Manager) commitStagedRestore(arch model.BackupArchive, staged []stagedRestoreFile, author, source string) (int, error) {
	restored := 0
	var (
		batch      []store.WriteOpBytes
		batchBytes int64
	)
	flushBatch := func() error {
		if len(batch) == 0 {
			return nil
		}
		_, err := m.store.AtomicWriteBatchBytes(batch, store.WriteMeta{
			Target:  "restore:" + arch.ID,
			Summary: fmt.Sprintf("restore %d files from %s", len(batch), arch.Filename),
			Author:  author,
			Source:  source,
		})
		if err != nil {
			return err
		}
		restored += len(batch)
		batch = batch[:0]
		batchBytes = 0
		return nil
	}

	for _, sf := range staged {
		data, err := os.ReadFile(sf.tmpPath)
		if err != nil {
			return restored, err
		}
		if sf.isSecret {
			if err := m.store.WritePrivate(sf.rel, string(data)); err != nil {
				return restored, err
			}
			restored++
			continue
		}
		if len(batch) > 0 && batchBytes+int64(len(data)) > maxRestoreBatchBytes {
			if err := flushBatch(); err != nil {
				return restored, err
			}
		}
		batch = append(batch, store.WriteOpBytes{
			Rel:     sf.rel,
			Content: data,
			Target:  "restore:" + arch.ID,
			Summary: "restore " + sf.rel + " from " + arch.Filename,
		})
		batchBytes += int64(len(data))
	}
	if err := flushBatch(); err != nil {
		return restored, err
	}
	return restored, nil
}

func (m *Manager) validateRestoreEntryPath(name string) (string, error) {
	rel, err := store.CanonicalRel(name)
	if err != nil || rel == "" {
		return "", fmt.Errorf("unsafe archive entry rejected: %q", name)
	}
	if store.IsProtectedRel(rel) && rel != "settings/config.json" {
		return "", fmt.Errorf("protected archive entry rejected: %q", name)
	}
	if strings.HasPrefix(rel, "auth/") || rel == "auth" ||
		strings.HasPrefix(rel, "secrets/") || rel == "secrets" ||
		strings.HasPrefix(rel, "backups/archives/") || rel == "backups/archives" {
		return "", fmt.Errorf("forbidden archive entry rejected: %q", name)
	}
	if _, err := m.store.SafePath(rel); err != nil {
		return "", fmt.Errorf("unsafe archive entry rejected: %q", name)
	}
	return rel, nil
}

func (m *Manager) validateTarGzStream(r io.Reader) ([]string, error) {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	var files []string
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			sort.Strings(files)
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("unsupported non-regular archive entry %q (type=%d)", hdr.Name, hdr.Typeflag)
		}
		rel, err := m.validateRestoreEntryPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if hdr.Size < 0 || hdr.Size > maxRestoreFileBytes {
			return nil, fmt.Errorf("entry %q exceeds per-file limit", rel)
		}
		n, err := io.Copy(io.Discard, io.LimitReader(tr, maxRestoreFileBytes+1))
		if err != nil {
			return nil, err
		}
		if n > maxRestoreFileBytes {
			return nil, fmt.Errorf("entry %q exceeds decompression limit", rel)
		}
		totalBytes += n
		if totalBytes > maxRestoreTotalBytes {
			return nil, errors.New("archive exceeds total uncompressed size limit")
		}
		files = append(files, rel)
		if len(files) > maxRestoreEntries {
			return nil, errors.New("archive exceeds maximum entry count")
		}
	}
}

func (m *Manager) ArchivePath(id string) (string, error) {
	_, abs, err := m.findArchive(id)
	return abs, err
}

func (m *Manager) DeleteArchive(id, author, source string) error {
	arch, abs, err := m.findArchive(id)
	if err != nil {
		return err
	}
	_ = os.Remove(abs)

	m.mu.Lock()
	list, _ := m.listArchivesLocked()
	kept := make([]model.BackupArchive, 0, len(list))
	for _, a := range list {
		if a.ID != id {
			kept = append(kept, a)
		}
	}
	saveErr := m.saveArchiveIndexLocked(kept)
	m.mu.Unlock()

	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "backup.delete",
		Target:  arch.Filename,
		Status:  "ok",
		Summary: "deleted backup archive " + arch.Filename,
	})
	return saveErr
}

func (m *Manager) findArchive(id string) (model.BackupArchive, string, error) {
	m.mu.Lock()
	list, err := m.listArchivesLocked()
	m.mu.Unlock()
	if err != nil {
		return model.BackupArchive{}, "", err
	}
	for _, a := range list {
		if a.ID == id {
			abs, pErr := m.store.SafePath("backups/archives/" + a.Filename)
			if pErr != nil {
				return model.BackupArchive{}, "", pErr
			}
			return a, abs, nil
		}
	}
	return model.BackupArchive{}, "", store.ErrNotFound
}

func (m *Manager) saveArchiveIndexLocked(list []model.BackupArchive) error {
	raw, _ := json.MarshalIndent(list, "", "  ")
	return m.store.WritePrivate(archivesIndexRel, string(raw)+"\n")
}

func (m *Manager) streamTarGz(dst io.Writer, includePaths []string) error {
	gw, _ := gzip.NewWriterLevel(dst, gzip.BestSpeed)
	tw := tar.NewWriter(gw)
	rootReal := m.store.DataDir()
	bufPtr := backupCopyBufPool.Get().(*[]byte)
	copyBuf := *bufPtr
	defer backupCopyBufPool.Put(bufPtr)

	for _, rawInc := range includePaths {
		inc, err := store.CanonicalRel(rawInc)
		if err != nil || inc == "" {
			continue
		}
		if isExcludedFromBackup(inc) {
			continue
		}
		abs, err := m.store.SafePath(inc)
		if err != nil {
			continue
		}
		linfo, err := os.Lstat(abs)
		if err != nil || linfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		walkErr := filepath.WalkDir(abs, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return nil
			}
			// Never follow or archive symlinks.
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			rel, rErr := filepath.Rel(rootReal, p)
			if rErr != nil {
				return nil
			}
			relSlash := filepath.ToSlash(rel)
			if isExcludedFromBackup(relSlash) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil || !info.Mode().IsRegular() {
				return nil
			}
			hdr, hErr := tar.FileInfoHeader(info, "")
			if hErr != nil {
				return nil
			}
			hdr.Name = relSlash
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, fErr := os.Open(p)
			if fErr != nil {
				return nil
			}
			_, err = io.CopyBuffer(tw, f, copyBuf)
			_ = f.Close()
			return err
		})
		if walkErr != nil {
			_ = tw.Close()
			_ = gw.Close()
			return walkErr
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return err
	}
	return gw.Close()
}

func isExcludedFromBackup(rel string) bool {
	rel = strings.ToLower(strings.Trim(rel, "/"))
	if store.IsProtectedRel(rel) && rel != "settings/config.json" {
		return true
	}
	for _, blocked := range []string{"auth", "secrets", "backups/archives", ".git", "revisions/blobs"} {
		if rel == blocked || strings.HasPrefix(rel, blocked+"/") {
			return true
		}
	}
	return false
}

func scanTarGzReader(r io.Reader) ([]string, error) {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	var files []string
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			sort.Strings(files)
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeReg {
			n, err := io.Copy(io.Discard, io.LimitReader(tr, maxRestoreFileBytes+1))
			if err != nil {
				return nil, err
			}
			totalBytes += n
			if totalBytes > maxRestoreTotalBytes {
				return nil, errors.New("decompressed archive exceeds safety limit")
			}
			files = append(files, hdr.Name)
			if len(files) > maxRestoreEntries {
				return nil, errors.New("archive exceeds maximum entry count")
			}
		}
	}
}

func verifyFileSHA256(abs, expected string) error {
	f, err := os.Open(abs)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("SHA-256 checksum mismatch")
	}
	return nil
}

func openArchiveTarGzReader(arch model.BackupArchive, abs, passphrase string) (io.Reader, func(), error) {
	f, err := os.Open(abs)
	if err != nil {
		return nil, nil, err
	}
	if !arch.Encrypted {
		return f, func() { _ = f.Close() }, nil
	}
	if strings.TrimSpace(passphrase) == "" {
		_ = f.Close()
		return nil, nil, errors.New("encrypted archive requires passphrase")
	}
	var magic [8]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		_ = f.Close()
		return nil, nil, errors.New("invalid encrypted backup header")
	}
	switch string(magic[:]) {
	case encMagicV2:
		dr, err := newChunkedDecryptReader(f, passphrase)
		if err != nil {
			_ = f.Close()
			return nil, nil, fmt.Errorf("decryption failed: %w", err)
		}
		return dr, func() { _ = f.Close() }, nil
	case encMagicV1:
		rest, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			return nil, nil, err
		}
		blob := append(magic[:], rest...)
		plain, err := decryptAESGCMV1(blob, passphrase)
		if err != nil {
			return nil, nil, errors.New("decryption failed: invalid passphrase or corrupted archive")
		}
		return bytes.NewReader(plain), func() {}, nil
	default:
		_ = f.Close()
		return nil, nil, errors.New("invalid encrypted backup header")
	}
}

// ---- KEELENC2 Streaming Chunked AES-256-GCM ----

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type chunkedEncryptWriter struct {
	dst         io.Writer
	gcm         cipher.AEAD
	noncePrefix [encNoncePrefix]byte
	chunkBuf    []byte
	ctBuf       []byte
	chunkIdx    uint64
	closed      bool
}

func newChunkedEncryptWriter(dst io.Writer, passphrase string) (*chunkedEncryptWriter, error) {
	var salt [encSaltSize]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	var prefix [encNoncePrefix]byte
	if _, err := rand.Read(prefix[:]); err != nil {
		return nil, err
	}
	key := auth.PBKDF2SHA256([]byte(passphrase), salt[:], encIterCount(), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var hdr [len(encMagicV2) + encSaltSize + encNoncePrefix + 4]byte
	copy(hdr[:8], encMagicV2)
	copy(hdr[8:24], salt[:])
	copy(hdr[24:32], prefix[:])
	binary.BigEndian.PutUint32(hdr[32:36], uint32(encChunkSize))
	if _, err := dst.Write(hdr[:]); err != nil {
		return nil, err
	}
	return &chunkedEncryptWriter{
		dst:         dst,
		gcm:         gcm,
		noncePrefix: prefix,
		chunkBuf:    make([]byte, 0, encChunkSize),
		ctBuf:       make([]byte, 0, encChunkSize+gcm.Overhead()),
	}, nil
}

func (w *chunkedEncryptWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		space := encChunkSize - len(w.chunkBuf)
		take := len(p)
		if take > space {
			take = space
		}
		w.chunkBuf = append(w.chunkBuf, p[:take]...)
		p = p[take:]
		written += take
		if len(w.chunkBuf) == encChunkSize {
			if err := w.flushChunk(false); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (w *chunkedEncryptWriter) flushChunk(final bool) error {
	if len(w.chunkBuf) == 0 && !final {
		return nil
	}
	if len(w.chunkBuf) > 0 {
		var nonce [12]byte
		copy(nonce[:8], w.noncePrefix[:])
		binary.BigEndian.PutUint32(nonce[8:12], uint32(w.chunkIdx))
		var aad [13]byte
		copy(aad[:8], encMagicV2)
		binary.BigEndian.PutUint32(aad[8:12], uint32(w.chunkIdx))
		if final {
			aad[12] = 1
		}
		ct := w.gcm.Seal(w.ctBuf[:0], nonce[:], w.chunkBuf, aad[:])
		w.ctBuf = ct
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ct)))
		if _, err := w.dst.Write(lenBuf[:]); err != nil {
			return err
		}
		if _, err := w.dst.Write(ct); err != nil {
			return err
		}
		w.chunkIdx++
		w.chunkBuf = w.chunkBuf[:0]
	}
	if final {
		// Explicit zero-length EOF marker catches silent truncation.
		var eof [4]byte
		if _, err := w.dst.Write(eof[:]); err != nil {
			return err
		}
	}
	return nil
}

func (w *chunkedEncryptWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.flushChunk(true)
}

type chunkedDecryptReader struct {
	src         io.Reader
	gcm         cipher.AEAD
	noncePrefix [encNoncePrefix]byte
	chunkIdx    uint64
	ctBuf       []byte
	plainBuf    []byte
	readOff     int
	eof         bool
}

// newChunkedDecryptReader expects the 8-byte KEELENC2 magic to have been consumed.
func newChunkedDecryptReader(src io.Reader, passphrase string) (*chunkedDecryptReader, error) {
	var meta [encSaltSize + encNoncePrefix + 4]byte
	if _, err := io.ReadFull(src, meta[:]); err != nil {
		return nil, errors.New("truncated KEELENC2 header")
	}
	salt := meta[:encSaltSize]
	var prefix [encNoncePrefix]byte
	copy(prefix[:], meta[encSaltSize:encSaltSize+encNoncePrefix])
	cSize := binary.BigEndian.Uint32(meta[encSaltSize+encNoncePrefix:])
	if cSize == 0 || cSize > encMaxChunkSize {
		return nil, errors.New("invalid KEELENC2 chunk size")
	}
	key := auth.PBKDF2SHA256([]byte(passphrase), salt, encIterCount(), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	initCap := int(cSize) + gcm.Overhead()
	return &chunkedDecryptReader{
		src:         src,
		gcm:         gcm,
		noncePrefix: prefix,
		ctBuf:       make([]byte, 0, initCap),
		plainBuf:    make([]byte, 0, int(cSize)),
	}, nil
}

func (r *chunkedDecryptReader) Read(p []byte) (int, error) {
	if r.readOff < len(r.plainBuf) {
		n := copy(p, r.plainBuf[r.readOff:])
		r.readOff += n
		return n, nil
	}
	if r.eof {
		return 0, io.EOF
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r.src, lenBuf[:]); err != nil {
		return 0, errors.New("truncated encrypted archive (missing EOF marker)")
	}
	ctLen := binary.BigEndian.Uint32(lenBuf[:])
	if ctLen == 0 {
		r.eof = true
		return 0, io.EOF
	}
	if ctLen > encMaxChunkSize+64 {
		return 0, errors.New("encrypted chunk exceeds maximum allowed size")
	}
	need := int(ctLen)
	if cap(r.ctBuf) < need {
		r.ctBuf = make([]byte, need)
	}
	ct := r.ctBuf[:need]
	if _, err := io.ReadFull(r.src, ct); err != nil {
		return 0, errors.New("truncated encrypted chunk")
	}
	var nonce [12]byte
	copy(nonce[:8], r.noncePrefix[:])
	binary.BigEndian.PutUint32(nonce[8:12], uint32(r.chunkIdx))

	// Try non-final AAD first, then final AAD (flag=1) for the last chunk.
	var aad0, aad1 [13]byte
	copy(aad0[:8], encMagicV2)
	binary.BigEndian.PutUint32(aad0[8:12], uint32(r.chunkIdx))
	aad1 = aad0
	aad1[12] = 1

	if cap(r.plainBuf) < need {
		r.plainBuf = make([]byte, 0, need)
	}
	plain, err := r.gcm.Open(r.plainBuf[:0], nonce[:], ct, aad0[:])
	if err != nil {
		plain, err = r.gcm.Open(r.plainBuf[:0], nonce[:], ct, aad1[:])
		if err != nil {
			return 0, errors.New("invalid passphrase or corrupted chunk")
		}
	}
	r.chunkIdx++
	r.plainBuf = plain
	n := copy(p, r.plainBuf)
	r.readOff = n
	return n, nil
}

// decryptAESGCMV1 retains backward-compatible decoding of legacy KEELENC1 archives.
func decryptAESGCMV1(blob []byte, passphrase string) ([]byte, error) {
	minLen := len(encMagicV1) + 16 + 12 + 16
	if len(blob) < minLen || string(blob[:len(encMagicV1)]) != encMagicV1 {
		return nil, errors.New("invalid encrypted backup header")
	}
	off := len(encMagicV1)
	salt := blob[off : off+16]
	off += 16
	key := auth.PBKDF2SHA256([]byte(passphrase), salt, encIterCount(), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	nonce := blob[off : off+ns]
	off += ns
	return gcm.Open(nil, nonce, blob[off:], []byte(encMagicV1))
}

// encryptAESGCMV1 is kept only for unit tests verifying KEELENC1 compatibility.
func encryptAESGCMV1(plaintext []byte, passphrase string) ([]byte, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	key := auth.PBKDF2SHA256([]byte(passphrase), salt[:], encIterCount(), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(encMagicV1))
	var out bytes.Buffer
	out.WriteString(encMagicV1)
	out.Write(salt[:])
	out.Write(nonce)
	out.Write(ct)
	return out.Bytes(), nil
}

// ---- Strict Cron Parsing, Bitmask NextRun & Humanizer ----

var cronBounds = [5]struct {
	name     string
	min, max int
}{
	{"minute", 0, 59},
	{"hour", 0, 23},
	{"day-of-month", 1, 31},
	{"month", 1, 12},
	{"day-of-week", 0, 7},
}

var maxDaysPerMonth = [13]int{0, 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}

var errNoCronMatchWithinYear = errors.New("no matching run time found within 1 year")

type cronSchedule struct {
	minute uint64 // bits 0..59
	hour   uint32 // bits 0..23
	dom    uint32 // bits 1..31
	month  uint16 // bits 1..12
	dow    uint8  // bits 0..6 (0=Sunday; 7 folded into 0)
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

func parseCronUint(s string) (int, bool) {
	if len(s) == 0 || len(s) > 9 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

func parseCronFieldMask(field string, minV, maxV int) (uint64, error) {
	if len(field) == 0 {
		return 0, errors.New("empty field")
	}
	for i := 0; i < len(field); i++ {
		c := field[i]
		if !((c >= '0' && c <= '9') || c == '*' || c == ',' || c == '/' || c == '-') {
			return 0, errors.New("contains invalid character")
		}
	}

	var mask uint64
	rem := field
	for {
		var part string
		if comma := strings.IndexByte(rem, ','); comma >= 0 {
			part = rem[:comma]
			rem = rem[comma+1:]
		} else {
			part = rem
			rem = ""
		}
		if part == "" {
			return 0, errors.New("empty list element")
		}

		step := 1
		if slash := strings.IndexByte(part, '/'); slash >= 0 {
			stepStr := part[slash+1:]
			n, ok := parseCronUint(stepStr)
			if !ok || n <= 0 || n > maxV-minV+1 {
				return 0, fmt.Errorf("step %q out of range", stepStr)
			}
			step = n
			part = part[:slash]
		}

		var start, end int
		if part == "*" {
			start, end = minV, maxV
		} else if dash := strings.IndexByte(part, '-'); dash >= 0 {
			a, ok1 := parseCronUint(part[:dash])
			b, ok2 := parseCronUint(part[dash+1:])
			if !ok1 || !ok2 || a < minV || b > maxV || a > b {
				return 0, fmt.Errorf("range %q outside [%d,%d]", part, minV, maxV)
			}
			start, end = a, b
		} else {
			n, ok := parseCronUint(part)
			if !ok || n < minV || n > maxV {
				return 0, fmt.Errorf("value %q outside [%d,%d]", part, minV, maxV)
			}
			start, end = n, n
		}

		for v := start; v <= end; v += step {
			mask |= uint64(1) << uint(v)
		}

		if rem == "" {
			// Check for trailing comma (e.g. "1,") since rem became "" after splitting.
			if field[len(field)-1] == ',' {
				return 0, errors.New("empty list element")
			}
			break
		}
	}
	return mask, nil
}

func parseCron(expr string) (cronSchedule, error) {
	var fields [5]string
	nFields := 0
	i := 0
	n := len(expr)
	for i < n {
		for i < n && isASCIIWhitespace(expr[i]) {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && !isASCIIWhitespace(expr[i]) {
			i++
		}
		if nFields >= 5 {
			return cronSchedule{}, fmt.Errorf("cron expression %q must have 5 fields", expr)
		}
		fields[nFields] = expr[start:i]
		nFields++
	}
	if nFields != 5 {
		return cronSchedule{}, fmt.Errorf("cron expression %q must have 5 fields", expr)
	}

	var masks [5]uint64
	for idx := 0; idx < 5; idx++ {
		m, err := parseCronFieldMask(fields[idx], cronBounds[idx].min, cronBounds[idx].max)
		if err != nil {
			return cronSchedule{}, fmt.Errorf("invalid cron %s field %q: %w", cronBounds[idx].name, fields[idx], err)
		}
		masks[idx] = m
	}

	dowMask := masks[4]
	if dowMask&(1<<7) != 0 {
		dowMask |= 1
	}
	return cronSchedule{
		minute: masks[0],
		hour:   uint32(masks[1]),
		dom:    uint32(masks[2]),
		month:  uint16(masks[3]),
		dow:    uint8(dowMask & 0x7f),
	}, nil
}

func (s cronSchedule) matches(t time.Time) bool {
	return (s.minute&(uint64(1)<<uint(t.Minute())) != 0) &&
		(s.hour&(uint32(1)<<uint(t.Hour())) != 0) &&
		(s.dom&(uint32(1)<<uint(t.Day())) != 0) &&
		(s.month&(uint16(1)<<uint(t.Month())) != 0) &&
		(s.dow&(uint8(1)<<uint(t.Weekday())) != 0)
}

func (s cronSchedule) hasAnyValidCalendarDay() bool {
	if s.minute == 0 || s.hour == 0 || s.dom == 0 || s.month == 0 || s.dow == 0 {
		return false
	}
	for m := 1; m <= 12; m++ {
		if s.month&(uint16(1)<<uint(m)) == 0 {
			continue
		}
		// Bits 1..maxDaysPerMonth[m]
		validDays := (uint32(1) << uint(maxDaysPerMonth[m]+1)) - 2
		if s.dom&validDays != 0 {
			return true
		}
	}
	return false
}

func isLeapYear(y int) bool {
	return (y%4 == 0 && y%100 != 0) || y%400 == 0
}

func daysInMonthUTC(y, m int) int {
	switch m {
	case 2:
		if isLeapYear(y) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	default:
		return 31
	}
}

// weekdayUTC returns 0=Sunday..6=Saturday for Gregorian UTC date (y, m, d) using Sakamoto's formula.
func weekdayUTC(y, m, d int) int {
	t := [12]int{0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4}
	if m < 3 {
		y--
	}
	return (y + y/4 - y/100 + y/400 + t[m-1] + d) % 7
}

func beforeLimit(y, m, d, h, min, limY, limM, limD, limH, limMin int) bool {
	if y != limY {
		return y < limY
	}
	if m != limM {
		return m < limM
	}
	if d != limD {
		return d < limD
	}
	if h != limH {
		return h < limH
	}
	return min < limMin
}

func (s cronSchedule) next(from time.Time) (time.Time, error) {
	if !s.hasAnyValidCalendarDay() {
		return time.Time{}, errNoCronMatchWithinYear
	}

	start := from.UTC().Truncate(time.Minute).Add(time.Minute)
	limit := start.Add(366 * 24 * time.Hour)

	y, mon, d := start.Date()
	m := int(mon)
	h := start.Hour()
	min := start.Minute()

	limY, limMon, limD := limit.Date()
	limM := int(limMon)
	limH := limit.Hour()
	limMin := limit.Minute()

	for beforeLimit(y, m, d, h, min, limY, limM, limD, limH, limMin) {
		// 1. Jump to next matching month.
		remMon := s.month >> uint(m)
		if remMon == 0 {
			y++
			m = bits.TrailingZeros16(s.month)
			d, h, min = 1, 0, 0
			continue
		}
		if tz := bits.TrailingZeros16(remMon); tz > 0 {
			m += tz
			d, h, min = 1, 0, 0
			continue
		}

		// 2. Jump to next matching day-of-month & day-of-week within month m.
		dim := daysInMonthUTC(y, m)
		if d > dim {
			m++
			if m > 12 {
				y++
				m = 1
			}
			d, h, min = 1, 0, 0
			continue
		}
		remDom := s.dom >> uint(d)
		if remDom == 0 {
			m++
			if m > 12 {
				y++
				m = 1
			}
			d, h, min = 1, 0, 0
			continue
		}
		nextD := d + bits.TrailingZeros32(remDom)
		if nextD > dim {
			m++
			if m > 12 {
				y++
				m = 1
			}
			d, h, min = 1, 0, 0
			continue
		}
		if nextD != d {
			d = nextD
			h, min = 0, 0
		}
		if s.dow&(uint8(1)<<uint(weekdayUTC(y, m, d))) == 0 {
			d++
			h, min = 0, 0
			continue
		}

		// 3. Jump to next matching hour.
		remHour := s.hour >> uint(h)
		if remHour == 0 {
			d++
			h, min = 0, 0
			continue
		}
		if tz := bits.TrailingZeros32(remHour); tz > 0 {
			h += tz
			min = 0
		}

		// 4. Jump to next matching minute.
		remMin := s.minute >> uint(min)
		if remMin == 0 {
			h++
			min = 0
			if h > 23 {
				d++
				h = 0
			}
			continue
		}
		min += bits.TrailingZeros64(remMin)

		if !beforeLimit(y, m, d, h, min, limY, limM, limD, limH, limMin) {
			return time.Time{}, errNoCronMatchWithinYear
		}
		return time.Date(y, time.Month(m), d, h, min, 0, 0, time.UTC), nil
	}

	return time.Time{}, errNoCronMatchWithinYear
}

func ValidateCron(expr string) error {
	_, err := parseCron(expr)
	return err
}

// CronMatches checks whether a standard 5-field cron expression matches timestamp t.
// Day-of-week treats both 0 and 7 as Sunday.
func CronMatches(expr string, t time.Time) bool {
	s, err := parseCron(expr)
	if err != nil {
		return false
	}
	return s.matches(t)
}

// NextRun computes the next UTC minute matching expr after from (up to 1 year ahead).
func NextRun(expr string, from time.Time) (time.Time, error) {
	s, err := parseCron(expr)
	if err != nil {
		return time.Time{}, err
	}
	return s.next(from)
}

// HumanizeCron returns a crisp human-readable description for common cron schedules.
func HumanizeCron(expr string) string {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return expr
	}
	m, h, dom, mon, dow := fields[0], fields[1], fields[2], fields[3], fields[4]
	switch {
	case expr == "* * * * *":
		return "每分钟"
	case strings.HasPrefix(m, "*/") && h == "*" && dom == "*" && mon == "*" && dow == "*":
		return "每 " + strings.TrimPrefix(m, "*/") + " 分钟"
	case m == "0" && strings.HasPrefix(h, "*/") && dom == "*" && mon == "*" && dow == "*":
		return "每 " + strings.TrimPrefix(h, "*/") + " 小时"
	case m == "0" && h == "*" && dom == "*" && mon == "*" && dow == "*":
		return "每小时整点"
	case dom == "*" && mon == "*" && dow == "*" && isDigits(m) && isDigits(h):
		return fmt.Sprintf("每天 %02s:%02s UTC", h, m)
	default:
		return expr + " (UTC)"
	}
}

func isDigits(s string) bool {
	_, err := strconv.Atoi(s)
	return s != "" && err == nil
}

// ---- Drift-Free Declarative Schedules + Runtime State & Run History ----

func (m *Manager) isShellAllowed() bool {
	m.mu.Lock()
	flagOK := m.allowShellFlag
	m.mu.Unlock()
	if !flagOK {
		return false
	}
	s, err := m.store.LoadSettings()
	return err == nil && s.AllowShell
}

func validateScheduleCommand(command string, allowShell bool) error {
	command = strings.TrimSpace(command)
	if command == "" || strings.ContainsAny(command, "\r\n") {
		return errors.New("single-line command is required")
	}
	if allowShell {
		return nil
	}
	if strings.ContainsAny(command, ";|&`$><()") {
		return errors.New("scheduled command contains disallowed shell metacharacters (enable AllowShell to override)")
	}
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return errors.New("command is empty")
	}
	base := strings.ToLower(filepath.Base(fields[0]))
	if shellBins[base] {
		return fmt.Errorf("shell interpreter %q is blocked in scheduled tasks when AllowShell is false", base)
	}
	if scriptEvalBin.MatchString(base) {
		for _, a := range fields[1:] {
			if evalFlags[a] || (strings.HasPrefix(a, "-c") && len(a) > 2) || (strings.HasPrefix(a, "-e") && len(a) > 2) {
				return fmt.Errorf("inline script evaluation (%s %s) is blocked when AllowShell is false", base, a)
			}
		}
	}
	return nil
}

// RunScheduleNow executes a saved scheduled task without mutating declarative tasks.json.
// Runtime state is saved to schedules/state.json (private) and history to schedules/runs/<id>.jsonl.
func (m *Manager) RunScheduleNow(ctx context.Context, id, actor, source string) (string, error) {
	tasks, err := m.loadDeclarativeSchedules()
	if err != nil {
		return "", err
	}
	var task *model.ScheduleTask
	for i := range tasks {
		if tasks[i].ID == id {
			cp := tasks[i]
			task = &cp
			break
		}
	}
	if task == nil {
		return "", store.ErrNotFound
	}

	allowShell := m.isShellAllowed()
	start := time.Now().UTC()
	var outStr string
	var runErr error
	exitCode := 0

	taskType := strings.TrimSpace(task.TaskType)
	if taskType == "" {
		taskType = TaskTypeShell
	}

	switch taskType {
	case TaskTypeBackupSiteConfig, TaskTypeBackupSite:
		outStr, runErr = m.execBackupSiteTask(ctx, task, actor, source)
		if runErr != nil {
			exitCode = 1
		}
	case TaskTypeBackupDB:
		outStr, runErr = m.execBackupDBTask(ctx, task)
		if runErr != nil {
			exitCode = 1
		}
	case TaskTypeURLCurl:
		outStr, runErr = m.execURLCurlTask(ctx, task)
		if runErr != nil {
			exitCode = 1
		}
	case TaskTypeCleanKeelLogs, TaskTypeCleanLogs:
		outStr, runErr = m.execCleanLogsTask(ctx, task)
		if runErr != nil {
			exitCode = 1
		}
	case TaskTypeRenewSSL:
		outStr, runErr = m.execRenewSSLTask(ctx, task)
		if runErr != nil {
			exitCode = 1
		}
	case TaskTypeShell:
		fields := strings.Fields(task.Command)
		if len(fields) == 2 && fields[0] == "keel" && fields[1] == "backup" {
			pass := m.resolveScheduledPassphrase()
			arch, err := m.RunBackup(pass, "schedule:"+task.ID, actor, source)
			runErr = err
			if err == nil {
				outStr = "created backup " + arch.Filename
			} else {
				exitCode = 1
			}
		} else if err := validateScheduleCommand(task.Command, allowShell); err != nil {
			runErr = err
			exitCode = 126
		} else {
			runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			var cmd *exec.Cmd
			if allowShell && strings.ContainsAny(task.Command, ";|&`$><()") {
				cmd = exec.CommandContext(runCtx, "/bin/sh", "-c", task.Command)
			} else {
				cmd = exec.CommandContext(runCtx, fields[0], fields[1:]...)
			}
			cmd.Dir = m.store.DataDir()
			outBuf := &limitedOutputBuffer{max: maxShellOutputBytes}
			cmd.Stdout = outBuf
			cmd.Stderr = outBuf
			err := cmd.Run()
			runErr = err
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					exitCode = ee.ExitCode()
				} else {
					exitCode = 1
				}
			}
			outStr = strings.TrimSpace(string(outBuf.Bytes()))
			if len(outStr) > 4096 {
				outStr = outStr[:4096] + "..."
			}
		}
	default:
		runErr = fmt.Errorf("unsupported task_type %q", taskType)
		exitCode = 2
	}

	durMs := time.Since(start).Milliseconds()
	status := "ok"
	if runErr != nil {
		status = "error"
		if outStr == "" {
			outStr = runErr.Error()
		}
	}

	m.mu.Lock()
	states := m.loadScheduleStatesLocked()
	st := states[task.ID]
	tCopy := start
	st.LastRunAt = &tCopy
	st.LastStatus = status
	st.LastDurationMs = durMs
	st.LastOutput = outStr
	st.RunCount++
	states[task.ID] = st
	_ = m.saveScheduleStatesLocked(states)
	m.mu.Unlock()

	m.appendScheduleRun(model.ScheduleRun{
		ID:         store.NewID("run"),
		TaskID:     task.ID,
		StartedAt:  start,
		DurationMs: durMs,
		Status:     status,
		ExitCode:   exitCode,
		Output:     outStr,
		Actor:      actor,
		Source:     source,
	})

	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   actor,
		Source:  source,
		Action:  "schedule.run",
		Target:  task.Name,
		Status:  status,
		Summary: outStr,
	})
	if status == "error" {
		m.emitEvent("schedule_failed", task.ID, outStr)
	}
	return outStr, runErr
}

// ListSchedules merges declarative tasks with private runtime state and NextRunAt.
func (m *Manager) ListSchedules() ([]model.ScheduleTask, error) {
	list, err := m.loadDeclarativeSchedules()
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	states := m.loadScheduleStatesLocked()
	m.mu.Unlock()
	now := time.Now().UTC()
	for i := range list {
		if st, ok := states[list[i].ID]; ok {
			list[i].LastRunAt = st.LastRunAt
			list[i].LastStatus = st.LastStatus
			list[i].LastDurationMs = st.LastDurationMs
			list[i].LastOutput = st.LastOutput
			list[i].RunCount = st.RunCount
		}
		if list[i].Enabled {
			if nr, err := NextRun(list[i].CronExpr, now); err == nil {
				list[i].NextRunAt = &nr
			}
		}
	}
	return list, nil
}

// ListScheduleRuns returns recent execution logs for a scheduled task (newest first).
func (m *Manager) ListScheduleRuns(taskID string, limit int) ([]model.ScheduleRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	abs, err := m.store.SafePath("schedules/runs/" + filepath.Base(taskID) + ".jsonl")
	if err != nil {
		return nil, err
	}
	f, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.ScheduleRun{}, nil
		}
		return nil, err
	}
	defer f.Close()
	all := make([]model.ScheduleRun, 0)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 256*1024)
	for sc.Scan() {
		var r model.ScheduleRun
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			all = append(all, r)
		}
	}
	if len(all) > limit {
		all = all[len(all)-limit:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	return all, nil
}

func (m *Manager) loadDeclarativeSchedules() ([]model.ScheduleTask, error) {
	raw, err := m.store.ReadFile(schedulesRelPath)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []model.ScheduleTask{}, nil
		}
		return nil, err
	}
	var out []model.ScheduleTask
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (m *Manager) loadScheduleStatesLocked() map[string]scheduleRuntimeState {
	out := make(map[string]scheduleRuntimeState)
	raw, err := m.store.ReadPrivate(schedStateRel)
	if err != nil {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (m *Manager) saveScheduleStatesLocked(states map[string]scheduleRuntimeState) error {
	raw, _ := json.MarshalIndent(states, "", "  ")
	return m.store.WritePrivate(schedStateRel, string(raw)+"\n")
}

func (m *Manager) appendScheduleRun(run model.ScheduleRun) {
	b, err := json.Marshal(run)
	if err != nil {
		return
	}
	abs, err := m.store.SafePath("schedules/runs/" + filepath.Base(run.TaskID) + ".jsonl")
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = os.MkdirAll(filepath.Dir(abs), 0o700)
	if fi, err := os.Stat(abs); err == nil && fi.Size() >= maxRunLogBytes {
		_ = os.Rename(abs, abs+".1")
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(b, '\n'))
}

// ValidateScheduleTask validates task_type, required task_params, cron syntax, and
// auto-populates a readable Command summary for non-shell task types.
func ValidateScheduleTask(t *model.ScheduleTask) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return errors.New("schedule name is required")
	}
	if err := ValidateCron(t.CronExpr); err != nil {
		return err
	}
	tt := strings.TrimSpace(t.TaskType)
	if tt == "" {
		tt = TaskTypeShell
	}
	t.TaskType = tt

	switch tt {
	case TaskTypeShell:
		if strings.TrimSpace(t.Command) == "" || strings.ContainsAny(t.Command, "\r\n") {
			return errors.New("single-line command is required for shell tasks")
		}
	case TaskTypeBackupSiteConfig, TaskTypeBackupSite:
		site := strings.TrimSpace(t.TaskParams["site"])
		if err := model.ValidateName(site); err != nil {
			return fmt.Errorf("%s requires valid task_params.site: %w", tt, err)
		}
		if strings.TrimSpace(t.Command) == "" {
			t.Command = "keel cron:" + tt + ":" + site
		}
	case TaskTypeBackupDB:
		connID := strings.TrimSpace(t.TaskParams["conn_id"])
		dbName := strings.TrimSpace(t.TaskParams["db"])
		if connID == "" || strings.ContainsAny(connID, "\r\n") {
			return errors.New("backup_db requires task_params.conn_id")
		}
		if dbName == "" || strings.ContainsAny(dbName, "\r\n") {
			return errors.New("backup_db requires task_params.db")
		}
		if strings.TrimSpace(t.Command) == "" {
			t.Command = "keel cron:backup_db:" + connID + "/" + dbName
		}
	case TaskTypeURLCurl:
		u := strings.TrimSpace(t.TaskParams["url"])
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return errors.New("url_curl requires http:// or https:// task_params.url")
		}
		if strings.ContainsAny(u, "\r\n") {
			return errors.New("url_curl url cannot contain newlines")
		}
		method := strings.ToUpper(strings.TrimSpace(t.TaskParams["method"]))
		if method != "" && method != http.MethodGet && method != http.MethodPost {
			return fmt.Errorf("url_curl method must be GET or POST (got %q)", method)
		}
		if len(t.TaskParams["body"]) > 64*1024 {
			return errors.New("url_curl body exceeds 64 KiB limit")
		}
		if strings.TrimSpace(t.Command) == "" {
			if method == "" {
				method = http.MethodGet
			}
			t.Command = method + " " + u
		}
	case TaskTypeCleanKeelLogs, TaskTypeCleanLogs:
		if raw := strings.TrimSpace(t.TaskParams["max_age_days"]); raw != "" {
			days, err := strconv.Atoi(raw)
			if err != nil || days < 1 || days > 3650 {
				return fmt.Errorf("%s max_age_days must be between 1 and 3650", tt)
			}
		}
		if strings.TrimSpace(t.Command) == "" {
			t.Command = "keel cron:" + tt
		}
	case TaskTypeRenewSSL:
		if raw := strings.TrimSpace(t.TaskParams["within_days"]); raw != "" {
			days, err := strconv.Atoi(raw)
			if err != nil || days < 1 || days > 90 {
				return errors.New("renew_ssl within_days must be between 1 and 90")
			}
		}
		if strings.TrimSpace(t.Command) == "" {
			t.Command = "keel cron:renew_ssl"
		}
	default:
		return fmt.Errorf("unsupported task_type %q", tt)
	}
	return nil
}

func (m *Manager) execBackupSiteTask(ctx context.Context, task *model.ScheduleTask, actor, source string) (string, error) {
	siteName := strings.TrimSpace(task.TaskParams["site"])
	if err := model.ValidateName(siteName); err != nil {
		return "", err
	}
	hooks := m.getTaskHooks()
	if hooks.SiteBackupper != nil {
		return hooks.SiteBackupper(ctx, siteName)
	}
	include := []string{"sites/" + siteName + ".json"}
	nginxRel := "reverse-proxy/nginx/" + siteName + ".conf"
	if abs, err := m.store.SafePath(nginxRel); err == nil {
		if _, sErr := os.Stat(abs); sErr == nil {
			include = append(include, nginxRel)
		}
	}
	siteAbs, err := m.store.SafePath("sites/" + siteName + ".json")
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(siteAbs); err != nil {
		return "", fmt.Errorf("site %q not found", siteName)
	}
	pass := m.resolveScheduledPassphrase()
	encrypted := pass != ""
	ext := ".tar.gz"
	if encrypted {
		ext = ".tar.gz.kenc"
	}
	id := store.NewID("bkp")
	filename := fmt.Sprintf("keel-site-%s-%s-%s%s", siteName, time.Now().UTC().Format("20060102-150405"), id[len(id)-6:], ext)
	abs, err := m.store.SafePath("backups/archives/" + filename)
	if err != nil {
		return "", err
	}
	tmpAbs := abs + ".tmp"
	f, err := os.OpenFile(tmpAbs, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(f, hasher)}
	var encW io.WriteCloser
	dest := io.Writer(cw)
	if encrypted {
		encW, err = newChunkedEncryptWriter(cw, pass)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmpAbs)
			return "", err
		}
		dest = encW
	}
	tarErr := m.streamTarGz(dest, include)
	var encCloseErr error
	if encW != nil {
		encCloseErr = encW.Close()
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := firstNonNil(tarErr, encCloseErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tmpAbs)
		return "", err
	}
	if err := os.Rename(tmpAbs, abs); err != nil {
		_ = os.Remove(tmpAbs)
		return "", err
	}
	arch := model.BackupArchive{
		ID:        id,
		PolicyID:  "site:" + siteName,
		Filename:  filename,
		SizeBytes: cw.n,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		Encrypted: encrypted,
		CreatedAt: time.Now().UTC(),
		Verified:  true,
	}
	m.mu.Lock()
	list, _ := m.listArchivesLocked()
	list = append([]model.BackupArchive{arch}, list...)
	_ = m.saveArchiveIndexLocked(list)
	m.mu.Unlock()
	summary := fmt.Sprintf("Backed up site config JSON + proxy conf (webroot/DB not included): %s -> %s (%d bytes)", siteName, filename, arch.SizeBytes)
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   actor,
		Source:  source,
		Action:  "backup.site",
		Target:  siteName,
		Status:  "ok",
		Summary: summary,
	})
	return summary, nil
}

func (m *Manager) execBackupDBTask(ctx context.Context, task *model.ScheduleTask) (string, error) {
	connID := strings.TrimSpace(task.TaskParams["conn_id"])
	dbName := strings.TrimSpace(task.TaskParams["db"])
	if connID == "" || dbName == "" {
		return "", errors.New("backup_db requires task_params.conn_id and task_params.db")
	}
	hooks := m.getTaskHooks()
	if hooks.DBDumper == nil {
		return "", errors.New("database backup hook is not configured")
	}
	return hooks.DBDumper(ctx, connID, dbName)
}

func (m *Manager) execURLCurlTask(ctx context.Context, task *model.ScheduleTask) (string, error) {
	targetURL := strings.TrimSpace(task.TaskParams["url"])
	method := strings.ToUpper(strings.TrimSpace(task.TaskParams["method"]))
	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if method == http.MethodPost {
		bodyReader = strings.NewReader(task.TaskParams["body"])
	}
	client := m.getTaskHooks().HTTPClient
	if client == nil {
		client = netguard.NewSafeClient(30*time.Second, false)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, method, targetURL, bodyReader)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Keel-Cron/1.1")
	if method == http.MethodPost && task.TaskParams["content_type"] != "" {
		req.Header.Set("Content-Type", task.TaskParams["content_type"])
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	summary := fmt.Sprintf("HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	if len(summary) > 1024 {
		summary = summary[:1024] + "..."
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return summary, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return summary, nil
}

func (m *Manager) execCleanLogsTask(ctx context.Context, task *model.ScheduleTask) (string, error) {
	maxAgeDays := 30
	if raw := strings.TrimSpace(task.TaskParams["max_age_days"]); raw != "" {
		if d, err := strconv.Atoi(raw); err == nil && d >= 1 && d <= 3650 {
			maxAgeDays = d
		}
	}
	hooks := m.getTaskHooks()
	if hooks.LogCleaner != nil {
		return hooks.LogCleaner(ctx, maxAgeDays)
	}
	cutoff := time.Now().UTC().Add(-time.Duration(maxAgeDays) * 24 * time.Hour)
	removed := 0
	var reclaimed int64
	for _, relDir := range []string{"audit", "schedules/runs", "logs"} {
		absDir, err := m.store.SafePath(relDir)
		if err != nil {
			continue
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := e.Name()
			if !strings.HasSuffix(name, ".1") && !strings.HasSuffix(name, ".gz") && !strings.HasSuffix(name, ".old") {
				continue
			}
			fi, err := e.Info()
			if err != nil || fi.ModTime().After(cutoff) {
				continue
			}
			if os.Remove(filepath.Join(absDir, name)) == nil {
				removed++
				reclaimed += fi.Size()
			}
		}
	}
	return fmt.Sprintf("Cleaned Keel rotated logs only (*.1, *.gz, *.old): %d files (%d bytes freed, max_age_days=%d)", removed, reclaimed, maxAgeDays), nil
}

func (m *Manager) execRenewSSLTask(ctx context.Context, task *model.ScheduleTask) (string, error) {
	withinDays := 30
	if raw := strings.TrimSpace(task.TaskParams["within_days"]); raw != "" {
		if d, err := strconv.Atoi(raw); err == nil && d >= 1 && d <= 90 {
			withinDays = d
		}
	}
	hooks := m.getTaskHooks()
	if hooks.SSLRenewer == nil {
		return "", errors.New("SSL renewal hook is not configured")
	}
	return hooks.SSLRenewer(ctx, withinDays)
}

func (m *Manager) SaveSchedule(t model.ScheduleTask, author, source string) (model.ScheduleTask, model.Revision, error) {
	if err := ValidateScheduleTask(&t); err != nil {
		return t, model.Revision{}, err
	}
	if t.ID == "" {
		t.ID = store.NewID("cron")
	}
	var paramsCopy map[string]string
	if len(t.TaskParams) > 0 {
		paramsCopy = make(map[string]string, len(t.TaskParams))
		for k, v := range t.TaskParams {
			paramsCopy[k] = v
		}
	}
	// Strip runtime-only fields from declarative tasks.json so drift never fires on runs.
	decl := model.ScheduleTask{
		ID:         t.ID,
		Name:       strings.TrimSpace(t.Name),
		TaskType:   t.TaskType,
		TaskParams: paramsCopy,
		CronExpr:   strings.TrimSpace(t.CronExpr),
		Command:    strings.TrimSpace(t.Command),
		Enabled:    t.Enabled,
		UpdatedAt:  time.Now().UTC(),
	}
	list, _ := m.loadDeclarativeSchedules()
	replaced := false
	for i := range list {
		if list[i].ID == decl.ID {
			list[i] = decl
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, decl)
	}
	raw, _ := json.MarshalIndent(list, "", "  ")
	rev, err := m.store.AtomicWrite(schedulesRelPath, string(raw)+"\n", store.WriteMeta{
		Target:  "schedule:" + decl.ID,
		Summary: "save schedule " + decl.Name,
		Author:  author,
		Source:  source,
	})
	if decl.Enabled {
		if nr, nErr := NextRun(decl.CronExpr, time.Now().UTC()); nErr == nil {
			decl.NextRunAt = &nr
		}
	}
	return decl, rev, err
}

func (m *Manager) DeleteSchedule(id, author, source string) error {
	list, _ := m.loadDeclarativeSchedules()
	kept := make([]model.ScheduleTask, 0, len(list))
	found := false
	for _, t := range list {
		if t.ID == id {
			found = true
			continue
		}
		kept = append(kept, t)
	}
	if !found {
		return store.ErrNotFound
	}
	raw, _ := json.MarshalIndent(kept, "", "  ")
	_, err := m.store.AtomicWrite(schedulesRelPath, string(raw)+"\n", store.WriteMeta{
		Target:  "schedule:" + id,
		Summary: "delete schedule " + id,
		Author:  author,
		Source:  source,
	})
	m.mu.Lock()
	states := m.loadScheduleStatesLocked()
	delete(states, id)
	_ = m.saveScheduleStatesLocked(states)
	m.mu.Unlock()
	return err
}

func firstNonNil(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

// LoadS3Config returns the stored S3 off-site backup config (never includes secret key material).
func (m *Manager) LoadS3Config() (S3Config, error) {
	return LoadS3Config(m.store)
}

// SaveS3Config validates and persists S3 off-site backup config in backup/s3.json.
func (m *Manager) SaveS3Config(cfg S3Config) (S3Config, error) {
	return SaveS3Config(m.store, cfg)
}

func (m *Manager) s3Client(httpClient *http.Client) (*S3Client, S3Config, error) {
	cfg, err := LoadS3Config(m.store)
	if err != nil {
		return nil, S3Config{}, fmt.Errorf("%w: %v", ErrS3NotConfigured, err)
	}
	if !cfg.Enabled {
		return nil, S3Config{}, fmt.Errorf("%w: S3 off-site backup is disabled", ErrS3NotConfigured)
	}
	if err := ValidateS3Config(&cfg); err != nil {
		return nil, S3Config{}, fmt.Errorf("%w: %v", ErrS3NotConfigured, err)
	}
	secret, err := m.store.GetSecret(cfg.SecretKeyName)
	if err != nil || strings.TrimSpace(secret) == "" {
		return nil, S3Config{}, fmt.Errorf("%w: secret vault entry %q is missing", ErrS3NotConfigured, cfg.SecretKeyName)
	}
	cl, err := NewS3Client(cfg, secret, httpClient)
	if err != nil {
		return nil, S3Config{}, fmt.Errorf("%w: %v", ErrS3NotConfigured, err)
	}
	return cl, cfg, nil
}

func (m *Manager) maybeAutoUploadS3(arch model.BackupArchive) {
	cfg, err := LoadS3Config(m.store)
	if err != nil || !cfg.Enabled || !cfg.AutoUploadS3 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := m.UploadArchiveToS3(ctx, arch.ID, nil); err != nil {
		_ = m.store.AppendAudit(model.AuditEvent{
			Actor:   "system",
			Source:  "backup",
			Action:  "backup.s3_auto_upload",
			Target:  arch.Filename,
			Status:  "error",
			Summary: fmt.Sprintf("auto-upload failed (local archive preserved): %s", err.Error()),
		})
	}
}

// TestS3Connection verifies connectivity and SigV4 credentials via HeadBucket.
func (m *Manager) TestS3Connection(ctx context.Context, httpClient *http.Client) error {
	cl, _, err := m.s3Client(httpClient)
	if err != nil {
		return err
	}
	return cl.TestConnection(ctx)
}

// UploadArchiveToS3 streams an existing local backup archive to the configured S3 bucket.
func (m *Manager) UploadArchiveToS3(ctx context.Context, archiveID string, httpClient *http.Client) (S3Object, error) {
	arch, abs, err := m.findArchive(archiveID)
	if err != nil {
		return S3Object{}, err
	}
	cl, _, err := m.s3Client(httpClient)
	if err != nil {
		return S3Object{}, err
	}
	obj, err := cl.PutFileWithSHA256(ctx, arch.Filename, abs, "application/octet-stream", arch.SHA256)
	if err != nil {
		return S3Object{}, err
	}
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   "system",
		Source:  "backup",
		Action:  "backup.s3_upload",
		Target:  obj.Key,
		Status:  "ok",
		Summary: fmt.Sprintf("uploaded backup archive %s (%d bytes)", arch.Filename, obj.Size),
	})
	return obj, nil
}

// ListS3Archives lists remote objects under the configured S3 prefix.
func (m *Manager) ListS3Archives(ctx context.Context, httpClient *http.Client) ([]S3Object, error) {
	cl, _, err := m.s3Client(httpClient)
	if err != nil {
		return nil, err
	}
	return cl.ListObjectsV2(ctx, "")
}

// PruneS3Archives retains the newest keep remote archives (falling back to cfg.RetentionCount).
func (m *Manager) PruneS3Archives(ctx context.Context, keep int, httpClient *http.Client) ([]string, error) {
	cl, cfg, err := m.s3Client(httpClient)
	if err != nil {
		return nil, err
	}
	if keep <= 0 {
		keep = cfg.RetentionCount
	}
	return cl.PruneRemoteArchives(ctx, keep)
}

// DownloadS3Archive streams a remote S3 object under the configured prefix into dst.
func (m *Manager) DownloadS3Archive(ctx context.Context, key string, dst io.Writer, maxBytes int64, httpClient *http.Client) (int64, error) {
	cl, _, err := m.s3Client(httpClient)
	if err != nil {
		return 0, err
	}
	return cl.GetObject(ctx, key, dst, maxBytes)
}

// DownloadS3ArchiveToFile downloads a remote S3 object into a private temp file under
// backups/archives/ and returns its path, size, SHA-256 hex digest, and cleanup callback.
func (m *Manager) DownloadS3ArchiveToFile(ctx context.Context, key string, httpClient *http.Client) (string, int64, string, func(), error) {
	cl, _, err := m.s3Client(httpClient)
	if err != nil {
		return "", 0, "", nil, err
	}
	if _, err := cl.validateObjectKey(key); err != nil {
		return "", 0, "", nil, err
	}
	dirAbs, err := m.store.SafePath("backups/archives")
	if err != nil {
		return "", 0, "", nil, err
	}
	if err := os.MkdirAll(dirAbs, 0o700); err != nil {
		return "", 0, "", nil, err
	}
	tmp, err := os.CreateTemp(dirAbs, ".s3-dl-*.tmp")
	if err != nil {
		return "", 0, "", nil, err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", 0, "", nil, err
	}
	h := sha256.New()
	n, err := cl.GetObject(ctx, key, io.MultiWriter(tmp, h), s3DefaultMaxDownloadBytes)
	closeErr := tmp.Close()
	if err != nil || closeErr != nil {
		cleanup()
		return "", 0, "", nil, firstNonNil(err, closeErr)
	}
	return tmpPath, n, hex.EncodeToString(h.Sum(nil)), cleanup, nil
}

// DeleteS3Object deletes a remote object under the configured S3 prefix.
func (m *Manager) DeleteS3Object(ctx context.Context, key string, httpClient *http.Client) error {
	cl, _, err := m.s3Client(httpClient)
	if err != nil {
		return err
	}
	return cl.DeleteObject(ctx, key)
}

// S3RestoreResult describes the outcome of a dry-run or live restore from S3.
type S3RestoreResult struct {
	Key           string               `json:"key"`
	DryRun        bool                 `json:"dry_run"`
	Encrypted     bool                 `json:"encrypted"`
	SizeBytes     int64                `json:"size_bytes"`
	SHA256        string               `json:"sha256"`
	FileCount     int                  `json:"file_count"`
	Files         []string             `json:"files,omitempty"`
	Restored      int                  `json:"restored"`
	SafetyArchive *model.BackupArchive `json:"safety_archive,omitempty"`
}

// RestoreFromS3 downloads an archive from S3 into a temporary file, verifies its
// format and tar entries, and either previews (dryRun=true) or restores it with a
// pre-restore safety snapshot.
func (m *Manager) RestoreFromS3(ctx context.Context, key string, dryRun bool) (S3RestoreResult, error) {
	return m.RestoreFromS3WithOptions(ctx, key, "", dryRun, "system", "s3-restore", nil)
}

// RestoreFromS3WithOptions is the full form of RestoreFromS3 allowing explicit
// passphrase, audit attribution, and HTTP client injection for tests.
func (m *Manager) RestoreFromS3WithOptions(ctx context.Context, key, passphrase string, dryRun bool, author, source string, httpClient *http.Client) (S3RestoreResult, error) {
	tmpPath, sizeBytes, shaHex, cleanup, err := m.DownloadS3ArchiveToFile(ctx, key, httpClient)
	if err != nil {
		return S3RestoreResult{}, err
	}
	defer cleanup()

	encrypted, err := detectArchiveFormat(tmpPath)
	if err != nil {
		return S3RestoreResult{}, err
	}
	effectivePass := strings.TrimSpace(passphrase)
	if encrypted && effectivePass == "" {
		effectivePass = m.resolveScheduledPassphrase()
	}
	if encrypted && effectivePass == "" {
		return S3RestoreResult{}, errors.New("encrypted S3 archive requires backup_passphrase secret")
	}

	base := filepath.Base(key)
	arch := model.BackupArchive{
		ID:        "s3:" + base,
		Filename:  base,
		SizeBytes: sizeBytes,
		SHA256:    shaHex,
		Encrypted: encrypted,
	}

	if dryRun {
		r1, close1, err := openArchiveTarGzReader(arch, tmpPath, effectivePass)
		if err != nil {
			return S3RestoreResult{}, err
		}
		files, valErr := m.validateTarGzStream(r1)
		close1()
		if valErr != nil {
			return S3RestoreResult{}, valErr
		}
		return S3RestoreResult{
			Key:       key,
			DryRun:    true,
			Encrypted: encrypted,
			SizeBytes: sizeBytes,
			SHA256:    shaHex,
			FileCount: len(files),
			Files:     files,
		}, nil
	}

	// Single-pass verify + decrypt + gunzip + tar validate + stage to temp dir.
	staged, files, stageCleanup, err := m.stageValidatedArchive(arch, tmpPath, effectivePass)
	if err != nil {
		return S3RestoreResult{}, err
	}
	defer stageCleanup()

	res := S3RestoreResult{
		Key:       key,
		DryRun:    false,
		Encrypted: encrypted,
		SizeBytes: sizeBytes,
		SHA256:    shaHex,
		FileCount: len(files),
		Files:     files,
	}

	// Safety pre-restore backup runs only after staging passes every check.
	safety, err := m.RunBackup(effectivePass, "pre-restore", author, source)
	if err != nil {
		return res, fmt.Errorf("create safety pre-restore backup: %w", err)
	}
	res.SafetyArchive = &safety

	restored, err := m.commitStagedRestore(arch, staged, author, source)
	res.Restored = restored
	if err != nil {
		return res, err
	}
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "backup.s3_restore",
		Target:  key,
		Status:  "ok",
		Summary: fmt.Sprintf("restored %d files from S3 %s (safety backup=%s)", restored, key, safety.Filename),
	})
	return res, nil
}

func detectArchiveFormat(absPath string) (encrypted bool, err error) {
	f, err := os.Open(absPath)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var hdr [8]byte
	n, err := io.ReadFull(f, hdr[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, errors.New("downloaded S3 archive is empty or unreadable")
	}
	if n >= 8 && (string(hdr[:8]) == encMagicV2 || string(hdr[:8]) == encMagicV1) {
		return true, nil
	}
	if n >= 2 && hdr[0] == 0x1f && hdr[1] == 0x8b {
		return false, nil
	}
	return false, errors.New("unsupported S3 archive format (expected gzip .tar.gz or KEELENC1/KEELENC2 .kenc)")
}

type limitedOutputBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedOutputBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	remain := l.max - l.buf.Len()
	if remain <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		l.buf.Write(p[:remain])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedOutputBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Bytes()
}
