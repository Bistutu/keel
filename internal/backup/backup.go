package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/auth"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

const (
	policiesRelPath  = "backups/policies.json"
	archivesIndexRel = "backups/archives.json"
	schedulesRelPath = "schedules/tasks.json"
	encMagic         = "KEELENC1"
	encIterations    = 120_000
)

var cronFieldRe = regexp.MustCompile(`^[0-9*,/-]+$`)

type Manager struct {
	store  *store.Store
	mu     sync.Mutex
	stopCh chan struct{}
	once   sync.Once
}

func New(st *store.Store) *Manager {
	return &Manager{store: st, stopCh: make(chan struct{})}
}

// StartScheduler runs due backup policies (with retention pruning) and cron tasks every minute.
func (m *Manager) StartScheduler() {
	go func() {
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

func (m *Manager) Close() {
	m.once.Do(func() { close(m.stopCh) })
}

func (m *Manager) runDueJobs(now time.Time) {
	policies, _ := m.ListPolicies()
	for _, p := range policies {
		if !p.Enabled || p.ScheduleCron == "" {
			continue
		}
		if CronMatches(p.ScheduleCron, now) {
			if _, err := m.RunBackup("", p.ID, "scheduler", "system"); err == nil && p.RetentionCount > 0 {
				m.pruneArchives(p.ID, p.RetentionCount)
			}
		}
	}
	tasks, _ := m.ListSchedules()
	for _, t := range tasks {
		if !t.Enabled || !CronMatches(t.CronExpr, now) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, _ = m.RunScheduleNow(ctx, t.ID, "scheduler", "system")
		cancel()
	}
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
	raw, err := m.store.ReadFile(archivesIndexRel)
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

func (m *Manager) RunBackup(passphrase, policyID, author, source string) (model.BackupArchive, error) {
	include := []string{"sites", "reverse-proxy", "stacks", "services", "firewall", "schedules", "settings"}
	policies, _ := m.ListPolicies()
	for _, p := range policies {
		if p.ID == policyID && len(p.IncludePaths) > 0 {
			include = p.IncludePaths
			break
		}
	}

	tarGz, err := m.createTarGz(include)
	if err != nil {
		return model.BackupArchive{}, err
	}
	encrypted := false
	payload := tarGz
	ext := ".tar.gz"
	if strings.TrimSpace(passphrase) != "" {
		payload, err = encryptAESGCM(tarGz, passphrase)
		if err != nil {
			return model.BackupArchive{}, err
		}
		encrypted = true
		ext = ".tar.gz.kenc"
	}

	id := store.NewID("bkp")
	filename := fmt.Sprintf("keel-backup-%s-%s%s", time.Now().UTC().Format("20060102-150405"), id[len(id)-6:], ext)
	rel := "backups/archives/" + filename
	abs, err := m.store.SafePath(rel)
	if err != nil {
		return model.BackupArchive{}, err
	}
	if err := os.WriteFile(abs, payload, 0o600); err != nil {
		return model.BackupArchive{}, err
	}
	sum := sha256.Sum256(payload)
	arch := model.BackupArchive{
		ID:        id,
		PolicyID:  policyID,
		Filename:  filename,
		SizeBytes: int64(len(payload)),
		SHA256:    hex.EncodeToString(sum[:]),
		Encrypted: encrypted,
		CreatedAt: time.Now().UTC(),
		Verified:  true,
	}
	list, _ := m.ListArchives()
	list = append([]model.BackupArchive{arch}, list...)
	_ = m.saveArchiveIndex(list)
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "backup.run",
		Target:  filename,
		Status:  "ok",
		Summary: fmt.Sprintf("created backup %s (encrypted=%v, %d bytes)", filename, encrypted, len(payload)),
	})
	return arch, nil
}

func (m *Manager) VerifyArchive(id, passphrase string) (bool, string, error) {
	arch, abs, err := m.findArchive(id)
	if err != nil {
		return false, "", err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return false, "", err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != arch.SHA256 {
		return false, "SHA-256 checksum mismatch", nil
	}
	tarGz := data
	if arch.Encrypted {
		if strings.TrimSpace(passphrase) == "" {
			return false, "encrypted archive requires passphrase to verify", nil
		}
		tarGz, err = decryptAESGCM(data, passphrase)
		if err != nil {
			return false, "decryption failed: invalid passphrase or corrupted archive", nil
		}
	}
	count, err := countTarGzEntries(tarGz)
	if err != nil {
		return false, "invalid tar.gz payload: " + err.Error(), nil
	}
	return true, fmt.Sprintf("verified OK (%d files, SHA-256 matched)", count), nil
}

func (m *Manager) PreviewRestore(id, passphrase string) (model.RestorePreview, error) {
	arch, abs, err := m.findArchive(id)
	if err != nil {
		return model.RestorePreview{}, err
	}
	tarGz, err := readArchiveTarGz(arch, abs, passphrase)
	if err != nil {
		return model.RestorePreview{}, err
	}
	files, err := listTarGzEntries(tarGz)
	if err != nil {
		return model.RestorePreview{}, err
	}
	return model.RestorePreview{
		ArchiveID:  arch.ID,
		Filename:   arch.Filename,
		FileCount:  len(files),
		Files:      files,
		Encrypted:  arch.Encrypted,
		SafetyNote: "恢复前会自动创建一个当前配置的回滚快照备份，且拒绝任何越界路径（防 tar slip）。",
	}, nil
}

// RestoreArchive snapshots current state first, verifies every tar path against DataDir,
// then restores files atomically and syncs the drift manifest.
func (m *Manager) RestoreArchive(id, passphrase, author, source string) (int, model.BackupArchive, error) {
	arch, abs, err := m.findArchive(id)
	if err != nil {
		return 0, model.BackupArchive{}, err
	}
	tarGz, err := readArchiveTarGz(arch, abs, passphrase)
	if err != nil {
		return 0, model.BackupArchive{}, err
	}
	// Safety pre-restore backup so restore itself is fully reversible.
	safety, err := m.RunBackup("", "pre-restore", author, source)
	if err != nil {
		return 0, model.BackupArchive{}, fmt.Errorf("create safety pre-restore backup: %w", err)
	}
	gr, err := gzip.NewReader(bytes.NewReader(tarGz))
	if err != nil {
		return 0, safety, err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	restored := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return restored, safety, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		rel := filepath.ToSlash(filepath.Clean(hdr.Name))
		if strings.HasPrefix(rel, "auth/") || strings.HasPrefix(rel, "backups/archives/") || strings.HasPrefix(rel, "..") || strings.HasPrefix(rel, "/") {
			return restored, safety, fmt.Errorf("unsafe archive entry rejected: %q", hdr.Name)
		}
		if _, err := m.store.SafePath(rel); err != nil {
			return restored, safety, fmt.Errorf("unsafe archive entry rejected: %q", hdr.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, 16<<20))
		if err != nil {
			return restored, safety, err
		}
		if strings.HasSuffix(rel, ".env") {
			if err := m.store.WritePrivate(rel, string(data)); err != nil {
				return restored, safety, err
			}
		} else {
			if _, err := m.store.AtomicWrite(rel, string(data), store.WriteMeta{
				Target:  "restore:" + arch.ID,
				Summary: "restore " + rel + " from " + arch.Filename,
				Author:  author,
				Source:  source,
			}); err != nil {
				return restored, safety, err
			}
		}
		restored++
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

func readArchiveTarGz(arch model.BackupArchive, abs, passphrase string) ([]byte, error) {
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != arch.SHA256 {
		return nil, errors.New("SHA-256 checksum mismatch")
	}
	if !arch.Encrypted {
		return data, nil
	}
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("encrypted archive requires passphrase")
	}
	return decryptAESGCM(data, passphrase)
}

func listTarGzEntries(data []byte) ([]string, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	var files []string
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
			files = append(files, hdr.Name)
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
	list, _ := m.ListArchives()
	kept := make([]model.BackupArchive, 0, len(list))
	for _, a := range list {
		if a.ID != id {
			kept = append(kept, a)
		}
	}
	_ = m.saveArchiveIndex(kept)
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "backup.delete",
		Target:  arch.Filename,
		Status:  "ok",
		Summary: "deleted backup archive " + arch.Filename,
	})
	return nil
}

func (m *Manager) findArchive(id string) (model.BackupArchive, string, error) {
	list, err := m.ListArchives()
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

func (m *Manager) saveArchiveIndex(list []model.BackupArchive) error {
	raw, _ := json.MarshalIndent(list, "", "  ")
	return m.store.WritePrivate(archivesIndexRel, string(raw)+"\n")
}

func (m *Manager) createTarGz(includePaths []string) ([]byte, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, inc := range includePaths {
		inc = strings.TrimSpace(inc)
		if inc == "" || strings.HasPrefix(inc, "backups/archives") || strings.HasPrefix(inc, "auth") {
			continue
		}
		abs, err := m.store.SafePath(inc)
		if err != nil {
			continue
		}
		if _, err := os.Stat(abs); err != nil {
			continue
		}
		_ = filepath.WalkDir(abs, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil {
				return nil
			}
			rel, rErr := filepath.Rel(m.store.DataDir(), p)
			if rErr != nil {
				return nil
			}
			hdr, hErr := tar.FileInfoHeader(info, "")
			if hErr != nil {
				return nil
			}
			hdr.Name = filepath.ToSlash(rel)
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, fErr := os.Open(p)
			if fErr != nil {
				return nil
			}
			defer f.Close()
			_, err = io.Copy(tw, f)
			return err
		})
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func countTarGzEntries(data []byte) (int, error) {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	count := 0
	for {
		_, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return count, nil
		}
		if err != nil {
			return 0, err
		}
		count++
	}
}

func encryptAESGCM(plaintext []byte, passphrase string) ([]byte, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	key := auth.PBKDF2SHA256([]byte(passphrase), salt[:], encIterations, 32)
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
	ct := gcm.Seal(nil, nonce, plaintext, []byte(encMagic))
	var out bytes.Buffer
	out.WriteString(encMagic)
	out.Write(salt[:])
	out.Write(nonce)
	out.Write(ct)
	return out.Bytes(), nil
}

func decryptAESGCM(blob []byte, passphrase string) ([]byte, error) {
	minLen := len(encMagic) + 16 + 12 + 16
	if len(blob) < minLen || string(blob[:len(encMagic)]) != encMagic {
		return nil, errors.New("invalid encrypted backup header")
	}
	off := len(encMagic)
	salt := blob[off : off+16]
	off += 16
	key := auth.PBKDF2SHA256([]byte(passphrase), salt, encIterations, 32)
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
	return gcm.Open(nil, nonce, blob[off:], []byte(encMagic))
}

// ---- Schedules ----

func ValidateCron(expr string) error {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return fmt.Errorf("cron expression %q must have 5 fields", expr)
	}
	for _, f := range fields {
		if !cronFieldRe.MatchString(f) {
			return fmt.Errorf("invalid cron field %q", f)
		}
	}
	return nil
}

// CronMatches checks whether a standard 5-field cron expression matches timestamp t.
func CronMatches(expr string, t time.Time) bool {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return false
	}
	return matchCronField(fields[0], t.Minute(), 0, 59) &&
		matchCronField(fields[1], t.Hour(), 0, 23) &&
		matchCronField(fields[2], t.Day(), 1, 31) &&
		matchCronField(fields[3], int(t.Month()), 1, 12) &&
		matchCronField(fields[4], int(t.Weekday()), 0, 6)
}

func matchCronField(field string, val, min, max int) bool {
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		step := 1
		if base, stepStr, hasStep := strings.Cut(part, "/"); hasStep {
			n, err := strconv.Atoi(stepStr)
			if err != nil || n <= 0 {
				return false
			}
			step = n
			part = base
		}
		start, end := min, max
		if part != "*" {
			if aStr, bStr, isRange := strings.Cut(part, "-"); isRange {
				a, err1 := strconv.Atoi(aStr)
				b, err2 := strconv.Atoi(bStr)
				if err1 != nil || err2 != nil {
					return false
				}
				start, end = a, b
			} else {
				n, err := strconv.Atoi(part)
				if err != nil {
					return false
				}
				start, end = n, n
			}
		}
		if val >= start && val <= end && (val-start)%step == 0 {
			return true
		}
	}
	return false
}

// RunScheduleNow executes a saved scheduled task safely (without shell concatenation for single-binary args).
func (m *Manager) RunScheduleNow(ctx context.Context, id, actor, source string) (string, error) {
	list, err := m.ListSchedules()
	if err != nil {
		return "", err
	}
	idx := -1
	for i := range list {
		if list[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", store.ErrNotFound
	}
	task := list[idx]
	now := time.Now().UTC()
	task.LastRunAt = &now

	var outStr string
	var runErr error
	fields := strings.Fields(task.Command)
	if len(fields) == 2 && fields[0] == "keel" && fields[1] == "backup" {
		arch, err := m.RunBackup("", "schedule:"+task.ID, actor, source)
		runErr = err
		if err == nil {
			outStr = "created backup " + arch.Filename
		}
	} else if len(fields) > 0 && !strings.ContainsAny(task.Command, ";|&`$><") {
		runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(runCtx, fields[0], fields[1:]...)
		cmd.Dir = m.store.DataDir()
		out, err := cmd.CombinedOutput()
		runErr = err
		outStr = strings.TrimSpace(string(out))
		if len(outStr) > 2048 {
			outStr = outStr[:2048] + "..."
		}
	} else {
		runErr = errors.New("scheduled command contains disallowed shell metacharacters")
	}

	if runErr != nil {
		task.LastStatus = "error"
		if outStr == "" {
			outStr = runErr.Error()
		}
	} else {
		task.LastStatus = "ok"
	}
	task.UpdatedAt = now
	list[idx] = task
	raw, _ := json.MarshalIndent(list, "", "  ")
	_ = m.store.WritePrivate(schedulesRelPath, string(raw)+"\n")
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   actor,
		Source:  source,
		Action:  "schedule.run",
		Target:  task.Name,
		Status:  task.LastStatus,
		Summary: outStr,
	})
	return outStr, runErr
}

func (m *Manager) ListSchedules() ([]model.ScheduleTask, error) {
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

func (m *Manager) SaveSchedule(t model.ScheduleTask, author, source string) (model.ScheduleTask, model.Revision, error) {
	if strings.TrimSpace(t.Name) == "" {
		return t, model.Revision{}, errors.New("schedule name is required")
	}
	if err := ValidateCron(t.CronExpr); err != nil {
		return t, model.Revision{}, err
	}
	if strings.TrimSpace(t.Command) == "" || strings.ContainsAny(t.Command, "\r\n") {
		return t, model.Revision{}, errors.New("single-line command is required")
	}
	if t.ID == "" {
		t.ID = store.NewID("cron")
	}
	t.UpdatedAt = time.Now().UTC()
	list, _ := m.ListSchedules()
	replaced := false
	for i := range list {
		if list[i].ID == t.ID {
			list[i] = t
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, t)
	}
	raw, _ := json.MarshalIndent(list, "", "  ")
	rev, err := m.store.AtomicWrite(schedulesRelPath, string(raw)+"\n", store.WriteMeta{
		Target:  "schedule:" + t.ID,
		Summary: "save schedule " + t.Name,
		Author:  author,
		Source:  source,
	})
	return t, rev, err
}

func (m *Manager) DeleteSchedule(id, author, source string) error {
	list, _ := m.ListSchedules()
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
	return err
}
