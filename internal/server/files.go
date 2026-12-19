package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/store"
)

const (
	maxFileEditBytes    = 2 << 20   // 2 MiB text edit/read cap
	maxFileUploadBytes  = 32 << 20  // 32 MiB upload cap
	maxArchiveBytes     = 256 << 20 // 256 MiB archive/extract cap
	maxExtractFileBytes = 64 << 20  // 64 MiB single extracted file cap
	maxExtractEntries   = 10000
	maxRemoteFetchBytes = 64 << 20 // 64 MiB remote URL fetch cap
	maxBatchItems       = 200
	maxFileSearchHits   = 100
	maxFileSearchFiles  = 4000
	maxFileSearchDepth  = 8
	fileTrashDir        = ".keel-trash"
)

type fileRoot struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Path     string `json:"path"`
	IsData   bool   `json:"is_data"`
	Writable bool   `json:"writable"`
}

func (s *Server) fileRoots() []fileRoot {
	roots := []fileRoot{
		{
			ID:       "data",
			Label:    "Keel Data",
			Path:     s.store.DataDir(),
			IsData:   true,
			Writable: true,
		},
	}
	settings, err := s.store.LoadSettings()
	if err != nil {
		return roots
	}
	for i, raw := range settings.FileRoots {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			continue
		}
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil {
			continue
		}
		info, err := os.Stat(realPath)
		if err != nil || !info.IsDir() {
			continue
		}
		if realPath == s.store.DataDir() {
			continue
		}
		id := fmt.Sprintf("root-%d", i+1)
		roots = append(roots, fileRoot{
			ID:       id,
			Label:    filepath.Base(realPath),
			Path:     realPath,
			IsData:   false,
			Writable: true,
		})
	}
	return roots
}

func (s *Server) resolveRoot(rootID string) (fileRoot, error) {
	rootID = strings.TrimSpace(rootID)
	if rootID == "" || rootID == "data" {
		return fileRoot{
			ID:       "data",
			Label:    "Keel Data",
			Path:     s.store.DataDir(),
			IsData:   true,
			Writable: true,
		}, nil
	}
	for _, r := range s.fileRoots() {
		if r.ID == rootID {
			return r, nil
		}
	}
	return fileRoot{}, store.ErrNotFound
}

// resolveJailedPath canonicalizes rel and guarantees the deepest existing ancestor
// does not escape root.Path via .., absolute paths, NUL bytes, or symlinks.
func resolveJailedPath(root fileRoot, rel string) (norm string, abs string, err error) {
	norm, err = store.CanonicalRel(rel)
	if err != nil {
		return "", "", err
	}
	if norm == "" {
		return "", root.Path, nil
	}
	candidate := filepath.Join(root.Path, filepath.FromSlash(norm))
	relCheck, rErr := filepath.Rel(root.Path, candidate)
	if rErr != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", "", store.ErrPathEscape
	}
	probe := candidate
	var tail []string
	for {
		_, lstatErr := os.Lstat(probe)
		if lstatErr == nil {
			resolved, evalErr := filepath.EvalSymlinks(probe)
			if evalErr != nil {
				return "", "", store.ErrPathEscape
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			rr, err := filepath.Rel(root.Path, resolved)
			if err != nil || rr == ".." || strings.HasPrefix(rr, ".."+string(filepath.Separator)) {
				return "", "", store.ErrPathEscape
			}
			return norm, resolved, nil
		}
		if !errors.Is(lstatErr, os.ErrNotExist) {
			return "", "", lstatErr
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", "", store.ErrPathEscape
		}
		tail = append(tail, filepath.Base(probe))
		probe = parent
	}
}

func (s *Server) handleFileRoots(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	roots := s.fileRoots()
	out := make([]map[string]any, 0, len(roots))
	for _, rt := range roots {
		out = append(out, map[string]any{
			"id":       rt.ID,
			"label":    rt.Label,
			"is_data":  rt.IsData,
			"writable": rt.Writable,
		})
	}
	writeOK(w, http.StatusOK, out)
}

func (s *Server) handleListFiles(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, r.URL.Query().Get("path"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if root.IsData && norm != "" && store.IsProtectedRel(norm) {
		writeErr(w, http.StatusForbidden, "path_protected", "protected internal directory cannot be listed")
		return
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeOK(w, http.StatusOK, []model.FileEntry{})
			return
		}
		writeStoreErr(w, err)
		return
	}
	out := make([]model.FileEntry, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if norm == "" && name == fileTrashDir {
			continue
		}
		if root.IsData && norm == "" && (name == ".git" || name == "auth" || name == "secrets" || name == "revisions") {
			continue
		}
		if root.IsData && name == ".git" {
			continue
		}
		relPath := name
		if norm != "" {
			relPath = norm + "/" + name
		}
		if root.IsData && store.IsProtectedRel(relPath) && name != "plans" && name != "audit" {
			// Hide internal credential/vault/key subtrees while letting policy flags clarify read-only views.
			if strings.HasPrefix(relPath, "auth") || strings.HasPrefix(relPath, "secrets") || strings.HasPrefix(relPath, "revisions") || strings.HasPrefix(relPath, ".git") {
				continue
			}
		}
		info, iErr := e.Info()
		if iErr != nil {
			continue
		}
		out = append(out, model.FileEntry{
			Path:      relPath,
			Name:      name,
			IsDir:     e.IsDir(),
			SizeBytes: info.Size(),
			Mode:      fmt.Sprintf("%04o", info.Mode().Perm()),
			ModTime:   info.ModTime().UTC(),
			Protected: root.IsData && store.IsProtectedRel(relPath),
			Secret:    root.IsData && store.IsSecretRel(relPath),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeOK(w, http.StatusOK, out)
}

func (s *Server) handleFileStat(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, r.URL.Query().Get("path"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if root.IsData && norm != "" && store.IsProtectedRel(norm) {
		writeErr(w, http.StatusForbidden, "path_protected", "protected internal path cannot be inspected")
		return
	}
	info, err := os.Stat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "not_found", "file not found")
			return
		}
		writeStoreErr(w, err)
		return
	}
	isSecret := root.IsData && store.IsSecretRel(norm)
	isProtected := root.IsData && store.IsProtectedRel(norm)
	stat := model.FileStat{
		Path:      norm,
		Name:      info.Name(),
		IsDir:     info.IsDir(),
		SizeBytes: info.Size(),
		Mode:      fmt.Sprintf("%04o", info.Mode().Perm()),
		Protected: isProtected,
		Secret:    isSecret,
		Editable:  !info.IsDir() && !isProtected && !isSecret && info.Size() <= maxFileEditBytes,
		ModTime:   info.ModTime().UTC(),
	}
	if !info.IsDir() && info.Size() <= maxFileEditBytes && (!isSecret || auth.ScopeAllows(id.Scope, model.ScopeReadSensitive)) {
		if data, rErr := os.ReadFile(abs); rErr == nil {
			stat.Binary = isBinaryData(data)
			stat.Editable = stat.Editable && !stat.Binary
			sum := sha256.Sum256(data)
			stat.SHA256 = hex.EncodeToString(sum[:])
		}
	}
	writeOK(w, http.StatusOK, stat)
}

func (s *Server) handleReadFile(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, r.URL.Query().Get("path"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" {
		writeErr(w, http.StatusBadRequest, "invalid_path", "file path is required")
		return
	}
	if root.IsData && store.IsProtectedRel(norm) || isTrashRel(norm) {
		writeErr(w, http.StatusForbidden, "path_protected", "protected internal file cannot be read via file manager")
		return
	}
	isSecret := store.IsSecretRel(norm)
	if isSecret {
		if strings.HasSuffix(strings.ToLower(norm), ".key") || strings.HasSuffix(strings.ToLower(norm), ".kenc") {
			writeErr(w, http.StatusForbidden, "path_protected", "private keys and encrypted archives cannot be read via file manager")
			return
		}
		if !auth.ScopeAllows(id.Scope, model.ScopeReadSensitive) {
			writeErr(w, http.StatusForbidden, "scope_denied", "reading secret files requires read_sensitive scope")
			return
		}
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor:   actorOf(id),
			Source:  id.Kind,
			Action:  "file.read_secret",
			Target:  root.ID + ":" + norm,
			Status:  "ok",
			Summary: "read sensitive file content",
		})
	}
	info, err := os.Stat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "not_found", "file not found")
			return
		}
		writeStoreErr(w, err)
		return
	}
	if info.IsDir() {
		writeErr(w, http.StatusBadRequest, "invalid_path", "path is a directory")
		return
	}
	truncated := info.Size() > maxFileEditBytes
	f, err := os.Open(abs)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileEditBytes))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	binary := isBinaryData(data)
	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	mt := mime.TypeByExtension(filepath.Ext(norm))
	if mt == "" {
		if binary {
			mt = "application/octet-stream"
		} else {
			mt = "text/plain; charset=utf-8"
		}
	}
	content := ""
	if !binary {
		content = string(data)
	}
	writeOK(w, http.StatusOK, map[string]any{
		"root":       root.ID,
		"path":       norm,
		"content":    content,
		"sha256":     shaHex,
		"size_bytes": info.Size(),
		"mime":       mt,
		"syntax":     detectSyntax(norm),
		"readonly":   truncated || binary || (root.IsData && !store.IsEditableRel(norm)),
		"truncated":  truncated,
		"binary":     binary,
	})
}

func (s *Server) handlePreviewFile(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root    string `json:"root"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, req.Path)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" || (root.IsData && !store.IsEditableRel(norm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "protected or secret file cannot be edited via generic file manager")
		return
	}
	var before string
	if raw, rErr := os.ReadFile(abs); rErr == nil {
		if len(raw) > maxFileEditBytes {
			writeErr(w, http.StatusRequestEntityTooLarge, "payload_too_large", "existing file exceeds 2 MiB edit limit")
			return
		}
		before = string(raw)
	}
	writeOK(w, http.StatusOK, model.PreviewResult{
		Valid:      true,
		TargetPath: norm,
		Before:     before,
		After:      req.Content,
		Diff:       diff.Unified(norm, before, req.Content, 3),
		Risk:       "medium",
	})
}

func (s *Server) handleWriteFile(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root           string `json:"root"`
		Path           string `json:"path"`
		Content        string `json:"content"`
		ExpectedSHA256 string `json:"expected_sha256"`
		Summary        string `json:"summary"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if len(req.Content) > maxFileEditBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "payload_too_large", "file content exceeds 2 MiB limit")
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, req.Path)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" || isTrashRel(norm) || (root.IsData && !store.IsEditableRel(norm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "protected or secret file cannot be modified via generic file manager")
		return
	}
	if !root.IsData && store.IsSecretRel(norm) {
		writeErr(w, http.StatusForbidden, "path_protected", "secret files cannot be modified via generic file manager")
		return
	}
	if exp := strings.TrimSpace(req.ExpectedSHA256); exp != "" {
		if raw, rErr := os.ReadFile(abs); rErr == nil {
			sum := sha256.Sum256(raw)
			cur := hex.EncodeToString(sum[:])
			if !strings.EqualFold(cur, exp) {
				writeErr(w, http.StatusConflict, "revision_conflict", "file changed on disk since it was loaded; refresh and retry")
				return
			}
		} else if errors.Is(rErr, os.ErrNotExist) {
			writeErr(w, http.StatusConflict, "revision_conflict", "expected existing file was removed on disk")
			return
		}
	}
	if root.IsData {
		summary := strings.TrimSpace(req.Summary)
		if summary == "" {
			summary = "edit file " + norm
		}
		rev, err := s.store.AtomicWrite(norm, req.Content, store.WriteMeta{
			Target:  "file:" + norm,
			Summary: summary,
			Author:  actorOf(id),
			Source:  id.Kind,
		})
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeOK(w, http.StatusOK, map[string]any{
			"revision": rev,
			"sha256":   rev.SHA256,
			"path":     norm,
			"root":     root.ID,
		})
		return
	}
	if err := writeAtomicDisk(abs, []byte(req.Content), 0o640); err != nil {
		writeStoreErr(w, err)
		return
	}
	sum := sha256.Sum256([]byte(req.Content))
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "file.write",
		Target:  root.ID + ":" + norm,
		Status:  "ok",
		Summary: "updated external root file",
	})
	writeOK(w, http.StatusOK, map[string]any{
		"root":   root.ID,
		"path":   norm,
		"sha256": hex.EncodeToString(sum[:]),
	})
}

func (s *Server) handleFileMkdir(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root string `json:"root"`
		Path string `json:"path"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, req.Path)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" || (root.IsData && store.IsProtectedRel(norm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot create directory under protected path")
		return
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "file.mkdir",
		Target:  root.ID + ":" + norm,
		Status:  "ok",
		Summary: "created directory " + norm,
	})
	writeOK(w, http.StatusCreated, map[string]any{"root": root.ID, "path": norm})
}

func (s *Server) handleFileRename(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root string `json:"root"`
		From string `json:"from"`
		To   string `json:"to"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	fromNorm, fromAbs, err := resolveJailedPath(root, req.From)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	toNorm, toAbs, err := resolveJailedPath(root, req.To)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if fromNorm == "" || toNorm == "" {
		writeErr(w, http.StatusBadRequest, "invalid_path", "both source and destination paths are required")
		return
	}
	if root.IsData && (store.IsProtectedRel(fromNorm) || store.IsProtectedRel(toNorm) || store.IsSecretRel(fromNorm) || store.IsSecretRel(toNorm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot rename protected or secret paths")
		return
	}
	if err := os.MkdirAll(filepath.Dir(toAbs), 0o750); err != nil {
		writeStoreErr(w, err)
		return
	}
	if _, statErr := os.Lstat(toAbs); statErr == nil {
		writeErr(w, http.StatusConflict, "already_exists", "destination already exists")
		return
	}
	if err := os.Rename(fromAbs, toAbs); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "file.rename",
		Target:  root.ID + ":" + fromNorm,
		Status:  "ok",
		Summary: fmt.Sprintf("renamed %s -> %s", fromNorm, toNorm),
	})
	writeOK(w, http.StatusOK, map[string]any{"root": root.ID, "from": fromNorm, "to": toNorm})
}

func (s *Server) handleFileChmod(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root string `json:"root"`
		Path string `json:"path"`
		Mode string `json:"mode"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	modeStr := strings.TrimSpace(req.Mode)
	if len(modeStr) < 3 || len(modeStr) > 4 {
		writeErr(w, http.StatusBadRequest, "validation_failed", "mode must be a 3 or 4 digit octal permission like 0640")
		return
	}
	val, err := strconv.ParseUint(modeStr, 8, 32)
	if err != nil || val > 0o777 {
		writeErr(w, http.StatusBadRequest, "validation_failed", "mode must be between 0000 and 0777 (setuid/setgid/sticky disallowed)")
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, req.Path)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" || (root.IsData && store.IsProtectedRel(norm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot chmod protected path")
		return
	}
	if err := os.Chmod(abs, fs.FileMode(val)); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "file.chmod",
		Target:  root.ID + ":" + norm,
		Status:  "ok",
		Summary: fmt.Sprintf("chmod %04o %s", val, norm),
	})
	writeOK(w, http.StatusOK, map[string]any{"root": root.ID, "path": norm, "mode": fmt.Sprintf("%04o", val)})
}

func (s *Server) handleFileDelete(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, r.URL.Query().Get("path"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot delete root directory")
		return
	}
	if isTrashRel(norm) || (root.IsData && (store.IsProtectedRel(norm) || isTopLevelSystemDir(norm))) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot delete protected or top-level system path")
		return
	}
	info, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "not_found", "file not found")
			return
		}
		writeStoreErr(w, err)
		return
	}
	recursive := r.URL.Query().Get("recursive") == "true" || r.URL.Query().Get("recursive") == "1"
	if info.IsDir() {
		if recursive {
			if err := os.RemoveAll(abs); err != nil {
				writeStoreErr(w, err)
				return
			}
		} else {
			if err := os.Remove(abs); err != nil {
				writeErr(w, http.StatusConflict, "bad_request", "directory is not empty; pass recursive=true")
				return
			}
		}
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor:   actorOf(id),
			Source:  id.Kind,
			Action:  "file.delete",
			Target:  root.ID + ":" + norm,
			Status:  "ok",
			Summary: "deleted directory " + norm,
		})
		writeOK(w, http.StatusOK, map[string]any{"deleted": norm, "root": root.ID})
		return
	}
	if root.IsData && !store.IsSecretRel(norm) {
		rev, dErr := s.store.DeleteFile(norm, store.WriteMeta{
			Target:  "file:" + norm,
			Summary: "delete file " + norm,
			Author:  actorOf(id),
			Source:  id.Kind,
		})
		if dErr != nil {
			writeStoreErr(w, dErr)
			return
		}
		writeOK(w, http.StatusOK, map[string]any{"deleted": norm, "root": root.ID, "revision": rev})
		return
	}
	if err := os.Remove(abs); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "file.delete",
		Target:  root.ID + ":" + norm,
		Status:  "ok",
		Summary: "deleted file " + norm,
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": norm, "root": root.ID})
}

func (s *Server) handleFileUpload(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFileUploadBytes+1024*1024)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_upload", "failed to parse multipart upload (max 32 MiB)")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	root, err := s.resolveRoot(r.FormValue("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	dirRel := r.FormValue("path")
	if dirRel == "" {
		dirRel = r.FormValue("dir")
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_upload", "multipart field 'file' is required")
		return
	}
	defer f.Close()
	name := filepath.Base(strings.ReplaceAll(hdr.Filename, "\\", "/"))
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, 0) {
		writeErr(w, http.StatusBadRequest, "invalid_path", "invalid upload filename")
		return
	}
	targetRel := name
	if strings.TrimSpace(dirRel) != "" {
		targetRel = strings.TrimSuffix(dirRel, "/") + "/" + name
	}
	norm, abs, err := resolveJailedPath(root, targetRel)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if root.IsData && !store.IsEditableRel(norm) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot upload into protected or secret path")
		return
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		writeStoreErr(w, err)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(abs), ".keel-up-*")
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(f, maxFileUploadBytes+1))
	if err != nil {
		_ = tmp.Close()
		writeStoreErr(w, err)
		return
	}
	if n > maxFileUploadBytes {
		_ = tmp.Close()
		writeErr(w, http.StatusRequestEntityTooLarge, "payload_too_large", "uploaded file exceeds 32 MiB limit")
		return
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		writeStoreErr(w, err)
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		writeStoreErr(w, err)
		return
	}
	if err := tmp.Close(); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := os.Rename(tmpName, abs); err != nil {
		writeStoreErr(w, err)
		return
	}
	cleanup = false
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "file.upload",
		Target:  root.ID + ":" + norm,
		Status:  "ok",
		Summary: fmt.Sprintf("uploaded %s (%d bytes)", norm, n),
	})
	writeOK(w, http.StatusCreated, map[string]any{
		"root":       root.ID,
		"path":       norm,
		"size_bytes": n,
		"sha256":     hex.EncodeToString(h.Sum(nil)),
	})
}

func (s *Server) handleFileDownload(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	norm, abs, err := resolveJailedPath(root, r.URL.Query().Get("path"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" || (root.IsData && (store.IsProtectedRel(norm) || store.IsSecretRel(norm))) {
		writeErr(w, http.StatusForbidden, "path_protected", "protected or secret files cannot be downloaded via file manager")
		return
	}
	info, err := os.Stat(abs)
	if err != nil || info.IsDir() {
		writeErr(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(abs)))
	http.ServeFile(w, r, abs)
}

func (s *Server) handleFileSearch(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if q == "" {
		writeOK(w, http.StatusOK, []model.FileSearchHit{})
		return
	}
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	baseNorm, baseAbs, err := resolveJailedPath(root, r.URL.Query().Get("path"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	hits := make([]model.FileSearchHit, 0, 16)
	visited := 0
	allowSensitive := auth.ScopeAllows(id.Scope, model.ScopeReadSensitive)

	_ = filepath.WalkDir(baseAbs, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil || ctx.Err() != nil || len(hits) >= maxFileSearchHits || visited >= maxFileSearchFiles {
			return fs.SkipAll
		}
		if p == baseAbs {
			return nil
		}
		relFromBase, rErr := filepath.Rel(baseAbs, p)
		if rErr != nil {
			return nil
		}
		depth := strings.Count(relFromBase, string(filepath.Separator)) + 1
		if depth > maxFileSearchDepth {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		relFromRoot, rErr := filepath.Rel(root.Path, p)
		if rErr != nil {
			return nil
		}
		norm := filepath.ToSlash(relFromRoot)
		if isTrashRel(norm) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if root.IsData && (store.IsProtectedRel(norm) || strings.HasPrefix(norm, ".git")) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		visited++
		if strings.Contains(strings.ToLower(d.Name()), q) {
			hits = append(hits, model.FileSearchHit{Path: norm, IsDir: d.IsDir()})
			if len(hits) >= maxFileSearchHits {
				return fs.SkipAll
			}
		}
		if d.IsDir() {
			return nil
		}
		if root.IsData && store.IsSecretRel(norm) && !allowSensitive {
			return nil
		}
		if baseNorm != "" && !strings.HasPrefix(norm, baseNorm) {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil || info.Size() > 256<<10 {
			return nil
		}
		data, fErr := os.ReadFile(p)
		if fErr != nil || isBinaryData(data) {
			return nil
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(strings.ToLower(line), q) {
				snip := strings.TrimSpace(line)
				if len(snip) > 160 {
					snip = snip[:160] + "..."
				}
				hits = append(hits, model.FileSearchHit{
					Path:    norm,
					Line:    i + 1,
					Snippet: snip,
				})
				break
			}
		}
		return nil
	})
	writeOK(w, http.StatusOK, hits)
}

// ---- PR #5: Batch Ops, Trash, Archive/Extract & Remote Fetch ----

type trashItem struct {
	ID           string    `json:"id"`
	OriginalPath string    `json:"original_path"`
	Name         string    `json:"name"`
	IsDir        bool      `json:"is_dir"`
	SizeBytes    int64     `json:"size_bytes"`
	DeletedAt    time.Time `json:"deleted_at"`
	DeletedBy    string    `json:"deleted_by"`
}

func isTrashRel(norm string) bool {
	return norm == fileTrashDir || strings.HasPrefix(norm, fileTrashDir+"/")
}

func trashRootDir(root fileRoot) string {
	return filepath.Join(root.Path, fileTrashDir)
}

func (s *Server) handleFileBatch(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root      string   `json:"root"`
		Action    string   `json:"action"` // "delete" | "copy" | "move"
		Paths     []string `json:"paths"`
		Dest      string   `json:"dest"`
		Permanent bool     `json:"permanent"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "delete" && action != "copy" && action != "move" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "action must be delete, copy, or move")
		return
	}
	if len(req.Paths) == 0 || len(req.Paths) > maxBatchItems {
		writeErr(w, http.StatusBadRequest, "validation_failed", fmt.Sprintf("paths must contain 1..%d entries", maxBatchItems))
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}

	var destNorm, destAbs string
	if action == "copy" || action == "move" {
		destNorm, destAbs, err = resolveJailedPath(root, req.Dest)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		if isTrashRel(destNorm) || (root.IsData && destNorm != "" && store.IsProtectedRel(destNorm)) {
			writeErr(w, http.StatusForbidden, "path_protected", "destination directory is protected")
			return
		}
		if err := os.MkdirAll(destAbs, 0o750); err != nil {
			writeStoreErr(w, err)
			return
		}
	}

	processed := make([]string, 0, len(req.Paths))
	var errs []map[string]string
	var totalCopied int64

	for _, rawPath := range req.Paths {
		norm, abs, pErr := resolveJailedPath(root, rawPath)
		if pErr != nil {
			errs = append(errs, map[string]string{"path": rawPath, "error": pErr.Error()})
			continue
		}
		if norm == "" || isTrashRel(norm) || (root.IsData && (store.IsProtectedRel(norm) || store.IsSecretRel(norm) || isTopLevelSystemDir(norm))) {
			errs = append(errs, map[string]string{"path": rawPath, "error": "path is protected"})
			continue
		}
		info, sErr := os.Lstat(abs)
		if sErr != nil {
			errs = append(errs, map[string]string{"path": rawPath, "error": "not found"})
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			errs = append(errs, map[string]string{"path": rawPath, "error": "symlinks are skipped in batch ops"})
			continue
		}

		switch action {
		case "delete":
			if req.Permanent {
				if info.IsDir() {
					pErr = os.RemoveAll(abs)
				} else if root.IsData && !store.IsSecretRel(norm) {
					_, pErr = s.store.DeleteFile(norm, store.WriteMeta{
						Target: "file:" + norm, Summary: "batch delete " + norm, Author: actorOf(id), Source: id.Kind,
					})
				} else {
					pErr = os.Remove(abs)
				}
			} else {
				pErr = moveToTrash(root, norm, abs, info, actorOf(id))
			}
		case "copy":
			base := filepath.Base(abs)
			targetNorm := base
			if destNorm != "" {
				targetNorm = destNorm + "/" + base
			}
			if root.IsData && !store.IsEditableRel(targetNorm) {
				errs = append(errs, map[string]string{"path": rawPath, "error": "destination is protected"})
				continue
			}
			targetAbs := filepath.Join(destAbs, base)
			if _, stErr := os.Lstat(targetAbs); stErr == nil {
				errs = append(errs, map[string]string{"path": rawPath, "error": "destination already exists"})
				continue
			}
			if info.IsDir() && (targetAbs == abs || strings.HasPrefix(targetAbs, abs+string(filepath.Separator))) {
				errs = append(errs, map[string]string{"path": rawPath, "error": "cannot copy directory into itself"})
				continue
			}
			var n int64
			n, pErr = copyPathBounded(abs, targetAbs, maxArchiveBytes-totalCopied)
			totalCopied += n
		case "move":
			base := filepath.Base(abs)
			targetNorm := base
			if destNorm != "" {
				targetNorm = destNorm + "/" + base
			}
			if root.IsData && !store.IsEditableRel(targetNorm) {
				errs = append(errs, map[string]string{"path": rawPath, "error": "destination is protected"})
				continue
			}
			targetAbs := filepath.Join(destAbs, base)
			if _, stErr := os.Lstat(targetAbs); stErr == nil {
				errs = append(errs, map[string]string{"path": rawPath, "error": "destination already exists"})
				continue
			}
			if info.IsDir() && (targetAbs == abs || strings.HasPrefix(targetAbs, abs+string(filepath.Separator))) {
				errs = append(errs, map[string]string{"path": rawPath, "error": "cannot move directory into itself"})
				continue
			}
			pErr = os.Rename(abs, targetAbs)
		}
		if pErr != nil {
			errs = append(errs, map[string]string{"path": rawPath, "error": pErr.Error()})
			continue
		}
		processed = append(processed, norm)
	}

	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "file.batch." + action,
		Target:  root.ID,
		Status:  "ok",
		Summary: fmt.Sprintf("batch %s: %d ok, %d failed (permanent=%v)", action, len(processed), len(errs), req.Permanent),
	})
	writeOK(w, http.StatusOK, map[string]any{
		"action":    action,
		"processed": processed,
		"errors":    errs,
	})
}

func moveToTrash(root fileRoot, norm, abs string, info fs.FileInfo, actor string) error {
	tid := store.NewID("tr")
	tDir := filepath.Join(trashRootDir(root), tid)
	if err := os.MkdirAll(tDir, 0o700); err != nil {
		return err
	}
	payloadPath := filepath.Join(tDir, "payload")
	if err := os.Rename(abs, payloadPath); err != nil {
		_ = os.RemoveAll(tDir)
		return err
	}
	meta := trashItem{
		ID:           tid,
		OriginalPath: norm,
		Name:         filepath.Base(abs),
		IsDir:        info.IsDir(),
		SizeBytes:    info.Size(),
		DeletedAt:    time.Now().UTC(),
		DeletedBy:    actor,
	}
	raw, _ := json.MarshalIndent(meta, "", "  ")
	if err := writeAtomicDisk(filepath.Join(tDir, "meta.json"), append(raw, '\n'), 0o600); err != nil {
		// Roll back rename on metadata failure.
		_ = os.Rename(payloadPath, abs)
		_ = os.RemoveAll(tDir)
		return err
	}
	return nil
}

func copyPathBounded(src, dst string, limit int64) (int64, error) {
	info, err := os.Lstat(src)
	if err != nil {
		return 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, errors.New("symlinks are not allowed")
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, 0o750); err != nil {
			return 0, err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return 0, err
		}
		var total int64
		for _, e := range entries {
			if e.Name() == fileTrashDir {
				continue
			}
			n, cErr := copyPathBounded(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()), limit-total)
			total += n
			if cErr != nil {
				return total, cErr
			}
		}
		return total, nil
	}
	if info.Size() > limit {
		return 0, errors.New("batch copy exceeds 256 MiB limit")
	}
	in, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return 0, err
	}
	n, cErr := io.Copy(out, io.LimitReader(in, limit+1))
	clErr := out.Close()
	if cErr != nil {
		_ = os.Remove(dst)
		return n, cErr
	}
	if n > limit {
		_ = os.Remove(dst)
		return n, errors.New("batch copy exceeds 256 MiB limit")
	}
	return n, clErr
}

func (s *Server) handleFileTrashList(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	entries, err := os.ReadDir(trashRootDir(root))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeOK(w, http.StatusOK, []trashItem{})
			return
		}
		writeStoreErr(w, err)
		return
	}
	items := make([]trashItem, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join(trashRootDir(root), e.Name(), "meta.json"))
		if rErr != nil {
			continue
		}
		var item trashItem
		if json.Unmarshal(raw, &item) == nil {
			items = append(items, item)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].DeletedAt.After(items[j].DeletedAt) })
	writeOK(w, http.StatusOK, items)
}

func (s *Server) handleFileTrashRestore(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root string `json:"root"`
		ID   string `json:"id"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	tid := strings.TrimSpace(req.ID)
	if tid == "" || strings.ContainsAny(tid, "/\\.") {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid trash item id")
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	tDir := filepath.Join(trashRootDir(root), tid)
	raw, err := os.ReadFile(filepath.Join(tDir, "meta.json"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", "trash item not found")
		return
	}
	var item trashItem
	if err := json.Unmarshal(raw, &item); err != nil {
		writeErr(w, http.StatusInternalServerError, "trash_error", "corrupt trash metadata")
		return
	}
	norm, dstAbs, err := resolveJailedPath(root, item.OriginalPath)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if norm == "" || isTrashRel(norm) || (root.IsData && store.IsProtectedRel(norm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot restore to protected path")
		return
	}
	if _, statErr := os.Lstat(dstAbs); statErr == nil {
		writeErr(w, http.StatusConflict, "already_exists", "original path already exists")
		return
	}
	if err := os.MkdirAll(filepath.Dir(dstAbs), 0o750); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := os.Rename(filepath.Join(tDir, "payload"), dstAbs); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = os.RemoveAll(tDir)
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "file.trash.restore", Target: root.ID + ":" + norm, Status: "ok", Summary: "restored " + norm + " from trash",
	})
	writeOK(w, http.StatusOK, map[string]any{"restored": norm, "root": root.ID, "id": tid})
}

func (s *Server) handleFileTrashEmpty(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	root, err := s.resolveRoot(r.URL.Query().Get("root"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	tRoot := trashRootDir(root)
	entries, err := os.ReadDir(tRoot)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		writeStoreErr(w, err)
		return
	}
	removed := 0
	for _, e := range entries {
		if os.RemoveAll(filepath.Join(tRoot, e.Name())) == nil {
			removed++
		}
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "file.trash.empty", Target: root.ID, Status: "ok", Summary: fmt.Sprintf("emptied %d trash entries", removed),
	})
	writeOK(w, http.StatusOK, map[string]any{"root": root.ID, "removed": removed})
}

func (s *Server) handleFileArchive(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root   string   `json:"root"`
		Paths  []string `json:"paths"`
		Output string   `json:"output"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if len(req.Paths) == 0 || len(req.Paths) > maxBatchItems {
		writeErr(w, http.StatusBadRequest, "validation_failed", "paths must contain 1..200 entries")
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	outNorm, outAbs, err := resolveJailedPath(root, req.Output)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if outNorm == "" || isTrashRel(outNorm) || (root.IsData && !store.IsEditableRel(outNorm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot write archive to protected path")
		return
	}
	lowerOut := strings.ToLower(outNorm)
	isTarGz := strings.HasSuffix(lowerOut, ".tar.gz") || strings.HasSuffix(lowerOut, ".tgz")
	isZip := strings.HasSuffix(lowerOut, ".zip")
	if !isTarGz && !isZip {
		writeErr(w, http.StatusBadRequest, "validation_failed", "output filename must end with .tar.gz, .tgz, or .zip")
		return
	}
	// Resolve and validate all input paths before creating archive.
	type archSrc struct {
		norm string
		abs  string
	}
	srcs := make([]archSrc, 0, len(req.Paths))
	for _, rp := range req.Paths {
		norm, abs, pErr := resolveJailedPath(root, rp)
		if pErr != nil {
			writeStoreErr(w, pErr)
			return
		}
		if norm == "" || isTrashRel(norm) || (root.IsData && (store.IsProtectedRel(norm) || store.IsSecretRel(norm))) {
			writeErr(w, http.StatusForbidden, "path_protected", "archive source path is protected: "+rp)
			return
		}
		srcs = append(srcs, archSrc{norm: norm, abs: abs})
	}
	if err := os.MkdirAll(filepath.Dir(outAbs), 0o750); err != nil {
		writeStoreErr(w, err)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(outAbs), ".keel-arch-*")
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	var totalBytes int64
	var entryCount int
	walkSrcs := func(emit func(relName string, absPath string, info fs.FileInfo) error) error {
		for _, src := range srcs {
			baseParent := filepath.Dir(src.abs)
			wErr := filepath.WalkDir(src.abs, func(p string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.Type()&os.ModeSymlink != 0 || d.IsDir() {
					return nil
				}
				relToRoot, rErr := filepath.Rel(root.Path, p)
				if rErr != nil {
					return nil
				}
				normP := filepath.ToSlash(relToRoot)
				if isTrashRel(normP) || (root.IsData && (store.IsProtectedRel(normP) || store.IsSecretRel(normP))) {
					return nil
				}
				info, iErr := d.Info()
				if iErr != nil || !info.Mode().IsRegular() {
					return nil
				}
				totalBytes += info.Size()
				entryCount++
				if totalBytes > maxArchiveBytes || entryCount > maxExtractEntries {
					return errors.New("archive exceeds 256 MiB or 10000 file limit")
				}
				arcRel, _ := filepath.Rel(baseParent, p)
				return emit(filepath.ToSlash(arcRel), p, info)
			})
			if wErr != nil {
				return wErr
			}
		}
		return nil
	}

	if isTarGz {
		gw := gzip.NewWriter(tmp)
		tw := tar.NewWriter(gw)
		err = walkSrcs(func(relName, absPath string, info fs.FileInfo) error {
			hdr, hErr := tar.FileInfoHeader(info, "")
			if hErr != nil {
				return hErr
			}
			hdr.Name = relName
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, fErr := os.Open(absPath)
			if fErr != nil {
				return fErr
			}
			defer f.Close()
			_, cErr := io.Copy(tw, io.LimitReader(f, info.Size()))
			return cErr
		})
		if err == nil {
			err = tw.Close()
		}
		if err == nil {
			err = gw.Close()
		}
	} else {
		zw := zip.NewWriter(tmp)
		err = walkSrcs(func(relName, absPath string, info fs.FileInfo) error {
			hdr, hErr := zip.FileInfoHeader(info)
			if hErr != nil {
				return hErr
			}
			hdr.Name = relName
			hdr.Method = zip.Deflate
			zf, zErr := zw.CreateHeader(hdr)
			if zErr != nil {
				return zErr
			}
			f, fErr := os.Open(absPath)
			if fErr != nil {
				return fErr
			}
			defer f.Close()
			_, cErr := io.Copy(zf, io.LimitReader(f, info.Size()))
			return cErr
		})
		if err == nil {
			err = zw.Close()
		}
	}
	if err != nil {
		_ = tmp.Close()
		writeErr(w, http.StatusBadRequest, "archive_error", err.Error())
		return
	}
	_ = tmp.Chmod(0o640)
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		writeStoreErr(w, err)
		return
	}
	stInfo, _ := os.Stat(tmpName)
	var outSize int64
	if stInfo != nil {
		outSize = stInfo.Size()
	}
	if err := os.Rename(tmpName, outAbs); err != nil {
		writeStoreErr(w, err)
		return
	}
	cleanup = false
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "file.archive", Target: root.ID + ":" + outNorm, Status: "ok", Summary: fmt.Sprintf("archived %d files -> %s (%d bytes)", entryCount, outNorm, outSize),
	})
	writeOK(w, http.StatusCreated, map[string]any{
		"root":        root.ID,
		"path":        outNorm,
		"entry_count": entryCount,
		"size_bytes":  outSize,
	})
}

func validateArchiveEntryPath(root fileRoot, destNorm, rawName string) (string, error) {
	if rawName == "" || strings.ContainsRune(rawName, 0) || strings.HasPrefix(rawName, "/") || strings.HasPrefix(rawName, "\\") {
		return "", fmt.Errorf("unsafe archive entry %q", rawName)
	}
	cleanRel, err := store.CanonicalRel(rawName)
	if err != nil || cleanRel == "" {
		return "", fmt.Errorf("unsafe archive entry %q", rawName)
	}
	fullRel := cleanRel
	if destNorm != "" {
		fullRel = destNorm + "/" + cleanRel
	}
	if isTrashRel(fullRel) || (root.IsData && (store.IsProtectedRel(fullRel) || store.IsSecretRel(fullRel))) {
		return "", fmt.Errorf("archive entry targets protected path %q", rawName)
	}
	return cleanRel, nil
}

func (s *Server) handleFileExtract(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root string `json:"root"`
		Path string `json:"path"`
		Dest string `json:"dest"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	srcNorm, srcAbs, err := resolveJailedPath(root, req.Path)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if srcNorm == "" || isTrashRel(srcNorm) || (root.IsData && (store.IsProtectedRel(srcNorm) || store.IsSecretRel(srcNorm))) {
		writeErr(w, http.StatusForbidden, "path_protected", "archive path is protected")
		return
	}
	destNorm, destAbs, err := resolveJailedPath(root, req.Dest)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if isTrashRel(destNorm) || (root.IsData && destNorm != "" && store.IsProtectedRel(destNorm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "extract destination is protected")
		return
	}
	if err := os.MkdirAll(destAbs, 0o750); err != nil {
		writeStoreErr(w, err)
		return
	}

	lower := strings.ToLower(srcNorm)
	isTarGz := strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz")
	isZip := strings.HasSuffix(lower, ".zip")
	if !isTarGz && !isZip {
		writeErr(w, http.StatusBadRequest, "validation_failed", "only .tar.gz, .tgz, and .zip archives are supported")
		return
	}

	extracted := 0
	var totalBytes int64
	writeEntry := func(cleanRel string, rd io.Reader, mode fs.FileMode) error {
		dstFull := filepath.Join(destAbs, filepath.FromSlash(cleanRel))
		rr, rErr := filepath.Rel(destAbs, dstFull)
		if rErr != nil || rr == ".." || strings.HasPrefix(rr, ".."+string(filepath.Separator)) {
			return errors.New("archive entry escapes destination")
		}
		if _, _, jErr := resolveJailedPath(root, joinRel(destNorm, cleanRel)); jErr != nil {
			return errors.New("archive entry escapes jail via symlink")
		}
		if err := os.MkdirAll(filepath.Dir(dstFull), 0o750); err != nil {
			return err
		}
		perm := mode & 0o664
		if perm == 0 {
			perm = 0o640
		}
		out, oErr := os.OpenFile(dstFull, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
		if oErr != nil {
			return oErr
		}
		n, cErr := io.Copy(out, io.LimitReader(rd, maxExtractFileBytes+1))
		clErr := out.Close()
		if cErr != nil || clErr != nil {
			_ = os.Remove(dstFull)
			if cErr != nil {
				return cErr
			}
			return clErr
		}
		if n > maxExtractFileBytes {
			_ = os.Remove(dstFull)
			return errors.New("extracted file exceeds 64 MiB limit")
		}
		totalBytes += n
		if totalBytes > maxArchiveBytes {
			return errors.New("extracted archive exceeds 256 MiB limit")
		}
		extracted++
		return nil
	}

	if isTarGz {
		f, fErr := os.Open(srcAbs)
		if fErr != nil {
			writeStoreErr(w, fErr)
			return
		}
		defer f.Close()
		gr, gErr := gzip.NewReader(f)
		if gErr != nil {
			writeErr(w, http.StatusBadRequest, "archive_error", "invalid gzip stream")
			return
		}
		defer gr.Close()
		tr := tar.NewReader(gr)
		for {
			hdr, nErr := tr.Next()
			if errors.Is(nErr, io.EOF) {
				break
			}
			if nErr != nil {
				writeErr(w, http.StatusBadRequest, "archive_error", nErr.Error())
				return
			}
			if extracted >= maxExtractEntries {
				writeErr(w, http.StatusBadRequest, "archive_error", "archive exceeds 10000 entries limit")
				return
			}
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			if hdr.Typeflag != tar.TypeReg {
				// Reject symlinks, hardlinks, device nodes, FIFOs.
				writeErr(w, http.StatusForbidden, "path_escape", fmt.Sprintf("unsafe tar entry type for %q", hdr.Name))
				return
			}
			cleanRel, vErr := validateArchiveEntryPath(root, destNorm, hdr.Name)
			if vErr != nil {
				writeErr(w, http.StatusForbidden, "path_escape", vErr.Error())
				return
			}
			if wErr := writeEntry(cleanRel, tr, fs.FileMode(hdr.Mode)); wErr != nil {
				writeErr(w, http.StatusBadRequest, "archive_error", wErr.Error())
				return
			}
		}
	} else {
		zr, zErr := zip.OpenReader(srcAbs)
		if zErr != nil {
			writeErr(w, http.StatusBadRequest, "archive_error", "invalid zip archive")
			return
		}
		defer zr.Close()
		if len(zr.File) > maxExtractEntries {
			writeErr(w, http.StatusBadRequest, "archive_error", "archive exceeds 10000 entries limit")
			return
		}
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() {
				continue
			}
			if zf.Mode()&os.ModeSymlink != 0 {
				writeErr(w, http.StatusForbidden, "path_escape", fmt.Sprintf("unsafe zip symlink entry %q", zf.Name))
				return
			}
			cleanRel, vErr := validateArchiveEntryPath(root, destNorm, zf.Name)
			if vErr != nil {
				writeErr(w, http.StatusForbidden, "path_escape", vErr.Error())
				return
			}
			rc, oErr := zf.Open()
			if oErr != nil {
				writeErr(w, http.StatusBadRequest, "archive_error", oErr.Error())
				return
			}
			wErr := writeEntry(cleanRel, rc, zf.Mode())
			_ = rc.Close()
			if wErr != nil {
				writeErr(w, http.StatusBadRequest, "archive_error", wErr.Error())
				return
			}
		}
	}

	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "file.extract", Target: root.ID + ":" + srcNorm, Status: "ok", Summary: fmt.Sprintf("extracted %d files into %s", extracted, destNorm),
	})
	writeOK(w, http.StatusOK, map[string]any{
		"root":            root.ID,
		"source":          srcNorm,
		"dest":            destNorm,
		"extracted_count": extracted,
		"total_bytes":     totalBytes,
	})
}

func joinRel(a, b string) string {
	if a == "" {
		return b
	}
	return a + "/" + b
}

func (s *Server) handleFileFetch(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Root string `json:"root"`
		URL  string `json:"url"`
		Dest string `json:"dest"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	rawURL := strings.TrimSpace(req.URL)
	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "valid http:// or https:// URL is required")
		return
	}
	root, err := s.resolveRoot(req.Root)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	destNorm, destAbs, err := resolveJailedPath(root, req.Dest)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if destNorm == "" || isTrashRel(destNorm) || (root.IsData && !store.IsEditableRel(destNorm)) {
		writeErr(w, http.StatusForbidden, "path_protected", "cannot download into protected or secret path")
		return
	}
	// SSRF-safe client: always blocks loopback, private RFC1918, link-local, metadata (169.254.169.254), and redirects.
	client := netguard.NewSafeClient(30*time.Second, false)
	fetchReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, rawURL, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	resp, err := client.Do(fetchReq)
	if err != nil {
		if errors.Is(err, netguard.ErrBlockedAddress) {
			writeErr(w, http.StatusForbidden, "ssrf_blocked", err.Error())
			return
		}
		writeErr(w, http.StatusBadGateway, "fetch_failed", err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeErr(w, http.StatusBadGateway, "fetch_failed", fmt.Sprintf("remote server returned HTTP %d", resp.StatusCode))
		return
	}
	if err := os.MkdirAll(filepath.Dir(destAbs), 0o750); err != nil {
		writeStoreErr(w, err)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(destAbs), ".keel-fetch-*")
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxRemoteFetchBytes+1))
	if err != nil {
		_ = tmp.Close()
		writeErr(w, http.StatusBadGateway, "fetch_failed", err.Error())
		return
	}
	if n > maxRemoteFetchBytes {
		_ = tmp.Close()
		writeErr(w, http.StatusRequestEntityTooLarge, "payload_too_large", "remote file exceeds 64 MiB limit")
		return
	}
	_ = tmp.Chmod(0o640)
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := os.Rename(tmpName, destAbs); err != nil {
		writeStoreErr(w, err)
		return
	}
	cleanup = false
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "file.fetch", Target: root.ID + ":" + destNorm, Status: "ok", Summary: fmt.Sprintf("fetched %s (%d bytes)", parsed.Host+parsed.Path, n),
	})
	writeOK(w, http.StatusCreated, map[string]any{
		"root":       root.ID,
		"path":       destNorm,
		"size_bytes": n,
		"sha256":     hex.EncodeToString(h.Sum(nil)),
	})
}

func writeAtomicDisk(dest string, data []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".keel-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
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
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func isTopLevelSystemDir(norm string) bool {
	switch norm {
	case "sites", "stacks", "services", "reverse-proxy", "firewall", "schedules", "backups", "plans", "certs", "alerts":
		return true
	default:
		return false
	}
}

func isBinaryData(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	sample := data
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	return !utf8.Valid(sample)
}

func detectSyntax(norm string) string {
	base := strings.ToLower(filepath.Base(norm))
	switch {
	case base == "caddyfile":
		return "caddyfile"
	case strings.HasPrefix(base, "dockerfile"):
		return "dockerfile"
	case base == ".env" || strings.HasSuffix(base, ".env"):
		return "dotenv"
	}
	switch strings.ToLower(filepath.Ext(norm)) {
	case ".json", ".jsonl":
		return "json"
	case ".yaml", ".yml":
		return "yaml"
	case ".conf", ".cfg", ".ini", ".service":
		return "ini"
	case ".nft":
		return "nftables"
	case ".sh", ".bash":
		return "shell"
	case ".md":
		return "markdown"
	case ".js", ".mjs":
		return "javascript"
	case ".css":
		return "css"
	case ".html", ".htm":
		return "html"
	case ".go":
		return "go"
	case ".py":
		return "python"
	case ".toml":
		return "toml"
	case ".xml", ".svg":
		return "xml"
	case ".log":
		return "log"
	default:
		return "plaintext"
	}
}
