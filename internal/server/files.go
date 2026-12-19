package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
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
	"github.com/Bistutu/keel/internal/store"
)

const (
	maxFileEditBytes   = 2 << 20  // 2 MiB text edit/read cap
	maxFileUploadBytes = 32 << 20 // 32 MiB upload cap
	maxFileSearchHits  = 100
	maxFileSearchFiles = 4000
	maxFileSearchDepth = 8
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
	if root.IsData && store.IsProtectedRel(norm) {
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
	if norm == "" || (root.IsData && !store.IsEditableRel(norm)) {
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
	if root.IsData && (store.IsProtectedRel(norm) || isTopLevelSystemDir(norm)) {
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
