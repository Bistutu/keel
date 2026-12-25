package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/model"
)

func (s *Server) handleGetS3Config(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	cfg, err := s.backup.LoadS3Config()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "s3_error", err.Error())
		return
	}
	hasSecret := cfg.SecretKeyName != "" && s.store.HasSecret(cfg.SecretKeyName)
	writeOK(w, http.StatusOK, map[string]any{
		"config":     cfg,
		"has_secret": hasSecret,
	})
}

func (s *Server) handleSaveS3Config(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Endpoint          string `json:"endpoint"`
		Region            string `json:"region"`
		Bucket            string `json:"bucket"`
		Prefix            string `json:"prefix,omitempty"`
		AccessKeyID       string `json:"access_key_id"`
		SecretKeyName     string `json:"secret_key_name"`
		UsePathStyle      bool   `json:"use_path_style"`
		Enabled           bool   `json:"enabled"`
		AutoUploadS3      bool   `json:"auto_upload_s3,omitempty"`
		RetentionCount    int    `json:"retention_count,omitempty"`
		AllowInsecureHTTP bool   `json:"allow_insecure_http,omitempty"`
		SecretKey         string `json:"secret_key,omitempty"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	cfg := backup.S3Config{
		Endpoint:          req.Endpoint,
		Region:            req.Region,
		Bucket:            req.Bucket,
		Prefix:            req.Prefix,
		AccessKeyID:       req.AccessKeyID,
		SecretKeyName:     req.SecretKeyName,
		UsePathStyle:      req.UsePathStyle,
		Enabled:           req.Enabled,
		AutoUploadS3:      req.AutoUploadS3,
		RetentionCount:    req.RetentionCount,
		AllowInsecureHTTP: req.AllowInsecureHTTP,
	}
	// Validate config before writing any secret to the vault.
	if err := backup.ValidateS3Config(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}

	secret := strings.TrimSpace(req.SecretKey)
	wroteSecret := false
	hadPrev := false
	prevVal := ""
	if secret != "" {
		hadPrev = s.store.HasSecret(cfg.SecretKeyName)
		if hadPrev {
			prevVal, _ = s.store.GetSecret(cfg.SecretKeyName)
		}
		if err := s.store.SetSecret(cfg.SecretKeyName, secret); err != nil {
			writeStoreErr(w, err)
			return
		}
		wroteSecret = true
	}

	saved, err := s.backup.SaveS3Config(cfg)
	if err != nil {
		if wroteSecret {
			if hadPrev {
				_ = s.store.SetSecret(cfg.SecretKeyName, prevVal)
			} else {
				_ = s.store.DeleteSecret(cfg.SecretKeyName)
			}
		}
		writeErr(w, http.StatusInternalServerError, "s3_error", err.Error())
		return
	}

	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "backup.s3_config_save",
		Target:  saved.Bucket,
		Status:  "ok",
		Summary: fmt.Sprintf("enabled=%v auto_upload=%v bucket=%s prefix=%s", saved.Enabled, saved.AutoUploadS3, saved.Bucket, saved.Prefix),
	})
	writeOK(w, http.StatusOK, map[string]any{
		"config":     saved,
		"has_secret": saved.SecretKeyName != "" && s.store.HasSecret(saved.SecretKeyName),
	})
}

func writeS3Err(w http.ResponseWriter, err error) {
	if errors.Is(err, backup.ErrS3NotConfigured) || errors.Is(err, backup.ErrInvalidS3Key) {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writeErr(w, http.StatusBadGateway, "s3_error", err.Error())
}

func safeS3DownloadFilename(key string) string {
	base := filepath.Base(strings.TrimSpace(strings.ReplaceAll(key, "\\", "/")))
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	name := strings.Trim(b.String(), ".")
	if name == "" {
		return "backup.tar.gz"
	}
	return name
}

func (s *Server) handleTestS3Connection(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if err := s.backup.TestS3Connection(r.Context(), s.s3HTTPClient.Load()); err != nil {
		writeS3Err(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListS3Objects(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	objs, err := s.backup.ListS3Archives(r.Context(), s.s3HTTPClient.Load())
	if err != nil {
		writeS3Err(w, err)
		return
	}
	if objs == nil {
		objs = []backup.S3Object{}
	}
	writeOK(w, http.StatusOK, map[string]any{"objects": objs})
}

func (s *Server) handleUploadS3Archive(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || name == "." || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || filepath.Base(name) != name {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid archive filename")
		return
	}
	archives, err := s.backup.ListArchives()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "backup_error", err.Error())
		return
	}
	var match *model.BackupArchive
	for i := range archives {
		if archives[i].Filename == name || archives[i].ID == name {
			match = &archives[i]
			break
		}
	}
	if match == nil {
		writeErr(w, http.StatusNotFound, "not_found", "backup archive not found")
		return
	}
	obj, err := s.backup.UploadArchiveToS3(r.Context(), match.ID, s.s3HTTPClient.Load())
	if err != nil {
		writeS3Err(w, err)
		return
	}
	writeOK(w, http.StatusOK, obj)
}

func (s *Server) handlePruneS3Archives(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Keep int `json:"keep"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	if req.Keep < 0 {
		writeErr(w, http.StatusBadRequest, "validation_failed", "keep cannot be negative")
		return
	}
	deleted, err := s.backup.PruneS3Archives(r.Context(), req.Keep, s.s3HTTPClient.Load())
	if err != nil {
		writeS3Err(w, err)
		return
	}
	if deleted == nil {
		deleted = []string{}
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "backup.s3_prune",
		Target:  "s3",
		Status:  "ok",
		Summary: fmt.Sprintf("pruned %d remote S3 archive(s) (keep=%d)", len(deleted), req.Keep),
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": deleted})
}

func (s *Server) handleS3DownloadObject(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key == "" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "query parameter \"key\" is required")
		return
	}
	tmpPath, sizeBytes, _, cleanup, err := s.backup.DownloadS3ArchiveToFile(r.Context(), key, s.s3HTTPClient.Load())
	if err != nil {
		writeS3Err(w, err)
		return
	}
	defer cleanup()

	f, err := os.Open(tmpPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "s3_error", err.Error())
		return
	}
	defer f.Close()

	filename := safeS3DownloadFilename(key)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", strconv.FormatInt(sizeBytes, 10))
	_, _ = io.Copy(w, f)
}

func (s *Server) handleS3DeleteObject(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Key string `json:"key"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "key is required")
		return
	}
	if err := s.backup.DeleteS3Object(r.Context(), key, s.s3HTTPClient.Load()); err != nil {
		writeS3Err(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "backup.s3_delete",
		Target:  key,
		Status:  "ok",
		Summary: "deleted remote S3 backup object " + key,
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": true, "key": key})
}

func (s *Server) handleS3RestoreObject(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Key     string `json:"key"`
		DryRun  bool   `json:"dry_run"`
		Confirm bool   `json:"confirm"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "key is required")
		return
	}
	if !req.DryRun && !req.Confirm {
		writeErr(w, http.StatusBadRequest, "validation_failed", "confirm=true is required for non-dry-run restore")
		return
	}
	res, err := s.backup.RestoreFromS3WithOptions(r.Context(), key, "", req.DryRun, actorOf(id), id.Kind, s.s3HTTPClient.Load())
	if err != nil {
		if errors.Is(err, backup.ErrS3NotConfigured) || errors.Is(err, backup.ErrInvalidS3Key) {
			writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
			return
		}
		writeErr(w, http.StatusBadGateway, "s3_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, res)
}
