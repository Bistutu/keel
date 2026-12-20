package server

import (
	"fmt"
	"net/http"
	"path/filepath"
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
		Summary: fmt.Sprintf("enabled=%v bucket=%s prefix=%s", saved.Enabled, saved.Bucket, saved.Prefix),
	})
	writeOK(w, http.StatusOK, map[string]any{
		"config":     saved,
		"has_secret": saved.SecretKeyName != "" && s.store.HasSecret(saved.SecretKeyName),
	})
}

func (s *Server) handleTestS3Connection(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if err := s.backup.TestS3Connection(r.Context(), nil); err != nil {
		writeErr(w, http.StatusBadGateway, "s3_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListS3Objects(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	objs, err := s.backup.ListS3Archives(r.Context(), nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "s3_error", err.Error())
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
	obj, err := s.backup.UploadArchiveToS3(r.Context(), match.ID, nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "s3_error", err.Error())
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
	deleted, err := s.backup.PruneS3Archives(r.Context(), req.Keep, nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "s3_error", err.Error())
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
