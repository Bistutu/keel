package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/store"
)

func (s *Server) handleVerifyAuditChain(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	full := r.URL.Query().Get("full")
	var (
		rep store.AuditChainReport
		err error
	)
	if full == "1" || strings.EqualFold(full, "true") {
		rep, err = s.store.VerifyAuditChainFull()
	} else {
		rep, err = s.store.VerifyAuditChain()
	}
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, rep)
}

func (s *Server) handleListProbes(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.probes == nil {
		writeOK(w, http.StatusOK, map[string]any{"targets": []probes.TargetStatus{}})
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"targets": s.probes.ListStatuses()})
}

func (s *Server) handleSaveProbe(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.probes == nil {
		writeErr(w, http.StatusServiceUnavailable, "probes_unavailable", "probe engine is not initialized")
		return
	}
	var req probes.Target
	if !decodeStrict(w, r, &req) {
		return
	}
	saved, err := s.probes.SaveTarget(req)
	if err != nil {
		writeProbeErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "probe.save",
		Target:  saved.ID,
		Status:  "ok",
		Summary: fmt.Sprintf("saved %s probe %s (%s)", saved.Type, saved.Name, saved.URLOrAddr),
	})
	writeOK(w, http.StatusCreated, saved)
}

func (s *Server) handleUpdateProbe(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.probes == nil {
		writeErr(w, http.StatusServiceUnavailable, "probes_unavailable", "probe engine is not initialized")
		return
	}
	pid := r.PathValue("id")
	if _, err := s.probes.GetTarget(pid); err != nil {
		writeProbeErr(w, err)
		return
	}
	var req probes.Target
	if !decodeStrict(w, r, &req) {
		return
	}
	req.ID = pid
	saved, err := s.probes.SaveTarget(req)
	if err != nil {
		writeProbeErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "probe.update",
		Target:  saved.ID,
		Status:  "ok",
		Summary: fmt.Sprintf("updated %s probe %s (%s)", saved.Type, saved.Name, saved.URLOrAddr),
	})
	writeOK(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteProbe(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.probes == nil {
		writeErr(w, http.StatusServiceUnavailable, "probes_unavailable", "probe engine is not initialized")
		return
	}
	pid := r.PathValue("id")
	if err := s.probes.DeleteTarget(pid); err != nil {
		writeProbeErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "probe.delete",
		Target:  pid,
		Status:  "ok",
		Summary: "deleted uptime probe target",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": true, "id": pid})
}

func (s *Server) handleRunProbe(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.probes == nil {
		writeErr(w, http.StatusServiceUnavailable, "probes_unavailable", "probe engine is not initialized")
		return
	}
	st, err := s.probes.ProbeTarget(r.Context(), r.PathValue("id"))
	if err != nil {
		writeProbeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, st)
}

func (s *Server) handleProbeHistory(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.probes == nil {
		writeOK(w, http.StatusOK, map[string]any{"results": []probes.Result{}})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	results, err := s.probes.GetHistory(r.PathValue("id"), limit)
	if err != nil {
		writeProbeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"results": results})
}

func writeProbeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, probes.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "probe target not found")
	case errors.Is(err, probes.ErrInvalid):
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, "probe_error", err.Error())
	}
}
