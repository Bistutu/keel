package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/syssec"
)

const snippetsRelPath = "terminal/snippets.json"

type terminalSnippet struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Command     string    `json:"command"`
	Description string    `json:"description,omitempty"`
	Category    string    `json:"category,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

var (
	syssecOnce sync.Once
	syssecInst *syssec.Manager
	snippetsMu sync.Mutex
)

func getSysSecManager() *syssec.Manager {
	syssecOnce.Do(func() {
		syssecInst = syssec.New(syssec.Options{})
	})
	return syssecInst
}

func defaultAuthorizedKeysPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("cannot resolve user home directory for authorized_keys")
	}
	return filepath.Join(home, ".ssh", "authorized_keys"), nil
}

// registerSysSecRoutes mounts PR #7 SSH hardening, Fail2ban, Toolbox, Snippets,
// Site Access-Log Analytics, and Docker Volume/Network Create endpoints.
func (s *Server) registerSysSecRoutes(m *http.ServeMux) {
	// SSH Hardening & authorized_keys
	m.HandleFunc("GET /api/v1/security/ssh", s.withAuth(model.ScopeReadOnly, false, s.handleGetSSHConfig))
	m.HandleFunc("POST /api/v1/security/ssh/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewSSHConfig))
	m.HandleFunc("PUT /api/v1/security/ssh", s.withAuth(model.ScopeOperator, true, s.handleSaveSSHConfig))
	m.HandleFunc("GET /api/v1/security/ssh/keys", s.withAuth(model.ScopeReadOnly, false, s.handleListSSHKeys))
	m.HandleFunc("POST /api/v1/security/ssh/keys", s.withAuth(model.ScopeOperator, true, s.handleAddSSHKey))
	m.HandleFunc("DELETE /api/v1/security/ssh/keys/{id}", s.withAuth(model.ScopeOperator, true, s.handleRemoveSSHKey))

	// Fail2ban & Active Logins
	m.HandleFunc("GET /api/v1/security/fail2ban", s.withAuth(model.ScopeReadOnly, false, s.handleFail2banStatus))
	m.HandleFunc("POST /api/v1/security/fail2ban/unban", s.withAuth(model.ScopeOperator, true, s.handleFail2banUnban))
	m.HandleFunc("GET /api/v1/security/sessions", s.withAuth(model.ScopeReadOnly, false, s.handleActiveSessions))

	// Toolbox (/etc/hosts, DNS, Timezone, Hostname)
	m.HandleFunc("GET /api/v1/toolbox/info", s.withAuth(model.ScopeReadOnly, false, s.handleToolboxInfo))
	m.HandleFunc("GET /api/v1/toolbox/hosts", s.withAuth(model.ScopeReadOnly, false, s.handleGetHosts))
	m.HandleFunc("POST /api/v1/toolbox/hosts/preview", s.withAuth(model.ScopeReadOnly, false, s.handlePreviewHosts))
	m.HandleFunc("PUT /api/v1/toolbox/hosts", s.withAuth(model.ScopeOperator, true, s.handleSaveHosts))

	// Quick Command Snippets
	m.HandleFunc("GET /api/v1/terminal/snippets", s.withAuth(model.ScopeReadOnly, false, s.handleListSnippets))
	m.HandleFunc("POST /api/v1/terminal/snippets", s.withAuth(model.ScopeOperator, false, s.handleSaveSnippet))
	m.HandleFunc("DELETE /api/v1/terminal/snippets/{id}", s.withAuth(model.ScopeOperator, false, s.handleDeleteSnippet))

	// Site Access Log Analytics
	m.HandleFunc("GET /api/v1/sites/{name}/access-stats", s.withAuth(model.ScopeReadOnly, false, s.handleSiteAccessStats))

	// Docker Network / Volume Create
	m.HandleFunc("POST /api/v1/docker/networks", s.withAuth(model.ScopeOperator, false, s.handleDockerCreateNetwork))
	m.HandleFunc("POST /api/v1/docker/volumes", s.withAuth(model.ScopeOperator, false, s.handleDockerCreateVolume))
}

// ---- SSH Hardening ----

func (s *Server) handleGetSSHConfig(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	mgr := getSysSecManager()
	cfg, raw, err := mgr.LoadSSHConfig()
	if err != nil {
		writeOK(w, http.StatusOK, map[string]any{
			"available": false,
			"settings":  syssec.SSHSettings{},
			"message":   err.Error(),
		})
		return
	}
	writeOK(w, http.StatusOK, map[string]any{
		"available": true,
		"settings":  cfg,
		"raw_lines": len(strings.Split(raw, "\n")),
	})
}

func (s *Server) handlePreviewSSHConfig(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req syssec.SSHSettings
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := getSysSecManager().SaveSSHConfig(r.Context(), req, true)
	if err != nil {
		writeSysSecErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleSaveSSHConfig(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Settings syssec.SSHSettings `json:"settings"`
		DryRun   bool               `json:"dry_run"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := getSysSecManager().SaveSSHConfig(r.Context(), req.Settings, req.DryRun)
	status := "ok"
	if err != nil {
		status = "error"
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "security.ssh.save",
		Target:  "sshd_config",
		Status:  status,
		Summary: fmt.Sprintf("dry_run=%v applied=%v", res.DryRun, res.Applied),
	})
	if err != nil {
		writeSysSecErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleListSSHKeys(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	keyPath, err := defaultAuthorizedKeysPath()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ssh_key_error", err.Error())
		return
	}
	keys, err := syssec.ListAuthorizedKeys(keyPath)
	if err != nil {
		writeOK(w, http.StatusOK, []syssec.SSHKey{})
		return
	}
	writeOK(w, http.StatusOK, keys)
}

func (s *Server) handleAddSSHKey(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Key string `json:"key"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	keyPath, err := defaultAuthorizedKeysPath()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ssh_key_error", err.Error())
		return
	}
	added, err := syssec.AddAuthorizedKey(keyPath, req.Key)
	if err != nil {
		writeSysSecErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "security.ssh_key.add", Target: added.ID, Status: "ok", Summary: "added SSH key " + added.Type,
	})
	writeOK(w, http.StatusCreated, added)
}

func (s *Server) handleRemoveSSHKey(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	keyID := r.PathValue("id")
	keyPath, err := defaultAuthorizedKeysPath()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "ssh_key_error", err.Error())
		return
	}
	if err := syssec.RemoveAuthorizedKey(keyPath, keyID); err != nil {
		writeSysSecErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "security.ssh_key.remove", Target: keyID, Status: "ok", Summary: "removed SSH key",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": keyID})
}

// ---- Fail2ban & Active Sessions ----

func (s *Server) handleFail2banStatus(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rep, err := getSysSecManager().Fail2banStatus(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "fail2ban_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, rep)
}

func (s *Server) handleFail2banUnban(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Jail string `json:"jail"`
		IP   string `json:"ip"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if err := getSysSecManager().Fail2banUnban(r.Context(), req.Jail, req.IP); err != nil {
		writeSysSecErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "security.fail2ban.unban", Target: req.Jail + ":" + req.IP, Status: "ok", Summary: "unbanned IP from fail2ban jail",
	})
	writeOK(w, http.StatusOK, map[string]any{"jail": req.Jail, "ip": req.IP, "unbanned": true})
}

func (s *Server) handleActiveSessions(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	sessions, err := getSysSecManager().ListActiveSessions(r.Context())
	if err != nil {
		writeOK(w, http.StatusOK, []syssec.ActiveSession{})
		return
	}
	writeOK(w, http.StatusOK, sessions)
}

// ---- System Toolbox ----

func (s *Server) handleToolboxInfo(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, getSysSecManager().ToolboxInfo(r.Context()))
}

func (s *Server) handleGetHosts(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	entries, _, err := getSysSecManager().LoadHosts()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hosts_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, entries)
}

func (s *Server) handlePreviewHosts(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Entries []syssec.HostEntry `json:"entries"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := getSysSecManager().SaveHosts(req.Entries, true)
	if err != nil {
		writeSysSecErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleSaveHosts(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Entries []syssec.HostEntry `json:"entries"`
		DryRun  bool               `json:"dry_run"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := getSysSecManager().SaveHosts(req.Entries, req.DryRun)
	if err != nil {
		writeSysSecErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "toolbox.hosts.save", Target: res.Path, Status: "ok", Summary: fmt.Sprintf("dry_run=%v applied=%v", res.DryRun, res.Applied),
	})
	writeOK(w, http.StatusOK, res)
}

// ---- Quick Command Snippets (WritePrivate -> zero drift) ----

func (s *Server) loadSnippetsLocked() []terminalSnippet {
	raw, err := s.store.ReadPrivate(snippetsRelPath)
	if err != nil {
		return []terminalSnippet{}
	}
	var out []terminalSnippet
	if json.Unmarshal([]byte(raw), &out) != nil {
		return []terminalSnippet{}
	}
	return out
}

func (s *Server) saveSnippetsLocked(list []terminalSnippet) error {
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return s.store.WritePrivate(snippetsRelPath, string(raw)+"\n")
}

func (s *Server) handleListSnippets(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	snippetsMu.Lock()
	defer snippetsMu.Unlock()
	writeOK(w, http.StatusOK, s.loadSnippetsLocked())
}

func (s *Server) handleSaveSnippet(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req terminalSnippet
	if !decodeStrict(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Command = strings.TrimSpace(req.Command)
	if req.Name == "" || req.Command == "" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "name and command are required")
		return
	}
	if len(req.Command) > 2048 || strings.ContainsRune(req.Command, 0) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid command length or characters")
		return
	}
	if req.ID == "" {
		req.ID = store.NewID("snp")
	}
	req.UpdatedAt = time.Now().UTC()

	snippetsMu.Lock()
	defer snippetsMu.Unlock()
	list := s.loadSnippetsLocked()
	replaced := false
	for i := range list {
		if list[i].ID == req.ID {
			list[i] = req
			replaced = true
			break
		}
	}
	if !replaced {
		if len(list) >= 200 {
			writeErr(w, http.StatusBadRequest, "limit_reached", "maximum 200 snippets allowed")
			return
		}
		list = append(list, req)
	}
	if err := s.saveSnippetsLocked(list); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, req)
}

func (s *Server) handleDeleteSnippet(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	sid := r.PathValue("id")
	snippetsMu.Lock()
	defer snippetsMu.Unlock()
	list := s.loadSnippetsLocked()
	kept := make([]terminalSnippet, 0, len(list))
	found := false
	for _, sn := range list {
		if sn.ID == sid {
			found = true
			continue
		}
		kept = append(kept, sn)
	}
	if !found {
		writeErr(w, http.StatusNotFound, "not_found", "snippet not found")
		return
	}
	if err := s.saveSnippetsLocked(kept); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"deleted": sid})
}

// ---- Site Access Log Analytics ----

func (s *Server) handleSiteAccessStats(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	site, err := s.proxy.GetSite(r.PathValue("name"))
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	logPath := strings.TrimSpace(site.AccessLogPath)
	if logPath == "" {
		writeOK(w, http.StatusOK, proxy.AccessStats{})
		return
	}
	stats, err := proxy.AnalyzeAccessLogFile(logPath, 2<<20, 10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeOK(w, http.StatusOK, proxy.AccessStats{})
			return
		}
		writeErr(w, http.StatusBadRequest, "access_log_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, stats)
}

// ---- Docker Network / Volume Create ----

func (s *Server) handleDockerCreateNetwork(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	var req struct {
		Name   string `json:"name"`
		Driver string `json:"driver"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !validDockerIDRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid docker network name")
		return
	}
	driver := strings.TrimSpace(req.Driver)
	if driver == "" {
		driver = "bridge"
	}
	switch driver {
	case "bridge", "overlay", "macvlan", "ipvlan":
	default:
		writeErr(w, http.StatusBadRequest, "validation_failed", "unsupported network driver")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "network", "create", "--driver", driver, name).CombinedOutput()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "docker_error", strings.TrimSpace(string(out)))
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "docker.network.create", Target: name, Status: "ok", Summary: "created docker network (" + driver + ")",
	})
	writeOK(w, http.StatusCreated, map[string]any{"name": name, "driver": driver, "id": strings.TrimSpace(string(out))})
}

func (s *Server) handleDockerCreateVolume(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	var req struct {
		Name   string `json:"name"`
		Driver string `json:"driver"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if !validDockerIDRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid docker volume name")
		return
	}
	driver := strings.TrimSpace(req.Driver)
	if driver == "" {
		driver = "local"
	}
	if !validDockerIDRe.MatchString(driver) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid docker volume driver")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "volume", "create", "--driver", driver, name).CombinedOutput()
	if err != nil {
		writeErr(w, http.StatusBadRequest, "docker_error", strings.TrimSpace(string(out)))
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "docker.volume.create", Target: name, Status: "ok", Summary: "created docker volume (" + driver + ")",
	})
	writeOK(w, http.StatusCreated, map[string]any{"name": name, "driver": driver})
}

func writeSysSecErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, syssec.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, syssec.ErrDuplicateSSHKey):
		writeErr(w, http.StatusConflict, "already_exists", err.Error())
	case errors.Is(err, syssec.ErrToolUnavailable):
		writeErr(w, http.StatusNotImplemented, "capability_unavailable", err.Error())
	case errors.Is(err, syssec.ErrInvalidSSHConfig), errors.Is(err, syssec.ErrInvalidSSHKey), errors.Is(err, syssec.ErrInvalidHost), errors.Is(err, syssec.ErrInvalidJail), errors.Is(err, syssec.ErrInvalidIP):
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
	default:
		writeErr(w, http.StatusBadRequest, "syssec_error", err.Error())
	}
}
