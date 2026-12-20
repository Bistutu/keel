package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

func saveACMECertToStore(st *store.Store, order acme.Order, certPEM, keyPEM string) error {
	rep, err := tlsinfo.ValidatePEMPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	certID := "crt_" + order.ID
	if order.CertID != "" {
		certID = order.CertID
	}
	if err := st.WritePrivate("certs/public/"+certID+".pem", certPEM); err != nil {
		return err
	}
	if err := st.WritePrivate("certs/private/"+certID+".key", keyPEM); err != nil {
		return err
	}
	host := ""
	if len(order.Domains) > 0 {
		host = order.Domains[0]
	} else if len(rep.DNSNames) > 0 {
		host = rep.DNSNames[0]
	}
	info := reportToCertInfo(certID, host, rep)
	info.Source = "acme"

	var list []model.CertInfo
	if raw, rErr := st.ReadPrivate(certsMetaRel); rErr == nil {
		_ = json.Unmarshal([]byte(raw), &list)
	}
	replaced := false
	for i := range list {
		if list[i].ID == certID {
			list[i] = info
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, info)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return st.WritePrivate(certsMetaRel, string(raw)+"\n")
}

// ---- Public RFC 8555 HTTP-01 Challenge Endpoint ----

func (s *Server) handleACMEHTTP01(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" || strings.ContainsAny(token, "/\\.") {
		http.NotFound(w, r)
		return
	}
	keyAuth, ok := s.acme.GetHTTP01Response(token)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(keyAuth))
}

// ---- Database Manager Endpoints ----

func (s *Server) handleDBDrivers(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, s.dbmgr.DriverStatus())
}

func (s *Server) handleListDBConnections(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.dbmgr.ListConnections()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "db_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleSaveDBConnection(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Engine       string `json:"engine"`
		Host         string `json:"host"`
		Port         int    `json:"port"`
		Username     string `json:"username"`
		Database     string `json:"database"`
		FilePath     string `json:"file_path"`
		TLS          bool   `json:"tls"`
		ManagedStack string `json:"managed_stack"`
		Notes        string `json:"notes"`
		Password     string `json:"password"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	conn := dbmgr.Connection{
		ID:           req.ID,
		Name:         req.Name,
		Engine:       req.Engine,
		Host:         req.Host,
		Port:         req.Port,
		Username:     req.Username,
		Database:     req.Database,
		FilePath:     req.FilePath,
		TLS:          req.TLS,
		ManagedStack: req.ManagedStack,
		Notes:        req.Notes,
	}
	if pid := r.PathValue("id"); pid != "" {
		conn.ID = pid
	}
	saved, err := s.dbmgr.SaveConnection(conn, req.Password)
	if err != nil {
		writeDBErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "db.connection.save", Target: saved.ID, Status: "ok", Summary: fmt.Sprintf("saved %s connection %s", saved.Engine, saved.Name),
	})
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeOK(w, status, saved)
}

func (s *Server) handleDeleteDBConnection(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	cid := r.PathValue("id")
	if err := s.dbmgr.DeleteConnection(cid); err != nil {
		writeDBErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "db.connection.delete", Target: cid, Status: "ok", Summary: "deleted database connection",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": cid})
}

func (s *Server) handleDBPing(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	res, err := s.dbmgr.Ping(r.Context(), r.PathValue("id"))
	if err != nil {
		writeDBErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDBListDatabases(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.dbmgr.ListDatabases(r.Context(), r.PathValue("id"))
	if err != nil {
		writeDBErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleDBCreateDatabase(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Name    string `json:"name"`
		Charset string `json:"charset"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := s.dbmgr.CreateDatabase(r.Context(), r.PathValue("id"), req.Name, req.Charset)
	if err != nil {
		writeDBErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "db.create", Target: r.PathValue("id") + ":" + req.Name, Status: "ok", Summary: "created database",
	})
	writeOK(w, http.StatusCreated, res)
}

func (s *Server) handleDBDropDatabase(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	confirm := r.URL.Query().Get("confirm") == "1" || r.URL.Query().Get("confirm") == "true"
	if !confirm && r.Body != nil {
		var req struct {
			Confirm bool `json:"confirm"`
		}
		if !decodeOptionalJSON(w, r, &req) {
			return
		}
		confirm = req.Confirm
	}
	res, err := s.dbmgr.DropDatabase(r.Context(), r.PathValue("id"), r.PathValue("db"), confirm)
	if err != nil {
		writeDBErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "db.drop", Target: r.PathValue("id") + ":" + r.PathValue("db"), Status: "ok", Summary: "dropped database",
	})
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDBListTables(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	list, err := s.dbmgr.ListTables(r.Context(), r.PathValue("id"), r.PathValue("db"))
	if err != nil {
		writeDBErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleDBCreateUser(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		DB       string `json:"db"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := s.dbmgr.CreateUser(r.Context(), r.PathValue("id"), req.Username, req.Password, req.DB)
	if err != nil {
		writeDBErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "db.user.create", Target: r.PathValue("id") + ":" + req.DB, Status: "ok", Summary: "created db user " + req.Username,
	})
	writeOK(w, http.StatusCreated, res)
}

func (s *Server) handleDBDump(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	outDir := filepath.Join(s.store.DataDir(), "backups", "databases")
	res, err := s.dbmgr.DumpDatabase(r.Context(), r.PathValue("id"), r.PathValue("db"), outDir)
	if err != nil {
		writeDBErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "db.dump", Target: r.PathValue("id") + ":" + r.PathValue("db"), Status: "ok", Summary: fmt.Sprintf("dumped %s (%d bytes)", filepath.Base(res.Path), res.SizeBytes),
	})
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDBQuery(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		DB         string `json:"db"`
		Query      string `json:"query"`
		AllowWrite bool   `json:"allow_write"`
		MaxRows    int    `json:"max_rows"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.AllowWrite && id.Kind != "session" {
		writeErr(w, http.StatusForbidden, "session_required", "write queries require an interactive browser session")
		return
	}
	safeSummary := redactCommand(req.Query)
	if len(safeSummary) > 160 {
		safeSummary = safeSummary[:160] + "..."
	}
	res, err := s.dbmgr.Query(r.Context(), r.PathValue("id"), req.DB, req.Query, req.AllowWrite, req.MaxRows)
	status := "ok"
	if err != nil {
		status = "denied"
		if !errors.Is(err, dbmgr.ErrReadOnlyQuery) && !errors.Is(err, dbmgr.ErrDangerousCommand) {
			status = "error"
		}
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "db.query", Target: r.PathValue("id") + ":" + req.DB, Status: status, Summary: fmt.Sprintf("write=%v %s", req.AllowWrite, safeSummary),
	})
	if err != nil {
		writeDBErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func writeDBErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dbmgr.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "database connection not found")
	case errors.Is(err, dbmgr.ErrDriverUnavailable):
		writeErr(w, http.StatusNotImplemented, "capability_unavailable", err.Error())
	case errors.Is(err, dbmgr.ErrReadOnlyQuery), errors.Is(err, dbmgr.ErrDangerousCommand):
		writeErr(w, http.StatusForbidden, "query_blocked", err.Error())
	case errors.Is(err, dbmgr.ErrConfirmRequired):
		writeErr(w, http.StatusBadRequest, "confirm_required", err.Error())
	case errors.Is(err, dbmgr.ErrInvalidEngine), errors.Is(err, dbmgr.ErrInvalidIdentifier), errors.Is(err, dbmgr.ErrInvalidPath):
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
	default:
		writeErr(w, http.StatusBadRequest, "db_error", err.Error())
	}
}

// ---- ACME / Let's Encrypt Endpoints ----

func (s *Server) handleACMEInfo(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, map[string]any{
		"certbot_available":      acme.CertbotAvailable(),
		"default_staging":        true,
		"has_cloudflare_token":   s.store.HasSecret(acme.DefaultCloudflareKeyName),
		"has_alidns_credentials": s.store.HasSecret(acme.DefaultAliDNSKeyName),
		"has_dnspod_credentials": s.store.HasSecret(acme.DefaultDNSPodKeyName),
		"dns_providers":          acme.SupportedDNSProviders(),
		"auto_renew":             s.loadACMEAutoRenewConfig(),
	})
}

func (s *Server) handleACMESetAutoRenew(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Enabled       *bool `json:"enabled"`
		WithinDays    *int  `json:"within_days"`
		IntervalHours *int  `json:"interval_hours"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	s.acmeCfgMu.Lock()
	cfg := s.loadACMEAutoRenewConfigLocked()
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.WithinDays != nil {
		cfg.WithinDays = *req.WithinDays
	}
	if req.IntervalHours != nil {
		cfg.IntervalHours = *req.IntervalHours
	}
	if err := validateACMEAutoRenewConfig(cfg); err != nil {
		s.acmeCfgMu.Unlock()
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	if err := s.saveACMEAutoRenewConfigLocked(cfg); err != nil {
		s.acmeCfgMu.Unlock()
		writeStoreErr(w, err)
		return
	}
	s.acmeCfgMu.Unlock()

	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "acme.auto_renew_updated",
		Target:  "auto_renew",
		Status:  "ok",
		Summary: fmt.Sprintf("enabled=%v within_days=%d interval_hours=%d", cfg.Enabled, cfg.WithinDays, cfg.IntervalHours),
	})
	writeOK(w, http.StatusOK, cfg)
}

func (s *Server) handleACMESetCloudflareToken(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Token string `json:"token"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	tok := strings.TrimSpace(req.Token)
	if tok == "" {
		_ = s.store.DeleteSecret(acme.DefaultCloudflareKeyName)
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: actorOf(id), Source: id.Kind, Action: "acme.cf_token.delete", Target: "cloudflare", Status: "ok", Summary: "removed Cloudflare DNS API token",
		})
		writeOK(w, http.StatusOK, map[string]any{"has_cloudflare_token": false})
		return
	}
	if err := s.store.SetSecret(acme.DefaultCloudflareKeyName, tok); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "acme.cf_token.set", Target: "cloudflare", Status: "ok", Summary: "updated Cloudflare DNS API token",
	})
	writeOK(w, http.StatusOK, map[string]any{"has_cloudflare_token": true})
}

var acmeVaultKeyRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

func resolveDNSCredentialKey(provider, customKey string) (string, error) {
	var defaultKey string
	switch provider {
	case acme.DNSProviderAliDNS:
		defaultKey = acme.DefaultAliDNSKeyName
	case acme.DNSProviderDNSPod:
		defaultKey = acme.DefaultDNSPodKeyName
	default:
		return "", fmt.Errorf("unsupported dns provider %q (expected alidns or dnspod)", provider)
	}
	key := strings.TrimSpace(customKey)
	if key == "" {
		return defaultKey, nil
	}
	if strings.Contains(key, "..") || !acmeVaultKeyRe.MatchString(key) {
		return "", fmt.Errorf("invalid vault key_name %q", key)
	}
	return key, nil
}

func validateDNSCredentialPair(provider, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("credential is required")
	}
	if strings.HasPrefix(trimmed, "{") {
		var m map[string]string
		if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
			return "", fmt.Errorf("invalid JSON credential: %w", err)
		}
		var idVal, secVal string
		if provider == acme.DNSProviderAliDNS {
			idVal = strings.TrimSpace(m["access_key_id"])
			secVal = strings.TrimSpace(m["access_key_secret"])
			if idVal == "" || secVal == "" {
				return "", errors.New("alidns JSON credential requires non-empty access_key_id and access_key_secret")
			}
		} else {
			idVal = strings.TrimSpace(m["secret_id"])
			secVal = strings.TrimSpace(m["secret_key"])
			if idVal == "" || secVal == "" {
				return "", errors.New("dnspod JSON credential requires non-empty secret_id and secret_key")
			}
		}
		if strings.ContainsAny(idVal+secVal, "\r\n") {
			return "", errors.New("credential fields must not contain newlines")
		}
		return trimmed, nil
	}
	left, right, ok := strings.Cut(trimmed, ":")
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if !ok || left == "" || right == "" {
		return "", fmt.Errorf("%s credential must be formatted as id:secret or JSON object", provider)
	}
	if strings.ContainsAny(left+right, " \t\r\n") {
		return "", errors.New("credential id and secret must not contain whitespace")
	}
	return left + ":" + right, nil
}

func (s *Server) handleACMESetDNSCredentials(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	var req struct {
		Credential string `json:"credential"`
		KeyName    string `json:"key_name"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	keyName, err := resolveDNSCredentialKey(provider, req.KeyName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	cred, err := validateDNSCredentialPair(provider, req.Credential)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	if err := s.store.SetSecret(keyName, cred); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "acme.dns_credentials_updated",
		Target:  provider + ":" + keyName,
		Status:  "ok",
		Summary: fmt.Sprintf("updated %s DNS credentials (%s)", provider, keyName),
	})
	writeOK(w, http.StatusOK, map[string]any{
		"provider":   provider,
		"key_name":   keyName,
		"configured": true,
	})
}

func (s *Server) handleACMEDeleteDNSCredentials(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
	keyName, err := resolveDNSCredentialKey(provider, r.URL.Query().Get("key_name"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	_ = s.store.DeleteSecret(keyName)
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor:   actorOf(id),
		Source:  id.Kind,
		Action:  "acme.dns_credentials_deleted",
		Target:  provider + ":" + keyName,
		Status:  "ok",
		Summary: fmt.Sprintf("removed %s DNS credentials (%s)", provider, keyName),
	})
	writeOK(w, http.StatusOK, map[string]any{
		"provider":   provider,
		"key_name":   keyName,
		"configured": false,
	})
}

func (s *Server) handleACMEListOrders(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, s.acme.ListOrders())
}

func (s *Server) handleACMECreateOrder(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Domains          []string `json:"domains"`
		Email            string   `json:"email"`
		ChallengeType    string   `json:"challenge_type"`
		DNSProvider      string   `json:"dns_provider"`
		DNSCredentialKey string   `json:"dns_credential_key"`
		Staging          bool     `json:"staging"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	order, err := s.acme.CreateOrder(r.Context(), acme.CreateOrderRequest{
		Domains:          req.Domains,
		Email:            req.Email,
		ChallengeType:    req.ChallengeType,
		DNSProvider:      req.DNSProvider,
		DNSCredentialKey: req.DNSCredentialKey,
		Staging:          req.Staging,
	})
	if err != nil {
		writeACMEErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "acme.order.create", Target: order.ID, Status: "ok", Summary: fmt.Sprintf("created %s ACME order (%s)", order.ChallengeType, strings.Join(order.Domains, ", ")),
	})
	writeOK(w, http.StatusCreated, order)
}

func (s *Server) handleACMEGetOrder(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	order, err := s.acme.GetOrder(r.PathValue("id"))
	if err != nil {
		writeACMEErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, order)
}

func (s *Server) handleACMEVerifyOrder(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	order, err := s.acme.VerifyOrder(r.Context(), r.PathValue("id"))
	if err != nil {
		writeACMEErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "acme.order.verify", Target: order.ID, Status: "ok", Summary: "verified order status=" + order.Status,
	})
	writeOK(w, http.StatusOK, order)
}

func (s *Server) handleACMEDeleteOrder(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	oid := r.PathValue("id")
	if err := s.acme.DeleteOrder(oid); err != nil {
		writeACMEErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "acme.order.delete", Target: oid, Status: "ok", Summary: "deleted ACME order",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": oid})
}

func (s *Server) handleACMERenewDue(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		WithinDays int `json:"within_days"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	if req.WithinDays <= 0 {
		req.WithinDays = 30
	}
	results, err := s.acme.RenewDue(r.Context(), req.WithinDays)
	if err != nil {
		writeACMEErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "acme.renew_due", Target: fmt.Sprintf("within_%dd", req.WithinDays), Status: "ok", Summary: fmt.Sprintf("processed %d due ACME orders", len(results)),
	})
	writeOK(w, http.StatusOK, results)
}

func (s *Server) handleACMELogs(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	writeOK(w, http.StatusOK, s.acme.ListRenewalLogs(limit))
}

func writeACMEErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, acme.ErrNotFound):
		writeErr(w, http.StatusNotFound, "not_found", "ACME order not found")
	case errors.Is(err, acme.ErrInvalidDomain), errors.Is(err, acme.ErrMissingCloudflareToken), errors.Is(err, acme.ErrMissingAliDNSCredentials), errors.Is(err, acme.ErrMissingDNSPodCredentials):
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
	default:
		writeErr(w, http.StatusBadGateway, "acme_error", err.Error())
	}
}
