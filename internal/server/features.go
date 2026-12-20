package server

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/catalog"
	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/plans"
	kruntime "github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/tlsinfo"
	"github.com/Bistutu/keel/internal/topology"
)

const (
	certsMetaRel        = "certs/meta.json"
	maxTerminalSessions = 4
)

var (
	validImageRefRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,200}$`)
	validDockerIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

// ---- Capabilities, Snapshot, History & Global Search ----

const metaCacheTTL = 5 * time.Minute

func (s *Server) capabilities() model.Capabilities {
	caps, _ := s.capabilitiesCached(false)
	return caps
}

func (s *Server) capabilitiesCached(fresh bool) (model.Capabilities, map[string]bool) {
	if !fresh {
		s.capsCacheMu.RLock()
		if !s.capsCacheAt.IsZero() && time.Since(s.capsCacheAt) < metaCacheTTL {
			caps := s.capsCacheVal
			bins := s.capsCacheBins
			s.capsCacheMu.RUnlock()
			caps.GitEnabled = s.store.IsGitEnabled()
			caps.AllowShell = s.cfg.AllowShell && s.cachedSettings().AllowShell
			return caps, bins
		}
		s.capsCacheMu.RUnlock()
	}

	initSys := "other"
	if _, err := exec.LookPath("systemctl"); err == nil {
		initSys = "systemd"
	} else if _, err := exec.LookPath("rc-service"); err == nil {
		initSys = "openrc"
	} else if runtime.GOOS == "darwin" {
		initSys = "launchd"
	}
	dockerAvail := s.runtime.DockerAvailable()
	composeEngine := s.runtime.ComposeEngine()
	if composeEngine == "" {
		composeEngine = "none"
	}
	fwDriver := s.firewall.DriverName()
	proxyEngine := s.proxy.DetectEngine()
	ptyAvail := platformPTYAvailable()
	bins := map[string]bool{
		"caddy":    binExists("caddy"),
		"nginx":    binExists("nginx"),
		"nftables": binExists("nft"),
		"ufw":      binExists("ufw"),
		"git":      binExists("git"),
	}
	caps := model.Capabilities{
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		InitSystem:     initSys,
		Docker:         dockerAvail,
		ComposeEngine:  composeEngine,
		ProxyEngine:    proxyEngine,
		FirewallDriver: fwDriver,
		PTYAvailable:   ptyAvail,
	}

	s.capsCacheMu.Lock()
	s.capsCacheVal = caps
	s.capsCacheBins = bins
	s.capsCacheAt = time.Now()
	s.capsCacheMu.Unlock()

	caps.GitEnabled = s.store.IsGitEnabled()
	caps.AllowShell = s.cfg.AllowShell && s.cachedSettings().AllowShell
	return caps, bins
}

func (s *Server) handleCapabilities(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	fresh := r.URL.Query().Get("fresh") == "1"
	caps, bins := s.capabilitiesCached(fresh)
	writeOK(w, http.StatusOK, map[string]any{
		"os":              caps.OS,
		"arch":            caps.Arch,
		"init_system":     caps.InitSystem,
		"docker":          caps.Docker,
		"compose_engine":  caps.ComposeEngine,
		"proxy_engine":    caps.ProxyEngine,
		"firewall_driver": caps.FirewallDriver,
		"git_enabled":     caps.GitEnabled,
		"pty":             caps.PTYAvailable,
		"pty_available":   caps.PTYAvailable,
		"allow_shell":     caps.AllowShell,
		"systemd":         caps.InitSystem == "systemd",
		"caddy":           bins["caddy"],
		"nginx":           bins["nginx"],
		"nftables":        bins["nftables"],
		"ufw":             bins["ufw"],
		"git":             bins["git"],
		"version":         s.cfg.Version,
		"bind_addr":       s.cfg.BindAddr,
		"non_loopback":    sysinfo.IsNonLoopbackBind(s.cfg.BindAddr),
	})
}

func (s *Server) handleMetricsHistory(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	if rng == "" {
		rng = "1h"
	}
	writeOK(w, http.StatusOK, s.sampler.HistoryRange(rng))
}

func (s *Server) handleDashboardSnapshot(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	rng := strings.TrimSpace(r.URL.Query().Get("range"))
	if rng == "" {
		rng = "1h"
	}
	b := s.buildOverviewData(rng)
	ov := b.overview
	certs := s.loadCertMeta()
	certWarn := 0
	for _, c := range certs {
		if c.Status == "expiring" || c.Status == "expired" || c.Status == "error" {
			certWarn++
		}
	}
	var containers []model.DockerContainer
	if b.caps.Docker {
		if cs, cErr := s.runtime.ListContainers(r.Context(), true); cErr == nil {
			containers = cs
		}
	}
	topo := topology.BuildWithOptions(b.sites, b.stacks, b.services, ov.Host.Ports, ov.ProxyEngine, topology.Options{
		Certs:      certs,
		Containers: containers,
	})
	activeAlerts := make([]alerts.Event, 0)
	if s.alerts != nil {
		for _, ev := range s.alerts.ListEvents(20) {
			if ev.Status == "firing" {
				activeAlerts = append(activeAlerts, ev)
			}
		}
	}
	writeOK(w, http.StatusOK, map[string]any{
		"overview":      ov,
		"sites_count":   ov.Counts["sites"],
		"stacks_count":  ov.Counts["stacks"],
		"pending_plans": ov.Counts["pending_plans"],
		"drift_count":   ov.Counts["drift"],
		"cert_warnings": certWarn,
		"topology":      topo,
		"active_alerts": activeAlerts,
		"capabilities":  b.caps,
		"collected_at":  time.Now().UTC(),
	})
}

type doctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // "ok" | "warn" | "error"
	Detail      string `json:"detail"`
	InstallHint string `json:"install_hint,omitempty"`
}

func (s *Server) doctorCLIChecks(ctx context.Context, fresh bool) []doctorCheck {
	if !fresh {
		s.doctorCacheMu.RLock()
		if !s.doctorCacheAt.IsZero() && time.Since(s.doctorCacheAt) < metaCacheTTL {
			cached := make([]doctorCheck, len(s.doctorCacheVal))
			copy(cached, s.doctorCacheVal)
			s.doctorCacheMu.RUnlock()
			return cached
		}
		s.doctorCacheMu.RUnlock()
	}

	checks := make([]doctorCheck, 0, 9)
	add := func(name, status, detail, hint string) {
		checks = append(checks, doctorCheck{Name: name, Status: status, Detail: detail, InstallHint: hint})
	}
	lookAny := func(bins ...string) string {
		for _, b := range bins {
			if _, err := exec.LookPath(b); err == nil {
				return b
			}
		}
		return ""
	}

	if b := lookAny("caddy", "nginx"); b != "" {
		add("proxy", "ok", b+" available", "")
	} else {
		add("proxy", "warn", "neither caddy nor nginx found in PATH", "apt install caddy || apt install nginx")
	}

	if acme.CertbotAvailable() {
		add("certbot", "ok", "certbot available", "")
	} else {
		add("certbot", "warn", "certbot not found (built-in RFC 8555 ACME client remains available)", "apt install certbot")
	}

	dockerBin := lookAny("docker")
	if dockerBin != "" {
		add("docker", "ok", "docker CLI available", "")
	} else {
		add("docker", "warn", "docker not found in PATH", "curl -fsSL https://get.docker.com | sh")
	}

	hasCompose := lookAny("docker-compose") != ""
	if !hasCompose && dockerBin != "" {
		cCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if err := exec.CommandContext(cCtx, dockerBin, "compose", "version").Run(); err == nil {
			hasCompose = true
		}
		cancel()
	}
	if hasCompose {
		add("docker_compose", "ok", "docker compose available", "")
	} else {
		add("docker_compose", "warn", "docker compose plugin not available", "apt install docker-compose-plugin")
	}

	if lookAny("git") != "" {
		add("git", "ok", "git available", "")
	} else {
		add("git", "warn", "git not found (config revision git mirror disabled)", "apt install git")
	}

	if lookAny("systemctl") != "" {
		add("systemctl", "ok", "systemctl available", "")
	} else {
		add("systemctl", "warn", "systemctl not found (native systemd management unavailable)", "systemd host required")
	}

	if fw := lookAny("nft", "ufw", "iptables"); fw != "" {
		add("firewall", "ok", fw+" available", "")
	} else {
		add("firewall", "warn", "no supported firewall CLI found (dry-run mode)", "apt install nftables")
	}

	if lookAny("fail2ban-client") != "" {
		add("fail2ban-client", "ok", "fail2ban-client available", "")
	} else {
		add("fail2ban-client", "warn", "fail2ban-client not found", "apt install fail2ban")
	}

	var dbFound []string
	for _, bin := range []string{"mysql", "psql", "redis-cli", "sqlite3"} {
		if lookAny(bin) != "" {
			dbFound = append(dbFound, bin)
		}
	}
	if len(dbFound) > 0 {
		add("db_clis", "ok", strings.Join(dbFound, ", "), "")
	} else {
		add("db_clis", "warn", "no database client CLIs found in PATH", "apt install mariadb-client postgresql-client redis-tools sqlite3")
	}

	stored := make([]doctorCheck, len(checks))
	copy(stored, checks)
	s.doctorCacheMu.Lock()
	s.doctorCacheVal = stored
	s.doctorCacheAt = time.Now()
	s.doctorCacheMu.Unlock()
	return checks
}

func (s *Server) handleMetaDoctor(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	fresh := r.URL.Query().Get("fresh") == "1"
	cliChecks := s.doctorCLIChecks(r.Context(), fresh)
	checks := make([]doctorCheck, 0, len(cliChecks)+4)
	checks = append(checks, cliChecks...)
	add := func(name, status, detail, hint string) {
		checks = append(checks, doctorCheck{Name: name, Status: status, Detail: detail, InstallHint: hint})
	}

	settings := s.cachedSettings()
	if s.cfg.AllowShell && settings.AllowShell {
		add("allow_shell", "ok", "interactive shell enabled", "")
	} else {
		add("allow_shell", "warn", "interactive shell disabled", "start with --allow-shell and enable settings.allow_shell")
	}

	if s.store.HasSecret("backup_passphrase") {
		add("backup_passphrase_set", "ok", "encrypted backup passphrase configured", "")
	} else {
		add("backup_passphrase_set", "warn", "backup encryption passphrase not set", "Settings -> Backup Passphrase")
	}

	chCount := 0
	if s.alerts != nil {
		chCount = len(s.alerts.ListChannels())
	}
	if chCount > 0 {
		add("alert_channel_count", "ok", fmt.Sprintf("%d notification channel(s) configured", chCount), "")
	} else {
		add("alert_channel_count", "warn", "no alert notification channels configured", "Alerts -> Channels")
	}

	s3Enabled := false
	if s.backup != nil {
		if cfg, err := s.backup.LoadS3Config(); err == nil && cfg.Enabled {
			s3Enabled = true
		}
	}
	if s3Enabled {
		add("s3_enabled", "ok", "off-site S3 backup storage enabled", "")
	} else {
		add("s3_enabled", "warn", "off-site S3 backup storage disabled", "Automation -> Backups -> Off-Site S3")
	}

	ready := 0
	for _, c := range checks {
		if c.Status == "ok" {
			ready++
		}
	}
	writeOK(w, http.StatusOK, map[string]any{
		"checks":      checks,
		"ready_count": ready,
		"total_count": len(checks),
	})
}

func (s *Server) handleGlobalSearch(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if q == "" {
		writeOK(w, http.StatusOK, []model.SearchHit{})
		return
	}
	hits := make([]model.SearchHit, 0, 24)
	add := func(h model.SearchHit) {
		if len(hits) < 40 {
			hits = append(hits, h)
		}
	}
	ctx := r.Context()
	if sites, err := s.proxy.ListSites(); err == nil {
		for _, st := range sites {
			if strings.Contains(strings.ToLower(st.Name), q) || strings.Contains(strings.ToLower(strings.Join(st.Domains, " ")), q) {
				add(model.SearchHit{Kind: "site", ID: st.Name, Title: st.Name, Subtitle: strings.Join(st.Domains, ", "), Route: "sites?tab=sites"})
			}
		}
	}
	if len(hits) < 40 && ctx.Err() == nil {
		if stacks, err := s.runtime.ListStacks(); err == nil {
			for _, st := range stacks {
				if strings.Contains(strings.ToLower(st.Name), q) || strings.Contains(strings.ToLower(st.Description), q) {
					add(model.SearchHit{Kind: "stack", ID: st.Name, Title: st.Name, Subtitle: st.Status, Route: "containers?tab=stacks"})
				}
			}
		}
	}
	if len(hits) < 40 && ctx.Err() == nil {
		if svcs, err := s.runtime.ListServices(); err == nil {
			for _, sv := range svcs {
				if strings.Contains(strings.ToLower(sv.Name), q) || strings.Contains(strings.ToLower(sv.Description), q) {
					add(model.SearchHit{Kind: "service", ID: sv.Name, Title: sv.Name, Subtitle: sv.ExecStart, Route: "services"})
				}
			}
		}
	}
	if len(hits) < 40 && ctx.Err() == nil {
		if caps, _ := s.capabilitiesCached(false); caps.Docker {
			if cs, err := s.runtime.ListContainers(ctx, true); err == nil {
				for _, c := range cs {
					if strings.Contains(strings.ToLower(c.Name), q) || strings.Contains(strings.ToLower(c.Image), q) {
						add(model.SearchHit{Kind: "container", ID: c.ID, Title: c.Name, Subtitle: c.Image, Route: "containers?tab=containers"})
					}
				}
			}
		}
	}
	if len(hits) < 40 && ctx.Err() == nil {
		if plist, err := s.plans.ListSummaries("", 200); err == nil {
			for _, p := range plist {
				if strings.Contains(strings.ToLower(p.Title), q) || strings.Contains(strings.ToLower(p.ResourceName), q) {
					add(model.SearchHit{Kind: "plan", ID: p.ID, Title: p.Title, Subtitle: p.Status, Route: "plans?tab=pending"})
				}
			}
		}
	}
	if len(hits) < 40 {
		for _, tpl := range catalog.List("", q) {
			add(model.SearchHit{Kind: "app", ID: tpl.ID, Title: tpl.Name, Subtitle: tpl.Category + " · " + tpl.Summary, Route: "apps"})
		}
	}
	if len(hits) < 40 {
		for _, c := range s.loadCertMeta() {
			if strings.Contains(strings.ToLower(c.Host), q) || strings.Contains(strings.ToLower(c.Issuer), q) {
				add(model.SearchHit{Kind: "cert", ID: c.ID, Title: c.Host, Subtitle: fmt.Sprintf("%dd left", c.DaysRemaining), Route: "sites?tab=certs"})
			}
		}
	}
	if len(hits) < 40 && s.backup != nil {
		if scheds, err := s.backup.ListSchedules(); err == nil {
			for _, sc := range scheds {
				if strings.Contains(strings.ToLower(sc.Name), q) || strings.Contains(strings.ToLower(sc.Command), q) {
					add(model.SearchHit{Kind: "schedule", ID: sc.ID, Title: sc.Name, Subtitle: sc.CronExpr, Route: "automation?tab=cron"})
				}
			}
		}
	}
	if len(hits) < 40 && s.dbmgr != nil {
		if conns, err := s.dbmgr.ListConnections(); err == nil {
			for _, cn := range conns {
				hay := strings.ToLower(strings.Join([]string{cn.Name, cn.Engine, cn.Host, cn.Database, cn.Notes}, " "))
				if strings.Contains(hay, q) {
					sub := cn.Engine
					if cn.Host != "" {
						if cn.Port > 0 {
							sub = fmt.Sprintf("%s · %s:%d", cn.Engine, cn.Host, cn.Port)
						} else {
							sub = fmt.Sprintf("%s · %s", cn.Engine, cn.Host)
						}
					} else if cn.FilePath != "" {
						sub = fmt.Sprintf("%s · %s", cn.Engine, cn.FilePath)
					}
					add(model.SearchHit{Kind: "database", ID: cn.ID, Title: cn.Name, Subtitle: sub, Route: "databases"})
				}
			}
		}
	}
	if len(hits) < 40 && s.acme != nil {
		for _, ord := range s.acme.ListOrders() {
			domains := strings.Join(ord.Domains, ", ")
			hay := strings.ToLower(strings.Join([]string{domains, ord.ID, ord.Status, ord.ChallengeType, ord.DNSProvider}, " "))
			if strings.Contains(hay, q) {
				title := domains
				if title == "" {
					title = ord.ID
				}
				sub := ord.Status
				if ord.ChallengeType != "" {
					sub = fmt.Sprintf("%s · %s", ord.Status, ord.ChallengeType)
				}
				add(model.SearchHit{Kind: "acme", ID: ord.ID, Title: title, Subtitle: sub, Route: "sites?tab=acme"})
			}
		}
	}
	if len(hits) < 40 && s.alerts != nil {
		for _, rl := range s.alerts.ListRules() {
			hay := strings.ToLower(strings.Join([]string{rl.Name, rl.Type, rl.Target, rl.Severity}, " "))
			if strings.Contains(hay, q) {
				add(model.SearchHit{Kind: "alert", ID: rl.ID, Title: rl.Name, Subtitle: fmt.Sprintf("%s · %s", rl.Severity, rl.Type), Route: "alerts?tab=rules"})
			}
		}
		for _, ch := range s.alerts.ListChannels() {
			// Intentionally exclude TargetURL, SecretKey, and ChatID to prevent secret leakage.
			if strings.Contains(strings.ToLower(ch.Name), q) || strings.Contains(strings.ToLower(ch.Type), q) {
				add(model.SearchHit{Kind: "alert", ID: ch.ID, Title: ch.Name, Subtitle: ch.Type, Route: "alerts?tab=channels"})
			}
		}
	}
	if len(hits) < 40 && s.firewall != nil {
		if fwState, err := s.firewall.GetState(); err == nil {
			for _, rl := range fwState.Rules {
				hay := strings.ToLower(strings.Join([]string{rl.Comment, rl.Port, rl.Source, rl.Action, rl.Protocol}, " "))
				if strings.Contains(hay, q) {
					title := strings.TrimSpace(rl.Comment)
					if title == "" {
						title = fmt.Sprintf("%s %s/%s", rl.Action, rl.Protocol, rl.Port)
					}
					sub := fmt.Sprintf("%s %s", rl.Action, rl.Direction)
					if rl.Port != "" {
						sub += " " + rl.Protocol + "/" + rl.Port
					}
					if rl.Source != "" {
						sub += " from " + rl.Source
					}
					add(model.SearchHit{Kind: "firewall", ID: rl.ID, Title: title, Subtitle: sub, Route: "firewall"})
				}
			}
		}
	}
	if len(hits) < 40 && s.backup != nil {
		if archs, err := s.backup.ListArchives(); err == nil {
			for _, a := range archs {
				hay := strings.ToLower(strings.Join([]string{a.Filename, a.ID, a.PolicyID}, " "))
				if strings.Contains(hay, q) {
					sub := a.PolicyID
					if a.Encrypted {
						if sub != "" {
							sub += " · encrypted"
						} else {
							sub = "encrypted"
						}
					}
					add(model.SearchHit{Kind: "backup", ID: a.ID, Title: a.Filename, Subtitle: sub, Route: "automation?tab=backups"})
				}
			}
		}
	}
	if len(hits) < 40 && s.probes != nil {
		for _, ps := range s.probes.ListStatuses() {
			hay := strings.ToLower(strings.Join([]string{ps.Target.Name, ps.Target.Type, ps.Target.URLOrAddr, ps.State}, " "))
			if strings.Contains(hay, q) {
				add(model.SearchHit{Kind: "probe", ID: ps.Target.ID, Title: ps.Target.Name, Subtitle: fmt.Sprintf("%s · %s", strings.ToUpper(ps.Target.Type), ps.State), Route: "overview"})
			}
		}
	}
	writeOK(w, http.StatusOK, hits)
}

// ---- App Store (Offline Embedded Catalog) ----

func requestLang(r *http.Request) string {
	lang := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang")))
	if lang == "" {
		lang = strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language")))
	}
	if strings.HasPrefix(lang, "en") {
		return "en"
	}
	return "zh"
}

func (s *Server) handleListApps(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	items := catalog.ListLang(r.URL.Query().Get("category"), r.URL.Query().Get("q"), requestLang(r))
	writeOK(w, http.StatusOK, map[string]any{
		"categories": catalog.Categories(),
		"apps":       items,
	})
}

func (s *Server) handleGetApp(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	tpl, ok := catalog.GetLang(r.PathValue("id"), requestLang(r))
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "app template not found")
		return
	}
	writeOK(w, http.StatusOK, tpl)
}

func (s *Server) handlePreviewApp(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Values map[string]string `json:"values"`
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	rendered, err := catalog.RenderLang(r.PathValue("id"), req.Values, requestLang(r))
	if err != nil {
		if errors.Is(err, catalog.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "app template not found")
			return
		}
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	envKeys := make([]string, 0, len(rendered.Env))
	for k := range rendered.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	target := "stacks/" + rendered.AppName + "/compose.yaml"
	before, _ := s.store.ReadFile(target)
	writeOK(w, http.StatusOK, map[string]any{
		"template_id":         rendered.TemplateID,
		"app_name":            rendered.AppName,
		"compose_yaml":        rendered.ComposeYAML,
		"env_keys":            envKeys,
		"default_site_domain": rendered.DefaultSiteDomain,
		"proxy_port":          rendered.ProxyPort,
		"warnings":            rendered.Warnings,
		"diff":                diff.Unified(target, before, rendered.ComposeYAML, 3),
		"equivalent_commands": []string{
			fmt.Sprintf("docker compose -f %s -p keel-%s up -d", target, rendered.AppName),
		},
	})
}

func (s *Server) handleDeployApp(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Values     map[string]string `json:"values"`
		Mode       string            `json:"mode"` // "plan" | "apply"
		StartAfter bool              `json:"start_after"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "plan"
	}
	if mode != "plan" && mode != "apply" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "mode must be 'plan' or 'apply'")
		return
	}
	if mode == "apply" && !auth.ScopeAllows(id.Scope, model.ScopeOperator) {
		writeErr(w, http.StatusForbidden, "scope_denied", "direct app deploy requires operator scope (use mode='plan')")
		return
	}
	if mode == "plan" && !auth.ScopeAllows(id.Scope, model.ScopeProposeOnly) {
		writeErr(w, http.StatusForbidden, "scope_denied", "requires propose_only scope")
		return
	}
	rendered, err := catalog.RenderLang(r.PathValue("id"), req.Values, requestLang(r))
	if err != nil {
		if errors.Is(err, catalog.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "not_found", "app template not found")
			return
		}
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	stack := model.Stack{
		Name:        rendered.AppName,
		ComposeYAML: rendered.ComposeYAML,
		Env:         rendered.Env,
		Description: "Deployed from App Store template " + rendered.TemplateID,
		Enabled:     true,
		AutoRestart: true,
	}
	if mode == "plan" {
		payload, _ := json.Marshal(stack)
		src := "api"
		if id.Kind == "session" {
			src = "manual"
		}
		p, err := s.plans.Create(plans.CreateRequest{
			Title:        fmt.Sprintf("Deploy %s (%s)", rendered.AppName, rendered.TemplateID),
			Rationale:    "App Store template deployment requested via Keel",
			Source:       src,
			Author:       actorOf(id),
			ResourceType: "stack",
			ResourceName: rendered.AppName,
			Action:       "create",
			Payload:      payload,
		})
		if err != nil {
			writeErr(w, http.StatusBadRequest, "plan_error", err.Error())
			return
		}
		writeOK(w, http.StatusCreated, map[string]any{"mode": "plan", "plan": p})
		return
	}
	saved, rev, err := s.runtime.SaveStack(stack, actorOf(id), id.Kind)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "deploy_error", err.Error())
		return
	}
	saved.Env = nil
	resp := map[string]any{"mode": "apply", "stack": saved, "revision": rev, "warnings": rendered.Warnings}
	if req.StartAfter && s.runtime.DockerAvailable() {
		if act, aErr := s.runtime.RunStackAction(r.Context(), saved.Name, "up"); aErr == nil {
			resp["action_result"] = act
		}
	}
	writeOK(w, http.StatusCreated, resp)
}

// ---- Docker Explorer & `docker run` Converter ----

func (s *Server) ensureDockerAvailable(w http.ResponseWriter) bool {
	if !s.runtime.DockerAvailable() {
		writeErr(w, http.StatusServiceUnavailable, "daemon_unavailable", "Docker daemon is not available on this host")
		return false
	}
	return true
}

func (s *Server) handleDockerInfo(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.runtime.DockerAvailable() {
		writeOK(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	info, err := s.runtime.DockerInfo(r.Context())
	if err != nil {
		writeOK(w, http.StatusOK, map[string]any{"available": false, "error": err.Error()})
		return
	}
	writeOK(w, http.StatusOK, info)
}

func (s *Server) handleDockerContainers(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	all := r.URL.Query().Get("all") != "0" && r.URL.Query().Get("all") != "false"
	list, err := s.runtime.ListContainers(r.Context(), all)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleDockerContainerAction(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	cid := r.PathValue("id")
	action := r.PathValue("action")
	if !validDockerIDRe.MatchString(cid) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid container id")
		return
	}
	switch action {
	case "start", "stop", "restart", "pause", "unpause", "remove":
	default:
		writeErr(w, http.StatusBadRequest, "validation_failed", "unsupported container action")
		return
	}
	res, err := s.runtime.ContainerAction(r.Context(), cid, action)
	if err != nil {
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: actorOf(id), Source: id.Kind, Action: "docker.container." + action, Target: cid, Status: "error", Summary: err.Error(),
		})
		writeErr(w, http.StatusBadRequest, "docker_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "docker.container." + action, Target: cid, Status: "ok", Summary: "container action " + action,
	})
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDockerContainerInspect(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	cid := r.PathValue("id")
	if !validDockerIDRe.MatchString(cid) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid container id")
		return
	}
	res, err := s.runtime.ContainerInspect(r.Context(), cid)
	if err != nil {
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDockerStats(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	stats, err := s.runtime.ContainerStats(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, stats)
}

func (s *Server) handleDockerImages(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	list, err := s.runtime.ListImages(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleDockerPullImage(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	var req struct {
		Image string `json:"image"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	ref := strings.TrimSpace(req.Image)
	if !validImageRefRe.MatchString(ref) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid OCI image reference")
		return
	}
	res, err := s.runtime.PullImage(r.Context(), ref)
	status := "ok"
	if err != nil {
		status = "error"
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "docker.image.pull", Target: ref, Status: status, Summary: "pull image " + ref,
	})
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDockerRemoveImage(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	imgID := r.PathValue("id")
	if !validImageRefRe.MatchString(imgID) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid image identifier")
		return
	}
	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
	res, err := s.runtime.RemoveImage(r.Context(), imgID, force)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "docker_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "docker.image.remove", Target: imgID, Status: "ok", Summary: "removed image",
	})
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDockerVolumes(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	list, err := s.runtime.ListVolumes(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleDockerRemoveVolume(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	name := r.PathValue("name")
	if !validDockerIDRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid volume name")
		return
	}
	res, err := s.runtime.RemoveVolume(r.Context(), name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "docker_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "docker.volume.remove", Target: name, Status: "ok", Summary: "removed volume",
	})
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDockerNetworks(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	list, err := s.runtime.ListNetworks(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleDockerDF(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	df, err := s.runtime.SystemDF(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, df)
}

func (s *Server) handleDockerPrune(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if !s.ensureDockerAvailable(w) {
		return
	}
	var req struct {
		Kind string `json:"kind"` // "images" | "containers" | "volumes" | "networks" | "all"
	}
	if !decodeOptionalJSON(w, r, &req) {
		return
	}
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "images"
	}
	switch kind {
	case "images", "containers", "volumes", "networks", "all":
	default:
		writeErr(w, http.StatusBadRequest, "validation_failed", "unsupported prune kind")
		return
	}
	res, err := s.runtime.PruneUnused(r.Context(), kind)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "docker_error", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "docker.prune", Target: kind, Status: "ok", Summary: "pruned unused " + kind,
	})
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleDockerConvert(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Command string `json:"command"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	res, err := kruntime.ConvertDockerRun(req.Command)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_docker_cmd", err.Error())
		return
	}
	writeOK(w, http.StatusOK, res)
}

// ---- SSL/TLS Certificate Manager ----

func (s *Server) loadCertMeta() []model.CertInfo {
	raw, err := s.store.ReadPrivate(certsMetaRel)
	if err != nil {
		return []model.CertInfo{}
	}
	var out []model.CertInfo
	if json.Unmarshal([]byte(raw), &out) != nil {
		return []model.CertInfo{}
	}
	now := time.Now().UTC()
	for i := range out {
		if !out[i].NotAfter.IsZero() {
			days := int(out[i].NotAfter.Sub(now).Hours() / 24)
			out[i].DaysRemaining = days
			switch {
			case days < 0:
				out[i].Status = "expired"
			case days < tlsinfo.ExpiringThresholdDays:
				out[i].Status = "expiring"
			default:
				out[i].Status = "ok"
			}
		}
	}
	return out
}

func (s *Server) saveCertMeta(list []model.CertInfo) error {
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return s.store.WritePrivate(certsMetaRel, string(raw)+"\n")
}

func reportToCertInfo(id, host string, rep tlsinfo.CertReport) model.CertInfo {
	src := rep.Source
	if src == "pem" {
		src = "custom"
	} else if src == "generated" {
		src = "self_signed"
	}
	return model.CertInfo{
		ID:            id,
		Host:          host,
		Issuer:        rep.Issuer,
		Subject:       rep.Subject,
		SANs:          rep.DNSNames,
		Source:        src,
		NotBefore:     rep.NotBefore,
		NotAfter:      rep.NotAfter,
		DaysRemaining: rep.DaysRemaining,
		SelfSigned:    rep.SelfSigned,
		TLSVersion:    rep.TLSVersion,
		Status:        rep.Status,
		Error:         rep.Error,
	}
}

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	managed := s.loadCertMeta()
	discovered := tlsinfo.DiscoverLocalCerts(tlsinfo.DefaultLocalCertDirs())
	for _, rep := range discovered {
		managed = append(managed, reportToCertInfo("local_"+shortHashStr(rep.FingerprintSHA256), rep.Target, rep))
	}
	writeOK(w, http.StatusOK, managed)
}

func (s *Server) handleInspectCert(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	host := strings.TrimSpace(req.Host)
	if host == "" || strings.ContainsAny(host, "\r\n\t /\\") {
		writeErr(w, http.StatusBadRequest, "validation_failed", "valid host is required")
		return
	}
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 443
	}
	rep, err := tlsinfo.InspectRemote(r.Context(), host, req.Port, 5*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "tls_inspect_failed", err.Error())
		return
	}
	writeOK(w, http.StatusOK, rep)
}

func (s *Server) handleImportCert(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Name    string `json:"name"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if err := model.ValidateName(req.Name); err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	rep, err := tlsinfo.ValidatePEMPair(req.CertPEM, req.KeyPEM)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "invalid_pem", err.Error())
		return
	}
	certID := "crt_" + req.Name
	if err := s.store.WritePrivate("certs/public/"+certID+".pem", req.CertPEM); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := s.store.WritePrivate("certs/private/"+certID+".key", req.KeyPEM); err != nil {
		writeStoreErr(w, err)
		return
	}
	host := req.Name
	if len(rep.DNSNames) > 0 {
		host = rep.DNSNames[0]
	}
	info := reportToCertInfo(certID, host, rep)
	info.Source = "custom"
	list := s.loadCertMeta()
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
	if err := s.saveCertMeta(list); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "cert.import", Target: certID, Status: "ok", Summary: "imported custom TLS cert for " + host,
	})
	writeOK(w, http.StatusCreated, info)
}

func (s *Server) handleGenerateSelfSignedCert(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	var req struct {
		Name  string   `json:"name"`
		Hosts []string `json:"hosts"`
		Days  int      `json:"days"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if err := model.ValidateName(req.Name); err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	if len(req.Hosts) == 0 {
		writeErr(w, http.StatusBadRequest, "validation_failed", "at least one host is required")
		return
	}
	if req.Days <= 0 || req.Days > 825 {
		req.Days = 365
	}
	certPEM, keyPEM, rep, err := tlsinfo.GenerateSelfSigned(req.Hosts, req.Days)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "cert_error", err.Error())
		return
	}
	certID := "crt_" + req.Name
	if err := s.store.WritePrivate("certs/public/"+certID+".pem", certPEM); err != nil {
		writeStoreErr(w, err)
		return
	}
	if err := s.store.WritePrivate("certs/private/"+certID+".key", keyPEM); err != nil {
		writeStoreErr(w, err)
		return
	}
	info := reportToCertInfo(certID, req.Hosts[0], rep)
	info.Source = "self_signed"
	list := s.loadCertMeta()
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
	if err := s.saveCertMeta(list); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "cert.generate", Target: certID, Status: "ok", Summary: fmt.Sprintf("generated self-signed TLS cert (%dd)", req.Days),
	})
	writeOK(w, http.StatusCreated, info)
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	certID := r.PathValue("id")
	if strings.HasPrefix(certID, "local_") {
		writeErr(w, http.StatusForbidden, "forbidden", "discovered local certificates are read-only")
		return
	}
	list := s.loadCertMeta()
	kept := make([]model.CertInfo, 0, len(list))
	found := false
	for _, c := range list {
		if c.ID == certID {
			found = true
			continue
		}
		kept = append(kept, c)
	}
	if !found {
		writeErr(w, http.StatusNotFound, "not_found", "certificate not found")
		return
	}
	_ = s.store.RemovePrivate("certs/public/" + certID + ".pem")
	_ = s.store.RemovePrivate("certs/private/" + certID + ".key")
	if err := s.saveCertMeta(kept); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "cert.delete", Target: certID, Status: "ok", Summary: "deleted managed certificate",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": certID})
}

// ---- Alerts & Notification Channels ----

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeOK(w, http.StatusOK, []alerts.Rule{})
		return
	}
	writeOK(w, http.StatusOK, s.alerts.ListRules())
}

func (s *Server) handleSaveAlertRule(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeErr(w, http.StatusNotImplemented, "capability_unavailable", "alert engine not initialized")
		return
	}
	var rule alerts.Rule
	if !decodeStrict(w, r, &rule) {
		return
	}
	if pid := r.PathValue("id"); pid != "" {
		rule.ID = pid
	}
	saved, err := s.alerts.SaveRule(rule)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "alert.rule.save", Target: saved.ID, Status: "ok", Summary: "saved alert rule " + saved.Name,
	})
	writeOK(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeErr(w, http.StatusNotImplemented, "capability_unavailable", "alert engine not initialized")
		return
	}
	rid := r.PathValue("id")
	if err := s.alerts.DeleteRule(rid); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "alert.rule.delete", Target: rid, Status: "ok", Summary: "deleted alert rule",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": rid})
}

func (s *Server) handleListAlertChannels(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeOK(w, http.StatusOK, []alerts.Channel{})
		return
	}
	writeOK(w, http.StatusOK, s.alerts.ListChannels())
}

func (s *Server) handleSaveAlertChannel(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeErr(w, http.StatusNotImplemented, "capability_unavailable", "alert engine not initialized")
		return
	}
	var req struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Type      string `json:"type"`
		TargetURL string `json:"target_url"`
		ChatID    string `json:"chat_id"`
		Secret    string `json:"secret"`
		Enabled   bool   `json:"enabled"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	chID := req.ID
	if chID == "" {
		chID = store.NewID("ach")
	}
	secretKey := "alert_channel_" + chID
	// Refuse reusing an existing secret if the target URL changed.
	for _, existing := range s.alerts.ListChannels() {
		if existing.ID == chID && existing.HasSecret {
			if err := store.ValidateSecretTargetChange(existing.TargetURL, req.TargetURL, req.Secret, "********"); err != nil {
				writeErr(w, http.StatusBadRequest, "secret_target_changed", err.Error())
				return
			}
			break
		}
	}
	ch := alerts.Channel{
		ID:        chID,
		Name:      req.Name,
		Type:      req.Type,
		TargetURL: req.TargetURL,
		SecretKey: secretKey,
		ChatID:    req.ChatID,
		Enabled:   req.Enabled,
	}
	if err := alerts.ValidateChannel(&ch); err != nil {
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	writingSecret := req.Secret != "" && req.Secret != "********"
	hadSecret := s.store.HasSecret(secretKey)
	prevSecret := ""
	if writingSecret && hadSecret {
		prevSecret, _ = s.store.GetSecret(secretKey)
	}
	if writingSecret {
		if err := s.store.SetSecret(secretKey, req.Secret); err != nil {
			writeStoreErr(w, err)
			return
		}
	}
	ch.HasSecret = writingSecret || hadSecret
	saved, err := s.alerts.SaveChannel(ch)
	if err != nil {
		if writingSecret {
			if hadSecret {
				_ = s.store.SetSecret(secretKey, prevSecret)
			} else {
				_ = s.store.DeleteSecret(secretKey)
			}
		}
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "alert.channel.save", Target: saved.ID, Status: "ok", Summary: "saved alert channel " + saved.Name,
	})
	writeOK(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeErr(w, http.StatusNotImplemented, "capability_unavailable", "alert engine not initialized")
		return
	}
	cid := r.PathValue("id")
	if err := s.alerts.DeleteChannel(cid); err != nil {
		writeErr(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	_ = s.store.DeleteSecret("alert_channel_" + cid)
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "alert.channel.delete", Target: cid, Status: "ok", Summary: "deleted alert channel",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": cid})
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeErr(w, http.StatusNotImplemented, "capability_unavailable", "alert engine not initialized")
		return
	}
	res, err := s.alerts.TestChannel(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "alert_test_failed", err.Error())
		return
	}
	writeOK(w, http.StatusOK, res)
}

func (s *Server) handleAlertHistory(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeOK(w, http.StatusOK, []alerts.Event{})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	writeOK(w, http.StatusOK, s.alerts.ListEvents(limit))
}

func (s *Server) handleAlertState(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if s.alerts == nil {
		writeOK(w, http.StatusOK, map[string]alerts.RuleState{})
		return
	}
	writeOK(w, http.StatusOK, s.alerts.State())
}

// ---- Processes, Cron Previews/Runs, OS Updates ----

func (s *Server) handleListProcesses(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 250 {
		limit = 50
	}
	sortBy := r.URL.Query().Get("sort")
	list, err := sysinfo.ListProcesses(limit, sortBy)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "process_error", err.Error())
		return
	}
	writeOK(w, http.StatusOK, list)
}

func (s *Server) handleSignalProcess(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil || pid <= 1 {
		writeErr(w, http.StatusBadRequest, "validation_failed", "invalid pid")
		return
	}
	var req struct {
		Signal string `json:"signal"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	if err := sysinfo.SignalProcess(pid, req.Signal); err != nil {
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: actorOf(id), Source: id.Kind, Action: "process.signal", Target: fmt.Sprintf("pid:%d", pid), Status: "denied", Summary: err.Error(),
		})
		writeErr(w, http.StatusForbidden, "signal_denied", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: id.Kind, Action: "process.signal", Target: fmt.Sprintf("pid:%d", pid), Status: "ok", Summary: "sent " + strings.ToUpper(req.Signal),
	})
	writeOK(w, http.StatusOK, map[string]any{"pid": pid, "signal": strings.ToUpper(req.Signal)})
}

func (s *Server) handleSchedulePreview(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	expr := strings.TrimSpace(r.URL.Query().Get("expr"))
	if err := backup.ValidateCron(expr); err != nil {
		writeOK(w, http.StatusOK, map[string]any{"expr": expr, "valid": false, "error": err.Error()})
		return
	}
	nextRuns := make([]time.Time, 0, 5)
	human := backup.HumanizeCron(expr)
	cursor := time.Now().UTC().Truncate(time.Minute)
	for i := 0; i < 5; i++ {
		nt, err := backup.NextRun(expr, cursor)
		if err != nil {
			break
		}
		nextRuns = append(nextRuns, nt)
		cursor = nt
	}
	writeOK(w, http.StatusOK, map[string]any{
		"expr":      expr,
		"valid":     true,
		"human":     human,
		"next_runs": nextRuns,
	})
}

func (s *Server) handleScheduleRuns(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	runs, err := s.backup.ListScheduleRuns(r.PathValue("id"), limit)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, runs)
}

func (s *Server) handleOSUpdates(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, kruntime.ListOSUpdates(r.Context()))
}

// ---- Audit Export ----

func (s *Server) handleExportAudit(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		writeErr(w, http.StatusBadRequest, "validation_failed", "format must be jsonl or csv")
		return
	}
	events, err := s.store.ListAudit(5000, r.URL.Query().Get("action"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit_error", err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="keel-audit.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"id", "timestamp", "actor", "source", "action", "target", "status", "summary"})
		for _, ev := range events {
			_ = cw.Write([]string{
				csvSafe(ev.ID),
				csvSafe(ev.Timestamp.Format(time.RFC3339)),
				csvSafe(ev.Actor),
				csvSafe(ev.Source),
				csvSafe(ev.Action),
				csvSafe(ev.Target),
				csvSafe(ev.Status),
				csvSafe(ev.Summary),
			})
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="keel-audit.jsonl"`)
	enc := json.NewEncoder(w)
	for _, ev := range events {
		_ = enc.Encode(ev)
	}
}

func csvSafe(s string) string {
	if s != "" && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@' || s[0] == '\t' || s[0] == '\r') {
		return "'" + s
	}
	return s
}

// ---- Multi-User RBAC (Admin Session Only) ----

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if id.Role != "" && id.Role != model.RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden", "admin role required")
		return
	}
	writeOK(w, http.StatusOK, s.auth.ListUsers())
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if id.Role != "" && id.Role != model.RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden", "admin role required")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	u, err := s.auth.CreateUser(req.Username, req.Password, req.Role)
	if err != nil {
		if errors.Is(err, auth.ErrUserExists) {
			writeErr(w, http.StatusConflict, "already_exists", err.Error())
			return
		}
		writeErr(w, http.StatusBadRequest, "validation_failed", err.Error())
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: "web", Action: "user.create", Target: u.Username, Status: "ok", Summary: "created user with role " + u.Role,
	})
	writeOK(w, http.StatusCreated, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	if id.Role != "" && id.Role != model.RoleAdmin {
		writeErr(w, http.StatusForbidden, "forbidden", "admin role required")
		return
	}
	username := r.PathValue("username")
	if err := s.auth.DeleteUser(username); err != nil {
		writeStoreErr(w, err)
		return
	}
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: "web", Action: "user.delete", Target: username, Status: "ok", Summary: "deleted user",
	})
	writeOK(w, http.StatusOK, map[string]any{"deleted": username})
}

// ---- Logs Sources / Download & Interactive Terminal WebSocket ----

type terminalSession struct {
	ID         string    `json:"id"`
	User       string    `json:"user"`
	Mode       string    `json:"mode"`
	StartedAt  time.Time `json:"started_at"`
	LastActive time.Time `json:"last_active"`
	cancel     context.CancelFunc
}

type terminalRegistry struct {
	mu       sync.Mutex
	sessions map[string]*terminalSession
}

func newTerminalRegistry() *terminalRegistry {
	return &terminalRegistry{sessions: make(map[string]*terminalSession)}
}

func (tr *terminalRegistry) add(ts *terminalSession) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.sessions) >= maxTerminalSessions {
		return false
	}
	tr.sessions[ts.ID] = ts
	return true
}

func (tr *terminalRegistry) remove(id string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	delete(tr.sessions, id)
}

func (tr *terminalRegistry) touch(id string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if s, ok := tr.sessions[id]; ok {
		s.LastActive = time.Now().UTC()
	}
}

func (tr *terminalRegistry) list() []terminalSession {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	out := make([]terminalSession, 0, len(tr.sessions))
	for _, s := range tr.sessions {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

func (tr *terminalRegistry) closeAll() {
	tr.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(tr.sessions))
	for _, s := range tr.sessions {
		if s.cancel != nil {
			cancels = append(cancels, s.cancel)
		}
	}
	tr.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

func (s *Server) handleLogSources(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	sources := []map[string]string{
		{"source": "audit", "target": "", "label": "Audit Events"},
		{"source": "keel", "target": "", "label": "Keel Panel"},
	}
	if stacks, err := s.runtime.ListStacks(); err == nil {
		for _, st := range stacks {
			sources = append(sources, map[string]string{"source": "stack:" + st.Name, "target": st.Name, "label": "Stack: " + st.Name})
		}
	}
	if sites, err := s.proxy.ListSites(); err == nil {
		for _, st := range sites {
			sources = append(sources, map[string]string{"source": "site:" + st.Name, "target": st.Name, "label": "Site: " + st.Name})
		}
	}
	if svcs, err := s.runtime.ListServices(); err == nil {
		for _, sv := range svcs {
			sources = append(sources, map[string]string{"source": "service:" + sv.Name, "target": sv.Name, "label": "Service: " + sv.Name})
		}
	}
	if s.runtime.DockerAvailable() {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		cs, err := s.runtime.ListContainers(ctx, false)
		cancel()
		if err == nil {
			for _, c := range cs {
				cid := strings.TrimSpace(c.ID)
				if !validDockerIDRe.MatchString(cid) {
					cid = strings.TrimSpace(c.Name)
				}
				if !validDockerIDRe.MatchString(cid) {
					continue
				}
				label := strings.TrimSpace(c.Name)
				if label == "" {
					label = cid
				}
				sources = append(sources, map[string]string{
					"source": "container:" + cid,
					"target": cid,
					"label":  "Container: " + label,
				})
			}
		}
	}
	writeOK(w, http.StatusOK, sources)
}

func (s *Server) validateLogSource(source, target string) (string, error) {
	source = strings.TrimSpace(source)
	target = strings.TrimSpace(target)
	if source == "" {
		source = "audit"
	}
	if target != "" && !strings.Contains(source, ":") {
		source = source + ":" + target
	}
	switch {
	case source == "audit" || source == "keel":
		return source, nil
	case strings.HasPrefix(source, "stack:"):
		if err := model.ValidateName(strings.TrimPrefix(source, "stack:")); err != nil {
			return "", err
		}
		return source, nil
	case strings.HasPrefix(source, "site:"):
		if err := model.ValidateName(strings.TrimPrefix(source, "site:")); err != nil {
			return "", err
		}
		return source, nil
	case strings.HasPrefix(source, "service:"):
		if err := model.ValidateName(strings.TrimPrefix(source, "service:")); err != nil {
			return "", err
		}
		return source, nil
	case strings.HasPrefix(source, "container:"):
		if !validDockerIDRe.MatchString(strings.TrimPrefix(source, "container:")) {
			return "", fmt.Errorf("invalid container log target %q", source)
		}
		return source, nil
	default:
		return "", fmt.Errorf("unknown log source %q", source)
	}
}

func (s *Server) handleDownloadLogs(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	source, err := s.validateLogSource(r.URL.Query().Get("source"), r.URL.Query().Get("target"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "logs_error", err.Error())
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 || lines > 2000 {
		lines = 500
	}
	entries, err := s.runtime.TailLogs(source, lines, r.URL.Query().Get("q"), r.URL.Query().Get("level"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "logs_error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="keel-logs.log"`)
	for _, e := range entries {
		_, _ = fmt.Fprintf(w, "%s [%s] %s %s\n", e.Timestamp, strings.ToUpper(e.Level), e.Source, e.Message)
	}
}

func (s *Server) handleTerminalSessions(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	writeOK(w, http.StatusOK, s.terminals.list())
}

func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	settings, _ := s.store.LoadSettings()
	if !s.cfg.AllowShell || !settings.AllowShell {
		writeErr(w, http.StatusForbidden, "shell_disabled", "interactive terminal requires --allow-shell flag and settings.allow_shell enabled")
		return
	}
	if !sameOriginCheck(r) {
		writeErr(w, http.StatusForbidden, "origin_denied", "WebSocket origin does not match server host")
		return
	}
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	if cols < 1 {
		cols = 80
	} else if cols > 500 {
		cols = 500
	}
	if rows < 1 {
		rows = 24
	} else if rows > 500 {
		rows = 500
	}
	sid := store.NewID("term")
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Hour)
	ts := &terminalSession{ID: sid, User: actorOf(id), Mode: "pipe", StartedAt: time.Now().UTC(), LastActive: time.Now().UTC(), cancel: cancel}
	if !s.terminals.add(ts) {
		cancel()
		writeErr(w, http.StatusTooManyRequests, "rate_limited", "maximum concurrent terminal sessions reached")
		return
	}
	defer func() {
		s.terminals.remove(sid)
		cancel()
	}()

	ws, err := upgradeWebSocket(w, r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "ws_upgrade_failed", err.Error())
		return
	}
	defer ws.Close()

	sh, err := startInteractiveShell(ctx, s.store.DataDir(), cols, rows)
	if err != nil {
		msg, _ := json.Marshal(map[string]any{"type": "error", "message": err.Error()})
		_ = ws.writeText(msg)
		_ = ws.writeClose(1011, "shell start failed")
		return
	}
	defer sh.Close()
	ts.Mode = sh.Mode()
	started := time.Now()
	_ = s.store.AppendAudit(model.AuditEvent{
		Actor: actorOf(id), Source: "terminal", Action: "terminal.open", Target: sid, Status: "ok", Summary: "opened interactive session (" + sh.Mode() + ")",
	})
	defer func() {
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor: actorOf(id), Source: "terminal", Action: "terminal.close", Target: sid, Status: "ok", Summary: fmt.Sprintf("closed session after %s", time.Since(started).Round(time.Second)),
		})
	}()

	ready, _ := json.Marshal(map[string]any{"type": "ready", "session_id": sid, "mode": sh.Mode(), "interactive": true})
	_ = ws.writeText(ready)

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		buf := make([]byte, 4096)
		for {
			n, rErr := sh.Read(buf)
			if n > 0 {
				if wErr := ws.writeBinary(buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()

	// Close the WebSocket immediately when the shell exits or context expires
	// so ws.readMessage never hangs waiting for client input.
	go func() {
		select {
		case <-doneCh:
			_ = ws.writeClose(1000, "shell exited")
			_ = ws.Close()
		case <-ctx.Done():
			_ = ws.writeClose(1000, "session ended")
			_ = ws.Close()
		}
	}()

	pingStop := make(chan struct{})
	go func() {
		tk := time.NewTicker(30 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-pingStop:
				return
			case <-tk.C:
				if err := ws.writePing(); err != nil {
					cancel()
					return
				}
			}
		}
	}()
	defer close(pingStop)

	for {
		select {
		case <-doneCh:
			_ = ws.writeClose(1000, "shell exited")
			return
		case <-ctx.Done():
			_ = ws.writeClose(1000, "session ended")
			return
		default:
		}
		op, payload, rErr := ws.readMessage(15 * time.Minute)
		if rErr != nil {
			return
		}
		s.terminals.touch(sid)
		if op == wsOpText && len(payload) > 0 && payload[0] == '{' {
			var ctrl struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
				Data string `json:"data"`
			}
			if json.Unmarshal(payload, &ctrl) == nil {
				switch ctrl.Type {
				case "resize":
					if c, rr, ok := parseTerminalResize(ctrl.Cols, ctrl.Rows); ok {
						_ = sh.Resize(c, rr)
					}
					continue
				case "ping":
					continue
				case "input":
					_, _ = sh.Write([]byte(ctrl.Data))
					continue
				}
			}
		}
		if len(payload) > 0 {
			if _, err := sh.Write(payload); err != nil {
				return
			}
		}
	}
}

func parseTerminalResize(cols, rows int) (int, int, bool) {
	if cols < 1 || cols > 500 || rows < 1 || rows > 500 {
		return 0, 0, false
	}
	return cols, rows, true
}

func sameOriginCheck(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// Non-browser CLI WebSocket clients omit Origin; browser CSRF protection always sends Origin.
		return true
	}
	host := strings.TrimSpace(r.Host)
	return strings.EqualFold(origin, "http://"+host) || strings.EqualFold(origin, "https://"+host)
}

func binExists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func shortHashStr(s string) string {
	if s == "" {
		return store.NewID("c")
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}
