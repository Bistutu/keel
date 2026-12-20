package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/mcp"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/proxy"
	kruntime "github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/syssec"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

const certsMetaRel = "certs/meta.json"

// wireMCPProviders attaches all optional MCP providers to a stdio MCP server
// without starting background schedulers (e.g., backup cron or probes loop)
// that could race a running keel daemon. The returned cleanup function stops
// the metrics sampler.
func wireMCPProviders(m *mcp.Server, st *store.Store, rt *kruntime.Manager) func() {
	sampler := sysinfo.NewSampler()
	sampler.Start(3 * time.Second)

	bm := backup.New(st)

	m.SetMetrics(mcpMetricsAdapter{sampler: sampler})
	m.SetDocker(mcpDockerAdapter{rt: rt})
	m.SetCerts(mcpCertAdapter{st: st})
	if al, err := alerts.New(alerts.Options{
		DataDir:        st.DataDir(),
		HTTPClient:     netguard.NewSafeClient(10*time.Second, false),
		SecretResolver: st.GetSecret,
	}); err == nil {
		m.SetAlerts(mcpAlertAdapter{engine: al})
	} else {
		fmt.Fprintf(os.Stderr, "keel mcp: alerts provider disabled: %v\n", err)
	}
	m.SetCron(mcpCronAdapter{bm: bm})
	m.SetBackup(mcpBackupAdapter{bm: bm})
	if dm, err := dbmgr.New(dbmgr.Options{
		DataDir:      st.DataDir(),
		GetSecret:    st.GetSecret,
		SetSecret:    st.SetSecret,
		DeleteSecret: st.DeleteSecret,
	}); err == nil {
		m.SetDatabase(mcpDatabaseAdapter{dm: dm})
	} else {
		fmt.Fprintf(os.Stderr, "keel mcp: database provider disabled: %v\n", err)
	}
	m.SetSecurity(mcpSecurityAdapter{mgr: syssec.New(syssec.Options{})})
	if ac, err := acme.New(acme.Options{
		DataDir:            st.DataDir(),
		GetSecret:          st.GetSecret,
		SetSecret:          st.SetSecret,
		DeleteSecret:       st.DeleteSecret,
		DefaultStagingMode: true,
	}); err == nil {
		m.SetACME(mcpACMEAdapter{mgr: ac})
	} else {
		fmt.Fprintf(os.Stderr, "keel mcp: acme provider disabled: %v\n", err)
	}
	m.SetAccessStats(mcpAccessStatsAdapter{pr: proxy.New(st)})
	if prb, err := probes.New(probes.Options{Store: st}); err == nil {
		m.SetProbes(mcpProbesAdapter{mgr: prb})
	} else {
		fmt.Fprintf(os.Stderr, "keel mcp: probes provider disabled: %v\n", err)
	}
	m.SetAuditVerify(mcpAuditVerifyAdapter{st: st})
	m.SetS3Backup(mcpS3BackupAdapter{bm: bm, st: st})

	return func() {
		sampler.Close()
	}
}

type mcpMetricsAdapter struct {
	sampler *sysinfo.Sampler
}

func (a mcpMetricsAdapter) Latest() model.HostMetrics {
	return a.sampler.Latest()
}

func (a mcpMetricsAdapter) HistoryRange(rangeSpec string) []model.MetricPoint {
	return a.sampler.HistoryRange(rangeSpec)
}

func (a mcpMetricsAdapter) ListProcesses(limit int, sortBy string) ([]model.ProcessInfo, error) {
	return sysinfo.ListProcesses(limit, sortBy)
}

type mcpDockerAdapter struct {
	rt *kruntime.Manager
}

func (a mcpDockerAdapter) Info(ctx context.Context) (any, error) {
	if !a.rt.DockerAvailable() {
		return map[string]any{"available": false}, nil
	}
	return a.rt.DockerInfo(ctx)
}

func (a mcpDockerAdapter) ListContainers(ctx context.Context, all bool) ([]model.DockerContainer, error) {
	return a.rt.ListContainers(ctx, all)
}

func (a mcpDockerAdapter) ListImages(ctx context.Context) ([]model.DockerImage, error) {
	return a.rt.ListImages(ctx)
}

func (a mcpDockerAdapter) ListVolumes(ctx context.Context) ([]model.DockerVolume, error) {
	return a.rt.ListVolumes(ctx)
}

func (a mcpDockerAdapter) ListNetworks(ctx context.Context) ([]model.DockerNetwork, error) {
	return a.rt.ListNetworks(ctx)
}

func (a mcpDockerAdapter) Stats(ctx context.Context) (any, error) {
	return a.rt.ContainerStats(ctx)
}

func (a mcpDockerAdapter) ConvertRun(cmd string) (model.ComposeConvertResult, error) {
	return kruntime.ConvertDockerRun(cmd)
}

type mcpCertAdapter struct {
	st *store.Store
}

func (a mcpCertAdapter) ListCerts() []model.CertInfo {
	managed := loadCertMetaReadOnly(a.st)
	for _, rep := range tlsinfo.DiscoverLocalCerts(tlsinfo.DefaultLocalCertDirs()) {
		managed = append(managed, reportToCertInfo("local_"+shortHashStr(rep.FingerprintSHA256), rep.Target, rep))
	}
	return managed
}

func (a mcpCertAdapter) GetCert(id string) (model.CertInfo, error) {
	for _, c := range a.ListCerts() {
		if c.ID == id {
			return c, nil
		}
	}
	return model.CertInfo{}, store.ErrNotFound
}

func loadCertMetaReadOnly(st *store.Store) []model.CertInfo {
	raw, err := st.ReadPrivate(certsMetaRel)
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

func shortHashStr(s string) string {
	if s == "" {
		return store.NewID("c")
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

type mcpAlertAdapter struct {
	engine *alerts.Engine
}

func (a mcpAlertAdapter) ListRules() []model.AlertRule {
	src := a.engine.ListRules()
	out := make([]model.AlertRule, 0, len(src))
	for _, r := range src {
		out = append(out, model.AlertRule{
			ID:              r.ID,
			Name:            r.Name,
			Type:            r.Type,
			Threshold:       r.Threshold,
			ForSeconds:      r.ForSeconds,
			CooldownMinutes: r.CooldownMinutes,
			QuietHours:      r.QuietHours,
			Severity:        r.Severity,
			ChannelIDs:      r.ChannelIDs,
			Enabled:         r.Enabled,
		})
	}
	return out
}

func (a mcpAlertAdapter) ListChannels() []model.AlertChannel {
	src := a.engine.ListChannels()
	out := make([]model.AlertChannel, 0, len(src))
	for _, c := range src {
		out = append(out, model.AlertChannel{
			ID:        c.ID,
			Name:      c.Name,
			Kind:      c.Type,
			URL:       c.TargetURL,
			ChatID:    c.ChatID,
			HasSecret: c.HasSecret,
			Enabled:   c.Enabled,
		})
	}
	return out
}

func (a mcpAlertAdapter) ListEvents(limit int) []model.AlertEvent {
	src := a.engine.ListEvents(limit)
	out := make([]model.AlertEvent, 0, len(src))
	for _, e := range src {
		out = append(out, model.AlertEvent{
			ID:        e.ID,
			RuleID:    e.RuleID,
			Severity:  e.Severity,
			Title:     e.RuleName,
			Detail:    e.Message,
			Status:    e.Status,
			CreatedAt: e.Timestamp,
		})
	}
	return out
}

type mcpCronAdapter struct {
	bm *backup.Manager
}

func (a mcpCronAdapter) ListSchedules() ([]model.ScheduleTask, error) {
	return a.bm.ListSchedules()
}

func (a mcpCronAdapter) ListRuns(taskID string, limit int) ([]model.ScheduleRun, error) {
	return a.bm.ListScheduleRuns(taskID, limit)
}

type mcpBackupAdapter struct {
	bm *backup.Manager
}

func (a mcpBackupAdapter) ListPolicies() ([]model.BackupPolicy, error) {
	return a.bm.ListPolicies()
}

func (a mcpBackupAdapter) ListArchives() ([]model.BackupArchive, error) {
	return a.bm.ListArchives()
}

func (a mcpBackupAdapter) VerifyArchive(id, passphrase string) (bool, string, error) {
	return a.bm.VerifyArchive(id, passphrase)
}

func (a mcpBackupAdapter) PreviewRestore(id, passphrase string) (model.RestorePreview, error) {
	return a.bm.PreviewRestore(id, passphrase)
}

type mcpDatabaseAdapter struct {
	dm *dbmgr.Manager
}

func (a mcpDatabaseAdapter) DriverStatus() map[string]bool {
	return a.dm.DriverStatus()
}

func (a mcpDatabaseAdapter) ListConnections() (any, error) {
	return a.dm.ListConnections()
}

func (a mcpDatabaseAdapter) Ping(ctx context.Context, connID string) (any, error) {
	return a.dm.Ping(ctx, connID)
}

func (a mcpDatabaseAdapter) ListDatabases(ctx context.Context, connID string) (any, error) {
	return a.dm.ListDatabases(ctx, connID)
}

func (a mcpDatabaseAdapter) ListTables(ctx context.Context, connID, dbName string) (any, error) {
	return a.dm.ListTables(ctx, connID, dbName)
}

func (a mcpDatabaseAdapter) QueryReadOnly(ctx context.Context, connID, dbName, query string, maxRows int) (any, error) {
	return a.dm.Query(ctx, connID, dbName, query, false, maxRows)
}

type mcpSecurityAdapter struct {
	mgr *syssec.Manager
}

func (a mcpSecurityAdapter) SSHStatus(ctx context.Context) (any, error) {
	cfg, _, err := a.mgr.LoadSSHConfig()
	if err != nil {
		return map[string]any{"available": false, "message": err.Error()}, nil
	}
	return map[string]any{"available": true, "settings": cfg}, nil
}

func (a mcpSecurityAdapter) SSHKeys() (any, error) {
	keyPath, err := defaultAuthorizedKeysPath()
	if err != nil {
		return []syssec.SSHKey{}, nil
	}
	keys, err := syssec.ListAuthorizedKeys(keyPath)
	if err != nil {
		return []syssec.SSHKey{}, nil
	}
	return keys, nil
}

func (a mcpSecurityAdapter) Fail2BanStatus(ctx context.Context) (any, error) {
	return a.mgr.Fail2banStatus(ctx)
}

func (a mcpSecurityAdapter) ListSessions() (any, error) {
	return a.mgr.ListActiveSessions(context.Background())
}

func (a mcpSecurityAdapter) ToolboxStatus(ctx context.Context) (any, error) {
	return a.mgr.ToolboxInfo(ctx), nil
}

func (a mcpSecurityAdapter) ListHosts() (any, error) {
	entries, _, err := a.mgr.LoadHosts()
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func defaultAuthorizedKeysPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("cannot resolve user home directory for authorized_keys")
	}
	return filepath.Join(home, ".ssh", "authorized_keys"), nil
}

type mcpACMEAdapter struct {
	mgr *acme.Manager
}

func (a mcpACMEAdapter) ListOrders() (any, error) {
	return a.mgr.ListOrders(), nil
}

func (a mcpACMEAdapter) ListRenewalLogs(limit int) (any, error) {
	return a.mgr.ListRenewalLogs(limit), nil
}

type mcpAccessStatsAdapter struct {
	pr *proxy.Manager
}

func (a mcpAccessStatsAdapter) SiteAccessStats(siteName string) (any, error) {
	site, err := a.pr.GetSite(siteName)
	if err != nil {
		return nil, err
	}
	logPath := strings.TrimSpace(site.AccessLogPath)
	if logPath == "" {
		return proxy.AccessStats{}, nil
	}
	stats, err := proxy.AnalyzeAccessLogFile(logPath, 2<<20, 10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return proxy.AccessStats{}, nil
		}
		return nil, err
	}
	return stats, nil
}

type mcpProbesAdapter struct {
	mgr *probes.Engine
}

func (a mcpProbesAdapter) ListStatuses(context.Context) (any, error) {
	return a.mgr.ListStatuses(), nil
}

type mcpAuditVerifyAdapter struct {
	st *store.Store
}

func (a mcpAuditVerifyAdapter) VerifyAuditChain() (any, error) {
	return a.st.VerifyAuditChain()
}

type mcpS3BackupAdapter struct {
	bm *backup.Manager
	st *store.Store
}

func (a mcpS3BackupAdapter) S3Status(context.Context) (any, error) {
	cfg, err := a.bm.LoadS3Config()
	if err != nil {
		return map[string]any{"enabled": false, "has_secret": false}, nil
	}
	hasSecret := cfg.SecretKeyName != "" && a.st.HasSecret(cfg.SecretKeyName)
	return map[string]any{
		"enabled":             cfg.Enabled,
		"auto_upload_s3":      cfg.AutoUploadS3,
		"endpoint":            cfg.Endpoint,
		"region":              cfg.Region,
		"bucket":              cfg.Bucket,
		"prefix":              cfg.Prefix,
		"access_key_id":       cfg.AccessKeyID,
		"secret_key_name":     cfg.SecretKeyName,
		"has_secret":          hasSecret,
		"use_path_style":      cfg.UsePathStyle,
		"allow_insecure_http": cfg.AllowInsecureHTTP,
		"retention_count":     cfg.RetentionCount,
	}, nil
}

func (a mcpS3BackupAdapter) ListS3Objects(ctx context.Context) (any, error) {
	cfg, err := a.bm.LoadS3Config()
	if err != nil || !cfg.Enabled || cfg.SecretKeyName == "" || !a.st.HasSecret(cfg.SecretKeyName) {
		return []any{}, nil
	}
	return a.bm.ListS3Archives(ctx, nil)
}
