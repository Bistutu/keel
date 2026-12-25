package server

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/proxy"
	kruntime "github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/syssec"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

func (s *Server) wireMCPProviders() {
	s.mcp.SetBindAddr(s.cfg.BindAddr)
	s.mcp.SetMetrics(mcpMetricsAdapter{sampler: s.sampler})
	s.mcp.SetDocker(mcpDockerAdapter{rt: s.runtime})
	s.mcp.SetCerts(mcpCertAdapter{srv: s})
	if s.alerts != nil {
		s.mcp.SetAlerts(mcpAlertAdapter{engine: s.alerts})
	}
	s.mcp.SetCron(mcpCronAdapter{bm: s.backup})
	s.mcp.SetBackup(mcpBackupAdapter{bm: s.backup})
	if s.dbmgr != nil {
		s.mcp.SetDatabase(mcpDatabaseAdapter{dm: s.dbmgr})
	}
	s.mcp.SetSecurity(mcpSecurityAdapter{srv: s})
	if s.acme != nil {
		s.mcp.SetACME(mcpACMEAdapter{mgr: s.acme})
	}
	s.mcp.SetAccessStats(mcpAccessStatsAdapter{pr: s.proxy})
	if s.probes != nil {
		s.mcp.SetProbes(mcpProbesAdapter{mgr: s.probes})
	}
	s.mcp.SetAuditVerify(mcpAuditVerifyAdapter{st: s.store})
	s.mcp.SetS3Backup(mcpS3BackupAdapter{srv: s, bm: s.backup, st: s.store})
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
	srv *Server
}

func (a mcpCertAdapter) ListCerts() []model.CertInfo {
	managed := a.srv.loadCertMeta()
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
	srv *Server
}

func (a mcpSecurityAdapter) syssec() *syssec.Manager {
	if a.srv != nil {
		return a.srv.syssecManager()
	}
	return getSysSecManager()
}

func (a mcpSecurityAdapter) SSHStatus(ctx context.Context) (any, error) {
	cfg, _, err := a.syssec().LoadSSHConfig()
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
	return a.syssec().Fail2banStatus(ctx)
}

func (a mcpSecurityAdapter) ListSessions() (any, error) {
	return a.syssec().ListActiveSessions(context.Background())
}

func (a mcpSecurityAdapter) ToolboxStatus(ctx context.Context) (any, error) {
	return a.syssec().ToolboxInfo(ctx), nil
}

func (a mcpSecurityAdapter) ListHosts() (any, error) {
	entries, _, err := a.syssec().LoadHosts()
	if err != nil {
		return nil, err
	}
	return entries, nil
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
	srv *Server
	bm  *backup.Manager
	st  *store.Store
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
	if a.srv != nil {
		return a.bm.ListS3Archives(ctx, a.srv.s3HTTPClient.Load())
	}
	return a.bm.ListS3Archives(ctx, nil)
}
