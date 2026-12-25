package server

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/firewall"
	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/syssec"
)

func (s *Server) invalidateCapsAndRespCache() {
	s.capsCacheMu.Lock()
	s.capsCacheAt = time.Time{}
	s.capsCacheMu.Unlock()
	s.doctorCacheMu.Lock()
	s.doctorCacheAt = time.Time{}
	s.doctorCacheMu.Unlock()
	s.InvalidateResponseCache()
	s.InvalidateSearchIndex()
}

// SetDockerSocketPathForTest redirects Docker Engine Unix-socket calls to sockPath
// (or "" to force CLI fallback) and invalidates cached capability/response state.
func (s *Server) SetDockerSocketPathForTest(sockPath string) {
	if s == nil || s.runtime == nil {
		return
	}
	s.runtime.SetDockerSocketPath(sockPath)
	s.invalidateCapsAndRespCache()
}

// SetProxyDriverForTest injects a custom proxy.Driver for local/simulated testing.
func (s *Server) SetProxyDriverForTest(d proxy.Driver) {
	if s == nil || s.proxy == nil {
		return
	}
	s.proxy.SetDriver(d)
	s.invalidateCapsAndRespCache()
}

// SetFirewallDriverForTest injects a custom firewall.Driver for local/simulated testing.
func (s *Server) SetFirewallDriverForTest(d firewall.Driver) {
	if s == nil || s.firewall == nil {
		return
	}
	s.firewall.SetDriver(d)
	s.invalidateCapsAndRespCache()
}

// SetProcRootForTest redirects the host telemetry sampler to a synthetic procfs tree.
func (s *Server) SetProcRootForTest(root string) {
	if s == nil || s.sampler == nil {
		return
	}
	s.sampler.SetProcRoot(root)
	s.InvalidateResponseCache()
}

// SetACMEOptionsForTest rebuilds the ACME manager with custom endpoints/HTTP client
// (filling default store/secret/SaveCert hooks when omitted) for local RFC 8555 simulation.
func (s *Server) SetACMEOptionsForTest(opts acme.Options) error {
	if s == nil {
		return nil
	}
	if opts.DataDir == "" {
		opts.DataDir = s.store.DataDir()
	}
	if opts.GetSecret == nil {
		opts.GetSecret = s.store.GetSecret
	}
	if opts.SetSecret == nil {
		opts.SetSecret = s.store.SetSecret
	}
	if opts.DeleteSecret == nil {
		opts.DeleteSecret = s.store.DeleteSecret
	}
	if opts.SaveCert == nil {
		st := s.store
		opts.SaveCert = func(order acme.Order, certPEM, keyPEM string) error {
			return saveACMECertToStore(st, order, certPEM, keyPEM)
		}
	}
	mgr, err := acme.New(opts)
	if err != nil {
		return err
	}
	s.acmeRunMu.Lock()
	s.acmeCfgMu.Lock()
	s.acme = mgr
	s.acmeCfgMu.Unlock()
	s.acmeRunMu.Unlock()
	s.wireBackupHooks()
	s.wireMCPProviders()
	s.InvalidateResponseCache()
	s.InvalidateSearchIndex()
	return nil
}

// SetAlertsHTTPClientForTest rebuilds the alerts engine using a custom HTTP client
// (for local httptest webhook/Slack/Telegram/etc. simulation).
func (s *Server) SetAlertsHTTPClientForTest(client *http.Client) error {
	if s == nil {
		return nil
	}
	eng, err := alerts.New(alerts.Options{
		DataDir:        s.store.DataDir(),
		HTTPClient:     client,
		SecretResolver: s.store.GetSecret,
	})
	if err != nil {
		return err
	}
	s.alertEvalMu.Lock()
	s.alerts = eng
	s.alertEvalMu.Unlock()
	if s.backup != nil {
		s.backup.SetEventCallback(func(kind, target, detail string) {
			if kind == "backup_failed" && eng != nil {
				notifyBackupFailedAlert(eng)
			}
		})
	}
	s.wireMCPProviders()
	s.InvalidateResponseCache()
	return nil
}

// SetSyssecOptionsForTest injects custom syssec.Options (e.g. temp sshd_config,
// authorized_keys, hosts path, and fake command runner) scoped to this Server.
func (s *Server) SetSyssecOptionsForTest(opts syssec.Options) {
	if s == nil || s.store == nil {
		return
	}
	mgr := syssec.New(opts)
	syssecReg.mu.Lock()
	syssecReg.byStore[s.store] = mgr
	syssecReg.mu.Unlock()
}

// SetDBMgrOptionsForTest rebuilds the database manager with custom options/runner
// (filling default store/secret hooks when omitted) for local DB CLI simulation.
func (s *Server) SetDBMgrOptionsForTest(opts dbmgr.Options) error {
	if s == nil {
		return nil
	}
	if opts.DataDir == "" {
		opts.DataDir = s.store.DataDir()
	}
	if opts.GetSecret == nil {
		opts.GetSecret = s.store.GetSecret
	}
	if opts.SetSecret == nil {
		opts.SetSecret = s.store.SetSecret
	}
	if opts.DeleteSecret == nil {
		opts.DeleteSecret = s.store.DeleteSecret
	}
	mgr, err := dbmgr.New(opts)
	if err != nil {
		return err
	}
	s.dbmgr = mgr
	s.wireBackupHooks()
	s.wireMCPProviders()
	s.InvalidateSearchIndex()
	return nil
}

// SetS3HTTPClientForTest stores a custom HTTP client for S3 and backup HTTP hooks.
func (s *Server) SetS3HTTPClientForTest(client *http.Client) {
	if s == nil {
		return
	}
	s.s3HTTPClient.Store(client)
	s.wireBackupHooks()
}

func (s *Server) wireBackupHooks() {
	if s == nil || s.backup == nil {
		return
	}
	httpClient := s.s3HTTPClient.Load()
	if httpClient == nil {
		httpClient = netguard.NewSafeClient(30*time.Second, false)
	}
	dm := s.dbmgr
	ac := s.acme
	s.backup.SetTaskHooks(backup.TaskHooks{
		HTTPClient: httpClient,
		DBDumper: func(ctx context.Context, connID, dbName string) (string, error) {
			res, err := dm.DumpDatabase(ctx, connID, dbName, "backups/databases")
			if err != nil {
				return "", err
			}
			sha := res.SHA256
			if len(sha) > 12 {
				sha = sha[:12]
			}
			return fmt.Sprintf("dumped %s (%d bytes, sha256=%s)", filepath.Base(res.Path), res.SizeBytes, sha), nil
		},
		SSLRenewer: func(ctx context.Context, withinDays int) (string, error) {
			results, err := ac.RenewDue(ctx, withinDays)
			if err != nil {
				return "", err
			}
			renewed := 0
			for _, rr := range results {
				if rr.Renewed {
					renewed++
				}
			}
			return fmt.Sprintf("checked %d due order(s), renewed %d", len(results), renewed), nil
		},
	})
}
