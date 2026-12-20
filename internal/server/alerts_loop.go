package server

import (
	"context"
	"strings"
	"time"

	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

const (
	defaultAlertEvalInterval = 60 * time.Second
	defaultAlertCheckTimeout = 3 * time.Second
	defaultAlertEvalTimeout  = 10 * time.Second
)

// startAlertsLoop launches a bounded background goroutine that periodically
// evaluates continuous alert rules until stopAlertsLoop is called.
func (s *Server) startAlertsLoop() {
	if s == nil || s.alerts == nil {
		return
	}
	interval := s.alertInterval
	if interval <= 0 {
		interval = defaultAlertEvalInterval
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.alertCancel = cancel
	s.alertWG.Add(1)
	go func() {
		defer s.alertWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.evaluateAlertsOnce(ctx)
			}
		}
	}()
}

// stopAlertsLoop cancels the alert evaluation loop and waits for it to exit.
// It must be called before closing s.sampler or s.store.
func (s *Server) stopAlertsLoop() {
	if s == nil {
		return
	}
	s.alertStopOnce.Do(func() {
		if s.alertCancel != nil {
			s.alertCancel()
		}
	})
	s.alertWG.Wait()
}

// evaluateAlertsOnce collects only the snapshot fields required by currently
// enabled continuous alert rules and runs a single non-overlapping evaluation.
func (s *Server) evaluateAlertsOnce(ctx context.Context) ([]alerts.Event, error) {
	if s == nil || s.alerts == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.alertEvalMu.TryLock() {
		return nil, nil
	}
	defer s.alertEvalMu.Unlock()

	needed := enabledContinuousAlertRuleTypes(s.alerts.ListRules())
	if len(needed) == 0 {
		return nil, nil
	}

	snap := s.collectAlertSnapshot(ctx, needed)
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	evalCtx, cancel := context.WithTimeout(ctx, defaultAlertEvalTimeout)
	defer cancel()
	return s.alerts.EvaluateTypes(evalCtx, snap, needed)
}

func notifyBackupFailedAlert(al *alerts.Engine) {
	if al == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = al.EvaluateTypes(ctx, alerts.Snapshot{BackupFailed: true}, map[string]bool{alerts.TypeBackupFailed: true})
}

// notifyProbeTransition records probe.state_changed in the audit log and
// evaluates only probe_down alert rules with a bounded 5s context.
func (s *Server) notifyProbeTransition(st probes.TargetStatus, prevState string) {
	if s == nil {
		return
	}
	if s.store != nil {
		auditStatus := "ok"
		if st.State == probes.StateDown {
			auditStatus = "error"
		}
		name := st.Target.Name
		if name == "" {
			name = st.Target.ID
		}
		summary := "probe " + name + " transitioned " + prevState + " -> " + st.State
		if st.Latest != nil && st.Latest.Error != "" {
			summary += ": " + st.Latest.Error
		}
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor:   "system",
			Source:  "probes",
			Action:  "probe.state_changed",
			Target:  st.Target.ID,
			Status:  auditStatus,
			Summary: summary,
		})
	}
	if s.alerts == nil {
		return
	}
	downIDs := s.collectDownProbesWithOverride(st)
	evalCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = s.alerts.EvaluateTypes(evalCtx, alerts.Snapshot{DownProbes: downIDs}, map[string]bool{alerts.TypeProbeDown: true})
}

func (s *Server) collectDownProbesWithOverride(override probes.TargetStatus) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if s.probes != nil {
		for _, ps := range s.probes.ListStatuses() {
			if ps.Target.ID == override.Target.ID {
				continue
			}
			if ps.Target.Enabled && ps.State == probes.StateDown {
				add(ps.Target.ID)
			}
		}
	}
	if override.State == probes.StateDown {
		add(override.Target.ID)
	}
	return out
}

func enabledContinuousAlertRuleTypes(rules []alerts.Rule) map[string]bool {
	needed := make(map[string]bool)
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		switch r.Type {
		case alerts.TypeCPUHigh,
			alerts.TypeMemHigh,
			alerts.TypeDiskHigh,
			alerts.TypeInodeHigh,
			alerts.TypeServiceDown,
			alerts.TypeCertExpiring,
			alerts.TypeDriftDetected,
			alerts.TypeProbeDown:
			needed[r.Type] = true
		}
	}
	return needed
}

func (s *Server) collectAlertSnapshot(ctx context.Context, needed map[string]bool) alerts.Snapshot {
	var snap alerts.Snapshot

	needMetrics := needed[alerts.TypeCPUHigh] ||
		needed[alerts.TypeMemHigh] ||
		needed[alerts.TypeDiskHigh] ||
		needed[alerts.TypeInodeHigh]
	if needMetrics && s.sampler != nil {
		checkCtx, cancel := context.WithTimeout(ctx, defaultAlertCheckTimeout)
		if checkCtx.Err() == nil {
			m := s.sampler.Latest()
			snap.CPU = m.CPUPercent
			snap.Mem = m.MemPercent
			snap.Disk = m.DiskPercent
			snap.Inode = m.DiskInodePercent
		}
		cancel()
	}

	if needed[alerts.TypeServiceDown] && s.runtime != nil && s.store != nil {
		checkCtx, cancel := context.WithTimeout(ctx, defaultAlertCheckTimeout)
		if checkCtx.Err() == nil {
			if services, err := s.runtime.ListServices(); err == nil {
				for _, spec := range services {
					if isServiceDown(spec) {
						snap.DownServices = append(snap.DownServices, spec.Name)
					}
				}
			}
		}
		cancel()
	}

	if needed[alerts.TypeCertExpiring] {
		checkCtx, cancel := context.WithTimeout(ctx, defaultAlertCheckTimeout)
		if checkCtx.Err() == nil {
			snap.ExpiringCerts = s.collectExpiringCerts(checkCtx)
		}
		cancel()
	}

	if needed[alerts.TypeDriftDetected] && s.store != nil {
		checkCtx, cancel := context.WithTimeout(ctx, defaultAlertCheckTimeout)
		if checkCtx.Err() == nil {
			if drifts, err := s.store.DetectDriftFresh(); err == nil {
				snap.DriftCount = len(drifts)
			}
		}
		cancel()
	}

	if needed[alerts.TypeProbeDown] && s.probes != nil {
		checkCtx, cancel := context.WithTimeout(ctx, defaultAlertCheckTimeout)
		if checkCtx.Err() == nil {
			for _, ps := range s.probes.ListStatuses() {
				if ps.Target.Enabled && ps.State == probes.StateDown {
					snap.DownProbes = append(snap.DownProbes, ps.Target.ID)
				}
			}
		}
		cancel()
	}

	return snap
}

func (s *Server) collectExpiringCerts(ctx context.Context) map[string]int {
	expiring := make(map[string]int)
	if s.store != nil && ctx.Err() == nil {
		for _, c := range s.loadCertMeta() {
			if c.NotAfter.IsZero() {
				continue
			}
			target := strings.TrimSpace(c.Host)
			if target == "" {
				target = c.ID
			}
			recordCertExpiry(expiring, target, c.DaysRemaining)
		}
	}
	if ctx.Err() == nil {
		for _, rep := range tlsinfo.DiscoverLocalCerts(tlsinfo.DefaultLocalCertDirs()) {
			if rep.NotAfter.IsZero() || rep.Status == "error" {
				continue
			}
			recordCertExpiry(expiring, rep.Target, rep.DaysRemaining)
		}
	}
	return expiring
}

func recordCertExpiry(m map[string]int, target string, days int) {
	if target == "" {
		return
	}
	if cur, ok := m[target]; !ok || days < cur {
		m[target] = days
	}
}

func isServiceDown(spec model.ServiceSpec) bool {
	if !spec.Enabled {
		return false
	}
	st := strings.ToLower(strings.TrimSpace(spec.Status))
	if st == "" {
		return false
	}
	switch st {
	case "active", "running", "activating", "reloading":
		return false
	default:
		return true
	}
}
