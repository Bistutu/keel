package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/syssec"
)

func (s *Server) wirePlanAppliers() {
	if s == nil || s.plans == nil {
		return
	}
	if s.alerts != nil {
		s.plans.SetAlertRuleApplier(&alertRulePlanApplier{engine: s.alerts})
	}
	if s.backup != nil {
		s.plans.SetScheduleApplier(&schedulePlanApplier{mgr: s.backup})
	}
	s.plans.SetHostsApplier(&hostsPlanApplier{server: s})
}

type alertRulePlanApplier struct {
	engine *alerts.Engine
}

func (a *alertRulePlanApplier) GetRuleJSON(id string) (string, bool, error) {
	if a == nil || a.engine == nil {
		return "", false, nil
	}
	for _, r := range a.engine.ListRules() {
		if r.ID == id {
			p := plans.AlertRulePayload{
				ID:              r.ID,
				Name:            r.Name,
				Type:            r.Type,
				Target:          r.Target,
				Threshold:       r.Threshold,
				ForSeconds:      r.ForSeconds,
				CooldownMinutes: r.CooldownMinutes,
				Severity:        r.Severity,
				ChannelIDs:      r.ChannelIDs,
				QuietHours:      r.QuietHours,
				Enabled:         r.Enabled,
			}
			raw, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return "", false, err
			}
			return string(raw) + "\n", true, nil
		}
	}
	return "", false, nil
}

func (a *alertRulePlanApplier) ApplyRuleJSON(action, id, payloadJSON, author, source string) error {
	if a == nil || a.engine == nil {
		return fmt.Errorf("alert engine not configured")
	}
	if action == "delete" {
		return a.engine.DeleteRule(id)
	}
	var r alerts.Rule
	if err := json.Unmarshal([]byte(payloadJSON), &r); err != nil {
		return fmt.Errorf("decode alert_rule payload: %w", err)
	}
	if r.ID == "" {
		r.ID = id
	}
	_, err := a.engine.SaveRule(r)
	return err
}

type schedulePlanApplier struct {
	mgr *backup.Manager
}

func (a *schedulePlanApplier) GetScheduleJSON(id string) (string, bool, error) {
	if a == nil || a.mgr == nil {
		return "", false, nil
	}
	list, err := a.mgr.ListSchedules()
	if err != nil {
		return "", false, err
	}
	for _, t := range list {
		if t.ID == id {
			p := plans.SchedulePayload{
				ID:         t.ID,
				Name:       t.Name,
				TaskType:   t.TaskType,
				TaskParams: t.TaskParams,
				CronExpr:   t.CronExpr,
				Command:    t.Command,
				Enabled:    t.Enabled,
			}
			raw, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return "", false, err
			}
			return string(raw) + "\n", true, nil
		}
	}
	return "", false, nil
}

func (a *schedulePlanApplier) ApplyScheduleJSON(action, id, payloadJSON, author, source string) error {
	if a == nil || a.mgr == nil {
		return fmt.Errorf("backup manager not configured")
	}
	if action == "delete" {
		return a.mgr.DeleteSchedule(id, author, source)
	}
	var t model.ScheduleTask
	if err := json.Unmarshal([]byte(payloadJSON), &t); err != nil {
		return fmt.Errorf("decode schedule payload: %w", err)
	}
	if t.ID == "" {
		t.ID = id
	}
	_, _, err := a.mgr.SaveSchedule(t, author, source)
	return err
}

type hostsPlanApplier struct {
	mu     sync.Mutex
	server *Server
}

func (a *hostsPlanApplier) GetHostsEntryJSON(key string) (string, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	mgr := a.server.syssecManager()
	entries, _, err := mgr.LoadHosts()
	if err != nil {
		return "", false, err
	}
	for _, e := range entries {
		if hostEntryMatchesKey(e, key) {
			p := plans.HostsEntryPayload{
				IP:        e.IP,
				Hostnames: e.Hostnames,
				Comment:   e.Comment,
				Enabled:   e.Enabled,
			}
			raw, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return "", false, err
			}
			return string(raw) + "\n", true, nil
		}
	}
	return "", false, nil
}

func (a *hostsPlanApplier) ApplyHostsEntryJSON(action, key, payloadJSON, author, source string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	mgr := a.server.syssecManager()
	entries, _, err := mgr.LoadHosts()
	if err != nil {
		return err
	}
	if action == "delete" {
		filtered := make([]syssec.HostEntry, 0, len(entries))
		removed := false
		for _, e := range entries {
			if hostEntryMatchesKey(e, key) {
				removed = true
				continue
			}
			filtered = append(filtered, e)
		}
		if !removed {
			return fmt.Errorf("hosts entry %q not found", key)
		}
		_, err = mgr.SaveHosts(filtered, false)
		return err
	}

	var entry syssec.HostEntry
	if err := json.Unmarshal([]byte(payloadJSON), &entry); err != nil {
		return fmt.Errorf("decode hosts payload: %w", err)
	}
	replaced := false
	for i := range entries {
		if hostEntryMatchesKey(entries[i], key) {
			entries[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		entries = append(entries, entry)
	}
	_, err = mgr.SaveHosts(entries, false)
	return err
}

func hostEntryMatchesKey(e syssec.HostEntry, key string) bool {
	target := strings.ToLower(strings.TrimSpace(key))
	if target == "" {
		return false
	}
	for _, h := range e.Hostnames {
		if strings.ToLower(strings.TrimSpace(h)) == target {
			return true
		}
	}
	return false
}
