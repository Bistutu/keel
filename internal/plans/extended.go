package plans

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

// AlertRuleApplier enables reversible alert_rule Change Plan preview, apply, and rollback.
type AlertRuleApplier interface {
	GetRuleJSON(id string) (jsonStr string, exists bool, err error)
	ApplyRuleJSON(action, id, payloadJSON, author, source string) error
}

// ScheduleApplier enables reversible schedule Change Plan preview, apply, and rollback.
type ScheduleApplier interface {
	GetScheduleJSON(id string) (jsonStr string, exists bool, err error)
	ApplyScheduleJSON(action, id, payloadJSON, author, source string) error
}

// HostsApplier enables reversible /etc/hosts Change Plan preview, apply, and rollback.
type HostsApplier interface {
	GetHostsEntryJSON(key string) (jsonStr string, exists bool, err error)
	ApplyHostsEntryJSON(action, key, payloadJSON, author, source string) error
}

// AlertRulePayload matches internal/alerts.Rule JSON fields without creating a package coupling.
type AlertRulePayload struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	Target          string   `json:"target,omitempty"`
	Threshold       float64  `json:"threshold"`
	ForSeconds      int      `json:"for_seconds"`
	CooldownMinutes int      `json:"cooldown_minutes"`
	Severity        string   `json:"severity"`
	ChannelIDs      []string `json:"channel_ids,omitempty"`
	QuietHours      string   `json:"quiet_hours,omitempty"`
	Enabled         bool     `json:"enabled"`
}

// SchedulePayload matches internal/model.ScheduleTask JSON fields for Change Plans.
type SchedulePayload struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	TaskType   string            `json:"task_type,omitempty"`
	TaskParams map[string]string `json:"task_params,omitempty"`
	CronExpr   string            `json:"cron_expr"`
	Command    string            `json:"command,omitempty"`
	Enabled    bool              `json:"enabled"`
}

// HostsEntryPayload matches internal/syssec.HostEntry JSON fields without creating a package coupling.
type HostsEntryPayload struct {
	IP        string   `json:"ip"`
	Hostnames []string `json:"hostnames"`
	Comment   string   `json:"comment,omitempty"`
	Enabled   bool     `json:"enabled"`
}

// SetAlertRuleApplier wires optional alert_rule plan execution (nil-safe).
func (m *Manager) SetAlertRuleApplier(a AlertRuleApplier) {
	m.mu.Lock()
	m.alertRules = a
	m.mu.Unlock()
}

// SetScheduleApplier wires optional schedule plan execution (nil-safe).
func (m *Manager) SetScheduleApplier(a ScheduleApplier) {
	m.mu.Lock()
	m.schedules = a
	m.mu.Unlock()
}

// SetHostsApplier wires optional hosts plan execution (nil-safe).
func (m *Manager) SetHostsApplier(a HostsApplier) {
	m.mu.Lock()
	m.hosts = a
	m.mu.Unlock()
}

func isExtendedResourceType(rt string) bool {
	return rt == "alert_rule" || rt == "schedule" || rt == "hosts"
}

func (m *Manager) extendedApplierConfiguredLocked(rt string) error {
	switch rt {
	case "alert_rule":
		if m.alertRules == nil {
			return errors.New("alert_rule applier is not configured")
		}
	case "schedule":
		if m.schedules == nil {
			return errors.New("schedule applier is not configured")
		}
	case "hosts":
		if m.hosts == nil {
			return errors.New("hosts applier is not configured")
		}
	}
	return nil
}

func (m *Manager) getExtendedSnapshotLocked(rt, key string) (string, bool, bool, error) {
	switch rt {
	case "alert_rule":
		if m.alertRules == nil {
			return "", false, false, nil
		}
		raw, ok, err := m.alertRules.GetRuleJSON(key)
		return raw, ok, true, err
	case "schedule":
		if m.schedules == nil {
			return "", false, false, nil
		}
		raw, ok, err := m.schedules.GetScheduleJSON(key)
		return raw, ok, true, err
	case "hosts":
		if m.hosts == nil {
			return "", false, false, nil
		}
		raw, ok, err := m.hosts.GetHostsEntryJSON(key)
		return raw, ok, true, err
	default:
		return "", false, false, fmt.Errorf("unsupported extended resource_type %q", rt)
	}
}

func (m *Manager) extendedHashOrAbsentLocked(rt, key string) (string, error) {
	raw, exists, configured, err := m.getExtendedSnapshotLocked(rt, key)
	if err != nil {
		return "", err
	}
	if !configured {
		return "", nil
	}
	if !exists {
		return absentSentinel, nil
	}
	return diff.SHA256Hex(raw), nil
}

func (m *Manager) prepareExtendedStepLocked(sr StepRequest, step model.PlanStep) (preparedStep, error) {
	action := step.Action
	if action != "create" && action != "update" && action != "delete" {
		return preparedStep{}, fmt.Errorf("invalid action %q for %s (expected create|update|delete)", action, step.ResourceType)
	}

	var key, targetPath, after, risk string
	var reasons []string
	var normalizedPayload []byte
	var msgs []string

	switch step.ResourceType {
	case "alert_rule":
		var p AlertRulePayload
		if len(sr.Payload) > 0 {
			if err := decodeStrictJSON(sr.Payload, &p); err != nil {
				return preparedStep{}, fmt.Errorf("invalid alert_rule payload: %w", err)
			}
		}
		p.ID = defaultStr(strings.TrimSpace(p.ID), step.ResourceName)
		if err := validatePlanResourceID(p.ID); err != nil {
			return preparedStep{}, fmt.Errorf("invalid alert_rule id: %w", err)
		}
		if action != "delete" {
			if err := validateAlertRulePayload(&p); err != nil {
				return preparedStep{}, err
			}
			b, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return preparedStep{}, err
			}
			after = string(b) + "\n"
			normalizedPayload = marshalCompactJSON(p)
			risk = "low"
			reasons = []string{fmt.Sprintf("alert rule %s (%s)", p.ID, p.Type)}
		} else {
			risk = "high"
			reasons = []string{fmt.Sprintf("deletes alert rule %q", p.ID)}
		}
		key = p.ID
		targetPath = "alerts/rules/" + key + ".json"

	case "schedule":
		var p SchedulePayload
		if len(sr.Payload) > 0 {
			if err := decodeStrictJSON(sr.Payload, &p); err != nil {
				return preparedStep{}, fmt.Errorf("invalid schedule payload: %w", err)
			}
		}
		p.ID = defaultStr(strings.TrimSpace(p.ID), step.ResourceName)
		if err := validatePlanResourceID(p.ID); err != nil {
			return preparedStep{}, fmt.Errorf("invalid schedule id: %w", err)
		}
		if action != "delete" {
			if err := validateSchedulePayload(&p); err != nil {
				return preparedStep{}, err
			}
			b, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return preparedStep{}, err
			}
			after = string(b) + "\n"
			normalizedPayload = marshalCompactJSON(p)
			if p.TaskType == "shell" {
				risk = "high"
				reasons = []string{fmt.Sprintf("schedule %q executes shell command", p.ID)}
			} else {
				risk = "medium"
				reasons = []string{fmt.Sprintf("schedule %s (%s)", p.ID, p.TaskType)}
			}
		} else {
			risk = "high"
			reasons = []string{fmt.Sprintf("deletes schedule %q", p.ID)}
		}
		key = p.ID
		targetPath = "schedules/" + key + ".json"

	case "hosts":
		var p HostsEntryPayload
		if len(sr.Payload) > 0 {
			if err := decodeStrictJSON(sr.Payload, &p); err != nil {
				return preparedStep{}, fmt.Errorf("invalid hosts payload: %w", err)
			}
		}
		key = strings.TrimSpace(step.ResourceName)
		if action != "delete" {
			if err := validateHostsPayload(&p); err != nil {
				return preparedStep{}, err
			}
			if key == "" {
				key = p.Hostnames[0]
			}
			b, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				return preparedStep{}, err
			}
			after = string(b) + "\n"
			normalizedPayload = marshalCompactJSON(p)
			risk = "medium"
			reasons = []string{fmt.Sprintf("modifies /etc/hosts entry %q -> %s", key, p.IP)}
		} else {
			risk = "high"
			reasons = []string{fmt.Sprintf("deletes /etc/hosts entry %q", key)}
		}
		if err := validateHostname(key); err != nil {
			return preparedStep{}, fmt.Errorf("invalid hosts entry key %q: %w", key, err)
		}
		targetPath = "hosts/" + key + ".json"
	}

	before, exists, configured, err := m.getExtendedSnapshotLocked(step.ResourceType, key)
	if err != nil {
		return preparedStep{}, err
	}
	valid := true
	if !configured {
		msgs = appendUnique(msgs, fmt.Sprintf("%s applier is not configured; dry-run preview only", step.ResourceType))
	} else if action == "delete" && !exists {
		valid = false
		msgs = appendUnique(msgs, fmt.Sprintf("%s %q does not exist", step.ResourceType, key))
	}

	expectedSHA := ""
	if configured {
		if exists {
			expectedSHA = diff.SHA256Hex(before)
		} else {
			expectedSHA = absentSentinel
		}
	}

	d := diff.Unified(targetPath, formatPrettyJSON(before), after, 3)
	step.ResourceName = key
	step.TargetPath = targetPath
	step.Payload = normalizedPayload
	step.ProposedContent = after
	step.Diff = d
	step.ExpectedBeforeSHA = expectedSHA

	prev := model.PreviewResult{
		Valid:      valid,
		Messages:   msgs,
		TargetPath: targetPath,
		Before:     before,
		After:      after,
		Diff:       d,
		Risk:       risk,
	}
	return preparedStep{step: step, preview: prev, risk: risk, reasons: reasons}, nil
}

func (m *Manager) snapshotExtendedStepLocked(stepIdx int, st model.PlanStep) ([]rollbackEntry, error) {
	raw, exists, configured, err := m.getExtendedSnapshotLocked(st.ResourceType, st.ResourceName)
	if err != nil {
		return nil, err
	}
	if !configured {
		return nil, fmt.Errorf("%s applier is not configured", st.ResourceType)
	}
	entry := rollbackEntry{
		StepIndex:     stepIdx,
		Path:          st.TargetPath,
		Target:        st.ResourceType + ":" + st.ResourceName,
		ResourceType:  st.ResourceType,
		ResourceName:  st.ResourceName,
		ExistedBefore: exists,
	}
	if exists {
		entry.BeforeContent = raw
		entry.BeforeSHA256 = diff.SHA256Hex(raw)
	}
	return []rollbackEntry{entry}, nil
}

func (m *Manager) applyExtendedStepLocked(st model.PlanStep, actor, source string) (string, error) {
	if err := m.extendedApplierConfiguredLocked(st.ResourceType); err != nil {
		return "", err
	}
	payload := string(st.Payload)
	var err error
	switch st.ResourceType {
	case "alert_rule":
		err = m.alertRules.ApplyRuleJSON(st.Action, st.ResourceName, payload, actor, source)
	case "schedule":
		err = m.schedules.ApplyScheduleJSON(st.Action, st.ResourceName, payload, actor, source)
	case "hosts":
		err = m.hosts.ApplyHostsEntryJSON(st.Action, st.ResourceName, payload, actor, source)
	default:
		return "", fmt.Errorf("unsupported extended resource_type %q", st.ResourceType)
	}
	if err != nil {
		return "", err
	}
	return store.NewID("ext"), nil
}

func (m *Manager) rollbackExtendedEntryLocked(e rollbackEntry, actor, source string) error {
	if err := m.extendedApplierConfiguredLocked(e.ResourceType); err != nil {
		return err
	}
	action := "update"
	payload := e.BeforeContent
	if !e.ExistedBefore {
		action = "delete"
		payload = ""
	}
	switch e.ResourceType {
	case "alert_rule":
		return m.alertRules.ApplyRuleJSON(action, e.ResourceName, payload, actor, source)
	case "schedule":
		return m.schedules.ApplyScheduleJSON(action, e.ResourceName, payload, actor, source)
	case "hosts":
		return m.hosts.ApplyHostsEntryJSON(action, e.ResourceName, payload, actor, source)
	default:
		return fmt.Errorf("unsupported extended resource_type %q", e.ResourceType)
	}
}

func validateAlertRulePayload(p *AlertRulePayload) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("alert_rule name is required")
	}
	p.Type = strings.TrimSpace(p.Type)
	switch p.Type {
	case "cpu_high", "mem_high", "disk_high", "inode_high",
		"service_down", "cert_expiring", "drift_detected", "backup_failed":
	default:
		return fmt.Errorf("invalid alert_rule type %q", p.Type)
	}
	if strings.TrimSpace(p.Severity) == "" {
		p.Severity = "warning"
	}
	switch p.Severity {
	case "critical", "warning", "info":
	default:
		return fmt.Errorf("invalid alert_rule severity %q (expected critical|warning|info)", p.Severity)
	}
	if p.Threshold < 0 || p.ForSeconds < 0 || p.CooldownMinutes < 0 {
		return errors.New("alert_rule threshold, for_seconds, and cooldown_minutes must be non-negative")
	}
	return nil
}

func validateSchedulePayload(p *SchedulePayload) error {
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		return errors.New("schedule name is required")
	}
	p.CronExpr = strings.TrimSpace(p.CronExpr)
	if err := backup.ValidateCron(p.CronExpr); err != nil {
		return fmt.Errorf("invalid schedule cron_expr: %w", err)
	}
	p.TaskType = strings.TrimSpace(p.TaskType)
	if p.TaskType == "" {
		p.TaskType = "shell"
	}
	switch p.TaskType {
	case backup.TaskTypeShell,
		backup.TaskTypeBackupSiteConfig, backup.TaskTypeBackupSite,
		backup.TaskTypeBackupDB,
		backup.TaskTypeURLCurl,
		backup.TaskTypeCleanKeelLogs, backup.TaskTypeCleanLogs,
		backup.TaskTypeRenewSSL:
	default:
		return fmt.Errorf("invalid schedule task_type %q", p.TaskType)
	}
	if p.TaskType == "shell" && strings.TrimSpace(p.Command) == "" {
		return errors.New("schedule command is required for task_type=shell")
	}
	return nil
}

func validateHostsPayload(p *HostsEntryPayload) error {
	p.IP = strings.TrimSpace(p.IP)
	if net.ParseIP(p.IP) == nil {
		return fmt.Errorf("invalid hosts IP address %q", p.IP)
	}
	if len(p.Hostnames) == 0 {
		return errors.New("hosts entry requires at least one hostname")
	}
	cleaned := make([]string, 0, len(p.Hostnames))
	for _, h := range p.Hostnames {
		h = strings.TrimSpace(h)
		if err := validateHostname(h); err != nil {
			return fmt.Errorf("invalid hostname %q: %w", h, err)
		}
		cleaned = append(cleaned, h)
	}
	p.Hostnames = cleaned
	if strings.ContainsAny(p.Comment, "\r\n") {
		return errors.New("hosts comment must not contain newlines")
	}
	return nil
}

func validatePlanResourceID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > 80 {
		return fmt.Errorf("resource id must be 1..80 characters")
	}
	if strings.Contains(id, "..") {
		return fmt.Errorf("resource id must not contain '..'")
	}
	for _, r := range id {
		isOK := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !isOK {
			return fmt.Errorf("resource id %q contains invalid character %q", id, r)
		}
	}
	return nil
}

func validateHostname(h string) error {
	if h == "" || len(h) > 253 {
		return errors.New("hostname must be 1..253 characters")
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return errors.New("hostname must not start or end with '.'")
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return errors.New("hostname label must be 1..63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("hostname label must not start or end with '-'")
		}
		for _, r := range label {
			isOK := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-'
			if !isOK {
				return fmt.Errorf("invalid hostname character %q", r)
			}
		}
	}
	return nil
}

func formatPrettyJSON(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var v any
	if json.Unmarshal([]byte(raw), &v) != nil {
		return raw + "\n"
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return raw + "\n"
	}
	return string(b) + "\n"
}
