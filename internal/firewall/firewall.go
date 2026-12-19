package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/diff"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

const (
	rulesRelPath   = "firewall/rules.json"
	nftRelPath     = "firewall/rules.nft"
	deadmanRelPath = "firewall/deadman.json"
)

var (
	ErrRuleStale = errors.New("firewall rule state is stale; reload before applying")
	portSpecRe   = regexp.MustCompile(`^[0-9]{1,5}(:[0-9]{1,5})?$`)
)

// Manager implements declarative firewall management with:
// - mutex-serialized mutations (prevents concurrent rule clobbering)
// - optimistic concurrency (Revision / ErrRuleStale)
// - PortWhitelist protection (SSH / panel ports)
// - DOCKER-USER guard chain rendering
// - Deadman auto-rollback timer persisted to disk for restart recovery
type Manager struct {
	mu      sync.Mutex
	store   *store.Store
	timer   *time.Timer
	deadman model.DeadmanStatus
}

func New(st *store.Store) *Manager {
	m := &Manager{store: st}
	m.recoverDeadmanOnStart()
	return m
}

func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
}

func DefaultState() model.FirewallState {
	return model.FirewallState{
		Enabled:         true,
		Revision:        1,
		DockerGuard:     true,
		ProtectedPorts:  []string{"22/tcp"},
		DefaultInbound:  "deny",
		DefaultOutbound: "allow",
		Rules: []model.FirewallRule{
			{ID: "rule-ssh", Action: "allow", Direction: "in", Protocol: "tcp", Port: "22", Source: "any", Comment: "SSH management (protected)", Enabled: true},
			{ID: "rule-http", Action: "allow", Direction: "in", Protocol: "tcp", Port: "80", Source: "any", Comment: "HTTP / ACME", Enabled: true},
			{ID: "rule-https", Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", Source: "any", Comment: "HTTPS", Enabled: true},
		},
		UpdatedAt: time.Now().UTC(),
	}
}

func (m *Manager) GetState() (model.FirewallState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.getStateLocked()
}

func (m *Manager) getStateLocked() (model.FirewallState, error) {
	raw, err := m.store.ReadFile(rulesRelPath)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return DefaultState(), nil
		}
		return model.FirewallState{}, err
	}
	var st model.FirewallState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return model.FirewallState{}, err
	}
	if len(st.ProtectedPorts) == 0 {
		st.ProtectedPorts = []string{"22/tcp"}
	}
	return st, nil
}

// ValidateState returns (blockingErrors, warnings, riskLevel).
func ValidateState(s model.FirewallState) (errs []string, warnings []string, risk string) {
	risk = "medium"
	if s.DefaultInbound != "allow" && s.DefaultInbound != "deny" {
		errs = append(errs, "default_inbound must be allow or deny")
	}
	if s.DefaultOutbound != "allow" && s.DefaultOutbound != "deny" {
		errs = append(errs, "default_outbound must be allow or deny")
	}
	allowsSSH := false
	deniesSSH := false
	for i, r := range s.Rules {
		if r.Action != "allow" && r.Action != "deny" {
			errs = append(errs, fmt.Sprintf("rule[%d]: action must be allow or deny", i))
		}
		if r.Direction != "in" && r.Direction != "out" {
			errs = append(errs, fmt.Sprintf("rule[%d]: direction must be in or out", i))
		}
		if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "any" {
			errs = append(errs, fmt.Sprintf("rule[%d]: protocol must be tcp, udp, or any", i))
		}
		if strings.TrimSpace(r.Port) != "" && r.Port != "any" {
			if !portSpecRe.MatchString(strings.TrimSpace(r.Port)) {
				errs = append(errs, fmt.Sprintf("rule[%d]: invalid port %q", i, r.Port))
			} else if !validPortRange(r.Port) {
				errs = append(errs, fmt.Sprintf("rule[%d]: port %q out of range 1..65535", i, r.Port))
			}
		}
		if strings.ContainsAny(r.Source+r.Comment, "\r\n;`$") {
			errs = append(errs, fmt.Sprintf("rule[%d]: forbidden characters in source/comment", i))
		}
		if r.Enabled && r.Direction == "in" && (r.Port == "22" || r.Port == "any" || r.Port == "") && (r.Protocol == "tcp" || r.Protocol == "any") {
			if r.Action == "allow" {
				allowsSSH = true
			} else if r.Action == "deny" {
				deniesSSH = true
			}
		}
	}
	if s.Enabled && s.DefaultInbound == "deny" && !allowsSSH {
		warnings = append(warnings, "高危警告：默认拒绝入站且未放行 SSH 22/tcp，可能锁死远程连接！")
		risk = "high"
	}
	if s.Enabled && deniesSSH {
		warnings = append(warnings, "高危警告：检测到明确拒绝 SSH 22/tcp 的规则，Deadman 自动回滚已就绪。")
		risk = "high"
	}
	if s.Enabled && !s.DockerGuard {
		warnings = append(warnings, "安全提示：未启用 DOCKER-USER 防护链，Docker 发布的容器端口可能绕过宿主机防火墙。")
	}
	return errs, warnings, risk
}

func RenderUFW(s model.FirewallState) []string {
	cmds := []string{
		fmt.Sprintf("ufw default %s incoming", s.DefaultInbound),
		fmt.Sprintf("ufw default %s outgoing", s.DefaultOutbound),
	}
	for _, r := range s.Rules {
		if !r.Enabled {
			continue
		}
		dir := "in"
		if r.Direction == "out" {
			dir = "out"
		}
		port := r.Port
		if port == "" {
			port = "any"
		}
		proto := ""
		if r.Protocol == "tcp" || r.Protocol == "udp" {
			proto = " proto " + r.Protocol
		}
		src := r.Source
		if src == "" {
			src = "any"
		}
		cmds = append(cmds, fmt.Sprintf("ufw %s %s from %s to any port %s%s", r.Action, dir, src, port, proto))
	}
	if s.Enabled {
		cmds = append(cmds, "ufw --force enable")
	} else {
		cmds = append(cmds, "ufw disable")
	}
	return cmds
}

func RenderNFTables(s model.FirewallState) string {
	var sb strings.Builder
	sb.WriteString("#!/usr/sbin/nft -f\n")
	sb.WriteString("# Generated by Keel Control Plane (Config-as-Source)\n")
	sb.WriteString("table inet keel_filter {\n")
	inPol := "accept"
	if s.Enabled && s.DefaultInbound == "deny" {
		inPol = "drop"
	}
	outPol := "accept"
	if s.Enabled && s.DefaultOutbound == "deny" {
		outPol = "drop"
	}
	fmt.Fprintf(&sb, "    chain input {\n        type filter hook input priority 0; policy %s;\n", inPol)
	sb.WriteString("        ct state established,related accept\n")
	sb.WriteString("        iif lo accept\n")
	for _, r := range s.Rules {
		if !r.Enabled || r.Direction != "in" {
			continue
		}
		sb.WriteString("        " + formatNFTRule(r) + "\n")
	}
	sb.WriteString("    }\n")
	fmt.Fprintf(&sb, "    chain output {\n        type filter hook output priority 0; policy %s;\n", outPol)
	for _, r := range s.Rules {
		if !r.Enabled || r.Direction != "out" {
			continue
		}
		sb.WriteString("        " + formatNFTRule(r) + "\n")
	}
	sb.WriteString("    }\n")
	sb.WriteString("}\n")
	if s.DockerGuard && s.Enabled {
		sb.WriteString("\n# DOCKER-USER guard chain (prevents published container ports bypassing host firewall)\n")
		sb.WriteString("table inet keel_docker_guard {\n")
		sb.WriteString("    chain docker_user {\n")
		sb.WriteString("        ct state established,related accept\n")
		sb.WriteString("        iif lo accept\n")
		for _, r := range s.Rules {
			if r.Enabled && r.Direction == "in" && r.Action == "allow" {
				sb.WriteString("        " + formatNFTRule(r) + "\n")
			}
		}
		sb.WriteString("        drop\n")
		sb.WriteString("    }\n")
		sb.WriteString("}\n")
	}
	return sb.String()
}

func formatNFTRule(r model.FirewallRule) string {
	var parts []string
	if r.Source != "" && r.Source != "any" {
		parts = append(parts, "ip saddr "+r.Source)
	}
	if r.Protocol == "tcp" || r.Protocol == "udp" {
		parts = append(parts, r.Protocol)
		if r.Port != "" && r.Port != "any" {
			parts = append(parts, "dport "+strings.ReplaceAll(r.Port, ":", "-"))
		}
	}
	verdict := "accept"
	if r.Action == "deny" {
		verdict = "drop"
	}
	parts = append(parts, verdict)
	return strings.Join(parts, " ")
}

func (m *Manager) Preview(next model.FirewallState) (model.PreviewResult, error) {
	curr, err := m.GetState()
	if err != nil {
		return model.PreviewResult{}, err
	}
	errs, warns, risk := ValidateState(next)
	beforeBytes, _ := json.MarshalIndent(curr, "", "  ")
	before := string(beforeBytes) + "\n"
	nextCopy := next
	nextCopy.Revision = curr.Revision + 1
	nextCopy.UpdatedAt = time.Now().UTC()
	afterBytes, _ := json.MarshalIndent(nextCopy, "", "  ")
	after := string(afterBytes) + "\n"

	nft := RenderNFTables(nextCopy)
	cmds := append([]string{"nft -c -f " + m.store.DataDir() + "/" + nftRelPath}, RenderUFW(nextCopy)...)
	return model.PreviewResult{
		Valid:              len(errs) == 0,
		Messages:           append(errs, warns...),
		TargetPath:         rulesRelPath,
		Before:             before,
		After:              after,
		Diff:               diff.Unified(rulesRelPath, before, after, 3),
		RenderedConfig:     nft,
		EquivalentCommands: cmds,
		Risk:               risk,
	}, nil
}

// Apply atomically updates rules, snapshots the prior revision, and arms a Deadman auto-rollback timer.
// Passing expectedRevision > 0 enforces optimistic concurrency (ErrRuleStale).
func (m *Manager) Apply(next model.FirewallState, expectedRevision int64, author, source string, deadmanDuration time.Duration) (model.FirewallState, model.Revision, model.DeadmanStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	curr, err := m.getStateLocked()
	if err != nil {
		return model.FirewallState{}, model.Revision{}, model.DeadmanStatus{}, err
	}
	if expectedRevision > 0 && expectedRevision != curr.Revision {
		return model.FirewallState{}, model.Revision{}, model.DeadmanStatus{}, ErrRuleStale
	}
	errs, _, _ := ValidateState(next)
	if len(errs) > 0 {
		return model.FirewallState{}, model.Revision{}, model.DeadmanStatus{}, errors.New(strings.Join(errs, "; "))
	}

	// Ensure baseline previous state is snapshotted so Deadman rollback always has a target.
	prevBytes, _ := json.MarshalIndent(curr, "", "  ")
	prevRev, err := m.store.AtomicWrite(rulesRelPath, string(prevBytes)+"\n", store.WriteMeta{
		Target:  "firewall",
		Summary: fmt.Sprintf("snapshot firewall rev %d before change", curr.Revision),
		Author:  author,
		Source:  source,
	})
	if err != nil {
		return model.FirewallState{}, model.Revision{}, model.DeadmanStatus{}, err
	}

	next.Revision = curr.Revision + 1
	next.UpdatedAt = time.Now().UTC()
	if len(next.ProtectedPorts) == 0 {
		next.ProtectedPorts = curr.ProtectedPorts
	}
	for i := range next.Rules {
		if next.Rules[i].ID == "" {
			next.Rules[i].ID = fmt.Sprintf("rule-%d-%d", next.Revision, i+1)
		}
	}
	nextBytes, _ := json.MarshalIndent(next, "", "  ")
	rev, err := m.store.AtomicWrite(rulesRelPath, string(nextBytes)+"\n", store.WriteMeta{
		Target:  "firewall",
		Summary: fmt.Sprintf("apply firewall rev %d (%d rules, docker_guard=%v)", next.Revision, len(next.Rules), next.DockerGuard),
		Author:  author,
		Source:  source,
	})
	if err != nil {
		return model.FirewallState{}, model.Revision{}, model.DeadmanStatus{}, err
	}
	_, _ = m.store.AtomicWrite(nftRelPath, RenderNFTables(next), store.WriteMeta{
		Target:  "firewall:nft",
		Summary: fmt.Sprintf("render nftables rev %d", next.Revision),
		Author:  author,
		Source:  source,
	})

	if deadmanDuration <= 0 {
		deadmanDuration = 60 * time.Second
	}
	m.armDeadmanLocked(prevRev.ID, deadmanDuration, fmt.Sprintf("firewall rev %d -> %d", curr.Revision, next.Revision))
	return next, rev, m.deadmanStatusLocked(), nil
}

func (m *Manager) Confirm(author, source string) (model.DeadmanStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.deadman.Active {
		return model.DeadmanStatus{}, nil
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	summary := m.deadman.Summary
	m.deadman = model.DeadmanStatus{}
	_ = m.store.RemovePrivate(deadmanRelPath)
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   author,
		Source:  source,
		Action:  "firewall.confirm",
		Target:  "firewall",
		Status:  "ok",
		Summary: "confirmed firewall rules: " + summary,
	})
	return model.DeadmanStatus{}, nil
}

func (m *Manager) RollbackNow(author, source string) (model.FirewallState, model.Revision, error) {
	m.mu.Lock()
	revID := m.deadman.RevisionID
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.deadman = model.DeadmanStatus{}
	m.mu.Unlock()

	if revID == "" {
		revs, err := m.store.ListRevisions("firewall", 5)
		if err != nil || len(revs) < 2 {
			return model.FirewallState{}, model.Revision{}, errors.New("no previous firewall revision available")
		}
		revID = revs[1].ID
	}
	newRev, err := m.store.RollbackRevision(revID, author, source)
	if err != nil {
		return model.FirewallState{}, model.Revision{}, err
	}
	_ = m.store.RemovePrivate(deadmanRelPath)
	st, _ := m.GetState()
	_, _ = m.store.AtomicWrite(nftRelPath, RenderNFTables(st), store.WriteMeta{
		Target:  "firewall:nft",
		Summary: "regenerate nftables after rollback",
		Author:  author,
		Source:  source,
	})
	return st, newRev, nil
}

func (m *Manager) Deadman() model.DeadmanStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.deadmanStatusLocked()
}

func (m *Manager) deadmanStatusLocked() model.DeadmanStatus {
	st := m.deadman
	if st.Active && st.ExpiresAt != nil {
		rem := int(time.Until(*st.ExpiresAt).Seconds())
		if rem < 0 {
			rem = 0
		}
		st.RemainingSeconds = rem
	}
	return st
}

func (m *Manager) armDeadmanLocked(rollbackRevID string, dur time.Duration, summary string) {
	if m.timer != nil {
		m.timer.Stop()
	}
	now := time.Now().UTC()
	exp := now.Add(dur)
	m.deadman = model.DeadmanStatus{
		Active:     true,
		RevisionID: rollbackRevID,
		ArmedAt:    &now,
		ExpiresAt:  &exp,
		Summary:    summary,
	}
	raw, _ := json.MarshalIndent(m.deadman, "", "  ")
	_ = m.store.WritePrivate(deadmanRelPath, string(raw)+"\n")

	m.timer = time.AfterFunc(dur, func() {
		m.autoRollback(rollbackRevID, summary)
	})
}

func (m *Manager) autoRollback(rollbackRevID, summary string) {
	m.mu.Lock()
	if !m.deadman.Active || m.deadman.RevisionID != rollbackRevID {
		m.mu.Unlock()
		return
	}
	m.deadman = model.DeadmanStatus{}
	m.timer = nil
	m.mu.Unlock()

	if _, err := m.store.RollbackRevision(rollbackRevID, "deadman-timer", "system"); err == nil {
		st, _ := m.GetState()
		_, _ = m.store.AtomicWrite(nftRelPath, RenderNFTables(st), store.WriteMeta{
			Target:  "firewall:nft",
			Summary: "deadman auto-rollback nftables",
			Author:  "deadman-timer",
			Source:  "system",
		})
	}
	_ = m.store.RemovePrivate(deadmanRelPath)
	_ = m.store.AppendAudit(model.AuditEvent{
		Actor:   "deadman-timer",
		Source:  "system",
		Action:  "firewall.auto_rollback",
		Target:  "firewall",
		Status:  "ok",
		Summary: "auto-rolled back unconfirmed firewall change: " + summary,
	})
}

// recoverDeadmanOnStart restores persisted Deadman state across restarts and rolls back immediately if expired.
func (m *Manager) recoverDeadmanOnStart() {
	raw, err := m.store.ReadFile(deadmanRelPath)
	if err != nil {
		return
	}
	var st model.DeadmanStatus
	if json.Unmarshal([]byte(raw), &st) != nil || !st.Active || st.RevisionID == "" || st.ExpiresAt == nil {
		return
	}
	rem := time.Until(*st.ExpiresAt)
	if rem <= 0 {
		m.mu.Lock()
		m.deadman = st
		m.mu.Unlock()
		m.autoRollback(st.RevisionID, st.Summary)
		return
	}
	m.mu.Lock()
	m.deadman = st
	m.timer = time.AfterFunc(rem, func() {
		m.autoRollback(st.RevisionID, st.Summary)
	})
	m.mu.Unlock()
}

func validPortRange(spec string) bool {
	parts := strings.Split(spec, ":")
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	if len(parts) == 2 {
		a, _ := strconv.Atoi(parts[0])
		b, _ := strconv.Atoi(parts[1])
		return a <= b
	}
	return true
}
