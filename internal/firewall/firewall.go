package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

const (
	rulesRelPath   = "firewall/rules.json"
	nftRelPath     = "firewall/rules.nft"
	deadmanRelPath = "firewall/deadman.json"

	capNetAdminBit       = 12
	detectDriverCacheTTL = 30 * time.Second
)

var (
	ErrRuleStale      = errors.New("firewall rule state is stale; reload before applying")
	ErrProtectedBlock = errors.New("change would block protected management port")
	portSpecRe        = regexp.MustCompile(`^[0-9]{1,5}(:[0-9]{1,5})?$`)
	ifaceRe           = regexp.MustCompile(`^[a-zA-Z0-9_.*+-]{1,16}$`)

	capNetAdminFunc   = hasCapNetAdmin
	driverCacheMu     sync.RWMutex
	driverCacheDriver Driver
	driverCacheEUID   = -1
	driverCachePath   string
	driverCacheAt     time.Time
)

// Driver abstracts real OS firewall backends with honest dry-run fallback.
type Driver interface {
	Name() string // "nftables" | "ufw" | "iptables" | "dryrun"
	Available() bool
	Apply(ctx context.Context, rendered string) error
	Restore(ctx context.Context, prevRendered string) error
	Status(ctx context.Context) (bool, error)
}

// ApplyOptions controls concurrency checks and high-risk overrides.
type ApplyOptions struct {
	ExpectedRevision       int
	AllowProtectedOverride bool
	DeadmanDuration        time.Duration
}

// ApplyOutput returns both the pre-change and post-change revision IDs for reliable plan undo.
type ApplyOutput struct {
	State        model.FirewallState `json:"state"`
	PrevRevision model.Revision      `json:"prev_revision"`
	Revision     model.Revision      `json:"revision"`
	Deadman      model.DeadmanStatus `json:"deadman"`
	Driver       string              `json:"driver"`
	Applied      bool                `json:"applied"`
	DryRun       bool                `json:"dry_run"`
}

type nftablesDriver struct{}

func (nftablesDriver) Name() string { return "nftables" }
func (nftablesDriver) Available() bool {
	_, err := exec.LookPath("nft")
	return err == nil
}
func (d nftablesDriver) Apply(ctx context.Context, rendered string) error {
	return d.applyScript(ctx, rendered)
}
func (d nftablesDriver) Restore(ctx context.Context, prevRendered string) error {
	return d.applyScript(ctx, prevRendered)
}
func (nftablesDriver) applyScript(ctx context.Context, script string) error {
	tmp, err := os.CreateTemp("", "keel-nft-*.nft")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(script); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Close()

	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(cctx, "nft", "-c", "-f", tmp.Name()).CombinedOutput(); err != nil {
		return fmt.Errorf("nft syntax check failed: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.CommandContext(cctx, "nft", "-f", tmp.Name()).CombinedOutput(); err != nil {
		return fmt.Errorf("nft apply failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
func (nftablesDriver) Status(ctx context.Context) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := exec.CommandContext(cctx, "nft", "list", "table", "inet", "keel_filter").Run()
	return err == nil, err
}

type ufwDriver struct{}

func (ufwDriver) Name() string { return "ufw" }
func (ufwDriver) Available() bool {
	_, err := exec.LookPath("ufw")
	return err == nil
}
func (d ufwDriver) Apply(ctx context.Context, rendered string) error {
	// Rendered script for ufw uses newline-separated `ufw ...` commands.
	for _, line := range strings.Split(rendered, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "ufw" {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, err := exec.CommandContext(cctx, "ufw", fields[1:]...).CombinedOutput()
		cancel()
		if err != nil {
			return fmt.Errorf("%s failed: %s", line, strings.TrimSpace(string(out)))
		}
	}
	return nil
}
func (d ufwDriver) Restore(ctx context.Context, prevRendered string) error {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_, _ = exec.CommandContext(cctx, "ufw", "--force", "reset").CombinedOutput()
	cancel()
	return d.Apply(ctx, prevRendered)
}
func (ufwDriver) Status(ctx context.Context) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ufw", "status").Output()
	if err != nil {
		return false, err
	}
	return strings.Contains(strings.ToLower(string(out)), "status: active"), nil
}

type iptablesDriver struct{}

func (iptablesDriver) Name() string { return "iptables" }
func (iptablesDriver) Available() bool {
	_, err := exec.LookPath("iptables-restore")
	return err == nil
}
func (d iptablesDriver) Apply(ctx context.Context, rendered string) error {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "iptables-restore", "--noflush", "-w", "5")
	cmd.Stdin = strings.NewReader(rendered)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables-restore failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
func (d iptablesDriver) Restore(ctx context.Context, prevRendered string) error {
	return d.Apply(ctx, prevRendered)
}
func (iptablesDriver) Status(ctx context.Context) (bool, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	err := exec.CommandContext(cctx, "iptables", "-n", "-L", "INPUT").Run()
	return err == nil, err
}

type dryRunDriver struct{}

func (dryRunDriver) Name() string                        { return "dryrun" }
func (dryRunDriver) Available() bool                     { return false }
func (dryRunDriver) Apply(context.Context, string) error { return nil }
func (dryRunDriver) Restore(context.Context, string) error {
	return nil
}
func (dryRunDriver) Status(context.Context) (bool, error) { return false, nil }

// Manager implements declarative firewall management with pluggable OS drivers,
// optimistic locking, ProtectedPorts enforcement, hooked DOCKER-USER guard,
// and persisted OS-level Deadman auto-rollback.
type Manager struct {
	mu          sync.Mutex
	store       *store.Store
	driver      Driver
	timer       *time.Timer
	deadman     model.DeadmanStatus
	prevNFT     string
	lastPrevRev string
	closed      bool
	wg          sync.WaitGroup
}

func New(st *store.Store) *Manager {
	return NewWithOptions(st, false)
}

// NewWithOptions lets short-lived processes (e.g. `keel mcp` stdio) skip starting a
// competing Deadman recovery timer against the running daemon.
func NewWithOptions(st *store.Store, skipDeadmanRecovery bool) *Manager {
	m := &Manager{store: st}
	if !skipDeadmanRecovery {
		m.recoverDeadmanOnStart()
	}
	return m
}

func (m *Manager) SetDriver(d Driver) {
	m.mu.Lock()
	m.driver = d
	m.mu.Unlock()
}

func parseCapEffHasNetAdmin(procStatus string) (hasCap bool, found bool) {
	for _, line := range strings.Split(procStatus, "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hexStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			val, err := strconv.ParseUint(hexStr, 16, 64)
			if err != nil {
				return false, false
			}
			return (val & (1 << capNetAdminBit)) != 0, true
		}
	}
	return false, false
}

func hasCapNetAdmin() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	has, found := parseCapEffHasNetAdmin(string(raw))
	return found && has
}

func resetDriverCache() {
	driverCacheMu.Lock()
	driverCacheDriver = nil
	driverCacheEUID = -1
	driverCachePath = ""
	driverCacheAt = time.Time{}
	driverCacheMu.Unlock()
}

func detectDriverUncached(euid int) Driver {
	// Auto-detecting live OS firewall drivers requires root AND CAP_NET_ADMIN on Linux;
	// non-root processes and unprivileged containers (even euid=0 without CAP_NET_ADMIN)
	// fall back honestly to dryrun instead of failing on netlink EPERM.
	if euid != 0 {
		return dryRunDriver{}
	}
	if !capNetAdminFunc() {
		return dryRunDriver{}
	}
	if (nftablesDriver{}).Available() {
		return nftablesDriver{}
	}
	if (ufwDriver{}).Available() {
		return ufwDriver{}
	}
	if (iptablesDriver{}).Available() {
		return iptablesDriver{}
	}
	return dryRunDriver{}
}

func detectDriver(euid int) Driver {
	pathEnv := os.Getenv("PATH")
	driverCacheMu.RLock()
	if driverCacheDriver != nil && driverCacheEUID == euid && driverCachePath == pathEnv && time.Since(driverCacheAt) < detectDriverCacheTTL {
		drv := driverCacheDriver
		driverCacheMu.RUnlock()
		return drv
	}
	driverCacheMu.RUnlock()

	drv := detectDriverUncached(euid)

	driverCacheMu.Lock()
	driverCacheDriver = drv
	driverCacheEUID = euid
	driverCachePath = pathEnv
	driverCacheAt = time.Now()
	driverCacheMu.Unlock()
	return drv
}

func (m *Manager) activeDriverLocked() Driver {
	if m.driver != nil {
		return m.driver
	}
	return detectDriver(os.Geteuid())
}

func (m *Manager) DriverName() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeDriverLocked().Name()
}

func (m *Manager) LastPrevRevisionID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastPrevRev
}

func (m *Manager) Close() {
	m.mu.Lock()
	m.closed = true
	if m.timer != nil {
		if m.timer.Stop() {
			m.wg.Done()
		}
		m.timer = nil
	}
	m.mu.Unlock()
	m.wg.Wait()
}

func DefaultState() model.FirewallState {
	return model.FirewallState{
		Enabled:         true,
		Revision:        1,
		Driver:          "dryrun",
		DockerGuard:     true,
		ProtectedPorts:  []int{22, 8090},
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
			st := DefaultState()
			st.Driver = m.activeDriverLocked().Name()
			return st, nil
		}
		return model.FirewallState{}, err
	}
	var st model.FirewallState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return model.FirewallState{}, err
	}
	if len(st.ProtectedPorts) == 0 {
		st.ProtectedPorts = []int{22, 8090}
	}
	if st.Driver == "" {
		st.Driver = m.activeDriverLocked().Name()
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
	protected := s.ProtectedPorts
	if len(protected) == 0 {
		protected = []int{22, 8090}
	}
	allowedPort := make(map[int]bool, len(protected))
	deniedPort := make(map[int]bool, len(protected))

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
		if r.Family != "" && r.Family != "inet" && r.Family != "ipv4" && r.Family != "ipv6" {
			errs = append(errs, fmt.Sprintf("rule[%d]: family must be inet, ipv4, or ipv6", i))
		}
		if err := model.ValidateCIDR(r.Source); err != nil {
			errs = append(errs, fmt.Sprintf("rule[%d]: %v", i, err))
		}
		if strings.TrimSpace(r.Interface) != "" && !ifaceRe.MatchString(strings.TrimSpace(r.Interface)) {
			errs = append(errs, fmt.Sprintf("rule[%d]: invalid interface %q", i, r.Interface))
		}
		if strings.TrimSpace(r.Port) != "" && r.Port != "any" {
			if !portSpecRe.MatchString(strings.TrimSpace(r.Port)) {
				errs = append(errs, fmt.Sprintf("rule[%d]: invalid port %q", i, r.Port))
			} else if !validPortRange(r.Port) {
				errs = append(errs, fmt.Sprintf("rule[%d]: port %q out of range 1..65535", i, r.Port))
			}
		}
		if strings.ContainsAny(r.Comment, "\r\n;`$") {
			errs = append(errs, fmt.Sprintf("rule[%d]: forbidden characters in comment", i))
		}
		if r.Enabled && r.Direction == "in" && (r.Protocol == "tcp" || r.Protocol == "any") {
			for _, p := range protected {
				if portMatches(r.Port, p) {
					if r.Action == "allow" {
						allowedPort[p] = true
					} else if r.Action == "deny" {
						deniedPort[p] = true
					}
				}
			}
		}
	}

	if s.Enabled {
		for _, p := range protected {
			if deniedPort[p] {
				warnings = append(warnings, fmt.Sprintf("HIGH RISK: rule explicitly denies protected port %d/tcp", p))
				risk = "high"
			}
		}
		// SSH (22) must stay reachable under default-deny inbound.
		if s.DefaultInbound == "deny" && containsInt(protected, 22) && !allowedPort[22] {
			warnings = append(warnings, "HIGH RISK: default inbound is deny and SSH port 22/tcp is not allowed")
			risk = "high"
		}
		if !s.DockerGuard {
			warnings = append(warnings, "DOCKER-USER guard disabled: published container ports may bypass host firewall")
		}
	}
	return errs, warnings, risk
}

func protectedViolations(s model.FirewallState) []string {
	if !s.Enabled {
		return nil
	}
	protected := s.ProtectedPorts
	if len(protected) == 0 {
		protected = []int{22, 8090}
	}
	var violations []string
	allowsSSH := false
	for _, r := range s.Rules {
		if !r.Enabled || r.Direction != "in" || (r.Protocol != "tcp" && r.Protocol != "any") {
			continue
		}
		for _, p := range protected {
			if portMatches(r.Port, p) {
				if r.Action == "deny" {
					violations = append(violations, fmt.Sprintf("protected port %d/tcp is explicitly denied", p))
				}
				if p == 22 && r.Action == "allow" {
					allowsSSH = true
				}
			}
		}
	}
	if s.DefaultInbound == "deny" && containsInt(protected, 22) && !allowsSSH {
		violations = append(violations, "default inbound deny removes SSH port 22/tcp allow rule")
	}
	return violations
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
		port := strings.TrimSpace(r.Port)
		if port == "" {
			port = "any"
		}
		proto := ""
		if r.Protocol == "tcp" || r.Protocol == "udp" {
			proto = " proto " + r.Protocol
		}
		src := strings.TrimSpace(r.Source)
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
	sb.WriteString("table inet keel_filter\ndelete table inet keel_filter\n")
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
	sb.WriteString("        ct state established,related accept\n")
	sb.WriteString("        oif lo accept\n")
	for _, r := range s.Rules {
		if !r.Enabled || r.Direction != "out" {
			continue
		}
		sb.WriteString("        " + formatNFTRule(r) + "\n")
	}
	sb.WriteString("    }\n")
	sb.WriteString("}\n")
	if s.DockerGuard && s.Enabled {
		sb.WriteString("\n# DOCKER-USER guard chain hooked on forward (priority -1 runs before Docker rules)\n")
		sb.WriteString("table inet keel_docker_guard\ndelete table inet keel_docker_guard\n")
		sb.WriteString("table inet keel_docker_guard {\n")
		sb.WriteString("    chain docker_user {\n")
		sb.WriteString("        type filter hook forward priority -1; policy accept;\n")
		sb.WriteString("        ct state established,related accept\n")
		sb.WriteString("        iif lo accept\n")
		sb.WriteString("        oifname { \"docker*\", \"br-*\" } jump keel_docker_in\n")
		sb.WriteString("    }\n")
		sb.WriteString("    chain keel_docker_in {\n")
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
	if iface := strings.TrimSpace(r.Interface); iface != "" {
		if r.Direction == "out" {
			parts = append(parts, fmt.Sprintf("oifname %q", iface))
		} else {
			parts = append(parts, fmt.Sprintf("iifname %q", iface))
		}
	}
	src := strings.TrimSpace(r.Source)
	if src != "" && !strings.EqualFold(src, "any") {
		if strings.Contains(src, ":") || r.Family == "ipv6" {
			parts = append(parts, "ip6 saddr "+src)
		} else {
			parts = append(parts, "ip saddr "+src)
		}
	} else if r.Family == "ipv4" {
		parts = append(parts, "meta nfproto ipv4")
	} else if r.Family == "ipv6" {
		parts = append(parts, "meta nfproto ipv6")
	}

	port := strings.TrimSpace(r.Port)
	hasPort := port != "" && !strings.EqualFold(port, "any")
	nftPort := strings.ReplaceAll(port, ":", "-")
	switch r.Protocol {
	case "tcp", "udp":
		parts = append(parts, r.Protocol)
		if hasPort {
			parts = append(parts, "dport "+nftPort)
		}
	default: // "any"
		if hasPort {
			// NEVER drop port restriction when protocol is "any".
			parts = append(parts, "meta l4proto { tcp, udp } th dport "+nftPort)
		}
	}

	verdict := "accept"
	if r.Action == "deny" {
		verdict = "drop"
	}
	parts = append(parts, verdict)
	return strings.Join(parts, " ")
}

// RenderIPTablesSave renders valid iptables-restore (*filter / :INPUT ... / COMMIT)
// ruleset syntax compatible with `iptables-restore --noflush`.
// IPv6-only rules are safely skipped with a comment so IPv4 iptables-restore never fails.
func RenderIPTablesSave(s model.FirewallState) string {
	var sb strings.Builder
	sb.WriteString("# Generated by Keel Control Plane (Config-as-Source)\n")
	sb.WriteString("*filter\n")
	inPol := "ACCEPT"
	if s.Enabled && s.DefaultInbound == "deny" {
		inPol = "DROP"
	}
	outPol := "ACCEPT"
	if s.Enabled && s.DefaultOutbound == "deny" {
		outPol = "DROP"
	}
	fmt.Fprintf(&sb, ":INPUT %s [0:0]\n", inPol)
	sb.WriteString(":FORWARD ACCEPT [0:0]\n")
	fmt.Fprintf(&sb, ":OUTPUT %s [0:0]\n", outPol)
	if s.DockerGuard && s.Enabled {
		sb.WriteString(":DOCKER-USER - [0:0]\n")
		sb.WriteString(":KEEL-DOCKER-IN - [0:0]\n")
	}
	sb.WriteString("-F INPUT\n")
	sb.WriteString("-F OUTPUT\n")
	if s.DockerGuard && s.Enabled {
		sb.WriteString("-F DOCKER-USER\n")
		sb.WriteString("-F KEEL-DOCKER-IN\n")
	}

	sb.WriteString("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	sb.WriteString("-A INPUT -i lo -j ACCEPT\n")
	for _, r := range s.Rules {
		if !r.Enabled || r.Direction != "in" {
			continue
		}
		for _, line := range formatIPTablesRules("INPUT", r, "") {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
	}

	sb.WriteString("-A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	sb.WriteString("-A OUTPUT -o lo -j ACCEPT\n")
	for _, r := range s.Rules {
		if !r.Enabled || r.Direction != "out" {
			continue
		}
		for _, line := range formatIPTablesRules("OUTPUT", r, "") {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
	}

	if s.DockerGuard && s.Enabled {
		sb.WriteString("-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n")
		sb.WriteString("-A DOCKER-USER -i lo -j RETURN\n")
		sb.WriteString("-A DOCKER-USER -o docker+ -j KEEL-DOCKER-IN\n")
		sb.WriteString("-A DOCKER-USER -o br-+ -j KEEL-DOCKER-IN\n")
		sb.WriteString("-A DOCKER-USER -j RETURN\n")
		for _, r := range s.Rules {
			if !r.Enabled || r.Direction != "in" || r.Action != "allow" {
				continue
			}
			for _, line := range formatIPTablesRules("KEEL-DOCKER-IN", r, "RETURN") {
				sb.WriteString(line)
				sb.WriteByte('\n')
			}
		}
		sb.WriteString("-A KEEL-DOCKER-IN -j DROP\n")
	}

	sb.WriteString("COMMIT\n")
	return sb.String()
}

func formatIPTablesRules(chain string, r model.FirewallRule, targetOverride string) []string {
	src := strings.TrimSpace(r.Source)
	if r.Family == "ipv6" || strings.Contains(src, ":") {
		return []string{fmt.Sprintf("# skipped IPv6 rule %s (iptables is IPv4-only)", r.ID)}
	}

	var base []string
	base = append(base, "-A", chain)
	if iface := strings.TrimSpace(r.Interface); iface != "" {
		// iptables uses '+' wildcard instead of '*'.
		iptIface := strings.ReplaceAll(iface, "*", "+")
		if r.Direction == "out" {
			base = append(base, "-o", iptIface)
		} else {
			base = append(base, "-i", iptIface)
		}
	}
	if src != "" && !strings.EqualFold(src, "any") {
		base = append(base, "-s", src)
	}

	target := targetOverride
	if target == "" {
		target = "ACCEPT"
		if r.Action == "deny" {
			target = "DROP"
		}
	}

	port := strings.TrimSpace(r.Port)
	hasPort := port != "" && !strings.EqualFold(port, "any")
	switch r.Protocol {
	case "tcp", "udp":
		parts := append(append([]string(nil), base...), "-p", r.Protocol)
		if hasPort {
			parts = append(parts, "--dport", port)
		}
		parts = append(parts, "-j", target)
		return []string{strings.Join(parts, " ")}
	default: // "any"
		if hasPort {
			// NEVER drop port restriction when protocol is "any": emit both tcp and udp rules.
			tcpParts := append(append([]string(nil), base...), "-p", "tcp", "--dport", port, "-j", target)
			udpParts := append(append([]string(nil), base...), "-p", "udp", "--dport", port, "-j", target)
			return []string{strings.Join(tcpParts, " "), strings.Join(udpParts, " ")}
		}
		parts := append(append([]string(nil), base...), "-j", target)
		return []string{strings.Join(parts, " ")}
	}
}

func renderForDriver(drv Driver, s model.FirewallState) string {
	switch drv.Name() {
	case "ufw":
		return strings.Join(RenderUFW(s), "\n") + "\n"
	case "iptables":
		return RenderIPTablesSave(s)
	default:
		return RenderNFTables(s)
	}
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
	drvName := m.DriverName()
	nextCopy.Driver = drvName
	nextCopy.UpdatedAt = time.Now().UTC()
	afterBytes, _ := json.MarshalIndent(nextCopy, "", "  ")
	after := string(afterBytes) + "\n"

	var rendered string
	var cmds []string
	if drvName == "iptables" {
		rendered = RenderIPTablesSave(nextCopy)
		cmds = append([]string{"iptables-restore --test --noflush -w 5"}, RenderUFW(nextCopy)...)
	} else {
		rendered = RenderNFTables(nextCopy)
		cmds = append([]string{"nft -c -f " + m.store.DataDir() + "/" + nftRelPath}, RenderUFW(nextCopy)...)
	}
	return model.PreviewResult{
		Valid:              len(errs) == 0,
		Messages:           append(errs, warns...),
		TargetPath:         rulesRelPath,
		Before:             before,
		After:              after,
		Diff:               diff.Unified(rulesRelPath, before, after, 3),
		RenderedConfig:     rendered,
		EquivalentCommands: cmds,
		Risk:               risk,
	}, nil
}

// Apply preserves backward signature while delegating to ApplyWithOptions.
func (m *Manager) Apply(next model.FirewallState, expectedRevision int, author, source string, deadmanDuration time.Duration) (model.FirewallState, model.Revision, model.DeadmanStatus, error) {
	out, err := m.ApplyWithOptions(next, ApplyOptions{
		ExpectedRevision: expectedRevision,
		DeadmanDuration:  deadmanDuration,
	}, author, source)
	if err != nil {
		return model.FirewallState{}, model.Revision{}, model.DeadmanStatus{}, err
	}
	return out.State, out.Revision, out.Deadman, nil
}

// ApplyWithOptions validates rules, enforces optimistic concurrency + ProtectedPorts,
// executes the active OS driver (with rollback on error), persists state + rendered nftables,
// and arms an OS-level Deadman auto-rollback timer.
func (m *Manager) ApplyWithOptions(next model.FirewallState, opts ApplyOptions, author, source string) (ApplyOutput, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	curr, err := m.getStateLocked()
	if err != nil {
		return ApplyOutput{}, err
	}
	if opts.ExpectedRevision > 0 && opts.ExpectedRevision != curr.Revision {
		return ApplyOutput{}, ErrRuleStale
	}
	errs, _, _ := ValidateState(next)
	if len(errs) > 0 {
		return ApplyOutput{}, errors.New(strings.Join(errs, "; "))
	}
	if !opts.AllowProtectedOverride {
		if viols := protectedViolations(next); len(viols) > 0 {
			return ApplyOutput{}, fmt.Errorf("%w: %s", ErrProtectedBlock, strings.Join(viols, "; "))
		}
	}

	drv := m.activeDriverLocked()
	prevRendered := renderForDriver(drv, curr)

	// Always snapshot exact pre-change state so Deadman & Plan rollback restore accurately.
	prevBytes, _ := json.MarshalIndent(curr, "", "  ")
	prevRev, err := m.store.AtomicWrite(rulesRelPath, string(prevBytes)+"\n", store.WriteMeta{
		Target:  "firewall",
		Summary: fmt.Sprintf("snapshot firewall rev %d before change", curr.Revision),
		Author:  author,
		Source:  source,
	})
	if err != nil {
		return ApplyOutput{}, err
	}

	next.Revision = curr.Revision + 1
	next.Driver = drv.Name()
	next.UpdatedAt = time.Now().UTC()
	if len(next.ProtectedPorts) == 0 {
		next.ProtectedPorts = curr.ProtectedPorts
	}
	for i := range next.Rules {
		if next.Rules[i].ID == "" {
			next.Rules[i].ID = fmt.Sprintf("rule-%d-%d", next.Revision, i+1)
		}
	}
	nextRendered := renderForDriver(drv, next)
	nextNFT := RenderNFTables(next)

	applied := false
	dryRun := true
	if drv.Available() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = drv.Apply(ctx, nextRendered)
		cancel()
		if err != nil {
			_ = m.store.AppendAudit(model.AuditEvent{
				Actor:   author,
				Source:  source,
				Action:  "firewall.apply",
				Target:  drv.Name(),
				Status:  "error",
				Summary: "driver apply failed: " + err.Error(),
			})
			return ApplyOutput{Driver: drv.Name(), PrevRevision: prevRev}, err
		}
		applied = true
		dryRun = false
	}

	nextBytes, _ := json.MarshalIndent(next, "", "  ")
	revs, err := m.store.AtomicWriteBatch([]store.WriteOp{
		{
			Rel:     rulesRelPath,
			Content: string(nextBytes) + "\n",
			Target:  "firewall",
			Summary: fmt.Sprintf("apply firewall rev %d (%d rules, driver=%s, docker_guard=%v)", next.Revision, len(next.Rules), drv.Name(), next.DockerGuard),
		},
		{
			Rel:     nftRelPath,
			Content: nextNFT,
			Target:  "firewall:nft",
			Summary: fmt.Sprintf("render nftables rev %d", next.Revision),
		},
	}, store.WriteMeta{Author: author, Source: source, Summary: fmt.Sprintf("apply firewall rev %d", next.Revision)})
	if err != nil || len(revs) == 0 {
		if applied {
			_ = drv.Restore(context.WithoutCancel(context.Background()), prevRendered)
		}
		return ApplyOutput{Driver: drv.Name(), PrevRevision: prevRev}, err
	}

	m.lastPrevRev = prevRev.ID
	m.prevNFT = prevRendered
	dur := opts.DeadmanDuration
	if dur <= 0 {
		dur = 60 * time.Second
	}
	m.armDeadmanLocked(prevRev.ID, drv.Name(), dur, fmt.Sprintf("firewall rev %d -> %d", curr.Revision, next.Revision))
	return ApplyOutput{
		State:        next,
		PrevRevision: prevRev,
		Revision:     revs[0],
		Deadman:      m.deadmanStatusLocked(),
		Driver:       drv.Name(),
		Applied:      applied,
		DryRun:       dryRun,
	}, nil
}

func (m *Manager) AddRule(r model.FirewallRule, expectedRevision int, author, source string) (model.FirewallState, model.Revision, error) {
	curr, err := m.GetState()
	if err != nil {
		return model.FirewallState{}, model.Revision{}, err
	}
	if r.ID == "" {
		r.ID = store.NewID("fw")
	}
	curr.Rules = append(curr.Rules, r)
	out, err := m.ApplyWithOptions(curr, ApplyOptions{ExpectedRevision: expectedRevision}, author, source)
	return out.State, out.Revision, err
}

func (m *Manager) UpdateRule(id string, r model.FirewallRule, expectedRevision int, author, source string) (model.FirewallState, model.Revision, error) {
	curr, err := m.GetState()
	if err != nil {
		return model.FirewallState{}, model.Revision{}, err
	}
	found := false
	for i := range curr.Rules {
		if curr.Rules[i].ID == id {
			r.ID = id
			curr.Rules[i] = r
			found = true
			break
		}
	}
	if !found {
		return model.FirewallState{}, model.Revision{}, store.ErrNotFound
	}
	out, err := m.ApplyWithOptions(curr, ApplyOptions{ExpectedRevision: expectedRevision}, author, source)
	return out.State, out.Revision, err
}

func (m *Manager) DeleteRule(id string, expectedRevision int, author, source string) (model.FirewallState, model.Revision, error) {
	curr, err := m.GetState()
	if err != nil {
		return model.FirewallState{}, model.Revision{}, err
	}
	kept := make([]model.FirewallRule, 0, len(curr.Rules))
	found := false
	for _, r := range curr.Rules {
		if r.ID == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	if !found {
		return model.FirewallState{}, model.Revision{}, store.ErrNotFound
	}
	curr.Rules = kept
	out, err := m.ApplyWithOptions(curr, ApplyOptions{ExpectedRevision: expectedRevision}, author, source)
	return out.State, out.Revision, err
}

func (m *Manager) Confirm(author, source string) (model.DeadmanStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.deadman.Active {
		return model.DeadmanStatus{}, nil
	}
	if m.timer != nil {
		if m.timer.Stop() {
			m.wg.Done()
		}
		m.timer = nil
	}
	summary := m.deadman.Summary
	m.deadman = model.DeadmanStatus{}
	m.prevNFT = ""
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
	drv := m.activeDriverLocked()
	prevRendered := m.prevNFT
	if m.timer != nil {
		if m.timer.Stop() {
			m.wg.Done()
		}
		m.timer = nil
	}
	m.deadman = model.DeadmanStatus{}
	m.prevNFT = ""
	m.mu.Unlock()

	if revID == "" {
		revs, err := m.store.ListRevisions("firewall", 10)
		if err != nil {
			return model.FirewallState{}, model.Revision{}, err
		}
		for _, r := range revs {
			if r.Target == "firewall" { // skip firewall:nft revisions
				if revID == "" {
					revID = "skip-first"
				} else {
					revID = r.ID
					break
				}
			}
		}
		if revID == "" || revID == "skip-first" {
			return model.FirewallState{}, model.Revision{}, errors.New("no previous firewall revision available")
		}
	}
	newRev, err := m.store.RollbackRevision(revID, author, source)
	if err != nil {
		return model.FirewallState{}, model.Revision{}, err
	}
	_ = m.store.RemovePrivate(deadmanRelPath)
	st, _ := m.GetState()
	_ = m.ReconcileRenderedConfig(author, source)
	if drv.Available() {
		if prevRendered == "" {
			prevRendered = renderForDriver(drv, st)
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(context.Background()), 10*time.Second)
		_ = drv.Restore(ctx, prevRendered)
		cancel()
	}
	return st, newRev, nil
}

func (m *Manager) ReconcileRenderedConfig(author, source string) error {
	st, err := m.GetState()
	if err != nil {
		return err
	}
	_, err = m.store.AtomicWrite(nftRelPath, RenderNFTables(st), store.WriteMeta{
		Target:  "firewall:nft",
		Summary: "reconcile nftables config",
		Author:  author,
		Source:  source,
	})
	return err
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

func (m *Manager) armDeadmanLocked(rollbackRevID, driverName string, dur time.Duration, summary string) {
	if m.timer != nil {
		if m.timer.Stop() {
			m.wg.Done()
		}
	}
	now := time.Now().UTC()
	exp := now.Add(dur)
	m.deadman = model.DeadmanStatus{
		Active:     true,
		Driver:     driverName,
		RevisionID: rollbackRevID,
		ArmedAt:    &now,
		ExpiresAt:  &exp,
		Summary:    summary,
	}
	raw, _ := json.MarshalIndent(m.deadman, "", "  ")
	_ = m.store.WritePrivate(deadmanRelPath, string(raw)+"\n")

	m.wg.Add(1)
	m.timer = time.AfterFunc(dur, func() {
		defer m.wg.Done()
		m.autoRollback(rollbackRevID, summary)
	})
}

func (m *Manager) autoRollback(rollbackRevID, summary string) {
	m.mu.Lock()
	if m.closed || !m.deadman.Active || m.deadman.RevisionID != rollbackRevID {
		m.mu.Unlock()
		return
	}
	drv := m.activeDriverLocked()
	prevRendered := m.prevNFT
	m.deadman = model.DeadmanStatus{}
	m.prevNFT = ""
	m.timer = nil
	m.mu.Unlock()

	if _, err := m.store.RollbackRevision(rollbackRevID, "deadman-timer", "system"); err == nil {
		st, _ := m.GetState()
		_ = m.ReconcileRenderedConfig("deadman-timer", "system")
		if drv.Available() {
			if prevRendered == "" {
				prevRendered = renderForDriver(drv, st)
			}
			ctx, cancel := context.WithTimeout(context.WithoutCancel(context.Background()), 10*time.Second)
			_ = drv.Restore(ctx, prevRendered)
			cancel()
		}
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

func (m *Manager) recoverDeadmanOnStart() {
	raw, err := m.store.ReadPrivate(deadmanRelPath)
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
	m.wg.Add(1)
	m.timer = time.AfterFunc(rem, func() {
		defer m.wg.Done()
		m.autoRollback(st.RevisionID, st.Summary)
	})
	m.mu.Unlock()
}

func portMatches(spec string, target int) bool {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "any") {
		return true
	}
	parts := strings.Split(spec, ":")
	if len(parts) == 1 {
		n, err := strconv.Atoi(parts[0])
		return err == nil && n == target
	}
	if len(parts) == 2 {
		a, err1 := strconv.Atoi(parts[0])
		b, err2 := strconv.Atoi(parts[1])
		return err1 == nil && err2 == nil && target >= a && target <= b
	}
	return false
}

func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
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
