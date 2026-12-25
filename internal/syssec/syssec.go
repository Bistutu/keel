package syssec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Bistutu/keel/internal/diff"
)

const (
	fail2banCacheTTL     = 5 * time.Second
	maxRunnerOutputBytes = 512 * 1024
)

var (
	ErrInvalidSSHConfig = errors.New("invalid sshd configuration")
	ErrInvalidSSHKey    = errors.New("invalid SSH public key")
	ErrDuplicateSSHKey  = errors.New("SSH public key already exists")
	ErrNotFound         = errors.New("not found")
	ErrInvalidHost      = errors.New("invalid hosts entry")
	ErrInvalidJail      = errors.New("invalid fail2ban jail name")
	ErrInvalidIP        = errors.New("invalid IP address")
	ErrToolUnavailable  = errors.New("system tool not installed")

	jailRe     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
	hostnameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	renameFile = os.Rename
)

type RunnerFunc func(ctx context.Context, name string, args ...string) ([]byte, error)

// Options configures file paths and injectable command runners for safe testing.
type Options struct {
	SSHConfigPath string
	HostsPath     string
	ResolvPath    string
	Runner        RunnerFunc
	LookPath      func(file string) (string, error)
}

type SSHSettings struct {
	Port                   int    `json:"port,omitempty"`
	PermitRootLogin        string `json:"permit_root_login,omitempty"`
	PasswordAuthentication string `json:"password_authentication,omitempty"`
	PubkeyAuthentication   string `json:"pubkey_authentication,omitempty"`
	MaxAuthTries           int    `json:"max_auth_tries,omitempty"`
	X11Forwarding          string `json:"x11_forwarding,omitempty"`
	LoginGraceTime         int    `json:"login_grace_time,omitempty"`
	ClientAliveInterval    int    `json:"client_alive_interval,omitempty"`
	ClientAliveCountMax    int    `json:"client_alive_count_max,omitempty"`
}

type WriteResult struct {
	Path       string `json:"path"`
	Before     string `json:"before,omitempty"`
	After      string `json:"after"`
	Diff       string `json:"diff"`
	DryRun     bool   `json:"dry_run"`
	Validated  bool   `json:"validated"`
	Applied    bool   `json:"applied"`
	BackupPath string `json:"backup_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

type SSHKey struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Key         string `json:"key"`
	Comment     string `json:"comment,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

type Fail2banJail struct {
	Name            string   `json:"name"`
	CurrentlyFailed int      `json:"currently_failed"`
	TotalFailed     int      `json:"total_failed"`
	CurrentlyBanned int      `json:"currently_banned"`
	TotalBanned     int      `json:"total_banned"`
	BannedIPs       []string `json:"banned_ips"`
}

type Fail2banReport struct {
	Available bool           `json:"available"`
	DryRun    bool           `json:"dry_run"`
	Active    bool           `json:"active"`
	Jails     []Fail2banJail `json:"jails"`
	Message   string         `json:"message,omitempty"`
}

type ActiveSession struct {
	User     string `json:"user"`
	Terminal string `json:"terminal"`
	LoginAt  string `json:"login_at,omitempty"`
	Host     string `json:"host,omitempty"`
}

type HostEntry struct {
	IP        string   `json:"ip"`
	Hostnames []string `json:"hostnames"`
	Comment   string   `json:"comment,omitempty"`
	Enabled   bool     `json:"enabled"`
}

type ToolboxSnapshot struct {
	Hostname       string   `json:"hostname"`
	Timezone       string   `json:"timezone"`
	DNSServers     []string `json:"dns_servers"`
	SwapTotalBytes uint64   `json:"swap_total_bytes,omitempty"`
	KernelVersion  string   `json:"kernel_version,omitempty"`
}

// Manager provides SSH hardening, authorized_keys management, fail2ban inspection/unban,
// and system toolbox utilities with honest dry-run fallbacks when unprivileged.
type Manager struct {
	sshConfigPath string
	hostsPath     string
	resolvPath    string
	runner        RunnerFunc
	lookPath      func(string) (string, error)
	f2bMu         sync.Mutex
	f2bProbeMu    sync.Mutex
	f2bCached     Fail2banReport
	f2bCachedAt   time.Time
}

func New(opts Options) *Manager {
	if opts.SSHConfigPath == "" {
		opts.SSHConfigPath = "/etc/ssh/sshd_config"
	}
	if opts.HostsPath == "" {
		opts.HostsPath = "/etc/hosts"
	}
	if opts.ResolvPath == "" {
		opts.ResolvPath = "/etc/resolv.conf"
	}
	if opts.Runner == nil {
		opts.Runner = defaultRunner
	}
	if opts.LookPath == nil {
		opts.LookPath = exec.LookPath
	}
	return &Manager{
		sshConfigPath: opts.SSHConfigPath,
		hostsPath:     opts.HostsPath,
		resolvPath:    opts.ResolvPath,
		runner:        opts.Runner,
		lookPath:      opts.LookPath,
	}
}

// ---- SSH Hardening (sshd_config) ----

func ValidateSSHSettings(s SSHSettings) error {
	if s.Port != 0 && (s.Port < 1 || s.Port > 65535) {
		return fmt.Errorf("%w: port must be 1..65535", ErrInvalidSSHConfig)
	}
	switch s.PermitRootLogin {
	case "", "yes", "no", "prohibit-password", "without-password", "forced-commands-only":
	default:
		return fmt.Errorf("%w: invalid PermitRootLogin %q", ErrInvalidSSHConfig, s.PermitRootLogin)
	}
	for k, v := range map[string]string{
		"PasswordAuthentication": s.PasswordAuthentication,
		"PubkeyAuthentication":   s.PubkeyAuthentication,
		"X11Forwarding":          s.X11Forwarding,
	} {
		if v != "" && v != "yes" && v != "no" {
			return fmt.Errorf("%w: %s must be yes or no", ErrInvalidSSHConfig, k)
		}
	}
	if s.MaxAuthTries != 0 && (s.MaxAuthTries < 1 || s.MaxAuthTries > 20) {
		return fmt.Errorf("%w: MaxAuthTries must be 1..20", ErrInvalidSSHConfig)
	}
	if s.LoginGraceTime != 0 && (s.LoginGraceTime < 5 || s.LoginGraceTime > 600) {
		return fmt.Errorf("%w: LoginGraceTime must be 5..600", ErrInvalidSSHConfig)
	}
	if s.ClientAliveInterval < 0 || s.ClientAliveInterval > 3600 {
		return fmt.Errorf("%w: ClientAliveInterval must be 0..3600", ErrInvalidSSHConfig)
	}
	if s.ClientAliveCountMax < 0 || s.ClientAliveCountMax > 100 {
		return fmt.Errorf("%w: ClientAliveCountMax must be 0..100", ErrInvalidSSHConfig)
	}
	return nil
}

// ParseSSHConfig extracts effective directives (OpenSSH first-match-wins semantics).
func ParseSSHConfig(content string) SSHSettings {
	var s SSHSettings
	seen := make(map[string]bool)
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		if seen[key] {
			continue
		}
		seen[key] = true
		val := strings.ToLower(fields[1])
		switch key {
		case "port":
			s.Port, _ = strconv.Atoi(fields[1])
		case "permitrootlogin":
			s.PermitRootLogin = val
		case "passwordauthentication":
			s.PasswordAuthentication = val
		case "pubkeyauthentication":
			s.PubkeyAuthentication = val
		case "maxauthtries":
			s.MaxAuthTries, _ = strconv.Atoi(fields[1])
		case "x11forwarding":
			s.X11Forwarding = val
		case "logingracetime":
			s.LoginGraceTime, _ = strconv.Atoi(fields[1])
		case "clientaliveinterval":
			s.ClientAliveInterval, _ = strconv.Atoi(fields[1])
		case "clientalivecountmax":
			s.ClientAliveCountMax, _ = strconv.Atoi(fields[1])
		}
	}
	return s
}

// PatchSSHConfig updates specified directives while preserving all untouched lines and comments.
func PatchSSHConfig(content string, s SSHSettings) (string, error) {
	if err := ValidateSSHSettings(s); err != nil {
		return "", err
	}
	type kv struct {
		name string
		val  string
	}
	var desired []kv
	if s.Port > 0 {
		desired = append(desired, kv{"Port", strconv.Itoa(s.Port)})
	}
	if s.PermitRootLogin != "" {
		desired = append(desired, kv{"PermitRootLogin", s.PermitRootLogin})
	}
	if s.PasswordAuthentication != "" {
		desired = append(desired, kv{"PasswordAuthentication", s.PasswordAuthentication})
	}
	if s.PubkeyAuthentication != "" {
		desired = append(desired, kv{"PubkeyAuthentication", s.PubkeyAuthentication})
	}
	if s.MaxAuthTries > 0 {
		desired = append(desired, kv{"MaxAuthTries", strconv.Itoa(s.MaxAuthTries)})
	}
	if s.X11Forwarding != "" {
		desired = append(desired, kv{"X11Forwarding", s.X11Forwarding})
	}
	if s.LoginGraceTime > 0 {
		desired = append(desired, kv{"LoginGraceTime", strconv.Itoa(s.LoginGraceTime)})
	}
	if s.ClientAliveInterval > 0 {
		desired = append(desired, kv{"ClientAliveInterval", strconv.Itoa(s.ClientAliveInterval)})
	}
	if s.ClientAliveCountMax > 0 {
		desired = append(desired, kv{"ClientAliveCountMax", strconv.Itoa(s.ClientAliveCountMax)})
	}

	wantMap := make(map[string]kv, len(desired))
	for _, item := range desired {
		wantMap[strings.ToLower(item.name)] = item
	}
	replaced := make(map[string]bool, len(desired))

	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	out := make([]string, 0, len(lines)+len(desired)+2)
	for _, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			out = append(out, raw)
			continue
		}
		fields := strings.Fields(trim)
		if len(fields) >= 2 {
			k := strings.ToLower(fields[0])
			if d, ok := wantMap[k]; ok && !replaced[k] {
				out = append(out, d.name+" "+d.val)
				replaced[k] = true
				continue
			}
		}
		out = append(out, raw)
	}

	var missing []kv
	for _, d := range desired {
		if !replaced[strings.ToLower(d.name)] {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) != "" {
			out = append(out, "")
		}
		out = append(out, "# Managed by Keel")
		for _, d := range missing {
			out = append(out, d.name+" "+d.val)
		}
	}
	return strings.Join(out, "\n") + "\n", nil
}

func (m *Manager) LoadSSHConfig() (SSHSettings, string, error) {
	raw, err := os.ReadFile(m.sshConfigPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SSHSettings{}, "", nil
		}
		return SSHSettings{}, "", err
	}
	text := string(raw)
	return ParseSSHConfig(text), text, nil
}

// SaveSSHConfig validates with `sshd -t -f <tmp>` when installed, creates a backup before
// writing, and returns honest DryRun: true when dryRun is set or unprivileged.
func (m *Manager) SaveSSHConfig(ctx context.Context, s SSHSettings, dryRun bool) (WriteResult, error) {
	_, before, err := m.LoadSSHConfig()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return WriteResult{}, err
	}
	after, err := PatchSSHConfig(before, s)
	if err != nil {
		return WriteResult{}, err
	}
	res := WriteResult{
		Path:   m.sshConfigPath,
		Before: before,
		After:  after,
		Diff:   diff.Unified(m.sshConfigPath, before, after, 3),
		DryRun: dryRun,
	}

	if _, err := m.lookPath("sshd"); err == nil {
		tmp, tErr := os.CreateTemp("", "keel-sshd-test-*")
		if tErr == nil {
			_, _ = tmp.WriteString(after)
			_ = tmp.Close()
			out, vErr := m.runCLI(ctx, "sshd", "-t", "-f", tmp.Name())
			_ = os.Remove(tmp.Name())
			if vErr != nil {
				if (dryRun || os.Geteuid() != 0) && isHostKeyPermOnlyError(out) {
					res.Message = "warning: sshd -t skipped (root-only host keys unreadable as non-root); passed static validation"
				} else {
					res.Message = fmt.Sprintf("sshd syntax check failed: %s", cleanErr(vErr, out))
					return res, errors.New(res.Message)
				}
			} else {
				res.Validated = true
			}
		}
	} else {
		res.Message = "dryrun: sshd binary not installed; passed static validation"
	}

	if dryRun || (strings.HasPrefix(m.sshConfigPath, "/etc/") && os.Geteuid() != 0) {
		res.DryRun = true
		if res.Message == "" {
			res.Message = "dryrun: preview generated without modifying sshd_config"
		}
		return res, nil
	}

	if before != "" {
		bakPath := m.sshConfigPath + ".keel.bak"
		if err := writeAtomic(bakPath, []byte(before), 0o600); err == nil {
			res.BackupPath = bakPath
		}
	}
	if err := writeAtomic(m.sshConfigPath, []byte(after), 0o600); err != nil {
		return res, err
	}
	res.Applied = true
	res.DryRun = false
	if res.Message == "" {
		res.Message = "sshd_config saved"
	}
	return res, nil
}

// isHostKeyPermOnlyError reports whether every non-empty line in sshd -t output
// is strictly a host-key permission/availability error (never swallowing real syntax errors).
func isHostKeyPermOnlyError(out []byte) bool {
	text := strings.TrimSpace(string(out))
	if text == "" {
		return false
	}
	hasHostKeyErr := false
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		isHostKeyLine := strings.Contains(lower, "could not load host key") ||
			strings.Contains(lower, "unable to load host key") ||
			strings.Contains(lower, "no hostkeys available") ||
			(strings.Contains(lower, "ssh_host_") && strings.Contains(lower, "permission denied")) ||
			strings.Contains(lower, "privilege separation directory")
		if !isHostKeyLine {
			return false
		}
		if strings.Contains(lower, "host key") || strings.Contains(lower, "hostkeys") || strings.Contains(lower, "ssh_host_") {
			hasHostKeyErr = true
		}
	}
	return hasHostKeyErr
}

// ---- Authorized Keys ----

func ParseSSHKey(raw string) (SSHKey, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return SSHKey{}, fmt.Errorf("%w: key must be a single line", ErrInvalidSSHKey)
	}
	trimmed := strings.TrimSpace(raw)
	fields := strings.Fields(trimmed)
	if len(fields) < 2 {
		return SSHKey{}, fmt.Errorf("%w: missing key type or data", ErrInvalidSSHKey)
	}
	keyType := fields[0]
	switch keyType {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
	default:
		return SSHKey{}, fmt.Errorf("%w: unsupported key type %q", ErrInvalidSSHKey, keyType)
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(decoded) < 16 {
		return SSHKey{}, fmt.Errorf("%w: malformed base64 key payload", ErrInvalidSSHKey)
	}
	sum := sha256.Sum256(decoded)
	comment := ""
	if len(fields) > 2 {
		comment = strings.Join(fields[2:], " ")
	}
	return SSHKey{
		ID:          hex.EncodeToString(sum[:6]),
		Type:        keyType,
		Key:         fields[1],
		Comment:     comment,
		Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
	}, nil
}

func ListAuthorizedKeys(path string) ([]SSHKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []SSHKey{}, nil
		}
		return nil, err
	}
	var out []SSHKey
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if k, err := ParseSSHKey(trim); err == nil {
			out = append(out, k)
		}
	}
	return out, nil
}

func AddAuthorizedKey(path, raw string) (SSHKey, error) {
	k, err := ParseSSHKey(raw)
	if err != nil {
		return SSHKey{}, err
	}
	existing, err := ListAuthorizedKeys(path)
	if err != nil {
		return SSHKey{}, err
	}
	for _, e := range existing {
		if e.ID == k.ID {
			return SSHKey{}, ErrDuplicateSSHKey
		}
	}
	var existingRaw string
	if b, rErr := os.ReadFile(path); rErr == nil {
		existingRaw = string(b)
	}
	line := k.Type + " " + k.Key
	if k.Comment != "" {
		line += " " + k.Comment
	}
	var sb strings.Builder
	sb.WriteString(strings.TrimRight(existingRaw, "\n"))
	if sb.Len() > 0 {
		sb.WriteByte('\n')
	}
	sb.WriteString(line)
	sb.WriteByte('\n')
	if err := writeAtomic(path, []byte(sb.String()), 0o600); err != nil {
		return SSHKey{}, err
	}
	return k, nil
}

func RemoveAuthorizedKey(path, id string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return err
	}
	var kept []string
	found := false
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if k, kErr := ParseSSHKey(trim); kErr == nil && k.ID == id {
			found = true
			continue
		}
		kept = append(kept, line)
	}
	if !found {
		return ErrNotFound
	}
	out := ""
	if len(kept) > 0 {
		out = strings.Join(kept, "\n") + "\n"
	}
	return writeAtomic(path, []byte(out), 0o600)
}

// ---- Fail2ban & Active Sessions ----

// InvalidateFail2banCache clears the cached Fail2banStatus report.
func (m *Manager) InvalidateFail2banCache() {
	m.f2bMu.Lock()
	m.f2bCached = Fail2banReport{}
	m.f2bCachedAt = time.Time{}
	m.f2bMu.Unlock()
}

func cloneFail2banReport(r Fail2banReport) Fail2banReport {
	if len(r.Jails) > 0 {
		jails := make([]Fail2banJail, len(r.Jails))
		for i, j := range r.Jails {
			if len(j.BannedIPs) > 0 {
				ips := make([]string, len(j.BannedIPs))
				copy(ips, j.BannedIPs)
				j.BannedIPs = ips
			}
			jails[i] = j
		}
		r.Jails = jails
	}
	return r
}

func (m *Manager) Fail2banStatus(ctx context.Context) (Fail2banReport, error) {
	m.f2bMu.Lock()
	if !m.f2bCachedAt.IsZero() && time.Since(m.f2bCachedAt) < fail2banCacheTTL {
		rep := cloneFail2banReport(m.f2bCached)
		m.f2bMu.Unlock()
		return rep, nil
	}
	m.f2bMu.Unlock()

	m.f2bProbeMu.Lock()
	defer m.f2bProbeMu.Unlock()

	m.f2bMu.Lock()
	if !m.f2bCachedAt.IsZero() && time.Since(m.f2bCachedAt) < fail2banCacheTTL {
		rep := cloneFail2banReport(m.f2bCached)
		m.f2bMu.Unlock()
		return rep, nil
	}
	m.f2bMu.Unlock()

	rep := m.fetchFail2banStatus(ctx)
	m.f2bMu.Lock()
	m.f2bCached = cloneFail2banReport(rep)
	m.f2bCachedAt = time.Now()
	m.f2bMu.Unlock()
	return rep, nil
}

func (m *Manager) fetchFail2banStatus(ctx context.Context) Fail2banReport {
	if _, err := m.lookPath("fail2ban-client"); err != nil {
		return Fail2banReport{
			Available: false,
			DryRun:    true,
			Active:    false,
			Jails:     []Fail2banJail{},
			Message:   "dryrun: fail2ban-client binary not installed on host",
		}
	}
	out, err := m.runCLI(ctx, "fail2ban-client", "status")
	if err != nil {
		return Fail2banReport{
			Available: true,
			Active:    false,
			Jails:     []Fail2banJail{},
			Message:   cleanErr(err, out),
		}
	}
	jailNames := parseFail2banJailList(string(out))
	jails := make([]Fail2banJail, 0, len(jailNames))
	for _, jn := range jailNames {
		if !jailRe.MatchString(jn) {
			continue
		}
		jOut, jErr := m.runCLI(ctx, "fail2ban-client", "status", jn)
		if jErr != nil {
			continue
		}
		jails = append(jails, parseFail2banJailStatus(jn, string(jOut)))
	}
	return Fail2banReport{Available: true, Active: true, Jails: jails}
}

func (m *Manager) Fail2banUnban(ctx context.Context, jail, ip string) error {
	if !jailRe.MatchString(jail) {
		return fmt.Errorf("%w: %q", ErrInvalidJail, jail)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("%w: %q", ErrInvalidIP, ip)
	}
	if _, err := m.lookPath("fail2ban-client"); err != nil {
		return ErrToolUnavailable
	}
	out, err := m.runCLI(ctx, "fail2ban-client", "set", jail, "unbanip", addr.String())
	if err != nil {
		return errors.New(cleanErr(err, out))
	}
	m.InvalidateFail2banCache()
	return nil
}

func (m *Manager) Fail2banBan(ctx context.Context, jail, ip string) error {
	if !jailRe.MatchString(jail) {
		return fmt.Errorf("%w: %q", ErrInvalidJail, jail)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return fmt.Errorf("%w: %q", ErrInvalidIP, ip)
	}
	if _, err := m.lookPath("fail2ban-client"); err != nil {
		return ErrToolUnavailable
	}
	out, err := m.runCLI(ctx, "fail2ban-client", "set", jail, "banip", addr.String())
	if err != nil {
		return errors.New(cleanErr(err, out))
	}
	m.InvalidateFail2banCache()
	return nil
}

func (m *Manager) ListActiveSessions(ctx context.Context) ([]ActiveSession, error) {
	if _, err := m.lookPath("who"); err != nil {
		return []ActiveSession{}, nil
	}
	out, err := m.runCLI(ctx, "who")
	if err != nil {
		return []ActiveSession{}, nil
	}
	sessions := make([]ActiveSession, 0)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		s := ActiveSession{User: f[0], Terminal: f[1]}
		if len(f) >= 5 {
			s.LoginAt = strings.Join(f[2:5], " ")
		} else if len(f) >= 3 {
			s.LoginAt = strings.Join(f[2:], " ")
		}
		if idx := strings.IndexByte(line, '('); idx >= 0 {
			if end := strings.IndexByte(line[idx+1:], ')'); end >= 0 {
				s.Host = line[idx+1 : idx+1+end]
			}
		}
		sessions = append(sessions, s)
	}
	return sessions, nil
}

// ---- System Toolbox (/etc/hosts, DNS, Timezone, Kernel) ----

func ValidateHostEntry(e HostEntry) error {
	if _, err := netip.ParseAddr(strings.TrimSpace(e.IP)); err != nil {
		return fmt.Errorf("%w: invalid IP %q", ErrInvalidHost, e.IP)
	}
	if len(e.Hostnames) == 0 {
		return fmt.Errorf("%w: at least one hostname required", ErrInvalidHost)
	}
	for _, h := range e.Hostnames {
		h = strings.TrimSpace(h)
		if h == "" || !hostnameRe.MatchString(h) {
			return fmt.Errorf("%w: invalid hostname %q", ErrInvalidHost, h)
		}
	}
	if strings.ContainsAny(e.Comment, "\r\n") {
		return fmt.Errorf("%w: comment cannot contain newlines", ErrInvalidHost)
	}
	return nil
}

func ParseHosts(content string) []HostEntry {
	var out []HostEntry
	for _, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		enabled := true
		if strings.HasPrefix(line, "#") {
			candidate := strings.TrimSpace(strings.TrimPrefix(line, "#"))
			fields := strings.Fields(candidate)
			if len(fields) < 2 {
				continue
			}
			if _, err := netip.ParseAddr(fields[0]); err != nil {
				continue
			}
			enabled = false
			line = candidate
		}
		comment := ""
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			comment = strings.TrimSpace(line[idx+1:])
			line = strings.TrimSpace(line[:idx])
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if _, err := netip.ParseAddr(f[0]); err != nil {
			continue
		}
		out = append(out, HostEntry{
			IP:        f[0],
			Hostnames: f[1:],
			Comment:   comment,
			Enabled:   enabled,
		})
	}
	return out
}

func RenderHosts(entries []HostEntry) string {
	var sb strings.Builder
	sb.WriteString("# Managed by Keel Control Plane\n")
	for _, e := range entries {
		if !e.Enabled {
			sb.WriteString("# ")
		}
		sb.WriteString(strings.TrimSpace(e.IP))
		sb.WriteByte('\t')
		sb.WriteString(strings.Join(e.Hostnames, " "))
		if c := strings.TrimSpace(e.Comment); c != "" {
			sb.WriteString(" # ")
			sb.WriteString(c)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func (m *Manager) LoadHosts() ([]HostEntry, string, error) {
	raw, err := os.ReadFile(m.hostsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []HostEntry{}, "", nil
		}
		return nil, "", err
	}
	text := string(raw)
	return ParseHosts(text), text, nil
}

func (m *Manager) SaveHosts(entries []HostEntry, dryRun bool) (WriteResult, error) {
	for _, e := range entries {
		if err := ValidateHostEntry(e); err != nil {
			return WriteResult{}, err
		}
	}
	_, before, err := m.LoadHosts()
	if err != nil {
		return WriteResult{}, err
	}
	after := RenderHosts(entries)
	res := WriteResult{
		Path:      m.hostsPath,
		Before:    before,
		After:     after,
		Diff:      diff.Unified(m.hostsPath, before, after, 3),
		Validated: true,
		DryRun:    dryRun,
	}
	if dryRun || (strings.HasPrefix(m.hostsPath, "/etc/") && os.Geteuid() != 0) {
		res.DryRun = true
		res.Message = "dryrun: preview generated without modifying hosts file"
		return res, nil
	}
	if before != "" {
		bakPath := m.hostsPath + ".keel.bak"
		if err := writeAtomic(bakPath, []byte(before), 0o644); err == nil {
			res.BackupPath = bakPath
		}
	}
	if err := writeAtomic(m.hostsPath, []byte(after), 0o644); err != nil {
		if errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.EXDEV) {
			if ipErr := writeInPlace(m.hostsPath, []byte(after), 0o644); ipErr != nil {
				return res, fmt.Errorf("hosts atomic rename blocked (%v) and in-place fallback failed: %w", err, ipErr)
			}
			res.Applied = true
			res.DryRun = false
			res.Message = "hosts file updated (in-place write for bind-mounted target)"
			return res, nil
		}
		return res, err
	}
	res.Applied = true
	res.DryRun = false
	res.Message = "hosts file updated"
	return res, nil
}

func (m *Manager) ToolboxInfo(ctx context.Context) ToolboxSnapshot {
	snap := ToolboxSnapshot{
		DNSServers: []string{},
	}
	if h, err := os.Hostname(); err == nil {
		snap.Hostname = h
	}
	snap.Timezone = detectTimezone("/etc/timezone", "/etc/localtime")
	if raw, err := os.ReadFile(m.resolvPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(strings.TrimSpace(line))
			if len(f) >= 2 && f[0] == "nameserver" {
				if _, pErr := netip.ParseAddr(f[1]); pErr == nil {
					snap.DNSServers = append(snap.DNSServers, f[1])
				}
			}
		}
	}
	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			snap.KernelVersion = strings.TrimSpace(string(raw))
		}
		if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				f := strings.Fields(line)
				if len(f) >= 2 && f[0] == "SwapTotal:" {
					kb, _ := strconv.ParseUint(f[1], 10, 64)
					snap.SwapTotalBytes = kb * 1024
					break
				}
			}
		}
	} else if out, err := m.runCLI(ctx, "uname", "-r"); err == nil {
		snap.KernelVersion = strings.TrimSpace(string(out))
	}
	return snap
}

func detectTimezone(etcTimezonePath, localtimePath string) string {
	if raw, err := os.ReadFile(etcTimezonePath); err == nil {
		if tz := strings.TrimSpace(string(raw)); tz != "" {
			return tz
		}
	}
	if target, err := os.Readlink(localtimePath); err == nil {
		if tz := extractZoneinfoName(target); tz != "" {
			return tz
		}
	}
	if resolved, err := filepath.EvalSymlinks(localtimePath); err == nil {
		if tz := extractZoneinfoName(resolved); tz != "" {
			return tz
		}
	}
	zone, _ := time.Now().Zone()
	return zone
}

func extractZoneinfoName(linkTarget string) string {
	slash := filepath.ToSlash(strings.TrimSpace(linkTarget))
	const marker = "zoneinfo/"
	idx := strings.LastIndex(slash, marker)
	if idx < 0 {
		return ""
	}
	tz := strings.TrimLeft(slash[idx+len(marker):], "/")
	tz = strings.TrimPrefix(tz, "posix/")
	tz = strings.TrimPrefix(tz, "right/")
	tz = strings.Trim(tz, "/")
	if tz == "" || strings.Contains(tz, "..") {
		return ""
	}
	return tz
}

// ---- Helpers ----

func parseFail2banJailList(out string) []string {
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Jail list:") {
			_, rest, _ := strings.Cut(line, ":")
			var jails []string
			for _, p := range strings.Split(rest, ",") {
				p = strings.TrimSpace(p)
				if p != "" {
					jails = append(jails, p)
				}
			}
			return jails
		}
	}
	return nil
}

func parseFail2banJailStatus(name, out string) Fail2banJail {
	j := Fail2banJail{Name: name, BannedIPs: []string{}}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		_, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch {
		case strings.Contains(line, "Currently failed"):
			j.CurrentlyFailed, _ = strconv.Atoi(val)
		case strings.Contains(line, "Total failed"):
			j.TotalFailed, _ = strconv.Atoi(val)
		case strings.Contains(line, "Currently banned"):
			j.CurrentlyBanned, _ = strconv.Atoi(val)
		case strings.Contains(line, "Total banned"):
			j.TotalBanned, _ = strconv.Atoi(val)
		case strings.Contains(line, "Banned IP list"):
			if val != "" {
				j.BannedIPs = strings.Fields(val)
			}
		}
	}
	return j
}

func (m *Manager) runCLI(ctx context.Context, name string, args ...string) ([]byte, error) {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return m.runner(rctx, name, args...)
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	remain := l.max - l.buf.Len()
	if remain <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		l.buf.Write(p[:remain])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Bytes()
}

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	lb := &limitedBuffer{max: maxRunnerOutputBytes}
	cmd.Stdout = lb
	cmd.Stderr = lb
	err := cmd.Run()
	return lb.Bytes(), err
}

func writeAtomic(dest string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".keel-syssec-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := renameFile(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeInPlace(dest string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func cleanErr(err error, out []byte) string {
	s := strings.TrimSpace(string(out))
	if s != "" {
		return s
	}
	if err != nil {
		return err.Error()
	}
	return ""
}
