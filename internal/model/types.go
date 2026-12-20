package model

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Authorization scopes for API tokens and session identities.
const (
	ScopeReadOnly      = "read_only"
	ScopeReadSensitive = "read_sensitive"
	ScopeProposeOnly   = "propose_only"
	ScopeOperator      = "operator"
)

// Human user RBAC roles.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

var (
	validNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	domainRe    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
)

// APIError is the structured error envelope returned by the Keel HTTP API.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e APIError) Error() string {
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// ValidateName enforces strict lowercase resource identifiers safe for filenames and CLI args.
func ValidateName(name string) error {
	if !validNameRe.MatchString(name) {
		return fmt.Errorf("invalid name %q: must match %s", name, validNameRe.String())
	}
	return nil
}

// ValidateScope validates a Keel authorization scope.
func ValidateScope(scope string) error {
	switch scope {
	case ScopeReadOnly, ScopeReadSensitive, ScopeProposeOnly, ScopeOperator:
		return nil
	default:
		return fmt.Errorf("invalid scope %q: must be one of %s, %s, %s, %s", scope, ScopeReadOnly, ScopeReadSensitive, ScopeProposeOnly, ScopeOperator)
	}
}

// ValidateRole validates a Keel human user role.
func ValidateRole(role string) error {
	switch role {
	case RoleAdmin, RoleOperator, RoleViewer:
		return nil
	default:
		return fmt.Errorf("invalid role %q: must be one of %s, %s, %s", role, RoleAdmin, RoleOperator, RoleViewer)
	}
}

// ValidateCIDR validates an IP address, CIDR prefix, or empty/"any".
func ValidateCIDR(spec string) error {
	s := strings.TrimSpace(spec)
	if s == "" || strings.EqualFold(s, "any") {
		return nil
	}
	if strings.Contains(s, "/") {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", spec, err)
		}
		return nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return fmt.Errorf("invalid IP address %q: %w", spec, err)
	}
	return nil
}

// ValidateDomain validates a hostname, localhost, or single-label wildcard (*.example.com).
func ValidateDomain(domain string) error {
	d := strings.TrimSpace(domain)
	if d == "" || len(d) > 253 {
		return fmt.Errorf("invalid domain %q", domain)
	}
	if strings.ContainsAny(d, "\r\n\t ;{}'\"`\\/?#") {
		return fmt.Errorf("domain %q contains forbidden characters", domain)
	}
	if strings.EqualFold(d, "localhost") {
		return nil
	}
	bare := strings.TrimPrefix(d, "*.")
	if bare == "" || strings.Contains(bare, "*") || !domainRe.MatchString(bare) {
		return fmt.Errorf("domain %q is not a valid hostname", domain)
	}
	return nil
}

type ProbeResult struct {
	Site      string `json:"site"`
	Upstream  string `json:"upstream"`
	OK        bool   `json:"ok"`
	Status    int    `json:"status,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// SiteProbeResult preserves backwards naming alongside ProbeResult.
type SiteProbeResult = ProbeResult

type SiteRedirect struct {
	From string `json:"from"`
	To   string `json:"to"`
	Code int    `json:"code,omitempty"` // 301 | 302 | 307 | 308 (default 301)
}

type Site struct {
	Name             string            `json:"name"`
	Domains          []string          `json:"domains"`
	Upstream         string            `json:"upstream,omitempty"`
	Upstreams        []string          `json:"upstreams,omitempty"`
	StaticRoot       string            `json:"static_root,omitempty"`
	Redirects        []SiteRedirect    `json:"redirects,omitempty"`
	IPAllow          []string          `json:"ip_allow,omitempty"`
	IPDeny           []string          `json:"ip_deny,omitempty"`
	BasicAuthEnabled bool              `json:"basic_auth_enabled,omitempty"`
	BasicAuthUser    string            `json:"basic_auth_user,omitempty"`
	BasicAuthHash    string            `json:"-"`
	Compress         bool              `json:"compress,omitempty"`
	RateLimitRPS     int               `json:"rate_limit_rps,omitempty"`
	AccessLogPath    string            `json:"access_log_path,omitempty"`
	CustomSnippet    string            `json:"custom_snippet,omitempty"`
	AutoHTTPS        bool              `json:"auto_https"`
	ForceHTTPS       bool              `json:"force_https"`
	TLSMode          string            `json:"tls_mode,omitempty"` // "auto" | "custom" | "off"
	TLSCertID        string            `json:"tls_cert_id,omitempty"`
	HealthPath       string            `json:"health_path,omitempty"`
	LastProbe        *ProbeResult      `json:"last_probe,omitempty"`
	WebSocket        bool              `json:"websocket"`
	Headers          map[string]string `json:"headers,omitempty"`
	MaxBodyMB        int               `json:"max_body_mb,omitempty"`
	Enabled          bool              `json:"enabled"`
	ProxyEngine      string            `json:"proxy_engine,omitempty"`
	Notes            string            `json:"notes,omitempty"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

type Stack struct {
	Name          string            `json:"name"`
	ComposeYAML   string            `json:"compose_yaml"`
	Env           map[string]string `json:"env,omitempty"`
	EnvMasked     bool              `json:"env_masked,omitempty"`
	Description   string            `json:"description,omitempty"`
	Enabled       bool              `json:"enabled"`
	AutoRestart   bool              `json:"auto_restart"`
	Status        string            `json:"status"`
	ComposeEngine string            `json:"compose_engine,omitempty"`
	Drifted       bool              `json:"drifted"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

type ServiceSpec struct {
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	ExecStart     string            `json:"exec_start"`
	WorkingDir    string            `json:"working_dir,omitempty"`
	User          string            `json:"user,omitempty"`
	Env           map[string]string `json:"env,omitempty"`
	RestartPolicy string            `json:"restart_policy,omitempty"`
	Enabled       bool              `json:"enabled"`
	Status        string            `json:"status,omitempty"`
	PID           int               `json:"pid,omitempty"`
	BootEnabled   bool              `json:"boot_enabled,omitempty"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

type FirewallRule struct {
	ID        string `json:"id"`
	Action    string `json:"action"`    // "allow" | "deny"
	Direction string `json:"direction"` // "in" | "out"
	Protocol  string `json:"protocol"`  // "tcp" | "udp" | "any"
	Port      string `json:"port,omitempty"`
	Source    string `json:"source,omitempty"`
	Interface string `json:"interface,omitempty"`
	Family    string `json:"family,omitempty"` // "inet" | "ipv4" | "ipv6"
	Comment   string `json:"comment,omitempty"`
	Enabled   bool   `json:"enabled"`
}

type FirewallState struct {
	Enabled         bool           `json:"enabled"`
	Revision        int            `json:"revision"`
	Driver          string         `json:"driver,omitempty"` // "nftables" | "ufw" | "iptables" | "dryrun"
	DockerGuard     bool           `json:"docker_guard"`
	ProtectedPorts  []int          `json:"protected_ports,omitempty"`
	DefaultInbound  string         `json:"default_inbound"`
	DefaultOutbound string         `json:"default_outbound"`
	Rules           []FirewallRule `json:"rules"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type DeadmanStatus struct {
	Active           bool       `json:"active"`
	Driver           string     `json:"driver,omitempty"`
	RevisionID       string     `json:"revision_id,omitempty"`
	ArmedAt          *time.Time `json:"armed_at,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RemainingSeconds int        `json:"remaining_seconds"`
	Summary          string     `json:"summary,omitempty"`
}

type ScheduleTask struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	TaskType       string            `json:"task_type,omitempty"` // "shell" | "backup_site" | "backup_db" | "url_curl" | "clean_logs" | "renew_ssl"
	TaskParams     map[string]string `json:"task_params,omitempty"`
	CronExpr       string            `json:"cron_expr"`
	Command        string            `json:"command"`
	Enabled        bool              `json:"enabled"`
	LastRunAt      *time.Time        `json:"last_run_at,omitempty"`
	NextRunAt      *time.Time        `json:"next_run_at,omitempty"`
	LastStatus     string            `json:"last_status,omitempty"`
	LastDurationMs int64             `json:"last_duration_ms,omitempty"`
	LastOutput     string            `json:"last_output,omitempty"`
	RunCount       int               `json:"run_count,omitempty"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

type ScheduleRun struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"task_id"`
	StartedAt  time.Time `json:"started_at"`
	DurationMs int64     `json:"duration_ms"`
	Status     string    `json:"status"` // "ok" | "error"
	ExitCode   int       `json:"exit_code"`
	Output     string    `json:"output,omitempty"`
	Actor      string    `json:"actor"`
	Source     string    `json:"source"`
}

type BackupPolicy struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Target         string    `json:"target"`
	ScheduleCron   string    `json:"schedule_cron"`
	IncludePaths   []string  `json:"include_paths"`
	RetentionCount int       `json:"retention_count"`
	Encrypt        bool      `json:"encrypt"`
	Enabled        bool      `json:"enabled"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type BackupArchive struct {
	ID        string    `json:"id"`
	PolicyID  string    `json:"policy_id,omitempty"`
	Filename  string    `json:"filename"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	Encrypted bool      `json:"encrypted"`
	CreatedAt time.Time `json:"created_at"`
	Verified  bool      `json:"verified"`
}

type PlanStep struct {
	ResourceType       string  `json:"resource_type"`
	ResourceName       string  `json:"resource_name"`
	Action             string  `json:"action"` // "create" | "update" | "delete" | "rollback"
	TargetPath         string  `json:"target_path"`
	ProposedContent    string  `json:"proposed_content,omitempty"`
	Payload            RawJSON `json:"payload,omitempty"`
	Diff               string  `json:"diff,omitempty"`
	ExpectedBeforeSHA  string  `json:"expected_before_sha256,omitempty"`
	PreviousRevisionID string  `json:"previous_revision_id,omitempty"`
	AppliedRevisionID  string  `json:"applied_revision_id,omitempty"`
}

type Plan struct {
	ID                   string     `json:"id"`
	Title                string     `json:"title"`
	Rationale            string     `json:"rationale,omitempty"`
	Source               string     `json:"source"` // "manual" | "mcp" | "api"
	Author               string     `json:"author"`
	ResourceType         string     `json:"resource_type"` // "site" | "stack" | "service" | "firewall" | "rollback" | "file" | "batch"
	ResourceName         string     `json:"resource_name"`
	Action               string     `json:"action"` // "create" | "update" | "delete" | "rollback"
	Risk                 string     `json:"risk"`   // "low" | "medium" | "high"
	RiskReasons          []string   `json:"risk_reasons,omitempty"`
	Status               string     `json:"status"` // "pending" | "approved" | "applied" | "rejected" | "failed" | "expired"
	TargetPath           string     `json:"target_path"`
	ProposedContent      string     `json:"proposed_content,omitempty"`
	Payload              RawJSON    `json:"payload,omitempty"`
	Steps                []PlanStep `json:"steps,omitempty"`
	Diff                 string     `json:"diff"`
	EquivalentCommands   []string   `json:"equivalent_commands,omitempty"`
	ValidationOK         bool       `json:"validation_ok"`
	ValidationMessages   []string   `json:"validation_messages,omitempty"`
	ExpectedBeforeSHA256 string     `json:"expected_before_sha256,omitempty"`
	ExpectedRevision     int        `json:"expected_revision,omitempty"`
	PreviousRevisionID   string     `json:"previous_revision_id,omitempty"`
	AppliedRevisionID    string     `json:"applied_revision_id,omitempty"`
	RollbackRevisionID   string     `json:"rollback_revision_id,omitempty"`
	ConfirmHighRisk      bool       `json:"confirm_high_risk,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	DecidedAt            *time.Time `json:"decided_at,omitempty"`
	DecidedBy            string     `json:"decided_by,omitempty"`
	ApplyError           string     `json:"apply_error,omitempty"`
}

// RawJSON preserves human-readable JSON in Config-as-Source files like plans/*.json.
type RawJSON = json.RawMessage

type Revision struct {
	ID         string    `json:"id"`
	Target     string    `json:"target"`
	Path       string    `json:"path"`
	SHA256     string    `json:"sha256"`
	PrevSHA256 string    `json:"prev_sha256,omitempty"`
	Summary    string    `json:"summary"`
	Author     string    `json:"author"`
	Source     string    `json:"source"`
	SizeBytes  int64     `json:"size_bytes"`
	CreatedAt  time.Time `json:"created_at"`
	Content    string    `json:"content,omitempty"`
}

type DriftItem struct {
	Target         string    `json:"target"`
	Path           string    `json:"path"`
	ExpectedSHA256 string    `json:"expected_sha256"`
	ActualSHA256   string    `json:"actual_sha256"`
	Diff           string    `json:"diff"`
	DetectedAt     time.Time `json:"detected_at"`
}

type AuditEvent struct {
	ID        string            `json:"id"`
	Timestamp time.Time         `json:"timestamp"`
	Actor     string            `json:"actor"`
	Source    string            `json:"source"`
	Action    string            `json:"action"`
	Target    string            `json:"target"`
	Status    string            `json:"status"` // "ok" | "denied" | "error"
	Summary   string            `json:"summary"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

type AttentionItem struct {
	ID          string            `json:"id"`
	Code        string            `json:"code"`
	Params      map[string]string `json:"params,omitempty"`
	Severity    string            `json:"severity"` // "critical" | "warning" | "info"
	Category    string            `json:"category"`
	Title       string            `json:"title"`
	Detail      string            `json:"detail"`
	ActionLabel string            `json:"action_label,omitempty"`
	ActionRoute string            `json:"action_route,omitempty"`
}

type NetInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Up        bool     `json:"up"`
	RxBytes   uint64   `json:"rx_bytes"`
	TxBytes   uint64   `json:"tx_bytes"`
	RxBPS     uint64   `json:"rx_bps"`
	TxBPS     uint64   `json:"tx_bps"`
}

type ListeningPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

type HostMetrics struct {
	Hostname          string          `json:"hostname"`
	OS                string          `json:"os"`
	Arch              string          `json:"arch"`
	Kernel            string          `json:"kernel"`
	UptimeSeconds     int64           `json:"uptime_seconds"`
	CPUCores          int             `json:"cpu_cores"`
	CPUPercent        float64         `json:"cpu_percent"`
	PerCoreCPU        []float64       `json:"per_core_cpu,omitempty"`
	CPUIsEstimate     bool            `json:"cpu_is_estimate,omitempty"`
	Load1             float64         `json:"load1"`
	Load5             float64         `json:"load5"`
	Load15            float64         `json:"load15"`
	MemTotalBytes     uint64          `json:"mem_total_bytes"`
	MemUsedBytes      uint64          `json:"mem_used_bytes"`
	MemAvailableBytes uint64          `json:"mem_available_bytes"`
	MemPercent        float64         `json:"mem_percent"`
	SwapTotalBytes    uint64          `json:"swap_total_bytes"`
	SwapUsedBytes     uint64          `json:"swap_used_bytes"`
	DiskTotalBytes    uint64          `json:"disk_total_bytes"`
	DiskUsedBytes     uint64          `json:"disk_used_bytes"`
	DiskPercent       float64         `json:"disk_percent"`
	DiskInodePercent  float64         `json:"disk_inode_percent"`
	DiskReadBPS       uint64          `json:"disk_read_bps"`
	DiskWriteBPS      uint64          `json:"disk_write_bps"`
	NetRxBPS          uint64          `json:"net_rx_bps"`
	NetTxBPS          uint64          `json:"net_tx_bps"`
	Interfaces        []NetInterface  `json:"interfaces"`
	Ports             []ListeningPort `json:"ports"`
	CollectedAt       time.Time       `json:"collected_at"`
}

type MetricPoint struct {
	Timestamp    time.Time `json:"timestamp"`
	CPUPercent   float64   `json:"cpu_percent"`
	MemPercent   float64   `json:"mem_percent"`
	DiskPercent  float64   `json:"disk_percent"`
	Load1        float64   `json:"load1"`
	NetRxBPS     uint64    `json:"net_rx_bps"`
	NetTxBPS     uint64    `json:"net_tx_bps"`
	DiskReadBPS  uint64    `json:"disk_read_bps"`
	DiskWriteBPS uint64    `json:"disk_write_bps"`
}

// HistoryPoint retains compatibility with v1.0.0 Overview history callers.
type HistoryPoint = MetricPoint

type ProcessInfo struct {
	PID        int     `json:"pid"`
	PPID       int     `json:"ppid"`
	User       string  `json:"user"`
	Name       string  `json:"name"`
	Command    string  `json:"command"`
	State      string  `json:"state"`
	CPUPercent float64 `json:"cpu_percent"`
	MemPercent float64 `json:"mem_percent"`
	RSSBytes   uint64  `json:"rss_bytes"`
	Threads    int     `json:"threads,omitempty"`
}

type PreviewResult struct {
	Valid              bool     `json:"valid"`
	Messages           []string `json:"messages,omitempty"`
	TargetPath         string   `json:"target_path"`
	Before             string   `json:"before"`
	After              string   `json:"after"`
	Diff               string   `json:"diff"`
	RenderedConfig     string   `json:"rendered_config,omitempty"`
	EquivalentCommands []string `json:"equivalent_commands,omitempty"`
	Risk               string   `json:"risk"`
}

type Settings struct {
	ProxyEngine         string   `json:"proxy_engine"`
	BindAddr            string   `json:"bind_addr"`
	AllowShell          bool     `json:"allow_shell"`
	DeadmanSeconds      int      `json:"deadman_seconds"`
	GitSync             bool     `json:"git_sync"`
	Language            string   `json:"language"`
	SiteBaseDir         string   `json:"site_base_dir"`
	InstanceName        string   `json:"instance_name"`
	WebhookURL          string   `json:"webhook_url,omitempty"`
	WebhookSecretSet    bool     `json:"webhook_secret_set,omitempty"`
	TrustedProxies      []string `json:"trusted_proxies,omitempty"`
	SessionTTLMinutes   int      `json:"session_ttl_minutes,omitempty"`
	SessionIdleMinutes  int      `json:"session_idle_minutes,omitempty"`
	FileRoots           []string `json:"file_roots,omitempty"`
	BackupPassphraseSet bool     `json:"backup_passphrase_set,omitempty"`
}

type SessionSummary struct {
	ID         string    `json:"id"`
	Username   string    `json:"username"`
	Role       string    `json:"role,omitempty"`
	IP         string    `json:"ip,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
	Current    bool      `json:"current"`
}

type RestorePreview struct {
	ArchiveID  string   `json:"archive_id"`
	Filename   string   `json:"filename"`
	FileCount  int      `json:"file_count"`
	Files      []string `json:"files"`
	Encrypted  bool     `json:"encrypted"`
	SafetyNote string   `json:"safety_note"`
}

type TopologyNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // "domain" | "proxy" | "upstream" | "stack" | "service" | "port"
	Label  string `json:"label"`
	Sub    string `json:"sub,omitempty"`
	Status string `json:"status"` // "ok" | "warn" | "danger" | "info"
	Route  string `json:"route,omitempty"`
}

type TopologyEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
	OK    bool   `json:"ok"`
}

type TopologyGraph struct {
	Nodes []TopologyNode `json:"nodes"`
	Edges []TopologyEdge `json:"edges"`
	Stats map[string]int `json:"stats"`
}

type APIToken struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type UserSummary struct {
	Username    string    `json:"username"`
	Role        string    `json:"role,omitempty"`
	TOTPEnabled bool      `json:"totp_enabled"`
	CreatedAt   time.Time `json:"created_at"`
}

type Overview struct {
	Host            HostMetrics     `json:"host"`
	History         []HistoryPoint  `json:"history,omitempty"`
	Attention       []AttentionItem `json:"attention"`
	Counts          map[string]int  `json:"counts"`
	ProxyEngine     string          `json:"proxy_engine"`
	DockerAvailable bool            `json:"docker_available"`
	GitEnabled      bool            `json:"git_enabled"`
	Deadman         DeadmanStatus   `json:"deadman"`
	BindWarning     string          `json:"bind_warning,omitempty"`
	RecentAudit     []AuditEvent    `json:"recent_audit"`
	Version         string          `json:"version"`
}

// ---- v1.0.1 Domain Models ----

type FileEntry struct {
	Path      string    `json:"path"`
	Name      string    `json:"name"`
	IsDir     bool      `json:"is_dir"`
	SizeBytes int64     `json:"size_bytes"`
	Mode      string    `json:"mode,omitempty"`
	ModTime   time.Time `json:"mod_time"`
	Protected bool      `json:"protected,omitempty"`
	Secret    bool      `json:"secret,omitempty"`
}

type FileStat struct {
	Path      string    `json:"path"`
	Name      string    `json:"name"`
	IsDir     bool      `json:"is_dir"`
	SizeBytes int64     `json:"size_bytes"`
	Mode      string    `json:"mode"`
	SHA256    string    `json:"sha256,omitempty"`
	Binary    bool      `json:"binary"`
	Editable  bool      `json:"editable"`
	Protected bool      `json:"protected"`
	Secret    bool      `json:"secret"`
	ModTime   time.Time `json:"mod_time"`
}

type FilePreview struct {
	Path     string `json:"path"`
	Content  string `json:"content"`
	SHA256   string `json:"sha256"`
	Language string `json:"language,omitempty"`
	Binary   bool   `json:"binary"`
	Size     int64  `json:"size_bytes"`
	Editable bool   `json:"editable"`
}

type FileSearchHit struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Snippet string `json:"snippet,omitempty"`
	IsDir   bool   `json:"is_dir,omitempty"`
}

type DockerContainer struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Image         string   `json:"image"`
	Project       string   `json:"project,omitempty"`
	Service       string   `json:"service,omitempty"`
	State         string   `json:"state"`
	Status        string   `json:"status"`
	Ports         []string `json:"ports,omitempty"`
	CPUPercent    float64  `json:"cpu_percent,omitempty"`
	MemUsedBytes  uint64   `json:"mem_used_bytes,omitempty"`
	MemLimitBytes uint64   `json:"mem_limit_bytes,omitempty"`
	CreatedAt     string   `json:"created_at,omitempty"`
}

type DockerImage struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Size       string `json:"size"`
	CreatedAt  string `json:"created_at,omitempty"`
}

type DockerVolume struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	Mountpoint string `json:"mountpoint,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

type DockerNetwork struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Driver string `json:"driver"`
	Scope  string `json:"scope"`
}

type DockerSystemDF struct {
	ImagesCount     int    `json:"images_count"`
	ImagesSize      string `json:"images_size"`
	ContainersCount int    `json:"containers_count"`
	ContainersSize  string `json:"containers_size"`
	VolumesCount    int    `json:"volumes_count"`
	VolumesSize     string `json:"volumes_size"`
	BuildCacheSize  string `json:"build_cache_size"`
}

type ComposeConvertResult struct {
	StackName   string            `json:"stack_name"`
	ComposeYAML string            `json:"compose_yaml"`
	Env         map[string]string `json:"env,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
}

type AppField struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Type     string   `json:"type"` // "text" | "password" | "port" | "domain" | "bool" | "select"
	Default  string   `json:"default,omitempty"`
	Required bool     `json:"required,omitempty"`
	Secret   bool     `json:"secret,omitempty"`
	Options  []string `json:"options,omitempty"`
	Help     string   `json:"help,omitempty"`
}

type AppTemplate struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Category    string     `json:"category"`
	Summary     string     `json:"summary"`
	Description string     `json:"description,omitempty"`
	Image       string     `json:"image"`
	Arch        []string   `json:"arch,omitempty"`
	Ports       []string   `json:"ports,omitempty"`
	Fields      []AppField `json:"fields,omitempty"`
	ProxyPort   int        `json:"proxy_port,omitempty"`
	Volumes     []string   `json:"volumes,omitempty"`
	DocsURL     string     `json:"docs_url,omitempty"`
}

type CertInfo struct {
	ID            string    `json:"id"`
	Host          string    `json:"host"`
	Issuer        string    `json:"issuer,omitempty"`
	Subject       string    `json:"subject,omitempty"`
	SANs          []string  `json:"sans,omitempty"`
	Source        string    `json:"source"` // "remote" | "custom" | "local" | "self_signed"
	NotBefore     time.Time `json:"not_before,omitempty"`
	NotAfter      time.Time `json:"not_after,omitempty"`
	DaysRemaining int       `json:"days_remaining"`
	SelfSigned    bool      `json:"self_signed,omitempty"`
	TLSVersion    string    `json:"tls_version,omitempty"`
	Status        string    `json:"status"` // "ok" | "expiring" | "expired" | "error"
	Error         string    `json:"error,omitempty"`
}

type AlertRule struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Type            string   `json:"type"` // "cpu_high" | "mem_high" | "disk_high" | "inode_high" | "service_down" | "cert_expiring" | "drift_detected" | "backup_failed"
	Threshold       float64  `json:"threshold"`
	ForSeconds      int      `json:"for_seconds"`
	CooldownMinutes int      `json:"cooldown_minutes"`
	QuietHours      string   `json:"quiet_hours,omitempty"`
	Severity        string   `json:"severity"` // "critical" | "warning" | "info"
	ChannelIDs      []string `json:"channel_ids,omitempty"`
	Enabled         bool     `json:"enabled"`
}

type AlertChannel struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // "webhook" | "slack" | "discord" | "telegram"
	URL       string `json:"url,omitempty"`
	ChatID    string `json:"chat_id,omitempty"`
	HasSecret bool   `json:"has_secret"`
	Enabled   bool   `json:"enabled"`
}

type AlertEvent struct {
	ID        string    `json:"id"`
	RuleID    string    `json:"rule_id"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	Status    string    `json:"status"` // "firing" | "resolved"
	CreatedAt time.Time `json:"created_at"`
}

type OSUpdateInfo struct {
	Manager       string    `json:"manager"` // "apt" | "dnf" | "apk" | "brew" | "none"
	PendingCount  int       `json:"pending_count"`
	SecurityCount int       `json:"security_count"`
	Packages      []string  `json:"packages,omitempty"`
	CheckedAt     time.Time `json:"checked_at"`
}

type Capabilities struct {
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	InitSystem     string `json:"init_system"`
	Docker         bool   `json:"docker"`
	ComposeEngine  string `json:"compose_engine"`
	ProxyEngine    string `json:"proxy_engine"`
	FirewallDriver string `json:"firewall_driver"`
	GitEnabled     bool   `json:"git_enabled"`
	PTYAvailable   bool   `json:"pty_available"`
	AllowShell     bool   `json:"allow_shell"`
}

type SearchHit struct {
	Kind     string `json:"kind"` // "site" | "stack" | "service" | "plan" | "file" | "app" | "audit"
	ID       string `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	Route    string `json:"route"`
}

type DashboardSnapshot struct {
	Overview     Overview      `json:"overview"`
	SitesCount   int           `json:"sites_count"`
	StacksCount  int           `json:"stacks_count"`
	PendingPlans int           `json:"pending_plans"`
	DriftCount   int           `json:"drift_count"`
	CertWarnings int           `json:"cert_warnings"`
	History      []MetricPoint `json:"history,omitempty"`
	Topology     any           `json:"topology,omitempty"`
	ActiveAlerts any           `json:"active_alerts,omitempty"`
	Capabilities Capabilities  `json:"capabilities"`
	CollectedAt  time.Time     `json:"collected_at"`
}
