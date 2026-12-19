package model

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

const (
	ScopeReadOnly      = "read_only"
	ScopeReadSensitive = "read_sensitive"
	ScopeProposeOnly   = "propose_only"
	ScopeOperator      = "operator"
)

var validNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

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

type Site struct {
	Name        string            `json:"name"`
	Domains     []string          `json:"domains"`
	Upstream    string            `json:"upstream,omitempty"`
	StaticRoot  string            `json:"static_root,omitempty"`
	AutoHTTPS   bool              `json:"auto_https"`
	ForceHTTPS  bool              `json:"force_https"`
	WebSocket   bool              `json:"websocket"`
	Headers     map[string]string `json:"headers,omitempty"`
	MaxBodyMB   int               `json:"max_body_mb,omitempty"`
	Enabled     bool              `json:"enabled"`
	ProxyEngine string            `json:"proxy_engine,omitempty"`
	Notes       string            `json:"notes,omitempty"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

type Stack struct {
	Name        string            `json:"name"`
	ComposeYAML string            `json:"compose_yaml"`
	Env         map[string]string `json:"env,omitempty"`
	Description string            `json:"description,omitempty"`
	Enabled     bool              `json:"enabled"`
	AutoRestart bool              `json:"auto_restart"`
	Status      string            `json:"status"`
	Drifted     bool              `json:"drifted"`
	UpdatedAt   time.Time         `json:"updated_at"`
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
	UpdatedAt     time.Time         `json:"updated_at"`
}

type FirewallRule struct {
	ID        string `json:"id"`
	Action    string `json:"action"`    // "allow" | "deny"
	Direction string `json:"direction"` // "in" | "out"
	Protocol  string `json:"protocol"`  // "tcp" | "udp" | "any"
	Port      string `json:"port,omitempty"`
	Source    string `json:"source,omitempty"`
	Comment   string `json:"comment,omitempty"`
	Enabled   bool   `json:"enabled"`
}

type FirewallState struct {
	Enabled         bool           `json:"enabled"`
	Revision        int64          `json:"revision"`
	DockerGuard     bool           `json:"docker_guard"`
	ProtectedPorts  []string       `json:"protected_ports,omitempty"`
	DefaultInbound  string         `json:"default_inbound"`
	DefaultOutbound string         `json:"default_outbound"`
	Rules           []FirewallRule `json:"rules"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type DeadmanStatus struct {
	Active           bool       `json:"active"`
	RevisionID       string     `json:"revision_id,omitempty"`
	ArmedAt          *time.Time `json:"armed_at,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RemainingSeconds int        `json:"remaining_seconds"`
	Summary          string     `json:"summary,omitempty"`
}

type ScheduleTask struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CronExpr   string     `json:"cron_expr"`
	Command    string     `json:"command"`
	Enabled    bool       `json:"enabled"`
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	LastStatus string     `json:"last_status,omitempty"`
	UpdatedAt  time.Time  `json:"updated_at"`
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

type Plan struct {
	ID                 string     `json:"id"`
	Title              string     `json:"title"`
	Rationale          string     `json:"rationale,omitempty"`
	Source             string     `json:"source"` // "manual" | "mcp" | "api"
	Author             string     `json:"author"`
	ResourceType       string     `json:"resource_type"` // "site" | "stack" | "service" | "firewall" | "rollback" | "file"
	ResourceName       string     `json:"resource_name"`
	Action             string     `json:"action"` // "create" | "update" | "delete" | "rollback"
	Risk               string     `json:"risk"`   // "low" | "medium" | "high"
	Status             string     `json:"status"` // "pending" | "approved" | "applied" | "rejected" | "failed"
	TargetPath         string     `json:"target_path"`
	ProposedContent    string     `json:"proposed_content,omitempty"`
	Payload            RawJSON    `json:"payload,omitempty"`
	Diff               string     `json:"diff"`
	EquivalentCommands []string   `json:"equivalent_commands,omitempty"`
	ValidationOK       bool       `json:"validation_ok"`
	ValidationMessages []string   `json:"validation_messages,omitempty"`
	RollbackRevisionID string     `json:"rollback_revision_id,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	DecidedAt          *time.Time `json:"decided_at,omitempty"`
	DecidedBy          string     `json:"decided_by,omitempty"`
	ApplyError         string     `json:"apply_error,omitempty"`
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
	ID          string `json:"id"`
	Severity    string `json:"severity"` // "critical" | "warning" | "info"
	Category    string `json:"category"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	ActionLabel string `json:"action_label,omitempty"`
	ActionRoute string `json:"action_route,omitempty"`
}

type NetInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Up        bool     `json:"up"`
	RxBytes   uint64   `json:"rx_bytes"`
	TxBytes   uint64   `json:"tx_bytes"`
}

type ListeningPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
}

type HostMetrics struct {
	Hostname       string          `json:"hostname"`
	OS             string          `json:"os"`
	Arch           string          `json:"arch"`
	Kernel         string          `json:"kernel"`
	UptimeSeconds  int64           `json:"uptime_seconds"`
	CPUCores       int             `json:"cpu_cores"`
	CPUPercent     float64         `json:"cpu_percent"`
	Load1          float64         `json:"load1"`
	Load5          float64         `json:"load5"`
	Load15         float64         `json:"load15"`
	MemTotalBytes  uint64          `json:"mem_total_bytes"`
	MemUsedBytes   uint64          `json:"mem_used_bytes"`
	MemPercent     float64         `json:"mem_percent"`
	DiskTotalBytes uint64          `json:"disk_total_bytes"`
	DiskUsedBytes  uint64          `json:"disk_used_bytes"`
	DiskPercent    float64         `json:"disk_percent"`
	Interfaces     []NetInterface  `json:"interfaces"`
	Ports          []ListeningPort `json:"ports"`
	CollectedAt    time.Time       `json:"collected_at"`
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
	ProxyEngine    string `json:"proxy_engine"`
	BindAddr       string `json:"bind_addr"`
	AllowShell     bool   `json:"allow_shell"`
	DeadmanSeconds int    `json:"deadman_seconds"`
	GitSync        bool   `json:"git_sync"`
	Language       string `json:"language"`
	SiteBaseDir    string `json:"site_base_dir"`
	InstanceName   string `json:"instance_name"`
	WebhookURL     string `json:"webhook_url,omitempty"`
	WebhookSecret  string `json:"webhook_secret,omitempty"`
}

type SessionSummary struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Current   bool      `json:"current"`
}

type HistoryPoint struct {
	Timestamp   time.Time `json:"timestamp"`
	CPUPercent  float64   `json:"cpu_percent"`
	MemPercent  float64   `json:"mem_percent"`
	DiskPercent float64   `json:"disk_percent"`
	Load1       float64   `json:"load1"`
}

type SiteProbeResult struct {
	Site      string `json:"site"`
	Upstream  string `json:"upstream"`
	OK        bool   `json:"ok"`
	Status    int    `json:"status,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

type RestorePreview struct {
	ArchiveID   string   `json:"archive_id"`
	Filename    string   `json:"filename"`
	FileCount   int      `json:"file_count"`
	Files       []string `json:"files"`
	Encrypted   bool     `json:"encrypted"`
	SafetyNote  string   `json:"safety_note"`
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
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type UserSummary struct {
	Username    string    `json:"username"`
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
