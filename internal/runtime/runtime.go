package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bistutu/keel/internal/diff"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

// ErrDockerUnavailable is returned when Docker operations require a running daemon.
var ErrDockerUnavailable = errors.New("docker daemon is unavailable")

const (
	maxExecOutputBytes = 256 * 1024
	maxInspectBytes    = 128 * 1024
	systemdDir         = "/etc/systemd/system"
	containerCacheTTL  = 2 * time.Second
)

var (
	systemdRunDir = "/run/systemd/system"

	dockerIDRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	imageRefRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./:@-]{0,255}$`)
	psSafeFlag  = regexp.MustCompile(`^-[a-zA-Z]+$`)
	dateFmtFlag = regexp.MustCompile(`^\+[a-zA-Z0-9%:_./T-]{1,40}$`)
)

// IsSystemdLive reports whether systemd is both installed (`systemctl` on PATH)
// and actively running as PID 1 (`/run/systemd/system` directory present).
func IsSystemdLive() bool {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false
	}
	return isSystemdBooted()
}

func isSystemdBooted() bool {
	fi, err := os.Stat(systemdRunDir)
	return err == nil && fi.IsDir()
}

type ActionResult struct {
	OK      bool   `json:"ok"`
	Output  string `json:"output"`
	Command string `json:"command"`
	DryRun  bool   `json:"dry_run,omitempty"`
}

type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Source    string `json:"source"`
	Message   string `json:"message"`
}

type ConsoleResult struct {
	Command    string `json:"command"`
	Output     string `json:"output"`
	ExitCode   int    `json:"exit_code"`
	Mode       string `json:"mode"` // "allowlist" | "shell"
	DurationMs int64  `json:"duration_ms"`
	Truncated  bool   `json:"truncated,omitempty"`
}

type stackMeta struct {
	Description string    `json:"description,omitempty"`
	Enabled     bool      `json:"enabled"`
	AutoRestart bool      `json:"auto_restart"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// limitBuffer caps captured subprocess stdout/stderr to prevent OOM DoS.
type limitBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newLimitBuffer(maxBytes int) *limitBuffer {
	if maxBytes <= 0 {
		maxBytes = maxExecOutputBytes
	}
	return &limitBuffer{max: maxBytes}
}

func (l *limitBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:rem])
			l.truncated = true
		}
	} else {
		l.truncated = true
	}
	return len(p), nil
}

func (l *limitBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.truncated {
		return l.buf.String() + "\n... [output truncated]"
	}
	return l.buf.String()
}

func (l *limitBuffer) Truncated() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.truncated
}

const capabilityCacheTTL = 5 * time.Minute

type lookPathEntry struct {
	found     bool
	path      string
	checkedAt time.Time
}

type containerFlight struct {
	done chan struct{}
	list []model.DockerContainer
	err  error
}

// Manager handles Docker Compose stacks, Docker Explorer APIs, native systemd
// services, log tailing, and safe diagnostic command execution.
type Manager struct {
	store               *store.Store
	mu                  sync.Mutex
	dockerProbeMu       sync.Mutex
	cachedPath          string
	cachedDockerHost    string
	dockerChecked       time.Time
	dockerAvail         bool
	composeEngine       string
	lookPathCache       map[string]lookPathEntry
	dockerSockOverride  string
	dockerSockSet       bool
	dockerSock          *dockerSockClient
	resolvedSockValid   bool
	resolvedSockPath    string
	resolvedSockAt      time.Time
	resolvedSockEnvPath string
	resolvedSockEnvHost string
	resolvedSockEnvXDG  string
	resolvedSockEnvHome string

	ctrMu       sync.RWMutex
	ctrAll      []model.DockerContainer
	ctrAllAt    time.Time
	ctrAllValid bool
	ctrAllSock  string
	ctrAllPath  string
	ctrAllHost  string
	ctrFlightMu sync.Mutex
	ctrFlight   *containerFlight

	dockerGen atomic.Uint64
}

func New(st *store.Store) *Manager {
	return &Manager{
		store:         st,
		lookPathCache: make(map[string]lookPathEntry),
	}
}

// Close releases idle Unix-socket HTTP transport connections held by Manager.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.dockerSock != nil && m.dockerSock.client != nil {
		m.dockerSock.client.CloseIdleConnections()
	}
	m.dockerSock = nil
	m.mu.Unlock()
	return nil
}

// DockerGen returns a monotonically increasing counter bumped whenever
// container/stack/image/volume/network mutations or cache refreshes occur.
func (m *Manager) DockerGen() uint64 {
	return m.dockerGen.Load()
}

func (m *Manager) invalidateContainerCache() {
	m.ctrMu.Lock()
	m.ctrAllValid = false
	m.ctrAll = nil
	m.ctrAllAt = time.Time{}
	m.ctrMu.Unlock()
	m.dockerGen.Add(1)
}

// InvalidateCapabilityCache clears cached Docker, Compose, socket, and PATH binary lookups.
func (m *Manager) InvalidateCapabilityCache() {
	m.mu.Lock()
	m.cachedPath = ""
	m.cachedDockerHost = ""
	m.dockerChecked = time.Time{}
	m.dockerAvail = false
	m.composeEngine = ""
	m.resolvedSockValid = false
	m.resolvedSockPath = ""
	m.lookPathCache = make(map[string]lookPathEntry)
	m.mu.Unlock()
	m.invalidateContainerCache()
}

func (m *Manager) lookPathCached(name string) (string, bool) {
	curPath := os.Getenv("PATH")
	now := time.Now()
	m.mu.Lock()
	if m.cachedPath != curPath {
		m.cachedPath = curPath
		m.dockerChecked = time.Time{}
		m.dockerAvail = false
		m.composeEngine = ""
		m.resolvedSockValid = false
		m.resolvedSockPath = ""
		m.lookPathCache = make(map[string]lookPathEntry)
	}
	if ent, ok := m.lookPathCache[name]; ok && now.Sub(ent.checkedAt) < capabilityCacheTTL {
		m.mu.Unlock()
		return ent.path, ent.found
	}
	m.mu.Unlock()

	p, err := exec.LookPath(name)
	found := err == nil

	m.mu.Lock()
	if m.cachedPath == curPath {
		if m.lookPathCache == nil {
			m.lookPathCache = make(map[string]lookPathEntry)
		}
		m.lookPathCache[name] = lookPathEntry{found: found, path: p, checkedAt: time.Now()}
	}
	m.mu.Unlock()
	return p, found
}

func (m *Manager) hasBinary(name string) bool {
	_, found := m.lookPathCached(name)
	return found
}

// hasLiveSystemd returns true when systemctl is present AND either systemd is
// actively booted (/run/systemd/system) or an explicit non-standard test/shim
// systemctl binary is injected on PATH.
func (m *Manager) hasLiveSystemd() bool {
	p, found := m.lookPathCached("systemctl")
	if !found {
		return false
	}
	if !isStandardBinPath(p) {
		return true
	}
	return isSystemdBooted()
}

func (m *Manager) DockerAvailable() bool {
	curPath := os.Getenv("PATH")
	curHost := os.Getenv("DOCKER_HOST")
	m.mu.Lock()
	if m.cachedPath == curPath && m.cachedDockerHost == curHost && !m.dockerChecked.IsZero() && time.Since(m.dockerChecked) < capabilityCacheTTL {
		avail := m.dockerAvail
		m.mu.Unlock()
		return avail
	}
	m.mu.Unlock()

	m.dockerProbeMu.Lock()
	defer m.dockerProbeMu.Unlock()

	curPath = os.Getenv("PATH")
	curHost = os.Getenv("DOCKER_HOST")
	m.mu.Lock()
	if m.cachedPath == curPath && m.cachedDockerHost == curHost && !m.dockerChecked.IsZero() && time.Since(m.dockerChecked) < capabilityCacheTTL {
		avail := m.dockerAvail
		m.mu.Unlock()
		return avail
	}
	m.mu.Unlock()

	avail := false
	eng := ""
	dockerPath, lookErr := exec.LookPath("docker")
	dockerFound := lookErr == nil
	// Prefer direct /_ping over Unix socket (zero execve).
	if pingOK, handled := m.dockerSockPing(context.Background()); handled {
		avail = pingOK
		if avail {
			eng = detectComposeEngine()
		}
	} else if dockerFound {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").Run()
		cancel()
		if err == nil {
			avail = true
			eng = detectComposeEngine()
		}
	} else if _, podErr := exec.LookPath("podman"); podErr == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := exec.CommandContext(ctx, "podman", "info", "--format", "{{.Version.Version}}").Run()
		cancel()
		if err == nil {
			avail = true
			eng = detectComposeEngine()
		}
	}
	m.mu.Lock()
	if m.cachedPath != curPath {
		m.lookPathCache = make(map[string]lookPathEntry)
		m.cachedPath = curPath
	}
	m.cachedDockerHost = curHost
	m.dockerChecked = time.Now()
	m.dockerAvail = avail
	m.composeEngine = eng
	if m.lookPathCache == nil {
		m.lookPathCache = make(map[string]lookPathEntry)
	}
	m.lookPathCache["docker"] = lookPathEntry{found: dockerFound, path: dockerPath, checkedAt: m.dockerChecked}
	m.mu.Unlock()
	return avail
}

// ComposeEngine returns "docker compose", "docker-compose", "podman compose", "podman-compose", or "".
func (m *Manager) ComposeEngine() string {
	if !m.DockerAvailable() {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.composeEngine
}

func detectComposeEngine() string {
	if _, err := exec.LookPath("docker"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ok := exec.CommandContext(ctx, "docker", "compose", "version").Run() == nil
		cancel()
		if ok {
			return "docker compose"
		}
	}
	if _, err := exec.LookPath("docker-compose"); err == nil {
		return "docker-compose"
	}
	if _, err := exec.LookPath("podman"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ok := exec.CommandContext(ctx, "podman", "compose", "version").Run() == nil
		cancel()
		if ok {
			return "podman compose"
		}
	}
	if _, err := exec.LookPath("podman-compose"); err == nil {
		return "podman-compose"
	}
	return ""
}

func (m *Manager) composeCmd(ctx context.Context, args ...string) (string, []string, error) {
	eng := m.ComposeEngine()
	switch eng {
	case "docker-compose":
		return "docker-compose", args, nil
	case "docker compose":
		return "docker", append([]string{"compose"}, args...), nil
	case "podman compose":
		return "podman", append([]string{"compose"}, args...), nil
	case "podman-compose":
		return "podman-compose", args, nil
	default:
		return "", nil, ErrDockerUnavailable
	}
}

func runCmdBounded(ctx context.Context, timeout time.Duration, dir string, maxBytes int, name string, args ...string) (string, int, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	lb := newLimitBuffer(maxBytes)
	cmd.Stdout = lb
	cmd.Stderr = lb
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}
	return lb.String(), exitCode, lb.Truncated(), err
}

// ValidateComposeYAML checks basic structure without requiring an external YAML dependency.
func ValidateComposeYAML(yamlText string) []string {
	var msgs []string
	trimmed := strings.TrimSpace(yamlText)
	if trimmed == "" {
		return []string{"compose.yaml cannot be empty"}
	}
	hasServices := false
	lines := strings.Split(yamlText, "\n")
	for i, line := range lines {
		clean := strings.TrimRight(line, "\r")
		if strings.HasPrefix(clean, "\t") || (strings.Contains(clean, "\t") && strings.HasPrefix(strings.TrimLeft(clean, " "), "\t")) {
			msgs = append(msgs, fmt.Sprintf("line %d: tabs are not allowed for YAML indentation", i+1))
		}
		if strings.HasPrefix(clean, "services:") {
			hasServices = true
		}
	}
	if !hasServices {
		msgs = append(msgs, "compose.yaml must declare a top-level 'services:' section")
	}
	return msgs
}

// MaskEnv redacts secret values while preserving key names for AI/read-only views.
func MaskEnv(env map[string]string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for k := range env {
		out[k] = "********"
	}
	return out
}

// ---- Docker Compose Stacks ----

func (m *Manager) ListStacks() ([]model.Stack, error) {
	entries, err := m.store.ListFiles("stacks")
	if err != nil {
		return nil, err
	}
	stackNames := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir {
			stackNames = append(stackNames, e.Name)
		}
	}
	if len(stackNames) == 0 {
		return []model.Stack{}, nil
	}
	// Single batched drift check & single batched docker ps (no N+1!).
	driftMap := make(map[string]bool)
	if drifts, dErr := m.store.DetectDrift(); dErr == nil {
		for _, d := range drifts {
			driftMap[d.Path] = true
		}
	}
	statusMap := make(map[string]string)
	eng := ""
	if m.DockerAvailable() {
		eng = m.ComposeEngine()
		statusMap = m.queryAllStackStatuses()
	}

	out := make([]model.Stack, 0, len(stackNames))
	for _, name := range stackNames {
		st, gErr := m.readStackMasked(name, driftMap, statusMap, eng)
		if gErr != nil {
			continue
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// GetStack returns a stack with .env values strictly masked.
// Use GetStackEnvValues only behind ScopeReadSensitive + audit logging.
func (m *Manager) GetStack(name string) (model.Stack, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Stack{}, err
	}
	driftMap := make(map[string]bool)
	if drifts, dErr := m.store.DetectDrift(); dErr == nil {
		for _, d := range drifts {
			driftMap[d.Path] = true
		}
	}
	statusMap := make(map[string]string)
	eng := ""
	if m.DockerAvailable() {
		eng = m.ComposeEngine()
		statusMap = m.queryAllStackStatuses()
	}
	return m.readStackMasked(name, driftMap, statusMap, eng)
}

func (m *Manager) readStackMasked(name string, driftMap map[string]bool, statusMap map[string]string, eng string) (model.Stack, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Stack{}, err
	}
	composeYAML, err := m.store.ReadFile("stacks/" + name + "/compose.yaml")
	if err != nil {
		return model.Stack{}, err
	}
	st := model.Stack{
		Name:          name,
		ComposeYAML:   composeYAML,
		Enabled:       true,
		AutoRestart:   true,
		Status:        "declared",
		ComposeEngine: eng,
		Drifted:       driftMap["stacks/"+name+"/compose.yaml"],
	}
	if metaRaw, mErr := m.store.ReadFile("stacks/" + name + "/meta.json"); mErr == nil {
		var meta stackMeta
		if json.Unmarshal([]byte(metaRaw), &meta) == nil {
			st.Description = meta.Description
			st.Enabled = meta.Enabled
			st.AutoRestart = meta.AutoRestart
			st.UpdatedAt = meta.UpdatedAt
		}
	}
	if envRaw, eErr := m.store.ReadFile("stacks/" + name + "/.env"); eErr == nil {
		parsed := parseEnvFile(envRaw)
		if len(parsed) > 0 {
			st.Env = MaskEnv(parsed)
			st.EnvMasked = true
		}
	}
	if status, ok := statusMap["keel-"+name]; ok {
		st.Status = status
	}
	return st, nil
}

// GetStackEnvKeys returns ONLY variable names (secret isolation).
func (m *Manager) GetStackEnvKeys(name string) ([]string, error) {
	env, err := m.GetStackEnvValues(name)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

// GetStackEnvValues returns plaintext .env values for privileged read_sensitive callers.
// Callers MUST enforce ScopeReadSensitive and emit an audit log entry.
func (m *Manager) GetStackEnvValues(name string) (map[string]string, error) {
	if err := model.ValidateName(name); err != nil {
		return nil, err
	}
	raw, err := m.store.ReadFile("stacks/" + name + "/.env")
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	return parseEnvFile(raw), nil
}

func (m *Manager) PreviewStack(s model.Stack, action string) (model.PreviewResult, error) {
	target := "stacks/" + s.Name + "/compose.yaml"
	res := model.PreviewResult{
		TargetPath: target,
		Risk:       "medium",
	}
	if action == "delete" {
		res.Risk = "high"
		before, _ := m.store.ReadFile(target)
		res.Before = before
		res.Diff = diff.Unified(target, before, "", 3)
		res.Valid = model.ValidateName(s.Name) == nil
		res.Messages = append(res.Messages, "删除保留完整历史快照，可随时回滚")
		res.EquivalentCommands = m.stackEquivCommands(s.Name)
		return res, nil
	}
	var msgs []string
	if err := model.ValidateName(s.Name); err != nil {
		msgs = append(msgs, err.Error())
	}
	msgs = append(msgs, ValidateComposeYAML(s.ComposeYAML)...)
	res.Valid = len(msgs) == 0
	res.Messages = msgs
	before, _ := m.store.ReadFile(target)
	res.Before = before
	res.After = s.ComposeYAML
	res.Diff = diff.Unified(target, before, s.ComposeYAML, 3)
	res.RenderedConfig = s.ComposeYAML
	res.EquivalentCommands = m.stackEquivCommands(s.Name)
	return res, nil
}

func (m *Manager) SaveStack(s model.Stack, author, source string) (model.Stack, model.Revision, error) {
	preview, err := m.PreviewStack(s, "update")
	if err != nil {
		return s, model.Revision{}, err
	}
	if !preview.Valid {
		return s, model.Revision{}, errors.New(strings.Join(preview.Messages, "; "))
	}
	now := time.Now().UTC()
	s.UpdatedAt = now
	rev, err := m.store.AtomicWrite("stacks/"+s.Name+"/compose.yaml", s.ComposeYAML, store.WriteMeta{
		Target:  "stack:" + s.Name,
		Summary: "save compose stack " + s.Name,
		Author:  author,
		Source:  source,
	})
	if err != nil {
		return s, model.Revision{}, err
	}
	metaBytes, _ := json.MarshalIndent(stackMeta{
		Description: s.Description,
		Enabled:     s.Enabled,
		AutoRestart: s.AutoRestart,
		UpdatedAt:   now,
	}, "", "  ")
	_, _ = m.store.AtomicWrite("stacks/"+s.Name+"/meta.json", string(metaBytes)+"\n", store.WriteMeta{
		Target:  "stack:" + s.Name,
		Summary: "update metadata for stack " + s.Name,
		Author:  author,
		Source:  source,
	})
	if s.Env != nil {
		merged := make(map[string]string, len(s.Env))
		existingRaw, _ := m.store.ReadFile("stacks/" + s.Name + "/.env")
		existing := parseEnvFile(existingRaw)
		for k, v := range s.Env {
			if !isSafeEnvKey(k) {
				continue
			}
			if v == "********" {
				if prev, ok := existing[k]; ok {
					merged[k] = prev
				}
				continue
			}
			merged[k] = strings.ReplaceAll(strings.ReplaceAll(v, "\r", ""), "\n", "")
		}
		if err := m.store.WritePrivate("stacks/"+s.Name+"/.env", formatEnvFile(merged)); err != nil {
			return s, rev, err
		}
		if len(merged) > 0 {
			s.Env = MaskEnv(merged)
			s.EnvMasked = true
		} else {
			s.Env = nil
			s.EnvMasked = false
		}
	}
	s.Status = "declared"
	m.invalidateContainerCache()
	return s, rev, nil
}

func (m *Manager) DeleteStack(name, author, source string) (model.Revision, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Revision{}, err
	}
	rev, err := m.store.DeleteFile("stacks/"+name+"/compose.yaml", store.WriteMeta{
		Target:  "stack:" + name,
		Summary: "delete compose stack " + name,
		Author:  author,
		Source:  source,
	})
	if err != nil {
		return model.Revision{}, err
	}
	_, _ = m.store.DeleteFile("stacks/"+name+"/meta.json", store.WriteMeta{
		Target:  "stack:" + name,
		Summary: "remove metadata for stack " + name,
		Author:  author,
		Source:  source,
	})
	m.invalidateContainerCache()
	return rev, nil
}

func (m *Manager) AdoptStack(name, author, source string) (model.Revision, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Revision{}, err
	}
	rev, err := m.store.AdoptDrift("stacks/"+name+"/compose.yaml", author, source)
	if err == nil {
		m.invalidateContainerCache()
	}
	return rev, err
}

func (m *Manager) RunStackAction(ctx context.Context, name, action string) (ActionResult, error) {
	if err := model.ValidateName(name); err != nil {
		return ActionResult{}, err
	}
	absCompose, err := m.store.SafePath("stacks/" + name + "/compose.yaml")
	if err != nil {
		return ActionResult{}, err
	}
	if _, err := os.Stat(absCompose); err != nil {
		return ActionResult{}, store.ErrNotFound
	}
	var cArgs []string
	switch action {
	case "up":
		cArgs = []string{"-f", absCompose, "-p", "keel-" + name, "up", "-d"}
	case "down":
		cArgs = []string{"-f", absCompose, "-p", "keel-" + name, "down"}
	case "restart":
		cArgs = []string{"-f", absCompose, "-p", "keel-" + name, "restart"}
	case "pull":
		cArgs = []string{"-f", absCompose, "-p", "keel-" + name, "pull"}
	case "validate":
		cArgs = []string{"-f", absCompose, "config", "-q"}
	default:
		return ActionResult{}, fmt.Errorf("unsupported stack action %q", action)
	}
	cmdStr := "docker compose " + strings.Join(cArgs, " ")
	if !m.DockerAvailable() {
		return ActionResult{
			OK:      false,
			DryRun:  true,
			Command: cmdStr,
			Output:  "Docker 守护进程不可用或未安装，已进入声明式文件模式。请在宿主机手动执行：\n" + cmdStr,
		}, nil
	}
	bin, args, cErr := m.composeCmd(ctx, cArgs...)
	if cErr != nil {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: cErr.Error()}, nil
	}
	cmdStr = bin + " " + strings.Join(args, " ")
	out, _, _, runErr := runCmdBounded(ctx, 90*time.Second, filepath.Dir(absCompose), maxExecOutputBytes, bin, args...)
	if action != "validate" {
		m.invalidateContainerCache()
	}
	return ActionResult{
		OK:      runErr == nil,
		Command: cmdStr,
		Output:  out,
	}, nil
}

func cloneContainers(src []model.DockerContainer, onlyRunning bool) []model.DockerContainer {
	out := make([]model.DockerContainer, 0, len(src))
	for _, c := range src {
		if onlyRunning && !strings.EqualFold(c.State, "running") {
			continue
		}
		cp := c
		if len(c.Ports) > 0 {
			cp.Ports = make([]string, len(c.Ports))
			copy(cp.Ports, c.Ports)
		}
		out = append(out, cp)
	}
	return out
}

// getContainersAllCached returns all containers with a 2s TTL + singleflight
// coalescing so concurrent overview/dashboard/topology requests share one fetch.
func (m *Manager) getContainersAllCached(ctx context.Context) ([]model.DockerContainer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sock := m.resolveDockerSocket()
	curPath := os.Getenv("PATH")
	curHost := os.Getenv("DOCKER_HOST")
	m.ctrMu.RLock()
	if m.ctrAllValid && m.ctrAllSock == sock && m.ctrAllPath == curPath && m.ctrAllHost == curHost && time.Since(m.ctrAllAt) < containerCacheTTL {
		cached := m.ctrAll
		m.ctrMu.RUnlock()
		return cached, nil
	}
	m.ctrMu.RUnlock()

	m.ctrFlightMu.Lock()
	// Double-check cache after acquiring flight lock.
	m.ctrMu.RLock()
	if m.ctrAllValid && m.ctrAllSock == sock && m.ctrAllPath == curPath && m.ctrAllHost == curHost && time.Since(m.ctrAllAt) < containerCacheTTL {
		cached := m.ctrAll
		m.ctrMu.RUnlock()
		m.ctrFlightMu.Unlock()
		return cached, nil
	}
	m.ctrMu.RUnlock()

	if f := m.ctrFlight; f != nil {
		m.ctrFlightMu.Unlock()
		select {
		case <-f.done:
			return f.list, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &containerFlight{done: make(chan struct{})}
	m.ctrFlight = f
	m.ctrFlightMu.Unlock()

	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Second)
	list, err := m.fetchContainersUncached(fetchCtx, true)
	cancel()

	if err == nil {
		m.ctrMu.Lock()
		m.ctrAll = list
		m.ctrAllAt = time.Now()
		m.ctrAllSock = sock
		m.ctrAllPath = curPath
		m.ctrAllHost = curHost
		m.ctrAllValid = true
		m.ctrMu.Unlock()
		m.dockerGen.Add(1)
	}
	f.list = list
	f.err = err
	close(f.done)

	m.ctrFlightMu.Lock()
	if m.ctrFlight == f {
		m.ctrFlight = nil
	}
	m.ctrFlightMu.Unlock()

	if ctx.Err() != nil && err != nil {
		return nil, ctx.Err()
	}
	return list, err
}

func (m *Manager) fetchContainersUncached(ctx context.Context, all bool) ([]model.DockerContainer, error) {
	if list, err := m.dockerSockListContainers(ctx, all); err == nil {
		return list, nil
	}
	args := []string{"ps", "--format", "{{json .}}"}
	if all {
		args = []string{"ps", "-a", "--format", "{{json .}}"}
	}
	out, _, _, err := runCmdBounded(ctx, 5*time.Second, "", maxExecOutputBytes, "docker", args...)
	if err != nil {
		return nil, err
	}
	type rawC struct {
		ID        string `json:"ID"`
		Names     string `json:"Names"`
		Image     string `json:"Image"`
		State     string `json:"State"`
		Status    string `json:"Status"`
		Ports     string `json:"Ports"`
		Labels    string `json:"Labels"`
		CreatedAt string `json:"CreatedAt"`
	}
	list := make([]model.DockerContainer, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rc rawC
		if json.Unmarshal([]byte(line), &rc) != nil {
			continue
		}
		var ports []string
		for _, p := range strings.Split(rc.Ports, ",") {
			if pt := strings.TrimSpace(p); pt != "" {
				ports = append(ports, pt)
			}
		}
		proj, svc := extractComposeLabels(rc.Labels)
		list = append(list, model.DockerContainer{
			ID:        rc.ID,
			Name:      strings.TrimPrefix(rc.Names, "/"),
			Image:     rc.Image,
			Project:   proj,
			Service:   svc,
			State:     strings.ToLower(rc.State),
			Status:    rc.Status,
			Ports:     ports,
			CreatedAt: rc.CreatedAt,
		})
	}
	return list, nil
}

func stackStatusesFromContainers(containers []model.DockerContainer) map[string]string {
	counts := make(map[string]struct{ running, total, unhealthy int })
	for _, c := range containers {
		if c.Project == "" {
			continue
		}
		state := strings.ToLower(c.State)
		status := strings.ToLower(c.Status)
		cnt := counts[c.Project]
		cnt.total++
		if state == "running" {
			cnt.running++
		}
		if strings.Contains(status, "unhealthy") || state == "restarting" || state == "dead" {
			cnt.unhealthy++
		}
		counts[c.Project] = cnt
	}
	res := make(map[string]string, len(counts))
	for proj, cnt := range counts {
		switch {
		case cnt.unhealthy > 0:
			res[proj] = "unhealthy"
		case cnt.running == cnt.total && cnt.total > 0:
			res[proj] = "running"
		case cnt.running > 0:
			res[proj] = "degraded"
		default:
			res[proj] = "stopped"
		}
	}
	return res
}

// queryAllStackStatuses reuses the 2s cached Unix-socket container snapshot (0 execve),
// falling back to one batched `docker ps` CLI call if the socket/cache fetch fails.
func (m *Manager) queryAllStackStatuses() map[string]string {
	if containers, err := m.getContainersAllCached(context.Background()); err == nil {
		return stackStatusesFromContainers(containers)
	}
	out, _, _, err := runCmdBounded(context.Background(), 3*time.Second, "", maxExecOutputBytes,
		"docker", "ps", "-a", "--format", `{{.Label "com.docker.compose.project"}}|{{.State}}|{{.Status}}`)
	if err != nil {
		return map[string]string{}
	}
	counts := make(map[string]struct{ running, total, unhealthy int })
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "|", 3)
		if len(parts) < 2 || parts[0] == "" {
			continue
		}
		proj := parts[0]
		state := strings.ToLower(parts[1])
		status := ""
		if len(parts) == 3 {
			status = strings.ToLower(parts[2])
		}
		c := counts[proj]
		c.total++
		if state == "running" {
			c.running++
		}
		if strings.Contains(status, "unhealthy") || state == "restarting" || state == "dead" {
			c.unhealthy++
		}
		counts[proj] = c
	}
	res := make(map[string]string, len(counts))
	for proj, c := range counts {
		switch {
		case c.unhealthy > 0:
			res[proj] = "unhealthy"
		case c.running == c.total && c.total > 0:
			res[proj] = "running"
		case c.running > 0:
			res[proj] = "degraded"
		default:
			res[proj] = "stopped"
		}
	}
	return res
}

func (m *Manager) stackEquivCommands(name string) []string {
	abs := filepath.Join(m.store.DataDir(), "stacks", name, "compose.yaml")
	return []string{
		fmt.Sprintf("docker compose -f %s config", abs),
		fmt.Sprintf("docker compose -f %s -p keel-%s up -d", abs, name),
	}
}

// ---- Docker Explorer APIs ----

func (m *Manager) DockerInfo(ctx context.Context) (map[string]any, error) {
	if !m.DockerAvailable() {
		return map[string]any{"available": false, "compose_engine": ""}, nil
	}
	if info, err := m.dockerSockInfo(ctx); err == nil {
		return info, nil
	}
	out, _, _, err := runCmdBounded(ctx, 4*time.Second, "", 64*1024, "docker", "info", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		return map[string]any{"available": true, "compose_engine": m.ComposeEngine()}, nil
	}
	return map[string]any{
		"available":      true,
		"compose_engine": m.ComposeEngine(),
		"server_version": parsed["ServerVersion"],
		"os":             parsed["OperatingSystem"],
		"architecture":   parsed["Architecture"],
		"ncpu":           parsed["NCPU"],
		"mem_total":      parsed["MemTotal"],
		"containers":     parsed["Containers"],
		"running":        parsed["ContainersRunning"],
		"stopped":        parsed["ContainersStopped"],
		"images":         parsed["Images"],
	}, nil
}

func (m *Manager) ListContainers(ctx context.Context, all bool) ([]model.DockerContainer, error) {
	if !m.DockerAvailable() {
		return []model.DockerContainer{}, ErrDockerUnavailable
	}
	list, err := m.getContainersAllCached(ctx)
	if err != nil {
		return nil, err
	}
	return cloneContainers(list, !all), nil
}

func (m *Manager) ContainerAction(ctx context.Context, id, action string) (ActionResult, error) {
	if !dockerIDRe.MatchString(id) {
		return ActionResult{}, fmt.Errorf("invalid container identifier %q", id)
	}
	var args []string
	switch action {
	case "start", "stop", "restart", "pause", "unpause":
		args = []string{action, id}
	case "remove", "rm":
		args = []string{"rm", "-f", id}
	default:
		return ActionResult{}, fmt.Errorf("unsupported container action %q", action)
	}
	cmdStr := "docker " + strings.Join(args, " ")
	if !m.DockerAvailable() {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: ErrDockerUnavailable.Error()}, ErrDockerUnavailable
	}
	out, _, _, err := runCmdBounded(ctx, 30*time.Second, "", maxExecOutputBytes, "docker", args...)
	m.invalidateContainerCache()
	return ActionResult{OK: err == nil, Command: cmdStr, Output: out}, nil
}

func (m *Manager) ContainerInspect(ctx context.Context, id string) (string, error) {
	if !dockerIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid container identifier %q", id)
	}
	if !m.DockerAvailable() {
		return "", ErrDockerUnavailable
	}
	if out, err := m.dockerSockContainerInspect(ctx, id); err == nil {
		return out, nil
	}
	out, _, _, err := runCmdBounded(ctx, 5*time.Second, "", maxInspectBytes, "docker", "inspect", id)
	if err != nil {
		return "", err
	}
	return redactDockerInspectEnv(out), nil
}

func (m *Manager) ContainerStats(ctx context.Context) ([]model.DockerContainer, error) {
	if !m.DockerAvailable() {
		return []model.DockerContainer{}, ErrDockerUnavailable
	}
	if res, err := m.dockerSockContainerStats(ctx); err == nil {
		return res, nil
	}
	out, _, _, err := runCmdBounded(ctx, 6*time.Second, "", maxExecOutputBytes, "docker", "stats", "--no-stream", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	type rawS struct {
		ID       string `json:"ID"`
		Name     string `json:"Name"`
		CPUPerc  string `json:"CPUPerc"`
		MemUsage string `json:"MemUsage"`
	}
	res := make([]model.DockerContainer, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var rs rawS
		if json.Unmarshal(sc.Bytes(), &rs) != nil {
			continue
		}
		cpuVal, _ := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(rs.CPUPerc), "%"), 64)
		used, limit := parseMemUsagePair(rs.MemUsage)
		res = append(res, model.DockerContainer{
			ID:            rs.ID,
			Name:          rs.Name,
			CPUPercent:    cpuVal,
			MemUsedBytes:  used,
			MemLimitBytes: limit,
		})
	}
	return res, nil
}

func (m *Manager) ListImages(ctx context.Context) ([]model.DockerImage, error) {
	if !m.DockerAvailable() {
		return []model.DockerImage{}, ErrDockerUnavailable
	}
	if list, err := m.dockerSockListImages(ctx); err == nil {
		return list, nil
	}
	out, _, _, err := runCmdBounded(ctx, 5*time.Second, "", maxExecOutputBytes, "docker", "images", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	type rawI struct {
		ID         string `json:"ID"`
		Repository string `json:"Repository"`
		Tag        string `json:"Tag"`
		Size       string `json:"Size"`
		CreatedAt  string `json:"CreatedAt"`
	}
	list := make([]model.DockerImage, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var ri rawI
		if json.Unmarshal(sc.Bytes(), &ri) != nil {
			continue
		}
		list = append(list, model.DockerImage{
			ID:         ri.ID,
			Repository: ri.Repository,
			Tag:        ri.Tag,
			Size:       ri.Size,
			CreatedAt:  ri.CreatedAt,
		})
	}
	return list, nil
}

func (m *Manager) PullImage(ctx context.Context, ref string) (ActionResult, error) {
	ref = strings.TrimSpace(ref)
	if !imageRefRe.MatchString(ref) {
		return ActionResult{}, fmt.Errorf("invalid image reference %q", ref)
	}
	cmdStr := "docker pull " + ref
	if !m.DockerAvailable() {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: ErrDockerUnavailable.Error()}, ErrDockerUnavailable
	}
	out, _, _, err := runCmdBounded(ctx, 180*time.Second, "", maxExecOutputBytes, "docker", "pull", ref)
	m.dockerGen.Add(1)
	return ActionResult{OK: err == nil, Command: cmdStr, Output: out}, nil
}

func (m *Manager) RemoveImage(ctx context.Context, id string, force bool) (ActionResult, error) {
	if !imageRefRe.MatchString(id) {
		return ActionResult{}, fmt.Errorf("invalid image identifier %q", id)
	}
	args := []string{"rmi", id}
	if force {
		args = []string{"rmi", "-f", id}
	}
	cmdStr := "docker " + strings.Join(args, " ")
	if !m.DockerAvailable() {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: ErrDockerUnavailable.Error()}, ErrDockerUnavailable
	}
	out, _, _, err := runCmdBounded(ctx, 30*time.Second, "", maxExecOutputBytes, "docker", args...)
	m.dockerGen.Add(1)
	return ActionResult{OK: err == nil, Command: cmdStr, Output: out}, nil
}

func (m *Manager) ListVolumes(ctx context.Context) ([]model.DockerVolume, error) {
	if !m.DockerAvailable() {
		return []model.DockerVolume{}, ErrDockerUnavailable
	}
	if list, err := m.dockerSockListVolumes(ctx); err == nil {
		return list, nil
	}
	out, _, _, err := runCmdBounded(ctx, 5*time.Second, "", maxExecOutputBytes, "docker", "volume", "ls", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	type rawV struct {
		Name       string `json:"Name"`
		Driver     string `json:"Driver"`
		Mountpoint string `json:"Mountpoint"`
		Scope      string `json:"Scope"`
	}
	list := make([]model.DockerVolume, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var rv rawV
		if json.Unmarshal(sc.Bytes(), &rv) != nil {
			continue
		}
		list = append(list, model.DockerVolume{Name: rv.Name, Driver: rv.Driver, Mountpoint: rv.Mountpoint, Scope: rv.Scope})
	}
	return list, nil
}

func (m *Manager) RemoveVolume(ctx context.Context, name string) (ActionResult, error) {
	if !dockerIDRe.MatchString(name) {
		return ActionResult{}, fmt.Errorf("invalid volume name %q", name)
	}
	cmdStr := "docker volume rm " + name
	if !m.DockerAvailable() {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: ErrDockerUnavailable.Error()}, ErrDockerUnavailable
	}
	out, _, _, err := runCmdBounded(ctx, 20*time.Second, "", maxExecOutputBytes, "docker", "volume", "rm", name)
	m.dockerGen.Add(1)
	return ActionResult{OK: err == nil, Command: cmdStr, Output: out}, nil
}

func (m *Manager) ListNetworks(ctx context.Context) ([]model.DockerNetwork, error) {
	if !m.DockerAvailable() {
		return []model.DockerNetwork{}, ErrDockerUnavailable
	}
	if list, err := m.dockerSockListNetworks(ctx); err == nil {
		return list, nil
	}
	out, _, _, err := runCmdBounded(ctx, 5*time.Second, "", maxExecOutputBytes, "docker", "network", "ls", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	type rawN struct {
		ID     string `json:"ID"`
		Name   string `json:"Name"`
		Driver string `json:"Driver"`
		Scope  string `json:"Scope"`
	}
	list := make([]model.DockerNetwork, 0)
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var rn rawN
		if json.Unmarshal(sc.Bytes(), &rn) != nil {
			continue
		}
		list = append(list, model.DockerNetwork{ID: rn.ID, Name: rn.Name, Driver: rn.Driver, Scope: rn.Scope})
	}
	return list, nil
}

func (m *Manager) SystemDF(ctx context.Context) (model.DockerSystemDF, error) {
	if !m.DockerAvailable() {
		return model.DockerSystemDF{}, ErrDockerUnavailable
	}
	if df, err := m.dockerSockSystemDF(ctx); err == nil {
		return df, nil
	}
	out, _, _, err := runCmdBounded(ctx, 6*time.Second, "", maxExecOutputBytes, "docker", "system", "df", "--format", "{{json .}}")
	if err != nil {
		return model.DockerSystemDF{}, err
	}
	type rawDF struct {
		Type       string `json:"Type"`
		TotalCount string `json:"TotalCount"`
		Size       string `json:"Size"`
	}
	var df model.DockerSystemDF
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var r rawDF
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			continue
		}
		cnt, _ := strconv.Atoi(r.TotalCount)
		switch strings.ToLower(r.Type) {
		case "images":
			df.ImagesCount, df.ImagesSize = cnt, r.Size
		case "containers":
			df.ContainersCount, df.ContainersSize = cnt, r.Size
		case "local volumes", "volumes":
			df.VolumesCount, df.VolumesSize = cnt, r.Size
		case "build cache":
			df.BuildCacheSize = r.Size
		}
	}
	return df, nil
}

func (m *Manager) PruneUnused(ctx context.Context, kind string) (ActionResult, error) {
	var args []string
	switch kind {
	case "images":
		args = []string{"image", "prune", "-f"}
	case "containers":
		args = []string{"container", "prune", "-f"}
	case "volumes":
		args = []string{"volume", "prune", "-f"}
	case "networks":
		args = []string{"network", "prune", "-f"}
	case "system", "all":
		args = []string{"system", "prune", "-f"}
	default:
		return ActionResult{}, fmt.Errorf("unsupported prune target %q", kind)
	}
	cmdStr := "docker " + strings.Join(args, " ")
	if !m.DockerAvailable() {
		return ActionResult{OK: false, DryRun: true, Command: cmdStr, Output: ErrDockerUnavailable.Error()}, ErrDockerUnavailable
	}
	out, _, _, err := runCmdBounded(ctx, 60*time.Second, "", maxExecOutputBytes, "docker", args...)
	m.invalidateContainerCache()
	return ActionResult{OK: err == nil, Command: cmdStr, Output: out}, nil
}

// ---- Native systemd services ----

func ValidateService(s model.ServiceSpec) []string {
	var msgs []string
	if err := model.ValidateName(s.Name); err != nil {
		msgs = append(msgs, err.Error())
	}
	if strings.TrimSpace(s.ExecStart) == "" || strings.ContainsAny(s.ExecStart, "\r\n") {
		msgs = append(msgs, "exec_start is required and must be a single line")
	}
	for _, field := range []string{s.Description, s.WorkingDir, s.User, s.RestartPolicy} {
		if strings.ContainsAny(field, "\r\n") {
			msgs = append(msgs, "service fields cannot contain newlines")
			break
		}
	}
	return msgs
}

func RenderSystemdUnit(s model.ServiceSpec) string {
	restart := s.RestartPolicy
	if restart == "" {
		restart = "on-failure"
	}
	var sb strings.Builder
	sb.WriteString("[Unit]\n")
	fmt.Fprintf(&sb, "Description=%s\n", defaultText(s.Description, "Keel managed service "+s.Name))
	sb.WriteString("After=network.target\n\n")
	sb.WriteString("[Service]\n")
	sb.WriteString("Type=simple\n")
	if s.User != "" {
		fmt.Fprintf(&sb, "User=%s\n", s.User)
	}
	if s.WorkingDir != "" {
		fmt.Fprintf(&sb, "WorkingDirectory=%s\n", s.WorkingDir)
	}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if isSafeEnvKey(k) {
			v := strings.ReplaceAll(strings.ReplaceAll(s.Env[k], "\r", ""), "\n", "")
			fmt.Fprintf(&sb, "Environment=%q\n", k+"="+v)
		}
	}
	fmt.Fprintf(&sb, "ExecStart=%s\n", s.ExecStart)
	fmt.Fprintf(&sb, "Restart=%s\n", restart)
	sb.WriteString("RestartSec=3\n\n")
	sb.WriteString("[Install]\n")
	sb.WriteString("WantedBy=multi-user.target\n")
	return sb.String()
}

const systemdShowBatchSize = 128

func (m *Manager) ListServices() ([]model.ServiceSpec, error) {
	entries, err := m.store.ListFiles("services")
	if err != nil {
		return nil, err
	}
	out := make([]model.ServiceSpec, 0, len(entries))
	for _, e := range entries {
		if e.IsDir || !strings.HasSuffix(e.Name, ".json") {
			continue
		}
		raw, rErr := m.store.ReadFile(e.Path)
		if rErr != nil {
			continue
		}
		var spec model.ServiceSpec
		if json.Unmarshal([]byte(raw), &spec) == nil {
			out = append(out, spec)
		}
	}
	if len(out) > 0 && m.hasLiveSystemd() {
		ptrs := make([]*model.ServiceSpec, len(out))
		for i := range out {
			ptrs[i] = &out[i]
		}
		m.populateSystemdStates(ptrs)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Manager) GetService(name string) (model.ServiceSpec, error) {
	if err := model.ValidateName(name); err != nil {
		return model.ServiceSpec{}, err
	}
	raw, err := m.store.ReadFile("services/" + name + ".json")
	if err != nil {
		return model.ServiceSpec{}, err
	}
	var spec model.ServiceSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return model.ServiceSpec{}, err
	}
	if m.hasLiveSystemd() {
		m.populateSystemdStates([]*model.ServiceSpec{&spec})
	}
	return spec, nil
}

func (m *Manager) populateSystemdStates(specs []*model.ServiceSpec) {
	if len(specs) == 0 {
		return
	}
	for start := 0; start < len(specs); start += systemdShowBatchSize {
		end := start + systemdShowBatchSize
		if end > len(specs) {
			end = len(specs)
		}
		batch := specs[start:end]
		args := make([]string, 0, len(batch)+2)
		args = append(args, "show", "--property=Id,ActiveState,MainPID,UnitFileState")
		byUnit := make(map[string]*model.ServiceSpec, len(batch))
		for _, spec := range batch {
			unit := "keel-" + spec.Name + ".service"
			args = append(args, unit)
			byUnit[unit] = spec
		}
		maxOut := len(batch) * 512
		if maxOut < 8*1024 {
			maxOut = 8 * 1024
		}
		if maxOut > maxExecOutputBytes {
			maxOut = maxExecOutputBytes
		}
		out, _, _, err := runCmdBounded(context.Background(), 3*time.Second, "", maxOut, "systemctl", args...)
		if err != nil && strings.TrimSpace(out) == "" {
			continue
		}
		parseSystemdShowOutput(out, byUnit)
	}
}

func parseSystemdShowOutput(out string, byUnit map[string]*model.ServiceSpec) {
	var singleFallback string
	if len(byUnit) == 1 {
		for u := range byUnit {
			singleFallback = u
		}
	}
	var id, activeState, unitFileState string
	var mainPID int
	hasFields := false

	flush := func() {
		if !hasFields {
			return
		}
		key := id
		if key == "" {
			key = singleFallback
		}
		if spec, ok := byUnit[key]; ok {
			if activeState != "" {
				spec.Status = activeState
			}
			if mainPID > 0 {
				spec.PID = mainPID
			}
			if unitFileState != "" {
				spec.BootEnabled = unitFileState == "enabled"
			}
		}
		id, activeState, unitFileState = "", "", ""
		mainPID = 0
		hasFields = false
	}

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "Id":
			id = v
			hasFields = true
		case "ActiveState":
			activeState = v
			hasFields = true
		case "MainPID":
			if pid, pErr := strconv.Atoi(v); pErr == nil && pid > 0 {
				mainPID = pid
			}
			hasFields = true
		case "UnitFileState":
			unitFileState = v
			hasFields = true
		}
	}
	flush()
}

func (m *Manager) PreviewService(s model.ServiceSpec, action string) (model.PreviewResult, error) {
	target := "services/" + s.Name + ".service"
	res := model.PreviewResult{
		TargetPath: target,
		Risk:       "medium",
	}
	if action == "delete" {
		res.Risk = "high"
		before, _ := m.store.ReadFile(target)
		res.Before = before
		res.Diff = diff.Unified(target, before, "", 3)
		res.Valid = model.ValidateName(s.Name) == nil
		res.EquivalentCommands = serviceEquivCommands(s.Name)
		return res, nil
	}
	errs := ValidateService(s)
	res.Valid = len(errs) == 0
	res.Messages = errs
	before, _ := m.store.ReadFile(target)
	rendered := RenderSystemdUnit(s)
	res.Before = before
	res.After = rendered
	res.RenderedConfig = rendered
	res.Diff = diff.Unified(target, before, rendered, 3)
	res.EquivalentCommands = serviceEquivCommands(s.Name)
	return res, nil
}

func (m *Manager) SaveService(s model.ServiceSpec, author, source string) (model.ServiceSpec, model.Revision, error) {
	preview, err := m.PreviewService(s, "update")
	if err != nil {
		return s, model.Revision{}, err
	}
	if !preview.Valid {
		return s, model.Revision{}, errors.New(strings.Join(preview.Messages, "; "))
	}
	s.UpdatedAt = time.Now().UTC()
	raw, _ := json.MarshalIndent(s, "", "  ")
	_, _ = m.store.AtomicWrite("services/"+s.Name+".json", string(raw)+"\n", store.WriteMeta{
		Target:  "service:" + s.Name,
		Summary: "save service spec " + s.Name,
		Author:  author,
		Source:  source,
	})
	rev, err := m.store.AtomicWrite("services/"+s.Name+".service", RenderSystemdUnit(s), store.WriteMeta{
		Target:  "service:" + s.Name,
		Summary: "render systemd unit " + s.Name + ".service",
		Author:  author,
		Source:  source,
	})
	return s, rev, err
}

func (m *Manager) DeleteService(name, author, source string) (model.Revision, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Revision{}, err
	}
	_, _ = m.store.DeleteFile("services/"+name+".json", store.WriteMeta{
		Target:  "service:" + name,
		Summary: "delete service spec " + name,
		Author:  author,
		Source:  source,
	})
	return m.store.DeleteFile("services/"+name+".service", store.WriteMeta{
		Target:  "service:" + name,
		Summary: "delete systemd unit " + name,
		Author:  author,
		Source:  source,
	})
}

func (m *Manager) RunServiceAction(ctx context.Context, name, action string) (ActionResult, error) {
	if err := model.ValidateName(name); err != nil {
		return ActionResult{}, err
	}
	unitName := "keel-" + name + ".service"
	switch action {
	case "install", "start", "stop", "restart", "reload", "enable", "disable", "status":
	default:
		return ActionResult{}, fmt.Errorf("unsupported service action %q", action)
	}
	cmdStr := fmt.Sprintf("systemctl %s %s", action, unitName)
	if action == "install" {
		cmdStr = strings.Join(serviceEquivCommands(name)[:2], " && ")
	}
	if !m.hasLiveSystemd() {
		return ActionResult{
			OK:      false,
			DryRun:  true,
			Command: cmdStr,
			Output:  "当前环境无 systemd (systemctl)，已输出标准 unit 文件。在 Linux 宿主机执行：\n" + strings.Join(serviceEquivCommands(name), "\n"),
		}, nil
	}
	if action == "install" {
		content, err := m.store.ReadFile("services/" + name + ".service")
		if err != nil {
			return ActionResult{}, err
		}
		dest := filepath.Join(systemdDir, unitName)
		tmp := dest + ".tmp"
		if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
			return ActionResult{
				OK:      false,
				DryRun:  true,
				Command: cmdStr,
				Output:  fmt.Sprintf("无权限写入 %s (%v)。请使用 root/operator profile 或手动执行：\n%s", dest, err, strings.Join(serviceEquivCommands(name), "\n")),
			}, nil
		}
		if err := os.Rename(tmp, dest); err != nil {
			_ = os.Remove(tmp)
			return ActionResult{OK: false, Command: cmdStr, Output: err.Error()}, nil
		}
		out, _, _, err := runCmdBounded(ctx, 15*time.Second, "", maxExecOutputBytes, "systemctl", "daemon-reload")
		return ActionResult{OK: err == nil, Command: cmdStr, Output: out}, nil
	}
	out, _, _, err := runCmdBounded(ctx, 15*time.Second, "", maxExecOutputBytes, "systemctl", action, unitName)
	return ActionResult{
		OK:      err == nil,
		Command: cmdStr,
		Output:  out,
	}, nil
}

func serviceEquivCommands(name string) []string {
	return []string{
		fmt.Sprintf("sudo cp services/%s.service /etc/systemd/system/keel-%s.service", name, name),
		"sudo systemctl daemon-reload",
		fmt.Sprintf("sudo systemctl enable --now keel-%s.service", name),
	}
}

// ---- Logs & Safe Console ----

// LogSources returns well-known log source identifiers available for tailing.
func (m *Manager) LogSources() []string {
	sources := []string{"audit", "keel"}
	if stacks, err := m.ListStacks(); err == nil {
		for _, s := range stacks {
			sources = append(sources, "stack:"+s.Name)
		}
	}
	if svcs, err := m.ListServices(); err == nil {
		for _, s := range svcs {
			sources = append(sources, "service:"+s.Name)
		}
	}
	return sources
}

// TailLogs preserves the v1.0.0 signature and delegates to TailLogsSince.
func (m *Manager) TailLogs(source string, lines int, query, level string) ([]LogEntry, error) {
	return m.TailLogsSince(source, "", lines, query, level, "")
}

// TailLogsSince returns bounded log entries from audit, keel, stack, site,
// service (journalctl), or container (docker logs) sources with optional since cursor.
func (m *Manager) TailLogsSince(source, target string, lines int, query, level, since string) ([]LogEntry, error) {
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	if source == "" {
		source = "audit"
	}
	if target != "" && !strings.Contains(source, ":") {
		source = source + ":" + target
	}
	sinceTime, hasSince := parseSinceCursor(since)

	var entries []LogEntry
	switch {
	case source == "audit" || source == "keel":
		events, err := m.store.ListAudit(lines, "")
		if err != nil {
			return nil, err
		}
		for _, ev := range events {
			if hasSince && !ev.Timestamp.After(sinceTime) {
				continue
			}
			lvl := "info"
			if ev.Status == "error" {
				lvl = "error"
			} else if ev.Status == "denied" {
				lvl = "warn"
			}
			entries = append(entries, LogEntry{
				Timestamp: ev.Timestamp.Format(time.RFC3339),
				Level:     lvl,
				Source:    ev.Action + " · " + ev.Source,
				Message:   fmt.Sprintf("[%s] %s (%s)", ev.Actor, ev.Summary, ev.Target),
			})
		}
	case strings.HasPrefix(source, "stack:"):
		name := strings.TrimPrefix(source, "stack:")
		if err := model.ValidateName(name); err != nil {
			return nil, err
		}
		if m.DockerAvailable() {
			absCompose, err := m.store.SafePath("stacks/" + name + "/compose.yaml")
			if err == nil {
				cArgs := []string{"-f", absCompose, "-p", "keel-" + name, "logs", "--timestamps", "--tail", strconv.Itoa(lines)}
				if since != "" && isSafeSinceToken(since) {
					cArgs = append(cArgs, "--since", since)
				}
				if bin, args, cErr := m.composeCmd(context.Background(), cArgs...); cErr == nil {
					out, _, _, _ := runCmdBounded(context.Background(), 5*time.Second, "", maxExecOutputBytes, bin, args...)
					entries = append(entries, parseTimestampedLogLines(source, out)...)
				}
			}
		} else {
			entries = append(entries, LogEntry{
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Level:     "info",
				Source:    source,
				Message:   "Docker 未连接，无法读取容器实时日志。请确认 Docker daemon 状态。",
			})
		}
	case strings.HasPrefix(source, "container:"):
		id := strings.TrimPrefix(source, "container:")
		if !dockerIDRe.MatchString(id) {
			return nil, fmt.Errorf("invalid container identifier %q", id)
		}
		if !m.DockerAvailable() {
			return nil, ErrDockerUnavailable
		}
		var out string
		if sockOut, sErr := m.dockerSockContainerLogs(context.Background(), id, lines, since); sErr == nil {
			out = sockOut
		} else {
			args := []string{"logs", "--timestamps", "--tail", strconv.Itoa(lines)}
			if since != "" && isSafeSinceToken(since) {
				args = append(args, "--since", since)
			}
			args = append(args, id)
			out, _, _, _ = runCmdBounded(context.Background(), 5*time.Second, "", maxExecOutputBytes, "docker", args...)
		}
		entries = append(entries, parseTimestampedLogLines(source, out)...)
	case strings.HasPrefix(source, "service:"):
		name := strings.TrimPrefix(source, "service:")
		if err := model.ValidateName(name); err != nil {
			return nil, err
		}
		if m.hasBinary("journalctl") {
			args := []string{"-u", "keel-" + name + ".service", "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso"}
			if since != "" && isSafeSinceToken(since) {
				args = append(args, "--since", since)
			}
			out, _, _, _ := runCmdBounded(context.Background(), 5*time.Second, "", maxExecOutputBytes, "journalctl", args...)
			entries = append(entries, parseTimestampedLogLines(source, out)...)
		} else {
			entries = append(entries, LogEntry{
				Timestamp: time.Now().UTC().Format(time.RFC3339),
				Level:     "info",
				Source:    source,
				Message:   "当前环境无 journalctl，无法读取 systemd 日志。",
			})
		}
	case strings.HasPrefix(source, "site:"):
		name := strings.TrimPrefix(source, "site:")
		if err := model.ValidateName(name); err != nil {
			return nil, err
		}
		events, _ := m.store.ListAudit(lines, "site:"+name)
		for _, ev := range events {
			if hasSince && !ev.Timestamp.After(sinceTime) {
				continue
			}
			entries = append(entries, LogEntry{
				Timestamp: ev.Timestamp.Format(time.RFC3339),
				Level:     "info",
				Source:    source,
				Message:   ev.Summary,
			})
		}
	default:
		return nil, fmt.Errorf("unknown log source %q", source)
	}

	q := strings.ToLower(strings.TrimSpace(query))
	lvlFilter := strings.ToLower(strings.TrimSpace(level))
	filtered := make([]LogEntry, 0, len(entries))
	for _, e := range entries {
		if lvlFilter != "" && lvlFilter != "all" && strings.ToLower(e.Level) != lvlFilter {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.Message), q) && !strings.Contains(strings.ToLower(e.Source), q) {
			continue
		}
		filtered = append(filtered, e)
	}
	return filtered, nil
}

// validateAllowlistArgs strictly restricts arguments for read-only diagnostic commands
// (blocks `date -s`, `ps eww` / env dumps, `git status` arbitrary flags, etc.).
func validateAllowlistArgs(fields []string) error {
	if len(fields) == 0 {
		return errors.New("empty command")
	}
	bin := fields[0]
	args := fields[1:]

	// Explicit two-word safe commands.
	if len(fields) == 2 {
		switch bin + " " + args[0] {
		case "docker ps", "docker version", "caddy version", "nginx -v", "git status":
			return nil
		}
	}

	switch bin {
	case "uname":
		for _, a := range args {
			if !isOneOf(a, "-a", "-s", "-n", "-r", "-v", "-m", "-p") {
				return fmt.Errorf("disallowed uname flag %q", a)
			}
		}
		return nil
	case "uptime", "whoami", "pwd", "vm_stat", "hostname", "id":
		if len(args) > 0 {
			return fmt.Errorf("%s takes no arguments in safe diagnostic mode", bin)
		}
		return nil
	case "date":
		for _, a := range args {
			if a == "-u" || dateFmtFlag.MatchString(a) {
				continue
			}
			return fmt.Errorf("disallowed date argument %q in safe mode (setting time is blocked)", a)
		}
		return nil
	case "df":
		for _, a := range args {
			if isOneOf(a, "-h", "-k", "-kP", "-P", "-T", "-i", "-m", "/") {
				continue
			}
			return fmt.Errorf("disallowed df argument %q", a)
		}
		return nil
	case "free":
		for _, a := range args {
			if !isOneOf(a, "-h", "-m", "-k", "-g", "-b", "-w") {
				return fmt.Errorf("disallowed free argument %q", a)
			}
		}
		return nil
	case "ls":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				if !isOneOf(a, "-l", "-la", "-lh", "-a", "-1", "-al", "-lha") {
					return fmt.Errorf("disallowed ls flag %q", a)
				}
				continue
			}
			if strings.HasPrefix(a, "/") || strings.Contains(a, "..") {
				return fmt.Errorf("ls path %q must stay relative to data directory", a)
			}
		}
		return nil
	case "ps":
		for _, a := range args {
			// Explicitly reject environment-dump flags (e.g. `ps eww`, `ps -E`, `ps auxe`).
			if a == "aux" || a == "ef" {
				continue
			}
			if psSafeFlag.MatchString(a) {
				if strings.ContainsAny(a[1:], "eE") {
					return fmt.Errorf("ps flag %q blocked (environment disclosure)", a)
				}
				continue
			}
			if strings.Contains(a, "e") && !strings.HasPrefix(a, "-") {
				return fmt.Errorf("ps argument %q blocked (environment disclosure)", a)
			}
			return fmt.Errorf("disallowed ps argument %q", a)
		}
		return nil
	default:
		return fmt.Errorf("command %q is not in the safe read-only allowlist (enable AllowShell in Settings for full shell)", bin)
	}
}

// ExecConsole enforces a strict per-command read-only allowlist (zero shell
// metacharacters, bounded 256 KiB output buffer) unless AllowShell is enabled.
func (m *Manager) ExecConsole(ctx context.Context, command string, allowFullShell bool) (ConsoleResult, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return ConsoleResult{}, errors.New("command is required")
	}
	if len(command) > 512 {
		return ConsoleResult{}, errors.New("command too long")
	}
	start := time.Now()
	mode := "allowlist"
	var (
		bin  string
		args []string
	)
	if !allowFullShell {
		if strings.ContainsAny(command, ";|&`$><\r\n()") {
			return ConsoleResult{}, errors.New("shell metacharacters are blocked in safe diagnostic mode")
		}
		fields := strings.Fields(command)
		if err := validateAllowlistArgs(fields); err != nil {
			return ConsoleResult{}, err
		}
		bin = fields[0]
		args = fields[1:]
	} else {
		mode = "shell"
		bin = "/bin/sh"
		args = []string{"-c", command}
	}

	out, exitCode, truncated, _ := runCmdBounded(ctx, 10*time.Second, m.store.DataDir(), maxExecOutputBytes, bin, args...)
	return ConsoleResult{
		Command:    command,
		Output:     out,
		ExitCode:   exitCode,
		Mode:       mode,
		DurationMs: time.Since(start).Milliseconds(),
		Truncated:  truncated,
	}, nil
}

// ---- Helpers ----

func parseTimestampedLogLines(source, out string) []LogEntry {
	var entries []LogEntry
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == "" {
			continue
		}
		ts := time.Now().UTC().Format(time.RFC3339)
		msg := line
		if sp := strings.IndexByte(line, ' '); sp > 0 {
			cand := line[:sp]
			if _, err := time.Parse(time.RFC3339Nano, cand); err == nil {
				ts = cand
				msg = strings.TrimSpace(line[sp+1:])
			}
		}
		entries = append(entries, LogEntry{
			Timestamp: ts,
			Level:     detectLevel(msg),
			Source:    source,
			Message:   msg,
		})
	}
	return entries
}

func parseSinceCursor(since string) (time.Time, bool) {
	since = strings.TrimSpace(since)
	if since == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, since); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, since); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func isSafeSinceToken(s string) bool {
	if len(s) > 40 {
		return false
	}
	return !strings.ContainsAny(s, ";|&`$><\r\n ")
}

func extractComposeLabels(labels string) (project, service string) {
	for _, pair := range strings.Split(labels, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		if k == "com.docker.compose.project" {
			project = v
		} else if k == "com.docker.compose.service" {
			service = v
		}
	}
	return project, service
}

func parseMemUsagePair(s string) (used, limit uint64) {
	left, right, ok := strings.Cut(s, "/")
	if !ok {
		return 0, 0
	}
	return parseIECSize(left), parseIECSize(right)
}

func parseIECSize(s string) uint64 {
	s = strings.TrimSpace(s)
	mult := float64(1)
	switch {
	case strings.HasSuffix(s, "GiB"):
		mult = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "GiB")
	case strings.HasSuffix(s, "MiB"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "MiB")
	case strings.HasSuffix(s, "KiB"):
		mult = 1024
		s = strings.TrimSuffix(s, "KiB")
	case strings.HasSuffix(s, "GB"):
		mult = 1e9
		s = strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "MB"):
		mult = 1e6
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "kB"):
		mult = 1e3
		s = strings.TrimSuffix(s, "kB")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v < 0 {
		return 0
	}
	return uint64(v * mult)
}

func redactDockerInspectEnv(raw string) string {
	var items []map[string]any
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return raw
	}
	for _, it := range items {
		cfg, ok := it["Config"].(map[string]any)
		if !ok {
			continue
		}
		envList, ok := cfg["Env"].([]any)
		if !ok {
			continue
		}
		masked := make([]string, 0, len(envList))
		for _, e := range envList {
			s, ok := e.(string)
			if !ok {
				continue
			}
			if k, _, hasEq := strings.Cut(s, "="); hasEq {
				masked = append(masked, k+"=********")
			} else {
				masked = append(masked, s)
			}
		}
		cfg["Env"] = masked
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return raw
	}
	return string(b)
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func isOneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func parseEnvFile(raw string) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), "\"'")
		if isSafeEnvKey(k) {
			out[k] = v
		}
	}
	return out
}

func formatEnvFile(env map[string]string) string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&sb, "%s=%s\n", k, env[k])
	}
	return sb.String()
}

func isSafeEnvKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for i, r := range k {
		ok := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (i > 0 && r >= '0' && r <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func detectLevel(line string) string {
	l := strings.ToLower(line)
	switch {
	case strings.Contains(l, "error") || strings.Contains(l, "fatal") || strings.Contains(l, "panic"):
		return "error"
	case strings.Contains(l, "warn"):
		return "warn"
	default:
		return "info"
	}
}

func defaultText(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func truncateOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... [output truncated]"
}
