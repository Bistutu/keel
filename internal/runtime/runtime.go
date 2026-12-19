package runtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/diff"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

type ActionResult struct {
	OK      bool   `json:"ok"`
	Output  string `json:"output"`
	Command string `json:"command"`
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
}

type stackMeta struct {
	Description string    `json:"description,omitempty"`
	Enabled     bool      `json:"enabled"`
	AutoRestart bool      `json:"auto_restart"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Manager handles Docker Compose stacks, native systemd service specs, log tailing, and safe diagnostics.
type Manager struct {
	store          *store.Store
	mu             sync.Mutex
	dockerChecked  time.Time
	dockerAvail    bool
}

func New(st *store.Store) *Manager {
	return &Manager{store: st}
}

func (m *Manager) DockerAvailable() bool {
	m.mu.Lock()
	if time.Since(m.dockerChecked) < 15*time.Second {
		avail := m.dockerAvail
		m.mu.Unlock()
		return avail
	}
	m.mu.Unlock()

	avail := false
	if _, err := exec.LookPath("docker"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = exec.CommandContext(ctx, "docker", "info", "--format", "{{.ServerVersion}}").Run()
		cancel()
		avail = err == nil
	}
	m.mu.Lock()
	m.dockerChecked = time.Now()
	m.dockerAvail = avail
	m.mu.Unlock()
	return avail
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

func (m *Manager) ListStacks() ([]model.Stack, error) {
	entries, err := m.store.ListFiles("stacks")
	if err != nil {
		return nil, err
	}
	driftMap := make(map[string]bool)
	if drifts, dErr := m.store.DetectDrift(); dErr == nil {
		for _, d := range drifts {
			driftMap[d.Path] = true
		}
	}
	out := make([]model.Stack, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir {
			continue
		}
		st, gErr := m.GetStack(e.Name)
		if gErr != nil {
			continue
		}
		st.Drifted = driftMap["stacks/"+e.Name+"/compose.yaml"]
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Manager) GetStack(name string) (model.Stack, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Stack{}, err
	}
	composeYAML, err := m.store.ReadFile("stacks/" + name + "/compose.yaml")
	if err != nil {
		return model.Stack{}, err
	}
	st := model.Stack{
		Name:        name,
		ComposeYAML: composeYAML,
		Enabled:     true,
		AutoRestart: true,
		Status:      "declared",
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
		st.Env = parseEnvFile(envRaw)
	}
	if drifts, dErr := m.store.DetectDrift(); dErr == nil {
		for _, d := range drifts {
			if d.Path == "stacks/"+name+"/compose.yaml" {
				st.Drifted = true
				break
			}
		}
	}
	if m.DockerAvailable() {
		st.Status = m.queryStackStatus(name)
	}
	return st, nil
}

// GetStackEnvKeys returns ONLY variable names (Coolify-inspired secret isolation).
func (m *Manager) GetStackEnvKeys(name string) ([]string, error) {
	if err := model.ValidateName(name); err != nil {
		return nil, err
	}
	raw, err := m.store.ReadFile("stacks/" + name + "/.env")
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return []string{}, nil
		}
		return nil, err
	}
	env := parseEnvFile(raw)
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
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
		// Preserve existing values if caller sends mask "********" (Dokploy-inspired secret protection).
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
		_ = m.store.WritePrivate("stacks/"+s.Name+"/.env", formatEnvFile(merged))
		s.Env = merged
	}
	s.Status = "declared"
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
	return rev, nil
}

func (m *Manager) AdoptStack(name, author, source string) (model.Revision, error) {
	if err := model.ValidateName(name); err != nil {
		return model.Revision{}, err
	}
	return m.store.AdoptDrift("stacks/"+name+"/compose.yaml", author, source)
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
	var args []string
	switch action {
	case "up":
		args = []string{"compose", "-f", absCompose, "-p", "keel-" + name, "up", "-d"}
	case "down":
		args = []string{"compose", "-f", absCompose, "-p", "keel-" + name, "down"}
	case "restart":
		args = []string{"compose", "-f", absCompose, "-p", "keel-" + name, "restart"}
	case "validate":
		args = []string{"compose", "-f", absCompose, "config", "-q"}
	default:
		return ActionResult{}, fmt.Errorf("unsupported stack action %q", action)
	}
	cmdStr := "docker " + strings.Join(args, " ")
	if !m.DockerAvailable() {
		return ActionResult{
			OK:      false,
			Command: cmdStr,
			Output:  "Docker 守护进程不可用或未安装，已进入声明式文件模式。请在宿主机手动执行：\n" + cmdStr,
		}, nil
	}
	runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "docker", args...).CombinedOutput()
	return ActionResult{
		OK:      err == nil,
		Command: cmdStr,
		Output:  truncateOutput(string(out), 32*1024),
	}, nil
}

func (m *Manager) queryStackStatus(name string) string {
	absCompose, err := m.store.SafePath("stacks/" + name + "/compose.yaml")
	if err != nil {
		return "declared"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "compose", "-f", absCompose, "-p", "keel-"+name, "ps", "--format", "{{.State}}").Output()
	if err != nil {
		return "declared"
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return "stopped"
	}
	if strings.Contains(s, "running") {
		return "running"
	}
	return "unhealthy"
}

func (m *Manager) stackEquivCommands(name string) []string {
	abs := filepath.Join(m.store.DataDir(), "stacks", name, "compose.yaml")
	return []string{
		fmt.Sprintf("docker compose -f %s config", abs),
		fmt.Sprintf("docker compose -f %s -p keel-%s up -d", abs, name),
	}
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
	return spec, nil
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
	if action != "start" && action != "stop" && action != "restart" && action != "status" {
		return ActionResult{}, fmt.Errorf("unsupported service action %q", action)
	}
	cmdStr := fmt.Sprintf("systemctl %s keel-%s.service", action, name)
	if _, err := exec.LookPath("systemctl"); err != nil {
		return ActionResult{
			OK:      false,
			Command: cmdStr,
			Output:  "当前环境无 systemd (systemctl)，已输出标准 unit 文件。在 Linux 宿主机执行：\n" + strings.Join(serviceEquivCommands(name), "\n"),
		}, nil
	}
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "systemctl", action, "keel-"+name+".service").CombinedOutput()
	return ActionResult{
		OK:      err == nil,
		Command: cmdStr,
		Output:  truncateOutput(string(out), 16*1024),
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

func (m *Manager) TailLogs(source string, lines int, query, level string) ([]LogEntry, error) {
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	if source == "" {
		source = "audit"
	}
	var entries []LogEntry
	switch {
	case source == "audit" || source == "keel":
		events, err := m.store.ListAudit(lines, "")
		if err != nil {
			return nil, err
		}
		for _, ev := range events {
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
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				out, _ := exec.CommandContext(ctx, "docker", "compose", "-f", absCompose, "-p", "keel-"+name, "logs", "--tail", fmt.Sprintf("%d", lines)).CombinedOutput()
				cancel()
				for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
					if line == "" {
						continue
					}
					entries = append(entries, LogEntry{
						Timestamp: time.Now().UTC().Format(time.RFC3339),
						Level:     detectLevel(line),
						Source:    source,
						Message:   line,
					})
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
	case strings.HasPrefix(source, "site:"):
		name := strings.TrimPrefix(source, "site:")
		if err := model.ValidateName(name); err != nil {
			return nil, err
		}
		events, _ := m.store.ListAudit(lines, "site:"+name)
		for _, ev := range events {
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

var allowedDiagnosticBins = map[string]bool{
	"uname":    true,
	"uptime":   true,
	"df":       true,
	"free":     true,
	"vm_stat":  true,
	"whoami":   true,
	"pwd":      true,
	"ls":       true,
	"ps":       true,
	"date":     true,
	"hostname": true,
	"id":       true,
}

var allowedTwoWord = map[string]bool{
	"docker ps":      true,
	"docker version": true,
	"caddy version":  true,
	"nginx -v":       true,
	"git status":     true,
}

// ExecConsole enforces a strict read-only allowlist (zero shell metacharacters)
// unless the administrator explicitly enables AllowShell.
func (m *Manager) ExecConsole(ctx context.Context, command string, allowFullShell bool) (ConsoleResult, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return ConsoleResult{}, errors.New("command is required")
	}
	if len(command) > 512 {
		return ConsoleResult{}, errors.New("command too long")
	}
	start := time.Now()
	runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var cmd *exec.Cmd
	mode := "allowlist"
	if !allowFullShell {
		if strings.ContainsAny(command, ";|&`$><\r\n()") {
			return ConsoleResult{}, errors.New("shell metacharacters are blocked in safe diagnostic mode")
		}
		fields := strings.Fields(command)
		if len(fields) == 0 {
			return ConsoleResult{}, errors.New("empty command")
		}
		two := ""
		if len(fields) >= 2 {
			two = fields[0] + " " + fields[1]
		}
		if !allowedDiagnosticBins[fields[0]] && !allowedTwoWord[two] {
			return ConsoleResult{}, fmt.Errorf("command %q is not in the safe read-only allowlist (enable AllowShell in Settings for full shell)", fields[0])
		}
		cmd = exec.CommandContext(runCtx, fields[0], fields[1:]...)
		cmd.Dir = m.store.DataDir()
	} else {
		mode = "shell"
		cmd = exec.CommandContext(runCtx, "/bin/sh", "-c", command)
		cmd.Dir = m.store.DataDir()
	}

	out, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}
	return ConsoleResult{
		Command:    command,
		Output:     truncateOutput(string(out), 32*1024),
		ExitCode:   exitCode,
		Mode:       mode,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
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
