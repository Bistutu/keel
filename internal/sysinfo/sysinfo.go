package sysinfo

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/model"
)

const maxHistoryPoints = 60

// Sampler caches host telemetry in memory and keeps a 60-point ring buffer
// so /api/v1/overview returns in sub-millisecond time without spawning OS commands per request.
type Sampler struct {
	mu      sync.RWMutex
	latest  model.HostMetrics
	history []model.HistoryPoint
	stopCh  chan struct{}
	once    sync.Once
}

func NewSampler() *Sampler {
	return &Sampler{
		history: make([]model.HistoryPoint, 0, maxHistoryPoints),
		stopCh:  make(chan struct{}),
	}
}

func (s *Sampler) Start(interval time.Duration) {
	if interval < time.Second {
		interval = 3 * time.Second
	}
	s.sampleOnce()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-ticker.C:
				s.sampleOnce()
			}
		}
	}()
}

func (s *Sampler) Close() {
	s.once.Do(func() { close(s.stopCh) })
}

func (s *Sampler) Latest() model.HostMetrics {
	s.mu.RLock()
	m := s.latest
	s.mu.RUnlock()
	if m.CollectedAt.IsZero() {
		s.sampleOnce()
		s.mu.RLock()
		m = s.latest
		s.mu.RUnlock()
	}
	return m
}

func (s *Sampler) History() []model.HistoryPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.HistoryPoint, len(s.history))
	copy(out, s.history)
	return out
}

func (s *Sampler) sampleOnce() {
	m := Collect()
	pt := model.HistoryPoint{
		Timestamp:   m.CollectedAt,
		CPUPercent:  m.CPUPercent,
		MemPercent:  m.MemPercent,
		DiskPercent: m.DiskPercent,
		Load1:       m.Load1,
	}
	s.mu.Lock()
	s.latest = m
	if len(s.history) >= maxHistoryPoints {
		copy(s.history, s.history[1:])
		s.history[maxHistoryPoints-1] = pt
	} else {
		s.history = append(s.history, pt)
	}
	s.mu.Unlock()
}

// Collect returns real host telemetry on both macOS and Linux using pure stdlib and short-timeout commands.
func Collect() model.HostMetrics {
	m := model.HostMetrics{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		CPUCores:    runtime.NumCPU(),
		Interfaces:  collectInterfaces(),
		Ports:       CheckListeningPorts(),
		CollectedAt: time.Now().UTC(),
	}
	if h, err := os.Hostname(); err == nil {
		m.Hostname = h
	}
	if runtime.GOOS == "darwin" {
		collectDarwin(&m)
	} else {
		collectLinux(&m)
	}
	collectDisk(&m)
	if m.Load1 > 0 && m.CPUCores > 0 {
		pct := (m.Load1 / float64(m.CPUCores)) * 100
		if pct > 100 {
			pct = 100
		}
		m.CPUPercent = round2(pct)
	}
	if m.MemTotalBytes > 0 {
		m.MemPercent = round2(float64(m.MemUsedBytes) / float64(m.MemTotalBytes) * 100)
	}
	if m.DiskTotalBytes > 0 {
		m.DiskPercent = round2(float64(m.DiskUsedBytes) / float64(m.DiskTotalBytes) * 100)
	}
	return m
}

func runShort(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func collectDarwin(m *model.HostMetrics) {
	if out := runShort("uname", "-r"); out != "" {
		m.Kernel = out
	}
	if out := runShort("sysctl", "-n", "hw.memsize"); out != "" {
		if total, err := strconv.ParseUint(out, 10, 64); err == nil {
			m.MemTotalBytes = total
		}
	}
	if out := runShort("sysctl", "-n", "vm.loadavg"); out != "" {
		fields := strings.Fields(strings.Trim(out, "{} "))
		if len(fields) >= 3 {
			m.Load1, _ = strconv.ParseFloat(fields[0], 64)
			m.Load5, _ = strconv.ParseFloat(fields[1], 64)
			m.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}
	if out := runShort("sysctl", "-n", "kern.boottime"); out != "" {
		if idx := strings.Index(out, "sec = "); idx >= 0 {
			rest := out[idx+6:]
			if comma := strings.IndexByte(rest, ','); comma > 0 {
				if sec, err := strconv.ParseInt(strings.TrimSpace(rest[:comma]), 10, 64); err == nil && sec > 0 {
					m.UptimeSeconds = time.Now().Unix() - sec
				}
			}
		}
	}
	if out := runShort("vm_stat"); out != "" {
		var pageSize uint64 = 4096
		var active, wired, compressed uint64
		sc := bufio.NewScanner(strings.NewReader(out))
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(line, "page size of ") {
				parts := strings.Fields(line)
				for i, p := range parts {
					if p == "of" && i+1 < len(parts) {
						if ps, err := strconv.ParseUint(parts[i+1], 10, 64); err == nil {
							pageSize = ps
						}
					}
				}
				continue
			}
			val := parseVMStatLine(line)
			switch {
			case strings.HasPrefix(line, "Pages active:"):
				active = val
			case strings.HasPrefix(line, "Pages wired down:"):
				wired = val
			case strings.HasPrefix(line, "Pages occupied by compressor:"):
				compressed = val
			}
		}
		used := (active + wired + compressed) * pageSize
		if m.MemTotalBytes > 0 && used > m.MemTotalBytes {
			used = m.MemTotalBytes
		}
		m.MemUsedBytes = used
	}
}

func parseVMStatLine(line string) uint64 {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return 0
	}
	num := strings.TrimSuffix(strings.TrimSpace(parts[1]), ".")
	v, _ := strconv.ParseUint(num, 10, 64)
	return v
}

func collectLinux(m *model.HostMetrics) {
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		m.Kernel = strings.TrimSpace(string(raw))
	}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if up, err := strconv.ParseFloat(fields[0], 64); err == nil {
				m.UptimeSeconds = int64(up)
			}
		}
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			m.Load1, _ = strconv.ParseFloat(fields[0], 64)
			m.Load5, _ = strconv.ParseFloat(fields[1], 64)
			m.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var totalKB, availKB, freeKB, bufKB, cachedKB uint64
		sc := bufio.NewScanner(strings.NewReader(string(raw)))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 {
				continue
			}
			val, _ := strconv.ParseUint(fields[1], 10, 64)
			switch fields[0] {
			case "MemTotal:":
				totalKB = val
			case "MemAvailable:":
				availKB = val
			case "MemFree:":
				freeKB = val
			case "Buffers:":
				bufKB = val
			case "Cached:":
				cachedKB = val
			}
		}
		m.MemTotalBytes = totalKB * 1024
		if availKB > 0 {
			if totalKB >= availKB {
				m.MemUsedBytes = (totalKB - availKB) * 1024
			}
		} else if totalKB >= freeKB+bufKB+cachedKB {
			m.MemUsedBytes = (totalKB - freeKB - bufKB - cachedKB) * 1024
		}
	}
}

func collectDisk(m *model.HostMetrics) {
	out := runShort("df", "-kP", "/")
	if out == "" {
		return
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 2 {
		return
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 4 {
		return
	}
	totalKB, _ := strconv.ParseUint(fields[1], 10, 64)
	usedKB, _ := strconv.ParseUint(fields[2], 10, 64)
	m.DiskTotalBytes = totalKB * 1024
	m.DiskUsedBytes = usedKB * 1024
}

func collectInterfaces() []model.NetInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []model.NetInterface{}
	}
	out := make([]model.NetInterface, 0, len(ifaces))
	for _, inf := range ifaces {
		if inf.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := inf.Addrs()
		var list []string
		for _, a := range addrs {
			list = append(list, a.String())
		}
		if len(list) == 0 {
			continue
		}
		out = append(out, model.NetInterface{
			Name:      inf.Name,
			Addresses: list,
			Up:        inf.Flags&net.FlagUp != 0,
		})
	}
	return out
}

func CheckListeningPorts() []model.ListeningPort {
	out := runShort("lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
	if out == "" {
		return []model.ListeningPort{}
	}
	seen := make(map[string]bool)
	var ports []model.ListeningPort
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		proc := fields[0]
		pid, _ := strconv.Atoi(fields[1])
		name := fields[len(fields)-2]
		if !strings.Contains(name, ":") {
			name = fields[len(fields)-1]
		}
		idx := strings.LastIndex(name, ":")
		if idx < 0 {
			continue
		}
		addr := name[:idx]
		portNum, err := strconv.Atoi(name[idx+1:])
		if err != nil || portNum <= 0 {
			continue
		}
		key := fmt.Sprintf("%s:%d:%s", addr, portNum, proc)
		if seen[key] {
			continue
		}
		seen[key] = true
		ports = append(ports, model.ListeningPort{
			Proto:   "tcp",
			Address: addr,
			Port:    portNum,
			Process: proc,
			PID:     pid,
		})
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
	if len(ports) > 32 {
		ports = ports[:32]
	}
	return ports
}

// BuildAttention constructs an exception-first queue inspired by Cockpit's HealthCard.
func BuildAttention(
	metrics model.HostMetrics,
	sites []model.Site,
	stacks []model.Stack,
	drift []model.DriftItem,
	pendingPlans int,
	deadman model.DeadmanStatus,
	bindAddr string,
) []model.AttentionItem {
	items := make([]model.AttentionItem, 0, 8)
	if deadman.Active {
		items = append(items, model.AttentionItem{
			ID:          "firewall-deadman",
			Severity:    "critical",
			Category:    "firewall",
			Title:       "防火墙防失联倒计时生效中",
			Detail:      fmt.Sprintf("剩余 %d 秒未确认将自动回滚上一版规则（%s）", deadman.RemainingSeconds, deadman.Summary),
			ActionLabel: "前往确认",
			ActionRoute: "firewall",
		})
	}
	if pendingPlans > 0 {
		items = append(items, model.AttentionItem{
			ID:          "pending-plans",
			Severity:    "warning",
			Category:    "plans",
			Title:       fmt.Sprintf("有 %d 个 AI/MCP 变更提案待审批", pendingPlans),
			Detail:      "提案不会自动修改服务器，请审阅统一 Diff 与等效命令后决定是否批准执行。",
			ActionLabel: "审阅提案",
			ActionRoute: "plans",
		})
	}
	if len(drift) > 0 {
		items = append(items, model.AttentionItem{
			ID:          "config-drift",
			Severity:    "warning",
			Category:    "drift",
			Title:       fmt.Sprintf("检测到 %d 处配置漂移", len(drift)),
			Detail:      "磁盘文件与面板最后记录的 SHA-256 不一致（可能通过 SSH 手动修改），可选择采纳或回滚。",
			ActionLabel: "查看差异",
			ActionRoute: "backups",
		})
	}
	if IsNonLoopbackBind(bindAddr) {
		items = append(items, model.AttentionItem{
			ID:          "bind-warning",
			Severity:    "warning",
			Category:    "security",
			Title:       "控制面监听于非回环地址",
			Detail:      fmt.Sprintf("当前绑定 %s；建议保持 127.0.0.1 并通过 SSH 隧道、Tailscale 或 WireGuard 访问。", bindAddr),
			ActionLabel: "安全设置",
			ActionRoute: "security",
		})
	}
	if metrics.DiskPercent >= 85 {
		sev := "warning"
		if metrics.DiskPercent >= 95 {
			sev = "critical"
		}
		items = append(items, model.AttentionItem{
			ID:          "disk-high",
			Severity:    sev,
			Category:    "host",
			Title:       fmt.Sprintf("根分区磁盘占用 %.1f%%", metrics.DiskPercent),
			Detail:      "建议清理旧镜像或备份归档，避免影响日志写入与数据库运行。",
			ActionLabel: "排查日志",
			ActionRoute: "ops",
		})
	}
	if metrics.MemPercent >= 90 {
		items = append(items, model.AttentionItem{
			ID:          "mem-high",
			Severity:    "warning",
			Category:    "host",
			Title:       fmt.Sprintf("内存占用 %.1f%%", metrics.MemPercent),
			Detail:      "系统可用内存偏低，请检查异常容器或进程。",
			ActionLabel: "查看应用",
			ActionRoute: "stacks",
		})
	}
	for _, st := range stacks {
		if st.Enabled && (st.Status == "error" || st.Status == "unhealthy") {
			items = append(items, model.AttentionItem{
				ID:          "stack-" + st.Name,
				Severity:    "critical",
				Category:    "stack",
				Title:       fmt.Sprintf("应用 %s 状态异常 (%s)", st.Name, st.Status),
				Detail:      "建议查看实时日志或回滚 Compose 配置。",
				ActionLabel: "排查应用",
				ActionRoute: "stacks",
			})
		}
	}
	_ = sites
	return items
}

func IsNonLoopbackBind(bindAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(bindAddr))
	if err != nil {
		host = strings.TrimSpace(bindAddr)
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	ip := net.ParseIP(host)
	return ip == nil || !ip.IsLoopback()
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
