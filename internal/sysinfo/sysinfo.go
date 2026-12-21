package sysinfo

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

const (
	tier1Cap = 120 // ~5 min @ 2.5-3s
	tier2Cap = 60  // 1h @ 1m
	tier3Cap = 144 // 24h @ 10m
)

// DeltaTracker computes per-second rates or diffs across monotonic counter snapshots.
type DeltaTracker[K comparable] struct {
	mu   sync.Mutex
	prev map[K]counterSnap
}

type counterSnap struct {
	val uint64
	at  time.Time
}

func NewDeltaTracker[K comparable]() *DeltaTracker[K] {
	return &DeltaTracker[K]{prev: make(map[K]counterSnap)}
}

// Rate records val at timestamp at and returns bytes/units per second since the prior sample.
func (dt *DeltaTracker[K]) Rate(key K, val uint64, at time.Time) uint64 {
	dt.mu.Lock()
	defer dt.mu.Unlock()
	p, ok := dt.prev[key]
	dt.prev[key] = counterSnap{val: val, at: at}
	if !ok || val < p.val {
		return 0
	}
	elapsed := at.Sub(p.at).Seconds()
	if elapsed <= 0.05 {
		return 0
	}
	return uint64(float64(val-p.val) / elapsed)
}

type cpuTick struct {
	busy  uint64
	total uint64
}

type staticHost struct {
	once          sync.Once
	hostname      string
	kernel        string
	cpuCores      int
	memTotalBytes uint64
	bootTimeUnix  int64
}

// Sampler caches host telemetry in memory with a compact 3-tier ring buffer (1m/10m/1h/6h/24h, <60 KB RAM).
type Sampler struct {
	mu        sync.RWMutex
	latest    model.HostMetrics
	tierLive  []model.MetricPoint
	tier1m    []model.MetricPoint
	tier10m   []model.MetricPoint
	accum1m   []model.MetricPoint
	accum10m  []model.MetricPoint
	last1mAt  time.Time
	last10mAt time.Time

	started  bool
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	static     staticHost
	prevCPU    map[string]cpuTick
	netDelta   *DeltaTracker[string]
	diskDelta  *DeltaTracker[string]
	portsAt    time.Time
	portsCache []model.ListeningPort
	swapAt     time.Time
	swapTotal  uint64
	swapUsed   uint64
}

func NewSampler() *Sampler {
	return &Sampler{
		tierLive:  make([]model.MetricPoint, 0, tier1Cap),
		tier1m:    make([]model.MetricPoint, 0, tier2Cap),
		tier10m:   make([]model.MetricPoint, 0, tier3Cap),
		stopCh:    make(chan struct{}),
		prevCPU:   make(map[string]cpuTick),
		netDelta:  NewDeltaTracker[string](),
		diskDelta: NewDeltaTracker[string](),
	}
}

func (s *Sampler) Start(interval time.Duration) {
	if interval < time.Second {
		interval = 3 * time.Second
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	s.sampleOnce()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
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
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.wg.Wait()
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

func (s *Sampler) History() []model.MetricPoint {
	return s.HistoryRange("10m")
}

// HistoryRange returns bounded metric points for "1m", "10m", "1h", "6h", or "24h".
func (s *Sampler) HistoryRange(rng string) []model.MetricPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	switch rng {
	case "1m":
		return tailSlice(s.tierLive, 24)
	case "10m", "5m":
		return clonePoints(s.tierLive)
	case "1h":
		if len(s.tier1m) > 0 {
			return clonePoints(s.tier1m)
		}
		return clonePoints(s.tierLive)
	case "6h":
		if len(s.tier10m) > 0 {
			return tailSlice(s.tier10m, 36)
		}
		if len(s.tier1m) > 0 {
			return clonePoints(s.tier1m)
		}
		return clonePoints(s.tierLive)
	case "24h":
		if len(s.tier10m) > 0 {
			return clonePoints(s.tier10m)
		}
		if len(s.tier1m) > 0 {
			return clonePoints(s.tier1m)
		}
		return clonePoints(s.tierLive)
	default:
		return clonePoints(s.tierLive)
	}
}

func (s *Sampler) initStatic() {
	s.static.once.Do(func() {
		s.static.cpuCores = runtime.NumCPU()
		if h, err := os.Hostname(); err == nil {
			s.static.hostname = h
		}
		if runtime.GOOS == "darwin" {
			s.static.kernel = runShort("uname", "-r")
			if out := runShort("sysctl", "-n", "hw.memsize"); out != "" {
				if total, err := strconv.ParseUint(out, 10, 64); err == nil {
					s.static.memTotalBytes = total
				}
			}
			if out := runShort("sysctl", "-n", "kern.boottime"); out != "" {
				if idx := strings.Index(out, "sec = "); idx >= 0 {
					rest := out[idx+6:]
					if comma := strings.IndexByte(rest, ','); comma > 0 {
						if sec, err := strconv.ParseInt(strings.TrimSpace(rest[:comma]), 10, 64); err == nil && sec > 0 {
							s.static.bootTimeUnix = sec
						}
					}
				}
			}
		} else {
			if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
				s.static.kernel = strings.TrimSpace(string(raw))
			}
			// Respect LXC/Docker cgroup CPU quota if smaller than host cores.
			if c := detectCgroupCPUCores(); c > 0 && c < s.static.cpuCores {
				s.static.cpuCores = c
			}
		}
	})
}

func (s *Sampler) sampleOnce() {
	s.initStatic()
	now := time.Now().UTC()
	m := model.HostMetrics{
		Hostname:      s.static.hostname,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Kernel:        s.static.kernel,
		CPUCores:      s.static.cpuCores,
		MemTotalBytes: s.static.memTotalBytes,
		Interfaces:    collectInterfaces(),
		CollectedAt:   now,
	}

	if runtime.GOOS == "darwin" {
		s.collectDarwin(&m, now)
	} else {
		s.collectLinux(&m, now)
	}
	collectDiskStatfs(&m, "/")

	// Throttle listening port discovery (lsof is expensive on macOS).
	s.mu.RLock()
	needPorts := s.portsAt.IsZero() || now.Sub(s.portsAt) >= 15*time.Second
	cachedPorts := s.portsCache
	s.mu.RUnlock()
	if needPorts {
		cachedPorts = CheckListeningPorts()
		s.mu.Lock()
		s.portsCache = cachedPorts
		s.portsAt = now
		s.mu.Unlock()
	}
	m.Ports = cachedPorts

	if m.MemTotalBytes > 0 {
		m.MemPercent = round2(float64(m.MemUsedBytes) / float64(m.MemTotalBytes) * 100)
	}
	if m.DiskTotalBytes > 0 {
		m.DiskPercent = round2(float64(m.DiskUsedBytes) / float64(m.DiskTotalBytes) * 100)
	}

	pt := model.MetricPoint{
		Timestamp:    now,
		CPUPercent:   m.CPUPercent,
		MemPercent:   m.MemPercent,
		DiskPercent:  m.DiskPercent,
		Load1:        m.Load1,
		NetRxBPS:     m.NetRxBPS,
		NetTxBPS:     m.NetTxBPS,
		DiskReadBPS:  m.DiskReadBPS,
		DiskWriteBPS: m.DiskWriteBPS,
	}

	s.mu.Lock()
	s.latest = m
	s.tierLive = pushRing(s.tierLive, pt, tier1Cap)
	s.accum1m = append(s.accum1m, pt)
	if s.last1mAt.IsZero() || now.Sub(s.last1mAt) >= time.Minute {
		s.last1mAt = now
		avg := averagePoints(s.accum1m, now)
		s.accum1m = s.accum1m[:0]
		s.tier1m = pushRing(s.tier1m, avg, tier2Cap)
		s.accum10m = append(s.accum10m, avg)
		if s.last10mAt.IsZero() || now.Sub(s.last10mAt) >= 10*time.Minute {
			s.last10mAt = now
			s.tier10m = pushRing(s.tier10m, averagePoints(s.accum10m, now), tier3Cap)
			s.accum10m = s.accum10m[:0]
		}
	}
	s.mu.Unlock()
}

// Collect returns an immediate host telemetry snapshot.
func Collect() model.HostMetrics {
	s := NewSampler()
	s.sampleOnce()
	return s.latest
}

func (s *Sampler) collectDarwin(m *model.HostMetrics, now time.Time) {
	if s.static.bootTimeUnix > 0 {
		m.UptimeSeconds = now.Unix() - s.static.bootTimeUnix
	}
	if out := runShort("sysctl", "-n", "vm.loadavg"); out != "" {
		fields := strings.Fields(strings.Trim(out, "{} "))
		if len(fields) >= 3 {
			m.Load1, _ = strconv.ParseFloat(fields[0], 64)
			m.Load5, _ = strconv.ParseFloat(fields[1], 64)
			m.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}
	// Real aggregate CPU% estimate from `ps -A -o %cpu` (fast, avoids blocking top).
	if out := runShort("ps", "-A", "-o", "%cpu="); out != "" && m.CPUCores > 0 {
		var sum float64
		for _, line := range strings.Split(out, "\n") {
			if v, err := strconv.ParseFloat(strings.TrimSpace(line), 64); err == nil {
				sum += v
			}
		}
		pct := sum / float64(m.CPUCores)
		if pct > 100 {
			pct = 100
		}
		m.CPUPercent = round2(pct)
		m.CPUIsEstimate = true
	} else if m.Load1 > 0 && m.CPUCores > 0 {
		pct := (m.Load1 / float64(m.CPUCores)) * 100
		if pct > 100 {
			pct = 100
		}
		m.CPUPercent = round2(pct)
		m.CPUIsEstimate = true
	}

	if out := runShort("vm_stat"); out != "" {
		var pageSize uint64 = 4096
		var active, wired, compressed, free, inactive uint64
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
			case strings.HasPrefix(line, "Pages free:"):
				free = val
			case strings.HasPrefix(line, "Pages inactive:"):
				inactive = val
			}
		}
		used := (active + wired + compressed) * pageSize
		if m.MemTotalBytes > 0 && used > m.MemTotalBytes {
			used = m.MemTotalBytes
		}
		m.MemUsedBytes = used
		m.MemAvailableBytes = (free + inactive) * pageSize
	}

	// Swap usage refreshes every 30s.
	if s.swapAt.IsZero() || now.Sub(s.swapAt) >= 30*time.Second {
		if out := runShort("sysctl", "-n", "vm.swapusage"); out != "" {
			s.swapTotal, s.swapUsed = parseDarwinSwap(out)
		}
		s.swapAt = now
	}
	m.SwapTotalBytes = s.swapTotal
	m.SwapUsedBytes = s.swapUsed

	// Network RX/TX counters via netstat -ibn.
	if out := runShort("netstat", "-ibn"); out != "" {
		counters := parseDarwinNetstat(out)
		var totalRx, totalTx uint64
		for i := range m.Interfaces {
			if c, ok := counters[m.Interfaces[i].Name]; ok {
				m.Interfaces[i].RxBytes = c[0]
				m.Interfaces[i].TxBytes = c[1]
				m.Interfaces[i].RxBPS = s.netDelta.Rate("rx:"+m.Interfaces[i].Name, c[0], now)
				m.Interfaces[i].TxBPS = s.netDelta.Rate("tx:"+m.Interfaces[i].Name, c[1], now)
				totalRx += m.Interfaces[i].RxBPS
				totalTx += m.Interfaces[i].TxBPS
			}
		}
		m.NetRxBPS = totalRx
		m.NetTxBPS = totalTx
	}
}

func (s *Sampler) collectLinux(m *model.HostMetrics, now time.Time) {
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
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		ticks := parseProcStat(string(raw))
		s.mu.Lock()
		if agg, ok := ticks["cpu"]; ok {
			if prev, had := s.prevCPU["cpu"]; had && agg.total > prev.total && agg.busy >= prev.busy {
				dt := float64(agg.total - prev.total)
				db := float64(agg.busy - prev.busy)
				m.CPUPercent = round2(min(db/dt*100, 100))
			}
		}
		var perCore []float64
		for idx := 0; idx < max(m.CPUCores, 256); idx++ {
			k := fmt.Sprintf("cpu%d", idx)
			cur, ok := ticks[k]
			if !ok {
				break
			}
			var pct float64
			if prev, had := s.prevCPU[k]; had && cur.total > prev.total && cur.busy >= prev.busy {
				db := float64(cur.busy - prev.busy)
				pct = round2(min(db/float64(cur.total-prev.total)*100, 100))
			}
			perCore = append(perCore, pct)
		}
		s.prevCPU = ticks
		s.mu.Unlock()
		m.PerCoreCPU = perCore
		m.CPUIsEstimate = false
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		mi := parseProcMeminfo(string(raw))
		m.MemTotalBytes = mi.total
		m.MemUsedBytes = mi.used
		m.MemAvailableBytes = mi.avail
		m.SwapTotalBytes = mi.swapTotal
		m.SwapUsedBytes = mi.swapUsed
	}
	if raw, err := os.ReadFile("/proc/net/dev"); err == nil {
		counters := parseProcNetDev(string(raw))
		var totalRx, totalTx uint64
		for i := range m.Interfaces {
			if c, ok := counters[m.Interfaces[i].Name]; ok {
				m.Interfaces[i].RxBytes = c[0]
				m.Interfaces[i].TxBytes = c[1]
				m.Interfaces[i].RxBPS = s.netDelta.Rate("rx:"+m.Interfaces[i].Name, c[0], now)
				m.Interfaces[i].TxBPS = s.netDelta.Rate("tx:"+m.Interfaces[i].Name, c[1], now)
				totalRx += m.Interfaces[i].RxBPS
				totalTx += m.Interfaces[i].TxBPS
			}
		}
		m.NetRxBPS = totalRx
		m.NetTxBPS = totalTx
	}
	if raw, err := os.ReadFile("/proc/diskstats"); err == nil {
		rBytes, wBytes := parseProcDiskstats(string(raw))
		m.DiskReadBPS = s.diskDelta.Rate("read", rBytes, now)
		m.DiskWriteBPS = s.diskDelta.Rate("write", wBytes, now)
	}
}

func collectDiskStatfs(m *model.HostMetrics, path string) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bavail * bsize
	m.DiskTotalBytes = total
	if total >= free {
		m.DiskUsedBytes = total - free
	}
	if st.Files > 0 && st.Files >= st.Ffree {
		m.DiskInodePercent = round2(float64(st.Files-st.Ffree) / float64(st.Files) * 100)
	}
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

// CheckListeningPorts uses pure-Go /proc/net/tcp{,6} on Linux (no lsof needed on Alpine!)
// and lsof on macOS.
func CheckListeningPorts() []model.ListeningPort {
	if runtime.GOOS == "linux" {
		var ports []model.ListeningPort
		seen := make(map[string]bool)
		for _, pair := range [][2]string{{"tcp", "/proc/net/tcp"}, {"tcp6", "/proc/net/tcp6"}} {
			raw, err := os.ReadFile(pair[1])
			if err != nil {
				continue
			}
			for _, p := range parseProcNetTCP(string(raw), pair[0]) {
				k := fmt.Sprintf("%s:%s:%d", p.Proto, p.Address, p.Port)
				if !seen[k] {
					seen[k] = true
					ports = append(ports, p)
				}
			}
		}
		if len(ports) > 0 {
			sort.Slice(ports, func(i, j int) bool { return ports[i].Port < ports[j].Port })
			if len(ports) > 64 {
				ports = ports[:64]
			}
			return ports
		}
	}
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
	if len(ports) > 64 {
		ports = ports[:64]
	}
	return ports
}

// ---- Process inspection & safe signaling ----

// ListProcesses returns top host processes sorted by "cpu" or "mem".
func ListProcesses(limit int, sortBy string) ([]model.ProcessInfo, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var procs []model.ProcessInfo
	if runtime.GOOS == "linux" {
		procs = listProcessesLinux()
	}
	if len(procs) == 0 {
		out := runShort("ps", "-axo", "pid=,ppid=,user=,%cpu=,%mem=,rss=,stat=,comm=")
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) < 8 {
				continue
			}
			pid, err := strconv.Atoi(f[0])
			if err != nil {
				continue
			}
			ppid, _ := strconv.Atoi(f[1])
			cpu, _ := strconv.ParseFloat(f[3], 64)
			mem, _ := strconv.ParseFloat(f[4], 64)
			rssKB, _ := strconv.ParseUint(f[5], 10, 64)
			cmd := strings.Join(f[7:], " ")
			procs = append(procs, model.ProcessInfo{
				PID:        pid,
				PPID:       ppid,
				User:       f[2],
				Name:       filepath.Base(cmd),
				Command:    cmd,
				State:      f[6],
				CPUPercent: round2(cpu),
				MemPercent: round2(mem),
				RSSBytes:   rssKB * 1024,
			})
		}
	}
	switch strings.ToLower(sortBy) {
	case "mem", "memory", "rss":
		sort.Slice(procs, func(i, j int) bool { return procs[i].RSSBytes > procs[j].RSSBytes })
	default:
		sort.Slice(procs, func(i, j int) bool { return procs[i].CPUPercent > procs[j].CPUPercent })
	}
	if len(procs) > limit {
		procs = procs[:limit]
	}
	return procs, nil
}

// SignalProcess sends an allow-listed POSIX signal to a non-system process.
func SignalProcess(pid int, sigName string) error {
	if pid <= 1 {
		return errors.New("refusing to signal PID <= 1")
	}
	if pid == os.Getpid() {
		return errors.New("refusing to signal Keel process itself")
	}
	var sig syscall.Signal
	switch strings.ToUpper(strings.TrimSpace(sigName)) {
	case "TERM", "SIGTERM":
		sig = syscall.SIGTERM
	case "INT", "SIGINT":
		sig = syscall.SIGINT
	case "HUP", "SIGHUP":
		sig = syscall.SIGHUP
	case "KILL", "SIGKILL":
		sig = syscall.SIGKILL
	default:
		return fmt.Errorf("unsupported signal %q (allowed: SIGTERM, SIGINT, SIGHUP, SIGKILL)", sigName)
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(sig)
}

// ---- Locale-neutral Attention Queue ----

// BuildAttention constructs an exception-first queue with locale-neutral Code + Params
// alongside readable English fallback Title/Detail.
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
		rem := strconv.Itoa(deadman.RemainingSeconds)
		items = append(items, model.AttentionItem{
			ID:          "firewall-deadman",
			Code:        "firewall.deadman",
			Params:      map[string]string{"seconds": rem, "summary": deadman.Summary},
			Severity:    "critical",
			Category:    "firewall",
			Title:       "Firewall deadman countdown active",
			Detail:      fmt.Sprintf("Auto-rollback in %ss unless confirmed (%s)", rem, deadman.Summary),
			ActionLabel: "Confirm rules",
			ActionRoute: "firewall",
		})
	}
	if pendingPlans > 0 {
		cnt := strconv.Itoa(pendingPlans)
		items = append(items, model.AttentionItem{
			ID:          "pending-plans",
			Code:        "plans.pending",
			Params:      map[string]string{"count": cnt},
			Severity:    "warning",
			Category:    "plans",
			Title:       fmt.Sprintf("%d AI/MCP change plans awaiting approval", pendingPlans),
			Detail:      "Review unified diffs and equivalent commands before applying.",
			ActionLabel: "Review plans",
			ActionRoute: "plans",
		})
	}
	if len(drift) > 0 {
		cnt := strconv.Itoa(len(drift))
		items = append(items, model.AttentionItem{
			ID:          "config-drift",
			Code:        "drift.detected",
			Params:      map[string]string{"count": cnt},
			Severity:    "warning",
			Category:    "drift",
			Title:       fmt.Sprintf("%d configuration drift items detected", len(drift)),
			Detail:      "Disk files differ from last recorded SHA-256 checksums. Adopt or rollback.",
			ActionLabel: "Inspect drift",
			ActionRoute: "plans",
		})
	}
	if IsNonLoopbackBind(bindAddr) {
		items = append(items, model.AttentionItem{
			ID:          "bind-warning",
			Code:        "security.non_loopback_bind",
			Params:      map[string]string{"addr": bindAddr},
			Severity:    "warning",
			Category:    "security",
			Title:       "Control plane bound to non-loopback address",
			Detail:      fmt.Sprintf("Listening on %s; prefer 127.0.0.1 behind SSH tunnel or VPN.", bindAddr),
			ActionLabel: "Security settings",
			ActionRoute: "settings",
		})
	}
	if metrics.DiskPercent >= 85 {
		sev := "warning"
		if metrics.DiskPercent >= 95 {
			sev = "critical"
		}
		pct := fmt.Sprintf("%.1f", metrics.DiskPercent)
		items = append(items, model.AttentionItem{
			ID:          "disk-high",
			Code:        "host.disk_high",
			Params:      map[string]string{"percent": pct},
			Severity:    sev,
			Category:    "host",
			Title:       fmt.Sprintf("Root disk usage at %s%%", pct),
			Detail:      "Prune old container images, logs, or backup archives.",
			ActionLabel: "Inspect logs",
			ActionRoute: "logs",
		})
	}
	if metrics.DiskInodePercent >= 85 {
		pct := fmt.Sprintf("%.1f", metrics.DiskInodePercent)
		items = append(items, model.AttentionItem{
			ID:          "inode-high",
			Code:        "host.inode_high",
			Params:      map[string]string{"percent": pct},
			Severity:    "warning",
			Category:    "host",
			Title:       fmt.Sprintf("Root inode usage at %s%%", pct),
			Detail:      "Too many small files may block new writes before disk space runs out.",
			ActionLabel: "Inspect files",
			ActionRoute: "files",
		})
	}
	if metrics.MemPercent >= 90 {
		pct := fmt.Sprintf("%.1f", metrics.MemPercent)
		items = append(items, model.AttentionItem{
			ID:          "mem-high",
			Code:        "host.mem_high",
			Params:      map[string]string{"percent": pct},
			Severity:    "warning",
			Category:    "host",
			Title:       fmt.Sprintf("Memory usage at %s%%", pct),
			Detail:      "Available memory is low; inspect top processes or containers.",
			ActionLabel: "Processes",
			ActionRoute: "processes",
		})
	}
	for _, st := range stacks {
		if st.Enabled && (st.Status == "error" || st.Status == "unhealthy") {
			items = append(items, model.AttentionItem{
				ID:          "stack-" + st.Name,
				Code:        "stack.unhealthy",
				Params:      map[string]string{"name": st.Name, "status": st.Status},
				Severity:    "critical",
				Category:    "stack",
				Title:       fmt.Sprintf("Stack %s is %s", st.Name, st.Status),
				Detail:      "Check container logs or roll back Compose config.",
				ActionLabel: "Open stacks",
				ActionRoute: "stacks",
			})
		}
	}
	for _, site := range sites {
		if site.Enabled && site.LastProbe != nil && !site.LastProbe.OK && site.LastProbe.Error != "" {
			items = append(items, model.AttentionItem{
				ID:          "site-probe-" + site.Name,
				Code:        "site.probe_failed",
				Params:      map[string]string{"name": site.Name, "error": site.LastProbe.Error},
				Severity:    "warning",
				Category:    "site",
				Title:       fmt.Sprintf("Site %s upstream probe failed", site.Name),
				Detail:      site.LastProbe.Error,
				ActionLabel: "Open sites",
				ActionRoute: "sites",
			})
		}
	}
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

// ---- Pure-Go Parsers (exported in package for cross-platform golden tests) ----

func parseProcStat(raw string) map[string]cpuTick {
	out := make(map[string]cpuTick)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		var total, idle uint64
		for i := 1; i < len(fields); i++ {
			v, _ := strconv.ParseUint(fields[i], 10, 64)
			total += v
			if i == 4 || i == 5 { // idle + iowait
				idle += v
			}
		}
		busy := total
		if total >= idle {
			busy = total - idle
		}
		out[fields[0]] = cpuTick{busy: busy, total: total}
	}
	return out
}

type memInfo struct {
	total     uint64
	used      uint64
	avail     uint64
	swapTotal uint64
	swapUsed  uint64
}

func parseProcMeminfo(raw string) memInfo {
	var totalKB, availKB, freeKB, bufKB, cachedKB, swapTotalKB, swapFreeKB uint64
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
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
		case "SwapTotal:":
			swapTotalKB = val
		case "SwapFree:":
			swapFreeKB = val
		}
	}
	mi := memInfo{
		total:     totalKB * 1024,
		avail:     availKB * 1024,
		swapTotal: swapTotalKB * 1024,
	}
	if availKB > 0 && totalKB >= availKB {
		mi.used = (totalKB - availKB) * 1024
	} else if totalKB >= freeKB+bufKB+cachedKB {
		mi.used = (totalKB - freeKB - bufKB - cachedKB) * 1024
		mi.avail = (freeKB + bufKB + cachedKB) * 1024
	}
	if swapTotalKB >= swapFreeKB {
		mi.swapUsed = (swapTotalKB - swapFreeKB) * 1024
	}
	return mi
}

func parseProcNetDev(raw string) map[string][2]uint64 {
	out := make(map[string][2]uint64)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "lo" {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 9 {
			continue
		}
		rx, _ := strconv.ParseUint(f[0], 10, 64)
		tx, _ := strconv.ParseUint(f[8], 10, 64)
		out[name] = [2]uint64{rx, tx}
	}
	return out
}

func parseProcDiskstats(raw string) (readBytes, writeBytes uint64) {
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		name := f[2]
		if !isWholeDisk(name) {
			continue
		}
		rSec, _ := strconv.ParseUint(f[5], 10, 64)
		wSec, _ := strconv.ParseUint(f[9], 10, 64)
		readBytes += rSec * 512
		writeBytes += wSec * 512
	}
	return readBytes, writeBytes
}

func isWholeDisk(name string) bool {
	switch {
	case strings.HasPrefix(name, "sd") || strings.HasPrefix(name, "vd") || strings.HasPrefix(name, "xvd"):
		return len(name) == 3 || (len(name) == 4 && name[3] >= 'a' && name[3] <= 'z')
	case strings.HasPrefix(name, "nvme"):
		return strings.Contains(name, "n") && !strings.Contains(name, "p")
	case strings.HasPrefix(name, "mmcblk"):
		return !strings.Contains(name, "p")
	default:
		return false
	}
}

func parseProcNetTCP(raw, proto string) []model.ListeningPort {
	var out []model.ListeningPort
	lines := strings.Split(raw, "\n")
	for i := 1; i < len(lines); i++ {
		f := strings.Fields(lines[i])
		if len(f) < 4 || f[3] != "0A" { // 0x0A = TCP_LISTEN
			continue
		}
		addrHex, portHex, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseInt(portHex, 16, 32)
		if err != nil || port <= 0 {
			continue
		}
		out = append(out, model.ListeningPort{
			Proto:   proto,
			Address: decodeProcHexIP(addrHex),
			Port:    int(port),
		})
	}
	return out
}

func decodeProcHexIP(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return h
	}
	if len(b) == 4 {
		return fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
	}
	if len(b) == 16 {
		ip := make(net.IP, 16)
		for i := 0; i < 16; i += 4 {
			ip[i] = b[i+3]
			ip[i+1] = b[i+2]
			ip[i+2] = b[i+1]
			ip[i+3] = b[i]
		}
		return ip.String()
	}
	return h
}

func detectCgroupCPUCores() int {
	if raw, err := os.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) == 2 && f[0] != "max" {
			q, err1 := strconv.ParseFloat(f[0], 64)
			p, err2 := strconv.ParseFloat(f[1], 64)
			if err1 == nil && err2 == nil && q > 0 && p > 0 {
				n := int((q + p - 1) / p)
				if n > 0 {
					return n
				}
			}
		}
	}
	return 0
}

type passwdCacheState struct {
	mu      sync.Mutex
	modTime time.Time
	size    int64
	users   map[int]string
}

type procCPUSample struct {
	ticks     uint64
	startTime uint64
}

type procCPUState struct {
	mu      sync.Mutex
	at      time.Time
	samples map[int]procCPUSample
}

var (
	passwdCache passwdCacheState
	procCPU     procCPUState

	hostMemOnce  sync.Once
	hostMemTotal uint64
)

func getHostMemTotalLinux() uint64 {
	hostMemOnce.Do(func() {
		if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
			hostMemTotal = parseProcMeminfo(string(raw)).total
		}
	})
	return hostMemTotal
}

func lookupUserLinux(uid int) string {
	passwdCache.mu.Lock()
	defer passwdCache.mu.Unlock()
	if info, err := os.Stat("/etc/passwd"); err == nil {
		if passwdCache.users == nil || !info.ModTime().Equal(passwdCache.modTime) || info.Size() != passwdCache.size {
			if raw, rErr := os.ReadFile("/etc/passwd"); rErr == nil {
				passwdCache.users = parseEtcPasswd(string(raw))
				passwdCache.modTime = info.ModTime()
				passwdCache.size = info.Size()
			}
		}
	}
	if name, ok := passwdCache.users[uid]; ok {
		return name
	}
	return strconv.Itoa(uid)
}

func parseEtcPasswd(raw string) map[int]string {
	out := make(map[int]string)
	for len(raw) > 0 {
		line, rest, found := strings.Cut(raw, "\n")
		raw = rest
		if !found {
			raw = ""
		}
		if line == "" || line[0] == '#' {
			continue
		}
		parts := strings.SplitN(line, ":", 4)
		if len(parts) < 3 {
			continue
		}
		if uid, err := strconv.Atoi(parts[2]); err == nil {
			out[uid] = parts[0]
		}
	}
	return out
}

func parseProcPIDStat(raw string) (ticks uint64, startTime uint64, ok bool) {
	idx := strings.LastIndexByte(raw, ')')
	if idx < 0 || idx+2 >= len(raw) {
		return 0, 0, false
	}
	f := strings.Fields(raw[idx+2:])
	// After ") ", f[0]=state (field 3), f[11]=utime (field 14), f[12]=stime (field 15), f[19]=starttime (field 22).
	if len(f) <= 19 {
		return 0, 0, false
	}
	ut, err1 := strconv.ParseUint(f[11], 10, 64)
	st, err2 := strconv.ParseUint(f[12], 10, 64)
	start, err3 := strconv.ParseUint(f[19], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, false
	}
	return ut + st, start, true
}

func computeProcCPUPercent(now time.Time, prevAt time.Time, prev procCPUSample, hasPrev bool, cur procCPUSample) float64 {
	if !hasPrev || prevAt.IsZero() || cur.startTime != prev.startTime || cur.ticks < prev.ticks {
		return 0
	}
	elapsed := now.Sub(prevAt).Seconds()
	if elapsed <= 0.05 {
		return 0
	}
	// Linux USER_HZ (CLK_TCK) is 100 ticks/s on standard kernels.
	return round2(float64(cur.ticks-prev.ticks) / elapsed)
}

func listProcessesLinux() []model.ProcessInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	memTotal := getHostMemTotalLinux()
	now := time.Now()
	curSamples := make(map[int]procCPUSample, len(entries))

	procCPU.mu.Lock()
	prevAt := procCPU.at
	prevSamples := procCPU.samples
	procCPU.mu.Unlock()

	var out []model.ProcessInfo
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		statusRaw, sErr := os.ReadFile("/proc/" + e.Name() + "/status")
		if sErr != nil {
			continue
		}
		var p model.ProcessInfo
		p.PID = pid
		uid := -1
		rest := string(statusRaw)
		for len(rest) > 0 {
			line, next, found := strings.Cut(rest, "\n")
			rest = next
			if !found {
				rest = ""
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			v = strings.TrimSpace(v)
			switch k {
			case "Name":
				p.Name = v
			case "State":
				if f := strings.Fields(v); len(f) > 0 {
					p.State = f[0]
				}
			case "PPid":
				p.PPID, _ = strconv.Atoi(v)
			case "Uid":
				if f := strings.Fields(v); len(f) > 0 {
					if u, uErr := strconv.Atoi(f[0]); uErr == nil {
						uid = u
					}
				}
			case "Threads":
				p.Threads, _ = strconv.Atoi(v)
			case "VmRSS":
				if f := strings.Fields(v); len(f) > 0 {
					kb, _ := strconv.ParseUint(f[0], 10, 64)
					p.RSSBytes = kb * 1024
				}
			}
		}
		if uid >= 0 {
			p.User = lookupUserLinux(uid)
		}
		if memTotal > 0 && p.RSSBytes > 0 {
			p.MemPercent = round2(float64(p.RSSBytes) / float64(memTotal) * 100)
		}
		if statRaw, stErr := os.ReadFile("/proc/" + e.Name() + "/stat"); stErr == nil {
			if ticks, startTime, ok := parseProcPIDStat(string(statRaw)); ok {
				cur := procCPUSample{ticks: ticks, startTime: startTime}
				curSamples[pid] = cur
				prev, had := prevSamples[pid]
				p.CPUPercent = computeProcCPUPercent(now, prevAt, prev, had, cur)
			}
		}
		if cmdRaw, cErr := os.ReadFile("/proc/" + e.Name() + "/cmdline"); cErr == nil && len(cmdRaw) > 0 {
			p.Command = strings.TrimSpace(strings.ReplaceAll(string(cmdRaw), "\x00", " "))
		} else {
			p.Command = p.Name
		}
		out = append(out, p)
	}

	// Only advance baseline if sufficient wall time elapsed so rapid back-to-back calls still yield deltas.
	procCPU.mu.Lock()
	if procCPU.at.IsZero() || now.Sub(procCPU.at).Seconds() > 0.05 {
		procCPU.at = now
		procCPU.samples = curSamples
	}
	procCPU.mu.Unlock()
	return out
}

func parseDarwinNetstat(raw string) map[string][2]uint64 {
	out := make(map[string][2]uint64)
	lines := strings.Split(raw, "\n")
	for i := 1; i < len(lines); i++ {
		f := strings.Fields(lines[i])
		if len(f) < 9 {
			continue
		}
		name := f[0]
		if strings.HasPrefix(name, "lo") || !strings.Contains(f[2], "Link#") {
			continue
		}
		// macOS netstat -ibn Link# row: with MAC (10+ cols) vs without MAC e.g. utun (9 cols).
		ibIdx, obIdx := 6, 9
		if len(f) < 10 || !strings.Contains(f[3], ":") {
			ibIdx, obIdx = 5, 8
		}
		if obIdx >= len(f) {
			continue
		}
		ib, err1 := strconv.ParseUint(f[ibIdx], 10, 64)
		ob, err2 := strconv.ParseUint(f[obIdx], 10, 64)
		if err1 == nil && err2 == nil {
			out[name] = [2]uint64{ib, ob}
		}
	}
	return out
}

func parseDarwinSwap(raw string) (total, used uint64) {
	// Example: total = 2048.00M  used = 512.25M  free = 1535.75M  (encrypted)
	parseMB := func(label string) uint64 {
		idx := strings.Index(raw, label)
		if idx < 0 {
			return 0
		}
		fields := strings.Fields(raw[idx+len(label):])
		if len(fields) == 0 {
			return 0
		}
		s := fields[0]
		mult := 1.0
		switch {
		case strings.HasSuffix(s, "G"):
			mult = 1024 * 1024 * 1024
			s = strings.TrimSuffix(s, "G")
		case strings.HasSuffix(s, "M"):
			mult = 1024 * 1024
			s = strings.TrimSuffix(s, "M")
		case strings.HasSuffix(s, "K"):
			mult = 1024
			s = strings.TrimSuffix(s, "K")
		}
		v, _ := strconv.ParseFloat(s, 64)
		return uint64(v * mult)
	}
	return parseMB("total ="), parseMB("used =")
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

func runShort(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func pushRing(s []model.MetricPoint, pt model.MetricPoint, capMax int) []model.MetricPoint {
	if len(s) >= capMax {
		copy(s, s[1:])
		s[capMax-1] = pt
		return s
	}
	return append(s, pt)
}

func clonePoints(src []model.MetricPoint) []model.MetricPoint {
	out := make([]model.MetricPoint, len(src))
	copy(out, src)
	return out
}

func tailSlice(src []model.MetricPoint, n int) []model.MetricPoint {
	if len(src) <= n {
		return clonePoints(src)
	}
	return clonePoints(src[len(src)-n:])
}

func averagePoints(pts []model.MetricPoint, ts time.Time) model.MetricPoint {
	if len(pts) == 0 {
		return model.MetricPoint{Timestamp: ts}
	}
	var out model.MetricPoint
	out.Timestamp = ts
	var rx, tx, dr, dw uint64
	for _, p := range pts {
		out.CPUPercent += p.CPUPercent
		out.MemPercent += p.MemPercent
		out.DiskPercent += p.DiskPercent
		out.Load1 += p.Load1
		rx += p.NetRxBPS
		tx += p.NetTxBPS
		dr += p.DiskReadBPS
		dw += p.DiskWriteBPS
	}
	n := float64(len(pts))
	nu := uint64(len(pts))
	out.CPUPercent = round2(out.CPUPercent / n)
	out.MemPercent = round2(out.MemPercent / n)
	out.DiskPercent = round2(out.DiskPercent / n)
	out.Load1 = round2(out.Load1 / n)
	out.NetRxBPS = rx / nu
	out.NetTxBPS = tx / nu
	out.DiskReadBPS = dr / nu
	out.DiskWriteBPS = dw / nu
	return out
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
