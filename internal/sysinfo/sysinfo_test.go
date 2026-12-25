package sysinfo

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

func TestCollectAndAttention(t *testing.T) {
	m := Collect()
	if m.Hostname == "" || m.CPUCores <= 0 || m.MemTotalBytes == 0 || m.DiskTotalBytes == 0 {
		t.Fatalf("expected real host metrics, got %+v", m)
	}
	if !IsNonLoopbackBind("0.0.0.0:8090") {
		t.Fatal("expected 0.0.0.0:8090 to be non-loopback")
	}
	if IsNonLoopbackBind("127.0.0.1:8090") {
		t.Fatal("expected 127.0.0.1:8090 to be loopback")
	}
	items := BuildAttention(
		model.HostMetrics{DiskPercent: 96, DiskInodePercent: 91, MemPercent: 92},
		[]model.Site{{Name: "web", Enabled: true, LastProbe: &model.ProbeResult{OK: false, Error: "conn refused"}}},
		[]model.Stack{{Name: "api", Enabled: true, Status: "unhealthy"}},
		[]model.DriftItem{{Path: "sites/a.json"}},
		2,
		model.DeadmanStatus{Active: true, RemainingSeconds: 30, Summary: "test"},
		"0.0.0.0:8090",
	)
	if len(items) < 8 {
		t.Fatalf("expected >=8 attention items, got %d: %+v", len(items), items)
	}
	byCode := make(map[string]model.AttentionItem, len(items))
	for _, it := range items {
		if it.Code == "" {
			t.Errorf("expected locale-neutral Code on attention item %+v", it)
		}
		byCode[it.Code] = it
	}
	if byCode["drift.detected"].ActionRoute != "plans?tab=drift" {
		t.Fatalf("expected drift.detected ActionRoute=plans?tab=drift, got %q", byCode["drift.detected"].ActionRoute)
	}
	if byCode["stack.unhealthy"].ActionRoute != "containers" {
		t.Fatalf("expected stack.unhealthy ActionRoute=containers, got %q", byCode["stack.unhealthy"].ActionRoute)
	}
}

func TestDeltaTrackerAndLinuxParsers(t *testing.T) {
	dt := NewDeltaTracker[string]()
	t0 := time.Now()
	if r := dt.Rate("eth0", 1000, t0); r != 0 {
		t.Fatalf("expected 0 initial rate, got %d", r)
	}
	if r := dt.Rate("eth0", 3000, t0.Add(2*time.Second)); r != 1000 {
		t.Fatalf("expected 1000 B/s, got %d", r)
	}
	// Counter reset must not underflow.
	if r := dt.Rate("eth0", 100, t0.Add(4*time.Second)); r != 0 {
		t.Fatalf("expected 0 on counter wrap, got %d", r)
	}

	ticks := parseProcStat("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0 0 0\n")
	if ticks["cpu"].total != 1000 || ticks["cpu"].busy != 150 {
		t.Fatalf("unexpected cpu ticks: %+v", ticks["cpu"])
	}

	mi := parseProcMeminfo("MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 500 kB\nSwapFree: 300 kB\n")
	if mi.used != 750*1024 || mi.swapUsed != 200*1024 {
		t.Fatalf("unexpected meminfo: %+v", mi)
	}

	devs := parseProcNetDev("Inter-|\n face | bytes\n  lo: 10 0 0 0 0 0 0 0 10\neth0: 4096 0 0 0 0 0 0 0 8192 0 0 0 0 0 0 0\n")
	if devs["eth0"] != [2]uint64{4096, 8192} || devs["lo"] != [2]uint64{0, 0} {
		t.Fatalf("unexpected net dev: %+v", devs)
	}

	rb, wb := parseProcDiskstats("   8       0 sda 1 0 10 0 1 0 20 0\n   8       1 sda1 1 0 10 0 1 0 20 0\n 259       0 nvme0n1 1 0 4 0 1 0 6 0\n")
	if rb != (10+4)*512 || wb != (20+6)*512 {
		t.Fatalf("unexpected diskstats: read=%d write=%d", rb, wb)
	}

	ports := parseProcNetTCP("  sl  local_address rem_address st\n   0: 0100007F:1F90 00000000:0000 0A 0\n   1: 00000000:0050 00000000:0000 01 0\n", "tcp")
	if len(ports) != 1 || ports[0].Address != "127.0.0.1" || ports[0].Port != 8080 {
		t.Fatalf("unexpected /proc/net/tcp parse: %+v", ports)
	}
}

func TestSamplerLifecycleAndProcesses(t *testing.T) {
	s := NewSampler()
	s.Start(1 * time.Second)
	s.Start(1 * time.Second) // idempotent
	_ = s.Latest()
	if len(s.HistoryRange("10m")) == 0 {
		t.Fatal("expected at least 1 history point")
	}
	s.Close()

	procs, err := ListProcesses(10, "cpu")
	if err != nil {
		t.Fatalf("unexpected ListProcesses error: %v", err)
	}
	if len(procs) == 0 {
		if psErr := exec.Command("ps", "-axo", "pid=").Run(); psErr != nil {
			t.Logf("skipping live ListProcesses count check: ps denied in sandbox (%v)", psErr)
		} else {
			t.Fatalf("expected processes listed, got len=0")
		}
	}
	if err := SignalProcess(1, "SIGTERM"); err == nil {
		t.Fatal("expected PID 1 rejected")
	}
	if err := SignalProcess(os.Getpid(), "SIGTERM"); err == nil {
		t.Fatal("expected self PID rejected")
	}
	if err := SignalProcess(999999, "SIGUSR2"); err == nil {
		t.Fatal("expected disallowed signal rejected")
	}
}

func TestLinuxProcessMetadataAndCPUDeltas(t *testing.T) {
	users := parseEtcPasswd("# comment\nroot:x:0:0:root:/root:/bin/sh\nantigravity:x:1000:1000::/home/antigravity:/bin/bash\n")
	if users[0] != "root" || users[1000] != "antigravity" {
		t.Fatalf("unexpected /etc/passwd parse: %+v", users)
	}

	// Process comm with spaces and parentheses must parse cleanly.
	statLine := "1234 (my (weird) proc) S 1 1234 1234 0 -1 4194304 100 0 0 0 150 50 0 0 20 0 4 0 987654 12345 100"
	ticks, start, ok := parseProcPIDStat(statLine)
	if !ok || ticks != 200 || start != 987654 {
		t.Fatalf("unexpected /proc/<pid>/stat parse: ticks=%d start=%d ok=%v", ticks, start, ok)
	}

	t0 := time.Now()
	prev := procCPUSample{ticks: 100, startTime: 500}
	if pct := computeProcCPUPercent(t0, time.Time{}, prev, false, prev); pct != 0 {
		t.Fatalf("expected 0 on initial sample, got %v", pct)
	}
	if pct := computeProcCPUPercent(t0.Add(2*time.Second), t0, prev, true, procCPUSample{ticks: 150, startTime: 500}); pct != 25 {
		t.Fatalf("expected 25%% CPU (50 ticks / 2s), got %v", pct)
	}
	// PID reuse (startTime mismatch) must return 0.
	if pct := computeProcCPUPercent(t0.Add(2*time.Second), t0, prev, true, procCPUSample{ticks: 500, startTime: 999}); pct != 0 {
		t.Fatalf("expected 0 on PID reuse, got %v", pct)
	}

	procs, err := ListProcesses(50, "mem")
	if err != nil {
		t.Fatalf("ListProcesses: %v", err)
	}
	if len(procs) > 0 {
		hasUser, hasMem := false, false
		for _, p := range procs {
			if p.User != "" {
				hasUser = true
			}
			if p.MemPercent > 0 {
				hasMem = true
			}
		}
		if !hasUser || !hasMem {
			t.Fatalf("expected Linux ListProcesses to populate User and MemPercent, got hasUser=%v hasMem=%v sample=%+v", hasUser, hasMem, procs[0])
		}
	}
	// Rewind cached sample timestamp deterministically instead of sleeping so the second call computes CPU deltas immediately.
	procCPU.mu.Lock()
	procCPU.at = time.Now().Add(-200 * time.Millisecond)
	procCPU.mu.Unlock()
	procs2, err := ListProcesses(50, "cpu")
	if err != nil {
		t.Fatalf("second ListProcesses: %v", err)
	}
	for _, p := range procs2 {
		if p.CPUPercent < 0 {
			t.Fatalf("negative CPUPercent: %+v", p)
		}
	}
}

func buildSyntheticProcRoot(t testing.TB, numProcs, fdsPerProc int) string {
	t.Helper()
	root := t.TempDir()
	mustWrite := func(rel, content string) {
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("sys/kernel/osrelease", "6.8.0-fixture\n")
	mustWrite("uptime", "3600.50 1200.00\n")
	mustWrite("loadavg", "0.42 0.35 0.28 1/120 4242\n")
	mustWrite("stat", "cpu  1000 0 200 8000 100 0 0 0 0 0\ncpu0 500 0 100 4000 50 0 0 0 0 0\n")
	mustWrite("meminfo", "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\nSwapTotal: 1048576 kB\nSwapFree: 524288 kB\n")
	mustWrite("net/dev", "Inter-|\n face | bytes\n eth0: 4096 0 0 0 0 0 0 0 8192 0 0 0 0 0 0 0\n")
	mustWrite("diskstats", "   8       0 sda 1 0 10 0 1 0 20 0\n")
	mustWrite("net/tcp",
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 0100007F:1F9A 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 987654 1 0\n"+
			"   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 555555 1 0\n")
	mustWrite("net/tcp6",
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
			"   0: 00000000000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 987655 1 0\n")

	for i := 0; i < numProcs; i++ {
		pid := 1000 + i
		pdir := filepath.Join(root, fmt.Sprintf("%d", pid))
		fdDir := filepath.Join(pdir, "fd")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("worker-%d", i)
		if i == numProcs-1 {
			name = "keel"
		}
		mustWrite(fmt.Sprintf("%d/comm", pid), name+"\n")
		mustWrite(fmt.Sprintf("%d/status", pid), fmt.Sprintf("Name:\t%s\nState:\tS (sleeping)\nPPid:\t1\nUid:\t0\t0\t0\t0\nThreads:\t4\nVmRSS:\t20480 kB\n", name))
		mustWrite(fmt.Sprintf("%d/stat", pid), fmt.Sprintf("%d (%s) S 1 %d %d 0 -1 4194304 10 0 0 0 100 50 0 0 20 0 4 0 5000 1000 50\n", pid, name, pid, pid))
		mustWrite(fmt.Sprintf("%d/cmdline", pid), "/usr/local/bin/"+name+"\x00--serve\x00")
		for fd := 0; fd < fdsPerProc; fd++ {
			target := fmt.Sprintf("pipe:[%d]", pid*1000+fd)
			if i == numProcs-1 && fd == 0 {
				target = "socket:[987654]"
			} else if i == numProcs-1 && fd == 1 {
				target = "socket:[987655]"
			}
			_ = os.Symlink(target, filepath.Join(fdDir, fmt.Sprintf("%d", fd)))
		}
	}
	return root
}

func TestProcRootFixtureAndCachedPortInodes(t *testing.T) {
	procRoot := buildSyntheticProcRoot(t, 8, 6)

	if runtime.GOOS == "linux" {
		s := NewSampler()
		s.SetProcRoot(procRoot)
		m := s.Latest()
		if m.Kernel != "6.8.0-fixture" {
			t.Fatalf("expected fixture kernel, got %q", m.Kernel)
		}
		if m.UptimeSeconds != 3600 {
			t.Fatalf("expected uptime 3600, got %d", m.UptimeSeconds)
		}
		if m.MemTotalBytes != 8388608*1024 || m.MemUsedBytes != 4194304*1024 {
			t.Fatalf("unexpected fixture mem: total=%d used=%d", m.MemTotalBytes, m.MemUsedBytes)
		}
	}

	cache := newPortInodeCache()
	ports := collectPortsLinux(procRoot, cache)
	if len(ports) != 3 {
		t.Fatalf("expected 3 listening ports, got %+v", ports)
	}
	byPort := make(map[int]model.ListeningPort, len(ports))
	for _, p := range ports {
		byPort[p.Port] = p
	}
	if byPort[8090].Process != "keel" || byPort[8090].PID != 1007 || byPort[8090].Address != "127.0.0.1" {
		t.Fatalf("expected port 8090 resolved to keel/1007, got %+v", byPort[8090])
	}
	if byPort[443].Process != "keel" || byPort[443].PID != 1007 || byPort[443].Proto != "tcp6" {
		t.Fatalf("expected port 443 resolved to keel/1007, got %+v", byPort[443])
	}
	if byPort[80].Process != "" || byPort[80].PID != 0 {
		t.Fatalf("expected unowned port 80 negative-cached with empty proc, got %+v", byPort[80])
	}

	// Remove fd directory to prove steady-state second call serves 100% from inode cache (0 FD walks!).
	if err := os.RemoveAll(filepath.Join(procRoot, "1007", "fd")); err != nil {
		t.Fatal(err)
	}
	ports2 := collectPortsLinux(procRoot, cache)
	if len(ports2) != 3 {
		t.Fatalf("expected 3 cached ports, got %+v", ports2)
	}
	foundKeel := false
	for _, p := range ports2 {
		if p.Port == 8090 && p.Process == "keel" && p.PID == 1007 {
			foundKeel = true
		}
	}
	if !foundKeel {
		t.Fatalf("expected cached inode metadata after fd dir removal, got %+v", ports2)
	}

	procs := listProcessesLinuxFrom(procRoot)
	if len(procs) != 8 {
		t.Fatalf("expected 8 fixture processes, got %d", len(procs))
	}
}

func BenchmarkCollectPortsLinux(b *testing.B) {
	procRoot := buildSyntheticProcRoot(b, 50, 20)

	b.Run("ColdUncached", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			c := newPortInodeCache()
			ports := collectPortsLinux(procRoot, c)
			if len(ports) == 0 {
				b.Fatal("no ports")
			}
		}
	})

	b.Run("SteadyStateCached", func(b *testing.B) {
		c := newPortInodeCache()
		if ports := collectPortsLinux(procRoot, c); len(ports) == 0 {
			b.Fatal("warmup failed")
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			ports := collectPortsLinux(procRoot, c)
			if len(ports) == 0 {
				b.Fatal("no ports")
			}
		}
	})
}
