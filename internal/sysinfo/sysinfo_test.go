package sysinfo

import (
	"os"
	"os/exec"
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
	for _, it := range items {
		if it.Code == "" {
			t.Errorf("expected locale-neutral Code on attention item %+v", it)
		}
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
