package sysinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

func TestDarwinParsersAndLinuxEdgeHelpers(t *testing.T) {
	// 1. parseDarwinNetstat (10-col MAC row, 9-col utun row, lo0 skipped)
	netstatOut := "" +
		"Name  Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\n" +
		"lo0   16384 <Link#1>                           100     0      10000      100     0      10000     0\n" +
		"en0   1500  <Link#4>      aa:bb:cc:dd:ee:ff    500     0     123456      400     0     654321     0\n" +
		"utun0 1380  <Link#12>                          200     0      45000      150     0      90000     0\n" +
		"en0   1500  192.168.1     192.168.1.5          500     0     123456      400     0     654321     0\n"
	ns := parseDarwinNetstat(netstatOut)
	if ns["en0"] != [2]uint64{123456, 654321} {
		t.Fatalf("unexpected en0 netstat: %+v", ns)
	}
	if ns["utun0"] != [2]uint64{45000, 90000} {
		t.Fatalf("unexpected utun0 netstat: %+v", ns)
	}
	if _, hasLo := ns["lo0"]; hasLo {
		t.Fatalf("lo0 must be skipped: %+v", ns)
	}

	// 2. parseDarwinSwap (G, M, K, and missing)
	totG, usedG := parseDarwinSwap("total = 2.00G  used = 512.00M  free = 1536.00M  (encrypted)")
	if totG != 2*1024*1024*1024 || usedG != 512*1024*1024 {
		t.Fatalf("unexpected parseDarwinSwap G/M: total=%d used=%d", totG, usedG)
	}
	totK, usedK := parseDarwinSwap("total = 1024K  used = 256K")
	if totK != 1024*1024 || usedK != 256*1024 {
		t.Fatalf("unexpected parseDarwinSwap K: total=%d used=%d", totK, usedK)
	}
	if t0, u0 := parseDarwinSwap("unrelated"); t0 != 0 || u0 != 0 {
		t.Fatalf("expected 0 on missing labels, got %d %d", t0, u0)
	}

	// 3. parseVMStatLine
	if got := parseVMStatLine("Pages active:                           123456."); got != 123456 {
		t.Fatalf("parseVMStatLine = %d, want 123456", got)
	}
	if got := parseVMStatLine("no colon line"); got != 0 {
		t.Fatalf("parseVMStatLine invalid = %d, want 0", got)
	}

	// 4. parseProcMeminfo fallback when MemAvailable is absent
	mi := parseProcMeminfo("MemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 50 kB\nCached: 150 kB\n")
	if mi.used != 600*1024 || mi.avail != 400*1024 {
		t.Fatalf("unexpected MemFree/Buffers/Cached fallback: %+v", mi)
	}

	// 5. decodeProcHexIP IPv4, IPv6, and malformed
	if ip := decodeProcHexIP("0100007F"); ip != "127.0.0.1" {
		t.Fatalf("IPv4 decode = %q", ip)
	}
	if ip := decodeProcHexIP("00000000000000000000000001000000"); ip != "::1" {
		t.Fatalf("IPv6 decode = %q, want ::1", ip)
	}
	if ip := decodeProcHexIP("ZZZ"); ip != "ZZZ" {
		t.Fatalf("malformed hex decode = %q", ip)
	}

	// 6. isWholeDisk coverage
	for name, want := range map[string]bool{
		"sda": true, "sdaa": true, "sda1": false, "vda": true, "xvda": true,
		"nvme0n1": true, "nvme0n1p1": false, "mmcblk0": true, "mmcblk0p2": false, "loop0": false,
	} {
		if got := isWholeDisk(name); got != want {
			t.Fatalf("isWholeDisk(%q) = %v, want %v", name, got, want)
		}
	}

	// 7. IsNonLoopbackBind edge cases
	for addr, want := range map[string]bool{
		"":                true,
		"::":              true,
		"[::]:8090":       true,
		"[::1]:8090":      false,
		"localhost:8090":  false,
		"127.0.0.2:8090":  false,
		"10.0.0.5:8090":   true,
		"example.com:443": true,
	} {
		if got := IsNonLoopbackBind(addr); got != want {
			t.Fatalf("IsNonLoopbackBind(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestSamplerHistoryTiersAndProcRootEdgeCases(t *testing.T) {
	s := NewSampler()
	procRoot := buildSyntheticProcRoot(t, 4, 4)
	s.SetProcRoot(procRoot)

	// Populate all 3 history tiers + exceed tier1Cap to test ring rollover and averagePoints.
	base := time.Now().UTC().Add(-2 * time.Hour)
	for i := 0; i < tier1Cap+5; i++ {
		pt := model.MetricPoint{
			Timestamp:    base.Add(time.Duration(i) * 3 * time.Second),
			CPUPercent:   float64(i % 100),
			MemPercent:   50,
			DiskPercent:  40,
			Load1:        0.5,
			NetRxBPS:     1000,
			NetTxBPS:     2000,
			DiskReadBPS:  3000,
			DiskWriteBPS: 4000,
		}
		s.tierLive = pushRing(s.tierLive, pt, tier1Cap)
	}
	if len(s.History()) != tier1Cap {
		t.Fatalf("History() len=%d, want %d", len(s.History()), tier1Cap)
	}
	if len(s.HistoryRange("1m")) != 24 {
		t.Fatalf("HistoryRange(1m) len=%d, want 24", len(s.HistoryRange("1m")))
	}
	// When tier1m/tier10m empty, 1h/6h/24h fall back to tierLive.
	if len(s.HistoryRange("1h")) != tier1Cap || len(s.HistoryRange("6h")) != tier1Cap || len(s.HistoryRange("24h")) != tier1Cap {
		t.Fatal("expected fallback to tierLive when rollup tiers empty")
	}

	avg := averagePoints(s.tierLive[:10], base)
	if avg.NetRxBPS != 1000 || avg.DiskWriteBPS != 4000 {
		t.Fatalf("unexpected averagePoints: %+v", avg)
	}
	if emptyAvg := averagePoints(nil, base); !emptyAvg.Timestamp.Equal(base) {
		t.Fatalf("unexpected empty averagePoints: %+v", emptyAvg)
	}

	s.tier1m = []model.MetricPoint{avg, avg}
	if len(s.HistoryRange("1h")) != 2 || len(s.HistoryRange("6h")) != 2 || len(s.HistoryRange("24h")) != 2 {
		t.Fatal("expected tier1m served for 1h/6h/24h when tier10m empty")
	}
	s.tier10m = make([]model.MetricPoint, 50)
	if len(s.HistoryRange("6h")) != 36 || len(s.HistoryRange("24h")) != 50 {
		t.Fatalf("expected tier10m sliced for 6h (36) and 24h (50), got %d / %d", len(s.HistoryRange("6h")), len(s.HistoryRange("24h")))
	}
	if len(s.HistoryRange("unknown")) != tier1Cap {
		t.Fatal("expected default HistoryRange fallback to tierLive")
	}

	// Empty procRoot fixture must degrade cleanly without crashing.
	emptyRoot := t.TempDir()
	s.SetProcRoot(emptyRoot)
	if ports := collectPortsLinux(emptyRoot, newPortInodeCache()); len(ports) != 0 {
		t.Fatalf("expected 0 ports on empty procRoot, got %+v", ports)
	}
	if procs := listProcessesLinuxFrom(emptyRoot); len(procs) != 0 {
		t.Fatalf("expected 0 procs on empty procRoot, got %+v", procs)
	}
	// Resetting with empty string restores "/proc" cleanly.
	s.SetProcRoot("")
	if s.effectiveProcRoot() != "/proc" {
		t.Fatalf("expected default /proc, got %q", s.effectiveProcRoot())
	}

	// lookupUserLinux unknown UID falls back to decimal UID string.
	if got := lookupUserLinux(987654321); got != "987654321" {
		t.Fatalf("expected fallback UID string, got %q", got)
	}

	// Ensure parseProcNetTCPWithInode ignores missing/non-LISTEN/invalid lines cleanly.
	if got := parseProcNetTCPWithInode([]byte("header only"), "tcp"); len(got) != 0 {
		t.Fatalf("expected empty parse for header-only input, got %+v", got)
	}
	// Write a tiny tcp file with a non-LISTEN state + bad port to exercise skip branches.
	if err := os.MkdirAll(filepath.Join(emptyRoot, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyRoot, "net", "tcp"), []byte(
		"  sl local rem st\n"+
			"   0: 0100007F:1F90 00000000:0000 01 0\n"+
			"   1: 0100007F:ZZZZ 00000000:0000 0A 0\n"+
			"   2: badfield 00000000:0000 0A 0\n",
	), 0o644); err != nil {
		t.Fatal(err)
	}
	if ports := collectPortsLinux(emptyRoot, newPortInodeCache()); len(ports) != 0 {
		t.Fatalf("expected malformed/non-listen rows ignored, got %+v", ports)
	}
}

func TestCollectDarwinViaShimsCheckPortsAndSignalChild(t *testing.T) {
	// 1. Exercise top-level CheckListeningPorts on live host.
	_ = CheckListeningPorts()

	// 2. Exercise SignalProcess against a real disposable child process (TERM/HUP/INT/KILL).
	for _, sig := range []string{"SIGHUP", "SIGINT", "SIGTERM", "SIGKILL"} {
		cmd := exec.Command("sh", "-c", "trap '' HUP INT; sleep 30")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start child for %s: %v", sig, err)
		}
		if err := SignalProcess(cmd.Process.Pid, sig); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("SignalProcess(%d, %s) failed: %v", cmd.Process.Pid, sig, err)
		}
		if sig == "SIGHUP" || sig == "SIGINT" {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}

	// 3. Exercise collectDarwin + getDarwinStatic + runShort via fake macOS CLI shims on PATH!
	binDir := t.TempDir()
	writeBin := func(name, body string) {
		if err := os.WriteFile(filepath.Join(binDir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeBin("uname", `echo "24.1.0"`)
	writeBin("sysctl", `
case "$2" in
  hw.memsize) echo "17179869184" ;;
  kern.boottime) echo "{ sec = 1700000000, usec = 0 } Tue Nov 14 22:13:20 2023" ;;
  vm.loadavg) echo "{ 1.25 0.90 0.75 }" ;;
  vm.swapusage) echo "total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)" ;;
esac`)
	writeBin("ps", `printf "12.5\n7.5\n"`)
	writeBin("vm_stat", `printf 'Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               10000.\nPages active:                             50000.\nPages inactive:                           20000.\nPages wired down:                         15000.\nPages occupied by compressor:              5000.\n'`)
	writeBin("netstat", `printf 'Name  Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll\nlo0   16384 <Link#1>                           100     0      10000      100     0      10000     0\nen0   1500  <Link#4>      aa:bb:cc:dd:ee:ff    500     0     123456      400     0     654321     0\n'`)
	t.Setenv("PATH", binDir)

	// Reset once so getDarwinStatic executes against our fake shims.
	darwinStaticOnce = sync.Once{}
	k, memTot, bootSec := getDarwinStatic()
	if k != "24.1.0" || memTot != 17179869184 || bootSec != 1700000000 {
		t.Fatalf("getDarwinStatic via shims failed: k=%q mem=%d boot=%d", k, memTot, bootSec)
	}

	s := NewSampler()
	s.static.bootTimeUnix = bootSec
	s.static.memTotalBytes = memTot
	m := model.HostMetrics{
		CPUCores:      4,
		MemTotalBytes: memTot,
		Interfaces:    []model.NetInterface{{Name: "en0", Up: true}},
	}
	now := time.Unix(1700003600, 0)
	s.collectDarwin(&m, now)
	if m.UptimeSeconds != 3600 || m.Load1 != 1.25 || !m.CPUIsEstimate || m.CPUPercent != 5 {
		t.Fatalf("unexpected collectDarwin metrics: %+v", m)
	}
	if m.MemUsedBytes != (50000+15000+5000)*16384 || m.SwapTotalBytes != 2048*1024*1024 {
		t.Fatalf("unexpected collectDarwin mem/swap: used=%d swap=%d", m.MemUsedBytes, m.SwapTotalBytes)
	}
	if m.Interfaces[0].RxBytes != 123456 || m.Interfaces[0].TxBytes != 654321 {
		t.Fatalf("unexpected collectDarwin net counters: %+v", m.Interfaces[0])
	}
}
