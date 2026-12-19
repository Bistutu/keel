package sysinfo

import (
	"testing"

	"github.com/keel-panel/keel/internal/model"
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
		model.HostMetrics{DiskPercent: 96, MemPercent: 92},
		nil,
		[]model.Stack{{Name: "api", Enabled: true, Status: "unhealthy"}},
		[]model.DriftItem{{Path: "sites/a.json"}},
		2,
		model.DeadmanStatus{Active: true, RemainingSeconds: 30, Summary: "test"},
		"0.0.0.0:8090",
	)
	if len(items) < 6 {
		t.Fatalf("expected >=6 attention items, got %d: %+v", len(items), items)
	}
}
