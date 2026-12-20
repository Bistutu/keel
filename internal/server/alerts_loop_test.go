package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
)

func newTestAlertsServer(t *testing.T) *Server {
	t.Helper()
	dataDir := t.TempDir()
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	al, err := alerts.New(alerts.Options{DataDir: st.DataDir()})
	if err != nil {
		t.Fatalf("alerts.New: %v", err)
	}

	return &Server{
		store:   st,
		runtime: runtime.New(st),
		alerts:  al,
		sampler: sysinfo.NewSampler(),
	}
}

func TestAlertsLoopDefaultVersion(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = srv.Close() }()
	if srv.cfg.Version != "1.3.0" {
		t.Fatalf("default cfg.Version = %q, want %q", srv.cfg.Version, "1.3.0")
	}
}

func TestAlertsLoopHostMetrics(t *testing.T) {
	s := newTestAlertsServer(t)
	// Capture a frozen sample (sampler goroutine is not started).
	metrics := s.sampler.Latest()

	rules := []alerts.Rule{
		{ID: "cpu-fire", Name: "CPU High", Type: alerts.TypeCPUHigh, Threshold: 0, Severity: "warning", Enabled: true},
		{ID: "mem-fire", Name: "Mem High", Type: alerts.TypeMemHigh, Threshold: 0, Severity: "warning", Enabled: true},
		{ID: "disk-fire", Name: "Disk High", Type: alerts.TypeDiskHigh, Threshold: 0, Severity: "warning", Enabled: true},
		{ID: "inode-fire", Name: "Inode High", Type: alerts.TypeInodeHigh, Threshold: 0, Severity: "warning", Enabled: true},
		{ID: "cpu-ok", Name: "CPU OK", Type: alerts.TypeCPUHigh, Threshold: 101, Severity: "info", Enabled: true},
	}
	for _, r := range rules {
		if _, err := s.alerts.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}

	evs, err := s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce: %v", err)
	}

	fired := make(map[string]alerts.Event, len(evs))
	for _, ev := range evs {
		fired[ev.RuleID] = ev
	}
	for _, id := range []string{"cpu-fire", "mem-fire", "disk-fire", "inode-fire"} {
		ev, ok := fired[id]
		if !ok || ev.Status != "firing" {
			t.Fatalf("expected rule %s to fire, got ev=%+v ok=%v", id, ev, ok)
		}
	}
	if _, ok := fired["cpu-ok"]; ok {
		t.Fatalf("expected cpu-ok not to fire, got %+v", fired["cpu-ok"])
	}

	states := s.alerts.State()
	if got := states["cpu-fire"].LastValue; got != metrics.CPUPercent {
		t.Fatalf("cpu-fire LastValue = %v, want %v", got, metrics.CPUPercent)
	}
	if got := states["mem-fire"].LastValue; got != metrics.MemPercent {
		t.Fatalf("mem-fire LastValue = %v, want %v", got, metrics.MemPercent)
	}
	if got := states["disk-fire"].LastValue; got != metrics.DiskPercent {
		t.Fatalf("disk-fire LastValue = %v, want %v", got, metrics.DiskPercent)
	}
	if got := states["inode-fire"].LastValue; got != metrics.DiskInodePercent {
		t.Fatalf("inode-fire LastValue = %v, want %v", got, metrics.DiskInodePercent)
	}
}

func TestAlertsLoopServiceDown(t *testing.T) {
	// Unit table check for isServiceDown across systemd states.
	cases := []struct {
		name string
		spec model.ServiceSpec
		want bool
	}{
		{"disabled failed", model.ServiceSpec{Enabled: false, Status: "failed"}, false},
		{"enabled empty", model.ServiceSpec{Enabled: true, Status: ""}, false},
		{"enabled active", model.ServiceSpec{Enabled: true, Status: "active"}, false},
		{"enabled running", model.ServiceSpec{Enabled: true, Status: "running"}, false},
		{"enabled activating", model.ServiceSpec{Enabled: true, Status: "activating"}, false},
		{"enabled reloading", model.ServiceSpec{Enabled: true, Status: "reloading"}, false},
		{"enabled inactive", model.ServiceSpec{Enabled: true, Status: "inactive"}, true},
		{"enabled failed", model.ServiceSpec{Enabled: true, Status: "failed"}, true},
		{"enabled deactivating", model.ServiceSpec{Enabled: true, Status: "deactivating"}, true},
	}
	for _, tc := range cases {
		if got := isServiceDown(tc.spec); got != tc.want {
			t.Errorf("%s: isServiceDown() = %v, want %v", tc.name, got, tc.want)
		}
	}

	s := newTestAlertsServer(t)
	writeSvc := func(spec model.ServiceSpec) {
		t.Helper()
		b, err := json.Marshal(spec)
		if err != nil {
			t.Fatalf("marshal %s: %v", spec.Name, err)
		}
		if _, err := s.store.AtomicWrite("services/"+spec.Name+".json", string(b)+"\n", store.WriteMeta{
			Target:  "service:" + spec.Name,
			Author:  "test",
			Source:  "test",
			Summary: "write service",
		}); err != nil {
			t.Fatalf("AtomicWrite %s: %v", spec.Name, err)
		}
	}

	writeSvc(model.ServiceSpec{Name: "api", ExecStart: "/bin/true", Enabled: true, Status: "failed"})
	writeSvc(model.ServiceSpec{Name: "worker", ExecStart: "/bin/true", Enabled: false, Status: "failed"})

	for _, r := range []alerts.Rule{
		{ID: "svc-any", Name: "Any Service Down", Type: alerts.TypeServiceDown, Severity: "critical", Enabled: true},
		{ID: "svc-api", Name: "API Down", Type: alerts.TypeServiceDown, Target: "api", Severity: "critical", Enabled: true},
		{ID: "svc-worker", Name: "Worker Down", Type: alerts.TypeServiceDown, Target: "worker", Severity: "warning", Enabled: true},
	} {
		if _, err := s.alerts.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}

	evs, err := s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce: %v", err)
	}
	fired := make(map[string]alerts.Event, len(evs))
	for _, ev := range evs {
		fired[ev.RuleID] = ev
	}
	if ev, ok := fired["svc-any"]; !ok || ev.Status != "firing" {
		t.Fatalf("expected svc-any firing, got %+v ok=%v", ev, ok)
	}
	if ev, ok := fired["svc-api"]; !ok || ev.Status != "firing" {
		t.Fatalf("expected svc-api firing, got %+v ok=%v", ev, ok)
	}
	if _, ok := fired["svc-worker"]; ok {
		t.Fatalf("expected disabled service worker not to fire, got %+v", fired["svc-worker"])
	}

	// Disabling the service resolves both firing rules.
	writeSvc(model.ServiceSpec{Name: "api", ExecStart: "/bin/true", Enabled: false, Status: "inactive"})
	evs, err = s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce resolve: %v", err)
	}
	resolved := make(map[string]alerts.Event, len(evs))
	for _, ev := range evs {
		resolved[ev.RuleID] = ev
	}
	for _, id := range []string{"svc-any", "svc-api"} {
		if ev, ok := resolved[id]; !ok || ev.Status != "resolved" {
			t.Fatalf("expected %s resolved, got %+v ok=%v", id, ev, ok)
		}
	}
}

func TestAlertsLoopCertExpiring(t *testing.T) {
	s := newTestAlertsServer(t)
	now := time.Now().UTC()
	if err := s.saveCertMeta([]model.CertInfo{
		{ID: "crt_soon", Host: "soon.example.com", NotAfter: now.Add(4*24*time.Hour + 12*time.Hour)},
		{ID: "crt_far", Host: "far.example.com", NotAfter: now.Add(90*24*time.Hour + 12*time.Hour)},
		{ID: "crt_noexp", Host: "empty.example.com"},
		{ID: "crt_nohost", NotAfter: now.Add(2*24*time.Hour + 12*time.Hour)},
	}); err != nil {
		t.Fatalf("saveCertMeta: %v", err)
	}

	for _, r := range []alerts.Rule{
		{ID: "cert-soon", Name: "Soon Cert", Type: alerts.TypeCertExpiring, Target: "soon.example.com", Threshold: 14, Severity: "warning", Enabled: true},
		{ID: "cert-far", Name: "Far Cert", Type: alerts.TypeCertExpiring, Target: "far.example.com", Threshold: 14, Severity: "warning", Enabled: true},
		{ID: "cert-noexp", Name: "NoExp Cert", Type: alerts.TypeCertExpiring, Target: "empty.example.com", Threshold: 14, Severity: "warning", Enabled: true},
		{ID: "cert-nohost", Name: "NoHost Cert", Type: alerts.TypeCertExpiring, Target: "crt_nohost", Threshold: 14, Severity: "critical", Enabled: true},
	} {
		if _, err := s.alerts.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}

	evs, err := s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce: %v", err)
	}
	fired := make(map[string]alerts.Event, len(evs))
	for _, ev := range evs {
		fired[ev.RuleID] = ev
	}
	if ev, ok := fired["cert-soon"]; !ok || ev.Status != "firing" || ev.Value != 4 {
		t.Fatalf("expected cert-soon firing with value 4, got %+v ok=%v", ev, ok)
	}
	if ev, ok := fired["cert-nohost"]; !ok || ev.Status != "firing" || ev.Value != 2 {
		t.Fatalf("expected cert-nohost firing with value 2, got %+v ok=%v", ev, ok)
	}
	if _, ok := fired["cert-far"]; ok {
		t.Fatalf("expected cert-far not to fire, got %+v", fired["cert-far"])
	}
	if _, ok := fired["cert-noexp"]; ok {
		t.Fatalf("expected cert-noexp not to fire, got %+v", fired["cert-noexp"])
	}
}

func TestAlertsLoopDriftDetected(t *testing.T) {
	s := newTestAlertsServer(t)
	if _, err := s.alerts.SaveRule(alerts.Rule{
		ID: "drift-1", Name: "Config Drift", Type: alerts.TypeDriftDetected, Threshold: 1, Severity: "warning", Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule: %v", err)
	}

	if _, err := s.store.AtomicWrite("sites/demo.json", `{"name":"demo"}`+"\n", store.WriteMeta{
		Target:  "site:demo",
		Author:  "test",
		Source:  "test",
		Summary: "seed",
	}); err != nil {
		t.Fatalf("AtomicWrite: %v", err)
	}

	// Clean state: no drift event.
	evs, err := s.evaluateAlertsOnce(context.Background())
	if err != nil || len(evs) != 0 {
		t.Fatalf("expected 0 events before drift, got evs=%+v err=%v", evs, err)
	}

	// Modify tracked file directly on disk to introduce drift.
	abs, err := s.store.SafePath("sites/demo.json")
	if err != nil {
		t.Fatalf("SafePath: %v", err)
	}
	if err := os.WriteFile(filepath.Clean(abs), []byte(`{"name":"demo","edited":true}`+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile drift: %v", err)
	}

	evs, err = s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce: %v", err)
	}
	if len(evs) != 1 || evs[0].RuleID != "drift-1" || evs[0].Status != "firing" || evs[0].Value != 1 {
		t.Fatalf("expected drift-1 firing with value 1, got %+v", evs)
	}
}

func TestAlertsLoopBackupOnlySkipped(t *testing.T) {
	s := newTestAlertsServer(t)
	if _, err := s.alerts.SaveRule(alerts.Rule{
		ID: "bk-fail", Name: "Backup Failed", Type: alerts.TypeBackupFailed, Severity: "critical", Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	if _, err := s.alerts.Evaluate(context.Background(), alerts.Snapshot{BackupFailed: true}); err != nil {
		t.Fatalf("Evaluate: %v", err)
	}

	// Continuous alert loop must not auto-resolve backup_failed when no continuous rules are enabled.
	evs, err := s.evaluateAlertsOnce(context.Background())
	if err != nil || len(evs) != 0 {
		t.Fatalf("expected no events for backup_failed-only rule set, got evs=%+v err=%v", evs, err)
	}
	if !s.alerts.State()["bk-fail"].Firing {
		t.Fatal("expected bk-fail to remain firing")
	}
}

func TestAlertsLoopMixedBackupFailedIsolation(t *testing.T) {
	s := newTestAlertsServer(t)
	if _, err := s.alerts.SaveRule(alerts.Rule{
		ID: "bk-fail", Name: "Backup Failed", Type: alerts.TypeBackupFailed, Severity: "critical", Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule(bk-fail): %v", err)
	}
	if _, err := s.alerts.SaveRule(alerts.Rule{
		ID: "cpu-hi", Name: "CPU High", Type: alerts.TypeCPUHigh, Threshold: 0, Severity: "warning", Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule(cpu-hi): %v", err)
	}

	// Direction A: firing backup_failed must stay firing when evaluateAlertsOnce evaluates cpu_high.
	notifyBackupFailedAlert(s.alerts)
	if !s.alerts.State()["bk-fail"].Firing {
		t.Fatal("expected bk-fail firing after notifyBackupFailedAlert")
	}
	evs, err := s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce: %v", err)
	}
	if len(evs) != 1 || evs[0].RuleID != "cpu-hi" || evs[0].Status != "firing" {
		t.Fatalf("expected only cpu-hi firing, got %+v", evs)
	}
	if !s.alerts.State()["bk-fail"].Firing || !s.alerts.State()["cpu-hi"].Firing {
		t.Fatalf("expected both bk-fail and cpu-hi firing, got %+v", s.alerts.State())
	}

	// Direction B: firing cpu_high must stay firing when backup_failed fires with zeroed metrics.
	notifyBackupFailedAlert(s.alerts)
	st := s.alerts.State()
	if !st["cpu-hi"].Firing || !st["bk-fail"].Firing {
		t.Fatalf("expected both cpu-hi and bk-fail still firing after backup_failed event, got %+v", st)
	}

	// Even when cpu_high recovers, bk-fail must remain firing.
	if _, err := s.alerts.SaveRule(alerts.Rule{
		ID: "cpu-hi", Name: "CPU High", Type: alerts.TypeCPUHigh, Threshold: 101, Severity: "warning", Enabled: true,
	}); err != nil {
		t.Fatalf("SaveRule(cpu-hi update): %v", err)
	}
	evs, err = s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce resolve: %v", err)
	}
	if len(evs) != 1 || evs[0].RuleID != "cpu-hi" || evs[0].Status != "resolved" {
		t.Fatalf("expected only cpu-hi resolved, got %+v", evs)
	}
	st = s.alerts.State()
	if st["cpu-hi"].Firing || !st["bk-fail"].Firing {
		t.Fatalf("expected cpu-hi resolved and bk-fail still firing, got %+v", st)
	}
}

func TestAlertsLoopNilSafeAndCanceled(t *testing.T) {
	var nilSrv *Server
	if evs, err := nilSrv.evaluateAlertsOnce(context.Background()); err != nil || len(evs) != 0 {
		t.Fatalf("nil server eval = (%+v, %v), want (nil, nil)", evs, err)
	}
	nilSrv.startAlertsLoop()
	nilSrv.stopAlertsLoop()

	empty := &Server{}
	if evs, err := empty.evaluateAlertsOnce(context.Background()); err != nil || len(evs) != 0 {
		t.Fatalf("empty server eval = (%+v, %v), want (nil, nil)", evs, err)
	}
	if err := empty.Close(); err != nil {
		t.Fatalf("empty Close: %v", err)
	}

	// Alerts engine present, but sampler/runtime/store are all nil.
	al, err := alerts.New(alerts.Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("alerts.New: %v", err)
	}
	partial := &Server{alerts: al}
	for _, r := range []alerts.Rule{
		{ID: "cpu", Name: "CPU", Type: alerts.TypeCPUHigh, Threshold: 80, Enabled: true},
		{ID: "svc", Name: "Svc", Type: alerts.TypeServiceDown, Enabled: true},
		{ID: "cert", Name: "Cert", Type: alerts.TypeCertExpiring, Threshold: 14, Enabled: true},
		{ID: "drift", Name: "Drift", Type: alerts.TypeDriftDetected, Threshold: 1, Enabled: true},
	} {
		if _, err := al.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}
	if _, err := partial.evaluateAlertsOnce(context.Background()); err != nil {
		t.Fatalf("partial eval: %v", err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := partial.evaluateAlertsOnce(canceled); err == nil {
		t.Fatal("expected error for canceled context")
	}
	if err := partial.Close(); err != nil {
		t.Fatalf("partial Close: %v", err)
	}
}

func TestAlertsLoopCloseUnderRace(t *testing.T) {
	srv, err := New(Config{DataDir: t.TempDir(), Version: "1.1.2-test"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Stop the default 60s loop, reconfigure a rapid tick, and restart to stress
	// concurrent evaluation against Close().
	srv.stopAlertsLoop()
	srv.alertStopOnce = sync.Once{}
	srv.alertInterval = 5 * time.Millisecond

	for _, r := range []alerts.Rule{
		{ID: "cpu", Name: "CPU", Type: alerts.TypeCPUHigh, Threshold: 0, Enabled: true},
		{ID: "svc", Name: "Svc", Type: alerts.TypeServiceDown, Enabled: true},
		{ID: "cert", Name: "Cert", Type: alerts.TypeCertExpiring, Threshold: 14, Enabled: true},
		{ID: "drift", Name: "Drift", Type: alerts.TypeDriftDetected, Threshold: 1, Enabled: true},
	} {
		if _, err := srv.alerts.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}

	srv.startAlertsLoop()
	time.Sleep(40 * time.Millisecond)

	// Overlapping Close() calls must terminate cleanly before closing sampler/store.
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestAlertsLoopProbeDownAndTransition(t *testing.T) {
	s := newTestAlertsServer(t)
	prb, err := probes.New(probes.Options{Store: s.store})
	if err != nil {
		t.Fatalf("probes.New: %v", err)
	}
	t.Cleanup(prb.Close)
	s.probes = prb

	target, err := prb.SaveTarget(probes.Target{
		ID:              "prb-api",
		Name:            "API Health",
		Type:            probes.TypeHTTP,
		URLOrAddr:       "https://api.example.com/healthz",
		TimeoutSeconds:  5,
		IntervalSeconds: 60,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("SaveTarget: %v", err)
	}

	for _, r := range []alerts.Rule{
		{ID: "cpu-hi", Name: "CPU High", Type: alerts.TypeCPUHigh, Threshold: 0, Severity: "warning", Enabled: true},
		{ID: "prb-any", Name: "Any Probe Down", Type: alerts.TypeProbeDown, Severity: "critical", Enabled: true},
		{ID: "prb-api-rule", Name: "API Probe Down", Type: alerts.TypeProbeDown, Target: target.ID, Severity: "critical", Enabled: true},
		{ID: "prb-other", Name: "Other Probe Down", Type: alerts.TypeProbeDown, Target: "prb-other", Severity: "warning", Enabled: true},
	} {
		if _, err := s.alerts.SaveRule(r); err != nil {
			t.Fatalf("SaveRule(%s): %v", r.ID, err)
		}
	}

	// Fire cpu_high first via evaluateAlertsOnce.
	if _, err := s.evaluateAlertsOnce(context.Background()); err != nil {
		t.Fatalf("evaluateAlertsOnce: %v", err)
	}
	if !s.alerts.State()["cpu-hi"].Firing {
		t.Fatal("expected cpu-hi firing")
	}

	// notifyProbeTransition down: appends audit event, fires matching probe_down rules, leaves cpu-hi firing.
	downStatus := probes.TargetStatus{
		Target: target,
		State:  probes.StateDown,
		Latest: &probes.Result{TargetID: target.ID, OK: false, Error: "connection refused"},
	}
	s.notifyProbeTransition(downStatus, probes.StateUp)

	st := s.alerts.State()
	if !st["prb-any"].Firing || !st["prb-api-rule"].Firing {
		t.Fatalf("expected prb-any and prb-api-rule firing, got %+v", st)
	}
	if st["prb-other"].Firing {
		t.Fatalf("expected prb-other not firing, got %+v", st["prb-other"])
	}
	if !st["cpu-hi"].Firing {
		t.Fatalf("expected cpu-hi to remain firing after notifyProbeTransition, got %+v", st["cpu-hi"])
	}

	audits, err := s.store.ListAudit(10, "probe.state_changed")
	if err != nil || len(audits) != 1 || audits[0].Status != "error" || audits[0].Target != target.ID {
		t.Fatalf("unexpected probe.state_changed audit events: %+v err=%v", audits, err)
	}

	// notifyProbeTransition recovery: resolves probe_down rules without touching cpu-hi.
	upStatus := probes.TargetStatus{
		Target: target,
		State:  probes.StateUp,
		Latest: &probes.Result{TargetID: target.ID, OK: true, StatusCode: 200},
	}
	s.notifyProbeTransition(upStatus, probes.StateDown)

	st = s.alerts.State()
	if st["prb-any"].Firing || st["prb-api-rule"].Firing {
		t.Fatalf("expected probe_down rules resolved, got %+v", st)
	}
	if !st["cpu-hi"].Firing {
		t.Fatalf("expected cpu-hi still firing after probe recovery, got %+v", st["cpu-hi"])
	}

	// Direct evaluateAlertsOnce with live down probe from s.probes also triggers probe_down.
	downSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer downSrv.Close()
	liveTarget, err := prb.SaveTarget(probes.Target{
		ID:              "prb-live",
		Name:            "Live Check",
		Type:            probes.TypeHTTP,
		URLOrAddr:       downSrv.URL,
		AllowPrivate:    true,
		TimeoutSeconds:  5,
		IntervalSeconds: 60,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("SaveTarget(live): %v", err)
	}
	if _, err := prb.ProbeTarget(context.Background(), liveTarget.ID); err != nil {
		t.Fatalf("ProbeTarget: %v", err)
	}
	evs, err := s.evaluateAlertsOnce(context.Background())
	if err != nil {
		t.Fatalf("evaluateAlertsOnce live down probe: %v", err)
	}
	firedAny := false
	for _, ev := range evs {
		if ev.RuleID == "prb-any" && ev.Status == "firing" {
			firedAny = true
		}
	}
	if !firedAny || !s.alerts.State()["prb-any"].Firing {
		t.Fatalf("expected prb-any firing from evaluateAlertsOnce, evs=%+v state=%+v", evs, s.alerts.State()["prb-any"])
	}

	// Nil safety.
	var nilSrv *Server
	nilSrv.notifyProbeTransition(downStatus, probes.StateUp)
}

func TestAlertsLoopUpdateProbe(t *testing.T) {
	s := newTestAlertsServer(t)
	prb, err := probes.New(probes.Options{Store: s.store})
	if err != nil {
		t.Fatalf("probes.New: %v", err)
	}
	t.Cleanup(prb.Close)
	s.probes = prb

	saved, err := prb.SaveTarget(probes.Target{
		ID:              "prb-edit",
		Name:            "Original Name",
		Type:            probes.TypeHTTP,
		URLOrAddr:       "https://example.com/health",
		TimeoutSeconds:  5,
		IntervalSeconds: 60,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("SaveTarget: %v", err)
	}

	id := auth.Identity{Username: "admin", Kind: "session", Scope: model.ScopeOperator}

	// Missing probe returns 404.
	req404 := httptest.NewRequest(http.MethodPut, "/api/v1/probes/nope", bytes.NewBufferString(`{"name":"X","type":"http","url_or_addr":"https://example.com","timeout_seconds":5,"interval_seconds":60,"enabled":true}`))
	req404.SetPathValue("id", "nope")
	w404 := httptest.NewRecorder()
	s.handleUpdateProbe(w404, req404, id)
	if w404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing probe, got %d: %s", w404.Code, w404.Body.String())
	}

	// Unknown JSON field rejected by strict decoder.
	reqBad := httptest.NewRequest(http.MethodPut, "/api/v1/probes/"+saved.ID, bytes.NewBufferString(`{"bogus":true}`))
	reqBad.SetPathValue("id", saved.ID)
	wBad := httptest.NewRecorder()
	s.handleUpdateProbe(wBad, reqBad, id)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d: %s", wBad.Code, wBad.Body.String())
	}

	// Valid update enforces path ID even if body contains a different id.
	body := `{"id":"hijack","name":"Updated Name","type":"http","url_or_addr":"https://example.com/ready","method":"HEAD","timeout_seconds":10,"interval_seconds":120,"enabled":false}`
	reqOK := httptest.NewRequest(http.MethodPut, "/api/v1/probes/"+saved.ID, bytes.NewBufferString(body))
	reqOK.SetPathValue("id", saved.ID)
	wOK := httptest.NewRecorder()
	s.handleUpdateProbe(wOK, reqOK, id)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid update, got %d: %s", wOK.Code, wOK.Body.String())
	}

	got, err := prb.GetTarget(saved.ID)
	if err != nil {
		t.Fatalf("GetTarget: %v", err)
	}
	if got.Name != "Updated Name" || got.URLOrAddr != "https://example.com/ready" || got.Method != "HEAD" || got.IntervalSeconds != 120 || got.Enabled {
		t.Fatalf("unexpected updated target: %+v", got)
	}
	if _, err := prb.GetTarget("hijack"); err == nil {
		t.Fatal("expected body id not to create hijacked probe")
	}
}
