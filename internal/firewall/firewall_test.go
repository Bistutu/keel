package firewall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/testsim"
)

type fakeFWDriver struct {
	mu       sync.Mutex
	name     string
	avail    bool
	applies  int
	restores int
	last     string
}

func (f *fakeFWDriver) Name() string    { return f.name }
func (f *fakeFWDriver) Available() bool { return f.avail }
func (f *fakeFWDriver) Apply(_ context.Context, r string) error {
	f.mu.Lock()
	f.applies++
	f.last = r
	f.mu.Unlock()
	return nil
}
func (f *fakeFWDriver) Restore(_ context.Context, r string) error {
	f.mu.Lock()
	f.restores++
	f.last = r
	f.mu.Unlock()
	return nil
}
func (f *fakeFWDriver) Status(context.Context) (bool, error) { return f.avail, nil }

func TestNFTablesRenderingAndValidation(t *testing.T) {
	st := DefaultState()
	st.Rules = append(st.Rules,
		model.FirewallRule{ID: "any-port", Action: "allow", Direction: "in", Protocol: "any", Port: "53", Source: "2001:db8::/32", Enabled: true},
		model.FirewallRule{ID: "bad-src", Action: "allow", Direction: "in", Protocol: "tcp", Port: "80", Source: "1.2.3.4 accept", Enabled: true},
	)
	errs, _, _ := ValidateState(st)
	if len(errs) == 0 {
		t.Fatal("expected invalid CIDR error for bad source")
	}
	st.Rules = st.Rules[:len(st.Rules)-1]
	nft := RenderNFTables(st)
	if !strings.Contains(nft, "type filter hook forward priority -1") {
		t.Fatalf("expected hooked forward chain in keel_docker_guard:\n%s", nft)
	}
	if !strings.Contains(nft, "ip6 saddr 2001:db8::/32") {
		t.Fatalf("expected ip6 saddr for IPv6 source:\n%s", nft)
	}
	if !strings.Contains(nft, "meta l4proto { tcp, udp } th dport 53 accept") {
		t.Fatalf("expected protocol=any with port to preserve port restriction:\n%s", nft)
	}
}

func TestFirewallDeadmanOSRollbackAndProtectedPorts(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mgr := New(st)
	drv := &fakeFWDriver{name: "nftables", avail: true}
	mgr.SetDriver(drv)
	defer mgr.Close()

	base, err := mgr.GetState()
	if err != nil {
		t.Fatal(err)
	}

	// Explicitly denying protected port 8090 must be refused without override.
	denyPanel := base
	denyPanel.Rules = append(append([]model.FirewallRule(nil), base.Rules...), model.FirewallRule{
		Action: "deny", Direction: "in", Protocol: "tcp", Port: "8090", Source: "any", Enabled: true,
	})
	if _, _, _, err := mgr.Apply(denyPanel, base.Revision, "admin", "api", time.Second); !errors.Is(err, ErrProtectedBlock) {
		t.Fatalf("expected ErrProtectedBlock, got %v", err)
	}

	next := base
	next.DockerGuard = true
	next.Rules = append(append([]model.FirewallRule(nil), base.Rules...), model.FirewallRule{
		Action: "allow", Direction: "in", Protocol: "tcp", Port: "8443", Source: "any", Enabled: true,
	})

	// Wrong expectedRevision must fail with ErrRuleStale.
	if _, _, _, err := mgr.Apply(next, 999, "admin", "api", time.Second); !errors.Is(err, ErrRuleStale) {
		t.Fatalf("expected ErrRuleStale, got %v", err)
	}

	out, err := mgr.ApplyWithOptions(next, ApplyOptions{
		ExpectedRevision: base.Revision,
		DeadmanDuration:  120 * time.Millisecond,
	}, "admin", "api")
	if err != nil || !out.Applied || out.PrevRevision.ID == "" || !out.Deadman.Active || len(out.State.Rules) != 4 {
		t.Fatalf("unexpected ApplyWithOptions: %+v err=%v", out, err)
	}
	testsim.Eventually(t, 2*time.Second, func() bool {
		drv.mu.Lock()
		r := drv.restores
		drv.mu.Unlock()
		return !mgr.Deadman().Active && r == 1
	}, "deadman auto-rollback did not finish OS driver restore")

	after, err := mgr.GetState()
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Rules) != 3 {
		t.Fatalf("expected deadman rollback to restore 3 rules, got %d", len(after.Rules))
	}
	if mgr.Deadman().Active {
		t.Fatal("expected deadman inactive after auto-rollback")
	}
}

func TestDetectDriverFallsBackToDryRunWhenUnprivileged(t *testing.T) {
	if drv := detectDriver(1000); drv.Name() != "dryrun" || drv.Available() {
		t.Fatalf("expected dryrun driver for non-root euid=1000, got name=%q avail=%v", drv.Name(), drv.Available())
	}
}

func TestRenderIPTablesSave(t *testing.T) {
	st := DefaultState()
	st.Rules = append(st.Rules,
		model.FirewallRule{ID: "any-53", Action: "allow", Direction: "in", Protocol: "any", Port: "53", Source: "10.0.0.0/8", Interface: "eth0", Enabled: true},
		model.FirewallRule{ID: "range-out", Action: "deny", Direction: "out", Protocol: "udp", Port: "8000:8080", Source: "any", Interface: "eth*", Enabled: true},
		model.FirewallRule{ID: "v6-skip", Action: "allow", Direction: "in", Protocol: "tcp", Port: "443", Source: "2001:db8::/32", Enabled: true},
	)

	out := RenderIPTablesSave(st)
	for _, want := range []string{
		"*filter\n",
		":INPUT DROP [0:0]\n",
		":FORWARD ACCEPT [0:0]\n",
		":OUTPUT ACCEPT [0:0]\n",
		":DOCKER-USER - [0:0]\n",
		":KEEL-DOCKER-IN - [0:0]\n",
		"-F INPUT\n",
		"-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
		"-A INPUT -i lo -j ACCEPT\n",
		"-A INPUT -p tcp --dport 22 -j ACCEPT\n",
		"-A INPUT -i eth0 -s 10.0.0.0/8 -p tcp --dport 53 -j ACCEPT\n",
		"-A INPUT -i eth0 -s 10.0.0.0/8 -p udp --dport 53 -j ACCEPT\n",
		"-A OUTPUT -o eth+ -p udp --dport 8000:8080 -j DROP\n",
		"# skipped IPv6 rule v6-skip",
		"-A DOCKER-USER -o docker+ -j KEEL-DOCKER-IN\n",
		"-A KEEL-DOCKER-IN -j DROP\n",
		"COMMIT\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("RenderIPTablesSave missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "table inet keel_filter") {
		t.Fatalf("RenderIPTablesSave emitted NFTables syntax:\n%s", out)
	}
	if strings.Contains(out, "-s 2001:db8::/32") {
		t.Fatalf("RenderIPTablesSave emitted IPv6 address into IPv4 iptables ruleset:\n%s", out)
	}

	// Disabled firewall renders ACCEPT default policies and omits DOCKER-USER guard.
	disabled := DefaultState()
	disabled.Enabled = false
	outDis := RenderIPTablesSave(disabled)
	if !strings.Contains(outDis, ":INPUT ACCEPT [0:0]\n") || strings.Contains(outDis, ":DOCKER-USER") {
		t.Fatalf("unexpected disabled RenderIPTablesSave:\n%s", outDis)
	}
}

func TestIPTablesDriverViaPathShim(t *testing.T) {
	binDir := t.TempDir()
	argsFile := filepath.Join(binDir, "restore.args")
	stdinFile := filepath.Join(binDir, "restore.stdin")

	restoreShim := filepath.Join(binDir, "iptables-restore")
	restoreScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" > '" + argsFile + "'\nwhile IFS= read -r line || [ -n \"$line\" ]; do printf '%s\\n' \"$line\"; done > '" + stdinFile + "'\n"
	if err := os.WriteFile(restoreShim, []byte(restoreScript), 0o700); err != nil {
		t.Fatal(err)
	}
	iptShim := filepath.Join(binDir, "iptables")
	if err := os.WriteFile(iptShim, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", binDir)
	resetDriverCache()
	t.Cleanup(resetDriverCache)

	drv := iptablesDriver{}
	if !drv.Available() {
		t.Fatal("expected iptablesDriver.Available() == true with PATH shim")
	}
	if active, err := drv.Status(context.Background()); err != nil || !active {
		t.Fatalf("expected iptablesDriver.Status ok, got active=%v err=%v", active, err)
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mgr := New(st)
	mgr.SetDriver(drv)
	defer mgr.Close()

	base, err := mgr.GetState()
	if err != nil {
		t.Fatal(err)
	}
	next := base
	next.Rules = append(append([]model.FirewallRule(nil), base.Rules...), model.FirewallRule{
		ID: "allow-8443", Action: "allow", Direction: "in", Protocol: "tcp", Port: "8443", Source: "any", Enabled: true,
	})

	out, err := mgr.ApplyWithOptions(next, ApplyOptions{
		ExpectedRevision: base.Revision,
		DeadmanDuration:  5 * time.Second,
	}, "admin", "unit")
	if err != nil || !out.Applied || out.Driver != "iptables" {
		t.Fatalf("ApplyWithOptions with iptablesDriver failed: %+v err=%v", out, err)
	}
	_, _ = mgr.Confirm("admin", "unit")

	gotArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotArgs), "--noflush") {
		t.Fatalf("expected --noflush arg to iptables-restore, got %q", string(gotArgs))
	}
	gotStdin, err := os.ReadFile(stdinFile)
	if err != nil {
		t.Fatal(err)
	}
	stdinStr := string(gotStdin)
	if !strings.Contains(stdinStr, "*filter\n") || !strings.Contains(stdinStr, "--dport 8443 -j ACCEPT") || !strings.Contains(stdinStr, "COMMIT\n") {
		t.Fatalf("iptables-restore received invalid ruleset:\n%s", stdinStr)
	}
	if strings.Contains(stdinStr, "table inet keel_filter") {
		t.Fatalf("iptables-restore received NFTables syntax:\n%s", stdinStr)
	}
}

func TestCapNetAdminProbeAndDetectDriver(t *testing.T) {
	// Typical unprivileged Docker container CapEff (00000000a80425fb) lacks bit 12 (0x1000).
	if has, found := parseCapEffHasNetAdmin("Name:\tkeel\nCapEff:\t00000000a80425fb\n"); !found || has {
		t.Fatalf("expected CapEff 00000000a80425fb to lack CAP_NET_ADMIN, got has=%v found=%v", has, found)
	}
	// Bit 12 set (0x1000).
	if has, found := parseCapEffHasNetAdmin("Name:\tkeel\nCapEff:\t0000000000001000\n"); !found || !has {
		t.Fatalf("expected CapEff 0000000000001000 to have CAP_NET_ADMIN, got has=%v found=%v", has, found)
	}
	if has, found := parseCapEffHasNetAdmin("Name:\tkeel\nCapEff:\t000001ffffffffff\n"); !found || !has {
		t.Fatalf("expected full CapEff to have CAP_NET_ADMIN, got has=%v found=%v", has, found)
	}

	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "iptables-restore"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	origProbe := capNetAdminFunc
	t.Cleanup(func() {
		capNetAdminFunc = origProbe
		resetDriverCache()
	})

	// Root without CAP_NET_ADMIN must degrade cleanly to dryrun.
	capNetAdminFunc = func() bool { return false }
	resetDriverCache()
	if drv := detectDriver(0); drv.Name() != "dryrun" {
		t.Fatalf("expected dryrun when euid=0 lacks CAP_NET_ADMIN, got %q", drv.Name())
	}

	// Root with CAP_NET_ADMIN detects iptables-restore from PATH and caches it.
	probeCalls := 0
	capNetAdminFunc = func() bool {
		probeCalls++
		return true
	}
	resetDriverCache()
	if drv := detectDriver(0); drv.Name() != "iptables" {
		t.Fatalf("expected iptables when euid=0 has CAP_NET_ADMIN, got %q", drv.Name())
	}
	if drv := detectDriver(0); drv.Name() != "iptables" {
		t.Fatalf("expected cached iptables driver, got %q", drv.Name())
	}
	if probeCalls != 1 {
		t.Fatalf("expected detectDriver to cache result (1 probe call), got %d", probeCalls)
	}
}
