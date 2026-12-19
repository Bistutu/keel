package firewall

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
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
		DeadmanDuration:  180 * time.Millisecond,
	}, "admin", "api")
	if err != nil || !out.Applied || out.PrevRevision.ID == "" || !out.Deadman.Active || len(out.State.Rules) != 4 {
		t.Fatalf("unexpected ApplyWithOptions: %+v err=%v", out, err)
	}
	time.Sleep(450 * time.Millisecond)

	after, err := mgr.GetState()
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Rules) != 3 {
		t.Fatalf("expected deadman rollback to restore 3 rules, got %d", len(after.Rules))
	}
	drv.mu.Lock()
	restores := drv.restores
	drv.mu.Unlock()
	if restores != 1 {
		t.Fatalf("expected OS driver Restore called once on Deadman rollback, got %d", restores)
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
