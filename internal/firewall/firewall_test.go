package firewall

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

func TestFirewallDeadmanAutoRollbackAndOptimisticLock(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := New(st)
	defer mgr.Close()

	base, err := mgr.GetState()
	if err != nil {
		t.Fatal(err)
	}
	next := base
	next.DockerGuard = true
	next.Rules = append(next.Rules, model.FirewallRule{
		Action: "allow", Direction: "in", Protocol: "tcp", Port: "8443", Source: "any", Enabled: true,
	})
	nft := RenderNFTables(next)
	if !strings.Contains(nft, "keel_docker_guard") || !strings.Contains(nft, "dport 8443 accept") {
		t.Fatalf("unexpected nftables output:\n%s", nft)
	}

	// Wrong expectedRevision must fail with ErrRuleStale.
	if _, _, _, err := mgr.Apply(next, 999, "admin", "api", time.Second); !errors.Is(err, ErrRuleStale) {
		t.Fatalf("expected ErrRuleStale, got %v", err)
	}

	// Short deadman window auto-rolls back.
	applied, _, dm, err := mgr.Apply(next, base.Revision, "admin", "api", 180*time.Millisecond)
	if err != nil || !dm.Active || len(applied.Rules) != 4 {
		t.Fatalf("unexpected apply: rules=%d dm=%+v err=%v", len(applied.Rules), dm, err)
	}
	time.Sleep(450 * time.Millisecond)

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
