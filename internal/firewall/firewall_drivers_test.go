package firewall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/testsim"
)

func TestFirewallDriversWithTestSimShimsAndFaults(t *testing.T) {
	_, stateDir, traceFile := testsim.ActivateShims(t)
	resetDriverCache()
	t.Cleanup(resetDriverCache)

	ctx := context.Background()
	st := DefaultState()
	st.Rules = append(st.Rules,
		model.FirewallRule{ID: "r-udp", Action: "allow", Direction: "in", Protocol: "udp", Port: "53", Source: "10.0.0.0/8", Interface: "eth0", Enabled: true},
		model.FirewallRule{ID: "r-out", Action: "deny", Direction: "out", Protocol: "tcp", Port: "8000:8080", Source: "any", Interface: "eth0", Enabled: true},
		model.FirewallRule{ID: "r-any", Action: "allow", Direction: "in", Protocol: "any", Port: "any", Source: "192.168.1.0/24", Enabled: true},
		model.FirewallRule{ID: "r-any-port", Action: "allow", Direction: "in", Protocol: "any", Port: "9000", Source: "any", Enabled: true},
		model.FirewallRule{ID: "r-dis", Action: "deny", Direction: "in", Protocol: "tcp", Port: "9999", Enabled: false},
	)

	// 1. nftablesDriver: Available, Apply, Status, Restore, syntax/apply fault injection.
	nft := nftablesDriver{}
	if nft.Name() != "nftables" || !nft.Available() {
		t.Fatalf("expected nftablesDriver available under shims")
	}
	nftRendered := renderForDriver(nft, st)
	if err := nft.Apply(ctx, nftRendered); err != nil {
		t.Fatalf("nft.Apply failed: %v", err)
	}
	if active, err := nft.Status(ctx); err != nil || !active {
		t.Fatalf("nft.Status failed: active=%v err=%v", active, err)
	}
	if err := nft.Restore(ctx, nftRendered); err != nil {
		t.Fatalf("nft.Restore failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "nft.rules")); err != nil {
		t.Fatalf("expected nft.rules written by shim: %v", err)
	}
	// Fault injection on nft validate and apply.
	t.Setenv("KEEL_SIM_FAIL", "nft:validate")
	if err := nft.Apply(ctx, nftRendered); err == nil || !strings.Contains(err.Error(), "syntax check") {
		t.Fatalf("expected nft syntax check error, got %v", err)
	}
	t.Setenv("KEEL_SIM_FAIL", "nft:apply")
	if err := nft.Apply(ctx, nftRendered); err == nil || !strings.Contains(err.Error(), "apply failed") {
		t.Fatalf("expected nft apply error, got %v", err)
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// 2. ufwDriver + RenderUFW: Available, Apply, Status, Restore, fault injection.
	ufw := ufwDriver{}
	if ufw.Name() != "ufw" || !ufw.Available() {
		t.Fatalf("expected ufwDriver available under shims")
	}
	ufwCmds := RenderUFW(st)
	joinedUFW := strings.Join(ufwCmds, "\n")
	for _, want := range []string{
		"ufw default deny incoming",
		"ufw default allow outgoing",
		"ufw allow in from 10.0.0.0/8 to any port 53 proto udp",
		"ufw deny out from any to any port 8000:8080 proto tcp",
		"ufw allow in from 192.168.1.0/24 to any port any",
		"ufw allow in from any to any port 9000",
		"ufw --force enable",
	} {
		if !strings.Contains(joinedUFW, want) {
			t.Errorf("RenderUFW missing %q in:\n%s", want, joinedUFW)
		}
	}
	disabledSt := DefaultState()
	disabledSt.Enabled = false
	if got := strings.Join(RenderUFW(disabledSt), "\n"); !strings.Contains(got, "ufw disable") {
		t.Fatalf("expected ufw disable for disabled state, got %q", got)
	}

	ufwRendered := renderForDriver(ufw, st)
	if err := ufw.Apply(ctx, "# comment line\n\n"+ufwRendered); err != nil {
		t.Fatalf("ufw.Apply failed: %v", err)
	}
	if active, err := ufw.Status(ctx); err != nil || !active {
		t.Fatalf("ufw.Status failed: active=%v err=%v", active, err)
	}
	if err := ufw.Restore(ctx, ufwRendered); err != nil {
		t.Fatalf("ufw.Restore failed: %v", err)
	}
	t.Setenv("KEEL_SIM_FAIL", "ufw:apply")
	if err := ufw.Apply(ctx, ufwRendered); err == nil {
		t.Fatal("expected ufw.Apply failure under KEEL_SIM_FAIL=ufw:apply")
	}
	t.Setenv("KEEL_SIM_FAIL", "ufw:status")
	if active, err := ufw.Status(ctx); err == nil || active {
		t.Fatalf("expected ufw.Status error under KEEL_SIM_FAIL=ufw:status, got active=%v err=%v", active, err)
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// 3. iptablesDriver: Apply, Restore, Status, fault injection.
	ipt := iptablesDriver{}
	iptRendered := renderForDriver(ipt, st)
	if err := ipt.Apply(ctx, iptRendered); err != nil {
		t.Fatalf("ipt.Apply failed: %v", err)
	}
	if err := ipt.Restore(ctx, iptRendered); err != nil {
		t.Fatalf("ipt.Restore failed: %v", err)
	}
	if active, err := ipt.Status(ctx); err != nil || !active {
		t.Fatalf("ipt.Status failed: active=%v err=%v", active, err)
	}
	t.Setenv("KEEL_SIM_FAIL", "iptables-restore:apply")
	if err := ipt.Apply(ctx, iptRendered); err == nil {
		t.Fatal("expected iptables-restore apply failure")
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// 4. dryRunDriver methods.
	dr := dryRunDriver{}
	if dr.Apply(ctx, "") != nil || dr.Restore(ctx, "") != nil {
		t.Fatal("dryRunDriver Apply/Restore should return nil")
	}
	if active, err := dr.Status(ctx); err != nil || active {
		t.Fatalf("dryRunDriver.Status unexpected: active=%v err=%v", active, err)
	}

	// Verify shims traced invocations cleanly.
	entries, err := testsim.ReadTrace(traceFile)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected shim traces recorded, len=%d err=%v", len(entries), err)
	}
}

func TestFirewallDriverDetectionPriorityAndCapProbe(t *testing.T) {
	// Exercise real hasCapNetAdmin() on Linux without crashing.
	_ = hasCapNetAdmin()
	if has, found := parseCapEffHasNetAdmin("Name:\ttest\n"); has || found {
		t.Fatalf("expected found=false when CapEff missing, got has=%v found=%v", has, found)
	}
	if has, found := parseCapEffHasNetAdmin("CapEff:\tNOTHEX\n"); has || found {
		t.Fatalf("expected found=false on malformed hex, got has=%v found=%v", has, found)
	}

	origCap := capNetAdminFunc
	capNetAdminFunc = func() bool { return true }
	t.Cleanup(func() {
		capNetAdminFunc = origCap
		resetDriverCache()
	})

	// Priority: nft > ufw > iptables > dryrun.
	for _, tc := range []struct {
		bins []string
		want string
	}{
		{[]string{"nft", "ufw", "iptables-restore"}, "nftables"},
		{[]string{"ufw", "iptables-restore"}, "ufw"},
		{[]string{"iptables-restore"}, "iptables"},
		{nil, "dryrun"},
	} {
		dir := t.TempDir()
		for _, b := range tc.bins {
			if err := os.WriteFile(filepath.Join(dir, b), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PATH", dir)
		resetDriverCache()
		if got := detectDriver(0).Name(); got != tc.want {
			t.Errorf("detectDriver(0) with bins=%v got %q, want %q", tc.bins, got, tc.want)
		}
	}
}

func TestFirewallCRUDPreviewConfirmRollbackAndDeadmanRecovery(t *testing.T) {
	_, _, _ = testsim.ActivateShims(t)
	resetDriverCache()
	t.Cleanup(resetDriverCache)

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	mgr := New(st)
	mgr.SetDriver(nftablesDriver{})
	defer mgr.Close()

	if mgr.DriverName() != "nftables" {
		t.Fatalf("expected DriverName=nftables, got %q", mgr.DriverName())
	}

	// Confirm when no deadman is armed returns inactive status cleanly.
	if dm, err := mgr.Confirm("admin", "unit"); err != nil || dm.Active {
		t.Fatalf("expected inactive confirm, got %+v err=%v", dm, err)
	}

	// RollbackNow with no prior revisions returns error.
	if _, _, err := mgr.RollbackNow("admin", "unit"); err == nil {
		t.Fatal("expected RollbackNow without history to fail")
	}

	base, err := mgr.GetState()
	if err != nil {
		t.Fatal(err)
	}

	// Preview under nftables and under iptables.
	prevNFT, err := mgr.Preview(base)
	if err != nil || !prevNFT.Valid || !strings.Contains(prevNFT.RenderedConfig, "table inet keel_filter") {
		t.Fatalf("unexpected nft Preview: %+v err=%v", prevNFT, err)
	}
	mgr.SetDriver(iptablesDriver{})
	prevIPT, err := mgr.Preview(base)
	if err != nil || !prevIPT.Valid || !strings.Contains(prevIPT.RenderedConfig, "*filter\n") {
		t.Fatalf("unexpected iptables Preview: %+v err=%v", prevIPT, err)
	}
	mgr.SetDriver(nftablesDriver{})

	// AddRule -> UpdateRule -> DeleteRule + Confirm + LastPrevRevisionID.
	added, _, err := mgr.AddRule(model.FirewallRule{
		Action: "allow", Direction: "in", Protocol: "tcp", Port: "8443", Source: "10.0.0.0/8", Enabled: true,
	}, base.Revision, "admin", "unit")
	if err != nil || len(added.Rules) != 4 {
		t.Fatalf("AddRule failed: %+v err=%v", added, err)
	}
	if mgr.LastPrevRevisionID() == "" {
		t.Fatal("expected LastPrevRevisionID populated")
	}
	newRuleID := added.Rules[3].ID
	if dm, err := mgr.Confirm("admin", "unit"); err != nil || dm.Active {
		t.Fatalf("Confirm after AddRule failed: %+v err=%v", dm, err)
	}

	updated, _, err := mgr.UpdateRule(newRuleID, model.FirewallRule{
		Action: "allow", Direction: "in", Protocol: "tcp", Port: "9443", Source: "10.0.0.0/8", Enabled: true,
	}, added.Revision, "admin", "unit")
	if err != nil || updated.Rules[3].Port != "9443" {
		t.Fatalf("UpdateRule failed: %+v err=%v", updated, err)
	}
	if _, _, err := mgr.UpdateRule("nonexistent", model.FirewallRule{}, updated.Revision, "admin", "unit"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on unknown UpdateRule, got %v", err)
	}

	// RollbackNow with active deadman restores pre-UpdateRule state (port 8443).
	rolled, _, err := mgr.RollbackNow("admin", "unit")
	if err != nil || rolled.Rules[3].Port != "8443" {
		t.Fatalf("RollbackNow with active deadman failed: %+v err=%v", rolled, err)
	}

	// DeleteRule + Confirm, then RollbackNow without active deadman rolls back via revision history.
	deleted, _, err := mgr.DeleteRule(newRuleID, rolled.Revision, "admin", "unit")
	if err != nil || len(deleted.Rules) != 3 {
		t.Fatalf("DeleteRule failed: %+v err=%v", deleted, err)
	}
	if _, _, err := mgr.DeleteRule("nonexistent", deleted.Revision, "admin", "unit"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on unknown DeleteRule, got %v", err)
	}
	_, _ = mgr.Confirm("admin", "unit")

	rolledHist, _, err := mgr.RollbackNow("admin", "unit")
	if err != nil || len(rolledHist.Rules) != 4 {
		t.Fatalf("RollbackNow via revision history failed: len=%d err=%v", len(rolledHist.Rules), err)
	}

	// Driver failure during ApplyWithOptions returns error and preserves previous state.
	t.Setenv("KEEL_SIM_FAIL", "nft:apply")
	failNext := rolledHist
	failNext.Rules = append(append([]model.FirewallRule(nil), rolledHist.Rules...), model.FirewallRule{
		ID: "will-fail", Action: "allow", Direction: "in", Protocol: "tcp", Port: "7777", Source: "any", Enabled: true,
	})
	if _, err := mgr.ApplyWithOptions(failNext, ApplyOptions{ExpectedRevision: rolledHist.Revision}, "admin", "unit"); err == nil {
		t.Fatal("expected ApplyWithOptions to fail when nft:apply fails")
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// Legacy Apply() wrapper + AllowProtectedOverride.
	ovState := rolledHist
	ovState.Rules = append(append([]model.FirewallRule(nil), rolledHist.Rules...), model.FirewallRule{
		ID: "deny-panel", Action: "deny", Direction: "in", Protocol: "tcp", Port: "8090", Source: "any", Enabled: true,
	})
	ovOut, err := mgr.ApplyWithOptions(ovState, ApplyOptions{
		ExpectedRevision:       rolledHist.Revision,
		AllowProtectedOverride: true,
		DeadmanDuration:        5 * time.Second,
	}, "admin", "unit")
	if err != nil || !ovOut.Applied {
		t.Fatalf("ApplyWithOptions with AllowProtectedOverride failed: %+v err=%v", ovOut, err)
	}
	_, _ = mgr.Confirm("admin", "unit")
	// Remove the temporary deny-panel rule so subsequent normal Apply calls don't trigger ProtectedPorts.
	beforeCrash, _, err := mgr.DeleteRule("deny-panel", ovOut.State.Revision, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mgr.Confirm("admin", "unit")

	// Crash recovery tests: recoverDeadmanOnStart with (a) already expired deadman and (b) unexpired deadman.
	crashNext := beforeCrash
	crashNext.Rules = append(append([]model.FirewallRule(nil), beforeCrash.Rules...), model.FirewallRule{
		ID: "crash-rule", Action: "allow", Direction: "in", Protocol: "tcp", Port: "6060", Source: "any", Enabled: true,
	})
	crashOut, err := mgr.ApplyWithOptions(crashNext, ApplyOptions{
		ExpectedRevision: beforeCrash.Revision,
		DeadmanDuration:  10 * time.Second,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	mgr.Close()

	// (a) Simulate process restart AFTER deadman already expired.
	expiredAt := time.Now().UTC().Add(-time.Second)
	expiredDM := model.DeadmanStatus{
		Active:     true,
		Driver:     "nftables",
		RevisionID: crashOut.PrevRevision.ID,
		ArmedAt:    &expiredAt,
		ExpiresAt:  &expiredAt,
		Summary:    "expired crash recovery",
	}
	rawDM, _ := json.Marshal(expiredDM)
	if err := st.WritePrivate(deadmanRelPath, string(rawDM)); err != nil {
		t.Fatal(err)
	}
	mgrRecovered := New(st)
	mgrRecovered.SetDriver(nftablesDriver{})
	defer mgrRecovered.Close()
	afterRec, err := mgrRecovered.GetState()
	if err != nil {
		t.Fatal(err)
	}
	if len(afterRec.Rules) != len(beforeCrash.Rules) {
		t.Fatalf("expected immediate rollback on expired deadman recovery: got %d rules want %d", len(afterRec.Rules), len(beforeCrash.Rules))
	}

	// (b) Simulate process restart WHILE deadman still has 80ms remaining.
	crashOut2, err := mgrRecovered.ApplyWithOptions(crashNext, ApplyOptions{
		ExpectedRevision: afterRec.Revision,
		DeadmanDuration:  10 * time.Second,
	}, "admin", "unit")
	if err != nil {
		t.Fatal(err)
	}
	mgrRecovered.Close()

	soon := time.Now().UTC().Add(80 * time.Millisecond)
	liveDM := model.DeadmanStatus{
		Active:     true,
		Driver:     "nftables",
		RevisionID: crashOut2.PrevRevision.ID,
		ArmedAt:    &expiredAt,
		ExpiresAt:  &soon,
		Summary:    "unexpired crash recovery",
	}
	rawLiveDM, _ := json.Marshal(liveDM)
	if err := st.WritePrivate(deadmanRelPath, string(rawLiveDM)); err != nil {
		t.Fatal(err)
	}
	mgrRecovered2 := New(st)
	defer mgrRecovered2.Close()
	testsim.Eventually(t, 2*time.Second, func() bool {
		if mgrRecovered2.Deadman().Active {
			return false
		}
		cur, gErr := mgrRecovered2.GetState()
		return gErr == nil && len(cur.Rules) == len(beforeCrash.Rules)
	}, "unexpired recovered deadman did not auto-rollback")
}

func TestFirewallValidationEdgeCasesAndHelpers(t *testing.T) {
	bad := model.FirewallState{
		Enabled:         true,
		DefaultInbound:  "bogus",
		DefaultOutbound: "bogus",
		DockerGuard:     false,
		Rules: []model.FirewallRule{
			{Action: "drop", Direction: "sideways", Protocol: "icmp", Family: "ipx", Source: "not-a-cidr", Interface: "bad iface!", Port: "abc", Comment: "ok;evil", Enabled: true},
			{Action: "allow", Direction: "in", Protocol: "tcp", Port: "9000:8000", Source: "any", Enabled: true},
			{Action: "allow", Direction: "in", Protocol: "tcp", Port: "70000", Source: "any", Enabled: true},
		},
	}
	errs, warns, risk := ValidateState(bad)
	if len(errs) < 9 || len(warns) == 0 || risk != "medium" {
		t.Fatalf("expected comprehensive validation errors & warnings, got errs=%v warns=%v risk=%q", errs, warns, risk)
	}

	// Missing SSH rule under default deny inbound triggers high-risk warning + protectedViolation.
	noSSH := DefaultState()
	noSSH.DockerGuard = false
	noSSH.Rules = []model.FirewallRule{
		{ID: "http", Action: "allow", Direction: "in", Protocol: "tcp", Port: "80", Source: "any", Enabled: true},
	}
	errs2, warns2, risk2 := ValidateState(noSSH)
	if len(errs2) != 0 || risk2 != "high" || len(warns2) < 2 {
		t.Fatalf("expected high-risk warning without SSH allow rule, got errs=%v warns=%v risk=%q", errs2, warns2, risk2)
	}
	if viols := protectedViolations(noSSH); len(viols) == 0 {
		t.Fatal("expected protectedViolations to report missing SSH 22/tcp")
	}
	noSSH.Enabled = false
	if viols := protectedViolations(noSSH); len(viols) != 0 {
		t.Fatalf("expected no protected violations when firewall disabled, got %v", viols)
	}

	// portMatches & validPortRange edge cases.
	if !portMatches("", 22) || !portMatches("any", 22) || !portMatches("20:25", 22) || portMatches("20:25", 80) || portMatches("1:2:3", 22) {
		t.Fatal("portMatches edge case failed")
	}
	if validPortRange("0") || validPortRange("65536") || validPortRange("100:50") || !validPortRange("80:443") {
		t.Fatal("validPortRange edge case failed")
	}
}
