package syssec

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/testsim"
)

func TestSysSecFullLifecycleViaTestSimShims(t *testing.T) {
	_, _, traceFile := testsim.ActivateShims(t)

	dir := t.TempDir()
	sshPath := filepath.Join(dir, "sshd_config")
	hostsPath := filepath.Join(dir, "hosts")
	resolvPath := filepath.Join(dir, "resolv.conf")
	authKeysPath := filepath.Join(dir, "authorized_keys")

	origSSH := strings.Join([]string{
		"# Keel test sshd_config",
		"Port 22",
		"PermitRootLogin yes",
		"PasswordAuthentication yes",
		"PubkeyAuthentication yes",
		"MaxAuthTries 6",
		"X11Forwarding yes",
		"LoginGraceTime 60",
		"ClientAliveInterval 300",
		"ClientAliveCountMax 3",
		"Port 2222 # duplicate ignored by OpenSSH first-match-wins",
		"",
	}, "\n")
	if err := os.WriteFile(sshPath, []byte(origSSH), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost # local\n# 10.0.0.9 old.internal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resolvPath, []byte("nameserver 1.1.1.1\nnameserver invalid\nnameserver 8.8.8.8\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	m := New(Options{
		SSHConfigPath: sshPath,
		HostsPath:     hostsPath,
		ResolvPath:    resolvPath,
	})
	ctx := context.Background()

	// 1. LoadSSHConfig & ParseSSHConfig directives.
	s, raw, err := m.LoadSSHConfig()
	if err != nil || raw == "" || s.Port != 22 || s.LoginGraceTime != 60 || s.ClientAliveInterval != 300 || s.ClientAliveCountMax != 3 || s.X11Forwarding != "yes" || s.PubkeyAuthentication != "yes" {
		t.Fatalf("unexpected LoadSSHConfig: s=%+v err=%v", s, err)
	}

	// ValidateSSHSettings negative cases.
	for _, bad := range []SSHSettings{
		{PermitRootLogin: "maybe"},
		{PasswordAuthentication: "sometimes"},
		{PubkeyAuthentication: "invalid"},
		{X11Forwarding: "invalid"},
		{LoginGraceTime: 2},
		{ClientAliveInterval: -1},
		{ClientAliveCountMax: 101},
	} {
		if err := ValidateSSHSettings(bad); !errors.Is(err, ErrInvalidSSHConfig) {
			t.Errorf("ValidateSSHSettings(%+v) expected ErrInvalidSSHConfig, got %v", bad, err)
		}
	}

	// 2. SaveSSHConfig via real sshd -t testsim shim (dry-run + live apply + fault injection).
	hardened := SSHSettings{
		Port:                   2222,
		PermitRootLogin:        "prohibit-password",
		PasswordAuthentication: "no",
		PubkeyAuthentication:   "yes",
		MaxAuthTries:           3,
		X11Forwarding:          "no",
		LoginGraceTime:         30,
		ClientAliveInterval:    120,
		ClientAliveCountMax:    2,
	}
	drySSH, err := m.SaveSSHConfig(ctx, hardened, true)
	if err != nil || !drySSH.DryRun || !drySSH.Validated || drySSH.Applied {
		t.Fatalf("unexpected dry-run SaveSSHConfig: %+v err=%v", drySSH, err)
	}
	liveSSH, err := m.SaveSSHConfig(ctx, hardened, false)
	if err != nil || liveSSH.DryRun || !liveSSH.Validated || !liveSSH.Applied || liveSSH.BackupPath == "" {
		t.Fatalf("unexpected live SaveSSHConfig: %+v err=%v", liveSSH, err)
	}
	reloaded, _, err := m.LoadSSHConfig()
	if err != nil || reloaded.Port != 2222 || reloaded.PermitRootLogin != "prohibit-password" || reloaded.X11Forwarding != "no" {
		t.Fatalf("reloaded sshd_config mismatch: %+v err=%v", reloaded, err)
	}

	t.Setenv("KEEL_SIM_FAIL", "sshd:test")
	if _, err := m.SaveSSHConfig(ctx, hardened, true); err == nil {
		t.Fatal("expected SaveSSHConfig failure under KEEL_SIM_FAIL=sshd:test")
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// LoadSSHConfig on missing file returns empty cleanly.
	mMissing := New(Options{SSHConfigPath: filepath.Join(dir, "missing_sshd"), HostsPath: filepath.Join(dir, "missing_hosts")})
	if _, rawM, err := mMissing.LoadSSHConfig(); err != nil || rawM != "" {
		t.Fatalf("expected clean empty LoadSSHConfig for missing file, got raw=%q err=%v", rawM, err)
	}

	// 3. LoadHosts & SaveHosts (dry-run + live + validation errors).
	entries, hostsRaw, err := m.LoadHosts()
	if err != nil || len(entries) != 2 || hostsRaw == "" {
		t.Fatalf("LoadHosts failed: len=%d err=%v", len(entries), err)
	}
	if _, _, err := mMissing.LoadHosts(); err != nil {
		t.Fatalf("LoadHosts on missing file should not fail: %v", err)
	}
	for _, bad := range []HostEntry{
		{IP: "", Hostnames: []string{"a.local"}},
		{IP: "127.0.0.1", Hostnames: nil},
		{IP: "127.0.0.1", Hostnames: []string{"bad host!"}},
		{IP: "127.0.0.1", Hostnames: []string{"ok.local"}, Comment: "line1\nline2"},
	} {
		if err := ValidateHostEntry(bad); !errors.Is(err, ErrInvalidHost) {
			t.Errorf("ValidateHostEntry(%+v) expected ErrInvalidHost, got %v", bad, err)
		}
	}

	nextHosts := []HostEntry{
		{IP: "127.0.0.1", Hostnames: []string{"localhost"}, Comment: "loopback", Enabled: true},
		{IP: "10.0.0.20", Hostnames: []string{"api.internal", "api"}, Enabled: true},
	}
	dryH, err := m.SaveHosts(nextHosts, true)
	if err != nil || !dryH.DryRun || dryH.Applied {
		t.Fatalf("dry-run SaveHosts failed: %+v err=%v", dryH, err)
	}
	liveH, err := m.SaveHosts(nextHosts, false)
	if err != nil || liveH.DryRun || !liveH.Applied || liveH.BackupPath == "" {
		t.Fatalf("live SaveHosts failed: %+v err=%v", liveH, err)
	}
	reEntries, _, err := m.LoadHosts()
	if err != nil || len(reEntries) != 2 || reEntries[1].IP != "10.0.0.20" {
		t.Fatalf("reloaded hosts mismatch: %+v err=%v", reEntries, err)
	}

	// 4. Fail2ban status, stateful ban/unban, and fault injection via testsim shims.
	f2b, err := m.Fail2banStatus(ctx)
	if err != nil || !f2b.Available || !f2b.Active || len(f2b.Jails) != 2 {
		t.Fatalf("Fail2banStatus via shim failed: %+v err=%v", f2b, err)
	}
	if err := m.Fail2banBan(ctx, "sshd", "198.51.100.42"); err != nil {
		t.Fatalf("Fail2banBan via shim failed: %v", err)
	}
	f2bAfterBan, err := m.Fail2banStatus(ctx)
	if err != nil || !strings.Contains(strings.Join(f2bAfterBan.Jails[0].BannedIPs, ","), "198.51.100.42") {
		t.Fatalf("expected 198.51.100.42 banned in stateful shim, got %+v err=%v", f2bAfterBan, err)
	}
	if err := m.Fail2banUnban(ctx, "sshd", "198.51.100.42"); err != nil {
		t.Fatalf("Fail2banUnban via shim failed: %v", err)
	}
	f2bAfterUnban, err := m.Fail2banStatus(ctx)
	if err != nil || strings.Contains(strings.Join(f2bAfterUnban.Jails[0].BannedIPs, ","), "198.51.100.42") {
		t.Fatalf("expected 198.51.100.42 unbanned in stateful shim, got %+v err=%v", f2bAfterUnban, err)
	}
	t.Setenv("KEEL_SIM_FAIL", "fail2ban-client:status")
	m.InvalidateFail2banCache()
	if rep, err := m.Fail2banStatus(ctx); err != nil || rep.Active {
		t.Fatalf("expected inactive report when fail2ban-client status errors, got %+v err=%v", rep, err)
	}
	t.Setenv("KEEL_SIM_FAIL", "fail2ban-client:banip")
	if err := m.Fail2banBan(ctx, "sshd", "198.51.100.99"); err == nil {
		t.Fatal("expected Fail2banBan error under fault injection")
	}
	t.Setenv("KEEL_SIM_FAIL", "fail2ban-client:unbanip")
	if err := m.Fail2banUnban(ctx, "sshd", "198.51.100.99"); err == nil {
		t.Fatal("expected Fail2banUnban error under fault injection")
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// 5. Active sessions via `who` shim + fault injection.
	sessions, err := m.ListActiveSessions(ctx)
	if err != nil || len(sessions) != 2 || sessions[0].User != "admin" || sessions[1].User != "deploy" {
		t.Fatalf("ListActiveSessions via shim failed: %+v err=%v", sessions, err)
	}
	t.Setenv("KEEL_SIM_FAIL", "who:list")
	if failSess, err := m.ListActiveSessions(ctx); err != nil || len(failSess) != 0 {
		t.Fatalf("expected empty sessions on who failure, got %+v err=%v", failSess, err)
	}
	t.Setenv("KEEL_SIM_FAIL", "")

	// 6. Authorized keys edge cases (missing file, RemoveAuthorizedKey ErrNotFound).
	if list, err := ListAuthorizedKeys(authKeysPath); err != nil || len(list) != 0 {
		t.Fatalf("expected empty authorized_keys when absent, got %+v err=%v", list, err)
	}
	payload := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	if _, err := AddAuthorizedKey(authKeysPath, "ssh-rsa "+payload+" ops@host"); err != nil {
		t.Fatalf("AddAuthorizedKey ssh-rsa failed: %v", err)
	}
	if err := RemoveAuthorizedKey(authKeysPath, "missing-id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound removing missing key, got %v", err)
	}

	// 7. ToolboxInfo with temp resolv.conf.
	snap := m.ToolboxInfo(ctx)
	if snap.Hostname == "" || snap.Timezone == "" || len(snap.DNSServers) != 2 {
		t.Fatalf("unexpected ToolboxInfo: %+v", snap)
	}

	// Verify shims recorded traces cleanly.
	traces, err := testsim.ReadTrace(traceFile)
	if err != nil || len(traces) < 6 {
		t.Fatalf("expected >=6 syssec shim traces, got %d err=%v", len(traces), err)
	}
}
