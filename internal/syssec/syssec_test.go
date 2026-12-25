package syssec

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSSHConfigRoundTripAndValidation(t *testing.T) {
	orig := "# Main SSH config\nPort 22\nPermitRootLogin yes\nAllowUsers deploy\n"
	parsed := ParseSSHConfig(orig)
	if parsed.Port != 22 || parsed.PermitRootLogin != "yes" {
		t.Fatalf("unexpected parse: %+v", parsed)
	}

	patched, err := PatchSSHConfig(orig, SSHSettings{
		Port:                   2222,
		PermitRootLogin:        "no",
		PasswordAuthentication: "no",
		MaxAuthTries:           3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(patched, "# Main SSH config") || !strings.Contains(patched, "AllowUsers deploy") {
		t.Fatalf("patch dropped comments or untouched lines:\n%s", patched)
	}
	if !strings.Contains(patched, "Port 2222\n") || !strings.Contains(patched, "PasswordAuthentication no\n") {
		t.Fatalf("patch missing expected updates:\n%s", patched)
	}
	if err := ValidateSSHSettings(SSHSettings{Port: 70000}); !errors.Is(err, ErrInvalidSSHConfig) {
		t.Fatalf("expected invalid port error, got %v", err)
	}
	if err := ValidateSSHSettings(SSHSettings{MaxAuthTries: 99}); !errors.Is(err, ErrInvalidSSHConfig) {
		t.Fatalf("expected invalid MaxAuthTries error, got %v", err)
	}

	// SaveSSHConfig with temp file creates backup on apply and validates diff on dry-run.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	m := New(Options{
		SSHConfigPath: cfgPath,
		LookPath:      func(string) (string, error) { return "", errors.New("missing") },
	})
	dr, err := m.SaveSSHConfig(context.Background(), SSHSettings{Port: 2222}, true)
	if err != nil || !dr.DryRun || dr.Applied || !strings.Contains(dr.Diff, "+Port 2222") {
		t.Fatalf("unexpected dryrun save: %+v err=%v", dr, err)
	}
	applied, err := m.SaveSSHConfig(context.Background(), SSHSettings{Port: 2222}, false)
	if err != nil || !applied.Applied || applied.BackupPath == "" {
		t.Fatalf("unexpected live temp save: %+v err=%v", applied, err)
	}
}

func TestAuthorizedKeysCRUDAndSafety(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authorized_keys")
	validPayload := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	rawKey := "ssh-ed25519 " + validPayload + " laptop@keel"

	if _, err := AddAuthorizedKey(path, "ssh-bad "+validPayload); !errors.Is(err, ErrInvalidSSHKey) {
		t.Fatalf("expected bad key type rejected, got %v", err)
	}
	if _, err := AddAuthorizedKey(path, rawKey+"\nssh-ed25519 evil"); !errors.Is(err, ErrInvalidSSHKey) {
		t.Fatalf("expected newline injection rejected, got %v", err)
	}

	k, err := AddAuthorizedKey(path, rawKey)
	if err != nil || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("AddAuthorizedKey failed: %+v err=%v", k, err)
	}
	if _, err := AddAuthorizedKey(path, rawKey); !errors.Is(err, ErrDuplicateSSHKey) {
		t.Fatalf("expected duplicate rejected, got %v", err)
	}
	list, err := ListAuthorizedKeys(path)
	if err != nil || len(list) != 1 || list[0].Comment != "laptop@keel" {
		t.Fatalf("unexpected list: %+v err=%v", list, err)
	}
	if err := RemoveAuthorizedKey(path, k.ID); err != nil {
		t.Fatal(err)
	}
	list, _ = ListAuthorizedKeys(path)
	if len(list) != 0 {
		t.Fatalf("expected 0 keys after remove, got %d", len(list))
	}
}

func TestFail2banHostsAndToolbox(t *testing.T) {
	// Dryrun when fail2ban-client missing.
	mDry := New(Options{LookPath: func(string) (string, error) { return "", errors.New("missing") }})
	rep, err := mDry.Fail2banStatus(context.Background())
	if err != nil || rep.Available || !rep.DryRun {
		t.Fatalf("expected honest dryrun fail2ban status, got %+v err=%v", rep, err)
	}

	var unbanned []string
	m := New(Options{
		LookPath: func(string) (string, error) { return "/usr/bin/fake", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "fail2ban-client" && len(args) == 1 && args[0] == "status" {
				return []byte("Status\n|- Number of jail: 1\n`- Jail list: sshd\n"), nil
			}
			if name == "fail2ban-client" && len(args) == 2 && args[1] == "sshd" {
				return []byte("Status for the jail: sshd\n|- Filter\n|  |- Currently failed: 2\n|  `- Total failed: 9\n`- Actions\n   |- Currently banned: 1\n   |- Total banned: 4\n   `- Banned IP list: 203.0.113.10\n"), nil
			}
			if name == "fail2ban-client" && len(args) == 4 && args[0] == "set" {
				unbanned = args
				return []byte("1\n"), nil
			}
			if name == "who" {
				return []byte("admin pts/0 2026-12-19 10:00 (203.0.113.5)\n"), nil
			}
			return []byte("6.8.0-keel\n"), nil
		},
	})

	rep, err = m.Fail2banStatus(context.Background())
	if err != nil || !rep.Active || len(rep.Jails) != 1 || rep.Jails[0].CurrentlyBanned != 1 || rep.Jails[0].BannedIPs[0] != "203.0.113.10" {
		t.Fatalf("unexpected fail2ban report: %+v err=%v", rep, err)
	}
	if err := m.Fail2banUnban(context.Background(), "sshd;rm", "203.0.113.10"); !errors.Is(err, ErrInvalidJail) {
		t.Fatalf("expected ErrInvalidJail, got %v", err)
	}
	if err := m.Fail2banUnban(context.Background(), "sshd", "not-an-ip"); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("expected ErrInvalidIP, got %v", err)
	}
	if err := m.Fail2banUnban(context.Background(), "sshd", "203.0.113.10"); err != nil || len(unbanned) != 4 {
		t.Fatalf("unban failed: err=%v args=%v", err, unbanned)
	}
	if err := m.Fail2banBan(context.Background(), "sshd;rm", "203.0.113.10"); !errors.Is(err, ErrInvalidJail) {
		t.Fatalf("expected ErrInvalidJail on ban, got %v", err)
	}
	if err := m.Fail2banBan(context.Background(), "sshd", "not-an-ip"); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("expected ErrInvalidIP on ban, got %v", err)
	}
	if err := m.Fail2banBan(context.Background(), "sshd", "203.0.113.10"); err != nil || len(unbanned) != 4 || unbanned[2] != "banip" {
		t.Fatalf("ban failed: err=%v args=%v", err, unbanned)
	}
	sess, err := m.ListActiveSessions(context.Background())
	if err != nil || len(sess) != 1 || sess[0].Host != "203.0.113.5" {
		t.Fatalf("unexpected sessions: %+v err=%v", sess, err)
	}

	// Hosts round-trip & invalid IP rejection.
	hostsRaw := "127.0.0.1 localhost # loopback\n# 10.0.0.5 staging.internal\n"
	entries := ParseHosts(hostsRaw)
	if len(entries) != 2 || !entries[0].Enabled || entries[1].Enabled {
		t.Fatalf("unexpected hosts parse: %+v", entries)
	}
	rendered := RenderHosts(entries)
	if !strings.Contains(rendered, "127.0.0.1\tlocalhost # loopback") || !strings.Contains(rendered, "# 10.0.0.5\tstaging.internal") {
		t.Fatalf("unexpected hosts render:\n%s", rendered)
	}
	if err := ValidateHostEntry(HostEntry{IP: "999.1.1.1", Hostnames: []string{"bad.local"}, Enabled: true}); !errors.Is(err, ErrInvalidHost) {
		t.Fatalf("expected ErrInvalidHost, got %v", err)
	}

	resolv := filepath.Join(t.TempDir(), "resolv.conf")
	_ = os.WriteFile(resolv, []byte("nameserver 1.1.1.1\nnameserver 8.8.8.8\n"), 0o644)
	m.resolvPath = resolv
	snap := m.ToolboxInfo(context.Background())
	if snap.Hostname == "" || len(snap.DNSServers) != 2 {
		t.Fatalf("unexpected ToolboxInfo: %+v", snap)
	}
}

func TestFail2banStatusCacheAndInvalidation(t *testing.T) {
	calls := 0
	m := New(Options{
		LookPath: func(string) (string, error) { return "/usr/bin/fake", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "fail2ban-client" && len(args) == 1 && args[0] == "status" {
				calls++
				return []byte("Status\n|- Number of jail: 1\n`- Jail list: sshd\n"), nil
			}
			if name == "fail2ban-client" && len(args) == 2 && args[1] == "sshd" {
				return []byte("Status for the jail: sshd\n|- Actions\n   |- Currently banned: 1\n   `- Banned IP list: 203.0.113.10\n"), nil
			}
			return []byte("1\n"), nil
		},
	})

	ctx := context.Background()
	rep1, err := m.Fail2banStatus(ctx)
	if err != nil || !rep1.Active || calls != 1 {
		t.Fatalf("expected 1 status call, got calls=%d rep=%+v err=%v", calls, rep1, err)
	}
	// Mutating caller slice must not corrupt cache.
	rep1.Jails[0].BannedIPs[0] = "tampered"

	rep2, err := m.Fail2banStatus(ctx)
	if err != nil || calls != 1 || rep2.Jails[0].BannedIPs[0] != "203.0.113.10" {
		t.Fatalf("expected cached report without re-running CLI, got calls=%d rep=%+v err=%v", calls, rep2, err)
	}

	// Ban invalidates cache.
	if err := m.Fail2banBan(ctx, "sshd", "198.51.100.5"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Fail2banStatus(ctx); err != nil || calls != 2 {
		t.Fatalf("expected cache invalidated after Ban (calls=2), got calls=%d err=%v", calls, err)
	}

	// Unban invalidates cache.
	if err := m.Fail2banUnban(ctx, "sshd", "198.51.100.5"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Fail2banStatus(ctx); err != nil || calls != 3 {
		t.Fatalf("expected cache invalidated after Unban (calls=3), got calls=%d err=%v", calls, err)
	}
}

func TestSaveSSHConfigNonRootHostKeyFallbackAndSyntaxRejection(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(cfgPath, []byte("Port 22\nPermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Host-key permission error only -> dry-run preview falls back gracefully with warning.
	mPerm := New(Options{
		SSHConfigPath: cfgPath,
		LookPath:      func(string) (string, error) { return "/usr/sbin/sshd", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			return []byte(
				"Unable to load host key \"/etc/ssh/ssh_host_rsa_key\": permission denied\n" +
					"Could not load host key: /etc/ssh/ssh_host_ed25519_key\n" +
					"sshd: no hostkeys available -- exiting.\n",
			), errors.New("exit status 1")
		},
	})
	res, err := mPerm.SaveSSHConfig(context.Background(), SSHSettings{Port: 2222}, true)
	if err != nil {
		t.Fatalf("expected graceful fallback on host-key-only sshd -t failure, got err=%v", err)
	}
	if !res.DryRun || res.Validated || !strings.Contains(strings.ToLower(res.Message), "warning:") {
		t.Fatalf("unexpected fallback WriteResult: %+v", res)
	}

	// 2. Real syntax error alongside host-key warning MUST STILL FAIL.
	mSyntax := New(Options{
		SSHConfigPath: cfgPath,
		LookPath:      func(string) (string, error) { return "/usr/sbin/sshd", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			return []byte(
				"Could not load host key: /etc/ssh/ssh_host_rsa_key\n" +
					"/tmp/sshd_config line 4: Bad configuration option: InvalidDirective\n",
			), errors.New("exit status 255")
		},
	})
	if _, err := mSyntax.SaveSSHConfig(context.Background(), SSHSettings{Port: 2222}, true); err == nil {
		t.Fatal("expected real sshd syntax error to fail even when host-key errors are also present")
	}
}

func TestSaveHostsBindMountEBUSYAndEXDEVFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		errno syscall.Errno
	}{
		{"EBUSY", syscall.EBUSY},
		{"EXDEV", syscall.EXDEV},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			hostsPath := filepath.Join(dir, "hosts")
			if err := os.WriteFile(hostsPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
				t.Fatal(err)
			}

			origRename := renameFile
			t.Cleanup(func() { renameFile = origRename })
			renameFile = func(oldpath, newpath string) error {
				if newpath == hostsPath {
					return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: tc.errno}
				}
				return origRename(oldpath, newpath)
			}

			m := New(Options{HostsPath: hostsPath})
			res, err := m.SaveHosts([]HostEntry{
				{IP: "127.0.0.1", Hostnames: []string{"localhost"}, Enabled: true},
				{IP: "10.0.0.2", Hostnames: []string{"app.internal"}, Enabled: true},
			}, false)
			if err != nil {
				t.Fatalf("SaveHosts with %s rename error failed: %v", tc.name, err)
			}
			if !res.Applied || res.BackupPath == "" {
				t.Fatalf("expected Applied=true and BackupPath set, got %+v", res)
			}
			got, err := os.ReadFile(hostsPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(got), "10.0.0.2\tapp.internal") {
				t.Fatalf("hosts file not updated via in-place fallback:\n%s", string(got))
			}
			bak, err := os.ReadFile(res.BackupPath)
			if err != nil || string(bak) != "127.0.0.1 localhost\n" {
				t.Fatalf("expected backup created before in-place write, got %q err=%v", string(bak), err)
			}
		})
	}
}

func TestDefaultRunnerCapsOutputAt512KiB(t *testing.T) {
	out, err := defaultRunner(context.Background(), "/bin/sh", "-c", "head -c 786432 /dev/zero | tr '\\0' 'X'")
	if err != nil {
		t.Fatalf("defaultRunner failed: %v", err)
	}
	if len(out) != maxRunnerOutputBytes {
		t.Fatalf("expected defaultRunner output capped at %d bytes, got %d", maxRunnerOutputBytes, len(out))
	}
}

func TestDetectTimezoneFromLocaltimeSymlink(t *testing.T) {
	dir := t.TempDir()
	missingTZ := filepath.Join(dir, "missing-timezone")

	// 1. /etc/timezone takes precedence when present.
	tzFile := filepath.Join(dir, "timezone")
	if err := os.WriteFile(tzFile, []byte("Etc/UTC\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := detectTimezone(tzFile, filepath.Join(dir, "missing-localtime")); got != "Etc/UTC" {
		t.Fatalf("expected Etc/UTC from timezone file, got %q", got)
	}

	// 2. Linux/RHEL/Rocky/Arch/Alpine symlink ../usr/share/zoneinfo/Asia/Shanghai.
	ltLinux := filepath.Join(dir, "localtime-linux")
	if err := os.Symlink("../usr/share/zoneinfo/Asia/Shanghai", ltLinux); err != nil {
		t.Fatal(err)
	}
	if got := detectTimezone(missingTZ, ltLinux); got != "Asia/Shanghai" {
		t.Fatalf("expected Asia/Shanghai from linux symlink, got %q", got)
	}

	// 3. macOS symlink /var/db/timezone/zoneinfo/America/Los_Angeles.
	ltMac := filepath.Join(dir, "localtime-mac")
	if err := os.Symlink("/var/db/timezone/zoneinfo/America/Los_Angeles", ltMac); err != nil {
		t.Fatal(err)
	}
	if got := detectTimezone(missingTZ, ltMac); got != "America/Los_Angeles" {
		t.Fatalf("expected America/Los_Angeles from macOS symlink, got %q", got)
	}

	// 4. posix/ prefix stripped cleanly.
	if got := extractZoneinfoName("/usr/share/zoneinfo/posix/Europe/Berlin"); got != "Europe/Berlin" {
		t.Fatalf("expected Europe/Berlin, got %q", got)
	}
}
