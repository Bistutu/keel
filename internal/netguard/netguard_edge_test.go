package netguard

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/testsim"
)

func TestIsBlockedIPEdgeCases(t *testing.T) {
	// Zero/invalid netip.Addr must always be blocked.
	if !IsBlockedIP(netip.Addr{}, false) || !IsBlockedIP(netip.Addr{}, true) {
		t.Fatal("expected invalid zero netip.Addr to always be blocked")
	}

	// Always-blocked ranges (even with allowPrivate=true): link-local, multicast, unspecified, metadata, mapped metadata.
	alwaysBlocked := []string{
		"0.0.0.0",
		"::",
		"169.254.0.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"fe80::1",
		"fe80::dead:beef",
		"fd00:ec2::254",
		"224.0.0.1",
		"224.0.0.251",
		"239.255.255.250",
		"ff02::1",
		"ff05::2",
		"::ffff:0.0.0.0",
		"::ffff:224.0.0.1",
	}
	for _, s := range alwaysBlocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip, false) || !IsBlockedIP(ip, true) {
			t.Errorf("expected %s to always be blocked", s)
		}
	}

	// Private/loopback/CGNAT/ULA/IPv6-mapped private: blocked when allowPrivate=false, allowed when allowPrivate=true.
	privateBlocked := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:172.16.0.1",
		"::ffff:192.168.0.1",
		"100.64.0.0",
		"100.64.12.34",
		"100.127.255.255",
		"::ffff:100.64.0.1",
		"fc00::1",
		"fdff:ffff::1",
	}
	for _, s := range privateBlocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip, false) {
			t.Errorf("expected %s blocked when allowPrivate=false", s)
		}
		if IsBlockedIP(ip, true) {
			t.Errorf("expected %s allowed when allowPrivate=true", s)
		}
	}

	// Public IPs (including IPv6-mapped public IPv4) allowed in both modes.
	for _, s := range []string{"1.1.1.1", "93.184.216.34", "::ffff:1.1.1.1", "100.63.255.255", "100.128.0.0", "2606:4700:4700::1111"} {
		ip := netip.MustParseAddr(s)
		if IsBlockedIP(ip, false) || IsBlockedIP(ip, true) {
			t.Errorf("expected public IP %s allowed", s)
		}
	}
}

func TestCheckHostAndSafeDialContextEdgeCases(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Literal public IPv4, IPv6, and IPv6-mapped IPv4 unmap cleanly.
	got, err := CheckHost(ctx, "::ffff:1.1.1.1", false)
	if err != nil || got.String() != "1.1.1.1" {
		t.Fatalf("CheckHost(::ffff:1.1.1.1) = %v, %v; want 1.1.1.1", got, err)
	}
	if _, err := CheckHost(ctx, "::ffff:127.0.0.1", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for ::ffff:127.0.0.1, got %v", err)
	}
	if _, err := CheckHost(ctx, "100.64.0.1", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for CGNAT 100.64.0.1, got %v", err)
	}
	if _, err := CheckHost(ctx, "fc00::1", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for ULA fc00::1, got %v", err)
	}

	// DNS lookup for localhost exercises resolver path + dual-record blocking.
	if _, err := CheckHost(ctx, "localhost", false); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected CheckHost(localhost, false) blocked, got %v", err)
	}
	locIP, err := CheckHost(ctx, "localhost", true)
	if err != nil || !locIP.IsLoopback() {
		t.Fatalf("expected CheckHost(localhost, true) loopback, got %v err=%v", locIP, err)
	}

	// Cancelled/expired context rejects DNS resolution cleanly.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := CheckHost(canceledCtx, "nonexistent.invalid", false); err == nil {
		t.Fatal("expected error for canceled DNS lookup")
	}

	// SafeDialContext: default timeout (<=0), malformed address, and live loopback dial.
	dialPriv := SafeDialContext(0, true)
	if conn, err := dialPriv(ctx, "tcp", "missing-port"); err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("expected error for malformed host:port")
	}
	tcpTarget := testsim.NewProbeTCPTarget(t)
	conn, err := dialPriv(ctx, "tcp", tcpTarget.Addr())
	if err != nil {
		t.Fatalf("SafeDialContext(0, true) failed against loopback target: %v", err)
	}
	_ = conn.Close()

	dialPub := SafeDialContext(0, false)
	if conn, err := dialPub(ctx, "tcp", tcpTarget.Addr()); !errors.Is(err, ErrBlockedAddress) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("SafeDialContext(0, false) expected ErrBlockedAddress, got %v", err)
	}

	// NewSafeClient with timeout <= 0 applies default 5s timeout.
	c := NewSafeClient(0, false)
	if c.Timeout != 5*time.Second {
		t.Fatalf("expected default 5s timeout, got %v", c.Timeout)
	}
}
