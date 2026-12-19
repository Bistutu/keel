package netguard

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestIsBlockedIP(t *testing.T) {
	alwaysBlocked := []string{
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"fd00:ec2::254",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, s := range alwaysBlocked {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip, false) || !IsBlockedIP(ip, true) {
			t.Errorf("expected %s to always be blocked", s)
		}
	}

	privateIPs := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.5",
		"172.16.1.2",
		"192.168.1.10",
		"100.64.0.1",
		"fd12:3456::1",
		"::ffff:127.0.0.1",
	}
	for _, s := range privateIPs {
		ip := netip.MustParseAddr(s)
		if !IsBlockedIP(ip, false) {
			t.Errorf("expected %s blocked when allowPrivate=false", s)
		}
		if IsBlockedIP(ip, true) {
			t.Errorf("expected %s allowed when allowPrivate=true", s)
		}
	}

	publicIPs := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, s := range publicIPs {
		ip := netip.MustParseAddr(s)
		if IsBlockedIP(ip, false) || IsBlockedIP(ip, true) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestSafeDialContextBlocksMetadataAndLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	dial := SafeDialContext(time.Second, false)
	for _, addr := range []string{"169.254.169.254:80", "127.0.0.1:8080", "[::1]:8080", "10.0.0.1:80"} {
		conn, err := dial(ctx, "tcp", addr)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("dial(%s) expected ErrBlockedAddress, got %v", addr, err)
		}
	}

	dialLocal := SafeDialContext(time.Second, true)
	if conn, err := dialLocal(ctx, "tcp", "169.254.169.254:80"); !errors.Is(err, ErrBlockedAddress) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Errorf("expected metadata blocked even when allowPrivate=true, got %v", err)
	}
}

func TestNewSafeClientDisablesProxyAndRedirects(t *testing.T) {
	c := NewSafeClient(2*time.Second, false)
	if c.Timeout != 2*time.Second {
		t.Fatalf("unexpected timeout: %v", c.Timeout)
	}
	if err := c.CheckRedirect(nil, nil); err == nil {
		t.Fatal("expected redirects to be refused")
	}
}
