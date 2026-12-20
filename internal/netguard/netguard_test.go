package netguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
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

func TestPooledTransportKeepAliveReuseAndSSRF(t *testing.T) {
	var newConns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			newConns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	// Two separate NewSafeClient calls with same allowPrivate share the pooled Transport.
	c1 := NewSafeClient(2*time.Second, true)
	c2 := NewSafeClient(5*time.Second, true)
	cPub := NewSafeClient(2*time.Second, false)
	if c1.Transport != c2.Transport {
		t.Fatal("expected identical pooled Transport for same allowPrivate=true")
	}
	if c1.Transport == cPub.Transport {
		t.Fatal("expected distinct pooled Transports for allowPrivate=true vs false")
	}

	for i, c := range []*http.Client{c1, c2} {
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatalf("req %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("req %d status=%d", i, resp.StatusCode)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 keep-alive TCP connection reused across 2 clients, got %d", got)
	}

	// Public client still blocks loopback; private client still blocks metadata IP.
	if resp, err := cPub.Get(srv.URL); !errors.Is(err, ErrBlockedAddress) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("expected public client to block loopback, got err=%v", err)
	}
	if resp, err := c1.Get("http://169.254.169.254/latest/meta-data/"); !errors.Is(err, ErrBlockedAddress) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("expected private client to block metadata IP, got err=%v", err)
	}
}
