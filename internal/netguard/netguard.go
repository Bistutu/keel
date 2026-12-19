package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

var (
	ErrBlockedAddress = errors.New("destination address blocked by SSRF policy")

	metadataPrefix = netip.MustParsePrefix("fd00:ec2::254/128")
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
)

// IsBlockedIP reports whether ip violates Keel's outbound SSRF policy.
// Cloud metadata (169.254.0.0/16, fe80::/10, fd00:ec2::254), unspecified, and multicast
// addresses are ALWAYS blocked. Loopback, RFC1918, ULA, and CGNAT are blocked unless
// allowPrivate is true (for legitimate local reverse-proxy upstream probes).
func IsBlockedIP(ip netip.Addr, allowPrivate bool) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return true
	}
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if metadataPrefix.Contains(ip) {
		return true
	}
	if allowPrivate {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || cgnatPrefix.Contains(ip) {
		return true
	}
	return false
}

// CheckHost resolves host and returns the first safe IP (or error if any resolved IP is blocked).
// Rejecting when ANY resolved record is unsafe defends against dual-record DNS bypasses.
func CheckHost(ctx context.Context, host string, allowPrivate bool) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(addr, allowPrivate) {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrBlockedAddress, addr.String())
		}
		return addr.Unmap(), nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("%w: no addresses for %s", ErrBlockedAddress, host)
	}
	for _, a := range addrs {
		if IsBlockedIP(a, allowPrivate) {
			return netip.Addr{}, fmt.Errorf("%w: %s resolved to %s", ErrBlockedAddress, host, a.String())
		}
	}
	return addrs[0].Unmap(), nil
}

// SafeDialContext resolves host once, validates every resolved IP against IsBlockedIP,
// and dials the validated IP directly so DNS rebinding cannot bypass the check.
func SafeDialContext(timeout time.Duration, allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ip, err := CheckHost(ctx, host, allowPrivate)
		if err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
}

// NewSafeClient returns an HTTP client configured with Proxy: nil, SSRF-safe dialing,
// bounded timeout, and disabled redirects (preventing redirect-to-metadata bypasses).
func NewSafeClient(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           SafeDialContext(timeout, allowPrivate),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
