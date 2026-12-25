// Package tlsinfo provides pure-stdlib TLS certificate inspection, PEM pair
// validation, ECDSA P-256 self-signed certificate generation, and safe read-only
// local certificate discovery (never reading or exposing private keys).
package tlsinfo

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ExpiringThresholdDays marks certificates expiring within this many days as "expiring".
const ExpiringThresholdDays = 30

const (
	maxPEMBytes              = 256 * 1024
	maxLocalFiles            = 200
	maxWalkDepth             = 4
	defaultPort              = 443
	defaultTimeout           = 8 * time.Second
	defaultValidDays         = 365
	localCertCacheTTL        = 60 * time.Second
	maxLocalCertCacheEntries = 64
)

// CertReport contains public metadata for an inspected or generated X.509 certificate.
// Private key material is never stored or returned in CertReport.
type CertReport struct {
	Source            string    `json:"source"` // remote|pem|local|generated
	Target            string    `json:"target"`
	Subject           string    `json:"subject,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	DNSNames          []string  `json:"dns_names,omitempty"`
	IPAddresses       []string  `json:"ip_addresses,omitempty"`
	SerialNumber      string    `json:"serial_number,omitempty"`
	FingerprintSHA256 string    `json:"fingerprint_sha256,omitempty"`
	NotBefore         time.Time `json:"not_before,omitempty"`
	NotAfter          time.Time `json:"not_after,omitempty"`
	DaysRemaining     int       `json:"days_remaining"`
	SelfSigned        bool      `json:"self_signed"`
	TLSVersion        string    `json:"tls_version,omitempty"`
	Status            string    `json:"status"` // ok|expiring|expired|error
	ChainError        string    `json:"chain_error,omitempty"`
	Error             string    `json:"error,omitempty"`
	CheckedAt         time.Time `json:"checked_at"`
}

// InspectRemote connects to host:port over TLS and reports certificate health.
// If chain verification fails, it retries once with InsecureSkipVerify solely
// to extract public leaf certificate metadata while recording ChainError.
func InspectRemote(ctx context.Context, host string, port int, timeout time.Duration) (CertReport, error) {
	host = strings.TrimSpace(host)
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\@?#") {
		return CertReport{}, errors.New("invalid TLS host")
	}
	if port <= 0 {
		port = defaultPort
	}
	if port > 65535 {
		return CertReport{}, fmt.Errorf("invalid port %d", port)
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	now := time.Now().UTC()

	dialer := &net.Dialer{Timeout: timeout}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	conn, err := dialer.DialContext(reqCtx, "tcp", target)
	if err != nil {
		return CertReport{Source: "remote", Target: target, Status: "error", Error: err.Error(), CheckedAt: now}, err
	}
	tconn := tls.Client(conn, tlsCfg)
	if err := tconn.HandshakeContext(reqCtx); err == nil {
		defer tconn.Close()
		st := tconn.ConnectionState()
		return reportFromState("remote", target, st, "", now), nil
	} else {
		_ = tconn.Close()
		chainErr := err.Error()

		// Retry with InsecureSkipVerify strictly to read leaf certificate metadata.
		conn2, err2 := dialer.DialContext(reqCtx, "tcp", target)
		if err2 != nil {
			return CertReport{Source: "remote", Target: target, Status: "error", ChainError: chainErr, Error: err2.Error(), CheckedAt: now}, err
		}
		tconn2 := tls.Client(conn2, &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS10,
			InsecureSkipVerify: true, //nolint:gosec // metadata inspection only after verified attempt failed
		})
		if err2 := tconn2.HandshakeContext(reqCtx); err2 != nil {
			_ = tconn2.Close()
			return CertReport{Source: "remote", Target: target, Status: "error", ChainError: chainErr, Error: err2.Error(), CheckedAt: now}, err2
		}
		defer tconn2.Close()
		return reportFromState("remote", target, tconn2.ConnectionState(), chainErr, now), nil
	}
}

// InspectConn performs a TLS client handshake over an already-established net.Conn
// (useful for testing with net.Pipe without binding TCP ports).
func InspectConn(ctx context.Context, conn net.Conn, serverName string, roots *x509.CertPool) (CertReport, error) {
	now := time.Now().UTC()
	target := serverName
	if target == "" {
		target = "conn"
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tconn := tls.Client(conn, &tls.Config{
		ServerName: serverName,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	})
	defer tconn.Close()
	if err := tconn.HandshakeContext(ctx); err != nil {
		return CertReport{Source: "remote", Target: target, Status: "error", ChainError: err.Error(), Error: err.Error(), CheckedAt: now}, err
	}
	return reportFromState("remote", target, tconn.ConnectionState(), "", now), nil
}

// ValidatePEMPair parses a certificate PEM chain and matching private key PEM,
// verifying cryptographic key match and reporting public certificate metadata.
func ValidatePEMPair(certPEM, keyPEM string) (CertReport, error) {
	if len(certPEM) > maxPEMBytes || len(keyPEM) > maxPEMBytes {
		return CertReport{}, errors.New("PEM payload exceeds 256 KiB limit")
	}
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return CertReport{}, errors.New("both certificate PEM and private key PEM are required")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return CertReport{}, fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return CertReport{}, errors.New("certificate PEM contains no certificates")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return CertReport{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	target := leaf.Subject.CommonName
	if target == "" && len(leaf.DNSNames) > 0 {
		target = leaf.DNSNames[0]
	}
	return reportFromLeaf("pem", target, leaf, "", "", time.Now().UTC()), nil
}

// GenerateSelfSigned generates an ECDSA P-256 self-signed TLS certificate for
// the specified DNS names and/or IP addresses.
func GenerateSelfSigned(hosts []string, days int) (certPEM, keyPEM string, report CertReport, err error) {
	var cleanHosts []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if strings.ContainsAny(h, " \t\r\n/\\") {
			return "", "", CertReport{}, fmt.Errorf("invalid host entry %q", h)
		}
		cleanHosts = append(cleanHosts, h)
	}
	if len(cleanHosts) == 0 {
		return "", "", CertReport{}, errors.New("at least one hostname or IP address is required")
	}
	if days <= 0 {
		days = defaultValidDays
	}
	if days > 3650 {
		return "", "", CertReport{}, errors.New("validity days must not exceed 3650")
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", CertReport{}, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", CertReport{}, err
	}

	now := time.Now().UTC().Truncate(time.Second)
	notAfter := now.Add(time.Duration(days) * 24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cleanHosts[0],
			Organization: []string{"Keel Self-Signed"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range cleanHosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", CertReport{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", CertReport{}, err
	}
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return "", "", CertReport{}, err
	}
	rep := reportFromLeaf("generated", cleanHosts[0], leaf, "", "", now)
	return string(certBytes), string(keyBytes), rep, nil
}

type localCertCacheEntry struct {
	reports   []CertReport
	expiresAt time.Time
}

var (
	localCertCacheMu sync.RWMutex
	localCertCache   = make(map[string]localCertCacheEntry)
)

// InvalidateLocalCertCache clears the in-memory TTL cache used by DiscoverLocalCerts.
func InvalidateLocalCertCache() {
	localCertCacheMu.Lock()
	clear(localCertCache)
	localCertCacheMu.Unlock()
}

// DefaultLocalCertDirs lists common read-only TLS certificate directories on Linux and macOS hosts.
func DefaultLocalCertDirs() []string {
	dirs := []string{
		"/etc/letsencrypt/live",
		"/var/lib/caddy/.local/share/caddy/certificates",
		"/etc/caddy/certs",
		"/etc/nginx/ssl",
		"/etc/ssl/keel",
		"/opt/homebrew/etc/letsencrypt/live",
		"/opt/homebrew/etc/caddy/certs",
		"/opt/homebrew/etc/nginx/ssl",
		"/usr/local/etc/letsencrypt/live",
		"/usr/local/etc/caddy/certs",
		"/usr/local/etc/nginx/ssl",
		"/Library/Application Support/Caddy/certificates",
	}
	if runtime.GOOS == "darwin" {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			dirs = append(dirs, filepath.Join(home, "Library", "Application Support", "Caddy", "certificates"))
		}
	}
	return dirs
}

func cloneCertReports(src []CertReport) []CertReport {
	out := make([]CertReport, len(src))
	for i, r := range src {
		if len(r.DNSNames) > 0 {
			r.DNSNames = append([]string(nil), r.DNSNames...)
		}
		if len(r.IPAddresses) > 0 {
			r.IPAddresses = append([]string(nil), r.IPAddresses...)
		}
		out[i] = r
	}
	return out
}

func isSafeCertFilename(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	ext := filepath.Ext(lower)
	if ext != ".pem" && ext != ".crt" && ext != ".cer" {
		return false
	}
	if strings.Contains(lower, "privkey") || strings.Contains(lower, "key.") ||
		strings.HasSuffix(lower, "-key.pem") || strings.HasSuffix(lower, "_key.pem") {
		return false
	}
	return true
}

func isWithinAnyRoot(target string, roots []string) bool {
	for _, root := range roots {
		rel, err := filepath.Rel(root, target)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// DiscoverLocalCerts performs a bounded, read-only scan for public X.509
// certificate PEM files (cached for 60s). Symlinks are resolved safely via
// filepath.EvalSymlinks and accepted only when targeting regular non-key files
// inside allowed certificate roots (including sibling letsencrypt/archive dirs).
// Unreadable directories are skipped gracefully and files containing private
// keys are never reported or returned.
func DiscoverLocalCerts(dirs []string) []CertReport {
	if len(dirs) == 0 {
		dirs = DefaultLocalCertDirs()
	}
	normDirs := make([]string, 0, len(dirs))
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		normDirs = append(normDirs, filepath.Clean(d))
	}
	cacheKey := strings.Join(normDirs, "\x00")
	nowMono := time.Now()

	localCertCacheMu.RLock()
	if entry, ok := localCertCache[cacheKey]; ok && nowMono.Before(entry.expiresAt) {
		res := cloneCertReports(entry.reports)
		localCertCacheMu.RUnlock()
		return res
	}
	localCertCacheMu.RUnlock()

	reports := discoverLocalCertsUncached(normDirs)

	localCertCacheMu.Lock()
	if len(localCertCache) >= maxLocalCertCacheEntries {
		for k, v := range localCertCache {
			if !nowMono.Before(v.expiresAt) {
				delete(localCertCache, k)
			}
		}
		if len(localCertCache) >= maxLocalCertCacheEntries {
			clear(localCertCache)
		}
	}
	localCertCache[cacheKey] = localCertCacheEntry{
		reports:   cloneCertReports(reports),
		expiresAt: time.Now().Add(localCertCacheTTL),
	}
	localCertCacheMu.Unlock()

	return reports
}

func discoverLocalCertsUncached(dirs []string) []CertReport {
	now := time.Now().UTC()
	seen := make(map[string]bool)
	visitedReal := make(map[string]bool)
	reports := make([]CertReport, 0)
	scanned := 0

	type rootPair struct {
		walkRoot string
		realRoot string
	}
	roots := make([]rootPair, 0, len(dirs))
	allowedRoots := make([]string, 0, len(dirs)+2)
	allowedSeen := make(map[string]bool)
	addAllowed := func(p string) {
		if p != "" && !allowedSeen[p] {
			allowedSeen[p] = true
			allowedRoots = append(allowedRoots, p)
		}
	}

	for _, root := range dirs {
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		realRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		walkRoot := root
		if linfo, lErr := os.Lstat(root); lErr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			walkRoot = realRoot
		}
		roots = append(roots, rootPair{walkRoot: walkRoot, realRoot: realRoot})
		addAllowed(realRoot)

		// Let's Encrypt stores live/<domain>/*.pem as symlinks into sibling archive/<domain>/.
		if filepath.Base(realRoot) == "live" && strings.EqualFold(filepath.Base(filepath.Dir(realRoot)), "letsencrypt") {
			archiveCand := filepath.Join(filepath.Dir(realRoot), "archive")
			if realArchive, aErr := filepath.EvalSymlinks(archiveCand); aErr == nil {
				if st, sErr := os.Stat(realArchive); sErr == nil && st.IsDir() {
					addAllowed(realArchive)
				}
			}
		}
	}

	for _, rp := range roots {
		root := rp.walkRoot
		realRoot := rp.realRoot
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if scanned >= maxLocalFiles {
				return fs.SkipAll
			}
			rel, err := filepath.Rel(root, p)
			if err == nil && rel != "." {
				depth := strings.Count(rel, string(filepath.Separator)) + 1
				if d.IsDir() && depth > maxWalkDepth {
					return filepath.SkipDir
				}
			}
			if d.IsDir() {
				return nil
			}
			if !isSafeCertFilename(d.Name()) {
				return nil
			}

			var (
				readPath string
				fi       fs.FileInfo
			)
			if d.Type()&os.ModeSymlink != 0 {
				resolved, rErr := filepath.EvalSymlinks(p)
				if rErr != nil {
					return nil
				}
				if !isWithinAnyRoot(resolved, allowedRoots) {
					return nil
				}
				if !isSafeCertFilename(filepath.Base(resolved)) {
					return nil
				}
				fi, err = os.Stat(resolved)
				if err != nil || !fi.Mode().IsRegular() {
					return nil
				}
				if visitedReal[resolved] {
					return nil
				}
				visitedReal[resolved] = true
				readPath = resolved
			} else {
				fi, err = d.Info()
				if err != nil || !fi.Mode().IsRegular() {
					return nil
				}
				realPath := p
				if err == nil && rel != "" {
					realPath = filepath.Join(realRoot, rel)
				}
				if visitedReal[realPath] {
					return nil
				}
				visitedReal[realPath] = true
				readPath = p
			}

			if fi.Size() <= 0 || fi.Size() > maxPEMBytes {
				return nil
			}
			scanned++
			raw, err := os.ReadFile(readPath)
			if err != nil {
				return nil
			}
			if bytes.Contains(raw, []byte("PRIVATE KEY")) {
				return nil
			}
			block, _ := pem.Decode(raw)
			if block == nil || block.Type != "CERTIFICATE" {
				return nil
			}
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil
			}
			rep := reportFromLeaf("local", p, leaf, "", "", now)
			if seen[rep.FingerprintSHA256] {
				return nil
			}
			seen[rep.FingerprintSHA256] = true
			reports = append(reports, rep)
			return nil
		})
	}
	sort.Slice(reports, func(i, j int) bool {
		return reports[i].NotAfter.Before(reports[j].NotAfter)
	})
	return reports
}

func reportFromState(source, target string, st tls.ConnectionState, chainErr string, now time.Time) CertReport {
	if len(st.PeerCertificates) == 0 {
		return CertReport{
			Source:     source,
			Target:     target,
			TLSVersion: tlsVersionName(st.Version),
			Status:     "error",
			ChainError: chainErr,
			Error:      "server presented no peer certificates",
			CheckedAt:  now,
		}
	}
	return reportFromLeaf(source, target, st.PeerCertificates[0], tlsVersionName(st.Version), chainErr, now)
}

func reportFromLeaf(source, target string, leaf *x509.Certificate, tlsVer, chainErr string, now time.Time) CertReport {
	sum := sha256.Sum256(leaf.Raw)
	fp := strings.ToUpper(hex.EncodeToString(sum[:]))
	days := int(leaf.NotAfter.Sub(now).Hours() / 24)
	if leaf.NotAfter.Before(now) && days == 0 {
		days = -1
	}
	ips := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		ips = append(ips, ip.String())
	}
	selfSigned := isSelfSigned(leaf)
	status := "ok"
	switch {
	case leaf.NotAfter.Before(now):
		status = "expired"
	case days <= ExpiringThresholdDays:
		status = "expiring"
	case chainErr != "":
		status = "error"
	}
	return CertReport{
		Source:            source,
		Target:            target,
		Subject:           leaf.Subject.String(),
		Issuer:            leaf.Issuer.String(),
		DNSNames:          append([]string(nil), leaf.DNSNames...),
		IPAddresses:       ips,
		SerialNumber:      strings.ToUpper(leaf.SerialNumber.Text(16)),
		FingerprintSHA256: fp,
		NotBefore:         leaf.NotBefore.UTC(),
		NotAfter:          leaf.NotAfter.UTC(),
		DaysRemaining:     days,
		SelfSigned:        selfSigned,
		TLSVersion:        tlsVer,
		Status:            status,
		ChainError:        chainErr,
		CheckedAt:         now,
	}
}

func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return ""
	}
}
