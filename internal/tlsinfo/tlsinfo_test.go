package tlsinfo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGenerateAndValidatePEMPair(t *testing.T) {
	certPEM, keyPEM, rep, err := GenerateSelfSigned([]string{"keel.local", "127.0.0.1"}, 30)
	if err != nil {
		t.Fatalf("GenerateSelfSigned failed: %v", err)
	}
	if !rep.SelfSigned || rep.Status != "expiring" {
		t.Fatalf("expected self-signed expiring (<=30d) cert, got self_signed=%v status=%q days=%d", rep.SelfSigned, rep.Status, rep.DaysRemaining)
	}
	if len(rep.DNSNames) != 1 || rep.DNSNames[0] != "keel.local" {
		t.Fatalf("unexpected DNSNames: %v", rep.DNSNames)
	}
	if len(rep.IPAddresses) != 1 || rep.IPAddresses[0] != "127.0.0.1" {
		t.Fatalf("unexpected IPAddresses: %v", rep.IPAddresses)
	}
	if strings.Contains(rep.Subject, "PRIVATE KEY") {
		t.Fatal("report leaked private key material")
	}

	valRep, err := ValidatePEMPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ValidatePEMPair failed: %v", err)
	}
	if valRep.FingerprintSHA256 != rep.FingerprintSHA256 {
		t.Fatalf("fingerprint mismatch: %s vs %s", valRep.FingerprintSHA256, rep.FingerprintSHA256)
	}

	// Mismatched key must be rejected.
	_, otherKey, _, err := GenerateSelfSigned([]string{"other.local"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidatePEMPair(certPEM, otherKey); err == nil {
		t.Fatal("expected ValidatePEMPair to reject mismatched private key")
	}

	// Invalid inputs rejected.
	if _, _, _, err := GenerateSelfSigned(nil, 10); err == nil {
		t.Fatal("expected error for empty hosts")
	}
	if _, _, _, err := GenerateSelfSigned([]string{"bad host"}, 10); err == nil {
		t.Fatal("expected error for invalid host")
	}
}

func TestInspectConnInMemoryPipe(t *testing.T) {
	certPEM, keyPEM, _, err := GenerateSelfSigned([]string{"panel.example.test"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(certPEM)) {
		t.Fatal("failed to add cert to pool")
	}

	cClient, cServer := net.Pipe()
	defer cClient.Close()
	defer cServer.Close()

	srvErr := make(chan error, 1)
	go func() {
		ts := tls.Server(cServer, &tls.Config{
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS12,
		})
		defer ts.Close()
		srvErr <- ts.Handshake()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rep, err := InspectConn(ctx, cClient, "panel.example.test", roots)
	_ = cClient.Close()
	_ = cServer.Close()
	<-srvErr
	if err != nil {
		t.Fatalf("InspectConn failed: %v", err)
	}
	if rep.Status != "ok" || !rep.SelfSigned || rep.DaysRemaining < 80 {
		t.Fatalf("unexpected InspectConn report: %+v", rep)
	}
	if rep.TLSVersion == "" {
		t.Fatal("expected TLS version populated")
	}
}

func TestDiscoverLocalCertsSkipsPrivateKeys(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, _, err := GenerateSelfSigned([]string{"local.test"}, 120)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), []byte(certPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dup.crt"), []byte(certPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "combined.pem"), []byte(certPEM+keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	reports := DiscoverLocalCerts([]string{dir, filepath.Join(dir, "missing-dir")})
	if len(reports) != 1 {
		t.Fatalf("expected exactly 1 deduplicated public cert (skipping keys & combined), got %d: %+v", len(reports), reports)
	}
	if reports[0].Status != "ok" || reports[0].Source != "local" {
		t.Fatalf("unexpected local cert report: %+v", reports[0])
	}
}

func TestDiscoverLocalCertsLetsEncryptSymlinks(t *testing.T) {
	InvalidateLocalCertCache()
	t.Cleanup(InvalidateLocalCertCache)

	base := t.TempDir()
	leBase := filepath.Join(base, "etc", "letsencrypt")
	liveDir := filepath.Join(leBase, "live", "example.test")
	archiveDir := filepath.Join(leBase, "archive", "example.test")
	outsideDir := filepath.Join(base, "outside")
	for _, d := range []string{liveDir, archiveDir, outsideDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	certPEM, keyPEM, rep, err := GenerateSelfSigned([]string{"example.test"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	outsideCertPEM, _, _, err := GenerateSelfSigned([]string{"escape.test"}, 90)
	if err != nil {
		t.Fatal(err)
	}

	// Archive holds real files; live holds Let's Encrypt-style relative symlinks.
	if err := os.WriteFile(filepath.Join(archiveDir, "fullchain1.pem"), []byte(certPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "privkey1.pem"), []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "outside.pem"), []byte(outsideCertPEM), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink("../../archive/example.test/fullchain1.pem", filepath.Join(liveDir, "fullchain.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../archive/example.test/privkey1.pem", filepath.Join(liveDir, "privkey.pem")); err != nil {
		t.Fatal(err)
	}
	// Duplicate symlink pointing to the same archive target must deduplicate cleanly.
	if err := os.Symlink("../../archive/example.test/fullchain1.pem", filepath.Join(liveDir, "cert.pem")); err != nil {
		t.Fatal(err)
	}
	// Symlink escaping outside allowed cert roots MUST be skipped.
	if err := os.Symlink(filepath.Join(outsideDir, "outside.pem"), filepath.Join(liveDir, "escape.pem")); err != nil {
		t.Fatal(err)
	}
	// Symlink loop and directory symlink MUST NOT hang or crash.
	if err := os.Symlink(filepath.Join(liveDir, "loop2.pem"), filepath.Join(liveDir, "loop1.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(liveDir, "loop1.pem"), filepath.Join(liveDir, "loop2.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(liveDir, filepath.Join(liveDir, "dirloop.pem")); err != nil {
		t.Fatal(err)
	}

	reports := DiscoverLocalCerts([]string{filepath.Join(leBase, "live")})
	if len(reports) != 1 {
		t.Fatalf("expected exactly 1 cert discovered through Let's Encrypt symlink, got %d: %+v", len(reports), reports)
	}
	if reports[0].FingerprintSHA256 != rep.FingerprintSHA256 {
		t.Fatalf("fingerprint mismatch: got %s want %s", reports[0].FingerprintSHA256, rep.FingerprintSHA256)
	}
	if len(reports[0].DNSNames) != 1 || reports[0].DNSNames[0] != "example.test" {
		t.Fatalf("unexpected DNSNames: %+v", reports[0].DNSNames)
	}
}

func TestDiscoverLocalCertsCacheHitAndInvalidate(t *testing.T) {
	InvalidateLocalCertCache()
	t.Cleanup(InvalidateLocalCertCache)

	dir := t.TempDir()
	cert1, _, _, err := GenerateSelfSigned([]string{"first.test"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	cert2, _, _, err := GenerateSelfSigned([]string{"second.test"}, 120)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "first.pem"), []byte(cert1), 0o644); err != nil {
		t.Fatal(err)
	}

	r1 := DiscoverLocalCerts([]string{dir})
	if len(r1) != 1 || r1[0].DNSNames[0] != "first.test" {
		t.Fatalf("expected 1 cert on first scan, got %+v", r1)
	}
	// Mutating returned slice must not corrupt cached copy.
	r1[0].DNSNames[0] = "mutated.test"

	// Add a second certificate on disk; cached call must still return the cached 1 cert.
	if err := os.WriteFile(filepath.Join(dir, "second.pem"), []byte(cert2), 0o644); err != nil {
		t.Fatal(err)
	}
	r2 := DiscoverLocalCerts([]string{dir})
	if len(r2) != 1 || r2[0].DNSNames[0] != "first.test" {
		t.Fatalf("expected cache hit with untouched first.test, got %+v", r2)
	}

	// After invalidating cache, fresh scan discovers both certificates.
	InvalidateLocalCertCache()
	r3 := DiscoverLocalCerts([]string{dir})
	if len(r3) != 2 {
		t.Fatalf("expected 2 certs after InvalidateLocalCertCache, got %d: %+v", len(r3), r3)
	}
}

func TestDefaultLocalCertDirsIncludesMacOS(t *testing.T) {
	dirs := DefaultLocalCertDirs()
	joined := strings.Join(dirs, "\n")
	for _, want := range []string{
		"/etc/letsencrypt/live",
		"/opt/homebrew/etc/letsencrypt/live",
		"/usr/local/etc/letsencrypt/live",
		"/Library/Application Support/Caddy/certificates",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("DefaultLocalCertDirs missing %q; got %v", want, dirs)
		}
	}
}
