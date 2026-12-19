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
