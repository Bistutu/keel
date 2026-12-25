package tlsinfo

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/testsim"
)

func makeCustomCertPair(t *testing.T, cn string, dnsNames []string, ips []net.IP, notBefore, notAfter time.Time) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, certPEM
}

func startTLSServerWithCert(t *testing.T, cert tls.Certificate, minVer, maxVer uint16) (host string, port int) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	h, pStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatal(err)
	}
	return h, p
}

func TestInspectRemoteSelfSignedExpiredSANMismatchAndErrors(t *testing.T) {
	ctx := context.Background()

	// Input validation errors.
	if _, err := InspectRemote(ctx, "", 443, time.Second); err == nil {
		t.Fatal("expected error for empty host")
	}
	if _, err := InspectRemote(ctx, "bad host", 443, time.Second); err == nil {
		t.Fatal("expected error for whitespace host")
	}
	if _, err := InspectRemote(ctx, "127.0.0.1", 70000, time.Second); err == nil {
		t.Fatal("expected error for port > 65535")
	}

	// 1. Self-signed TLS 1.3 server (triggers InsecureSkipVerify metadata retry + ChainError).
	now := time.Now().UTC()
	selfCert, _ := makeCustomCertPair(t, "self.test", []string{"self.test"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	h1, p1 := startTLSServerWithCert(t, selfCert, tls.VersionTLS13, tls.VersionTLS13)
	rep1, err := InspectRemote(ctx, h1, p1, 3*time.Second)
	if err != nil {
		t.Fatalf("InspectRemote self-signed failed: %v", err)
	}
	if !rep1.SelfSigned || rep1.Status != "error" || rep1.ChainError == "" || rep1.TLSVersion != "TLS 1.3" || rep1.DaysRemaining < 80 {
		t.Fatalf("unexpected self-signed remote report: %+v", rep1)
	}

	// 2. Expired TLS 1.2 certificate -> Status="expired", DaysRemaining < 0.
	expCert, _ := makeCustomCertPair(t, "expired.test", []string{"expired.test"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(-48*time.Hour), now.Add(-2*time.Hour))
	h2, p2 := startTLSServerWithCert(t, expCert, tls.VersionTLS12, tls.VersionTLS12)
	rep2, err := InspectRemote(ctx, h2, p2, 3*time.Second)
	if err != nil {
		t.Fatalf("InspectRemote expired failed: %v", err)
	}
	if rep2.Status != "expired" || rep2.DaysRemaining >= 0 || rep2.TLSVersion != "TLS 1.2" {
		t.Fatalf("unexpected expired remote report: %+v", rep2)
	}

	// 3. SAN mismatch (cert issued only for wrong.example.test, connected via 127.0.0.1) + expiring soon (<30d).
	sanCert, _ := makeCustomCertPair(t, "wrong.example.test", []string{"wrong.example.test"}, nil, now.Add(-time.Hour), now.Add(10*24*time.Hour))
	h3, p3 := startTLSServerWithCert(t, sanCert, tls.VersionTLS12, tls.VersionTLS13)
	rep3, err := InspectRemote(ctx, h3, p3, 3*time.Second)
	if err != nil {
		t.Fatalf("InspectRemote SAN mismatch failed: %v", err)
	}
	if rep3.Status != "expiring" || rep3.ChainError == "" || rep3.DaysRemaining > 10 || len(rep3.DNSNames) != 1 || rep3.DNSNames[0] != "wrong.example.test" {
		t.Fatalf("unexpected SAN mismatch report: %+v", rep3)
	}

	// 4. Plain TCP target (non-TLS) -> handshake error returned cleanly.
	tcpTarget := testsim.NewProbeTCPTarget(t)
	h4, p4Str, _ := net.SplitHostPort(tcpTarget.Addr())
	p4, _ := strconv.Atoi(p4Str)
	rep4, err := InspectRemote(ctx, h4, p4, 2*time.Second)
	if err == nil || rep4.Status != "error" {
		t.Fatalf("expected error inspecting non-TLS TCP listener, got rep=%+v err=%v", rep4, err)
	}

	// 5. Closed/refused port -> dial error returned cleanly.
	_ = tcpTarget.Stop()
	rep5, err := InspectRemote(ctx, h4, p4, 2*time.Second)
	if err == nil || rep5.Status != "error" {
		t.Fatalf("expected dial error on stopped TCP listener, got rep=%+v err=%v", rep5, err)
	}
}

func TestInspectConnErrorAndValidatePEMEdgeCases(t *testing.T) {
	// InspectConn fails cleanly against untrusted cert with empty root pool.
	certPEM, keyPEM, _, err := GenerateSelfSigned([]string{"pipe.example.test"}, 90)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	cClient, cServer := net.Pipe()
	go func() {
		ts := tls.Server(cServer, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
		_ = ts.Handshake()
		_ = ts.Close()
	}()
	rep, err := InspectConn(context.Background(), cClient, "pipe.example.test", x509.NewCertPool())
	_ = cClient.Close()
	if err == nil || rep.Status != "error" || rep.ChainError == "" {
		t.Fatalf("expected untrusted InspectConn error, got rep=%+v err=%v", rep, err)
	}

	// ValidatePEMPair edge cases.
	if _, err := ValidatePEMPair("", keyPEM); err == nil {
		t.Fatal("expected error for empty certPEM")
	}
	if _, err := ValidatePEMPair(strings.Repeat("A", maxPEMBytes+1), keyPEM); err == nil {
		t.Fatal("expected error for oversized PEM")
	}
	if _, err := ValidatePEMPair("not-a-pem", "not-a-key"); err == nil {
		t.Fatal("expected error for malformed PEM")
	}

	// tlsVersionName coverage across all known & unknown versions.
	if tlsVersionName(tls.VersionTLS13) != "TLS 1.3" ||
		tlsVersionName(tls.VersionTLS12) != "TLS 1.2" ||
		tlsVersionName(tls.VersionTLS11) != "TLS 1.1" ||
		tlsVersionName(tls.VersionTLS10) != "TLS 1.0" ||
		tlsVersionName(0) != "" {
		t.Fatal("tlsVersionName returned unexpected mapping")
	}

	// GenerateSelfSigned default days (<=0 -> 365) and >3650 rejection.
	_, _, rDef, err := GenerateSelfSigned([]string{"default-days.test"}, 0)
	if err != nil || rDef.DaysRemaining < 360 {
		t.Fatalf("expected default 365 valid days, got %+v err=%v", rDef, err)
	}
	if _, _, _, err := GenerateSelfSigned([]string{"max-days.test"}, 9999); err == nil {
		t.Fatal("expected error for validity days > 3650")
	}
}
