package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type mockACMEServer struct {
	mu           sync.Mutex
	caKey        *ecdsa.PrivateKey
	acctPub      *ecdsa.PublicKey
	orderStatus  string
	nonceCounter int
	cfCreated    []string
	cfDeleted    []string
	lastCertPEM  []byte
	jwsVerified  int
}

func newMockACME(t *testing.T) *mockACMEServer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &mockACMEServer{caKey: caKey, orderStatus: "pending"}
}

func (m *mockACMEServer) nextNonce() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nonceCounter++
	return "nonce-" + big.NewInt(int64(m.nonceCounter)).String()
}

func (m *mockACMEServer) verifyJWS(t *testing.T, body []byte) (map[string]any, []byte) {
	t.Helper()
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("invalid JWS envelope: %v", err)
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		t.Fatalf("decode protected: %v", err)
	}
	var prot map[string]any
	if err := json.Unmarshal(protBytes, &prot); err != nil {
		t.Fatalf("unmarshal protected: %v", err)
	}
	if prot["alg"] != "ES256" {
		t.Fatalf("expected alg=ES256, got %v", prot["alg"])
	}
	m.mu.Lock()
	if jwk, ok := prot["jwk"].(map[string]any); ok {
		xb, _ := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
		yb, _ := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
		m.acctPub = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
	}
	pub := m.acctPub
	m.mu.Unlock()
	if pub == nil {
		t.Fatalf("missing JWK/account public key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != 64 {
		t.Fatalf("expected 64-byte raw ES256 signature, got len=%d err=%v", len(sig), err)
	}
	digest := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatalf("ES256 JWS signature verification failed")
	}
	m.mu.Lock()
	m.jwsVerified++
	m.mu.Unlock()

	var payload []byte
	if env.Payload != "" {
		payload, _ = base64.RawURLEncoding.DecodeString(env.Payload)
	}
	return prot, payload
}

func (m *mockACMEServer) issueCert(t *testing.T, csrDER []byte, notAfter time.Time) []byte {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature invalid: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, m.caKey)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func jsonResp(status int, hdr map[string]string, body any) *http.Response {
	var raw []byte
	if s, ok := body.(string); ok {
		raw = []byte(s)
	} else if b, ok := body.([]byte); ok {
		raw = b
	} else {
		raw, _ = json.Marshal(body)
	}
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(bytes.NewReader(raw))}
}

func (m *mockACMEServer) client(t *testing.T, certNotAfter time.Time) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := map[string]string{"Replay-Nonce": m.nextNonce()}
			switch {
			case r.URL.Path == "/directory":
				return jsonResp(200, hdr, map[string]string{
					"newNonce":   "https://acme.test/new-nonce",
					"newAccount": "https://acme.test/new-acct",
					"newOrder":   "https://acme.test/new-order",
				}), nil
			case r.URL.Path == "/new-nonce":
				return jsonResp(204, hdr, ""), nil
			case r.URL.Path == "/new-acct":
				b, _ := io.ReadAll(r.Body)
				m.verifyJWS(t, b)
				hdr["Location"] = "https://acme.test/acct/1"
				return jsonResp(201, hdr, map[string]string{"status": "valid"}), nil
			case r.URL.Path == "/new-order":
				b, _ := io.ReadAll(r.Body)
				m.verifyJWS(t, b)
				m.mu.Lock()
				m.orderStatus = "pending"
				m.mu.Unlock()
				hdr["Location"] = "https://acme.test/order/1"
				return jsonResp(201, hdr, map[string]any{
					"status":         "pending",
					"authorizations": []string{"https://acme.test/authz/1"},
					"finalize":       "https://acme.test/order/1/finalize",
				}), nil
			case r.URL.Path == "/authz/1":
				b, _ := io.ReadAll(r.Body)
				m.verifyJWS(t, b)
				return jsonResp(200, hdr, map[string]any{
					"identifier": map[string]string{"type": "dns", "value": "example.com"},
					"status":     "pending",
					"wildcard":   true,
					"challenges": []map[string]string{
						{"type": "http-01", "url": "https://acme.test/chal/http1", "token": "tok-http-123", "status": "pending"},
						{"type": "dns-01", "url": "https://acme.test/chal/dns1", "token": "tok-dns-456", "status": "pending"},
					},
				}), nil
			case strings.HasPrefix(r.URL.Path, "/chal/"):
				b, _ := io.ReadAll(r.Body)
				m.verifyJWS(t, b)
				m.mu.Lock()
				m.orderStatus = "ready"
				m.mu.Unlock()
				return jsonResp(200, hdr, map[string]string{"status": "valid"}), nil
			case r.URL.Path == "/order/1":
				b, _ := io.ReadAll(r.Body)
				m.verifyJWS(t, b)
				m.mu.Lock()
				st := m.orderStatus
				m.mu.Unlock()
				return jsonResp(200, hdr, map[string]any{"status": st, "certificate": "https://acme.test/cert/1"}), nil
			case r.URL.Path == "/order/1/finalize":
				b, _ := io.ReadAll(r.Body)
				_, payload := m.verifyJWS(t, b)
				var fin struct {
					CSR string `json:"csr"`
				}
				_ = json.Unmarshal(payload, &fin)
				csrDER, _ := base64.RawURLEncoding.DecodeString(fin.CSR)
				m.mu.Lock()
				m.lastCertPEM = m.issueCert(t, csrDER, certNotAfter)
				m.orderStatus = "valid"
				m.mu.Unlock()
				return jsonResp(200, hdr, map[string]string{"status": "valid", "certificate": "https://acme.test/cert/1"}), nil
			case r.URL.Path == "/cert/1":
				b, _ := io.ReadAll(r.Body)
				m.verifyJWS(t, b)
				m.mu.Lock()
				pemBytes := m.lastCertPEM
				m.mu.Unlock()
				return jsonResp(200, map[string]string{"Content-Type": "application/pem-certificate-chain", "Replay-Nonce": m.nextNonce()}, pemBytes), nil

			// Mock Cloudflare v4 API
			case r.URL.Path == "/client/v4/zones":
				return jsonResp(200, nil, map[string]any{"success": true, "result": []map[string]string{{"id": "zone-1"}}}), nil
			case r.URL.Path == "/client/v4/zones/zone-1/dns_records" && r.Method == http.MethodPost:
				b, _ := io.ReadAll(r.Body)
				m.mu.Lock()
				m.cfCreated = append(m.cfCreated, string(b))
				m.mu.Unlock()
				return jsonResp(200, nil, map[string]any{"success": true, "result": map[string]string{"id": "rec-99"}}), nil
			case r.URL.Path == "/client/v4/zones/zone-1/dns_records/rec-99" && r.Method == http.MethodDelete:
				m.mu.Lock()
				m.cfDeleted = append(m.cfDeleted, "rec-99")
				m.mu.Unlock()
				return jsonResp(200, nil, map[string]any{"success": true}), nil
			default:
				return jsonResp(404, nil, map[string]string{"error": "unexpected path " + r.URL.Path}), nil
			}
		}),
	}
}

func TestACMEHTTP01AndCloudflareDNS01FullLifecycle(t *testing.T) {
	mock := newMockACME(t)
	vault := map[string]string{DefaultCloudflareKeyName: "cf-secret-token-xyz"}
	var vaultMu sync.Mutex
	var savedCerts int

	mgr, err := New(Options{
		DataDir:    t.TempDir(),
		HTTPClient: mock.client(t, time.Now().UTC().Add(10*24*time.Hour)),
		GetSecret: func(k string) (string, error) {
			vaultMu.Lock()
			defer vaultMu.Unlock()
			v, ok := vault[k]
			if !ok {
				return "", errors.New("not found")
			}
			return v, nil
		},
		SetSecret: func(k, v string) error {
			vaultMu.Lock()
			defer vaultMu.Unlock()
			vault[k] = v
			return nil
		},
		DeleteSecret: func(k string) error {
			vaultMu.Lock()
			defer vaultMu.Unlock()
			delete(vault, k)
			return nil
		},
		SaveCert: func(order Order, certPEM, keyPEM string) error {
			savedCerts++
			if !strings.Contains(certPEM, "BEGIN CERTIFICATE") || !strings.Contains(keyPEM, "BEGIN EC PRIVATE KEY") {
				t.Fatalf("unexpected PEM saved")
			}
			return nil
		},
		PollInterval: time.Millisecond,
		PollAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. HTTP-01 Create -> lookup keyAuth -> Verify -> Cert saved & vaulted.
	ord, err := mgr.CreateOrder(context.Background(), CreateOrderRequest{
		Domains:       []string{"example.com"},
		Email:         "ops@example.com",
		DirectoryURL:  "https://acme.test/directory",
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, ok := mgr.GetHTTP01Response("tok-http-123")
	if !ok || !strings.HasPrefix(resp, "tok-http-123.") {
		t.Fatalf("unexpected http-01 lookup: ok=%v resp=%q", ok, resp)
	}
	// Ensure zero private key or Cloudflare token leaks into orders.json!
	ordersRaw, _ := os.ReadFile(filepath.Join(mgr.acmeDir, "orders.json"))
	if strings.Contains(string(ordersRaw), "PRIVATE KEY") || strings.Contains(string(ordersRaw), "cf-secret-token-xyz") {
		t.Fatalf("orders.json leaked secret material!")
	}
	verified, err := mgr.VerifyOrder(context.Background(), ord.ID)
	if err != nil || verified.Status != "valid" || !verified.KeyVaulted {
		t.Fatalf("verify http-01 failed: %+v err=%v", verified, err)
	}
	if _, stillPresent := mgr.GetHTTP01Response("tok-http-123"); stillPresent {
		t.Fatalf("expected http-01 token cleared after verify")
	}
	if savedCerts != 1 || mock.jwsVerified < 5 {
		t.Fatalf("expected cert saved & JWS verified >=5, got saved=%d jws=%d", savedCerts, mock.jwsVerified)
	}

	// 2. Wildcard DNS-01 via Cloudflare creates & cleans up TXT record.
	dnsOrd, err := mgr.CreateOrder(context.Background(), CreateOrderRequest{
		Domains:       []string{"*.example.com"},
		DirectoryURL:  "https://acme.test/directory",
		ChallengeType: ChallengeDNS01,
		DNSProvider:   DNSProviderCloudflare,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(dnsOrd.Challenges) != 1 || dnsOrd.Challenges[0].DNSName != "_acme-challenge.example.com" || len(mock.cfCreated) != 1 {
		t.Fatalf("unexpected dns-01 challenge setup: %+v created=%d", dnsOrd.Challenges, len(mock.cfCreated))
	}
	expectedTXT := ComputeDNS01Value(dnsOrd.Challenges[0].KeyAuth)
	if dnsOrd.Challenges[0].DNSValue != expectedTXT || !strings.Contains(mock.cfCreated[0], expectedTXT) {
		t.Fatalf("dns-01 TXT digest mismatch")
	}
	if _, err := mgr.VerifyOrder(context.Background(), dnsOrd.ID); err != nil {
		t.Fatal(err)
	}
	if len(mock.cfDeleted) != 1 {
		t.Fatalf("expected Cloudflare TXT record cleaned up, got %+v", mock.cfDeleted)
	}

	// 3. RenewDue triggers renewal when NotAfter is within 30 days.
	renewals, err := mgr.RenewDue(context.Background(), 30)
	if err != nil || len(renewals) < 1 || !renewals[0].Renewed {
		t.Fatalf("expected renewal triggered, got %+v err=%v", renewals, err)
	}
	if logs := mgr.ListRenewalLogs(10); len(logs) == 0 {
		t.Fatalf("expected renewal JSONL logs recorded")
	}

	// 4. Reject wildcard on http-01 and invalid domains.
	if _, err := mgr.CreateOrder(context.Background(), CreateOrderRequest{
		Domains:       []string{"*.example.com"},
		DirectoryURL:  "https://acme.test/directory",
		ChallengeType: ChallengeHTTP01,
	}); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("expected ErrInvalidDomain for wildcard http-01, got %v", err)
	}
}

func TestJWKThumbprintRFC7638AndDNS01Digest(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jkt, err := JWKThumbprint(&key.PublicKey)
	if err != nil || len(jkt) != 43 { // base64url(32 bytes) == 43 chars
		t.Fatalf("unexpected thumbprint %q (len=%d) err=%v", jkt, len(jkt), err)
	}
	ka, err := ComputeKeyAuth("abc", &key.PublicKey)
	if err != nil || ka != "abc."+jkt {
		t.Fatalf("unexpected keyAuth %q", ka)
	}
	sum := sha256.Sum256([]byte(ka))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if got := ComputeDNS01Value(ka); got != want {
		t.Fatalf("dns-01 digest mismatch: got %q want %q", got, want)
	}
}

func TestVerifyOrderHTTP01ConcurrentLookupNoDeadlock(t *testing.T) {
	mock := newMockACME(t)
	vault := map[string]string{}
	var vaultMu sync.Mutex

	var mgr *Manager
	challengeEntered := make(chan struct{})
	releaseOrderReady := make(chan struct{})
	var enteredOnce sync.Once

	baseClient := mock.client(t, time.Now().UTC().Add(90*24*time.Hour))
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if strings.HasPrefix(r.URL.Path, "/chal/") {
				b, _ := io.ReadAll(r.Body)
				mock.verifyJWS(t, b)
				// Simulate Let's Encrypt immediately calling back to /.well-known/acme-challenge/<token>
				// while VerifyOrder is still in-flight waiting on CA challenge response.
				keyAuth, ok := mgr.GetHTTP01Response("tok-http-123")
				if !ok || !strings.HasPrefix(keyAuth, "tok-http-123.") {
					t.Errorf("GetHTTP01Response failed during challenge POST: ok=%v val=%q", ok, keyAuth)
				}
				// Keep order pending until the polling loop has been observed externally.
				mock.mu.Lock()
				mock.orderStatus = "pending"
				mock.mu.Unlock()
				return jsonResp(200, map[string]string{"Replay-Nonce": mock.nextNonce()}, map[string]string{"status": "pending"}), nil
			}
			if r.URL.Path == "/order/1" {
				b, _ := io.ReadAll(r.Body)
				mock.verifyJWS(t, b)
				enteredOnce.Do(func() { close(challengeEntered) })
				select {
				case <-releaseOrderReady:
					mock.mu.Lock()
					mock.orderStatus = "ready"
					mock.mu.Unlock()
				default:
				}
				mock.mu.Lock()
				st := mock.orderStatus
				mock.mu.Unlock()
				return jsonResp(200, map[string]string{"Replay-Nonce": mock.nextNonce()}, map[string]any{
					"status":      st,
					"certificate": "https://acme.test/cert/1",
				}), nil
			}
			return baseClient.Transport.RoundTrip(r)
		}),
	}

	var err error
	mgr, err = New(Options{
		DataDir:    t.TempDir(),
		HTTPClient: client,
		GetSecret: func(k string) (string, error) {
			vaultMu.Lock()
			defer vaultMu.Unlock()
			v, ok := vault[k]
			if !ok {
				return "", errors.New("not found")
			}
			return v, nil
		},
		SetSecret: func(k, v string) error {
			vaultMu.Lock()
			defer vaultMu.Unlock()
			vault[k] = v
			return nil
		},
		PollInterval: 10 * time.Millisecond,
		PollAttempts: 50,
	})
	if err != nil {
		t.Fatal(err)
	}

	ord, err := mgr.CreateOrder(context.Background(), CreateOrderRequest{
		Domains:       []string{"example.com"},
		Email:         "ops@example.com",
		DirectoryURL:  "https://acme.test/directory",
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatal(err)
	}

	type verifyRes struct {
		order Order
		err   error
	}
	done := make(chan verifyRes, 1)
	go func() {
		o, vErr := mgr.VerifyOrder(context.Background(), ord.ID)
		done <- verifyRes{order: o, err: vErr}
	}()

	// Wait until VerifyOrder is actively polling the CA.
	select {
	case <-challengeEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for VerifyOrder to start polling")
	}

	// Both GetHTTP01Response and ListOrders must succeed immediately without blocking on VerifyOrder.
	lookupDone := make(chan struct{})
	go func() {
		defer close(lookupDone)
		val, ok := mgr.GetHTTP01Response("tok-http-123")
		if !ok || !strings.HasPrefix(val, "tok-http-123.") {
			t.Errorf("concurrent GetHTTP01Response failed: ok=%v val=%q", ok, val)
		}
		if orders := mgr.ListOrders(); len(orders) != 1 {
			t.Errorf("concurrent ListOrders expected 1 order, got %d", len(orders))
		}
	}()
	select {
	case <-lookupDone:
	case <-time.After(2 * time.Second):
		t.Fatal("DEADLOCK: GetHTTP01Response or ListOrders blocked while VerifyOrder was polling")
	}

	close(releaseOrderReady)

	select {
	case res := <-done:
		if res.err != nil || res.order.Status != "valid" {
			t.Fatalf("VerifyOrder failed: %+v err=%v", res.order, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for VerifyOrder to complete")
	}
}

func TestRenewalLogRotationBounds(t *testing.T) {
	mgr, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Entry-count rotation over default 2000-entry bound.
	base := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	const total = 2205
	mgr.mu.Lock()
	for i := 0; i < total; i++ {
		mgr.appendLogLocked(RenewalLog{
			Timestamp: base.Add(time.Duration(i) * time.Second),
			OrderID:   "ord-" + big.NewInt(int64(i)).String(),
			Action:    "renew",
			Domains:   []string{"example.com"},
			Status:    "valid",
			Message:   "ok",
		})
	}
	mgr.mu.Unlock()

	lines := countFileLines(mgr.logsPath)
	if lines > maxRenewalLogEntries || lines < 1500 {
		t.Fatalf("expected rotated renewals.jsonl line count in [1500,%d], got %d", maxRenewalLogEntries, lines)
	}
	recent := mgr.ListRenewalLogs(5)
	if len(recent) != 5 || recent[0].OrderID != "ord-2204" || recent[4].OrderID != "ord-2200" {
		t.Fatalf("unexpected newest renewal logs after rotation: %+v", recent)
	}

	// 2. Byte-size rotation bound.
	mgr2, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	mgr2.maxLogBytes = 4096
	mgr2.maxLogEntries = 10000
	pad := strings.Repeat("a", 300)
	mgr2.mu.Lock()
	for i := 0; i < 40; i++ {
		mgr2.appendLogLocked(RenewalLog{
			Timestamp: base.Add(time.Duration(i) * time.Second),
			OrderID:   "sz-" + big.NewInt(int64(i)).String(),
			Action:    "verify",
			Status:    "valid",
			Message:   pad,
		})
	}
	mgr2.mu.Unlock()

	fi, err := os.Stat(mgr2.logsPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > 4096 {
		t.Fatalf("expected renewals.jsonl size <= 4096 bytes after rotation, got %d", fi.Size())
	}
	got := mgr2.ListRenewalLogs(3)
	if len(got) != 3 || got[0].OrderID != "sz-39" || got[2].OrderID != "sz-37" {
		t.Fatalf("unexpected newest logs after byte-size rotation: %+v", got)
	}
}
