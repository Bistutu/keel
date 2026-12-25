package testsim

import (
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
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ACMEDNSRecord records a DNS-01 TXT record mutation received by the fake DNS providers.
type ACMEDNSRecord struct {
	Provider string
	Zone     string
	Name     string
	Value    string
	ID       string
	Deleted  bool
}

type acmeChallengeState struct {
	ID       string
	OrderID  string
	AuthzID  string
	Domain   string
	Type     string // "http-01" | "dns-01"
	Token    string
	Status   string // "pending" | "valid" | "invalid"
	ErrMsg   string
	Wildcard bool
}

type acmeAuthzState struct {
	ID         string
	OrderID    string
	Domain     string
	Wildcard   bool
	Status     string
	Challenges []*acmeChallengeState
}

type acmeOrderState struct {
	ID       string
	Domains  []string
	Status   string // "pending" | "ready" | "valid" | "invalid"
	ErrMsg   string
	AuthzIDs []string
	CertPEM  []byte
}

// ACMEServer is a full RFC 8555 ACME CA + Cloudflare/AliDNS/DNSPod DNS-01 mock server.
type ACMEServer struct {
	srv    *httptest.Server
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	caPEM  []byte

	mu             sync.Mutex
	acctPub        *ecdsa.PublicKey
	acctThumbprint string
	nonceSeq       int
	orderSeq       int
	authzSeq       int
	challSeq       int
	dnsSeq         int
	jwsVerified    int
	orders         map[string]*acmeOrderState
	authzs         map[string]*acmeAuthzState
	challs         map[string]*acmeChallengeState
	dnsRecords     []ACMEDNSRecord
	issuedCerts    [][]byte
	http01Verified []string
	requests       []RecordedRequest

	certNotAfter   time.Time
	http01BaseURL  string
	http01Client   *http.Client
	challengeFail  string
	badNonceRemain int
	dnsFail        map[string]string // provider -> error message
}

// NewACMEServer starts a fake ACME + DNS-01 httptest.Server and registers t.Cleanup.
func NewACMEServer(t testing.TB) *ACMEServer {
	t.Helper()
	srv, err := StartACMEServer()
	if err != nil {
		t.Fatalf("testsim.StartACMEServer: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv
}

// StartACMEServer starts a standalone fake ACME + DNS-01 httptest.Server.
func StartACMEServer() (*ACMEServer, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate fake ACME CA key: %w", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Keel TestSim Root CA", Organization: []string{"Keel TestSim"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create fake ACME CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	s := &ACMEServer{
		caKey:   caKey,
		caCert:  caCert,
		caPEM:   caPEM,
		orders:  make(map[string]*acmeOrderState),
		authzs:  make(map[string]*acmeAuthzState),
		challs:  make(map[string]*acmeChallengeState),
		dnsFail: make(map[string]string),
	}
	s.srv = httptest.NewServer(s)
	return s, nil
}

// URL returns the base URL of the fake ACME + DNS server.
func (s *ACMEServer) URL() string { return s.srv.URL }

// DirectoryURL returns the RFC 8555 directory URL.
func (s *ACMEServer) DirectoryURL() string { return s.srv.URL + "/directory" }

// CloudflareAPIBase returns the mock Cloudflare v4 API base URL.
func (s *ACMEServer) CloudflareAPIBase() string { return s.srv.URL + "/cf/client/v4" }

// AliDNSAPIBase returns the mock AliDNS API base URL.
func (s *ACMEServer) AliDNSAPIBase() string { return s.srv.URL + "/alidns" }

// DNSPodAPIBase returns the mock DNSPod API base URL.
func (s *ACMEServer) DNSPodAPIBase() string { return s.srv.URL + "/dnspod" }

// Handler returns the underlying http.Handler.
func (s *ACMEServer) Handler() http.Handler { return s }

// Close shuts down the fake ACME server.
func (s *ACMEServer) Close() {
	if s.srv != nil {
		s.srv.Close()
	}
}

// SetHTTP01CallbackBase enables live HTTP-01 callback verification against baseURL
// (e.g. a running Keel server's URL). When a client answers an http-01 challenge,
// the fake CA fetches <baseURL>/.well-known/acme-challenge/<token> and verifies the
// exact RFC 8555 key authorization string.
func (s *ACMEServer) SetHTTP01CallbackBase(baseURL string, client *http.Client) {
	s.mu.Lock()
	s.http01BaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	s.http01Client = client
	s.mu.Unlock()
}

// SetCertNotAfter overrides the NotAfter expiry for newly finalized certificates
// (defaults to now + 90 days when zero).
func (s *ACMEServer) SetCertNotAfter(notAfter time.Time) {
	s.mu.Lock()
	s.certNotAfter = notAfter
	s.mu.Unlock()
}

// SetChallengeFail forces subsequent challenge verifications to fail with reason.
// Pass "" to restore normal success behavior.
func (s *ACMEServer) SetChallengeFail(reason string) {
	s.mu.Lock()
	s.challengeFail = reason
	s.mu.Unlock()
}

// SetBadNonceOnce causes the next JWS POST to return an RFC 8555 badNonce error
// with a fresh Replay-Nonce header to exercise client retry logic.
func (s *ACMEServer) SetBadNonceOnce() {
	s.mu.Lock()
	s.badNonceRemain = 1
	s.mu.Unlock()
}

// SetDNSFail injects a DNS provider error for provider ("cloudflare"|"alidns"|"dnspod").
func (s *ACMEServer) SetDNSFail(provider, reason string) {
	s.mu.Lock()
	if reason == "" {
		delete(s.dnsFail, provider)
	} else {
		s.dnsFail[provider] = reason
	}
	s.mu.Unlock()
}

// DNSRecords returns a snapshot of all recorded DNS-01 TXT operations.
func (s *ACMEServer) DNSRecords() []ACMEDNSRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ACMEDNSRecord, len(s.dnsRecords))
	copy(out, s.dnsRecords)
	return out
}

// JWSVerifiedCount returns the number of successfully verified ES256 JWS requests.
func (s *ACMEServer) JWSVerifiedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jwsVerified
}

// IssuedCerts returns copies of all issued PEM certificate chains.
func (s *ACMEServer) IssuedCerts() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.issuedCerts))
	for i, c := range s.issuedCerts {
		out[i] = append([]byte(nil), c...)
	}
	return out
}

// HTTP01VerifiedTokens returns the HTTP-01 tokens verified via live callback.
func (s *ACMEServer) HTTP01VerifiedTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.http01Verified...)
}

// Requests returns a snapshot of all recorded HTTP requests.
func (s *ACMEServer) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RecordedRequest, len(s.requests))
	copy(out, s.requests)
	return out
}

func (s *ACMEServer) nextNonce() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonceSeq++
	return fmt.Sprintf("sim-nonce-%d", s.nonceSeq)
}

func (s *ACMEServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))

	s.mu.Lock()
	s.requests = append(s.requests, RecordedRequest{
		Method:   r.Method,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		Headers:  r.Header.Clone(),
		Body:     body,
		Time:     time.Now().UTC(),
	})
	s.mu.Unlock()

	switch {
	case strings.HasPrefix(r.URL.Path, "/cf/client/v4/"):
		s.handleCloudflare(w, r, body)
		return
	case r.URL.Path == "/alidns" || r.URL.Path == "/alidns/":
		s.handleAliDNS(w, r, body)
		return
	case r.URL.Path == "/dnspod" || r.URL.Path == "/dnspod/":
		s.handleDNSPod(w, r, body)
		return
	}

	w.Header().Set("Replay-Nonce", s.nextNonce())

	switch {
	case r.URL.Path == "/directory":
		base := s.URL()
		writeTestJSON(w, http.StatusOK, map[string]string{
			"newNonce":   base + "/new-nonce",
			"newAccount": base + "/new-account",
			"newOrder":   base + "/new-order",
		})
		return

	case r.URL.Path == "/new-nonce":
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
		return

	case r.URL.Path == "/new-account":
		if !s.checkJWSRequest(w, body, nil) {
			return
		}
		w.Header().Set("Location", s.URL()+"/acct/1")
		writeTestJSON(w, http.StatusCreated, map[string]any{"status": "valid"})
		return

	case r.URL.Path == "/new-order":
		var payload []byte
		if !s.checkJWSRequest(w, body, &payload) {
			return
		}
		s.handleNewOrder(w, payload)
		return

	case strings.HasPrefix(r.URL.Path, "/authz/"):
		if !s.checkJWSRequest(w, body, nil) {
			return
		}
		s.handleAuthz(w, strings.TrimPrefix(r.URL.Path, "/authz/"))
		return

	case strings.HasPrefix(r.URL.Path, "/chall/"):
		if !s.checkJWSRequest(w, body, nil) {
			return
		}
		s.handleChallenge(w, r.Context(), strings.TrimPrefix(r.URL.Path, "/chall/"))
		return

	case strings.HasPrefix(r.URL.Path, "/finalize/"):
		var payload []byte
		if !s.checkJWSRequest(w, body, &payload) {
			return
		}
		s.handleFinalize(w, strings.TrimPrefix(r.URL.Path, "/finalize/"), payload)
		return

	case strings.HasPrefix(r.URL.Path, "/order/"):
		if !s.checkJWSRequest(w, body, nil) {
			return
		}
		s.handleOrder(w, strings.TrimPrefix(r.URL.Path, "/order/"))
		return

	case strings.HasPrefix(r.URL.Path, "/cert/"):
		if !s.checkJWSRequest(w, body, nil) {
			return
		}
		s.handleCert(w, strings.TrimPrefix(r.URL.Path, "/cert/"))
		return

	default:
		writeTestJSON(w, http.StatusNotFound, map[string]string{
			"type":   "urn:ietf:params:acme:error:malformed",
			"detail": "unknown path: " + r.URL.Path,
		})
	}
}

func (s *ACMEServer) checkJWSRequest(w http.ResponseWriter, body []byte, outPayload *[]byte) bool {
	s.mu.Lock()
	if s.badNonceRemain > 0 {
		s.badNonceRemain--
		s.mu.Unlock()
		writeTestJSON(w, http.StatusBadRequest, map[string]string{
			"type":   "urn:ietf:params:acme:error:badNonce",
			"detail": "simulated stale replay nonce",
		})
		return false
	}
	s.mu.Unlock()

	payload, err := s.verifyJWS(body)
	if err != nil {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{
			"type":   "urn:ietf:params:acme:error:malformed",
			"detail": err.Error(),
		})
		return false
	}
	if outPayload != nil {
		*outPayload = payload
	}
	return true
}

func (s *ACMEServer) verifyJWS(body []byte) ([]byte, error) {
	var env struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("invalid JWS JSON: %w", err)
	}
	protBytes, err := base64.RawURLEncoding.DecodeString(env.Protected)
	if err != nil {
		return nil, fmt.Errorf("decode protected header: %w", err)
	}
	var prot map[string]any
	if err := json.Unmarshal(protBytes, &prot); err != nil {
		return nil, fmt.Errorf("unmarshal protected header: %w", err)
	}
	if prot["alg"] != "ES256" {
		return nil, fmt.Errorf("unsupported JWS alg %v", prot["alg"])
	}

	s.mu.Lock()
	if jwk, ok := prot["jwk"].(map[string]any); ok {
		xStr, _ := jwk["x"].(string)
		yStr, _ := jwk["y"].(string)
		xb, errX := base64.RawURLEncoding.DecodeString(xStr)
		yb, errY := base64.RawURLEncoding.DecodeString(yStr)
		if errX != nil || errY != nil || len(xb) == 0 || len(yb) == 0 {
			s.mu.Unlock()
			return nil, errors.New("invalid JWK coordinates")
		}
		s.acctPub = &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
		canon := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, xStr, yStr)
		sum := sha256.Sum256([]byte(canon))
		s.acctThumbprint = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	pub := s.acctPub
	s.mu.Unlock()

	if pub == nil {
		return nil, errors.New("account public key not registered")
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != 64 {
		return nil, errors.New("expected 64-byte raw ES256 signature")
	}
	digest := sha256.Sum256([]byte(env.Protected + "." + env.Payload))
	rInt := new(big.Int).SetBytes(sig[:32])
	sInt := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], rInt, sInt) {
		return nil, errors.New("ES256 JWS signature verification failed")
	}
	s.mu.Lock()
	s.jwsVerified++
	s.mu.Unlock()

	if env.Payload == "" {
		return nil, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	return payload, nil
}

func (s *ACMEServer) handleNewOrder(w http.ResponseWriter, payload []byte) {
	var req struct {
		Identifiers []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"identifiers"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || len(req.Identifiers) == 0 {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{
			"type":   "urn:ietf:params:acme:error:malformed",
			"detail": "identifiers required",
		})
		return
	}

	base := s.URL()
	s.mu.Lock()
	s.orderSeq++
	oid := strconv.Itoa(s.orderSeq)
	ord := &acmeOrderState{
		ID:     oid,
		Status: "pending",
	}
	authzURLs := make([]string, 0, len(req.Identifiers))
	for _, ident := range req.Identifiers {
		dom := ident.Value
		wc := strings.HasPrefix(dom, "*.")
		baseDom := strings.TrimPrefix(dom, "*.")
		ord.Domains = append(ord.Domains, dom)

		s.authzSeq++
		aid := strconv.Itoa(s.authzSeq)
		ord.AuthzIDs = append(ord.AuthzIDs, aid)
		authzURLs = append(authzURLs, base+"/authz/"+aid)

		var challs []*acmeChallengeState
		if !wc {
			s.challSeq++
			cid := strconv.Itoa(s.challSeq)
			ch := &acmeChallengeState{
				ID:      cid,
				OrderID: oid,
				AuthzID: aid,
				Domain:  baseDom,
				Type:    "http-01",
				Token:   fmt.Sprintf("tok-http-%s-%s", oid, cid),
				Status:  "pending",
			}
			s.challs[cid] = ch
			challs = append(challs, ch)
		}
		s.challSeq++
		dcid := strconv.Itoa(s.challSeq)
		dch := &acmeChallengeState{
			ID:       dcid,
			OrderID:  oid,
			AuthzID:  aid,
			Domain:   baseDom,
			Type:     "dns-01",
			Token:    fmt.Sprintf("tok-dns-%s-%s", oid, dcid),
			Status:   "pending",
			Wildcard: wc,
		}
		s.challs[dcid] = dch
		challs = append(challs, dch)

		s.authzs[aid] = &acmeAuthzState{
			ID:         aid,
			OrderID:    oid,
			Domain:     baseDom,
			Wildcard:   wc,
			Status:     "pending",
			Challenges: challs,
		}
	}
	s.orders[oid] = ord
	s.mu.Unlock()

	w.Header().Set("Location", base+"/order/"+oid)
	writeTestJSON(w, http.StatusCreated, map[string]any{
		"status":         ord.Status,
		"identifiers":    req.Identifiers,
		"authorizations": authzURLs,
		"finalize":       base + "/finalize/" + oid,
	})
}

func (s *ACMEServer) handleAuthz(w http.ResponseWriter, aid string) {
	base := s.URL()
	s.mu.Lock()
	az, ok := s.authzs[aid]
	if !ok {
		s.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"detail": "authz not found"})
		return
	}
	challs := make([]map[string]any, 0, len(az.Challenges))
	for _, ch := range az.Challenges {
		challs = append(challs, map[string]any{
			"type":   ch.Type,
			"url":    base + "/chall/" + ch.ID,
			"token":  ch.Token,
			"status": ch.Status,
		})
	}
	resp := map[string]any{
		"identifier": map[string]string{"type": "dns", "value": az.Domain},
		"status":     az.Status,
		"wildcard":   az.Wildcard,
		"challenges": challs,
	}
	s.mu.Unlock()
	writeTestJSON(w, http.StatusOK, resp)
}

func (s *ACMEServer) handleChallenge(w http.ResponseWriter, ctx context.Context, cid string) {
	s.mu.Lock()
	ch, ok := s.challs[cid]
	if !ok {
		s.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"detail": "challenge not found"})
		return
	}
	failReason := s.challengeFail
	cbBase := s.http01BaseURL
	cbClient := s.http01Client
	thumb := s.acctThumbprint
	chType := ch.Type
	chToken := ch.Token
	orderID := ch.OrderID
	authzID := ch.AuthzID
	s.mu.Unlock()

	if failReason == "" && chType == "http-01" && cbBase != "" {
		wantKeyAuth := chToken + "." + thumb
		cbURL := cbBase + "/.well-known/acme-challenge/" + chToken
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cbURL, nil)
		if err != nil {
			failReason = "build http-01 callback request: " + err.Error()
		} else {
			resp, err := cbClient.Do(req)
			if err != nil {
				failReason = "http-01 callback failed: " + err.Error()
			} else {
				gotBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					failReason = fmt.Sprintf("http-01 callback returned HTTP %d", resp.StatusCode)
				} else if strings.TrimSpace(string(gotBody)) != wantKeyAuth {
					failReason = fmt.Sprintf("http-01 keyAuthorization mismatch: got %q want %q", strings.TrimSpace(string(gotBody)), wantKeyAuth)
				} else {
					s.mu.Lock()
					s.http01Verified = append(s.http01Verified, chToken)
					s.mu.Unlock()
				}
			}
		}
	}

	s.mu.Lock()
	ch = s.challs[cid]
	az := s.authzs[authzID]
	ord := s.orders[orderID]
	if failReason != "" {
		ch.Status = "invalid"
		ch.ErrMsg = failReason
		if az != nil {
			az.Status = "invalid"
		}
		if ord != nil {
			ord.Status = "invalid"
			ord.ErrMsg = failReason
		}
	} else {
		ch.Status = "valid"
		if az != nil {
			az.Status = "valid"
		}
		if ord != nil && ord.Status != "invalid" {
			allValid := true
			for _, id := range ord.AuthzIDs {
				if a := s.authzs[id]; a == nil || a.Status != "valid" {
					allValid = false
					break
				}
			}
			if allValid {
				ord.Status = "ready"
			}
		}
	}
	resp := map[string]any{
		"type":   ch.Type,
		"url":    s.URL() + "/chall/" + ch.ID,
		"token":  ch.Token,
		"status": ch.Status,
	}
	if ch.ErrMsg != "" {
		resp["error"] = map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": ch.ErrMsg}
	}
	s.mu.Unlock()

	writeTestJSON(w, http.StatusOK, resp)
}

func (s *ACMEServer) handleOrder(w http.ResponseWriter, oid string) {
	base := s.URL()
	s.mu.Lock()
	ord, ok := s.orders[oid]
	if !ok {
		s.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"detail": "order not found"})
		return
	}
	authzURLs := make([]string, len(ord.AuthzIDs))
	for i, aid := range ord.AuthzIDs {
		authzURLs[i] = base + "/authz/" + aid
	}
	resp := map[string]any{
		"status":         ord.Status,
		"authorizations": authzURLs,
		"finalize":       base + "/finalize/" + oid,
	}
	if len(ord.CertPEM) > 0 {
		resp["certificate"] = base + "/cert/" + oid
	}
	if ord.ErrMsg != "" {
		resp["error"] = map[string]string{"type": "urn:ietf:params:acme:error:unauthorized", "detail": ord.ErrMsg}
	}
	s.mu.Unlock()
	writeTestJSON(w, http.StatusOK, resp)
}

func (s *ACMEServer) handleFinalize(w http.ResponseWriter, oid string, payload []byte) {
	var req struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || req.CSR == "" {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"detail": "csr required"})
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
	if err != nil {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"detail": "invalid csr base64url"})
		return
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.CheckSignature() != nil {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"detail": "invalid csr signature"})
		return
	}

	s.mu.Lock()
	ord, ok := s.orders[oid]
	if !ok {
		s.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"detail": "order not found"})
		return
	}
	notAfter := s.certNotAfter
	if notAfter.IsZero() {
		notAfter = time.Now().UTC().Add(90 * 24 * time.Hour)
	}
	serial := big.NewInt(int64(100 + s.orderSeq))
	s.mu.Unlock()

	cn := csr.Subject.CommonName
	if cn == "" && len(csr.DNSNames) > 0 {
		cn = csr.DNSNames[0]
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, s.caCert, csr.PublicKey, s.caKey)
	if err != nil {
		writeTestJSON(w, http.StatusInternalServerError, map[string]string{"detail": err.Error()})
		return
	}
	fullchain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), s.caPEM...)

	s.mu.Lock()
	ord.CertPEM = fullchain
	ord.Status = "valid"
	s.issuedCerts = append(s.issuedCerts, append([]byte(nil), fullchain...))
	s.mu.Unlock()

	writeTestJSON(w, http.StatusOK, map[string]any{
		"status":      "valid",
		"certificate": s.URL() + "/cert/" + oid,
	})
}

func (s *ACMEServer) handleCert(w http.ResponseWriter, oid string) {
	s.mu.Lock()
	ord, ok := s.orders[oid]
	var certPEM []byte
	if ok {
		certPEM = append([]byte(nil), ord.CertPEM...)
	}
	s.mu.Unlock()
	if !ok || len(certPEM) == 0 {
		writeTestJSON(w, http.StatusNotFound, map[string]string{"detail": "certificate not ready"})
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(certPEM)
}

func (s *ACMEServer) handleCloudflare(w http.ResponseWriter, r *http.Request, body []byte) {
	s.mu.Lock()
	failMsg := s.dnsFail["cloudflare"]
	s.mu.Unlock()
	if failMsg != "" {
		writeTestJSON(w, http.StatusForbidden, map[string]any{
			"success": false,
			"errors":  []map[string]any{{"code": 10000, "message": failMsg}},
		})
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/cf/client/v4")
	switch {
	case sub == "/zones" && r.Method == http.MethodGet:
		name := r.URL.Query().Get("name")
		if name == "" {
			name = "example.com"
		}
		writeTestJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"result":  []map[string]string{{"id": "zone-" + name, "name": name}},
		})
		return

	case strings.HasPrefix(sub, "/zones/") && strings.HasSuffix(sub, "/dns_records") && r.Method == http.MethodPost:
		zoneID := strings.TrimSuffix(strings.TrimPrefix(sub, "/zones/"), "/dns_records")
		var req struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Content string `json:"content"`
		}
		_ = json.Unmarshal(body, &req)
		s.mu.Lock()
		s.dnsSeq++
		recID := fmt.Sprintf("cf-rec-%d", s.dnsSeq)
		s.dnsRecords = append(s.dnsRecords, ACMEDNSRecord{
			Provider: "cloudflare",
			Zone:     zoneID,
			Name:     req.Name,
			Value:    req.Content,
			ID:       recID,
		})
		s.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"result":  map[string]string{"id": recID},
		})
		return

	case strings.HasPrefix(sub, "/zones/") && strings.Contains(sub, "/dns_records/") && r.Method == http.MethodDelete:
		parts := strings.Split(strings.TrimPrefix(sub, "/zones/"), "/dns_records/")
		recID := ""
		if len(parts) == 2 {
			recID = parts[1]
		}
		s.mu.Lock()
		for i := range s.dnsRecords {
			if s.dnsRecords[i].Provider == "cloudflare" && s.dnsRecords[i].ID == recID {
				s.dnsRecords[i].Deleted = true
			}
		}
		s.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]any{"success": true, "result": map[string]string{"id": recID}})
		return

	default:
		writeTestJSON(w, http.StatusNotFound, map[string]any{"success": false})
	}
}

func (s *ACMEServer) handleAliDNS(w http.ResponseWriter, r *http.Request, body []byte) {
	s.mu.Lock()
	failMsg := s.dnsFail["alidns"]
	s.mu.Unlock()
	if failMsg != "" {
		writeTestJSON(w, http.StatusForbidden, map[string]string{
			"Code":    "InvalidAccessKeyId.NotFound",
			"Message": failMsg,
		})
		return
	}

	vals, err := url.ParseQuery(string(body))
	if err != nil {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"Code": "InvalidParameter", "Message": err.Error()})
		return
	}
	switch vals.Get("Action") {
	case "AddDomainRecord":
		s.mu.Lock()
		s.dnsSeq++
		recID := fmt.Sprintf("ali-rec-%d", s.dnsSeq)
		s.dnsRecords = append(s.dnsRecords, ACMEDNSRecord{
			Provider: "alidns",
			Zone:     vals.Get("DomainName"),
			Name:     vals.Get("RR"),
			Value:    vals.Get("Value"),
			ID:       recID,
		})
		s.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]string{"RecordId": recID})
	case "DeleteDomainRecord":
		recID := vals.Get("RecordId")
		s.mu.Lock()
		for i := range s.dnsRecords {
			if s.dnsRecords[i].Provider == "alidns" && s.dnsRecords[i].ID == recID {
				s.dnsRecords[i].Deleted = true
			}
		}
		s.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]string{"RecordId": recID})
	default:
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"Code": "UnsupportedOperation", "Message": vals.Get("Action")})
	}
}

func (s *ACMEServer) handleDNSPod(w http.ResponseWriter, r *http.Request, body []byte) {
	s.mu.Lock()
	failMsg := s.dnsFail["dnspod"]
	s.mu.Unlock()
	if failMsg != "" {
		writeTestJSON(w, http.StatusOK, map[string]any{
			"Response": map[string]any{
				"Error": map[string]string{"Code": "AuthFailure", "Message": failMsg},
			},
		})
		return
	}

	action := r.Header.Get("X-TC-Action")
	switch action {
	case "CreateRecord":
		var req struct {
			Domain    string `json:"Domain"`
			SubDomain string `json:"SubDomain"`
			Value     string `json:"Value"`
		}
		_ = json.Unmarshal(body, &req)
		s.mu.Lock()
		s.dnsSeq++
		recIDNum := int64(900000 + s.dnsSeq)
		s.dnsRecords = append(s.dnsRecords, ACMEDNSRecord{
			Provider: "dnspod",
			Zone:     req.Domain,
			Name:     req.SubDomain,
			Value:    req.Value,
			ID:       strconv.FormatInt(recIDNum, 10),
		})
		s.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]any{
			"Response": map[string]any{"RecordId": recIDNum},
		})
	case "DeleteRecord":
		var req struct {
			Domain   string `json:"Domain"`
			RecordId int64  `json:"RecordId"`
		}
		_ = json.Unmarshal(body, &req)
		recIDStr := strconv.FormatInt(req.RecordId, 10)
		s.mu.Lock()
		for i := range s.dnsRecords {
			if s.dnsRecords[i].Provider == "dnspod" && s.dnsRecords[i].ID == recIDStr {
				s.dnsRecords[i].Deleted = true
			}
		}
		s.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]any{
			"Response": map[string]any{"RequestId": "req-" + recIDStr},
		})
	default:
		writeTestJSON(w, http.StatusBadRequest, map[string]any{
			"Response": map[string]any{
				"Error": map[string]string{"Code": "InvalidAction", "Message": action},
			},
		})
	}
}
