package testsim_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/testsim"
)

func unixHTTPClient(sockPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
}

func doReq(t *testing.T, client *http.Client, method, rawURL string, body io.Reader, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, rawURL, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll %s %s: %v", method, rawURL, err)
	}
	return resp, data
}

func TestDockerServerFullAPIRace(t *testing.T) {
	ds := testsim.NewDockerServer(t)
	client := unixHTTPClient(ds.SockPath())

	// _ping (raw & versioned), /version, /info
	resp, body := doReq(t, client, http.MethodGet, "http://docker/_ping", nil, nil)
	if resp.StatusCode != http.StatusOK || string(body) != "OK" {
		t.Fatalf("/_ping: status=%d body=%q", resp.StatusCode, string(body))
	}
	resp, _ = doReq(t, client, http.MethodGet, "http://docker/v1.45/_ping", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1.45/_ping: status=%d", resp.StatusCode)
	}
	resp, body = doReq(t, client, http.MethodGet, "http://docker/version", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "27.3.1-sim") {
		t.Fatalf("/version: status=%d body=%s", resp.StatusCode, string(body))
	}
	resp, body = doReq(t, client, http.MethodGet, "http://docker/info", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ContainersRunning":1`) {
		t.Fatalf("/info: status=%d body=%s", resp.StatusCode, string(body))
	}

	// Containers list all=0 vs all=1
	_, body = doReq(t, client, http.MethodGet, "http://docker/containers/json?all=0", nil, nil)
	var running []map[string]any
	if err := json.Unmarshal(body, &running); err != nil || len(running) != 1 {
		t.Fatalf("containers all=0: err=%v len=%d body=%s", err, len(running), string(body))
	}
	_, body = doReq(t, client, http.MethodGet, "http://docker/containers/json?all=1", nil, nil)
	var allCtrs []map[string]any
	if err := json.Unmarshal(body, &allCtrs); err != nil || len(allCtrs) != 2 {
		t.Fatalf("containers all=1: err=%v len=%d", err, len(allCtrs))
	}

	// Inspect includes realistic secret Env vars for redaction tests
	resp, body = doReq(t, client, http.MethodGet, "http://docker/containers/a1b2c3d4e5f6/json", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "POSTGRES_PASSWORD=super-secret-db-pass") {
		t.Fatalf("inspect missing expected secret env: status=%d body=%s", resp.StatusCode, string(body))
	}

	// Container logs multiplexed 8-byte Docker stream frames
	resp, body = doReq(t, client, http.MethodGet, "http://docker/containers/a1b2c3d4e5f6/logs?stdout=1&stderr=1&timestamps=1", nil, nil)
	if resp.StatusCode != http.StatusOK || len(body) < 16 {
		t.Fatalf("logs failed: status=%d len=%d", resp.StatusCode, len(body))
	}
	var decoded []string
	var streams []byte
	for off := 0; off+8 <= len(body); {
		stream := body[off]
		n := int(binary.BigEndian.Uint32(body[off+4 : off+8]))
		off += 8
		if off+n > len(body) {
			t.Fatalf("truncated docker log frame: need %d have %d", n, len(body)-off)
		}
		streams = append(streams, stream)
		decoded = append(decoded, string(body[off:off+n]))
		off += n
	}
	if len(decoded) != 2 || streams[0] != 1 || streams[1] != 2 {
		t.Fatalf("unexpected multiplexed log frames: streams=%v decoded=%v", streams, decoded)
	}

	// Container stats
	resp, body = doReq(t, client, http.MethodGet, "http://docker/containers/a1b2c3d4e5f6/stats?stream=false", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"memory_stats"`) {
		t.Fatalf("stats failed: status=%d body=%s", resp.StatusCode, string(body))
	}

	// Start / stop / pause / unpause / restart
	for _, act := range []string{"pause", "unpause", "stop", "start", "restart"} {
		resp, _ = doReq(t, client, http.MethodPost, "http://docker/containers/a1b2c3d4e5f6/"+act, nil, nil)
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("container action %s status=%d", act, resp.StatusCode)
		}
	}

	// Images list / pull / delete
	resp, body = doReq(t, client, http.MethodPost, "http://docker/images/create?fromImage=redis&tag=7-alpine", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "redis:7-alpine") {
		t.Fatalf("image pull: status=%d body=%s", resp.StatusCode, string(body))
	}
	if len(ds.Images()) != 3 {
		t.Fatalf("expected 3 images after pull, got %d", len(ds.Images()))
	}
	resp, _ = doReq(t, client, http.MethodDelete, "http://docker/images/redis:7-alpine", nil, nil)
	if resp.StatusCode != http.StatusOK || len(ds.Images()) != 2 {
		t.Fatalf("image delete failed: status=%d count=%d", resp.StatusCode, len(ds.Images()))
	}

	// Volumes & Networks CRUD
	resp, _ = doReq(t, client, http.MethodPost, "http://docker/volumes/create", strings.NewReader(`{"Name":"sim-vol","Driver":"local"}`), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("volume create status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, client, http.MethodDelete, "http://docker/volumes/sim-vol", nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("volume delete status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, client, http.MethodPost, "http://docker/networks/create", strings.NewReader(`{"Name":"sim-net","Driver":"bridge"}`), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("network create status=%d", resp.StatusCode)
	}
	resp, _ = doReq(t, client, http.MethodDelete, "http://docker/networks/sim-net", nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("network delete status=%d", resp.StatusCode)
	}

	// system/df + prunes + delete container
	resp, body = doReq(t, client, http.MethodGet, "http://docker/system/df", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"BuildCache"`) {
		t.Fatalf("system/df: status=%d body=%s", resp.StatusCode, string(body))
	}
	for _, p := range []string{"/containers/prune", "/images/prune", "/volumes/prune", "/networks/prune"} {
		resp, _ = doReq(t, client, http.MethodPost, "http://docker"+p, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s status=%d", p, resp.StatusCode)
		}
	}

	// Fault injection
	ds.SetFault("/info", http.StatusServiceUnavailable, `{"message":"daemon overloaded"}`)
	resp, _ = doReq(t, client, http.MethodGet, "http://docker/info", nil, nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 injected fault, got %d", resp.StatusCode)
	}
	ds.ClearFaults()

	// Concurrent safety under -race
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				r, _ := doReq(t, client, http.MethodGet, "http://docker/containers/json?all=1", nil, nil)
				if r.StatusCode != http.StatusOK {
					t.Errorf("concurrent list status=%d", r.StatusCode)
				}
			}
		}()
	}
	wg.Wait()
	if len(ds.Requests()) == 0 {
		t.Fatal("expected recorded docker requests")
	}
}

func signTestS3(req *http.Request, body []byte, ak, sk, region string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := amzDate[:8]
	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", req.URL.Host, payloadHash, amzDate)
	canonURI := req.URL.Path
	if canonURI == "" {
		canonURI = "/"
	}

	// Canonical query sorted by key.
	q := req.URL.Query()
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qp []string
	for _, k := range keys {
		for _, v := range q[k] {
			qp = append(qp, url.QueryEscape(k)+"="+strings.ReplaceAll(url.QueryEscape(v), "+", "%20"))
		}
	}
	canonQuery := strings.Join(qp, "&")
	canonReq := strings.Join([]string{req.Method, canonURI, canonQuery, canonHeaders, signedHeaders, payloadHash}, "\n")
	cSum := sha256.Sum256([]byte(canonReq))
	scope := dateStamp + "/" + region + "/s3/aws4_request"
	sts := strings.Join([]string{"AWS4-HMAC-SHA256", amzDate, scope, hex.EncodeToString(cSum[:])}, "\n")

	hmacFn := func(k, d []byte) []byte {
		m := hmac.New(sha256.New, k)
		m.Write(d)
		return m.Sum(nil)
	}
	kDate := hmacFn([]byte("AWS4"+sk), []byte(dateStamp))
	kReg := hmacFn(kDate, []byte(region))
	kSvc := hmacFn(kReg, []byte("s3"))
	kSign := hmacFn(kSvc, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacFn(kSign, []byte(sts)))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", ak, scope, signedHeaders, sig))
}

func TestS3ServerSigV4PaginationAndFaults(t *testing.T) {
	s3 := testsim.NewS3Server(t)
	const (
		ak     = "AKIA_TESTSIM"
		sk     = "SecretKey_TestSim_998877"
		region = "us-east-1"
		bucket = "keel-backups"
	)
	s3.SetStrictSigV4(ak, sk, region)
	s3.SetMaxKeysPerPage(2)

	// Unsigned request rejected with 403
	resp, _ := doReq(t, http.DefaultClient, http.MethodHead, s3.URL()+"/"+bucket, nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unsigned S3 request, got %d", resp.StatusCode)
	}

	signedDo := func(method, path string, body []byte) (*http.Response, []byte) {
		t.Helper()
		var rdr io.Reader
		if len(body) > 0 {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, s3.URL()+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		signTestS3(req, body, ak, sk, region, time.Now().UTC())
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}

	// HEAD bucket
	resp, _ = signedDo(http.MethodHead, "/"+bucket, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD bucket status=%d", resp.StatusCode)
	}

	// PUT 3 objects to exercise 2-page ListObjectsV2 pagination
	for _, k := range []string{"backups/a.tar.gz", "backups/b.tar.gz", "backups/c.tar.gz"} {
		resp, body := signedDo(http.MethodPut, "/"+bucket+"/"+k, []byte("payload-"+k))
		if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == "" {
			t.Fatalf("PUT %s failed: status=%d body=%s", k, resp.StatusCode, string(body))
		}
	}

	// GET object round-trip
	resp, body := signedDo(http.MethodGet, "/"+bucket+"/backups/b.tar.gz", nil)
	if resp.StatusCode != http.StatusOK || string(body) != "payload-backups/b.tar.gz" {
		t.Fatalf("GET object mismatch: status=%d body=%q", resp.StatusCode, string(body))
	}

	// ListObjectsV2 pagination
	type listXML struct {
		IsTruncated           bool   `xml:"IsTruncated"`
		NextContinuationToken string `xml:"NextContinuationToken"`
		Contents              []struct {
			Key string `xml:"Key"`
		} `xml:"Contents"`
	}
	var allKeys []string
	token := ""
	pages := 0
	for {
		pages++
		q := "?list-type=2&prefix=backups/"
		if token != "" {
			q += "&continuation-token=" + token
		}
		resp, body = signedDo(http.MethodGet, "/"+bucket+q, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("ListObjectsV2 page %d failed: %d %s", pages, resp.StatusCode, string(body))
		}
		var parsed listXML
		if err := xml.Unmarshal(body, &parsed); err != nil {
			t.Fatalf("unmarshal list XML: %v", err)
		}
		for _, c := range parsed.Contents {
			allKeys = append(allKeys, c.Key)
		}
		if !parsed.IsTruncated {
			break
		}
		token = parsed.NextContinuationToken
	}
	if pages != 2 || len(allKeys) != 3 {
		t.Fatalf("expected 2 pages / 3 keys, got pages=%d keys=%v", pages, allKeys)
	}

	// DELETE object & 404 verify
	resp, _ = signedDo(http.MethodDelete, "/"+bucket+"/backups/a.tar.gz", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status=%d", resp.StatusCode)
	}
	resp, _ = signedDo(http.MethodGet, "/"+bucket+"/backups/a.tar.gz", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", resp.StatusCode)
	}
	if len(s3.Objects(bucket)) != 2 {
		t.Fatalf("expected 2 remaining objects, got %d", len(s3.Objects(bucket)))
	}

	// Fault injection
	s3.SetFault(func(r *http.Request) (int, string, string) {
		return http.StatusServiceUnavailable, "SlowDown", "simulated throttle"
	})
	resp, body = signedDo(http.MethodGet, "/"+bucket+"?list-type=2", nil)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "SlowDown") {
		t.Fatalf("fault injection mismatch: status=%d body=%s", resp.StatusCode, string(body))
	}
	s3.SetFault(nil)
}

func makeTestJWS(t *testing.T, key *ecdsa.PrivateKey, kid, nonce, targetURL string, payload any) []byte {
	t.Helper()
	prot := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   targetURL,
	}
	if kid != "" {
		prot["kid"] = kid
	} else {
		pad := func(b []byte) string {
			out := make([]byte, 32)
			copy(out[32-len(b):], b)
			return base64.RawURLEncoding.EncodeToString(out)
		}
		prot["jwk"] = map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   pad(key.X.Bytes()),
			"y":   pad(key.Y.Bytes()),
		}
	}
	protJSON, _ := json.Marshal(prot)
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)
	var payB64 string
	if payload != nil {
		payJSON, _ := json.Marshal(payload)
		payB64 = base64.RawURLEncoding.EncodeToString(payJSON)
	}
	digest := sha256.Sum256([]byte(protB64 + "." + payB64))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	rb, sb := r.Bytes(), s.Bytes()
	copy(sig[32-len(rb):32], rb)
	copy(sig[64-len(sb):64], sb)
	env, _ := json.Marshal(map[string]string{
		"protected": protB64,
		"payload":   payB64,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	})
	return env
}

func TestACMEServerRFC8555HTTP01AndDNS01(t *testing.T) {
	acmeSrv := testsim.NewACMEServer(t)
	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Compute JWK thumbprint to serve in live HTTP-01 callback test.
	pad := func(b []byte) string {
		out := make([]byte, 32)
		copy(out[32-len(b):], b)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	canonJWK := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, pad(acctKey.X.Bytes()), pad(acctKey.Y.Bytes()))
	thumbSum := sha256.Sum256([]byte(canonJWK))
	thumb := base64.RawURLEncoding.EncodeToString(thumbSum[:])

	var http01Mu sync.Mutex
	http01Tokens := map[string]string{}
	keelChallengeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.URL.Path, "/.well-known/acme-challenge/")
		http01Mu.Lock()
		val, ok := http01Tokens[tok]
		http01Mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, val)
	}))
	defer keelChallengeSrv.Close()
	acmeSrv.SetHTTP01CallbackBase(keelChallengeSrv.URL, keelChallengeSrv.Client())

	// 1. Directory & Nonce
	resp, body := doReq(t, http.DefaultClient, http.MethodGet, acmeSrv.DirectoryURL(), nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("directory status=%d", resp.StatusCode)
	}
	var dir map[string]string
	_ = json.Unmarshal(body, &dir)
	resp, _ = doReq(t, http.DefaultClient, http.MethodHead, dir["newNonce"], nil, nil)
	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		t.Fatal("missing Replay-Nonce")
	}

	// 2. Bad-nonce retry check
	acmeSrv.SetBadNonceOnce()
	jwsAcct := makeTestJWS(t, acctKey, "", nonce, dir["newAccount"], map[string]any{"termsOfServiceAgreed": true})
	resp, body = doReq(t, http.DefaultClient, http.MethodPost, dir["newAccount"], bytes.NewReader(jwsAcct), nil)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "badNonce") {
		t.Fatalf("expected badNonce 400, got %d %s", resp.StatusCode, string(body))
	}
	nonce = resp.Header.Get("Replay-Nonce")

	// 3. New account + New order
	jwsAcct = makeTestJWS(t, acctKey, "", nonce, dir["newAccount"], map[string]any{"termsOfServiceAgreed": true})
	resp, _ = doReq(t, http.DefaultClient, http.MethodPost, dir["newAccount"], bytes.NewReader(jwsAcct), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("new-account status=%d", resp.StatusCode)
	}
	kid := resp.Header.Get("Location")
	nonce = resp.Header.Get("Replay-Nonce")

	jwsOrd := makeTestJWS(t, acctKey, kid, nonce, dir["newOrder"], map[string]any{
		"identifiers": []map[string]string{{"type": "dns", "value": "app.example.test"}},
	})
	resp, body = doReq(t, http.DefaultClient, http.MethodPost, dir["newOrder"], bytes.NewReader(jwsOrd), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("new-order status=%d body=%s", resp.StatusCode, string(body))
	}
	orderURL := resp.Header.Get("Location")
	nonce = resp.Header.Get("Replay-Nonce")
	var ordResp struct {
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
	}
	_ = json.Unmarshal(body, &ordResp)

	// 4. Fetch authz, register HTTP-01 token on callback server, answer challenge
	jwsAuthz := makeTestJWS(t, acctKey, kid, nonce, ordResp.Authorizations[0], nil)
	resp, body = doReq(t, http.DefaultClient, http.MethodPost, ordResp.Authorizations[0], bytes.NewReader(jwsAuthz), nil)
	nonce = resp.Header.Get("Replay-Nonce")
	var authzResp struct {
		Challenges []struct {
			Type  string `json:"type"`
			URL   string `json:"url"`
			Token string `json:"token"`
		} `json:"challenges"`
	}
	_ = json.Unmarshal(body, &authzResp)
	var httpChallURL, httpTok string
	for _, c := range authzResp.Challenges {
		if c.Type == "http-01" {
			httpChallURL, httpTok = c.URL, c.Token
		}
	}
	http01Mu.Lock()
	http01Tokens[httpTok] = httpTok + "." + thumb
	http01Mu.Unlock()

	jwsCh := makeTestJWS(t, acctKey, kid, nonce, httpChallURL, map[string]any{})
	resp, body = doReq(t, http.DefaultClient, http.MethodPost, httpChallURL, bytes.NewReader(jwsCh), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"valid"`) {
		t.Fatalf("challenge verify failed: status=%d body=%s", resp.StatusCode, string(body))
	}
	nonce = resp.Header.Get("Replay-Nonce")
	if verified := acmeSrv.HTTP01VerifiedTokens(); len(verified) != 1 || verified[0] != httpTok {
		t.Fatalf("expected live HTTP-01 callback verification for %s, got %v", httpTok, verified)
	}

	// 5. Finalize with real ECDSA P-256 CSR & download real X.509 certificate chain
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app.example.test"},
		DNSNames: []string{"app.example.test"},
	}, certKey)
	jwsFin := makeTestJWS(t, acctKey, kid, nonce, ordResp.Finalize, map[string]string{
		"csr": base64.RawURLEncoding.EncodeToString(csrDER),
	})
	resp, body = doReq(t, http.DefaultClient, http.MethodPost, ordResp.Finalize, bytes.NewReader(jwsFin), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("finalize failed: %d %s", resp.StatusCode, string(body))
	}
	nonce = resp.Header.Get("Replay-Nonce")
	var finResp struct {
		Status      string `json:"status"`
		Certificate string `json:"certificate"`
	}
	_ = json.Unmarshal(body, &finResp)
	if finResp.Status != "valid" || finResp.Certificate == "" {
		t.Fatalf("unexpected finalize resp: %+v", finResp)
	}

	// Poll order URL & fetch PEM chain
	jwsPoll := makeTestJWS(t, acctKey, kid, nonce, orderURL, nil)
	resp, _ = doReq(t, http.DefaultClient, http.MethodPost, orderURL, bytes.NewReader(jwsPoll), nil)
	nonce = resp.Header.Get("Replay-Nonce")

	jwsCert := makeTestJWS(t, acctKey, kid, nonce, finResp.Certificate, nil)
	resp, pemBytes := doReq(t, http.DefaultClient, http.MethodPost, finResp.Certificate, bytes.NewReader(jwsCert), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cert download failed: %d", resp.StatusCode)
	}
	blk, rest := pem.Decode(pemBytes)
	if blk == nil {
		t.Fatal("failed to decode leaf PEM block")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || leaf.Subject.CommonName != "app.example.test" {
		t.Fatalf("unexpected leaf cert: err=%v cn=%q", err, leaf.Subject.CommonName)
	}
	caBlk, _ := pem.Decode(rest)
	if caBlk == nil {
		t.Fatal("expected root CA cert in fullchain PEM")
	}
	if acmeSrv.JWSVerifiedCount() < 6 || len(acmeSrv.IssuedCerts()) != 1 {
		t.Fatalf("unexpected ACME stats: jws=%d certs=%d", acmeSrv.JWSVerifiedCount(), len(acmeSrv.IssuedCerts()))
	}

	// 6. Mock DNS-01 providers: Cloudflare, AliDNS, DNSPod create + delete
	_, body = doReq(t, http.DefaultClient, http.MethodGet, acmeSrv.CloudflareAPIBase()+"/zones?name=example.test", nil, nil)
	if !strings.Contains(string(body), "zone-example.test") {
		t.Fatalf("cloudflare zones failed: %s", string(body))
	}
	_, body = doReq(t, http.DefaultClient, http.MethodPost, acmeSrv.CloudflareAPIBase()+"/zones/zone-example.test/dns_records",
		strings.NewReader(`{"type":"TXT","name":"_acme-challenge.example.test","content":"cf-val"}`), nil)
	var cfRes struct {
		Result struct{ ID string } `json:"result"`
	}
	_ = json.Unmarshal(body, &cfRes)
	doReq(t, http.DefaultClient, http.MethodDelete, acmeSrv.CloudflareAPIBase()+"/zones/zone-example.test/dns_records/"+cfRes.Result.ID, nil, nil)

	aliForm := url.Values{"Action": {"AddDomainRecord"}, "DomainName": {"example.test"}, "RR": {"_acme-challenge"}, "Type": {"TXT"}, "Value": {"ali-val"}}
	_, body = doReq(t, http.DefaultClient, http.MethodPost, acmeSrv.AliDNSAPIBase()+"/", strings.NewReader(aliForm.Encode()), nil)
	var aliRes struct{ RecordId string }
	_ = json.Unmarshal(body, &aliRes)
	aliDel := url.Values{"Action": {"DeleteDomainRecord"}, "RecordId": {aliRes.RecordId}}
	doReq(t, http.DefaultClient, http.MethodPost, acmeSrv.AliDNSAPIBase()+"/", strings.NewReader(aliDel.Encode()), nil)

	_, body = doReq(t, http.DefaultClient, http.MethodPost, acmeSrv.DNSPodAPIBase()+"/",
		strings.NewReader(`{"Domain":"example.test","SubDomain":"_acme-challenge","RecordType":"TXT","Value":"pod-val"}`),
		map[string]string{"X-TC-Action": "CreateRecord"})
	var podRes struct {
		Response struct{ RecordId int64 } `json:"Response"`
	}
	_ = json.Unmarshal(body, &podRes)
	doReq(t, http.DefaultClient, http.MethodPost, acmeSrv.DNSPodAPIBase()+"/",
		strings.NewReader(fmt.Sprintf(`{"Domain":"example.test","RecordId":%d}`, podRes.Response.RecordId)),
		map[string]string{"X-TC-Action": "DeleteRecord"})

	recs := acmeSrv.DNSRecords()
	if len(recs) != 3 {
		t.Fatalf("expected 3 DNS records (cf+alidns+dnspod), got %+v", recs)
	}
	for _, rec := range recs {
		if !rec.Deleted {
			t.Fatalf("expected DNS record cleaned up: %+v", rec)
		}
	}
}

func TestWebhookProbeTargetsAndEventually(t *testing.T) {
	wh := testsim.NewWebhookServer(t)
	secret := "wh-hmac-secret-2026"
	payload := []byte(`{"event":"cpu_high","value":95}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	resp, body := doReq(t, http.DefaultClient, http.MethodPost, wh.URL()+"/webhook", bytes.NewReader(payload), map[string]string{
		"X-Keel-Signature": sig,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("webhook delivery failed: %d %s", resp.StatusCode, string(body))
	}
	resp, body = doReq(t, http.DefaultClient, http.MethodPost, wh.URL()+"/bark/device", strings.NewReader(`{"title":"alert"}`), nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"code":200`) {
		t.Fatalf("bark delivery failed: %d %s", resp.StatusCode, string(body))
	}
	deliveries := wh.Deliveries()
	if len(deliveries) != 2 || !testsim.VerifyKeelHMAC(deliveries[0], secret) || testsim.VerifyKeelHMAC(deliveries[0], "wrong") {
		t.Fatalf("unexpected webhook deliveries or HMAC verification: %+v", deliveries)
	}

	// HTTP Probe Target toggling
	hp := testsim.NewProbeHTTPTarget(t)
	resp, _ = doReq(t, http.DefaultClient, http.MethodGet, hp.URL()+"/health", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	hp.SetStatus(http.StatusInternalServerError)
	resp, _ = doReq(t, http.DefaultClient, http.MethodGet, hp.URL()+"/health", nil, nil)
	if resp.StatusCode != http.StatusInternalServerError || hp.Hits() != 2 {
		t.Fatalf("expected 500 and 2 hits, got status=%d hits=%d", resp.StatusCode, hp.Hits())
	}

	// TCP Probe Target stop/restart
	tp := testsim.NewProbeTCPTarget(t)
	conn, err := net.DialTimeout("tcp", tp.Addr(), time.Second)
	if err != nil {
		t.Fatalf("initial TCP dial failed: %v", err)
	}
	_ = conn.Close()
	testsim.Eventually(t, time.Second, func() bool { return tp.AcceptCount() >= 1 }, "tcp accept count")

	if err := tp.Stop(); err != nil {
		t.Fatalf("TCP stop: %v", err)
	}
	if c, dErr := net.DialTimeout("tcp", tp.Addr(), 150*time.Millisecond); dErr == nil {
		_ = c.Close()
		t.Fatal("expected dial failure while TCP target stopped")
	}
	if err := tp.Restart(); err != nil {
		t.Fatalf("TCP restart: %v", err)
	}
	conn2, err := net.DialTimeout("tcp", tp.Addr(), time.Second)
	if err != nil {
		t.Fatalf("TCP dial after restart failed: %v", err)
	}
	_ = conn2.Close()

	// Eventually & EventuallyErr deterministic helper
	var ready atomic.Bool
	go func() {
		time.Sleep(15 * time.Millisecond)
		ready.Store(true)
	}()
	testsim.Eventually(t, time.Second, ready.Load, "async ready flag")
	testsim.EventuallyErr(t, time.Second, func() error {
		if !ready.Load() {
			return fmt.Errorf("not ready")
		}
		return nil
	}, "ready err check")
}

func TestShimsStatefulFaultsAndScriptsParity(t *testing.T) {
	binDir, _, traceFile := testsim.ActivateShims(t)
	names := testsim.ShimNames()
	if len(names) != 18 {
		t.Fatalf("expected 18 shims, got %d: %v", len(names), names)
	}

	run := func(extraEnv []string, stdin string, name string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(filepath.Join(binDir, name), args...)
		cmd.Env = append(os.Environ(), extraEnv...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. Proxy shims: caddy & nginx
	tmpCfg := filepath.Join(t.TempDir(), "proxy.conf")
	_ = os.WriteFile(tmpCfg, []byte("server {}\n"), 0o600)
	if out, err := run(nil, "", "caddy", "validate", "--config", tmpCfg); err != nil || !strings.Contains(out, "Valid") {
		t.Fatalf("caddy validate: %v %s", err, out)
	}
	if _, err := run(nil, "", "caddy", "reload", "--config", tmpCfg); err != nil {
		t.Fatalf("caddy reload: %v", err)
	}
	if out, err := run(nil, "", "nginx", "-t", "-c", tmpCfg); err != nil || !strings.Contains(out, "syntax is ok") {
		t.Fatalf("nginx -t: %v %s", err, out)
	}
	if _, err := run(nil, "", "nginx", "-s", "reload"); err != nil {
		t.Fatalf("nginx reload: %v", err)
	}

	// 2. Docker CLI shim stateful actions
	if out, err := run(nil, "", "docker", "info", "--format", "{{.ServerVersion}}"); err != nil || !strings.Contains(out, "27.3.1-sim") {
		t.Fatalf("docker info: %v %s", err, out)
	}
	if _, err := run(nil, "", "docker", "stop", "a1b2c3d4e5f6"); err != nil {
		t.Fatalf("docker stop: %v", err)
	}
	if out, err := run(nil, "", "docker", "ps", "-a", "--format", "{{json .}}"); err != nil || !strings.Contains(out, `"State":"exited"`) {
		t.Fatalf("docker ps after stop: %v %s", err, out)
	}
	if out, err := run(nil, "", "docker", "compose", "version"); err != nil || !strings.Contains(out, "v2.29") {
		t.Fatalf("docker compose version: %v %s", err, out)
	}

	// 3. Systemd & journalctl stateful transitions
	if _, err := run(nil, "", "systemctl", "stop", "keel-app.service"); err != nil {
		t.Fatalf("systemctl stop: %v", err)
	}
	if out, err := run(nil, "", "systemctl", "show", "--property=Id,ActiveState,MainPID,UnitFileState", "keel-app.service"); err != nil || !strings.Contains(out, "ActiveState=inactive") {
		t.Fatalf("systemctl show after stop: %v %s", err, out)
	}
	if out, err := run(nil, "", "journalctl", "-u", "keel-app.service", "-n", "5"); err != nil || !strings.Contains(out, "keel-app.service") {
		t.Fatalf("journalctl: %v %s", err, out)
	}

	// 4. Firewall shims: nft, ufw, iptables, iptables-restore
	nftFile := filepath.Join(t.TempDir(), "rules.nft")
	_ = os.WriteFile(nftFile, []byte("table inet keel_filter {}\n"), 0o600)
	if _, err := run(nil, "", "nft", "-c", "-f", nftFile); err != nil {
		t.Fatalf("nft -c: %v", err)
	}
	if _, err := run(nil, "", "nft", "-f", nftFile); err != nil {
		t.Fatalf("nft -f: %v", err)
	}
	if _, err := run(nil, "", "nft", "list", "table", "inet", "keel_filter"); err != nil {
		t.Fatalf("nft list: %v", err)
	}
	if _, err := run(nil, "", "ufw", "--force", "disable"); err != nil {
		t.Fatalf("ufw disable: %v", err)
	}
	if out, err := run(nil, "", "ufw", "status"); err != nil || !strings.Contains(out, "inactive") {
		t.Fatalf("ufw status after disable: %v %s", err, out)
	}
	if _, err := run(nil, "", "iptables", "-n", "-L", "INPUT"); err != nil {
		t.Fatalf("iptables -L: %v", err)
	}
	if _, err := run(nil, "*filter\nCOMMIT\n", "iptables-restore", "--noflush"); err != nil {
		t.Fatalf("iptables-restore: %v", err)
	}

	// 5. Security shims: fail2ban-client, sshd, who
	if _, err := run(nil, "", "fail2ban-client", "set", "sshd", "banip", "198.51.100.77"); err != nil {
		t.Fatalf("fail2ban banip: %v", err)
	}
	if out, err := run(nil, "", "fail2ban-client", "status", "sshd"); err != nil || !strings.Contains(out, "198.51.100.77") {
		t.Fatalf("fail2ban status missing banned IP: %v %s", err, out)
	}
	if _, err := run(nil, "", "fail2ban-client", "set", "sshd", "unbanip", "198.51.100.77"); err != nil {
		t.Fatalf("fail2ban unbanip: %v", err)
	}
	if out, err := run(nil, "", "fail2ban-client", "status", "sshd"); err != nil || strings.Contains(out, "198.51.100.77") {
		t.Fatalf("fail2ban status still contains unbanned IP: %v %s", err, out)
	}
	sshCfg := filepath.Join(t.TempDir(), "sshd_config")
	_ = os.WriteFile(sshCfg, []byte("Port 2222\nPermitRootLogin no\n"), 0o600)
	if _, err := run(nil, "", "sshd", "-t", "-f", sshCfg); err != nil {
		t.Fatalf("sshd -t: %v", err)
	}
	if out, err := run(nil, "", "who"); err != nil || !strings.Contains(out, "pts/0") {
		t.Fatalf("who: %v %s", err, out)
	}

	// 6. Database & apt-get shims: mysql, mysqldump, psql, pg_dump, redis-cli, apt-get
	if _, err := run(nil, "", "mysql", "-e", "CREATE DATABASE `simdb` CHARACTER SET utf8mb4;"); err != nil {
		t.Fatalf("mysql create db: %v", err)
	}
	if out, err := run(nil, "", "mysql", "-N", "-B", "-e", "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA;"); err != nil || !strings.Contains(out, "simdb") {
		t.Fatalf("mysql list dbs missing simdb: %v %s", err, out)
	}
	if out, err := run(nil, "", "mysqldump", "simdb"); err != nil || !strings.Contains(out, "CREATE TABLE") {
		t.Fatalf("mysqldump: %v %s", err, out)
	}
	if _, err := run(nil, "", "psql", "-c", `CREATE DATABASE "pgsim";`); err != nil {
		t.Fatalf("psql create db: %v", err)
	}
	if out, err := run(nil, "", "psql", "-t", "-A", "-c", "SELECT datname FROM pg_database;"); err != nil || !strings.Contains(out, "pgsim") {
		t.Fatalf("psql list dbs missing pgsim: %v %s", err, out)
	}
	if out, err := run(nil, "", "pg_dump", "pgsim"); err != nil || !strings.Contains(out, "PostgreSQL database dump") {
		t.Fatalf("pg_dump: %v %s", err, out)
	}
	if out, err := run(nil, "", "redis-cli", "PING"); err != nil || strings.TrimSpace(out) != "PONG" {
		t.Fatalf("redis-cli PING: %v %s", err, out)
	}
	if out, err := run(nil, "", "apt-get", "-s", "upgrade"); err != nil || !strings.Contains(out, "Inst openssl") {
		t.Fatalf("apt-get -s upgrade: %v %s", err, out)
	}

	// 7. Fault injection via KEEL_SIM_FAIL
	failEnv := []string{"KEEL_SIM_FAIL=nginx:validate,nft:apply,mysql:ping"}
	if _, err := run(failEnv, "", "nginx", "-t", "-c", tmpCfg); err == nil {
		t.Fatal("expected nginx:validate failure")
	}
	if _, err := run(failEnv, "", "nft", "-f", nftFile); err == nil {
		t.Fatal("expected nft:apply failure")
	}
	if _, err := run(failEnv, "", "mysql", "-e", "SELECT VERSION();"); err == nil {
		t.Fatal("expected mysql:ping failure")
	}

	// 8. Trace JSONL integrity check
	entries, err := testsim.ReadTrace(traceFile)
	if err != nil {
		t.Fatalf("ReadTrace failed: %v", err)
	}
	if len(entries) < 25 {
		t.Fatalf("expected >=25 traced invocations, got %d", len(entries))
	}
	sawFail := false
	for _, e := range entries {
		if e.Tool == "nginx" && e.Exit == 1 {
			sawFail = true
		}
	}
	if !sawFail {
		t.Fatal("expected failed nginx:validate recorded in JSONL trace with exit=1")
	}

	// 9. Parity & sh -n syntax check for scripts/sim-shims/
	scriptsDir := filepath.Join("..", "..", "scripts", "sim-shims")
	info, statErr := os.Stat(scriptsDir)
	if statErr != nil || !info.IsDir() {
		t.Fatalf("expected scripts/sim-shims directory to exist: err=%v", statErr)
	}
	expected := append([]string{"_common.sh"}, names...)
	for _, fn := range expected {
		p := filepath.Join(scriptsDir, fn)
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("missing scripts/sim-shims/%s: %v", fn, err)
		}
		if fi.Mode()&0o111 == 0 {
			t.Fatalf("scripts/sim-shims/%s must be executable (mode=%o)", fn, fi.Mode())
		}
		if out, err := exec.Command("sh", "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("sh -n scripts/sim-shims/%s failed: %v\n%s", fn, err, string(out))
		}
		wantBytes, err := os.ReadFile(filepath.Join(binDir, fn))
		if err != nil {
			t.Fatal(err)
		}
		gotBytes, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("scripts/sim-shims/%s drifted from internal/testsim/shims.go", fn)
		}
	}
}
