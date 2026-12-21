package acme

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSplitDNS01FQDN(t *testing.T) {
	cases := []struct {
		fqdn     string
		wantRoot string
		wantRR   string
		wantErr  bool
	}{
		{"_acme-challenge.example.com", "example.com", "_acme-challenge", false},
		{"_acme-challenge.sub.example.com", "example.com", "_acme-challenge.sub", false},
		{"_acme-challenge.a.b.example.com.", "example.com", "_acme-challenge.a.b", false},
		{"_acme-challenge.sub.example.co.uk", "example.co.uk", "_acme-challenge.sub", false},
		{"_acme-challenge.example.com.cn", "example.com.cn", "_acme-challenge", false},
		{"_acme-challenge.API.EXAMPLE.COM", "example.com", "_acme-challenge.api", false},
		{"", "", "", true},
		{"localhost", "", "", true},
		{"example.com", "", "", true},
		{"_acme-challenge..example.com", "", "", true},
		{"_acme-challenge.bad/host.example.com", "", "", true},
	}
	for _, tc := range cases {
		root, rr, err := splitDNS01FQDN(tc.fqdn)
		if tc.wantErr {
			if err == nil {
				t.Errorf("splitDNS01FQDN(%q) expected error, got root=%q rr=%q", tc.fqdn, root, rr)
			}
			continue
		}
		if err != nil || root != tc.wantRoot || rr != tc.wantRR {
			t.Errorf("splitDNS01FQDN(%q) = (%q, %q, %v), want (%q, %q, nil)", tc.fqdn, root, rr, err, tc.wantRoot, tc.wantRR)
		}
	}
}

func TestParseKeyPairSecret(t *testing.T) {
	id, sec, err := parseKeyPairSecret(`{"access_key_id":"LTAI123","access_key_secret":"super-secret-val"}`, "access_key_id", "access_key_secret", "alidns", ErrMissingAliDNSCredentials)
	if err != nil || id != "LTAI123" || sec != "super-secret-val" {
		t.Fatalf("JSON parse failed: id=%q sec=%q err=%v", id, sec, err)
	}
	id, sec, err = parseKeyPairSecret("AKIDxyz:sKey:with:colon", "secret_id", "secret_key", "dnspod", ErrMissingDNSPodCredentials)
	if err != nil || id != "AKIDxyz" || sec != "sKey:with:colon" {
		t.Fatalf("colon parse failed: id=%q sec=%q err=%v", id, sec, err)
	}
	for _, bad := range []string{
		"",
		"   ",
		"secret-without-colon",
		`{"access_key_id":"only-id"}`,
		`{not-json-secret-value`,
	} {
		_, _, err := parseKeyPairSecret(bad, "access_key_id", "access_key_secret", "alidns", ErrMissingAliDNSCredentials)
		if err == nil {
			t.Errorf("expected error for %q", bad)
		}
		if strings.Contains(err.Error(), "secret-without-colon") || strings.Contains(err.Error(), "not-json-secret-value") {
			t.Errorf("error leaked raw credential input: %v", err)
		}
	}
}

func TestSignAliyunPOPIndependent(t *testing.T) {
	params := map[string]string{
		"Action":           "AddDomainRecord",
		"DomainName":       "example.com",
		"RR":               "_acme-challenge.sub",
		"Type":             "TXT",
		"Value":            "abc~def+ghi*jkl 123",
		"TTL":              "600",
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      "testid",
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        "2026-12-20T15:00:00Z",
		"SignatureVersion": "1.0",
		"SignatureNonce":   "nonce-1234",
		"Signature":        "must-be-ignored",
	}
	secret := "testsecret"
	got := signAliyunPOP("POST", params, secret)

	// Recompute independently per Aliyun POP API v1 spec.
	encode := func(s string) string {
		e := url.QueryEscape(s)
		e = strings.ReplaceAll(e, "+", "%20")
		e = strings.ReplaceAll(e, "*", "%2A")
		e = strings.ReplaceAll(e, "%7E", "~")
		return e
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		if k != "Signature" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, encode(k)+"="+encode(params[k]))
	}
	sts := "POST&%2F&" + encode(strings.Join(parts, "&"))
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(sts))
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("signAliyunPOP mismatch:\n got=%s\nwant=%s", got, want)
	}
}

func TestSignTC3Independent(t *testing.T) {
	now := time.Date(2026, 12, 20, 15, 30, 0, 0, time.UTC)
	payload := []byte(`{"Domain":"example.com","SubDomain":"_acme-challenge","RecordType":"TXT","RecordLine":"默认","Value":"tok","TTL":600}`)
	secretID := "AKIDtest123"
	secretKey := "SECRETtest456"
	host := "dnspod.tencentcloudapi.com"
	action := "CreateRecord"

	authHeader, ts, sig := signTC3(host, action, payload, secretID, secretKey, now)

	// Independently recompute TC3-HMAC-SHA256.
	h := func(k, d []byte) []byte {
		m := hmac.New(sha256.New, k)
		m.Write(d)
		return m.Sum(nil)
	}
	hashHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	wantTS := strconv.FormatInt(now.Unix(), 10)
	date := "2026-12-20"
	scope := date + "/dnspod/tc3_request"
	canonReq := "POST\n/\n\ncontent-type:application/json; charset=utf-8\nhost:dnspod.tencentcloudapi.com\nx-tc-action:createrecord\n\ncontent-type;host;x-tc-action\n" + hashHex(payload)
	sts := "TC3-HMAC-SHA256\n" + wantTS + "\n" + scope + "\n" + hashHex([]byte(canonReq))
	kDate := h([]byte("TC3"+secretKey), []byte(date))
	kService := h(kDate, []byte("dnspod"))
	kSign := h(kService, []byte("tc3_request"))
	wantSig := hex.EncodeToString(h(kSign, []byte(sts)))
	wantAuth := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=content-type;host;x-tc-action, Signature=%s", secretID, scope, wantSig)

	if ts != wantTS || sig != wantSig || authHeader != wantAuth {
		t.Fatalf("signTC3 mismatch:\n got ts=%q sig=%q auth=%q\nwant ts=%q sig=%q auth=%q", ts, sig, authHeader, wantTS, wantSig, wantAuth)
	}
}

func TestAliDNSProviderCreateDeleteAndRedaction(t *testing.T) {
	akID := "LTAI-SECRET-ID-001"
	akSecret := "ALI-SUPER-SECRET-999"

	var mu sync.Mutex
	var created, deleted []string
	var returnErr bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			t.Errorf("parse form body: %v", err)
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		params := make(map[string]string, len(vals))
		for k := range vals {
			params[k] = vals.Get(k)
		}
		wantSig := signAliyunPOP(r.Method, params, akSecret)
		if params["Signature"] != wantSig {
			t.Errorf("server signature mismatch: got %q want %q", params["Signature"], wantSig)
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if returnErr {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"Code":    "InvalidAccessKeyId.NotFound",
				"Message": fmt.Sprintf("bad key %s secret %s sig %s", akID, akSecret, params["Signature"]),
			})
			return
		}
		switch params["Action"] {
		case "AddDomainRecord":
			if params["DomainName"] != "example.com" || params["RR"] != "_acme-challenge.app" || params["Type"] != "TXT" || params["TTL"] != "600" {
				t.Errorf("unexpected AddDomainRecord params: %+v", params)
			}
			created = append(created, params["DomainName"]+":"+params["RR"]+"="+params["Value"])
			_ = json.NewEncoder(w).Encode(map[string]string{"RecordId": "ali-rec-42"})
		case "DeleteDomainRecord":
			deleted = append(deleted, params["RecordId"])
			_ = json.NewEncoder(w).Encode(map[string]string{"RecordId": params["RecordId"]})
		default:
			t.Errorf("unexpected Action %q", params["Action"])
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	mgr, err := New(Options{
		DataDir:           t.TempDir(),
		AliDNSAPIBase:     srv.URL,
		AllowInsecureHTTP: true,
		GetSecret: func(key string) (string, error) {
			if key == DefaultAliDNSKeyName {
				return akID + ":" + akSecret, nil
			}
			return "", errors.New("not found")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	zone, recID, err := mgr.alidnsCreateTXT(context.Background(), DefaultAliDNSKeyName, "_acme-challenge.app.example.com", "txt-val-1")
	if err != nil || zone != "example.com" || recID != "ali-rec-42" {
		t.Fatalf("alidnsCreateTXT failed: zone=%q recID=%q err=%v", zone, recID, err)
	}
	if err := mgr.alidnsDeleteTXT(context.Background(), DefaultAliDNSKeyName, recID); err != nil {
		t.Fatalf("alidnsDeleteTXT failed: %v", err)
	}
	mu.Lock()
	if len(created) != 1 || len(deleted) != 1 || deleted[0] != "ali-rec-42" {
		t.Fatalf("unexpected alidns ops: created=%v deleted=%v", created, deleted)
	}
	returnErr = true
	mu.Unlock()

	_, _, err = mgr.alidnsCreateTXT(context.Background(), DefaultAliDNSKeyName, "_acme-challenge.app.example.com", "txt-val-2")
	if err == nil {
		t.Fatal("expected error from alidns server")
	}
	if strings.Contains(err.Error(), akID) || strings.Contains(err.Error(), akSecret) {
		t.Fatalf("alidns error leaked secrets: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") || !strings.Contains(err.Error(), "InvalidAccessKeyId.NotFound") {
		t.Fatalf("expected redacted API error message, got: %v", err)
	}
}

func TestDNSPodProviderCreateDeleteAndRedaction(t *testing.T) {
	secretID := "AKID-POD-SECRET-001"
	secretKey := "POD-SUPER-SECRET-999"

	var mu sync.Mutex
	var created, deleted []string
	var returnErr bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		tsInt, err := strconv.ParseInt(r.Header.Get("X-TC-Timestamp"), 10, 64)
		if err != nil {
			t.Errorf("invalid X-TC-Timestamp: %v", err)
		}
		action := r.Header.Get("X-TC-Action")
		wantAuth, _, _ := signTC3(r.Host, action, body, secretID, secretKey, time.Unix(tsInt, 0).UTC())
		if r.Header.Get("Authorization") != wantAuth {
			t.Errorf("TC3 Authorization mismatch:\n got=%s\nwant=%s", r.Header.Get("Authorization"), wantAuth)
		}
		if r.Header.Get("X-TC-Version") != dnspodVersion {
			t.Errorf("unexpected X-TC-Version %q", r.Header.Get("X-TC-Version"))
		}
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if returnErr {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Response": map[string]any{
					"Error": map[string]string{
						"Code":    "AuthFailure.SecretIdNotFound",
						"Message": fmt.Sprintf("invalid %s / %s / %s", secretID, secretKey, r.Header.Get("Authorization")),
					},
				},
			})
			return
		}
		switch action {
		case "CreateRecord":
			var req struct {
				Domain     string `json:"Domain"`
				SubDomain  string `json:"SubDomain"`
				RecordType string `json:"RecordType"`
				RecordLine string `json:"RecordLine"`
				Value      string `json:"Value"`
				TTL        int    `json:"TTL"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				t.Errorf("decode CreateRecord: %v", err)
			}
			if req.Domain != "example.com" || req.SubDomain != "_acme-challenge.api" || req.RecordType != "TXT" || req.RecordLine != "默认" || req.TTL != 600 {
				t.Errorf("unexpected CreateRecord body: %+v", req)
			}
			created = append(created, req.Domain+":"+req.SubDomain+"="+req.Value)
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": 987654}})
		case "DeleteRecord":
			var req struct {
				Domain   string `json:"Domain"`
				RecordId int64  `json:"RecordId"`
			}
			_ = json.Unmarshal(body, &req)
			deleted = append(deleted, fmt.Sprintf("%s:%d", req.Domain, req.RecordId))
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "req-1"}})
		default:
			t.Errorf("unexpected action %q", action)
			http.Error(w, "unknown action", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	mgr, err := New(Options{
		DataDir:           t.TempDir(),
		DNSPodAPIBase:     srv.URL,
		AllowInsecureHTTP: true,
		GetSecret: func(key string) (string, error) {
			if key == DefaultDNSPodKeyName {
				return fmt.Sprintf(`{"secret_id":%q,"secret_key":%q}`, secretID, secretKey), nil
			}
			return "", errors.New("not found")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	zone, recID, err := mgr.dnspodCreateTXT(context.Background(), DefaultDNSPodKeyName, "_acme-challenge.api.example.com", "txt-pod-1")
	if err != nil || zone != "example.com" || recID != "987654" {
		t.Fatalf("dnspodCreateTXT failed: zone=%q recID=%q err=%v", zone, recID, err)
	}
	if err := mgr.dnspodDeleteTXT(context.Background(), DefaultDNSPodKeyName, zone, recID); err != nil {
		t.Fatalf("dnspodDeleteTXT failed: %v", err)
	}
	mu.Lock()
	if len(created) != 1 || len(deleted) != 1 || deleted[0] != "example.com:987654" {
		t.Fatalf("unexpected dnspod ops: created=%v deleted=%v", created, deleted)
	}
	returnErr = true
	mu.Unlock()

	_, _, err = mgr.dnspodCreateTXT(context.Background(), DefaultDNSPodKeyName, "_acme-challenge.api.example.com", "txt-pod-2")
	if err == nil {
		t.Fatal("expected error from dnspod server")
	}
	if strings.Contains(err.Error(), secretID) || strings.Contains(err.Error(), secretKey) {
		t.Fatalf("dnspod error leaked secrets: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") || !strings.Contains(err.Error(), "AuthFailure.SecretIdNotFound") {
		t.Fatalf("expected redacted API error message, got: %v", err)
	}
}

func TestACMEAliDNSAndDNSPodFullLifecycleAndRenewDue(t *testing.T) {
	mock := newMockACME(t)
	aliSecret := "ali-lifecycle-secret"
	podSecret := "pod-lifecycle-secret"
	vault := map[string]string{
		DefaultAliDNSKeyName: "ali-key-id:" + aliSecret,
		DefaultDNSPodKeyName: "pod-key-id:" + podSecret,
	}
	var vaultMu sync.Mutex

	var dnsMu sync.Mutex
	var aliCreated, aliDeleted, podCreated, podDeleted int

	aliSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "application/json")
		dnsMu.Lock()
		defer dnsMu.Unlock()
		switch vals.Get("Action") {
		case "AddDomainRecord":
			aliCreated++
			_ = json.NewEncoder(w).Encode(map[string]string{"RecordId": fmt.Sprintf("ali-%d", aliCreated)})
		case "DeleteDomainRecord":
			aliDeleted++
			_ = json.NewEncoder(w).Encode(map[string]string{"RecordId": vals.Get("RecordId")})
		}
	}))
	defer aliSrv.Close()

	podSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		dnsMu.Lock()
		defer dnsMu.Unlock()
		switch r.Header.Get("X-TC-Action") {
		case "CreateRecord":
			podCreated++
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RecordId": 100 + podCreated}})
		case "DeleteRecord":
			podDeleted++
			_ = json.NewEncoder(w).Encode(map[string]any{"Response": map[string]any{"RequestId": "ok"}})
		}
	}))
	defer podSrv.Close()

	acmeClient := mock.client(t, time.Now().UTC().Add(10*24*time.Hour))
	combinedClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "acme.test" {
				return acmeClient.Transport.RoundTrip(r)
			}
			return http.DefaultTransport.RoundTrip(r)
		}),
	}

	dataDir := t.TempDir()
	mgr, err := New(Options{
		DataDir:           dataDir,
		HTTPClient:        combinedClient,
		AliDNSAPIBase:     aliSrv.URL,
		DNSPodAPIBase:     podSrv.URL,
		AllowInsecureHTTP: true,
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
		SaveCert:     func(Order, string, string) error { return nil },
		PollInterval: time.Millisecond,
		PollAttempts: 5,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, prov := range []string{DNSProviderAliDNS, DNSProviderDNSPod} {
		ord, err := mgr.CreateOrder(context.Background(), CreateOrderRequest{
			Domains:       []string{"*." + prov + ".example.com"},
			Email:         "ops@example.com",
			DirectoryURL:  "https://acme.test/directory",
			ChallengeType: ChallengeDNS01,
			DNSProvider:   prov,
		})
		if err != nil {
			t.Fatalf("%s CreateOrder failed: %v", prov, err)
		}
		if ord.DNSProvider != prov || !ord.Challenges[0].AutoManaged || ord.Challenges[0].DNSRecordID == "" {
			t.Fatalf("%s unexpected challenge state: %+v", prov, ord)
		}
		ver, err := mgr.VerifyOrder(context.Background(), ord.ID)
		if err != nil || ver.Status != "valid" {
			t.Fatalf("%s VerifyOrder failed: %+v err=%v", prov, ver, err)
		}
		if ver.Challenges[0].AutoManaged || ver.Challenges[0].DNSRecordID != "" {
			t.Fatalf("%s expected TXT record cleaned up, got %+v", prov, ver.Challenges[0])
		}
	}

	// Ensure neither secret leaked into orders.json.
	rawOrders, err := os.ReadFile(filepath.Join(dataDir, "acme", "orders.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawOrders), aliSecret) || strings.Contains(string(rawOrders), podSecret) {
		t.Fatal("orders.json leaked DNS provider secret")
	}

	// RenewDue automatically renews both alidns and dnspod orders.
	results, err := mgr.RenewDue(context.Background(), 30)
	if err != nil || len(results) != 2 {
		t.Fatalf("expected 2 renewals (alidns + dnspod), got len=%d err=%v results=%+v", len(results), err, results)
	}
	for _, r := range results {
		if !r.Renewed {
			t.Fatalf("expected renewal success, got %+v", r)
		}
	}

	dnsMu.Lock()
	defer dnsMu.Unlock()
	if aliCreated != 2 || aliDeleted != 2 || podCreated != 2 || podDeleted != 2 {
		t.Fatalf("expected 2 create + 2 delete per provider, got ali=%d/%d pod=%d/%d", aliCreated, aliDeleted, podCreated, podDeleted)
	}

	// Verify SupportedDNSProviders lists all 4 providers.
	provs := SupportedDNSProviders()
	if len(provs) != 4 {
		t.Fatalf("expected 4 supported DNS providers, got %+v", provs)
	}
}
