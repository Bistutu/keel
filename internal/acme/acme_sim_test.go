package acme

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/testsim"
)

func TestACMEFullFlowsWithTestSimServer(t *testing.T) {
	ca := testsim.NewACMEServer(t)
	ca.SetCertNotAfter(time.Now().UTC().Add(10 * 24 * time.Hour))

	vault := map[string]string{
		DefaultCloudflareKeyName: "cf-sim-token",
		DefaultAliDNSKeyName:     "ali-key-id:ali-key-secret",
		DefaultDNSPodKeyName:     "pod-secret-id:pod-secret-key",
	}
	var vaultMu sync.Mutex
	var savedCerts int

	var mgr *Manager
	// Live HTTP-01 challenge responder wired directly to mgr.GetHTTP01Response.
	http01Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/.well-known/acme-challenge/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		tok := strings.TrimPrefix(r.URL.Path, prefix)
		val, ok := mgr.GetHTTP01Response(tok)
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(val))
	}))
	defer http01Srv.Close()
	ca.SetHTTP01CallbackBase(http01Srv.URL, http01Srv.Client())

	dataDir := t.TempDir()
	var err error
	mgr, err = New(Options{
		DataDir:           dataDir,
		HTTPClient:        &http.Client{Timeout: 5 * time.Second},
		CloudflareAPIBase: ca.CloudflareAPIBase(),
		AliDNSAPIBase:     ca.AliDNSAPIBase(),
		DNSPodAPIBase:     ca.DNSPodAPIBase(),
		AllowInsecureHTTP: true,
		PollInterval:      5 * time.Millisecond,
		PollAttempts:      10,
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
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// Exercise metadata & utility helpers.
	_ = CertbotAvailable()
	if provs := SupportedDNSProviders(); len(provs) < 4 {
		t.Fatalf("expected 4 DNS providers, got %d", len(provs))
	}

	// 1. Live HTTP-01 flow with badNonce retry + live callback verification!
	ca.SetBadNonceOnce()
	ordHTTP, err := mgr.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"app.example.test"},
		Email:         "ops@example.test",
		DirectoryURL:  ca.DirectoryURL(),
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatalf("CreateOrder HTTP-01 with badNonce retry failed: %v", err)
	}

	// Reload persistence check: a fresh Manager instance must reload pending orders & HTTP-01 tokens.
	mgrReloaded, err := New(Options{
		DataDir:           dataDir,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgrReloaded.GetOrder(ordHTTP.ID); err != nil {
		t.Fatalf("reloaded manager missing order %s: %v", ordHTTP.ID, err)
	}
	if _, ok := mgrReloaded.GetHTTP01Response(ordHTTP.Challenges[0].Token); !ok {
		t.Fatal("reloaded manager did not restore pending HTTP-01 token")
	}

	ca.SetBadNonceOnce()
	verHTTP, err := mgr.VerifyOrder(ctx, ordHTTP.ID)
	if err != nil || verHTTP.Status != "valid" || !verHTTP.KeyVaulted {
		t.Fatalf("VerifyOrder HTTP-01 failed: %+v err=%v", verHTTP, err)
	}
	if verifiedToks := ca.HTTP01VerifiedTokens(); len(verifiedToks) != 1 {
		t.Fatalf("expected 1 live HTTP-01 callback verified by testsim CA, got %v", verifiedToks)
	}

	// GetOrder found & ErrNotFound.
	if got, err := mgr.GetOrder(ordHTTP.ID); err != nil || got.Status != "valid" {
		t.Fatalf("GetOrder failed: %+v err=%v", got, err)
	}
	if _, err := mgr.GetOrder("missing-order"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// 2. Full DNS-01 issuance for all 3 automated providers via testsim CA.
	for _, prov := range []string{DNSProviderCloudflare, DNSProviderAliDNS, DNSProviderDNSPod} {
		ord, err := mgr.CreateOrder(ctx, CreateOrderRequest{
			Domains:       []string{"*." + prov + ".example.test"},
			DirectoryURL:  ca.DirectoryURL(),
			ChallengeType: ChallengeDNS01,
			DNSProvider:   prov,
		})
		if err != nil {
			t.Fatalf("CreateOrder dns-01 (%s) failed: %v", prov, err)
		}
		ver, err := mgr.VerifyOrder(ctx, ord.ID)
		if err != nil || ver.Status != "valid" {
			t.Fatalf("VerifyOrder dns-01 (%s) failed: %+v err=%v", prov, ver, err)
		}
	}
	// Every created DNS TXT record should have been cleaned up after VerifyOrder.
	for _, rec := range ca.DNSRecords() {
		if !rec.Deleted {
			t.Errorf("DNS record not cleaned up: %+v", rec)
		}
	}

	// 3. Challenge failure path exercises failOrder and marks order invalid.
	ordFail, err := mgr.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"fail.example.test"},
		DirectoryURL:  ca.DirectoryURL(),
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatal(err)
	}
	ca.SetChallengeFail("simulated validation error")
	failedOrd, vErr := mgr.VerifyOrder(ctx, ordFail.ID)
	ca.SetChallengeFail("")
	if vErr == nil || failedOrd.Status != "invalid" || failedOrd.LastError == "" {
		t.Fatalf("expected invalid failed order, got %+v err=%v", failedOrd, vErr)
	}

	// 4. DNS provider failure injection.
	for _, prov := range []string{DNSProviderCloudflare, DNSProviderAliDNS, DNSProviderDNSPod} {
		ca.SetDNSFail(prov, "rate limit exceeded")
		if _, err := mgr.CreateOrder(ctx, CreateOrderRequest{
			Domains:       []string{"*." + prov + ".fail.test"},
			DirectoryURL:  ca.DirectoryURL(),
			ChallengeType: ChallengeDNS01,
			DNSProvider:   prov,
		}); err == nil {
			t.Errorf("expected CreateOrder failure for %s under SetDNSFail", prov)
		}
		ca.SetDNSFail(prov, "")
	}

	// 5. Manual DNS-01 order triggers "manual_action_required" during RenewDue.
	ordMan, err := mgr.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"manual.example.test"},
		DirectoryURL:  ca.DirectoryURL(),
		ChallengeType: ChallengeDNS01,
		DNSProvider:   DNSProviderManual,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.VerifyOrder(ctx, ordMan.ID); err != nil {
		t.Fatal(err)
	}
	renewRes, err := mgr.RenewDue(ctx, 30)
	if err != nil {
		t.Fatalf("RenewDue failed: %v", err)
	}
	foundManual := false
	for _, rr := range renewRes {
		if rr.OrderID == ordMan.ID && rr.Status == "manual_action_required" {
			foundManual = true
		}
	}
	if !foundManual {
		t.Fatalf("expected manual_action_required for manual dns-01 order in %+v", renewRes)
	}

	// 6. DeleteOrder removes order + vaulted key; second delete returns ErrNotFound.
	if err := mgr.DeleteOrder(ordHTTP.ID); err != nil {
		t.Fatalf("DeleteOrder failed: %v", err)
	}
	if err := mgr.DeleteOrder(ordHTTP.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second DeleteOrder, got %v", err)
	}
	vaultMu.Lock()
	_, keyStillPresent := vault[orderCertKeyVaultName(ordHTTP.ID)]
	vaultMu.Unlock()
	if keyStillPresent {
		t.Fatal("expected vaulted cert key deleted with order")
	}

	if savedCerts < 5 {
		t.Fatalf("expected >=5 saved certs across lifecycle, got %d", savedCerts)
	}
}

func TestACMEValidationAndEdgeCases(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("expected error for empty DataDir")
	}
	mgrNoVault, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := mgrNoVault.CreateOrder(ctx, CreateOrderRequest{Domains: []string{"a.example.com"}}); !errors.Is(err, ErrSecretVaultRequired) {
		t.Fatalf("expected ErrSecretVaultRequired on CreateOrder, got %v", err)
	}
	if _, err := mgrNoVault.VerifyOrder(ctx, "ord_1"); !errors.Is(err, ErrSecretVaultRequired) {
		t.Fatalf("expected ErrSecretVaultRequired on VerifyOrder, got %v", err)
	}

	mgrStrict, err := New(Options{
		DataDir:   t.TempDir(),
		GetSecret: func(string) (string, error) { return "", errors.New("missing") },
		SetSecret: func(string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgrStrict.VerifyOrder(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on VerifyOrder, got %v", err)
	}
	// Insecure http:// rejected when AllowInsecureHTTP is false.
	if _, err := mgrStrict.CreateOrder(ctx, CreateOrderRequest{
		Domains:      []string{"ok.example.com"},
		DirectoryURL: "http://insecure.example.com/dir",
	}); err == nil {
		t.Fatal("expected http:// directory rejected when AllowInsecureHTTP=false")
	}
	if _, err := mgrStrict.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"ok.example.com"},
		ChallengeType: "tls-alpn-01",
	}); err == nil {
		t.Fatal("expected unsupported challenge_type rejected")
	}
	if _, err := mgrStrict.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"ok.example.com"},
		ChallengeType: ChallengeDNS01,
		DNSProvider:   "route53",
	}); err == nil {
		t.Fatal("expected unsupported dns_provider rejected")
	}

	// Domain validation edge cases.
	for _, doms := range [][]string{
		nil,
		{""},
		{"localhost"},
		{"bad domain.com"},
		{"singlelabel"},
		{"*.*.example.com"},
		{"*.single"},
	} {
		if _, err := normalizeAndValidateDomains(doms, ChallengeDNS01); !errors.Is(err, ErrInvalidDomain) {
			t.Errorf("expected ErrInvalidDomain for %v, got %v", doms, err)
		}
	}

	// Helpers coverage: sleepCtx canceled, truncate, defaultStr, parseFirstCertNotAfter, GetHTTP01Response empty.
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(cCtx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from sleepCtx, got %v", err)
	}
	if got := truncate([]byte("abcdef"), 3); got != "abc" {
		t.Fatalf("truncate unexpected: %q", got)
	}
	if got := defaultStr("  ", "fb"); got != "fb" {
		t.Fatalf("defaultStr unexpected: %q", got)
	}
	if !parseFirstCertNotAfter([]byte("not-pem")).IsZero() {
		t.Fatal("expected zero time for non-PEM bytes")
	}
	if _, ok := mgrStrict.GetHTTP01Response(""); ok {
		t.Fatal("expected empty token GetHTTP01Response == false")
	}
}

func TestACMEProtocolErrorsNonceFallbackAndLogTailTrim(t *testing.T) {
	ctx := context.Background()

	// 1. getNonce HEAD->GET fallback and missing Replay-Nonce error.
	var headHits, getHits int
	nonceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad-dir":
			w.WriteHeader(http.StatusInternalServerError)
		case "/incomplete-dir":
			_, _ = w.Write([]byte(`{"newNonce":"x"}`))
		case "/nonce-get-fallback":
			if r.Method == http.MethodHead {
				headHits++
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			getHits++
			w.Header().Set("Replay-Nonce", "fallback-nonce-1")
			w.WriteHeader(http.StatusOK)
		case "/nonce-missing":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nonceSrv.Close()

	mgr, err := New(Options{
		DataDir:           t.TempDir(),
		HTTPClient:        nonceSrv.Client(),
		AllowInsecureHTTP: true,
		PollInterval:      time.Millisecond,
		PollAttempts:      2,
		GetSecret:         func(string) (string, error) { return "", errors.New("missing") },
		SetSecret:         func(string, string) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.fetchDirectory(ctx, nonceSrv.URL+"/bad-dir"); err == nil {
		t.Fatal("expected error for HTTP 500 directory")
	}
	if _, err := mgr.fetchDirectory(ctx, nonceSrv.URL+"/incomplete-dir"); err == nil {
		t.Fatal("expected error for incomplete directory")
	}
	nonce, err := mgr.getNonce(ctx, directory{NewNonce: nonceSrv.URL + "/nonce-get-fallback"})
	if err != nil || nonce != "fallback-nonce-1" || headHits != 1 || getHits != 1 {
		t.Fatalf("unexpected HEAD->GET nonce fallback: nonce=%q head=%d get=%d err=%v", nonce, headHits, getHits, err)
	}
	if _, err := mgr.getNonce(ctx, directory{NewNonce: nonceSrv.URL + "/nonce-missing"}); err == nil {
		t.Fatal("expected error when Replay-Nonce missing")
	}

	// 2. DNS provider helper validation & missing-secret error paths.
	if _, _, err := mgr.cfCreateTXT(ctx, DefaultCloudflareKeyName, "_acme-challenge.example.com", "val"); !errors.Is(err, ErrMissingCloudflareToken) {
		t.Fatalf("expected ErrMissingCloudflareToken, got %v", err)
	}
	if err := mgr.cfDeleteTXT(ctx, DefaultCloudflareKeyName, "z", "r"); !errors.Is(err, ErrMissingCloudflareToken) {
		t.Fatalf("expected ErrMissingCloudflareToken on delete, got %v", err)
	}
	if err := mgr.alidnsDeleteTXT(ctx, DefaultAliDNSKeyName, ""); err == nil {
		t.Fatal("expected error for empty alidns record_id")
	}
	if err := mgr.dnspodDeleteTXT(ctx, DefaultDNSPodKeyName, "example.com", "not-a-num"); err == nil {
		t.Fatal("expected error for invalid dnspod record_id")
	}
	if err := mgr.dnspodDeleteTXT(ctx, DefaultDNSPodKeyName, "", "123"); err == nil {
		t.Fatal("expected error for empty dnspod domain")
	}

	// 3. VerifyOrder: SaveCert failure & processing->valid finalize poll & order timeout.
	ca := testsim.NewACMEServer(t)
	ca.SetCertNotAfter(time.Now().UTC().Add(5 * 24 * time.Hour))
	vault := map[string]string{}
	saveFail := true
	mgr2, err := New(Options{
		DataDir:           t.TempDir(),
		HTTPClient:        &http.Client{Timeout: 5 * time.Second},
		AllowInsecureHTTP: true,
		PollInterval:      time.Millisecond,
		PollAttempts:      3,
		GetSecret: func(k string) (string, error) {
			v, ok := vault[k]
			if !ok {
				return "", errors.New("missing")
			}
			return v, nil
		},
		SetSecret: func(k, v string) error {
			vault[k] = v
			return nil
		},
		SaveCert: func(order Order, certPEM, keyPEM string) error {
			if saveFail {
				return errors.New("disk full")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ord, err := mgr2.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"savefail.example.test"},
		DirectoryURL:  ca.DirectoryURL(),
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatal(err)
	}
	if failed, err := mgr2.VerifyOrder(ctx, ord.ID); err == nil || failed.Status != "invalid" {
		t.Fatalf("expected SaveCert error to mark order invalid, got %+v err=%v", failed, err)
	}

	// RenewDue error branch when challenge fails on renewal order.
	saveFail = false
	ord2, err := mgr2.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"renewfail.example.test"},
		DirectoryURL:  ca.DirectoryURL(),
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr2.VerifyOrder(ctx, ord2.ID); err != nil {
		t.Fatal(err)
	}
	ca.SetChallengeFail("renew challenge error")
	rRes, err := mgr2.RenewDue(ctx, 30)
	ca.SetChallengeFail("")
	if err != nil || len(rRes) == 0 || rRes[0].Status != "error" {
		t.Fatalf("expected RenewDue error status on challenge fail, got %+v err=%v", rRes, err)
	}

	// 4. trimRenewalLogsLocked offset > 0 tail-seek branch (> 2*readCap file).
	mgr3, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	mgr3.maxLogBytes = 1024
	mgr3.maxLogEntries = 500
	bigLine := `{"timestamp":"2026-12-25T00:00:00Z","order_id":"pre","action":"renew","status":"valid","message":"` + strings.Repeat("z", 500) + `"}` + "\n"
	var preBuf strings.Builder
	for i := 0; i < 300; i++ { // ~180 KiB > 64 KiB readCap -> triggers offset > 0 branch
		preBuf.WriteString(bigLine)
	}
	mgr3.mu.Lock()
	if err := os.WriteFile(mgr3.logsPath, []byte(preBuf.String()), 0o600); err != nil {
		mgr3.mu.Unlock()
		t.Fatal(err)
	}
	mgr3.logEntries = -1
	mgr3.appendLogLocked(RenewalLog{
		Timestamp: time.Now().UTC(),
		OrderID:   "newest-after-trim",
		Action:    "verify",
		Status:    "valid",
		Message:   "ok",
	})
	mgr3.mu.Unlock()
	logs := mgr3.ListRenewalLogs(5)
	if len(logs) == 0 || logs[0].OrderID != "newest-after-trim" {
		t.Fatalf("expected newest entry after tail-seek trim, got %+v", logs)
	}
}

func TestACMEVerifyOrderProcessingPollTimeoutAndCredErrors(t *testing.T) {
	ctx := context.Background()

	// 1. Finalize returns "processing" -> polls order -> returns "valid" + certURL -> cert download HTTP 500 error.
	mock := newMockACME(t)
	baseRT := mock.client(t, time.Now().UTC().Add(30*24*time.Hour)).Transport
	finPolls := 0
	failCertDL := true
	stayPending := false
	customClient := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			hdr := map[string]string{"Replay-Nonce": mock.nextNonce()}
			switch r.URL.Path {
			case "/order/1/finalize":
				finPolls = 0
				return jsonResp(200, hdr, map[string]string{"status": "processing"}), nil
			case "/order/1":
				if stayPending {
					return jsonResp(200, hdr, map[string]string{"status": "pending"}), nil
				}
				finPolls++
				if finPolls == 1 {
					return jsonResp(200, hdr, map[string]string{"status": "ready"}), nil
				}
				if finPolls == 2 {
					return jsonResp(200, hdr, map[string]string{"status": "processing"}), nil
				}
				return jsonResp(200, hdr, map[string]string{"status": "valid", "certificate": "https://acme.test/cert/1"}), nil
			case "/cert/1":
				if failCertDL {
					return jsonResp(500, hdr, map[string]string{"detail": "cert store offline"}), nil
				}
			}
			return baseRT.RoundTrip(r)
		}),
	}

	vault := map[string]string{}
	mgr, err := New(Options{
		DataDir:      t.TempDir(),
		HTTPClient:   customClient,
		PollInterval: time.Millisecond,
		PollAttempts: 4,
		GetSecret: func(k string) (string, error) {
			v, ok := vault[k]
			if !ok {
				return "", errors.New("missing")
			}
			return v, nil
		},
		SetSecret: func(k, v string) error {
			vault[k] = v
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// (a) Processing poll followed by cert download HTTP 500 failure.
	ord1, err := mgr.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"proc.example.test"},
		DirectoryURL:  "https://acme.test/directory",
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatal(err)
	}
	if failed, err := mgr.VerifyOrder(ctx, ord1.ID); err == nil || failed.Status != "invalid" {
		t.Fatalf("expected cert download 500 failure, got %+v err=%v", failed, err)
	}

	// (b) Order poll timeout when CA stays "pending" past PollAttempts.
	stayPending = true
	ord2, err := mgr.CreateOrder(ctx, CreateOrderRequest{
		Domains:       []string{"timeout.example.test"},
		DirectoryURL:  "https://acme.test/directory",
		ChallengeType: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatal(err)
	}
	if failed, err := mgr.VerifyOrder(ctx, ord2.ID); err == nil || !strings.Contains(err.Error(), "timed out") || failed.Status != "invalid" {
		t.Fatalf("expected poll timeout error, got %+v err=%v", failed, err)
	}

	// 2. Nil GetSecret / empty key edge cases on DNS credential loaders & token helpers.
	mgrNilSec, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgrNilSec.loadAliDNSCredentials(""); !errors.Is(err, ErrMissingAliDNSCredentials) {
		t.Fatalf("expected ErrMissingAliDNSCredentials, got %v", err)
	}
	if _, _, err := mgrNilSec.loadDNSPodCredentials(""); !errors.Is(err, ErrMissingDNSPodCredentials) {
		t.Fatalf("expected ErrMissingDNSPodCredentials, got %v", err)
	}
	mgrNilSec.setHTTP01Token("", "")
	mgrNilSec.deleteHTTP01Token("")
	mgrNilSec.pushNonce("")
	if _, err := ComputeKeyAuth("tok", nil); err == nil {
		t.Fatal("expected error for nil public key in ComputeKeyAuth")
	}
	if err := mgrNilSec.alidnsDo(ctx, "", "AddDomainRecord", nil, nil); !errors.Is(err, ErrMissingAliDNSCredentials) {
		t.Fatalf("expected ErrMissingAliDNSCredentials from alidnsDo, got %v", err)
	}
	if err := mgrNilSec.dnspodDo(ctx, "", "CreateRecord", map[string]any{}, nil); !errors.Is(err, ErrMissingDNSPodCredentials) {
		t.Fatalf("expected ErrMissingDNSPodCredentials from dnspodDo, got %v", err)
	}
}
