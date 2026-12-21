package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/store"
)

func TestS3ConfigValidationAndPersistence(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Missing config returns disabled default with default region.
	def, err := LoadS3Config(st)
	if err != nil || def.Enabled || def.Region != "us-east-1" {
		t.Fatalf("unexpected default config: %+v err=%v", def, err)
	}

	// Reject insecure HTTP unless explicitly opted in.
	bad := S3Config{
		Endpoint:      "http://s3.example.com",
		Bucket:        "keel-backups",
		AccessKeyID:   "AKIA123",
		SecretKeyName: "s3_secret",
	}
	if _, err := SaveS3Config(st, bad); err == nil {
		t.Fatal("expected error for http:// without AllowInsecureHTTP")
	}

	// Reject invalid bucket/prefix/secret key name/endpoint query.
	for _, tc := range []struct {
		name string
		cfg  S3Config
	}{
		{"bad bucket", S3Config{Endpoint: "https://s3.example.com", Bucket: "../etc", AccessKeyID: "ak", SecretKeyName: "sk"}},
		{"bad prefix", S3Config{Endpoint: "https://s3.example.com", Bucket: "mybucket", Prefix: "a/../b", AccessKeyID: "ak", SecretKeyName: "sk"}},
		{"bad secret key", S3Config{Endpoint: "https://s3.example.com", Bucket: "mybucket", AccessKeyID: "ak", SecretKeyName: "../sk"}},
		{"query in endpoint", S3Config{Endpoint: "https://s3.example.com?foo=bar", Bucket: "mybucket", AccessKeyID: "ak", SecretKeyName: "sk"}},
		{"negative retention", S3Config{Endpoint: "https://s3.example.com", Bucket: "mybucket", AccessKeyID: "ak", SecretKeyName: "sk", RetentionCount: -1}},
	} {
		if _, err := SaveS3Config(st, tc.cfg); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}

	valid := S3Config{
		Endpoint:       "  https://acct.r2.cloudflarestorage.com/  ",
		Region:         "",
		Bucket:         "keel-backups",
		Prefix:         "/prod/nightly/",
		AccessKeyID:    "R2KEY123",
		SecretKeyName:  "backup_s3_secret",
		UsePathStyle:   true,
		Enabled:        true,
		RetentionCount: 7,
	}
	saved, err := SaveS3Config(st, valid)
	if err != nil {
		t.Fatalf("SaveS3Config: %v", err)
	}
	if saved.Endpoint != "https://acct.r2.cloudflarestorage.com" || saved.Region != "us-east-1" || saved.Prefix != "prod/nightly" {
		t.Fatalf("unexpected normalized config: %+v", saved)
	}

	raw, err := st.ReadPrivate(s3ConfigRelPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, "backup_s3_secret") || strings.Contains(strings.ToLower(raw), "secret_access_key") {
		t.Fatalf("unexpected persisted s3.json: %s", raw)
	}

	loaded, err := LoadS3Config(st)
	if err != nil || loaded != saved {
		t.Fatalf("loaded %+v != saved %+v (err=%v)", loaded, saved, err)
	}
}

func TestSignS3RequestAWSSigV4Vector(t *testing.T) {
	// Independent recomputation matching AWS Signature Version 4 specification.
	now := time.Date(2026, 12, 20, 15, 4, 5, 0, time.UTC)
	body := []byte("keel-backup-payload")
	sum := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(sum[:])

	req, err := http.NewRequest(http.MethodPut, "https://my-bucket.s3.us-west-2.amazonaws.com/backups/a%20b/test.tar.gz?partNumber=1&uploadId=xyz", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	const ak = "AKIDEXAMPLE"
	const sk = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	const region = "us-west-2"

	if err := SignS3Request(req, ak, sk, region, payloadHash, now); err != nil {
		t.Fatalf("SignS3Request: %v", err)
	}

	const amzDate = "20261220T150405Z"
	const dateStamp = "20261220"
	if req.Header.Get("x-amz-date") != amzDate {
		t.Fatalf("x-amz-date = %q, want %q", req.Header.Get("x-amz-date"), amzDate)
	}
	if req.Header.Get("x-amz-content-sha256") != payloadHash {
		t.Fatalf("x-amz-content-sha256 mismatch")
	}

	// Independently derive canonical request, string-to-sign, and signing key.
	canonReq := strings.Join([]string{
		"PUT",
		"/backups/a%20b/test.tar.gz",
		"partNumber=1&uploadId=xyz",
		"content-type:application/octet-stream\nhost:my-bucket.s3.us-west-2.amazonaws.com\nx-amz-content-sha256:" + payloadHash + "\nx-amz-date:" + amzDate + "\n",
		"content-type;host;x-amz-content-sha256;x-amz-date",
		payloadHash,
	}, "\n")
	crHash := sha256.Sum256([]byte(canonReq))
	scope := dateStamp + "/" + region + "/s3/aws4_request"
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(crHash[:])

	hmacFn := func(k, d []byte) []byte {
		m := hmac.New(sha256.New, k)
		m.Write(d)
		return m.Sum(nil)
	}
	kDate := hmacFn([]byte("AWS4"+sk), []byte(dateStamp))
	kRegion := hmacFn(kDate, []byte(region))
	kService := hmacFn(kRegion, []byte("s3"))
	kSigning := hmacFn(kService, []byte("aws4_request"))
	wantSig := hex.EncodeToString(hmacFn(kSigning, []byte(sts)))
	wantAuth := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=%s",
		ak, scope, wantSig,
	)
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization mismatch:\n got: %s\nwant: %s", got, wantAuth)
	}
}

func TestS3URLStyles(t *testing.T) {
	pathClient, err := NewS3Client(S3Config{
		Endpoint:      "https://minio.example.com:9000",
		Region:        "us-east-1",
		Bucket:        "keel-bkp",
		Prefix:        "node1",
		AccessKeyID:   "ak",
		SecretKeyName: "sk",
		UsePathStyle:  true,
	}, "secret", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if got := pathClient.buildURL("node1/a.tar.gz", nil); got != "https://minio.example.com:9000/keel-bkp/node1/a.tar.gz" {
		t.Fatalf("path-style URL = %q", got)
	}

	vhostClient, err := NewS3Client(S3Config{
		Endpoint:      "https://s3.us-east-1.amazonaws.com",
		Region:        "us-east-1",
		Bucket:        "keel-bkp",
		Prefix:        "node1",
		AccessKeyID:   "ak",
		SecretKeyName: "sk",
		UsePathStyle:  false,
	}, "secret", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	if got := vhostClient.buildURL("node1/a.tar.gz", nil); got != "https://keel-bkp.s3.us-east-1.amazonaws.com/node1/a.tar.gz" {
		t.Fatalf("virtual-hosted URL = %q", got)
	}
}

func TestS3LifecycleUploadListPruneAndRedaction(t *testing.T) {
	type storedObj struct {
		data []byte
		mod  time.Time
	}
	var mu sync.Mutex
	objs := make(map[string]storedObj)
	var authHeaders []string
	var errMode bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		em := errMode
		mu.Unlock()

		if em {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<Error><Code>SignatureDoesNotMatch</Code><Message>bad key SUPER_SECRET_KEY for AKIA_TEST_KEY Signature=deadbeef</Message></Error>`)
			return
		}

		bucketPrefix := "/keel-bucket"
		if r.URL.Path == bucketPrefix && r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == bucketPrefix && r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2" {
			pref := r.URL.Query().Get("prefix")
			token := r.URL.Query().Get("continuation-token")

			mu.Lock()
			var matched []string
			for k := range objs {
				if strings.HasPrefix(k, pref) {
					matched = append(matched, k)
				}
			}
			// Sort deterministically for pagination test.
			for i := 0; i < len(matched); i++ {
				for j := i + 1; j < len(matched); j++ {
					if matched[j] < matched[i] {
						matched[i], matched[j] = matched[j], matched[i]
					}
				}
			}
			page := matched
			nextTok := ""
			truncated := false
			if len(matched) > 2 && token == "" {
				page = matched[:2]
				nextTok = "page2"
				truncated = true
			} else if token == "page2" && len(matched) > 2 {
				page = matched[2:]
			}

			type xmlItem struct {
				Key          string `xml:"Key"`
				LastModified string `xml:"LastModified"`
				ETag         string `xml:"ETag"`
				Size         int64  `xml:"Size"`
			}
			resp := struct {
				XMLName               xml.Name  `xml:"ListBucketResult"`
				IsTruncated           bool      `xml:"IsTruncated"`
				NextContinuationToken string    `xml:"NextContinuationToken,omitempty"`
				Contents              []xmlItem `xml:"Contents"`
			}{
				IsTruncated:           truncated,
				NextContinuationToken: nextTok,
			}
			for _, k := range page {
				o := objs[k]
				resp.Contents = append(resp.Contents, xmlItem{
					Key:          k,
					LastModified: o.mod.Format(time.RFC3339),
					ETag:         `"etag-1"`,
					Size:         int64(len(o.data)),
				})
			}
			mu.Unlock()

			w.Header().Set("Content-Type", "application/xml")
			_ = xml.NewEncoder(w).Encode(resp)
			return
		}

		if strings.HasPrefix(r.URL.Path, bucketPrefix+"/") {
			key := strings.TrimPrefix(r.URL.Path, bucketPrefix+"/")
			switch r.Method {
			case http.MethodPut:
				data, _ := io.ReadAll(r.Body)
				sum := sha256.Sum256(data)
				if gotHash := r.Header.Get("x-amz-content-sha256"); gotHash != hex.EncodeToString(sum[:]) {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if r.ContentLength != int64(len(data)) {
					w.WriteHeader(http.StatusLengthRequired)
					return
				}
				mu.Lock()
				objs[key] = storedObj{data: data, mod: time.Now().UTC()}
				mu.Unlock()
				w.Header().Set("ETag", `"abc123"`)
				w.WriteHeader(http.StatusOK)
				return
			case http.MethodDelete:
				mu.Lock()
				delete(objs, key)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	// Missing secret rejected cleanly.
	cfg := S3Config{
		Endpoint:          srv.URL,
		Region:            "us-east-1",
		Bucket:            "keel-bucket",
		Prefix:            "keel/prod",
		AccessKeyID:       "AKIA_TEST_KEY",
		SecretKeyName:     "s3_secret_key",
		UsePathStyle:      true,
		Enabled:           true,
		RetentionCount:    2,
		AllowInsecureHTTP: true,
	}
	if _, err := m.SaveS3Config(cfg); err != nil {
		t.Fatalf("SaveS3Config: %v", err)
	}
	if err := m.TestS3Connection(context.Background(), srv.Client()); err == nil {
		t.Fatal("expected error when secret is missing from vault")
	}

	if err := st.SetSecret("s3_secret_key", "SUPER_SECRET_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := m.TestS3Connection(context.Background(), srv.Client()); err != nil {
		t.Fatalf("TestS3Connection: %v", err)
	}

	// Seed a real local backup archive and upload via Manager helper.
	if _, err := st.AtomicWrite("sites/demo.json", `{"name":"demo"}`+"\n", store.WriteMeta{Target: "site:demo", Author: "test", Source: "unit", Summary: "seed"}); err != nil {
		t.Fatal(err)
	}
	arch, err := m.RunBackup("", "pol-s3", "tester", "unit")
	if err != nil {
		t.Fatalf("RunBackup: %v", err)
	}
	uploaded, err := m.UploadArchiveToS3(context.Background(), arch.ID, srv.Client())
	if err != nil {
		t.Fatalf("UploadArchiveToS3: %v", err)
	}
	if !strings.HasPrefix(uploaded.Key, "keel/prod/") || uploaded.ETag != "abc123" || uploaded.Size != arch.SizeBytes {
		t.Fatalf("unexpected uploaded object: %+v (arch=%+v)", uploaded, arch)
	}

	// Seed 2 older objects + 1 folder marker to test paginated ListObjectsV2 & PruneRemoteArchives.
	base := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	mu.Lock()
	objs["keel/prod/"] = storedObj{mod: base}
	objs["keel/prod/old-1.tar.gz"] = storedObj{data: []byte("1"), mod: base.Add(1 * time.Hour)}
	objs["keel/prod/old-2.tar.gz"] = storedObj{data: []byte("2"), mod: base.Add(2 * time.Hour)}
	objs["keel/prod/old-3.tar.gz"] = storedObj{data: []byte("3"), mod: base.Add(3 * time.Hour)}
	mu.Unlock()

	listed, err := m.ListS3Archives(context.Background(), srv.Client())
	if err != nil {
		t.Fatalf("ListS3Archives: %v", err)
	}
	if len(listed) != 5 {
		t.Fatalf("expected 5 listed objects across pages, got %d: %+v", len(listed), listed)
	}

	// RetentionCount = 2 keeps uploaded + old-3.tar.gz, deletes old-1 and old-2 (skips folder marker).
	deleted, err := m.PruneS3Archives(context.Background(), 0, srv.Client())
	if err != nil {
		t.Fatalf("PruneS3Archives: %v", err)
	}
	if len(deleted) != 2 {
		t.Fatalf("expected 2 deleted archives, got %v", deleted)
	}

	// Error redaction check on HTTP 403 XML error body.
	mu.Lock()
	errMode = true
	mu.Unlock()
	err = m.TestS3Connection(context.Background(), srv.Client())
	if err == nil {
		t.Fatal("expected HTTP 403 error")
	}
	if _, listErr := m.ListS3Archives(context.Background(), srv.Client()); listErr == nil ||
		strings.Contains(listErr.Error(), "SUPER_SECRET_KEY") ||
		strings.Contains(listErr.Error(), "AKIA_TEST_KEY") ||
		strings.Contains(listErr.Error(), "deadbeef") {
		t.Fatalf("expected redacted S3 XML error, got %v", listErr)
	}

	// Direct PutFile validation: directory rejected.
	tmpDir := t.TempDir()
	cl, err := NewS3Client(cfg, "SUPER_SECRET_KEY", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.PutFile(context.Background(), "dir", tmpDir, ""); err == nil {
		t.Fatal("expected error uploading directory")
	}

	// Redact secrets in transport errors too.
	badCl, err := NewS3Client(cfg, "SUPER_SECRET_KEY", &http.Client{
		Transport: errRoundTripper{err: errors.New("Authorization: AWS4-HMAC-SHA256 Credential=AKIA_TEST_KEY/2026/us-east-1/s3/aws4_request, Signature=abcdef01 SUPER_SECRET_KEY")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := badCl.TestConnection(context.Background()); err == nil ||
		strings.Contains(err.Error(), "SUPER_SECRET_KEY") ||
		strings.Contains(err.Error(), "AKIA_TEST_KEY") ||
		strings.Contains(err.Error(), "abcdef01") {
		t.Fatalf("expected redacted transport error, got %v", err)
	}

	// Ensure every request carried an AWS4-HMAC-SHA256 Authorization header.
	mu.Lock()
	defer mu.Unlock()
	for i, h := range authHeaders {
		if !strings.HasPrefix(h, "AWS4-HMAC-SHA256 ") {
			t.Fatalf("request %d missing SigV4 header: %q", i, h)
		}
	}

	// Smoke check PutFile nonexistent path.
	if _, err := cl.PutFile(context.Background(), "missing", filepath.Join(tmpDir, "nope"), ""); err == nil {
		t.Fatal("expected error for missing file")
	}
	_ = os.Remove(filepath.Join(tmpDir, "nope"))
}

type errRoundTripper struct{ err error }

func (e errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}

func TestS3RoundTripRestoreAndErrors(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	// 1. ErrS3NotConfigured when disabled / missing config / missing secret.
	if err := m.TestS3Connection(context.Background(), nil); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured when unconfigured, got %v", err)
	}
	if _, err := m.ListS3Archives(context.Background(), nil); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured on list when unconfigured, got %v", err)
	}

	var mu sync.Mutex
	objs := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/rt-bucket/")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			objs[key] = b
			w.Header().Set("ETag", `"rt-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := objs[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`<Error><Code>NoSuchKey</Code><Message>not found</Message></Error>`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodDelete:
			delete(objs, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	cfg := S3Config{
		Endpoint:          srv.URL,
		Region:            "us-east-1",
		Bucket:            "rt-bucket",
		Prefix:            "keel/rt",
		AccessKeyID:       "AKIA_RT",
		SecretKeyName:     "s3_rt_secret",
		UsePathStyle:      true,
		Enabled:           true,
		AutoUploadS3:      true,
		AllowInsecureHTTP: true,
	}
	if _, err := m.SaveS3Config(cfg); err != nil {
		t.Fatal(err)
	}
	// Missing vault secret yields ErrS3NotConfigured.
	if _, _, _, _, err := m.DownloadS3ArchiveToFile(context.Background(), "keel/rt/a.tar.gz", srv.Client()); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured for missing secret, got %v", err)
	}

	if err := st.SetSecret("s3_rt_secret", "RT_SECRET_KEY"); err != nil {
		t.Fatal(err)
	}

	// Disabled config yields ErrS3NotConfigured even with secret present.
	disabledCfg := cfg
	disabledCfg.Enabled = false
	if _, err := m.SaveS3Config(disabledCfg); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteS3Object(context.Background(), "keel/rt/a.tar.gz", srv.Client()); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("expected ErrS3NotConfigured when disabled, got %v", err)
	}
	if _, err := m.SaveS3Config(cfg); err != nil {
		t.Fatal(err)
	}

	// 2. GetObject & DeleteObject key validation (prefix, traversal, backslash).
	cl, err := NewS3Client(cfg, "RT_SECRET_KEY", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "other/prefix.tar.gz", "keel/rt/../secret", `keel/rt\bad`, "/keel/rt/abs.tar.gz", "keel/rt/"} {
		var buf bytes.Buffer
		if _, err := cl.GetObject(context.Background(), bad, &buf, 1024); !errors.Is(err, ErrInvalidS3Key) {
			t.Fatalf("GetObject(%q): expected ErrInvalidS3Key, got %v", bad, err)
		}
		if err := cl.DeleteObject(context.Background(), bad); !errors.Is(err, ErrInvalidS3Key) {
			t.Fatalf("DeleteObject(%q): expected ErrInvalidS3Key, got %v", bad, err)
		}
	}

	// 3. Seed site, run plaintext backup, upload to S3, test GetObject + maxBytes.
	if _, err := st.AtomicWrite("sites/alpha.json", `{"name":"alpha","domains":["alpha.example.com"]}`, store.WriteMeta{Target: "sites/alpha.json"}); err != nil {
		t.Fatal(err)
	}
	plainCfg := cfg
	plainCfg.AutoUploadS3 = false
	_, _ = m.SaveS3Config(plainCfg)
	arch, err := m.RunBackup("", "pol-default", "tester", "unit")
	if err != nil {
		t.Fatal(err)
	}
	uploaded, err := m.UploadArchiveToS3(context.Background(), arch.ID, srv.Client())
	if err != nil {
		t.Fatalf("UploadArchiveToS3: %v", err)
	}

	var outBuf bytes.Buffer
	gotN, err := m.DownloadS3Archive(context.Background(), uploaded.Key, &outBuf, 0, srv.Client())
	if err != nil || gotN != uploaded.Size {
		t.Fatalf("DownloadS3Archive: n=%d want=%d err=%v", gotN, uploaded.Size, err)
	}
	outBuf.Reset()
	if _, err := cl.GetObject(context.Background(), uploaded.Key, &outBuf, 4); err == nil {
		t.Fatal("expected maxBytes error on GetObject")
	}

	// 4. RestoreFromS3WithOptions: dry-run does not restore mutated file; live restore restores it.
	if _, err := st.AtomicWrite("sites/alpha.json", `{"name":"alpha","domains":["mutated.example.com"]}`, store.WriteMeta{Target: "sites/alpha.json"}); err != nil {
		t.Fatal(err)
	}
	dryRes, err := m.RestoreFromS3WithOptions(context.Background(), uploaded.Key, "", true, "tester", "unit", srv.Client())
	if err != nil || !dryRes.DryRun || dryRes.FileCount == 0 || dryRes.SafetyArchive != nil {
		t.Fatalf("dry-run restore unexpected: res=%+v err=%v", dryRes, err)
	}
	mutated, _ := st.ReadFile("sites/alpha.json")
	if !strings.Contains(mutated, "mutated.example.com") {
		t.Fatal("dry-run restore must not modify disk")
	}

	liveRes, err := m.RestoreFromS3WithOptions(context.Background(), uploaded.Key, "", false, "tester", "unit", srv.Client())
	if err != nil || liveRes.DryRun || liveRes.Restored == 0 || liveRes.SafetyArchive == nil {
		t.Fatalf("live restore unexpected: res=%+v err=%v", liveRes, err)
	}
	restored, _ := st.ReadFile("sites/alpha.json")
	if !strings.Contains(restored, "alpha.example.com") {
		t.Fatalf("expected restored site config, got %s", restored)
	}

	// 5. Encrypted KEELENC2 archive round-trip via S3.
	encArch, err := m.RunBackup("Pass!2026", "pol-default", "tester", "unit")
	if err != nil {
		t.Fatal(err)
	}
	encObj, err := m.UploadArchiveToS3(context.Background(), encArch.ID, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	encRes, err := m.RestoreFromS3WithOptions(context.Background(), encObj.Key, "Pass!2026", true, "tester", "unit", srv.Client())
	if err != nil || !encRes.Encrypted || encRes.FileCount == 0 {
		t.Fatalf("encrypted S3 dry-run restore failed: res=%+v err=%v", encRes, err)
	}

	// 6. DeleteS3Object removes remote key cleanly.
	if err := m.DeleteS3Object(context.Background(), uploaded.Key, srv.Client()); err != nil {
		t.Fatalf("DeleteS3Object: %v", err)
	}
	if _, err := m.DownloadS3Archive(context.Background(), uploaded.Key, io.Discard, 0, srv.Client()); err == nil {
		t.Fatal("expected 404 after DeleteS3Object")
	}

	// 7. Reject corrupt/unsupported remote archive format and ensure no .s3-dl-*.tmp leak.
	mu.Lock()
	objs["keel/rt/corrupt.tar.gz"] = []byte("not-a-gzip")
	mu.Unlock()
	if _, err := m.RestoreFromS3WithOptions(context.Background(), "keel/rt/corrupt.tar.gz", "", true, "tester", "unit", srv.Client()); err == nil {
		t.Fatal("expected error on unsupported S3 archive format")
	}
	archDir, _ := st.SafePath("backups/archives")
	entries, _ := os.ReadDir(archDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".s3-dl-") {
			t.Fatalf("temp file leaked: %s", e.Name())
		}
	}

	// 8. AutoUploadS3 enabled + unreachable endpoint does NOT fail local RunBackup.
	badAutoCfg := cfg
	badAutoCfg.Endpoint = "http://127.0.0.1:1"
	badAutoCfg.AutoUploadS3 = true
	if _, err := m.SaveS3Config(badAutoCfg); err != nil {
		t.Fatal(err)
	}
	localArch, err := m.RunBackup("", "pol-default", "tester", "unit")
	if err != nil || localArch.ID == "" {
		t.Fatalf("RunBackup must succeed even when best-effort AutoUploadS3 fails: arch=%+v err=%v", localArch, err)
	}
	events, _ := st.ListAudit(10, "backup.s3_auto_upload")
	if len(events) == 0 || events[0].Status != "error" {
		t.Fatalf("expected backup.s3_auto_upload error audit event, got %+v", events)
	}
}

func TestPutFileWithSHA256AndSigV4KeyCache(t *testing.T) {
	var lastSHA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastSHA = r.Header.Get("x-amz-content-sha256")
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("ETag", `"etag-pre"`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := S3Config{
		Endpoint:          srv.URL,
		Region:            "eu-west-1",
		Bucket:            "prehash-bucket",
		AccessKeyID:       "AKIA_PRE",
		SecretKeyName:     "pre_secret",
		UsePathStyle:      true,
		Enabled:           true,
		AllowInsecureHTTP: true,
	}
	cl, err := NewS3Client(cfg, "PREHASH_SECRET", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("streaming backup payload for precomputed sha256 check")
	sum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(sum[:])

	tmp := filepath.Join(t.TempDir(), "bkp.tar.gz")
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.PutFileWithSHA256(context.Background(), "bkp.tar.gz", tmp, "application/octet-stream", wantHex); err != nil {
		t.Fatalf("PutFileWithSHA256 failed: %v", err)
	}
	if lastSHA != wantHex {
		t.Fatalf("expected x-amz-content-sha256=%s, got %s", wantHex, lastSHA)
	}
	// Invalid precomputed digest falls back cleanly to streaming SHA-256.
	if _, err := cl.PutFileWithSHA256(context.Background(), "bkp.tar.gz", tmp, "application/octet-stream", "not-hex"); err != nil {
		t.Fatalf("PutFileWithSHA256 fallback failed: %v", err)
	}
	if lastSHA != wantHex {
		t.Fatalf("expected fallback SHA=%s, got %s", wantHex, lastSHA)
	}

	// SigV4 derived signing key cache: identical across calls, isolated from caller mutation, sensitive to secret rotation.
	k1 := deriveSigV4SigningKey("SECRET_A", "20261220", "eu-west-1", "s3")
	orig := append([]byte(nil), k1...)
	k1[0] ^= 0xFF // mutate caller slice
	k2 := deriveSigV4SigningKey("SECRET_A", "20261220", "eu-west-1", "s3")
	if !bytes.Equal(k2, orig) {
		t.Fatal("SigV4 key cache corrupted by caller mutation")
	}
	kRot := deriveSigV4SigningKey("SECRET_B", "20261220", "eu-west-1", "s3")
	if bytes.Equal(kRot, orig) {
		t.Fatal("SigV4 key cache failed to distinguish rotated secret")
	}
}
