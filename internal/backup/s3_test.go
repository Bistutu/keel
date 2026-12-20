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
