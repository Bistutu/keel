package testsim

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// S3Object represents a stored object in the fake S3 server.
type S3Object struct {
	Key          string
	Body         []byte
	ContentType  string
	ETag         string
	LastModified time.Time
}

// S3Request records an incoming S3 API request and its SigV4 metadata.
type S3Request struct {
	Method        string
	Path          string
	RawQuery      string
	Authorization string
	AmzDate       string
	ContentSHA256 string
	Headers       http.Header
	Time          time.Time
}

// S3FaultFunc allows tests to inject S3 XML errors for matching requests.
// Returning status == 0 allows normal processing.
type S3FaultFunc func(r *http.Request) (status int, code, message string)

// S3Server is a stateful, race-free fake S3 SigV4 HTTP server.
type S3Server struct {
	srv *httptest.Server

	mu            sync.Mutex
	requireSigV4  bool
	strictAK      string
	strictSK      string
	strictRegion  string
	maxKeysPage   int
	buckets       map[string]map[string]S3Object // bucket -> key -> object
	requests      []S3Request
	faultFn       S3FaultFunc
	strictBuckets bool
}

// NewS3Server starts a fake S3 SigV4 httptest.Server and registers t.Cleanup.
func NewS3Server(t testing.TB) *S3Server {
	t.Helper()
	s := StartS3Server()
	t.Cleanup(s.Close)
	return s
}

// StartS3Server starts a standalone fake S3 SigV4 httptest.Server.
func StartS3Server() *S3Server {
	s := &S3Server{
		requireSigV4: true,
		maxKeysPage:  1000,
		buckets: map[string]map[string]S3Object{
			"keel-backups": {},
		},
	}
	s.srv = httptest.NewServer(s)
	return s
}

// URL returns the base HTTP URL of the fake S3 server.
func (s *S3Server) URL() string { return s.srv.URL }

// Handler returns the underlying http.Handler.
func (s *S3Server) Handler() http.Handler { return s }

// Close shuts down the fake S3 server.
func (s *S3Server) Close() {
	if s.srv != nil {
		s.srv.Close()
	}
}

// SetRequireSigV4 toggles baseline AWS4-HMAC-SHA256 header format & payload hash checks (default true).
func (s *S3Server) SetRequireSigV4(req bool) {
	s.mu.Lock()
	s.requireSigV4 = req
	s.mu.Unlock()
}

// SetStrictSigV4 enables full cryptographic AWS SigV4 HMAC-SHA256 verification.
func (s *S3Server) SetStrictSigV4(accessKey, secretKey, region string) {
	s.mu.Lock()
	s.requireSigV4 = true
	s.strictAK = accessKey
	s.strictSK = secretKey
	s.strictRegion = region
	s.mu.Unlock()
}

// SetMaxKeysPerPage configures pagination size for ListObjectsV2 (useful to test continuation-token loops).
func (s *S3Server) SetMaxKeysPerPage(n int) {
	if n <= 0 {
		n = 1000
	}
	s.mu.Lock()
	s.maxKeysPage = n
	s.mu.Unlock()
}

// SetStrictBuckets restricts access to buckets created via EnsureBucket or SeedObject.
func (s *S3Server) SetStrictBuckets(strict bool) {
	s.mu.Lock()
	s.strictBuckets = strict
	s.mu.Unlock()
}

// EnsureBucket registers an existing bucket in the fake S3 server.
func (s *S3Server) EnsureBucket(bucket string) {
	s.mu.Lock()
	if _, ok := s.buckets[bucket]; !ok {
		s.buckets[bucket] = make(map[string]S3Object)
	}
	s.mu.Unlock()
}

// SetFault installs an optional fault-injection callback.
func (s *S3Server) SetFault(fn S3FaultFunc) {
	s.mu.Lock()
	s.faultFn = fn
	s.mu.Unlock()
}

// SeedObject inserts an object directly into the in-memory bucket.
func (s *S3Server) SeedObject(bucket, key string, body []byte, mod time.Time) {
	if mod.IsZero() {
		mod = time.Now().UTC()
	}
	sum := sha256.Sum256(body)
	cp := append([]byte(nil), body...)
	s.mu.Lock()
	if _, ok := s.buckets[bucket]; !ok {
		s.buckets[bucket] = make(map[string]S3Object)
	}
	s.buckets[bucket][key] = S3Object{
		Key:          key,
		Body:         cp,
		ContentType:  "application/octet-stream",
		ETag:         hex.EncodeToString(sum[:16]),
		LastModified: mod.UTC(),
	}
	s.mu.Unlock()
}

// Objects returns a snapshot copy of all objects in bucket.
func (s *S3Server) Objects(bucket string) map[string]S3Object {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.buckets[bucket]
	out := make(map[string]S3Object, len(src))
	for k, v := range src {
		v.Body = append([]byte(nil), v.Body...)
		out[k] = v
	}
	return out
}

// Requests returns a snapshot of all recorded S3 requests.
func (s *S3Server) Requests() []S3Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]S3Request, len(s.requests))
	copy(out, s.requests)
	return out
}

func (s *S3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		writeS3XMLFault(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}

	authz := r.Header.Get("Authorization")
	amzDate := r.Header.Get("X-Amz-Date")
	contentSHA := r.Header.Get("X-Amz-Content-Sha256")

	s.mu.Lock()
	s.requests = append(s.requests, S3Request{
		Method:        r.Method,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		Authorization: authz,
		AmzDate:       amzDate,
		ContentSHA256: contentSHA,
		Headers:       r.Header.Clone(),
		Time:          time.Now().UTC(),
	})
	faultFn := s.faultFn
	reqSig := s.requireSigV4
	strictAK, strictSK, strictReg := s.strictAK, s.strictSK, s.strictRegion
	s.mu.Unlock()

	if faultFn != nil {
		if st, code, msg := faultFn(r); st > 0 {
			writeS3XMLFault(w, st, code, msg)
			return
		}
	}

	if reqSig {
		if err := validateSigV4Envelope(authz, amzDate, contentSHA, body); err != nil {
			writeS3XMLFault(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
			return
		}
		if strictAK != "" && strictSK != "" {
			if err := VerifySigV4(r, body, strictAK, strictSK, strictReg); err != nil {
				writeS3XMLFault(w, http.StatusForbidden, "SignatureDoesNotMatch", err.Error())
				return
			}
		}
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if trimmed == "" {
		writeS3XMLFault(w, http.StatusNotFound, "NoSuchBucket", "bucket path is empty")
		return
	}
	bucket, key, hasSlash := strings.Cut(trimmed, "/")
	if bucket == "" {
		writeS3XMLFault(w, http.StatusNotFound, "NoSuchBucket", "bucket name missing")
		return
	}

	s.mu.Lock()
	bMap, exists := s.buckets[bucket]
	if !exists {
		if s.strictBuckets {
			s.mu.Unlock()
			writeS3XMLFault(w, http.StatusNotFound, "NoSuchBucket", "bucket not found: "+bucket)
			return
		}
		bMap = make(map[string]S3Object)
		s.buckets[bucket] = bMap
	}
	s.mu.Unlock()

	// Bucket-level operations: HEAD /{bucket} or GET /{bucket}?list-type=2
	if !hasSlash || key == "" {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
			return
		case http.MethodGet:
			s.handleListV2(w, r, bucket)
			return
		default:
			writeS3XMLFault(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported bucket method")
			return
		}
	}

	// Object-level operations: PUT / GET / DELETE /{bucket}/{key}
	switch r.Method {
	case http.MethodPut:
		sum := sha256.Sum256(body)
		etag := hex.EncodeToString(sum[:16])
		ct := r.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/octet-stream"
		}
		s.mu.Lock()
		s.buckets[bucket][key] = S3Object{
			Key:          key,
			Body:         append([]byte(nil), body...),
			ContentType:  ct,
			ETag:         etag,
			LastModified: time.Now().UTC(),
		}
		s.mu.Unlock()
		w.Header().Set("ETag", `"`+etag+`"`)
		w.WriteHeader(http.StatusOK)
		return

	case http.MethodGet:
		s.mu.Lock()
		obj, ok := s.buckets[bucket][key]
		if ok {
			obj.Body = append([]byte(nil), obj.Body...)
		}
		s.mu.Unlock()
		if !ok {
			writeS3XMLFault(w, http.StatusNotFound, "NoSuchKey", "key not found: "+key)
			return
		}
		w.Header().Set("Content-Type", obj.ContentType)
		w.Header().Set("ETag", `"`+obj.ETag+`"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.Body)))
		w.Header().Set("Last-Modified", obj.LastModified.UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(obj.Body)
		return

	case http.MethodDelete:
		s.mu.Lock()
		delete(s.buckets[bucket], key)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return

	default:
		writeS3XMLFault(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "unsupported object method")
	}
}

func (s *S3Server) handleListV2(w http.ResponseWriter, r *http.Request, bucket string) {
	q := r.URL.Query()
	prefix := q.Get("prefix")
	contToken := q.Get("continuation-token")

	s.mu.Lock()
	maxKeys := s.maxKeysPage
	if mk, err := strconv.Atoi(q.Get("max-keys")); err == nil && mk > 0 && mk < maxKeys {
		maxKeys = mk
	}
	var matching []S3Object
	for _, obj := range s.buckets[bucket] {
		if prefix != "" && !strings.HasPrefix(obj.Key, prefix) {
			continue
		}
		matching = append(matching, S3Object{
			Key:          obj.Key,
			ETag:         obj.ETag,
			LastModified: obj.LastModified,
			Body:         make([]byte, len(obj.Body)),
		})
	}
	s.mu.Unlock()

	sort.Slice(matching, func(i, j int) bool { return matching[i].Key < matching[j].Key })

	start := 0
	if contToken != "" {
		if idx, err := strconv.Atoi(contToken); err == nil && idx >= 0 {
			start = idx
		}
	}
	if start > len(matching) {
		start = len(matching)
	}
	end := start + maxKeys
	truncated := false
	nextToken := ""
	if end < len(matching) {
		truncated = true
		nextToken = strconv.Itoa(end)
	} else {
		end = len(matching)
	}

	type xmlObj struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
	}
	resp := struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		Name                  string   `xml:"Name"`
		Prefix                string   `xml:"Prefix"`
		KeyCount              int      `xml:"KeyCount"`
		MaxKeys               int      `xml:"MaxKeys"`
		IsTruncated           bool     `xml:"IsTruncated"`
		NextContinuationToken string   `xml:"NextContinuationToken,omitempty"`
		Contents              []xmlObj `xml:"Contents"`
	}{
		Name:                  bucket,
		Prefix:                prefix,
		KeyCount:              end - start,
		MaxKeys:               maxKeys,
		IsTruncated:           truncated,
		NextContinuationToken: nextToken,
	}
	for _, o := range matching[start:end] {
		resp.Contents = append(resp.Contents, xmlObj{
			Key:          o.Key,
			LastModified: o.LastModified.UTC().Format(time.RFC3339),
			ETag:         `"` + o.ETag + `"`,
			Size:         int64(len(o.Body)),
		})
	}

	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(resp)
}

func writeS3XMLFault(w http.ResponseWriter, status int, code, msg string) {
	if code == "" {
		code = "InternalError"
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_ = xml.NewEncoder(w).Encode(struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}{Code: code, Message: msg})
}

func validateSigV4Envelope(authz, amzDate, contentSHA string, body []byte) error {
	if !strings.HasPrefix(authz, "AWS4-HMAC-SHA256 ") ||
		!strings.Contains(authz, "Credential=") ||
		!strings.Contains(authz, "SignedHeaders=") ||
		!strings.Contains(authz, "Signature=") {
		return errors.New("missing or malformed AWS4-HMAC-SHA256 Authorization header")
	}
	if _, err := time.Parse("20060102T150405Z", amzDate); err != nil {
		return fmt.Errorf("missing or invalid X-Amz-Date %q", amzDate)
	}
	if len(contentSHA) != 64 {
		return fmt.Errorf("missing or invalid X-Amz-Content-Sha256 %q", contentSHA)
	}
	if contentSHA != "UNSIGNED-PAYLOAD" {
		sum := sha256.Sum256(body)
		want := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(contentSHA)), []byte(want)) != 1 {
			return fmt.Errorf("X-Amz-Content-Sha256 mismatch: got %s want %s", contentSHA, want)
		}
	}
	return nil
}

// VerifySigV4 cryptographically validates an AWS SigV4 request signature against the given credentials.
func VerifySigV4(r *http.Request, body []byte, accessKey, secretKey, region string) error {
	authz := r.Header.Get("Authorization")
	amzDate := r.Header.Get("X-Amz-Date")
	contentSHA := r.Header.Get("X-Amz-Content-Sha256")
	if err := validateSigV4Envelope(authz, amzDate, contentSHA, body); err != nil {
		return err
	}

	fields := parseSigV4Fields(strings.TrimPrefix(authz, "AWS4-HMAC-SHA256 "))
	cred := fields["Credential"]
	signedHeaders := fields["SignedHeaders"]
	gotSig := fields["Signature"]
	dateStamp := amzDate[:8]
	if region == "" {
		region = "us-east-1"
	}
	scope := dateStamp + "/" + region + "/s3/aws4_request"
	if cred != accessKey+"/"+scope {
		return fmt.Errorf("credential scope mismatch: got %q want %q", cred, accessKey+"/"+scope)
	}

	hdrNames := strings.Split(signedHeaders, ";")
	var canonHeaders strings.Builder
	for _, h := range hdrNames {
		var val string
		if h == "host" {
			val = r.Host
		} else {
			vals := r.Header.Values(h)
			norm := make([]string, len(vals))
			for i, v := range vals {
				norm[i] = strings.Join(strings.Fields(strings.TrimSpace(v)), " ")
			}
			val = strings.Join(norm, ",")
		}
		canonHeaders.WriteString(h)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(val)
		canonHeaders.WriteByte('\n')
	}

	canonURI := r.URL.Path
	if canonURI == "" {
		canonURI = "/"
	}
	canonURI = s3URIEncode(canonURI, false)
	canonQuery := s3CanonicalQuery(r.URL.RawQuery)

	canonReq := strings.Join([]string{
		r.Method,
		canonURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		contentSHA,
	}, "\n")

	sum := sha256.Sum256([]byte(canonReq))
	sts := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(sum[:]),
	}, "\n")

	kDate := hmacSHA256Bytes([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256Bytes(kDate, []byte(region))
	kService := hmacSHA256Bytes(kRegion, []byte("s3"))
	kSign := hmacSHA256Bytes(kService, []byte("aws4_request"))
	wantSig := hex.EncodeToString(hmacSHA256Bytes(kSign, []byte(sts)))

	if subtle.ConstantTimeCompare([]byte(strings.ToLower(gotSig)), []byte(wantSig)) != 1 {
		return fmt.Errorf("SigV4 signature mismatch: got %s want %s", gotSig, wantSig)
	}
	return nil
}

func parseSigV4Fields(raw string) map[string]string {
	out := make(map[string]string, 3)
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func hmacSHA256Bytes(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func s3CanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil || len(vals) == 0 {
		return ""
	}
	type pair struct{ k, v string }
	var pairs []pair
	for k, vs := range vals {
		ek := s3URIEncode(k, true)
		if len(vs) == 0 {
			pairs = append(pairs, pair{ek, ""})
			continue
		}
		for _, v := range vs {
			pairs = append(pairs, pair{ek, s3URIEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var sb strings.Builder
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(p.k)
		sb.WriteByte('=')
		sb.WriteString(p.v)
	}
	return sb.String()
}

func s3URIEncode(s string, encodeSlash bool) string {
	const hexChars = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '-' || b == '_' || b == '.' || b == '~' || (b == '/' && !encodeSlash) {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hexChars[b>>4])
			sb.WriteByte(hexChars[b&0x0F])
		}
	}
	return sb.String()
}
