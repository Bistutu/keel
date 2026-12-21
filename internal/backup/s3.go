package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/store"
)

const (
	s3ConfigRelPath           = "backup/s3.json"
	s3DefaultRegion           = "us-east-1"
	s3EmptyPayloadHash        = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	s3MaxListPages            = 50
	s3MaxXMLBytes             = 4 << 20 // 4 MiB
	s3MaxErrBodyBytes         = 4096
	s3DefaultMaxDownloadBytes = 512 << 20 // 512 MiB
)

var (
	// ErrS3NotConfigured indicates S3 is disabled, incomplete, or missing its vault secret (HTTP 400).
	ErrS3NotConfigured = errors.New("S3 backup is not configured")
	// ErrInvalidS3Key indicates a rejected object key outside the configured prefix or with traversal segments (HTTP 400).
	ErrInvalidS3Key = errors.New("invalid S3 object key")

	s3BucketRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$`)
	s3SignatureRe   = regexp.MustCompile(`(Signature=)[0-9a-fA-F]+`)
	s3CredentialRe  = regexp.MustCompile(`(Credential=)[^,\s"]+`)
	s3AuthHeaderVal = regexp.MustCompile(`(?i)(AWS4-HMAC-SHA256\s+)[^\r\n"]+`)
)

// S3Config configures an S3-compatible off-site backup destination (AWS S3,
// Cloudflare R2, MinIO, Aliyun OSS S3-compat, Backblaze B2).
// The secret access key is never persisted here; SecretKeyName references the
// store secret vault.
type S3Config struct {
	Endpoint          string `json:"endpoint"`
	Region            string `json:"region"`
	Bucket            string `json:"bucket"`
	Prefix            string `json:"prefix,omitempty"`
	AccessKeyID       string `json:"access_key_id"`
	SecretKeyName     string `json:"secret_key_name"`
	UsePathStyle      bool   `json:"use_path_style"`
	Enabled           bool   `json:"enabled"`
	AutoUploadS3      bool   `json:"auto_upload_s3,omitempty"`
	RetentionCount    int    `json:"retention_count,omitempty"`
	AllowInsecureHTTP bool   `json:"allow_insecure_http,omitempty"`
}

// S3Object describes a remote backup archive stored in an S3-compatible bucket.
type S3Object struct {
	Key          string    `json:"key"`
	Size         int64     `json:"size"`
	ETag         string    `json:"etag,omitempty"`
	LastModified time.Time `json:"last_modified,omitempty"`
}

// ValidateS3Config normalizes and validates an S3Config without touching secrets.
func ValidateS3Config(cfg *S3Config) error {
	if cfg == nil {
		return errors.New("S3 config is required")
	}
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.Region = strings.TrimSpace(cfg.Region)
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	cfg.Prefix = strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	cfg.AccessKeyID = strings.TrimSpace(cfg.AccessKeyID)
	cfg.SecretKeyName = strings.TrimSpace(cfg.SecretKeyName)

	if cfg.Region == "" {
		cfg.Region = s3DefaultRegion
	}
	if cfg.Endpoint == "" {
		return errors.New("S3 endpoint is required")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Host == "" {
		return errors.New("invalid S3 endpoint URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("S3 endpoint must not contain userinfo, query, or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !cfg.AllowInsecureHTTP {
			return errors.New("S3 endpoint must use https:// (set allow_insecure_http for local testing)")
		}
	default:
		return errors.New("S3 endpoint scheme must be https or http")
	}
	cfg.Endpoint = strings.TrimRight(u.String(), "/")

	if !s3BucketRe.MatchString(cfg.Bucket) || strings.Contains(cfg.Bucket, "..") {
		return fmt.Errorf("invalid S3 bucket name %q", cfg.Bucket)
	}
	if strings.Contains(cfg.Prefix, "\\") || strings.Contains(cfg.Prefix, "..") {
		return fmt.Errorf("invalid S3 prefix %q", cfg.Prefix)
	}
	if cfg.AccessKeyID == "" || strings.ContainsAny(cfg.AccessKeyID, " \t\r\n") {
		return errors.New("S3 access_key_id is required and must not contain whitespace")
	}
	if cfg.SecretKeyName == "" || strings.ContainsAny(cfg.SecretKeyName, " \t\r\n/\\") || strings.Contains(cfg.SecretKeyName, "..") {
		return errors.New("S3 secret_key_name is required and must be a valid secret vault key")
	}
	if cfg.RetentionCount < 0 {
		return errors.New("S3 retention_count cannot be negative")
	}
	return nil
}

// LoadS3Config reads backup/s3.json from st, returning a disabled default when absent.
func LoadS3Config(st *store.Store) (S3Config, error) {
	def := S3Config{Region: s3DefaultRegion}
	if st == nil {
		return def, nil
	}
	raw, err := st.ReadPrivate(s3ConfigRelPath)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, store.ErrNotFound) {
			return def, nil
		}
		return def, err
	}
	var cfg S3Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return def, fmt.Errorf("parse %s: %w", s3ConfigRelPath, err)
	}
	if strings.TrimSpace(cfg.Region) == "" {
		cfg.Region = s3DefaultRegion
	}
	return cfg, nil
}

// SaveS3Config validates and persists S3 configuration in backup/s3.json without secrets.
func SaveS3Config(st *store.Store, cfg S3Config) (S3Config, error) {
	if st == nil {
		return S3Config{}, errors.New("store is required")
	}
	if err := ValidateS3Config(&cfg); err != nil {
		return S3Config{}, err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return S3Config{}, err
	}
	if err := st.WritePrivate(s3ConfigRelPath, string(b)+"\n"); err != nil {
		return S3Config{}, err
	}
	return cfg, nil
}

// S3Client performs pure-stdlib AWS SigV4 requests against S3-compatible APIs.
type S3Client struct {
	cfg      S3Config
	endpoint *url.URL
	secret   string
	client   *http.Client
	now      func() time.Time
}

// NewS3Client validates cfg and builds a SigV4 S3 client.
// When httpClient is nil, netguard.NewSafeClient is used (blocking private IPs unless
// AllowInsecureHTTP is explicitly enabled).
func NewS3Client(cfg S3Config, secret string, httpClient *http.Client) (*S3Client, error) {
	if err := ValidateS3Config(&cfg); err != nil {
		return nil, err
	}
	if strings.TrimSpace(secret) == "" {
		return nil, errors.New("S3 secret access key is missing")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil {
		return nil, errors.New("invalid S3 endpoint URL")
	}
	if httpClient == nil {
		httpClient = netguard.NewSafeClient(60*time.Second, cfg.AllowInsecureHTTP)
	}
	return &S3Client{
		cfg:      cfg,
		endpoint: u,
		secret:   secret,
		client:   httpClient,
		now:      func() time.Time { return time.Now().UTC() },
	}, nil
}

func (c *S3Client) buildURL(key string, query url.Values) string {
	host := c.endpoint.Host
	var p string
	cleanKey := strings.TrimLeft(key, "/")
	if c.cfg.UsePathStyle {
		p = joinURLPath(c.endpoint.Path, c.cfg.Bucket, cleanKey)
	} else {
		host = c.cfg.Bucket + "." + host
		p = joinURLPath(c.endpoint.Path, cleanKey)
	}
	u := url.URL{
		Scheme:   c.endpoint.Scheme,
		Host:     host,
		Path:     p,
		RawQuery: query.Encode(),
	}
	return u.String()
}

func (c *S3Client) fullKey(key string) string {
	k := strings.TrimLeft(strings.TrimSpace(key), "/")
	if c.cfg.Prefix == "" {
		return k
	}
	if k == "" {
		return c.cfg.Prefix
	}
	if strings.HasPrefix(k, c.cfg.Prefix+"/") {
		return k
	}
	return c.cfg.Prefix + "/" + k
}

func (c *S3Client) fullPrefix(prefix string) string {
	p := strings.Trim(strings.TrimSpace(prefix), "/")
	if p == "" {
		if c.cfg.Prefix == "" {
			return ""
		}
		return c.cfg.Prefix + "/"
	}
	return c.fullKey(p)
}

func joinURLPath(parts ...string) string {
	var segs []string
	for _, part := range parts {
		for _, s := range strings.Split(strings.Trim(part, "/"), "/") {
			if s != "" {
				segs = append(segs, s)
			}
		}
	}
	if len(segs) == 0 {
		return "/"
	}
	return "/" + strings.Join(segs, "/")
}

// TestConnection verifies bucket reachability and credentials using HeadBucket.
func (c *S3Client) TestConnection(ctx context.Context) error {
	return c.HeadBucket(ctx)
}

// HeadBucket sends a signed HEAD request to the configured bucket.
func (c *S3Client) HeadBucket(ctx context.Context) error {
	target := c.buildURL("", nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return c.redactErr(err)
	}
	if err := SignS3Request(req, c.cfg.AccessKeyID, c.secret, c.cfg.Region, s3EmptyPayloadHash, c.now()); err != nil {
		return c.redactErr(err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return c.redactErr(err)
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, s3MaxErrBodyBytes)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("S3 HeadBucket failed with HTTP %d", resp.StatusCode)
}

// PutFile streams a local file to S3 without buffering the whole archive in memory.
func (c *S3Client) PutFile(ctx context.Context, key, filePath, contentType string) (S3Object, error) {
	return c.PutFileWithSHA256(ctx, key, filePath, contentType, "")
}

// PutFileWithSHA256 streams a local file to S3, reusing precomputedSHA256 (64 lowercase hex chars)
// to avoid reading the entire file twice when the digest is already known.
func (c *S3Client) PutFileWithSHA256(ctx context.Context, key, filePath, contentType, precomputedSHA256 string) (S3Object, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return S3Object{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return S3Object{}, err
	}
	if fi.IsDir() {
		return S3Object{}, errors.New("cannot upload directory to S3")
	}
	return c.putObjectWithSHA256(ctx, key, f, fi.Size(), contentType, precomputedSHA256)
}

// PutObject uploads r (with known byte size) to key using streaming SHA-256 and AWS SigV4.
func (c *S3Client) PutObject(ctx context.Context, key string, r io.ReadSeeker, size int64, contentType string) (S3Object, error) {
	return c.putObjectWithSHA256(ctx, key, r, size, contentType, "")
}

func (c *S3Client) putObjectWithSHA256(ctx context.Context, key string, r io.ReadSeeker, size int64, contentType, precomputedSHA256 string) (S3Object, error) {
	objKey := c.fullKey(key)
	if objKey == "" || strings.Contains(objKey, "..") {
		return S3Object{}, fmt.Errorf("invalid S3 object key %q", key)
	}
	if r == nil {
		return S3Object{}, errors.New("S3 PutObject reader is required")
	}
	if size < 0 {
		return S3Object{}, errors.New("S3 PutObject size cannot be negative")
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return S3Object{}, fmt.Errorf("seek S3 payload: %w", err)
	}
	payloadHash := strings.ToLower(strings.TrimSpace(precomputedSHA256))
	if !isLowerHex64Str(payloadHash) {
		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil {
			return S3Object{}, fmt.Errorf("hash S3 payload: %w", err)
		}
		payloadHash = hex.EncodeToString(h.Sum(nil))
		if _, err := r.Seek(0, io.SeekStart); err != nil {
			return S3Object{}, fmt.Errorf("rewind S3 payload: %w", err)
		}
	}

	if strings.TrimSpace(contentType) == "" {
		contentType = "application/octet-stream"
	}
	target := c.buildURL(objKey, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, r)
	if err != nil {
		return S3Object{}, c.redactErr(err)
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", contentType)
	if err := SignS3Request(req, c.cfg.AccessKeyID, c.secret, c.cfg.Region, payloadHash, c.now()); err != nil {
		return S3Object{}, c.redactErr(err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return S3Object{}, c.redactErr(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, s3MaxErrBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return S3Object{}, c.httpError("PutObject", resp.StatusCode, body)
	}
	return S3Object{
		Key:          objKey,
		Size:         size,
		ETag:         strings.Trim(resp.Header.Get("ETag"), `"`),
		LastModified: c.now().UTC(),
	}, nil
}

type listBucketResultXML struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		ETag         string `xml:"ETag"`
		Size         int64  `xml:"Size"`
	} `xml:"Contents"`
}

type s3ErrorXML struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

// ListObjectsV2 enumerates objects matching prefix (relative to cfg.Prefix).
func (c *S3Client) ListObjectsV2(ctx context.Context, prefix string) ([]S3Object, error) {
	fullPref := c.fullPrefix(prefix)
	var out []S3Object
	token := ""
	for range s3MaxListPages {
		q := url.Values{}
		q.Set("list-type", "2")
		if fullPref != "" {
			q.Set("prefix", fullPref)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		target := c.buildURL("", q)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, c.redactErr(err)
		}
		if err := SignS3Request(req, c.cfg.AccessKeyID, c.secret, c.cfg.Region, s3EmptyPayloadHash, c.now()); err != nil {
			return nil, c.redactErr(err)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return nil, c.redactErr(err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, s3MaxXMLBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, c.redactErr(readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, c.httpError("ListObjectsV2", resp.StatusCode, body)
		}
		var parsed listBucketResultXML
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("parse S3 ListObjectsV2 XML: %w", err)
		}
		for _, item := range parsed.Contents {
			var mod time.Time
			if item.LastModified != "" {
				if t, pErr := time.Parse(time.RFC3339Nano, item.LastModified); pErr == nil {
					mod = t.UTC()
				}
			}
			out = append(out, S3Object{
				Key:          item.Key,
				Size:         item.Size,
				ETag:         strings.Trim(item.ETag, `"`),
				LastModified: mod,
			})
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		token = parsed.NextContinuationToken
	}
	return out, nil
}

// validateObjectKey rejects traversal/backslash/control characters and enforces
// that key resides under the normalized cfg.Prefix when a prefix is configured.
func (c *S3Client) validateObjectKey(key string) (string, error) {
	k := strings.TrimSpace(key)
	if k == "" || strings.HasPrefix(k, "/") || strings.HasSuffix(k, "/") {
		return "", fmt.Errorf("%w: %q", ErrInvalidS3Key, key)
	}
	if strings.ContainsAny(k, "\\\r\n\x00") || strings.Contains(k, "..") {
		return "", fmt.Errorf("%w: %q", ErrInvalidS3Key, key)
	}
	if c.cfg.Prefix != "" && !strings.HasPrefix(k, c.cfg.Prefix+"/") {
		return "", fmt.Errorf("%w: %q must start with prefix %q", ErrInvalidS3Key, key, c.cfg.Prefix+"/")
	}
	return k, nil
}

// GetObject streams key from the configured bucket into dst using AWS SigV4.
// If maxBytes <= 0, s3DefaultMaxDownloadBytes (512 MiB) is enforced.
func (c *S3Client) GetObject(ctx context.Context, key string, dst io.Writer, maxBytes int64) (int64, error) {
	objKey, err := c.validateObjectKey(key)
	if err != nil {
		return 0, err
	}
	if dst == nil {
		return 0, errors.New("S3 GetObject destination writer is required")
	}
	if maxBytes <= 0 {
		maxBytes = s3DefaultMaxDownloadBytes
	}
	target := c.buildURL(objKey, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, c.redactErr(err)
	}
	if err := SignS3Request(req, c.cfg.AccessKeyID, c.secret, c.cfg.Region, s3EmptyPayloadHash, c.now()); err != nil {
		return 0, c.redactErr(err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, c.redactErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, s3MaxErrBodyBytes))
		return 0, c.httpError("GetObject", resp.StatusCode, body)
	}
	written, copyErr := io.Copy(dst, io.LimitReader(resp.Body, maxBytes+1))
	if copyErr != nil {
		return written, c.redactErr(copyErr)
	}
	if written > maxBytes {
		return written, fmt.Errorf("S3 GetObject exceeded maximum download limit (%d bytes)", maxBytes)
	}
	return written, nil
}

// DeleteObject removes key from the configured bucket.
func (c *S3Client) DeleteObject(ctx context.Context, key string) error {
	objKey, err := c.validateObjectKey(key)
	if err != nil {
		return err
	}
	target := c.buildURL(objKey, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil)
	if err != nil {
		return c.redactErr(err)
	}
	if err := SignS3Request(req, c.cfg.AccessKeyID, c.secret, c.cfg.Region, s3EmptyPayloadHash, c.now()); err != nil {
		return c.redactErr(err)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return c.redactErr(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, s3MaxErrBodyBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return c.httpError("DeleteObject", resp.StatusCode, body)
}

// PruneRemoteArchives keeps the newest keep non-directory objects under cfg.Prefix
// and deletes older ones, returning deleted keys.
func (c *S3Client) PruneRemoteArchives(ctx context.Context, keep int) ([]string, error) {
	if keep <= 0 {
		return nil, nil
	}
	objs, err := c.ListObjectsV2(ctx, "")
	if err != nil {
		return nil, err
	}
	files := make([]S3Object, 0, len(objs))
	for _, o := range objs {
		if strings.HasSuffix(o.Key, "/") {
			continue
		}
		files = append(files, o)
	}
	sort.Slice(files, func(i, j int) bool {
		if !files[i].LastModified.Equal(files[j].LastModified) {
			return files[i].LastModified.After(files[j].LastModified)
		}
		return files[i].Key > files[j].Key
	})
	if len(files) <= keep {
		return nil, nil
	}
	var deleted []string
	for _, o := range files[keep:] {
		if err := c.DeleteObject(ctx, o.Key); err != nil {
			return deleted, err
		}
		deleted = append(deleted, o.Key)
	}
	return deleted, nil
}

func (c *S3Client) httpError(op string, status int, body []byte) error {
	trimmed := bytes.TrimSpace(body)
	var xe s3ErrorXML
	if len(trimmed) > 0 && xml.Unmarshal(trimmed, &xe) == nil && (xe.Code != "" || xe.Message != "") {
		msg := redactS3Text(strings.TrimSpace(xe.Code+": "+xe.Message), c.cfg.AccessKeyID, c.secret)
		return fmt.Errorf("S3 %s failed (HTTP %d): %s", op, status, msg)
	}
	return fmt.Errorf("S3 %s failed with HTTP %d", op, status)
}

func (c *S3Client) redactErr(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(redactS3Text(err.Error(), c.cfg.AccessKeyID, c.secret))
}

func redactS3Text(s, accessKeyID, secret string) string {
	s = s3SignatureRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = s3CredentialRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = s3AuthHeaderVal.ReplaceAllString(s, "${1}[REDACTED]")
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	if accessKeyID != "" {
		s = strings.ReplaceAll(s, accessKeyID, "[REDACTED]")
	}
	return s
}

// SignS3Request signs req using pure-stdlib AWS Signature Version 4 for service "s3".
// If payloadSHA256 is empty, the SHA-256 of an empty payload is used.
func SignS3Request(req *http.Request, accessKeyID, secretAccessKey, region, payloadSHA256 string, now time.Time) error {
	if req == nil || req.URL == nil {
		return errors.New("request and URL are required")
	}
	if accessKeyID == "" || secretAccessKey == "" {
		return errors.New("AWS access key ID and secret access key are required")
	}
	if region == "" {
		region = s3DefaultRegion
	}
	if payloadSHA256 == "" {
		payloadSHA256 = s3EmptyPayloadHash
	}

	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")

	host := req.Host
	if host == "" {
		host = req.URL.Host
		req.Host = host
	}
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadSHA256)

	canonURI := req.URL.Path
	if canonURI == "" {
		canonURI = "/"
	}
	canonURI = awsURIEncode(canonURI, false)
	canonQuery := canonicalQueryString(req.URL.RawQuery)

	hdrMap := map[string]string{
		"host":                 strings.TrimSpace(host),
		"x-amz-content-sha256": payloadSHA256,
		"x-amz-date":           amzDate,
	}
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk == "content-type" || strings.HasPrefix(lk, "x-amz-") {
			if len(vals) == 0 {
				continue
			}
			clean := make([]string, 0, len(vals))
			for _, v := range vals {
				clean = append(clean, collapseSpaces(v))
			}
			hdrMap[lk] = strings.Join(clean, ",")
		}
	}
	hdrNames := make([]string, 0, len(hdrMap))
	for k := range hdrMap {
		hdrNames = append(hdrNames, k)
	}
	sort.Strings(hdrNames)

	var canonHeaders strings.Builder
	for _, k := range hdrNames {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(hdrMap[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(hdrNames, ";")

	canonReq := strings.Join([]string{
		req.Method,
		canonURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadSHA256,
	}, "\n")

	scope := dateStamp + "/" + region + "/s3/aws4_request"
	canonHash := sha256Hex([]byte(canonReq))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		canonHash,
	}, "\n")

	sigKey := deriveSigV4SigningKey(secretAccessKey, dateStamp, region, "s3")
	signature := hex.EncodeToString(hmacSHA256(sigKey, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKeyID, scope, signedHeaders, signature,
	))
	return nil
}

type sigV4CacheKey struct {
	dateStamp  string
	region     string
	service    string
	secretHash [32]byte // never stores raw secret key in cache
}

const maxSigV4CacheEntries = 64

var (
	sigV4KeyMu    sync.RWMutex
	sigV4KeyCache = make(map[sigV4CacheKey][32]byte)
)

func deriveSigV4SigningKey(secret, dateStamp, region, service string) []byte {
	key := sigV4CacheKey{
		dateStamp:  dateStamp,
		region:     region,
		service:    service,
		secretHash: sha256.Sum256([]byte(secret)),
	}
	sigV4KeyMu.RLock()
	cached, ok := sigV4KeyCache[key]
	sigV4KeyMu.RUnlock()
	if ok {
		out := make([]byte, 32)
		copy(out, cached[:])
		return out
	}

	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	derived := hmacSHA256(kService, []byte("aws4_request"))
	if len(derived) == 32 {
		var val [32]byte
		copy(val[:], derived)
		sigV4KeyMu.Lock()
		if len(sigV4KeyCache) >= maxSigV4CacheEntries {
			clear(sigV4KeyCache)
		}
		sigV4KeyCache[key] = val
		sigV4KeyMu.Unlock()
	}
	return derived
}

func isLowerHex64Str(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func canonicalQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil || len(vals) == 0 {
		return ""
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	type pair struct {
		ek, ev string
	}
	var pairs []pair
	for _, k := range keys {
		ek := awsURIEncode(k, true)
		vs := vals[k]
		if len(vs) == 0 {
			pairs = append(pairs, pair{ek: ek, ev: ""})
			continue
		}
		for _, v := range vs {
			pairs = append(pairs, pair{ek: ek, ev: awsURIEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].ek != pairs[j].ek {
			return pairs[i].ek < pairs[j].ek
		}
		return pairs[i].ev < pairs[j].ev
	})
	var sb strings.Builder
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(p.ek)
		sb.WriteByte('=')
		sb.WriteString(p.ev)
	}
	return sb.String()
}

// awsURIEncode percent-encodes per RFC 3986 / AWS SigV4 (space as %20, uppercase hex).
func awsURIEncode(s string, encodeSlash bool) string {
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

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}
