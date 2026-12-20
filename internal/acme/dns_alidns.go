package acme

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const alidnsAPIVersion = "2015-01-09"

var multiLabelPublicSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true, "ac.cn": true,
	"com.hk": true, "com.tw": true, "org.tw": true, "net.tw": true,
	"com.au": true, "net.au": true, "org.au": true,
	"co.jp": true, "ne.jp": true, "or.jp": true,
	"co.kr": true, "com.br": true, "com.sg": true,
}

// splitDNS01FQDN splits an ACME DNS-01 FQDN (such as "_acme-challenge.sub.example.com")
// into its registrable root domain ("example.com") and record host/RR ("_acme-challenge.sub").
func splitDNS01FQDN(fqdn string) (rootDomain, rr string, err error) {
	cleaned := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
	if cleaned == "" || strings.ContainsAny(cleaned, " \t\r\n/\\") {
		return "", "", fmt.Errorf("invalid DNS-01 FQDN %q", fqdn)
	}
	labels := strings.Split(cleaned, ".")
	if len(labels) < 3 {
		return "", "", fmt.Errorf("DNS-01 FQDN %q must include a record label and registrable domain", fqdn)
	}
	for _, lbl := range labels {
		if lbl == "" {
			return "", "", fmt.Errorf("invalid DNS-01 FQDN %q", fqdn)
		}
	}
	rootLen := 2
	if len(labels) >= 4 {
		lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
		if multiLabelPublicSuffixes[lastTwo] {
			rootLen = 3
		}
	}
	rootDomain = strings.Join(labels[len(labels)-rootLen:], ".")
	rr = strings.Join(labels[:len(labels)-rootLen], ".")
	if rootDomain == "" || rr == "" {
		return "", "", fmt.Errorf("invalid DNS-01 FQDN %q", fqdn)
	}
	return rootDomain, rr, nil
}

// parseKeyPairSecret parses either JSON ({idField, secretField}) or "id:secret" credentials
// without ever echoing sensitive values in returned error messages.
func parseKeyPairSecret(raw, idField, secretField, provider string, missingErr error) (id, secret string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", missingErr
	}
	if strings.HasPrefix(trimmed, "{") {
		var m map[string]string
		if jErr := json.Unmarshal([]byte(trimmed), &m); jErr != nil {
			return "", "", fmt.Errorf("%s credentials JSON is invalid", provider)
		}
		id = strings.TrimSpace(m[idField])
		secret = strings.TrimSpace(m[secretField])
	} else {
		left, right, ok := strings.Cut(trimmed, ":")
		if !ok {
			return "", "", fmt.Errorf("%s credentials must be formatted as JSON {%q,%q} or id:secret", provider, idField, secretField)
		}
		id = strings.TrimSpace(left)
		secret = strings.TrimSpace(right)
	}
	if id == "" || secret == "" {
		return "", "", fmt.Errorf("%s credentials are missing required fields", provider)
	}
	return id, secret, nil
}

func redactSecrets(msg string, secrets ...string) string {
	out := msg
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = strings.ReplaceAll(out, s, "[REDACTED]")
		out = strings.ReplaceAll(out, url.QueryEscape(s), "[REDACTED]")
		out = strings.ReplaceAll(out, aliyunPercentEncode(s), "[REDACTED]")
	}
	return out
}

// aliyunPercentEncode implements RFC 3986 percent-encoding required by Aliyun POP API v1.
func aliyunPercentEncode(s string) string {
	enc := url.QueryEscape(s)
	enc = strings.ReplaceAll(enc, "+", "%20")
	enc = strings.ReplaceAll(enc, "*", "%2A")
	enc = strings.ReplaceAll(enc, "%7E", "~")
	return enc
}

// signAliyunPOP computes the Base64 HMAC-SHA1 signature for an Aliyun POP API v1 request.
func signAliyunPOP(method string, params map[string]string, accessKeySecret string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		if k == "Signature" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qb strings.Builder
	for i, k := range keys {
		if i > 0 {
			qb.WriteByte('&')
		}
		qb.WriteString(aliyunPercentEncode(k))
		qb.WriteByte('=')
		qb.WriteString(aliyunPercentEncode(params[k]))
	}
	stringToSign := strings.ToUpper(method) + "&" + aliyunPercentEncode("/") + "&" + aliyunPercentEncode(qb.String())
	mac := hmac.New(sha1.New, []byte(accessKeySecret+"&"))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func aliyunNonce() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func (m *Manager) loadAliDNSCredentials(credKey string) (akID, akSecret string, err error) {
	if m.opts.GetSecret == nil {
		return "", "", ErrMissingAliDNSCredentials
	}
	if credKey == "" {
		credKey = DefaultAliDNSKeyName
	}
	raw, gErr := m.opts.GetSecret(credKey)
	if gErr != nil || strings.TrimSpace(raw) == "" {
		return "", "", ErrMissingAliDNSCredentials
	}
	return parseKeyPairSecret(raw, "access_key_id", "access_key_secret", "alidns", ErrMissingAliDNSCredentials)
}

func (m *Manager) alidnsDo(ctx context.Context, credKey, action string, extra map[string]string, out any) error {
	akID, akSecret, err := m.loadAliDNSCredentials(credKey)
	if err != nil {
		return err
	}
	params := map[string]string{
		"Action":           action,
		"Format":           "JSON",
		"Version":          alidnsAPIVersion,
		"AccessKeyId":      akID,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   aliyunNonce(),
	}
	for k, v := range extra {
		params[k] = v
	}
	sig := signAliyunPOP(http.MethodPost, params, akSecret)
	params["Signature"] = sig

	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var formBuf strings.Builder
	for i, k := range keys {
		if i > 0 {
			formBuf.WriteByte('&')
		}
		formBuf.WriteString(aliyunPercentEncode(k))
		formBuf.WriteByte('=')
		formBuf.WriteString(aliyunPercentEncode(params[k]))
	}

	endpoint := m.opts.AliDNSAPIBase + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(formBuf.String()))
	if err != nil {
		return errors.New(redactSecrets(err.Error(), akID, akSecret, sig))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := m.client.Do(req)
	if err != nil {
		return errors.New(redactSecrets(err.Error(), akID, akSecret, sig))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))

	var apiErr struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	_ = json.Unmarshal(body, &apiErr)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || apiErr.Code != "" {
		if apiErr.Code != "" {
			msg := redactSecrets(apiErr.Message, akID, akSecret, sig)
			return fmt.Errorf("alidns %s failed (HTTP %d, %s): %s", action, resp.StatusCode, apiErr.Code, truncate([]byte(msg), 200))
		}
		return fmt.Errorf("alidns %s HTTP %d failed", action, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("alidns %s invalid response JSON", action)
		}
	}
	return nil
}

func (m *Manager) alidnsCreateTXT(ctx context.Context, credKey, fqdn, value string) (zone, recordID string, err error) {
	rootDomain, rr, err := splitDNS01FQDN(fqdn)
	if err != nil {
		return "", "", err
	}
	var resp struct {
		RecordID string `json:"RecordId"`
	}
	err = m.alidnsDo(ctx, credKey, "AddDomainRecord", map[string]string{
		"DomainName": rootDomain,
		"RR":         rr,
		"Type":       "TXT",
		"Value":      value,
		"TTL":        "600",
	}, &resp)
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(resp.RecordID) == "" {
		return "", "", errors.New("alidns AddDomainRecord returned empty RecordId")
	}
	return rootDomain, strings.TrimSpace(resp.RecordID), nil
}

func (m *Manager) alidnsDeleteTXT(ctx context.Context, credKey, recordID string) error {
	if strings.TrimSpace(recordID) == "" {
		return errors.New("alidns record_id is required")
	}
	return m.alidnsDo(ctx, credKey, "DeleteDomainRecord", map[string]string{
		"RecordId": strings.TrimSpace(recordID),
	}, nil)
}
