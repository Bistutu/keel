package acme

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	dnspodService   = "dnspod"
	dnspodVersion   = "2021-03-23"
	dnspodAlgorithm = "TC3-HMAC-SHA256"
	dnspodCType     = "application/json; charset=utf-8"
)

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// signTC3 computes the Tencent Cloud API v3 (TC3-HMAC-SHA256) Authorization header
// and unix timestamp string for DNSPod requests.
func signTC3(host, action string, payload []byte, secretID, secretKey string, now time.Time) (authHeader, timestamp, signature string) {
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	date := now.UTC().Format("2006-01-02")
	lowerHost := strings.ToLower(strings.TrimSpace(host))
	lowerAction := strings.ToLower(strings.TrimSpace(action))

	signedHeaders := "content-type;host;x-tc-action"
	canonicalHeaders := fmt.Sprintf("content-type:%s\nhost:%s\nx-tc-action:%s\n", dnspodCType, lowerHost, lowerAction)
	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + sha256Hex(payload)

	credentialScope := date + "/" + dnspodService + "/tc3_request"
	stringToSign := dnspodAlgorithm + "\n" + ts + "\n" + credentialScope + "\n" + sha256Hex([]byte(canonicalRequest))

	secretDate := hmacSHA256([]byte("TC3"+secretKey), []byte(date))
	secretService := hmacSHA256(secretDate, []byte(dnspodService))
	secretSigning := hmacSHA256(secretService, []byte("tc3_request"))
	signature = hex.EncodeToString(hmacSHA256(secretSigning, []byte(stringToSign)))

	authHeader = fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s", dnspodAlgorithm, secretID, credentialScope, signedHeaders, signature)
	return authHeader, ts, signature
}

func (m *Manager) loadDNSPodCredentials(credKey string) (secretID, secretKey string, err error) {
	if m.opts.GetSecret == nil {
		return "", "", ErrMissingDNSPodCredentials
	}
	if credKey == "" {
		credKey = DefaultDNSPodKeyName
	}
	raw, gErr := m.opts.GetSecret(credKey)
	if gErr != nil || strings.TrimSpace(raw) == "" {
		return "", "", ErrMissingDNSPodCredentials
	}
	return parseKeyPairSecret(raw, "secret_id", "secret_key", "dnspod", ErrMissingDNSPodCredentials)
}

func (m *Manager) dnspodDo(ctx context.Context, credKey, action string, reqBody any, out any) error {
	secretID, secretKey, err := m.loadDNSPodCredentials(credKey)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return err
	}
	endpoint := m.opts.DNSPodAPIBase + "/"
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return errors.New("dnspod invalid API base URL")
	}

	authHeader, ts, sig := signTC3(u.Host, action, payload, secretID, secretKey, time.Now().UTC())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return errors.New(redactSecrets(err.Error(), secretID, secretKey, authHeader, sig))
	}
	req.Host = u.Host
	req.Header.Set("Content-Type", dnspodCType)
	req.Header.Set("X-TC-Action", action)
	req.Header.Set("X-TC-Version", dnspodVersion)
	req.Header.Set("X-TC-Timestamp", ts)
	req.Header.Set("Authorization", authHeader)

	resp, err := m.client.Do(req)
	if err != nil {
		return errors.New(redactSecrets(err.Error(), secretID, secretKey, authHeader, sig))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))

	var envelope struct {
		Response struct {
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	_ = json.Unmarshal(body, &envelope)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || (envelope.Response.Error != nil && envelope.Response.Error.Code != "") {
		if envelope.Response.Error != nil && envelope.Response.Error.Code != "" {
			msg := redactSecrets(envelope.Response.Error.Message, secretID, secretKey, authHeader, sig)
			return fmt.Errorf("dnspod %s failed (HTTP %d, %s): %s", action, resp.StatusCode, envelope.Response.Error.Code, truncate([]byte(msg), 200))
		}
		return fmt.Errorf("dnspod %s HTTP %d failed", action, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("dnspod %s invalid response JSON", action)
		}
	}
	return nil
}

func (m *Manager) dnspodCreateTXT(ctx context.Context, credKey, fqdn, value string) (zone, recordID string, err error) {
	rootDomain, rr, err := splitDNS01FQDN(fqdn)
	if err != nil {
		return "", "", err
	}
	var resp struct {
		Response struct {
			RecordId int64 `json:"RecordId"`
		} `json:"Response"`
	}
	err = m.dnspodDo(ctx, credKey, "CreateRecord", map[string]any{
		"Domain":     rootDomain,
		"SubDomain":  rr,
		"RecordType": "TXT",
		"RecordLine": "默认",
		"Value":      value,
		"TTL":        600,
	}, &resp)
	if err != nil {
		return "", "", err
	}
	if resp.Response.RecordId <= 0 {
		return "", "", errors.New("dnspod CreateRecord returned invalid RecordId")
	}
	return rootDomain, strconv.FormatInt(resp.Response.RecordId, 10), nil
}

func (m *Manager) dnspodDeleteTXT(ctx context.Context, credKey, rootDomain, recordID string) error {
	recID, err := strconv.ParseInt(strings.TrimSpace(recordID), 10, 64)
	if err != nil || recID <= 0 {
		return errors.New("dnspod invalid record_id")
	}
	if strings.TrimSpace(rootDomain) == "" {
		return errors.New("dnspod domain is required for record deletion")
	}
	return m.dnspodDo(ctx, credKey, "DeleteRecord", map[string]any{
		"Domain":   strings.TrimSpace(rootDomain),
		"RecordId": recID,
	}, nil)
}
