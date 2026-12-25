package acme

import (
	"bufio"
	"bytes"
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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DirectoryLetsEncryptProd    = "https://acme-v02.api.letsencrypt.org/directory"
	DirectoryLetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"

	ChallengeHTTP01 = "http-01"
	ChallengeDNS01  = "dns-01"

	DNSProviderManual     = "manual"
	DNSProviderCloudflare = "cloudflare"
	DNSProviderAliDNS     = "alidns"
	DNSProviderDNSPod     = "dnspod"

	DefaultCloudflareAPIBase = "https://api.cloudflare.com/client/v4"
	DefaultCloudflareKeyName = "acme_cloudflare_token"

	DefaultAliDNSAPIBase = "https://alidns.aliyuncs.com"
	DefaultAliDNSKeyName = "acme_alidns_credentials"

	DefaultDNSPodAPIBase = "https://dnspod.tencentcloudapi.com"
	DefaultDNSPodKeyName = "acme_dnspod_credentials"

	maxHTTPBodyBytes     = 2 * 1024 * 1024
	maxRenewalLogBytes   = 2 * 1024 * 1024
	maxRenewalLogEntries = 2000
)

var (
	ErrNotFound                 = errors.New("acme order not found")
	ErrInvalidDomain            = errors.New("invalid acme domain")
	ErrSecretVaultRequired      = errors.New("secret vault callbacks are required to store ACME keys")
	ErrMissingCloudflareToken   = errors.New("cloudflare API token not found in secret vault")
	ErrMissingAliDNSCredentials = errors.New("alidns credentials not found in secret vault")
	ErrMissingDNSPodCredentials = errors.New("dnspod credentials not found in secret vault")
)

// DNSProviderInfo describes a supported DNS-01 challenge provider.
type DNSProviderInfo struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	VaultKey      string `json:"vault_key,omitempty"`
	SecretFormat  string `json:"secret_format,omitempty"`
	AutoRenewSafe bool   `json:"auto_renew_safe"`
}

// SupportedDNSProviders returns metadata for all supported DNS-01 providers.
func SupportedDNSProviders() []DNSProviderInfo {
	return []DNSProviderInfo{
		{
			ID:            DNSProviderManual,
			Name:          "Manual TXT",
			AutoRenewSafe: false,
		},
		{
			ID:            DNSProviderCloudflare,
			Name:          "Cloudflare DNS",
			VaultKey:      DefaultCloudflareKeyName,
			SecretFormat:  "bearer_token",
			AutoRenewSafe: true,
		},
		{
			ID:            DNSProviderAliDNS,
			Name:          "Aliyun DNS (alidns)",
			VaultKey:      DefaultAliDNSKeyName,
			SecretFormat:  "access_key_id:access_key_secret or JSON {access_key_id,access_key_secret}",
			AutoRenewSafe: true,
		},
		{
			ID:            DNSProviderDNSPod,
			Name:          "Tencent Cloud DNSPod",
			VaultKey:      DefaultDNSPodKeyName,
			SecretFormat:  "secret_id:secret_key or JSON {secret_id,secret_key}",
			AutoRenewSafe: true,
		},
	}
}

type SecretGetter func(key string) (string, error)
type SecretSetter func(key, value string) error
type SecretDeleter func(key string) error

// CertSaver is invoked when an order finishes and downloads a fullchain PEM certificate.
// Private keys are always passed via this callback (and vaulted via SecretSetter) and never
// persisted into orders.json.
type CertSaver func(order Order, certPEM, keyPEM string) error

type Options struct {
	DataDir            string
	HTTPClient         *http.Client
	GetSecret          SecretGetter
	SetSecret          SecretSetter
	DeleteSecret       SecretDeleter
	SaveCert           CertSaver
	CloudflareAPIBase  string
	AliDNSAPIBase      string
	DNSPodAPIBase      string
	PollInterval       time.Duration
	PollAttempts       int
	AllowInsecureHTTP  bool // test-only override for custom directory/API URLs
	DefaultStagingMode bool
}

type Challenge struct {
	Domain      string `json:"domain"`
	Type        string `json:"type"` // "http-01" | "dns-01"
	URL         string `json:"url"`
	Token       string `json:"token"`
	Status      string `json:"status"`
	KeyAuth     string `json:"key_auth,omitempty"`
	HTTPPath    string `json:"http_path,omitempty"`
	DNSName     string `json:"dns_name,omitempty"`
	DNSValue    string `json:"dns_value,omitempty"`
	AuthzURL    string `json:"authz_url,omitempty"`
	Wildcard    bool   `json:"wildcard,omitempty"`
	CFRecordID  string `json:"cf_record_id,omitempty"`
	CFZoneID    string `json:"cf_zone_id,omitempty"`
	DNSProvider string `json:"dns_provider,omitempty"`
	DNSZone     string `json:"dns_zone,omitempty"`
	DNSRecordID string `json:"dns_record_id,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	AutoManaged bool   `json:"auto_managed,omitempty"`
}

type Order struct {
	ID                 string      `json:"id"`
	Domains            []string    `json:"domains"`
	Email              string      `json:"email,omitempty"`
	DirectoryURL       string      `json:"directory_url"`
	Staging            bool        `json:"staging"`
	ChallengeType      string      `json:"challenge_type"`         // "http-01" | "dns-01"
	DNSProvider        string      `json:"dns_provider,omitempty"` // "manual" | "cloudflare" | "alidns" | "dnspod"
	CloudflareTokenKey string      `json:"cloudflare_token_key,omitempty"`
	DNSCredentialKey   string      `json:"dns_credential_key,omitempty"`
	OrderURL           string      `json:"order_url,omitempty"`
	FinalizeURL        string      `json:"finalize_url,omitempty"`
	CertificateURL     string      `json:"certificate_url,omitempty"`
	Status             string      `json:"status"` // "pending" | "ready" | "processing" | "valid" | "invalid"
	Challenges         []Challenge `json:"challenges,omitempty"`
	CertID             string      `json:"cert_id,omitempty"`
	NotAfter           *time.Time  `json:"not_after,omitempty"`
	LastError          string      `json:"last_error,omitempty"`
	KeyVaulted         bool        `json:"key_vaulted"`
	CreatedAt          time.Time   `json:"created_at"`
	UpdatedAt          time.Time   `json:"updated_at"`
}

type CreateOrderRequest struct {
	Domains            []string `json:"domains"`
	Email              string   `json:"email,omitempty"`
	Staging            bool     `json:"staging"`
	DirectoryURL       string   `json:"directory_url,omitempty"`
	ChallengeType      string   `json:"challenge_type"`         // default "http-01"
	DNSProvider        string   `json:"dns_provider,omitempty"` // default "manual" for dns-01
	CloudflareTokenKey string   `json:"cloudflare_token_key,omitempty"`
	DNSCredentialKey   string   `json:"dns_credential_key,omitempty"`
}

type RenewResult struct {
	OrderID   string     `json:"order_id"`
	Domains   []string   `json:"domains"`
	Renewed   bool       `json:"renewed"`
	Status    string     `json:"status"`
	NotAfter  *time.Time `json:"not_after,omitempty"`
	Error     string     `json:"error,omitempty"`
	CheckedAt time.Time  `json:"checked_at"`
}

type RenewalLog struct {
	Timestamp time.Time `json:"timestamp"`
	OrderID   string    `json:"order_id"`
	Action    string    `json:"action"` // "create" | "verify" | "renew" | "delete" | "error"
	Domains   []string  `json:"domains,omitempty"`
	Status    string    `json:"status"`
	Message   string    `json:"message"`
}

type directory struct {
	NewNonce   string `json:"newNonce"`
	NewAccount string `json:"newAccount"`
	NewOrder   string `json:"newOrder"`
	RevokeCert string `json:"revokeCert,omitempty"`
}

type Manager struct {
	mu            sync.Mutex
	acctMu        sync.Mutex
	http01Mu      sync.RWMutex
	opts          Options
	client        *http.Client
	acmeDir       string
	ordersPath    string
	logsPath      string
	orders        []Order
	http01Tokens  map[string]string // token -> keyAuthorization (guarded by http01Mu)
	dirCache      map[string]directory
	nonces        []string
	accountKids   map[string]string // directoryURL -> account URL (kid)
	logEntries    int               // cached renewal log line count (-1 = uncounted)
	maxLogBytes   int64
	maxLogEntries int
}

func New(opts Options) (*Manager, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("acme DataDir is required")
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if opts.CloudflareAPIBase == "" {
		opts.CloudflareAPIBase = DefaultCloudflareAPIBase
	}
	opts.CloudflareAPIBase = strings.TrimRight(opts.CloudflareAPIBase, "/")
	if opts.AliDNSAPIBase == "" {
		opts.AliDNSAPIBase = DefaultAliDNSAPIBase
	}
	opts.AliDNSAPIBase = strings.TrimRight(opts.AliDNSAPIBase, "/")
	if opts.DNSPodAPIBase == "" {
		opts.DNSPodAPIBase = DefaultDNSPodAPIBase
	}
	opts.DNSPodAPIBase = strings.TrimRight(opts.DNSPodAPIBase, "/")
	if opts.PollInterval <= 0 {
		opts.PollInterval = 2 * time.Second
	}
	if opts.PollAttempts <= 0 {
		opts.PollAttempts = 15
	}
	acmeDir := filepath.Join(opts.DataDir, "acme")
	if err := os.MkdirAll(acmeDir, 0o700); err != nil {
		return nil, fmt.Errorf("create acme dir: %w", err)
	}
	m := &Manager{
		opts:          opts,
		client:        client,
		acmeDir:       acmeDir,
		ordersPath:    filepath.Join(acmeDir, "orders.json"),
		logsPath:      filepath.Join(acmeDir, "renewals.jsonl"),
		http01Tokens:  make(map[string]string),
		dirCache:      make(map[string]directory),
		accountKids:   make(map[string]string),
		logEntries:    -1,
		maxLogBytes:   maxRenewalLogBytes,
		maxLogEntries: maxRenewalLogEntries,
	}
	m.loadOrdersLocked()
	return m, nil
}

// CertbotAvailable reports whether the optional certbot CLI is present in PATH.
func CertbotAvailable() bool {
	_, err := exec.LookPath("certbot")
	return err == nil
}

// JWKThumbprint computes the RFC 7638 SHA-256 thumbprint of an ECDSA P-256 public key.
func JWKThumbprint(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return "", errors.New("only ECDSA P-256 public keys are supported")
	}
	var xb, yb [32]byte
	pub.X.FillBytes(xb[:])
	pub.Y.FillBytes(yb[:])
	x := base64.RawURLEncoding.EncodeToString(xb[:])
	y := base64.RawURLEncoding.EncodeToString(yb[:])
	// Exact lexicographical key order required by RFC 7638 §3.2.
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, x, y)
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// ComputeKeyAuth returns RFC 8555 key authorization ("token.jwkThumbprint").
func ComputeKeyAuth(token string, pub *ecdsa.PublicKey) (string, error) {
	jkt, err := JWKThumbprint(pub)
	if err != nil {
		return "", err
	}
	return token + "." + jkt, nil
}

// ComputeDNS01Value returns base64url(SHA-256(keyAuth)) for _acme-challenge TXT records.
func ComputeDNS01Value(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// GetHTTP01Response returns the exact RFC 8555 HTTP-01 challenge body for token.
// Uses a dedicated RWMutex so HTTP-01 challenge validation NEVER blocks on m.mu.
func (m *Manager) GetHTTP01Response(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	m.http01Mu.RLock()
	val, ok := m.http01Tokens[token]
	m.http01Mu.RUnlock()
	return val, ok
}

func (m *Manager) setHTTP01Token(token, keyAuth string) {
	if token == "" || keyAuth == "" {
		return
	}
	m.http01Mu.Lock()
	m.http01Tokens[token] = keyAuth
	m.http01Mu.Unlock()
}

func (m *Manager) deleteHTTP01Token(token string) {
	if token == "" {
		return
	}
	m.http01Mu.Lock()
	delete(m.http01Tokens, token)
	m.http01Mu.Unlock()
}

func cloneOrder(o Order) Order {
	cp := o
	if len(o.Domains) > 0 {
		cp.Domains = append([]string(nil), o.Domains...)
	}
	if len(o.Challenges) > 0 {
		cp.Challenges = append([]Challenge(nil), o.Challenges...)
	}
	if o.NotAfter != nil {
		t := *o.NotAfter
		cp.NotAfter = &t
	}
	return cp
}

func (m *Manager) updateOrderByIDLocked(order Order) bool {
	for i := range m.orders {
		if m.orders[i].ID == order.ID {
			m.orders[i] = cloneOrder(order)
			return true
		}
	}
	return false
}

func (m *Manager) ListOrders() []Order {
	m.mu.Lock()
	out := make([]Order, len(m.orders))
	for i, o := range m.orders {
		out[i] = cloneOrder(o)
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

func (m *Manager) GetOrder(id string) (Order, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range m.orders {
		if o.ID == id {
			return cloneOrder(o), nil
		}
	}
	return Order{}, ErrNotFound
}

func (m *Manager) DeleteOrder(id string) error {
	m.mu.Lock()
	idx := -1
	var removed Order
	for i, o := range m.orders {
		if o.ID == id {
			idx = i
			removed = cloneOrder(o)
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		return ErrNotFound
	}
	m.orders = append(m.orders[:idx], m.orders[idx+1:]...)
	if err := m.saveOrdersLocked(); err != nil {
		m.mu.Unlock()
		return err
	}
	m.appendLogLocked(RenewalLog{
		Timestamp: time.Now().UTC(),
		OrderID:   removed.ID,
		Action:    "delete",
		Domains:   removed.Domains,
		Status:    "ok",
		Message:   "deleted ACME order",
	})
	m.mu.Unlock()

	for _, ch := range removed.Challenges {
		if ch.Token != "" {
			m.deleteHTTP01Token(ch.Token)
		}
	}
	if m.opts.DeleteSecret != nil && removed.KeyVaulted {
		_ = m.opts.DeleteSecret(orderCertKeyVaultName(removed.ID))
	}
	return nil
}

func (m *Manager) ListRenewalLogs(limit int) []RenewalLog {
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	f, err := os.Open(m.logsPath)
	if err != nil {
		return []RenewalLog{}
	}
	defer f.Close()
	var all []RenewalLog
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 512*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry RenewalLog
		if json.Unmarshal(line, &entry) == nil {
			all = append(all, entry)
		}
	}
	// Newest first.
	out := make([]RenewalLog, 0, min(len(all), limit))
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, all[i])
	}
	return out
}

func (m *Manager) CreateOrder(ctx context.Context, req CreateOrderRequest) (Order, error) {
	if m.opts.GetSecret == nil || m.opts.SetSecret == nil {
		return Order{}, ErrSecretVaultRequired
	}
	chType := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if chType == "" {
		chType = ChallengeHTTP01
	}
	if chType != ChallengeHTTP01 && chType != ChallengeDNS01 {
		return Order{}, fmt.Errorf("unsupported challenge_type %q (expected http-01 or dns-01)", req.ChallengeType)
	}
	domains, err := normalizeAndValidateDomains(req.Domains, chType)
	if err != nil {
		return Order{}, err
	}
	dnsProv := strings.ToLower(strings.TrimSpace(req.DNSProvider))
	if chType == ChallengeDNS01 && dnsProv == "" {
		dnsProv = DNSProviderManual
	}
	if chType == ChallengeDNS01 && dnsProv != DNSProviderManual && dnsProv != DNSProviderCloudflare && dnsProv != DNSProviderAliDNS && dnsProv != DNSProviderDNSPod {
		return Order{}, fmt.Errorf("unsupported dns_provider %q (expected manual, cloudflare, alidns, or dnspod)", req.DNSProvider)
	}
	dirURL := strings.TrimSpace(req.DirectoryURL)
	staging := req.Staging || (dirURL == "" && m.opts.DefaultStagingMode)
	if dirURL == "" {
		if staging {
			dirURL = DirectoryLetsEncryptStaging
		} else {
			dirURL = DirectoryLetsEncryptProd
		}
	}
	if err := m.validateEndpointURL(dirURL); err != nil {
		return Order{}, fmt.Errorf("invalid directory_url: %w", err)
	}
	cfKey := strings.TrimSpace(req.CloudflareTokenKey)
	dnsCredKey := strings.TrimSpace(req.DNSCredentialKey)
	if chType == ChallengeDNS01 {
		switch dnsProv {
		case DNSProviderCloudflare:
			if cfKey == "" {
				cfKey = DefaultCloudflareKeyName
			}
		case DNSProviderAliDNS:
			if dnsCredKey == "" {
				dnsCredKey = DefaultAliDNSKeyName
			}
		case DNSProviderDNSPod:
			if dnsCredKey == "" {
				dnsCredKey = DefaultDNSPodKeyName
			}
		}
	}

	dir, err := m.fetchDirectory(ctx, dirURL)
	if err != nil {
		return Order{}, err
	}
	acctKey, err := m.loadOrCreateAccountKey(dirURL)
	if err != nil {
		return Order{}, err
	}
	kid, err := m.ensureAccount(ctx, dirURL, dir, acctKey, strings.TrimSpace(req.Email))
	if err != nil {
		return Order{}, err
	}

	identifiers := make([]map[string]string, 0, len(domains))
	for _, d := range domains {
		identifiers = append(identifiers, map[string]string{"type": "dns", "value": d})
	}
	respBody, hdr, status, err := m.signedPost(ctx, dir, dir.NewOrder, acctKey, kid, map[string]any{"identifiers": identifiers})
	if err != nil {
		return Order{}, fmt.Errorf("acme newOrder: %w", err)
	}
	if status < 200 || status >= 300 {
		return Order{}, fmt.Errorf("acme newOrder HTTP %d: %s", status, truncate(respBody, 400))
	}
	var orderResp struct {
		Status         string   `json:"status"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
	}
	if err := json.Unmarshal(respBody, &orderResp); err != nil {
		return Order{}, fmt.Errorf("decode newOrder response: %w", err)
	}

	var addedTokens []string
	committed := false
	defer func() {
		if !committed {
			for _, tok := range addedTokens {
				m.deleteHTTP01Token(tok)
			}
		}
	}()

	challenges := make([]Challenge, 0, len(orderResp.Authorizations))
	for _, authzURL := range orderResp.Authorizations {
		aBody, _, aStatus, err := m.signedPost(ctx, dir, authzURL, acctKey, kid, nil)
		if err != nil {
			return Order{}, fmt.Errorf("fetch authorization %s: %w", authzURL, err)
		}
		if aStatus < 200 || aStatus >= 300 {
			return Order{}, fmt.Errorf("authorization HTTP %d: %s", aStatus, truncate(aBody, 400))
		}
		var authz struct {
			Identifier struct {
				Value string `json:"value"`
			} `json:"identifier"`
			Status     string `json:"status"`
			Wildcard   bool   `json:"wildcard"`
			Challenges []struct {
				Type   string `json:"type"`
				URL    string `json:"url"`
				Token  string `json:"token"`
				Status string `json:"status"`
			} `json:"challenges"`
		}
		if err := json.Unmarshal(aBody, &authz); err != nil {
			return Order{}, fmt.Errorf("decode authorization: %w", err)
		}
		picked := false
		for _, ch := range authz.Challenges {
			if ch.Type != chType {
				continue
			}
			keyAuth, kErr := ComputeKeyAuth(ch.Token, &acctKey.PublicKey)
			if kErr != nil {
				return Order{}, kErr
			}
			c := Challenge{
				Domain:   authz.Identifier.Value,
				Type:     ch.Type,
				URL:      ch.URL,
				Token:    ch.Token,
				Status:   ch.Status,
				KeyAuth:  keyAuth,
				AuthzURL: authzURL,
				Wildcard: authz.Wildcard,
			}
			if chType == ChallengeHTTP01 {
				c.HTTPPath = "/.well-known/acme-challenge/" + ch.Token
				m.setHTTP01Token(ch.Token, keyAuth)
				addedTokens = append(addedTokens, ch.Token)
			} else {
				bare := strings.TrimPrefix(authz.Identifier.Value, "*.")
				c.DNSName = "_acme-challenge." + bare
				c.DNSValue = ComputeDNS01Value(keyAuth)
				switch dnsProv {
				case DNSProviderCloudflare:
					zoneID, recID, cfErr := m.cfCreateTXT(ctx, cfKey, c.DNSName, c.DNSValue)
					if cfErr != nil {
						c.LastError = cfErr.Error()
						return Order{}, fmt.Errorf("cloudflare dns-01 setup for %s: %w", c.DNSName, cfErr)
					}
					c.CFZoneID = zoneID
					c.CFRecordID = recID
					c.DNSProvider = DNSProviderCloudflare
					c.AutoManaged = true
				case DNSProviderAliDNS:
					zone, recID, aliErr := m.alidnsCreateTXT(ctx, dnsCredKey, c.DNSName, c.DNSValue)
					if aliErr != nil {
						c.LastError = aliErr.Error()
						return Order{}, fmt.Errorf("alidns dns-01 setup for %s: %w", c.DNSName, aliErr)
					}
					c.DNSProvider = DNSProviderAliDNS
					c.DNSZone = zone
					c.DNSRecordID = recID
					c.AutoManaged = true
				case DNSProviderDNSPod:
					zone, recID, podErr := m.dnspodCreateTXT(ctx, dnsCredKey, c.DNSName, c.DNSValue)
					if podErr != nil {
						c.LastError = podErr.Error()
						return Order{}, fmt.Errorf("dnspod dns-01 setup for %s: %w", c.DNSName, podErr)
					}
					c.DNSProvider = DNSProviderDNSPod
					c.DNSZone = zone
					c.DNSRecordID = recID
					c.AutoManaged = true
				}
			}
			challenges = append(challenges, c)
			picked = true
			break
		}
		if !picked {
			return Order{}, fmt.Errorf("CA did not offer %s challenge for %s", chType, authz.Identifier.Value)
		}
	}

	now := time.Now().UTC()
	order := Order{
		ID:                 newOrderID(),
		Domains:            domains,
		Email:              strings.TrimSpace(req.Email),
		DirectoryURL:       dirURL,
		Staging:            staging,
		ChallengeType:      chType,
		DNSProvider:        dnsProv,
		CloudflareTokenKey: cfKey,
		DNSCredentialKey:   dnsCredKey,
		OrderURL:           hdr.Get("Location"),
		FinalizeURL:        orderResp.Finalize,
		Status:             defaultStr(orderResp.Status, "pending"),
		Challenges:         challenges,
		CreatedAt:          now,
		UpdatedAt:          now,
	}

	m.mu.Lock()
	m.orders = append(m.orders, cloneOrder(order))
	if err := m.saveOrdersLocked(); err != nil {
		m.orders = m.orders[:len(m.orders)-1]
		m.mu.Unlock()
		return Order{}, err
	}
	m.appendLogLocked(RenewalLog{
		Timestamp: now,
		OrderID:   order.ID,
		Action:    "create",
		Domains:   order.Domains,
		Status:    order.Status,
		Message:   fmt.Sprintf("created %s ACME order (staging=%v)", order.ChallengeType, order.Staging),
	})
	m.mu.Unlock()
	committed = true
	return order, nil
}

// VerifyOrder answers pending challenges, polls until ready, generates a fresh ECDSA P-256
// CSR + private key, finalizes the order, downloads the fullchain PEM, vaults the key,
// and cleans up any auto-managed DNS-01 TXT records.
// All CA HTTP requests, DNS operations, and polling sleeps execute without holding m.mu so
// HTTP-01 challenge lookups and read endpoints never stall or deadlock.
func (m *Manager) VerifyOrder(ctx context.Context, orderID string) (retOrder Order, retErr error) {
	if m.opts.GetSecret == nil || m.opts.SetSecret == nil {
		return Order{}, ErrSecretVaultRequired
	}

	m.mu.Lock()
	var order Order
	found := false
	for i := range m.orders {
		if m.orders[i].ID == orderID {
			order = cloneOrder(m.orders[i])
			found = true
			break
		}
	}
	m.mu.Unlock()
	if !found {
		return Order{}, ErrNotFound
	}

	// Ensure HTTP-01 challenge responses are registered before notifying the CA.
	for _, ch := range order.Challenges {
		if ch.Type == ChallengeHTTP01 && ch.Token != "" && ch.KeyAuth != "" {
			m.setHTTP01Token(ch.Token, ch.KeyAuth)
		}
	}

	// Always clean up auto-managed DNS-01 TXT records and HTTP-01 tokens when VerifyOrder finishes.
	defer func() {
		for i := range order.Challenges {
			ch := &order.Challenges[i]
			if ch.AutoManaged && ch.CFZoneID != "" && ch.CFRecordID != "" {
				_ = m.cfDeleteTXT(ctx, order.CloudflareTokenKey, ch.CFZoneID, ch.CFRecordID)
				ch.CFRecordID = ""
				ch.AutoManaged = false
			} else if ch.AutoManaged && ch.DNSRecordID != "" {
				prov := ch.DNSProvider
				if prov == "" {
					prov = order.DNSProvider
				}
				switch prov {
				case DNSProviderAliDNS:
					_ = m.alidnsDeleteTXT(ctx, order.DNSCredentialKey, ch.DNSRecordID)
				case DNSProviderDNSPod:
					_ = m.dnspodDeleteTXT(ctx, order.DNSCredentialKey, ch.DNSZone, ch.DNSRecordID)
				}
				ch.DNSRecordID = ""
				ch.AutoManaged = false
			}
			if ch.Type == ChallengeHTTP01 && ch.Token != "" {
				m.deleteHTTP01Token(ch.Token)
			}
		}
		order.UpdatedAt = time.Now().UTC()
		m.mu.Lock()
		if m.updateOrderByIDLocked(order) {
			_ = m.saveOrdersLocked()
		}
		m.mu.Unlock()
		retOrder = cloneOrder(order)
	}()

	dir, err := m.fetchDirectory(ctx, order.DirectoryURL)
	if err != nil {
		return m.failOrder(&order, err)
	}
	acctKey, err := m.loadOrCreateAccountKey(order.DirectoryURL)
	if err != nil {
		return m.failOrder(&order, err)
	}
	kid, err := m.ensureAccount(ctx, order.DirectoryURL, dir, acctKey, order.Email)
	if err != nil {
		return m.failOrder(&order, err)
	}

	// Notify CA that every challenge is ready to verify.
	for i := range order.Challenges {
		ch := &order.Challenges[i]
		if ch.Status == "valid" {
			continue
		}
		body, _, status, err := m.signedPost(ctx, dir, ch.URL, acctKey, kid, map[string]any{})
		if err != nil {
			ch.LastError = err.Error()
			return m.failOrder(&order, fmt.Errorf("answer challenge %s: %w", ch.Domain, err))
		}
		if status < 200 || status >= 300 {
			ch.LastError = truncate(body, 300)
			return m.failOrder(&order, fmt.Errorf("answer challenge %s HTTP %d: %s", ch.Domain, status, ch.LastError))
		}
	}

	// Poll order until ready/valid (or invalid/timeout).
	var orderStatus string
	var certURL string
	for attempt := 0; attempt < m.opts.PollAttempts; attempt++ {
		if order.OrderURL == "" {
			orderStatus = "ready"
			break
		}
		body, _, status, err := m.signedPost(ctx, dir, order.OrderURL, acctKey, kid, nil)
		if err != nil {
			return m.failOrder(&order, fmt.Errorf("poll order: %w", err))
		}
		if status < 200 || status >= 300 {
			return m.failOrder(&order, fmt.Errorf("poll order HTTP %d: %s", status, truncate(body, 300)))
		}
		var polled struct {
			Status      string `json:"status"`
			Certificate string `json:"certificate"`
			Error       *struct {
				Detail string `json:"detail"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &polled); err != nil {
			return m.failOrder(&order, fmt.Errorf("decode order poll: %w", err))
		}
		orderStatus = polled.Status
		certURL = polled.Certificate
		if orderStatus == "ready" || orderStatus == "valid" {
			break
		}
		if orderStatus == "invalid" {
			detail := "CA marked order invalid"
			if polled.Error != nil && polled.Error.Detail != "" {
				detail = polled.Error.Detail
			}
			return m.failOrder(&order, errors.New(detail))
		}
		if err := sleepCtx(ctx, m.opts.PollInterval); err != nil {
			return m.failOrder(&order, err)
		}
	}
	if orderStatus != "ready" && orderStatus != "valid" {
		return m.failOrder(&order, fmt.Errorf("order timed out in status %q", orderStatus))
	}

	// Generate fresh ECDSA P-256 certificate key + CSR and finalize order.
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return m.failOrder(&order, err)
	}
	csrTmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: order.Domains[0]},
		DNSNames: order.Domains,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, certKey)
	if err != nil {
		return m.failOrder(&order, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(certKey)
	if err != nil {
		return m.failOrder(&order, err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))

	if orderStatus == "ready" {
		finBody, _, finStatus, err := m.signedPost(ctx, dir, order.FinalizeURL, acctKey, kid, map[string]any{
			"csr": base64.RawURLEncoding.EncodeToString(csrDER),
		})
		if err != nil {
			return m.failOrder(&order, fmt.Errorf("finalize order: %w", err))
		}
		if finStatus < 200 || finStatus >= 300 {
			return m.failOrder(&order, fmt.Errorf("finalize HTTP %d: %s", finStatus, truncate(finBody, 300)))
		}
		var finResp struct {
			Status      string `json:"status"`
			Certificate string `json:"certificate"`
		}
		if err := json.Unmarshal(finBody, &finResp); err == nil {
			if finResp.Certificate != "" {
				certURL = finResp.Certificate
			}
			orderStatus = finResp.Status
		}
		// Poll briefly if finalize returned "processing".
		for attempt := 0; certURL == "" && attempt < m.opts.PollAttempts; attempt++ {
			if err := sleepCtx(ctx, m.opts.PollInterval); err != nil {
				return m.failOrder(&order, err)
			}
			body, _, status, err := m.signedPost(ctx, dir, order.OrderURL, acctKey, kid, nil)
			if err != nil || status < 200 || status >= 300 {
				continue
			}
			var p struct {
				Status      string `json:"status"`
				Certificate string `json:"certificate"`
			}
			if json.Unmarshal(body, &p) == nil {
				orderStatus = p.Status
				certURL = p.Certificate
				if orderStatus == "invalid" {
					return m.failOrder(&order, errors.New("order became invalid during finalization"))
				}
			}
		}
	}
	if certURL == "" {
		return m.failOrder(&order, errors.New("CA did not return certificate download URL"))
	}

	certBody, _, certStatus, err := m.signedPost(ctx, dir, certURL, acctKey, kid, nil)
	if err != nil {
		return m.failOrder(&order, fmt.Errorf("download certificate: %w", err))
	}
	if certStatus < 200 || certStatus >= 300 {
		return m.failOrder(&order, fmt.Errorf("download certificate HTTP %d: %s", certStatus, truncate(certBody, 300)))
	}
	certPEM := string(certBody)
	notAfter := parseFirstCertNotAfter(certBody)

	if err := m.opts.SetSecret(orderCertKeyVaultName(order.ID), keyPEM); err != nil {
		return m.failOrder(&order, fmt.Errorf("vault certificate key: %w", err))
	}
	order.Status = "valid"
	order.CertificateURL = certURL
	order.KeyVaulted = true
	order.LastError = ""
	if !notAfter.IsZero() {
		order.NotAfter = &notAfter
	}
	for i := range order.Challenges {
		order.Challenges[i].Status = "valid"
		order.Challenges[i].LastError = ""
	}
	if order.CertID == "" {
		order.CertID = "acme_" + order.ID
	}
	if m.opts.SaveCert != nil {
		if err := m.opts.SaveCert(cloneOrder(order), certPEM, keyPEM); err != nil {
			return m.failOrder(&order, fmt.Errorf("save issued cert: %w", err))
		}
	}
	order.UpdatedAt = time.Now().UTC()
	m.mu.Lock()
	if m.updateOrderByIDLocked(order) {
		_ = m.saveOrdersLocked()
	}
	m.appendLogLocked(RenewalLog{
		Timestamp: order.UpdatedAt,
		OrderID:   order.ID,
		Action:    "verify",
		Domains:   order.Domains,
		Status:    "valid",
		Message:   "certificate issued and private key vaulted",
	})
	m.mu.Unlock()
	return cloneOrder(order), nil
}

// RenewDue renews any valid order whose NotAfter is within withinDays (default 30).
func (m *Manager) RenewDue(ctx context.Context, withinDays int) ([]RenewResult, error) {
	if withinDays <= 0 {
		withinDays = 30
	}
	threshold := time.Now().UTC().Add(time.Duration(withinDays) * 24 * time.Hour)
	orders := m.ListOrders()
	results := make([]RenewResult, 0)
	for _, o := range orders {
		if o.Status != "valid" || o.NotAfter == nil || o.NotAfter.After(threshold) {
			continue
		}
		res := RenewResult{
			OrderID:   o.ID,
			Domains:   o.Domains,
			CheckedAt: time.Now().UTC(),
		}
		if o.ChallengeType == ChallengeDNS01 && o.DNSProvider == DNSProviderManual {
			res.Status = "manual_action_required"
			res.Error = "manual dns-01 orders cannot auto-renew without a DNS provider"
			results = append(results, res)
			continue
		}
		newOrder, err := m.CreateOrder(ctx, CreateOrderRequest{
			Domains:            o.Domains,
			Email:              o.Email,
			Staging:            o.Staging,
			DirectoryURL:       o.DirectoryURL,
			ChallengeType:      o.ChallengeType,
			DNSProvider:        o.DNSProvider,
			CloudflareTokenKey: o.CloudflareTokenKey,
			DNSCredentialKey:   o.DNSCredentialKey,
		})
		if err != nil {
			res.Status = "error"
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		verified, err := m.VerifyOrder(ctx, newOrder.ID)
		if err != nil {
			res.Status = "error"
			res.Error = err.Error()
			results = append(results, res)
			continue
		}
		res.Renewed = true
		res.Status = verified.Status
		res.NotAfter = verified.NotAfter
		// Mark the old expiring order renewed so subsequent RenewDue runs are idempotent.
		m.mu.Lock()
		for i := range m.orders {
			if m.orders[i].ID == o.ID {
				m.orders[i].Status = "renewed"
				m.orders[i].UpdatedAt = time.Now().UTC()
				break
			}
		}
		_ = m.saveOrdersLocked()
		m.appendLogLocked(RenewalLog{
			Timestamp: time.Now().UTC(),
			OrderID:   verified.ID,
			Action:    "renew",
			Domains:   verified.Domains,
			Status:    verified.Status,
			Message:   fmt.Sprintf("renewed expiring order %s -> %s", o.ID, verified.ID),
		})
		m.mu.Unlock()
		results = append(results, res)
	}
	return results, nil
}

func (m *Manager) failOrder(order *Order, err error) (Order, error) {
	order.Status = "invalid"
	order.LastError = err.Error()
	order.UpdatedAt = time.Now().UTC()
	m.mu.Lock()
	if m.updateOrderByIDLocked(*order) {
		_ = m.saveOrdersLocked()
	}
	m.appendLogLocked(RenewalLog{
		Timestamp: order.UpdatedAt,
		OrderID:   order.ID,
		Action:    "error",
		Domains:   order.Domains,
		Status:    "invalid",
		Message:   err.Error(),
	})
	m.mu.Unlock()
	return cloneOrder(*order), err
}

func (m *Manager) fetchDirectory(ctx context.Context, dirURL string) (directory, error) {
	m.mu.Lock()
	if cached, ok := m.dirCache[dirURL]; ok {
		m.mu.Unlock()
		return cached, nil
	}
	m.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dirURL, nil)
	if err != nil {
		return directory{}, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return directory{}, fmt.Errorf("fetch ACME directory: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if err != nil {
		return directory{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return directory{}, fmt.Errorf("ACME directory HTTP %d: %s", resp.StatusCode, truncate(body, 200))
	}
	var dir directory
	if err := json.Unmarshal(body, &dir); err != nil {
		return directory{}, fmt.Errorf("decode ACME directory: %w", err)
	}
	if dir.NewNonce == "" || dir.NewAccount == "" || dir.NewOrder == "" {
		return directory{}, errors.New("incomplete ACME directory response")
	}
	m.mu.Lock()
	m.dirCache[dirURL] = dir
	m.mu.Unlock()
	return dir, nil
}

func (m *Manager) getNonce(ctx context.Context, dir directory) (string, error) {
	m.mu.Lock()
	if n := len(m.nonces); n > 0 {
		nonce := m.nonces[n-1]
		m.nonces = m.nonces[:n-1]
		m.mu.Unlock()
		return nonce, nil
	}
	m.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if nonce := resp.Header.Get("Replay-Nonce"); nonce != "" {
		return nonce, nil
	}
	// Fallback GET for servers rejecting HEAD.
	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, dir.NewNonce, nil)
	if err != nil {
		return "", err
	}
	resp2, err := m.client.Do(req2)
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 4096))
	resp2.Body.Close()
	nonce := resp2.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", errors.New("ACME server did not return Replay-Nonce header")
	}
	return nonce, nil
}

func (m *Manager) pushNonce(nonce string) {
	if nonce == "" {
		return
	}
	m.mu.Lock()
	if len(m.nonces) < 16 {
		m.nonces = append(m.nonces, nonce)
	}
	m.mu.Unlock()
}

func (m *Manager) ensureAccount(ctx context.Context, dirURL string, dir directory, key *ecdsa.PrivateKey, email string) (string, error) {
	m.mu.Lock()
	if kid, ok := m.accountKids[dirURL]; ok && kid != "" {
		m.mu.Unlock()
		return kid, nil
	}
	m.mu.Unlock()

	payload := map[string]any{"termsOfServiceAgreed": true}
	if email != "" {
		payload["contact"] = []string{"mailto:" + email}
	}
	body, hdr, status, err := m.signedPost(ctx, dir, dir.NewAccount, key, "", payload)
	if err != nil {
		return "", fmt.Errorf("acme newAccount: %w", err)
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("acme newAccount HTTP %d: %s", status, truncate(body, 300))
	}
	kid := hdr.Get("Location")
	if kid == "" {
		return "", errors.New("acme newAccount response missing Location header")
	}
	m.mu.Lock()
	m.accountKids[dirURL] = kid
	m.mu.Unlock()
	return kid, nil
}

func (m *Manager) signedPost(ctx context.Context, dir directory, targetURL string, key *ecdsa.PrivateKey, kid string, payload any) ([]byte, http.Header, int, error) {
	for attempt := 0; attempt < 2; attempt++ {
		nonce, err := m.getNonce(ctx, dir)
		if err != nil {
			return nil, nil, 0, err
		}
		jwsBytes, err := signJWS(key, kid, nonce, targetURL, payload)
		if err != nil {
			return nil, nil, 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(jwsBytes))
		if err != nil {
			return nil, nil, 0, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := m.client.Do(req)
		if err != nil {
			return nil, nil, 0, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
		hdr := resp.Header.Clone()
		status := resp.StatusCode
		resp.Body.Close()
		m.pushNonce(hdr.Get("Replay-Nonce"))
		if readErr != nil {
			return nil, hdr, status, readErr
		}
		if status == http.StatusBadRequest && bytes.Contains(body, []byte("urn:ietf:params:acme:error:badNonce")) && attempt == 0 {
			continue
		}
		return body, hdr, status, nil
	}
	return nil, nil, 0, errors.New("acme request failed after badNonce retry")
}

// signJWS constructs an RFC 7515 ES256 flattened JSON Web Signature.
func signJWS(key *ecdsa.PrivateKey, kid, nonce, targetURL string, payload any) ([]byte, error) {
	protected := map[string]any{
		"alg":   "ES256",
		"nonce": nonce,
		"url":   targetURL,
	}
	if kid != "" {
		protected["kid"] = kid
	} else {
		var xb, yb [32]byte
		key.PublicKey.X.FillBytes(xb[:])
		key.PublicKey.Y.FillBytes(yb[:])
		protected["jwk"] = map[string]string{
			"crv": "P-256",
			"kty": "EC",
			"x":   base64.RawURLEncoding.EncodeToString(xb[:]),
			"y":   base64.RawURLEncoding.EncodeToString(yb[:]),
		}
	}
	protJSON, err := json.Marshal(protected)
	if err != nil {
		return nil, err
	}
	protB64 := base64.RawURLEncoding.EncodeToString(protJSON)

	// RFC 8555 POST-as-GET uses empty payload "".
	payloadB64 := ""
	if payload != nil {
		pJSON, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		payloadB64 = base64.RawURLEncoding.EncodeToString(pJSON)
	}

	signingInput := protB64 + "." + payloadB64
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	var sig [64]byte
	r.FillBytes(sig[0:32])
	s.FillBytes(sig[32:64])
	sigB64 := base64.RawURLEncoding.EncodeToString(sig[:])

	return json.Marshal(map[string]string{
		"protected": protB64,
		"payload":   payloadB64,
		"signature": sigB64,
	})
}

func (m *Manager) loadOrCreateAccountKey(dirURL string) (*ecdsa.PrivateKey, error) {
	m.acctMu.Lock()
	defer m.acctMu.Unlock()

	vaultKey := accountKeyVaultName(dirURL)
	if existing, err := m.opts.GetSecret(vaultKey); err == nil && strings.TrimSpace(existing) != "" {
		block, _ := pem.Decode([]byte(existing))
		if block != nil {
			if key, pErr := x509.ParseECPrivateKey(block.Bytes); pErr == nil {
				return key, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	if err := m.opts.SetSecret(vaultKey, keyPEM); err != nil {
		return nil, fmt.Errorf("vault ACME account key: %w", err)
	}
	return key, nil
}

// ---- Cloudflare DNS-01 Provider ----

func (m *Manager) cfCreateTXT(ctx context.Context, tokenKey, name, value string) (zoneID, recordID string, err error) {
	token, tErr := m.opts.GetSecret(tokenKey)
	if tErr != nil || strings.TrimSpace(token) == "" {
		return "", "", ErrMissingCloudflareToken
	}
	zoneID, err = m.cfFindZoneID(ctx, token, name)
	if err != nil {
		return "", "", err
	}
	payload, _ := json.Marshal(map[string]any{
		"type":    "TXT",
		"name":    name,
		"content": value,
		"ttl":     60,
	})
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records", m.opts.CloudflareAPIBase, url.PathEscape(zoneID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	var out struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || json.Unmarshal(body, &out) != nil || !out.Success || out.Result.ID == "" {
		return "", "", fmt.Errorf("cloudflare TXT create HTTP %d failed", resp.StatusCode)
	}
	return zoneID, out.Result.ID, nil
}

func (m *Manager) cfDeleteTXT(ctx context.Context, tokenKey, zoneID, recordID string) error {
	token, tErr := m.opts.GetSecret(tokenKey)
	if tErr != nil || strings.TrimSpace(token) == "" {
		return ErrMissingCloudflareToken
	}
	endpoint := fmt.Sprintf("%s/zones/%s/dns_records/%s", m.opts.CloudflareAPIBase, url.PathEscape(zoneID), url.PathEscape(recordID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare TXT delete HTTP %d", resp.StatusCode)
	}
	return nil
}

func (m *Manager) cfFindZoneID(ctx context.Context, token, fqdn string) (string, error) {
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(fqdn), "."), ".")
	for i := 0; i <= len(labels)-2; i++ {
		candidate := strings.Join(labels[i:], ".")
		endpoint := fmt.Sprintf("%s/zones?name=%s", m.opts.CloudflareAPIBase, url.QueryEscape(candidate))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))
		resp, err := m.client.Do(req)
		if err != nil {
			return "", err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()
		var out struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && json.Unmarshal(body, &out) == nil && out.Success && len(out.Result) > 0 {
			return out.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare zone not found for %q", fqdn)
}

// ---- Persistence & Helpers ----

func (m *Manager) loadOrdersLocked() {
	raw, err := os.ReadFile(m.ordersPath)
	if err != nil {
		return
	}
	var loaded []Order
	if json.Unmarshal(raw, &loaded) == nil {
		m.orders = loaded
		for _, o := range loaded {
			if o.Status == "pending" {
				for _, ch := range o.Challenges {
					if ch.Type == ChallengeHTTP01 && ch.Token != "" && ch.KeyAuth != "" {
						m.setHTTP01Token(ch.Token, ch.KeyAuth)
					}
				}
			}
		}
	}
}

func (m *Manager) saveOrdersLocked() error {
	raw, err := json.MarshalIndent(m.orders, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.acmeDir, "orders-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, m.ordersPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (m *Manager) appendLogLocked(entry RenewalLog) {
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	if m.logEntries < 0 {
		m.logEntries = countFileLines(m.logsPath)
	}
	f, err := os.OpenFile(m.logsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, wErr := f.Write(append(b, '\n'))
	fi, sErr := f.Stat()
	_ = f.Close()
	if wErr != nil {
		return
	}
	m.logEntries++

	maxBytes := m.maxLogBytes
	if maxBytes <= 0 {
		maxBytes = maxRenewalLogBytes
	}
	maxEntries := m.maxLogEntries
	if maxEntries <= 0 {
		maxEntries = maxRenewalLogEntries
	}
	if (sErr == nil && fi.Size() > maxBytes) || m.logEntries > maxEntries {
		m.trimRenewalLogsLocked(maxBytes, maxEntries)
	}
}

func countFileLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	count := 0
	buf := make([]byte, 32*1024)
	for {
		n, rErr := f.Read(buf)
		if n > 0 {
			count += bytes.Count(buf[:n], []byte{'\n'})
		}
		if rErr != nil {
			break
		}
	}
	return count
}

func (m *Manager) trimRenewalLogsLocked(maxBytes int64, maxEntries int) {
	f, err := os.Open(m.logsPath)
	if err != nil {
		return
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return
	}
	size := fi.Size()
	readCap := maxBytes * 2
	if readCap < 64*1024 {
		readCap = 64 * 1024
	}
	offset := int64(0)
	if size > readCap {
		offset = size - readCap
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			return
		}
	}
	raw, rErr := io.ReadAll(io.LimitReader(f, readCap+1))
	_ = f.Close()
	if rErr != nil {
		return
	}
	if offset > 0 {
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			raw = raw[nl+1:]
		}
	}

	rawLines := bytes.Split(raw, []byte{'\n'})
	lines := make([][]byte, 0, len(rawLines))
	for _, ln := range rawLines {
		ln = bytes.TrimSpace(ln)
		if len(ln) > 0 {
			lines = append(lines, ln)
		}
	}
	if len(lines) == 0 {
		m.logEntries = 0
		return
	}

	targetEntries := (maxEntries * 3) / 4
	if targetEntries < 1 {
		targetEntries = 1
	}
	targetBytes := (maxBytes * 3) / 4
	if targetBytes < 1 {
		targetBytes = 1
	}

	// Keep the newest entries within both entry-count and byte-size hysteresis targets.
	startIdx := len(lines)
	var keptBytes int64
	for i := len(lines) - 1; i >= 0; i-- {
		lineSize := int64(len(lines[i]) + 1)
		keptCount := len(lines) - i
		if keptCount > targetEntries {
			break
		}
		if keptCount > 1 && keptBytes+lineSize > targetBytes {
			break
		}
		keptBytes += lineSize
		startIdx = i
	}
	kept := lines[startIdx:]

	tmp, err := os.CreateTemp(m.acmeDir, "renewals-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	bw := bufio.NewWriter(tmp)
	for _, ln := range kept {
		if _, err := bw.Write(ln); err != nil {
			_ = tmp.Close()
			return
		}
		if err := bw.WriteByte('\n'); err != nil {
			_ = tmp.Close()
			return
		}
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return
	}
	if err := tmp.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpPath, m.logsPath); err != nil {
		return
	}
	cleanup = false
	m.logEntries = len(kept)
}

func (m *Manager) validateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("malformed URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if m.opts.AllowInsecureHTTP && u.Scheme == "http" {
		return nil
	}
	return errors.New("ACME directory URL must use https://")
}

func normalizeAndValidateDomains(domains []string, chType string) ([]string, error) {
	if len(domains) == 0 {
		return nil, fmt.Errorf("%w: at least one domain is required", ErrInvalidDomain)
	}
	seen := make(map[string]bool, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" || len(d) > 253 || d == "localhost" {
			return nil, fmt.Errorf("%w: %q", ErrInvalidDomain, raw)
		}
		if strings.ContainsAny(d, " \t\r\n/:?#\\@;{}'\"`") {
			return nil, fmt.Errorf("%w: forbidden characters in %q", ErrInvalidDomain, raw)
		}
		if strings.HasPrefix(d, "*.") {
			if chType != ChallengeDNS01 {
				return nil, fmt.Errorf("%w: wildcard %q requires dns-01 challenge", ErrInvalidDomain, d)
			}
			bare := strings.TrimPrefix(d, "*.")
			if strings.Contains(bare, "*") || !strings.Contains(bare, ".") {
				return nil, fmt.Errorf("%w: invalid wildcard %q", ErrInvalidDomain, d)
			}
		} else if strings.Contains(d, "*") || !strings.Contains(d, ".") {
			return nil, fmt.Errorf("%w: %q must be a public FQDN", ErrInvalidDomain, d)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

func parseFirstCertNotAfter(pemBytes []byte) time.Time {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return time.Time{}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}
	}
	return cert.NotAfter.UTC()
}

func accountKeyVaultName(dirURL string) string {
	sum := sha256.Sum256([]byte(dirURL))
	return fmt.Sprintf("acme_account_%x", sum[:6])
}

func orderCertKeyVaultName(orderID string) string {
	return "acme_cert_key_" + orderID
}

func newOrderID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("ord_%d_%x", time.Now().Unix(), b)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func defaultStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n])
}
