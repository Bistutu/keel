package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

const (
	adminRelPath    = "auth/admin.json"
	sessionsRelPath = "auth/sessions.json"
	tokensRelPath   = "auth/tokens.json"

	pbkdf2Iterations = 210_000
	sessionTTL       = 24 * time.Hour
)

var (
	ErrAlreadyInitialized = errors.New("panel is already initialized")
	ErrNotInitialized     = errors.New("panel is not initialized")
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrTOTPRequired       = errors.New("totp code is required")
	ErrInvalidTOTP        = errors.New("invalid totp code")
	ErrUnauthorized       = errors.New("unauthorized")
)

type Identity struct {
	Kind      string `json:"kind"` // "session" | "token" | "cli"
	Username  string `json:"username,omitempty"`
	TokenID   string `json:"token_id,omitempty"`
	TokenName string `json:"token_name,omitempty"`
	Scope     string `json:"scope"`
	CSRFToken string `json:"csrf_token,omitempty"`
}

type adminRecord struct {
	Username      string    `json:"username"`
	SaltHex       string    `json:"salt_hex"`
	HashHex       string    `json:"hash_hex"`
	Iterations    int       `json:"iterations"`
	TOTPSecret    string    `json:"totp_secret,omitempty"`
	TOTPPending   string    `json:"totp_pending,omitempty"`
	TOTPEnabled   bool      `json:"totp_enabled"`
	CreatedAt     time.Time `json:"created_at"`
}

type sessionRecord struct {
	ID        string    `json:"id,omitempty"`
	TokenHash string    `json:"token_hash"`
	Username  string    `json:"username"`
	CSRFToken string    `json:"csrf_token"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

type tokenRecord struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	HashHex    string     `json:"hash_hex"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type Manager struct {
	mu    sync.Mutex
	store *store.Store
}

func New(st *store.Store) *Manager {
	return &Manager{store: st}
}

func (m *Manager) IsInitialized() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err := m.loadAdminLocked()
	return err == nil
}

func (m *Manager) SetupAdmin(username, password string) (model.UserSummary, string, Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, err := m.loadAdminLocked(); err == nil {
		return model.UserSummary{}, "", Identity{}, ErrAlreadyInitialized
	}
	username = strings.TrimSpace(username)
	if len(username) < 2 || len(username) > 64 {
		return model.UserSummary{}, "", Identity{}, errors.New("username must be 2-64 characters")
	}
	if len(password) < 8 || len(password) > 128 {
		return model.UserSummary{}, "", Identity{}, errors.New("password must be 8-128 characters")
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return model.UserSummary{}, "", Identity{}, err
	}
	hash := pbkdf2SHA256([]byte(password), salt[:], pbkdf2Iterations, 32)
	rec := adminRecord{
		Username:   username,
		SaltHex:    hex.EncodeToString(salt[:]),
		HashHex:    hex.EncodeToString(hash),
		Iterations: pbkdf2Iterations,
		CreatedAt:  time.Now().UTC(),
	}
	if err := m.saveAdminLocked(rec); err != nil {
		return model.UserSummary{}, "", Identity{}, err
	}
	rawSess, id, err := m.createSessionLocked(rec.Username)
	if err != nil {
		return model.UserSummary{}, "", Identity{}, err
	}
	summary := model.UserSummary{Username: rec.Username, TOTPEnabled: false, CreatedAt: rec.CreatedAt}
	return summary, rawSess, id, nil
}

func (m *Manager) UserSummary() (model.UserSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.loadAdminLocked()
	if err != nil {
		return model.UserSummary{}, err
	}
	return model.UserSummary{
		Username:    rec.Username,
		TOTPEnabled: rec.TOTPEnabled,
		CreatedAt:   rec.CreatedAt,
	}, nil
}

func (m *Manager) Login(username, password, totpCode string) (string, Identity, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, err := m.loadAdminLocked()
	if err != nil {
		return "", Identity{}, ErrNotInitialized
	}
	salt, _ := hex.DecodeString(rec.SaltHex)
	wantHash, _ := hex.DecodeString(rec.HashHex)
	iters := rec.Iterations
	if iters < 10_000 {
		iters = pbkdf2Iterations
	}
	gotHash := pbkdf2SHA256([]byte(password), salt, iters, len(wantHash))
	userMatch := subtle.ConstantTimeCompare([]byte(strings.TrimSpace(username)), []byte(rec.Username)) == 1
	passMatch := subtle.ConstantTimeCompare(gotHash, wantHash) == 1
	if !userMatch || !passMatch {
		return "", Identity{}, ErrInvalidCredentials
	}
	if rec.TOTPEnabled {
		if strings.TrimSpace(totpCode) == "" {
			return "", Identity{}, ErrTOTPRequired
		}
		if !VerifyTOTP(rec.TOTPSecret, totpCode, time.Now()) {
			return "", Identity{}, ErrInvalidTOTP
		}
	}
	return m.createSessionLocked(rec.Username)
}

func (m *Manager) ValidateSession(rawToken string) (Identity, bool) {
	if rawToken == "" {
		return Identity{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sessions := m.loadSessionsLocked()
	tokenHash := sha256Hex(rawToken)
	now := time.Now().UTC()
	for _, s := range sessions {
		if subtle.ConstantTimeCompare([]byte(s.TokenHash), []byte(tokenHash)) == 1 && now.Before(s.ExpiresAt) {
			return Identity{
				Kind:      "session",
				Username:  s.Username,
				Scope:     model.ScopeOperator,
				CSRFToken: s.CSRFToken,
			}, true
		}
	}
	return Identity{}, false
}

func (m *Manager) Logout(rawToken string) error {
	if rawToken == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sessions := m.loadSessionsLocked()
	tokenHash := sha256Hex(rawToken)
	kept := sessions[:0]
	for _, s := range sessions {
		if s.TokenHash != tokenHash {
			kept = append(kept, s)
		}
	}
	return m.saveSessionsLocked(kept)
}

func (m *Manager) ChangePassword(currentPass, newPass string) error {
	if len(newPass) < 8 || len(newPass) > 128 {
		return errors.New("new password must be 8-128 characters")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.loadAdminLocked()
	if err != nil {
		return ErrNotInitialized
	}
	salt, _ := hex.DecodeString(rec.SaltHex)
	wantHash, _ := hex.DecodeString(rec.HashHex)
	iters := rec.Iterations
	if iters < 10_000 {
		iters = pbkdf2Iterations
	}
	gotHash := pbkdf2SHA256([]byte(currentPass), salt, iters, len(wantHash))
	if subtle.ConstantTimeCompare(gotHash, wantHash) != 1 {
		return ErrInvalidCredentials
	}
	var newSalt [16]byte
	if _, err := rand.Read(newSalt[:]); err != nil {
		return err
	}
	newHash := pbkdf2SHA256([]byte(newPass), newSalt[:], pbkdf2Iterations, 32)
	rec.SaltHex = hex.EncodeToString(newSalt[:])
	rec.HashHex = hex.EncodeToString(newHash)
	rec.Iterations = pbkdf2Iterations
	return m.saveAdminLocked(rec)
}

func (m *Manager) ListSessions(currentRawToken string) []model.SessionSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	curHash := ""
	if currentRawToken != "" {
		curHash = sha256Hex(currentRawToken)
	}
	now := time.Now().UTC()
	sessions := m.loadSessionsLocked()
	out := make([]model.SessionSummary, 0, len(sessions))
	for _, s := range sessions {
		if !now.Before(s.ExpiresAt) {
			continue
		}
		sid := s.ID
		if sid == "" && len(s.TokenHash) >= 12 {
			sid = "ses_" + s.TokenHash[:12]
		}
		out = append(out, model.SessionSummary{
			ID:        sid,
			Username:  s.Username,
			CreatedAt: s.CreatedAt,
			ExpiresAt: s.ExpiresAt,
			Current:   curHash != "" && s.TokenHash == curHash,
		})
	}
	return out
}

func (m *Manager) RevokeSession(sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sessions := m.loadSessionsLocked()
	kept := make([]sessionRecord, 0, len(sessions))
	found := false
	for _, s := range sessions {
		sid := s.ID
		if sid == "" && len(s.TokenHash) >= 12 {
			sid = "ses_" + s.TokenHash[:12]
		}
		if sid == sessionID {
			found = true
			continue
		}
		kept = append(kept, s)
	}
	if !found {
		return store.ErrNotFound
	}
	return m.saveSessionsLocked(kept)
}

func (m *Manager) RevokeOtherSessions(currentRawToken string) (int, error) {
	if currentRawToken == "" {
		return 0, ErrUnauthorized
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	curHash := sha256Hex(currentRawToken)
	sessions := m.loadSessionsLocked()
	kept := make([]sessionRecord, 0, 1)
	removed := 0
	for _, s := range sessions {
		if s.TokenHash == curHash {
			kept = append(kept, s)
		} else {
			removed++
		}
	}
	if err := m.saveSessionsLocked(kept); err != nil {
		return 0, err
	}
	return removed, nil
}

func (m *Manager) BeginTOTPSetup(issuer string) (secret, otpauthURL string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.loadAdminLocked()
	if err != nil {
		return "", "", ErrNotInitialized
	}
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	rec.TOTPPending = secret
	if err := m.saveAdminLocked(rec); err != nil {
		return "", "", err
	}
	if issuer == "" {
		issuer = "Keel"
	}
	label := url.PathEscape(issuer + ":" + rec.Username)
	otpauthURL = fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&digits=6&period=30",
		label, url.QueryEscape(secret), url.QueryEscape(issuer))
	return secret, otpauthURL, nil
}

func (m *Manager) EnableTOTP(code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.loadAdminLocked()
	if err != nil {
		return ErrNotInitialized
	}
	if rec.TOTPPending == "" {
		return errors.New("totp setup has not been started")
	}
	if !VerifyTOTP(rec.TOTPPending, code, time.Now()) {
		return ErrInvalidTOTP
	}
	rec.TOTPSecret = rec.TOTPPending
	rec.TOTPPending = ""
	rec.TOTPEnabled = true
	return m.saveAdminLocked(rec)
}

func (m *Manager) DisableTOTP(code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, err := m.loadAdminLocked()
	if err != nil {
		return ErrNotInitialized
	}
	if !rec.TOTPEnabled {
		return nil
	}
	if !VerifyTOTP(rec.TOTPSecret, code, time.Now()) {
		return ErrInvalidTOTP
	}
	rec.TOTPSecret = ""
	rec.TOTPPending = ""
	rec.TOTPEnabled = false
	return m.saveAdminLocked(rec)
}

// CreateAPIToken returns the plaintext token ONLY once; only its SHA-256 hash is stored.
func (m *Manager) CreateAPIToken(name, scope string) (model.APIToken, string, error) {
	if strings.TrimSpace(name) == "" {
		return model.APIToken{}, "", errors.New("token name is required")
	}
	if err := model.ValidateScope(scope); err != nil {
		return model.APIToken{}, "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return model.APIToken{}, "", err
	}
	raw := "keel_" + base64.RawURLEncoding.EncodeToString(buf[:])
	rec := tokenRecord{
		ID:        store.NewID("tok"),
		Name:      strings.TrimSpace(name),
		Prefix:    raw[:12],
		HashHex:   sha256Hex(raw),
		Scope:     scope,
		CreatedAt: time.Now().UTC(),
	}
	tokens := m.loadTokensLocked()
	tokens = append(tokens, rec)
	if err := m.saveTokensLocked(tokens); err != nil {
		return model.APIToken{}, "", err
	}
	return toPublicToken(rec), raw, nil
}

func (m *Manager) ListAPITokens() []model.APIToken {
	m.mu.Lock()
	defer m.mu.Unlock()
	tokens := m.loadTokensLocked()
	out := make([]model.APIToken, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, toPublicToken(t))
	}
	return out
}

func (m *Manager) RevokeAPIToken(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	tokens := m.loadTokensLocked()
	kept := tokens[:0]
	found := false
	for _, t := range tokens {
		if t.ID == id {
			found = true
			continue
		}
		kept = append(kept, t)
	}
	if !found {
		return store.ErrNotFound
	}
	return m.saveTokensLocked(kept)
}

func (m *Manager) ValidateAPIToken(raw string) (Identity, bool) {
	if !strings.HasPrefix(raw, "keel_") {
		return Identity{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	tokens := m.loadTokensLocked()
	gotHash := sha256Hex(raw)
	for i := range tokens {
		if subtle.ConstantTimeCompare([]byte(tokens[i].HashHex), []byte(gotHash)) == 1 {
			now := time.Now().UTC()
			tokens[i].LastUsedAt = &now
			_ = m.saveTokensLocked(tokens)
			return Identity{
				Kind:      "token",
				TokenID:   tokens[i].ID,
				TokenName: tokens[i].Name,
				Scope:     tokens[i].Scope,
			}, true
		}
	}
	return Identity{}, false
}

// ScopeAllows enforces hierarchical RBAC while keeping read_sensitive isolated from propose_only.
func ScopeAllows(have, need string) bool {
	if have == model.ScopeOperator {
		return true
	}
	switch need {
	case model.ScopeReadOnly:
		return have == model.ScopeReadOnly || have == model.ScopeReadSensitive || have == model.ScopeProposeOnly
	case model.ScopeReadSensitive:
		return have == model.ScopeReadSensitive
	case model.ScopeProposeOnly:
		return have == model.ScopeProposeOnly
	case model.ScopeOperator:
		return false
	default:
		return false
	}
}

func GenerateTOTPCode(secret string, at time.Time) (string, error) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil {
		return "", err
	}
	counter := uint64(at.Unix() / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000), nil
}

func VerifyTOTP(secret, code string, at time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		want, err := GenerateTOTPCode(secret, at.Add(delta))
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// PBKDF2SHA256 implements RFC 2898 PBKDF2 using pure stdlib HMAC-SHA256 (also reused by backup encryption).
func PBKDF2SHA256(password, salt []byte, iter, keyLen int) []byte {
	return pbkdf2SHA256(password, salt, iter, keyLen)
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, numBlocks*hashLen)
	var buf [4]byte
	for block := 1; block <= numBlocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		mac.Write(buf[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func (m *Manager) createSessionLocked(username string) (string, Identity, error) {
	var rawBuf, csrfBuf [32]byte
	if _, err := rand.Read(rawBuf[:]); err != nil {
		return "", Identity{}, err
	}
	if _, err := rand.Read(csrfBuf[:]); err != nil {
		return "", Identity{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(rawBuf[:])
	csrf := base64.RawURLEncoding.EncodeToString(csrfBuf[:])
	now := time.Now().UTC()
	sessions := m.loadSessionsLocked()
	// Prune expired sessions on write.
	alive := sessions[:0]
	for _, s := range sessions {
		if now.Before(s.ExpiresAt) {
			alive = append(alive, s)
		}
	}
	alive = append(alive, sessionRecord{
		ID:        store.NewID("ses"),
		TokenHash: sha256Hex(raw),
		Username:  username,
		CSRFToken: csrf,
		ExpiresAt: now.Add(sessionTTL),
		CreatedAt: now,
	})
	if err := m.saveSessionsLocked(alive); err != nil {
		return "", Identity{}, err
	}
	return raw, Identity{
		Kind:      "session",
		Username:  username,
		Scope:     model.ScopeOperator,
		CSRFToken: csrf,
	}, nil
}

func (m *Manager) loadAdminLocked() (adminRecord, error) {
	raw, err := m.store.ReadFile(adminRelPath)
	if err != nil {
		return adminRecord{}, err
	}
	var rec adminRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return adminRecord{}, err
	}
	return rec, nil
}

func (m *Manager) saveAdminLocked(rec adminRecord) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return m.store.WritePrivate(adminRelPath, string(raw)+"\n")
}

func (m *Manager) loadSessionsLocked() []sessionRecord {
	raw, err := m.store.ReadFile(sessionsRelPath)
	if err != nil {
		return nil
	}
	var out []sessionRecord
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (m *Manager) saveSessionsLocked(sessions []sessionRecord) error {
	raw, err := json.MarshalIndent(sessions, "", "  ")
	if err != nil {
		return err
	}
	return m.store.WritePrivate(sessionsRelPath, string(raw)+"\n")
}

func (m *Manager) loadTokensLocked() []tokenRecord {
	raw, err := m.store.ReadFile(tokensRelPath)
	if err != nil {
		return nil
	}
	var out []tokenRecord
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (m *Manager) saveTokensLocked(tokens []tokenRecord) error {
	raw, err := json.MarshalIndent(tokens, "", "  ")
	if err != nil {
		return err
	}
	return m.store.WritePrivate(tokensRelPath, string(raw)+"\n")
}

func toPublicToken(t tokenRecord) model.APIToken {
	return model.APIToken{
		ID:         t.ID,
		Name:       t.Name,
		Prefix:     t.Prefix,
		Scope:      t.Scope,
		CreatedAt:  t.CreatedAt,
		LastUsedAt: t.LastUsedAt,
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
