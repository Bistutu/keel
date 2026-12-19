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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

const (
	adminRelPath    = "auth/admin.json"
	usersRelPath    = "auth/users.json"
	sessionsRelPath = "auth/sessions.json"
	tokensRelPath   = "auth/tokens.json"

	pbkdf2Iterations   = 210_000
	defaultSessionTTL  = 24 * time.Hour
	defaultIdleTTL     = 2 * time.Hour
	tokenFlushInterval = 60 * time.Second
)

var (
	ErrAlreadyInitialized = errors.New("panel is already initialized")
	ErrNotInitialized     = errors.New("panel is not initialized")
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrTOTPRequired       = errors.New("totp code is required")
	ErrInvalidTOTP        = errors.New("invalid totp code")
	ErrTOTPReplayed       = errors.New("totp code has already been used")
	ErrUnauthorized       = errors.New("unauthorized")
	ErrUserExists         = errors.New("user already exists")
	ErrRateLimited        = errors.New("too many failed login attempts")
)

type Identity struct {
	Kind      string `json:"kind"` // "session" | "token" | "cli"
	SessionID string `json:"session_id,omitempty"`
	Username  string `json:"username,omitempty"`
	Role      string `json:"role,omitempty"`
	TokenID   string `json:"token_id,omitempty"`
	TokenName string `json:"token_name,omitempty"`
	Scope     string `json:"scope"`
	CSRFToken string `json:"csrf_token,omitempty"`
}

type adminRecord struct {
	Username     string    `json:"username"`
	SaltHex      string    `json:"salt_hex"`
	HashHex      string    `json:"hash_hex"`
	Iterations   int       `json:"iterations"`
	TOTPSecret   string    `json:"totp_secret,omitempty"`
	TOTPPending  string    `json:"totp_pending,omitempty"`
	TOTPEnabled  bool      `json:"totp_enabled"`
	LastTOTPStep int64     `json:"last_totp_step,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type userRecord struct {
	Username   string    `json:"username"`
	Role       string    `json:"role"` // "admin" | "operator" | "viewer"
	SaltHex    string    `json:"salt_hex"`
	HashHex    string    `json:"hash_hex"`
	Iterations int       `json:"iterations"`
	CreatedAt  time.Time `json:"created_at"`
}

type sessionRecord struct {
	ID         string    `json:"id"`
	TokenHash  string    `json:"token_hash"`
	Username   string    `json:"username"`
	Role       string    `json:"role,omitempty"`
	CSRFToken  string    `json:"csrf_token"`
	IP         string    `json:"ip,omitempty"`
	UserAgent  string    `json:"user_agent,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at,omitempty"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type tokenRecord struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	HashHex    string     `json:"hash_hex"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// Manager caches auth records in memory for zero-fsync hot-path validation,
// runs PBKDF2 outside locks, guards against TOTP replays, and supports RBAC users.
type Manager struct {
	mu          sync.RWMutex
	store       *store.Store
	loaded      bool
	admin       *adminRecord
	users       map[string]*userRecord
	sessions    map[string]*sessionRecord
	tokens      map[string]*tokenRecord
	tokensDirty bool
	lastFlush   time.Time
	sessionTTL  time.Duration
	idleTTL     time.Duration
}

func New(st *store.Store) *Manager {
	return &Manager{
		store:      st,
		users:      make(map[string]*userRecord),
		sessions:   make(map[string]*sessionRecord),
		tokens:     make(map[string]*tokenRecord),
		sessionTTL: defaultSessionTTL,
		idleTTL:    defaultIdleTTL,
	}
}

// Close flushes debounced token LastUsedAt timestamps to disk.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tokensDirty {
		return m.saveTokensLocked()
	}
	return nil
}

// SetSessionPolicy configures absolute and idle session timeouts.
func (m *Manager) SetSessionPolicy(ttl, idle time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ttl > 0 {
		m.sessionTTL = ttl
	}
	if idle > 0 {
		m.idleTTL = idle
	}
}

func (m *Manager) ensureLoadedLocked() {
	if m.loaded {
		return
	}
	if raw, err := m.store.ReadPrivate(adminRelPath); err == nil {
		var rec adminRecord
		if json.Unmarshal([]byte(raw), &rec) == nil && rec.Username != "" {
			m.admin = &rec
		}
	}
	m.users = make(map[string]*userRecord)
	if raw, err := m.store.ReadPrivate(usersRelPath); err == nil {
		var list []userRecord
		if json.Unmarshal([]byte(raw), &list) == nil {
			for i := range list {
				u := list[i]
				m.users[u.Username] = &u
			}
		}
	}
	m.sessions = make(map[string]*sessionRecord)
	if raw, err := m.store.ReadPrivate(sessionsRelPath); err == nil {
		var list []sessionRecord
		if json.Unmarshal([]byte(raw), &list) == nil {
			now := time.Now().UTC()
			for i := range list {
				s := list[i]
				if now.Before(s.ExpiresAt) {
					m.sessions[s.TokenHash] = &s
				}
			}
		}
	}
	m.tokens = make(map[string]*tokenRecord)
	if raw, err := m.store.ReadPrivate(tokensRelPath); err == nil {
		var list []tokenRecord
		if json.Unmarshal([]byte(raw), &list) == nil {
			for i := range list {
				t := list[i]
				m.tokens[t.HashHex] = &t
			}
		}
	}
	m.lastFlush = time.Now().UTC()
	m.loaded = true
}

func (m *Manager) IsInitialized() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	return m.admin != nil
}

func (m *Manager) SetupAdmin(username, password string) (model.UserSummary, string, Identity, error) {
	username = strings.TrimSpace(username)
	if len(username) < 2 || len(username) > 64 {
		return model.UserSummary{}, "", Identity{}, errors.New("username must be 2-64 characters")
	}
	if len(password) < 8 || len(password) > 128 {
		return model.UserSummary{}, "", Identity{}, errors.New("password must be 8-128 characters")
	}

	m.mu.Lock()
	m.ensureLoadedLocked()
	already := m.admin != nil
	m.mu.Unlock()
	if already {
		return model.UserSummary{}, "", Identity{}, ErrAlreadyInitialized
	}

	// Compute expensive PBKDF2 outside lock.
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

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin != nil {
		return model.UserSummary{}, "", Identity{}, ErrAlreadyInitialized
	}
	m.admin = &rec
	if err := m.saveAdminLocked(); err != nil {
		m.admin = nil
		return model.UserSummary{}, "", Identity{}, err
	}
	rawSess, id, err := m.createSessionLocked(rec.Username, model.RoleAdmin, "", "")
	if err != nil {
		return model.UserSummary{}, "", Identity{}, err
	}
	return model.UserSummary{Username: rec.Username, Role: model.RoleAdmin, TOTPEnabled: false, CreatedAt: rec.CreatedAt}, rawSess, id, nil
}

func (m *Manager) UserSummary() (model.UserSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		return model.UserSummary{}, store.ErrNotFound
	}
	return model.UserSummary{
		Username:    m.admin.Username,
		Role:        model.RoleAdmin,
		TOTPEnabled: m.admin.TOTPEnabled,
		CreatedAt:   m.admin.CreatedAt,
	}, nil
}

// Login authenticates either the primary admin (with TOTP + replay protection) or an RBAC user.
// PBKDF2 runs lock-free so concurrent session/token checks are never stalled.
func (m *Manager) Login(username, password, totpCode string) (string, Identity, error) {
	return m.LoginWithMeta(username, password, totpCode, "", "")
}

func (m *Manager) LoginWithMeta(username, password, totpCode, ip, userAgent string) (string, Identity, error) {
	username = strings.TrimSpace(username)

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		m.mu.Unlock()
		return "", Identity{}, ErrNotInitialized
	}
	isAdmin := subtle.ConstantTimeCompare([]byte(username), []byte(m.admin.Username)) == 1
	var saltHex, hashHex, role string
	var iters int
	if isAdmin {
		saltHex, hashHex, iters, role = m.admin.SaltHex, m.admin.HashHex, m.admin.Iterations, model.RoleAdmin
	} else if u, ok := m.users[username]; ok {
		saltHex, hashHex, iters, role = u.SaltHex, u.HashHex, u.Iterations, u.Role
	} else {
		// Still run dummy PBKDF2 with admin salt to blunt username-enumeration timing leaks.
		saltHex, hashHex, iters = m.admin.SaltHex, m.admin.HashHex, m.admin.Iterations
	}
	m.mu.Unlock()

	salt, _ := hex.DecodeString(saltHex)
	wantHash, _ := hex.DecodeString(hashHex)
	if iters < 10_000 {
		iters = pbkdf2Iterations
	}
	gotHash := pbkdf2SHA256([]byte(password), salt, iters, len(wantHash))
	passMatch := subtle.ConstantTimeCompare(gotHash, wantHash) == 1

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		return "", Identity{}, ErrNotInitialized
	}
	if !isAdmin {
		u, ok := m.users[username]
		if !ok || !passMatch {
			return "", Identity{}, ErrInvalidCredentials
		}
		return m.createSessionLocked(u.Username, u.Role, ip, userAgent)
	}
	if !passMatch {
		return "", Identity{}, ErrInvalidCredentials
	}
	if m.admin.TOTPEnabled {
		code := strings.TrimSpace(totpCode)
		if code == "" {
			return "", Identity{}, ErrTOTPRequired
		}
		step, ok := verifyTOTPStep(m.admin.TOTPSecret, code, time.Now())
		if !ok {
			return "", Identity{}, ErrInvalidTOTP
		}
		if step <= m.admin.LastTOTPStep {
			return "", Identity{}, ErrTOTPReplayed
		}
		m.admin.LastTOTPStep = step
		_ = m.saveAdminLocked()
	}
	return m.createSessionLocked(m.admin.Username, role, ip, userAgent)
}

func (m *Manager) ValidateSession(rawToken string) (Identity, bool) {
	if rawToken == "" {
		return Identity{}, false
	}
	tokenHash := sha256Hex(rawToken)
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	s, ok := m.sessions[tokenHash]
	if !ok {
		return Identity{}, false
	}
	if !now.Before(s.ExpiresAt) || (m.idleTTL > 0 && !s.LastSeenAt.IsZero() && now.Sub(s.LastSeenAt) > m.idleTTL) {
		delete(m.sessions, tokenHash)
		_ = m.saveSessionsLocked()
		return Identity{}, false
	}
	if s.LastSeenAt.IsZero() || now.Sub(s.LastSeenAt) > time.Minute {
		s.LastSeenAt = now
	}
	role := s.Role
	if role == "" {
		role = model.RoleAdmin
	}
	return Identity{
		Kind:      "session",
		SessionID: s.ID,
		Username:  s.Username,
		Role:      role,
		Scope:     RoleToScope(role),
		CSRFToken: s.CSRFToken,
	}, true
}

func (m *Manager) Logout(rawToken string) error {
	if rawToken == "" {
		return nil
	}
	tokenHash := sha256Hex(rawToken)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if _, ok := m.sessions[tokenHash]; !ok {
		return nil
	}
	delete(m.sessions, tokenHash)
	return m.saveSessionsLocked()
}

// ChangePassword rotates the primary admin password and revokes all other active sessions.
func (m *Manager) ChangePassword(currentPass, newPass string, keepRawSession ...string) error {
	if len(newPass) < 8 || len(newPass) > 128 {
		return errors.New("new password must be 8-128 characters")
	}
	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		m.mu.Unlock()
		return ErrNotInitialized
	}
	saltHex, hashHex, iters := m.admin.SaltHex, m.admin.HashHex, m.admin.Iterations
	m.mu.Unlock()

	salt, _ := hex.DecodeString(saltHex)
	wantHash, _ := hex.DecodeString(hashHex)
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

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		return ErrNotInitialized
	}
	m.admin.SaltHex = hex.EncodeToString(newSalt[:])
	m.admin.HashHex = hex.EncodeToString(newHash)
	m.admin.Iterations = pbkdf2Iterations
	if err := m.saveAdminLocked(); err != nil {
		return err
	}
	keepHash := ""
	if len(keepRawSession) > 0 && keepRawSession[0] != "" {
		keepHash = sha256Hex(keepRawSession[0])
	}
	m.revokeUserSessionsLocked(m.admin.Username, keepHash)
	return m.saveSessionsLocked()
}

// ResetPassword resets the password for admin or a named RBAC user (for CLI recovery)
// and revokes all active sessions for that account.
func (m *Manager) ResetPassword(username, newPass string) error {
	if len(newPass) < 8 || len(newPass) > 128 {
		return errors.New("new password must be 8-128 characters")
	}
	username = strings.TrimSpace(username)

	var newSalt [16]byte
	if _, err := rand.Read(newSalt[:]); err != nil {
		return err
	}
	newHash := pbkdf2SHA256([]byte(newPass), newSalt[:], pbkdf2Iterations, 32)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin != nil && (username == "" || username == m.admin.Username) {
		m.admin.SaltHex = hex.EncodeToString(newSalt[:])
		m.admin.HashHex = hex.EncodeToString(newHash)
		m.admin.Iterations = pbkdf2Iterations
		if err := m.saveAdminLocked(); err != nil {
			return err
		}
		m.revokeUserSessionsLocked(m.admin.Username, "")
		return m.saveSessionsLocked()
	}
	u, ok := m.users[username]
	if !ok {
		return store.ErrNotFound
	}
	u.SaltHex = hex.EncodeToString(newSalt[:])
	u.HashHex = hex.EncodeToString(newHash)
	u.Iterations = pbkdf2Iterations
	if err := m.saveUsersLocked(); err != nil {
		return err
	}
	m.revokeUserSessionsLocked(u.Username, "")
	return m.saveSessionsLocked()
}

// ---- Multi-user RBAC ----

func (m *Manager) CreateUser(username, password, role string) (model.UserSummary, error) {
	username = strings.TrimSpace(username)
	if len(username) < 2 || len(username) > 64 {
		return model.UserSummary{}, errors.New("username must be 2-64 characters")
	}
	if len(password) < 8 || len(password) > 128 {
		return model.UserSummary{}, errors.New("password must be 8-128 characters")
	}
	if err := model.ValidateRole(role); err != nil {
		return model.UserSummary{}, err
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return model.UserSummary{}, err
	}
	hash := pbkdf2SHA256([]byte(password), salt[:], pbkdf2Iterations, 32)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if (m.admin != nil && m.admin.Username == username) || m.users[username] != nil {
		return model.UserSummary{}, ErrUserExists
	}
	u := &userRecord{
		Username:   username,
		Role:       role,
		SaltHex:    hex.EncodeToString(salt[:]),
		HashHex:    hex.EncodeToString(hash),
		Iterations: pbkdf2Iterations,
		CreatedAt:  time.Now().UTC(),
	}
	m.users[username] = u
	if err := m.saveUsersLocked(); err != nil {
		delete(m.users, username)
		return model.UserSummary{}, err
	}
	return model.UserSummary{Username: u.Username, Role: u.Role, CreatedAt: u.CreatedAt}, nil
}

func (m *Manager) ListUsers() []model.UserSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	out := make([]model.UserSummary, 0, len(m.users)+1)
	if m.admin != nil {
		out = append(out, model.UserSummary{
			Username:    m.admin.Username,
			Role:        model.RoleAdmin,
			TOTPEnabled: m.admin.TOTPEnabled,
			CreatedAt:   m.admin.CreatedAt,
		})
	}
	for _, u := range m.users {
		out = append(out, model.UserSummary{
			Username:  u.Username,
			Role:      u.Role,
			CreatedAt: u.CreatedAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

func (m *Manager) DeleteUser(username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if _, ok := m.users[username]; !ok {
		return store.ErrNotFound
	}
	delete(m.users, username)
	m.revokeUserSessionsLocked(username, "")
	_ = m.saveSessionsLocked()
	return m.saveUsersLocked()
}

func RoleToScope(role string) string {
	switch role {
	case model.RoleAdmin, model.RoleOperator:
		return model.ScopeOperator
	default:
		return model.ScopeReadOnly
	}
}

// ---- Sessions ----

func (m *Manager) ListSessions(currentRawToken string) []model.SessionSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	curHash := ""
	if currentRawToken != "" {
		curHash = sha256Hex(currentRawToken)
	}
	now := time.Now().UTC()
	out := make([]model.SessionSummary, 0, len(m.sessions))
	for _, s := range m.sessions {
		if !now.Before(s.ExpiresAt) {
			continue
		}
		out = append(out, model.SessionSummary{
			ID:         s.ID,
			Username:   s.Username,
			Role:       s.Role,
			IP:         s.IP,
			UserAgent:  s.UserAgent,
			CreatedAt:  s.CreatedAt,
			LastSeenAt: s.LastSeenAt,
			ExpiresAt:  s.ExpiresAt,
			Current:    curHash != "" && s.TokenHash == curHash,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *Manager) RevokeSession(sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	for hash, s := range m.sessions {
		if s.ID == sessionID {
			delete(m.sessions, hash)
			return m.saveSessionsLocked()
		}
	}
	return store.ErrNotFound
}

func (m *Manager) RevokeOtherSessions(currentRawToken string) (int, error) {
	if currentRawToken == "" {
		return 0, ErrUnauthorized
	}
	curHash := sha256Hex(currentRawToken)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	removed := 0
	for hash := range m.sessions {
		if hash != curHash {
			delete(m.sessions, hash)
			removed++
		}
	}
	if err := m.saveSessionsLocked(); err != nil {
		return 0, err
	}
	return removed, nil
}

func (m *Manager) revokeUserSessionsLocked(username, keepHash string) {
	for hash, s := range m.sessions {
		if s.Username == username && hash != keepHash {
			delete(m.sessions, hash)
		}
	}
}

// ---- TOTP ----

func (m *Manager) BeginTOTPSetup(issuer string) (secret, otpauthURL string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		return "", "", ErrNotInitialized
	}
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	m.admin.TOTPPending = secret
	if err := m.saveAdminLocked(); err != nil {
		return "", "", err
	}
	if issuer == "" {
		issuer = "Keel"
	}
	label := url.PathEscape(issuer + ":" + m.admin.Username)
	otpauthURL = fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&digits=6&period=30",
		label, url.QueryEscape(secret), url.QueryEscape(issuer))
	return secret, otpauthURL, nil
}

// EnableTOTP activates TOTP after verifying a valid code and revokes all other sessions.
func (m *Manager) EnableTOTP(code string, keepRawSession ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		return ErrNotInitialized
	}
	if m.admin.TOTPPending == "" {
		return errors.New("totp setup has not been started")
	}
	if !VerifyTOTP(m.admin.TOTPPending, code, time.Now()) {
		return ErrInvalidTOTP
	}
	m.admin.TOTPSecret = m.admin.TOTPPending
	m.admin.TOTPPending = ""
	m.admin.TOTPEnabled = true
	m.admin.LastTOTPStep = 0
	if err := m.saveAdminLocked(); err != nil {
		return err
	}
	keepHash := ""
	if len(keepRawSession) > 0 && keepRawSession[0] != "" {
		keepHash = sha256Hex(keepRawSession[0])
	}
	m.revokeUserSessionsLocked(m.admin.Username, keepHash)
	return m.saveSessionsLocked()
}

// DisableTOTP disables TOTP after verifying a valid code and revokes all other sessions.
func (m *Manager) DisableTOTP(code string, keepRawSession ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		return ErrNotInitialized
	}
	if !m.admin.TOTPEnabled {
		return nil
	}
	if !VerifyTOTP(m.admin.TOTPSecret, code, time.Now()) {
		return ErrInvalidTOTP
	}
	m.admin.TOTPSecret = ""
	m.admin.TOTPPending = ""
	m.admin.TOTPEnabled = false
	m.admin.LastTOTPStep = 0
	if err := m.saveAdminLocked(); err != nil {
		return err
	}
	keepHash := ""
	if len(keepRawSession) > 0 && keepRawSession[0] != "" {
		keepHash = sha256Hex(keepRawSession[0])
	}
	m.revokeUserSessionsLocked(m.admin.Username, keepHash)
	return m.saveSessionsLocked()
}

// ---- API Tokens (in-memory cache, debounced LastUsedAt flush, optional expiry) ----

func (m *Manager) CreateAPIToken(name, scope string) (model.APIToken, string, error) {
	return m.CreateAPITokenWithExpiry(name, scope, 0)
}

func (m *Manager) CreateAPITokenWithExpiry(name, scope string, ttl time.Duration) (model.APIToken, string, error) {
	if strings.TrimSpace(name) == "" {
		return model.APIToken{}, "", errors.New("token name is required")
	}
	if err := model.ValidateScope(scope); err != nil {
		return model.APIToken{}, "", err
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return model.APIToken{}, "", err
	}
	raw := "keel_" + base64.RawURLEncoding.EncodeToString(buf[:])
	now := time.Now().UTC()
	var exp *time.Time
	if ttl > 0 {
		t := now.Add(ttl)
		exp = &t
	}
	hash := sha256Hex(raw)
	rec := &tokenRecord{
		ID:        store.NewID("tok"),
		Name:      strings.TrimSpace(name),
		Prefix:    raw[:12],
		HashHex:   hash,
		Scope:     scope,
		CreatedAt: now,
		ExpiresAt: exp,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	m.tokens[hash] = rec
	if err := m.saveTokensLocked(); err != nil {
		delete(m.tokens, hash)
		return model.APIToken{}, "", err
	}
	return toPublicToken(*rec), raw, nil
}

func (m *Manager) ListAPITokens() []model.APIToken {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	out := make([]model.APIToken, 0, len(m.tokens))
	for _, t := range m.tokens {
		out = append(out, toPublicToken(*t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *Manager) RevokeAPIToken(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	for hash, t := range m.tokens {
		if t.ID == id {
			delete(m.tokens, hash)
			return m.saveTokensLocked()
		}
	}
	return store.ErrNotFound
}

func (m *Manager) RevokeAllTokens() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	m.tokens = make(map[string]*tokenRecord)
	return m.saveTokensLocked()
}

// ValidateAPIToken validates against the in-memory cache with zero per-request fsync.
// LastUsedAt is debounced and flushed to disk at most once per tokenFlushInterval.
func (m *Manager) ValidateAPIToken(raw string) (Identity, bool) {
	if !strings.HasPrefix(raw, "keel_") {
		return Identity{}, false
	}
	gotHash := sha256Hex(raw)
	now := time.Now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked()
	t, ok := m.tokens[gotHash]
	if !ok || subtle.ConstantTimeCompare([]byte(t.HashHex), []byte(gotHash)) != 1 {
		return Identity{}, false
	}
	if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
		delete(m.tokens, gotHash)
		_ = m.saveTokensLocked()
		return Identity{}, false
	}
	tCopy := now
	t.LastUsedAt = &tCopy
	m.tokensDirty = true
	if now.Sub(m.lastFlush) >= tokenFlushInterval {
		_ = m.saveTokensLocked()
	}
	return Identity{
		Kind:      "token",
		TokenID:   t.ID,
		TokenName: t.Name,
		Scope:     t.Scope,
	}, true
}

// ---- Scope Matrix ----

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

// ---- Bounded Login Guard ----

type loginAttempt struct {
	failures    int
	lastFail    time.Time
	lockedUntil time.Time
}

// LoginGuard provides bounded-memory per-IP brute-force lockout with exponential backoff.
type LoginGuard struct {
	mu         sync.Mutex
	maxEntries int
	entries    map[string]loginAttempt
}

func NewLoginGuard(maxEntries int) *LoginGuard {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &LoginGuard{
		maxEntries: maxEntries,
		entries:    make(map[string]loginAttempt),
	}
}

func (g *LoginGuard) Allow(key string) (bool, time.Duration) {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	ent, ok := g.entries[key]
	if !ok {
		return true, 0
	}
	if !ent.lockedUntil.IsZero() && now.Before(ent.lockedUntil) {
		return false, time.Until(ent.lockedUntil)
	}
	if now.Sub(ent.lastFail) > 15*time.Minute {
		delete(g.entries, key)
	}
	return true, 0
}

func (g *LoginGuard) RecordFailure(key string) time.Duration {
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.entries) >= g.maxEntries {
		g.sweepLocked(now)
	}
	ent := g.entries[key]
	if now.Sub(ent.lastFail) > 15*time.Minute {
		ent.failures = 0
		ent.lockedUntil = time.Time{}
	}
	ent.failures++
	ent.lastFail = now
	var lockout time.Duration
	if ent.failures >= 5 {
		shift := ent.failures - 5
		if shift > 6 {
			shift = 6
		}
		lockout = min(15*time.Second<<shift, 15*time.Minute)
		ent.lockedUntil = now.Add(lockout)
	}
	g.entries[key] = ent
	return lockout
}

func (g *LoginGuard) RecordSuccess(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.entries, key)
}

func (g *LoginGuard) sweepLocked(now time.Time) {
	for k, e := range g.entries {
		if now.Sub(e.lastFail) > 15*time.Minute && now.After(e.lockedUntil) {
			delete(g.entries, k)
		}
	}
	if len(g.entries) < g.maxEntries {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	for k, e := range g.entries {
		if oldestKey == "" || e.lastFail.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.lastFail
		}
	}
	if oldestKey != "" {
		delete(g.entries, oldestKey)
	}
}

// ---- TOTP & PBKDF2 ----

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
	_, ok := verifyTOTPStep(secret, code, at)
	return ok
}

func verifyTOTPStep(secret, code string, at time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		ts := at.Add(delta)
		want, err := GenerateTOTPCode(secret, ts)
		if err == nil && subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return ts.Unix() / 30, true
		}
	}
	return 0, false
}

// PBKDF2SHA256 implements RFC 2898 PBKDF2 using pure stdlib HMAC-SHA256.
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

// ---- Persistence helpers (called with mu held) ----

func (m *Manager) createSessionLocked(username, role, ip, ua string) (string, Identity, error) {
	var rawBuf, csrfBuf [32]byte
	if _, err := rand.Read(rawBuf[:]); err != nil {
		return "", Identity{}, err
	}
	if _, err := rand.Read(csrfBuf[:]); err != nil {
		return "", Identity{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(rawBuf[:])
	csrf := base64.RawURLEncoding.EncodeToString(csrfBuf[:])
	hash := sha256Hex(raw)
	now := time.Now().UTC()
	for h, s := range m.sessions {
		if !now.Before(s.ExpiresAt) {
			delete(m.sessions, h)
		}
	}
	if role == "" {
		role = model.RoleAdmin
	}
	rec := &sessionRecord{
		ID:         store.NewID("ses"),
		TokenHash:  hash,
		Username:   username,
		Role:       role,
		CSRFToken:  csrf,
		IP:         ip,
		UserAgent:  ua,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(m.sessionTTL),
	}
	m.sessions[hash] = rec
	if err := m.saveSessionsLocked(); err != nil {
		delete(m.sessions, hash)
		return "", Identity{}, err
	}
	return raw, Identity{
		Kind:      "session",
		SessionID: rec.ID,
		Username:  username,
		Role:      role,
		Scope:     RoleToScope(role),
		CSRFToken: csrf,
	}, nil
}

func (m *Manager) saveAdminLocked() error {
	raw, err := json.MarshalIndent(m.admin, "", "  ")
	if err != nil {
		return err
	}
	return m.store.WritePrivate(adminRelPath, string(raw)+"\n")
}

func (m *Manager) saveUsersLocked() error {
	list := make([]userRecord, 0, len(m.users))
	for _, u := range m.users {
		list = append(list, *u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return m.store.WritePrivate(usersRelPath, string(raw)+"\n")
}

func (m *Manager) saveSessionsLocked() error {
	list := make([]sessionRecord, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, *s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return m.store.WritePrivate(sessionsRelPath, string(raw)+"\n")
}

func (m *Manager) saveTokensLocked() error {
	list := make([]tokenRecord, 0, len(m.tokens))
	for _, t := range m.tokens {
		list = append(list, *t)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := m.store.WritePrivate(tokensRelPath, string(raw)+"\n"); err != nil {
		return err
	}
	m.tokensDirty = false
	m.lastFlush = time.Now().UTC()
	return nil
}

func toPublicToken(t tokenRecord) model.APIToken {
	return model.APIToken{
		ID:         t.ID,
		Name:       t.Name,
		Prefix:     t.Prefix,
		Scope:      t.Scope,
		CreatedAt:  t.CreatedAt,
		ExpiresAt:  t.ExpiresAt,
		LastUsedAt: t.LastUsedAt,
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
