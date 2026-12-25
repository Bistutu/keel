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
	"sync/atomic"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

const (
	adminRelPath    = "auth/admin.json"
	usersRelPath    = "auth/users.json"
	sessionsRelPath = "auth/sessions.json"
	tokensRelPath   = "auth/tokens.json"

	pbkdf2Iterations     = 210_000
	defaultSessionTTL    = 24 * time.Hour
	defaultIdleTTL       = 2 * time.Hour
	tokenFlushInterval   = 60 * time.Second
	sessionSweepInterval = 5 * time.Minute
)

var pbkdf2IterOverride atomic.Int64

// SetPBKDF2IterationsForTest overrides the PBKDF2 iteration count for faster tests
// and returns a restore function. Production defaults to 210_000 iterations.
func SetPBKDF2IterationsForTest(n int) (restore func()) {
	if n < 1 {
		n = 1
	}
	prev := pbkdf2IterOverride.Swap(int64(n))
	return func() {
		pbkdf2IterOverride.Store(prev)
	}
}

func currentPBKDF2Iterations() int {
	if v := pbkdf2IterOverride.Load(); v > 0 {
		return int(v)
	}
	return pbkdf2Iterations
}

func minVerifyPBKDF2Iterations() int {
	minIters := 10_000
	if v := pbkdf2IterOverride.Load(); v > 0 && int(v) < minIters {
		minIters = int(v)
	}
	return minIters
}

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
	hashSum    [32]byte   `json:"-"`
	Scope      string     `json:"scope"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// Manager caches auth records in memory for zero-fsync hot-path validation,
// runs PBKDF2 outside locks, serializes durable writes via persistMu outside m.mu,
// guards against TOTP replays, and supports RBAC users.
type Manager struct {
	persistMu sync.Mutex // outer lock: serializes durable disk snapshots outside m.mu

	loaded               atomic.Bool
	lastSessionSweepUnix atomic.Int64

	mu            sync.RWMutex
	store         *store.Store
	clock         func() time.Time
	admin         *adminRecord
	users         map[string]*userRecord
	sessions      map[[32]byte]*sessionRecord
	tokens        map[[32]byte]*tokenRecord
	tokensDirty   bool
	lastFlush     time.Time
	sessionTTL    time.Duration
	idleTTL       time.Duration
	adminGen      uint64
	adminDiskGen  uint64
	usersGen      uint64
	usersDiskGen  uint64
	sessionsGen   uint64
	sessionsDisk  uint64
	tokensGen     uint64
	tokensDiskGen uint64
}

func New(st *store.Store) *Manager {
	return &Manager{
		store:      st,
		users:      make(map[string]*userRecord),
		sessions:   make(map[[32]byte]*sessionRecord),
		tokens:     make(map[[32]byte]*tokenRecord),
		sessionTTL: defaultSessionTTL,
		idleTTL:    defaultIdleTTL,
	}
}

func (m *Manager) now() time.Time {
	if m.clock != nil {
		return m.clock().UTC()
	}
	return time.Now().UTC()
}

// Close flushes debounced token LastUsedAt timestamps to disk.
func (m *Manager) Close() error {
	return m.flushTokens()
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

func (m *Manager) isSessionExpiredLocked(s *sessionRecord, now time.Time) bool {
	return !now.Before(s.ExpiresAt) || (m.idleTTL > 0 && !s.LastSeenAt.IsZero() && now.Sub(s.LastSeenAt) > m.idleTTL)
}

func (m *Manager) ensureLoadedLocked() {
	if m.loaded.Load() {
		return
	}
	now := m.now()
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
	m.sessions = make(map[[32]byte]*sessionRecord)
	if raw, err := m.store.ReadPrivate(sessionsRelPath); err == nil {
		var list []sessionRecord
		if json.Unmarshal([]byte(raw), &list) == nil {
			for i := range list {
				s := list[i]
				if !m.isSessionExpiredLocked(&s, now) {
					if key, ok := decodeSHA256Hex(s.TokenHash); ok {
						m.sessions[key] = &s
					}
				}
			}
		}
	}
	m.tokens = make(map[[32]byte]*tokenRecord)
	if raw, err := m.store.ReadPrivate(tokensRelPath); err == nil {
		var list []tokenRecord
		if json.Unmarshal([]byte(raw), &list) == nil {
			for i := range list {
				t := list[i]
				if key, ok := decodeSHA256Hex(t.HashHex); ok {
					t.hashSum = key
					m.tokens[key] = &t
				}
			}
		}
	}
	m.lastFlush = now
	m.lastSessionSweepUnix.Store(now.UnixNano())
	m.loaded.Store(true)
}

func (m *Manager) ensureLoaded() {
	if m.loaded.Load() {
		return
	}
	m.mu.Lock()
	m.ensureLoadedLocked()
	m.mu.Unlock()
}

func (m *Manager) IsInitialized() bool {
	m.ensureLoaded()
	m.mu.RLock()
	defer m.mu.RUnlock()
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

	m.ensureLoaded()
	m.mu.RLock()
	already := m.admin != nil
	m.mu.RUnlock()
	if already {
		return model.UserSummary{}, "", Identity{}, ErrAlreadyInitialized
	}

	// Compute expensive PBKDF2 outside all locks.
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return model.UserSummary{}, "", Identity{}, err
	}
	iters := currentPBKDF2Iterations()
	hash := pbkdf2SHA256([]byte(password), salt[:], iters, 32)
	rec := adminRecord{
		Username:   username,
		SaltHex:    hex.EncodeToString(salt[:]),
		HashHex:    hex.EncodeToString(hash),
		Iterations: iters,
		CreatedAt:  m.now(),
	}

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin != nil {
		m.mu.Unlock()
		return model.UserSummary{}, "", Identity{}, ErrAlreadyInitialized
	}
	m.admin = &rec
	snap, gen := m.snapshotAdminLocked()
	m.mu.Unlock()

	if err := m.writeAdminSnapshot(snap, gen); err != nil {
		m.mu.Lock()
		m.admin = nil
		m.adminGen++
		m.mu.Unlock()
		return model.UserSummary{}, "", Identity{}, err
	}
	rawSess, id, err := m.createSessionPersistHeld(rec.Username, model.RoleAdmin, "", "")
	if err != nil {
		return model.UserSummary{}, "", Identity{}, err
	}
	return model.UserSummary{Username: rec.Username, Role: model.RoleAdmin, TOTPEnabled: false, CreatedAt: rec.CreatedAt}, rawSess, id, nil
}

func (m *Manager) UserSummary() (model.UserSummary, error) {
	m.ensureLoaded()
	m.mu.RLock()
	defer m.mu.RUnlock()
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

	m.ensureLoaded()
	m.mu.RLock()
	if m.admin == nil {
		m.mu.RUnlock()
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
	m.mu.RUnlock()

	salt, _ := hex.DecodeString(saltHex)
	wantHash, _ := hex.DecodeString(hashHex)
	if iters < minVerifyPBKDF2Iterations() {
		iters = currentPBKDF2Iterations()
	}
	gotHash := pbkdf2SHA256([]byte(password), salt, iters, len(wantHash))
	passMatch := subtle.ConstantTimeCompare(gotHash, wantHash) == 1

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		m.mu.Unlock()
		return "", Identity{}, ErrNotInitialized
	}
	if !isAdmin {
		u, ok := m.users[username]
		if !ok || !passMatch {
			m.mu.Unlock()
			return "", Identity{}, ErrInvalidCredentials
		}
		uName, uRole := u.Username, u.Role
		m.mu.Unlock()
		return m.createSessionPersistHeld(uName, uRole, ip, userAgent)
	}
	if !passMatch {
		m.mu.Unlock()
		return "", Identity{}, ErrInvalidCredentials
	}
	var adminSnap *adminRecord
	var adminGen uint64
	adminName := m.admin.Username
	if m.admin.TOTPEnabled {
		code := strings.TrimSpace(totpCode)
		if code == "" {
			m.mu.Unlock()
			return "", Identity{}, ErrTOTPRequired
		}
		step, ok := verifyTOTPStep(m.admin.TOTPSecret, code, m.now())
		if !ok {
			m.mu.Unlock()
			return "", Identity{}, ErrInvalidTOTP
		}
		if step <= m.admin.LastTOTPStep {
			m.mu.Unlock()
			return "", Identity{}, ErrTOTPReplayed
		}
		m.admin.LastTOTPStep = step
		snap, gen := m.snapshotAdminLocked()
		adminSnap = &snap
		adminGen = gen
	}
	m.mu.Unlock()

	if adminSnap != nil {
		_ = m.writeAdminSnapshot(*adminSnap, adminGen)
	}
	return m.createSessionPersistHeld(adminName, role, ip, userAgent)
}

func (m *Manager) ValidateSession(rawToken string) (Identity, bool) {
	if rawToken == "" {
		return Identity{}, false
	}
	tokenKey := sha256SumString(rawToken)
	now := m.now()

	m.ensureLoaded()
	m.mu.RLock()
	s, ok := m.sessions[tokenKey]
	if !ok {
		m.mu.RUnlock()
		return Identity{}, false
	}
	expired := m.isSessionExpiredLocked(s, now)
	needTouch := !expired && (s.LastSeenAt.IsZero() || now.Sub(s.LastSeenAt) > time.Minute)
	role := s.Role
	if role == "" {
		role = model.RoleAdmin
	}
	id := Identity{
		Kind:      "session",
		SessionID: s.ID,
		Username:  s.Username,
		Role:      role,
		Scope:     RoleToScope(role),
		CSRFToken: s.CSRFToken,
	}
	m.mu.RUnlock()

	if expired {
		m.persistMu.Lock()
		m.mu.Lock()
		s2, exists := m.sessions[tokenKey]
		stillExpired := exists && m.isSessionExpiredLocked(s2, now)
		var snap []sessionRecord
		var gen uint64
		if stillExpired {
			delete(m.sessions, tokenKey)
			snap, gen = m.snapshotSessionsLocked()
		}
		m.mu.Unlock()
		if stillExpired {
			_ = m.writeSessionsSnapshot(snap, gen)
		}
		m.persistMu.Unlock()
		return Identity{}, false
	}
	if needTouch {
		m.mu.Lock()
		if s2, exists := m.sessions[tokenKey]; exists {
			if s2.LastSeenAt.IsZero() || now.Sub(s2.LastSeenAt) > time.Minute {
				s2.LastSeenAt = now
			}
		}
		m.mu.Unlock()
	}

	// Throttled periodic sweep prevents dead sessions from accumulating over 10h+ uptime.
	nowNs := now.UnixNano()
	lastSweep := m.lastSessionSweepUnix.Load()
	if nowNs-lastSweep >= int64(sessionSweepInterval) && m.lastSessionSweepUnix.CompareAndSwap(lastSweep, nowNs) {
		m.PurgeExpired()
	}
	return id, true
}

// PurgeExpired removes all expired (absolute or idle) sessions and expired API tokens
// from memory and persists updated snapshots if any entries were pruned.
func (m *Manager) PurgeExpired() int {
	m.ensureLoaded()
	now := m.now()

	// Lock-free write-avoidance fast path when nothing has expired.
	m.mu.RLock()
	hasExpired := false
	for _, s := range m.sessions {
		if m.isSessionExpiredLocked(s, now) {
			hasExpired = true
			break
		}
	}
	if !hasExpired {
		for _, t := range m.tokens {
			if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
				hasExpired = true
				break
			}
		}
	}
	m.mu.RUnlock()
	m.lastSessionSweepUnix.Store(now.UnixNano())
	if !hasExpired {
		return 0
	}

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	removedSess := 0
	for key, s := range m.sessions {
		if m.isSessionExpiredLocked(s, now) {
			delete(m.sessions, key)
			removedSess++
		}
	}
	removedTok := 0
	for key, t := range m.tokens {
		if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
			delete(m.tokens, key)
			removedTok++
		}
	}
	var (
		sessSnap []sessionRecord
		sessGen  uint64
		tokSnap  []tokenRecord
		tokGen   uint64
	)
	if removedSess > 0 {
		sessSnap, sessGen = m.snapshotSessionsLocked()
	}
	if removedTok > 0 {
		tokSnap, tokGen = m.snapshotTokensLocked()
	}
	m.mu.Unlock()

	if removedSess > 0 {
		_ = m.writeSessionsSnapshot(sessSnap, sessGen)
	}
	if removedTok > 0 {
		_ = m.writeTokensSnapshot(tokSnap, tokGen)
	}
	return removedSess + removedTok
}

func (m *Manager) Logout(rawToken string) error {
	if rawToken == "" {
		return nil
	}
	tokenKey := sha256SumString(rawToken)
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if _, ok := m.sessions[tokenKey]; !ok {
		m.mu.Unlock()
		return nil
	}
	delete(m.sessions, tokenKey)
	snap, gen := m.snapshotSessionsLocked()
	m.mu.Unlock()
	return m.writeSessionsSnapshot(snap, gen)
}

// ChangePassword rotates the primary admin password and revokes all other active sessions.
func (m *Manager) ChangePassword(currentPass, newPass string, keepRawSession ...string) error {
	if len(newPass) < 8 || len(newPass) > 128 {
		return errors.New("new password must be 8-128 characters")
	}
	m.ensureLoaded()
	m.mu.RLock()
	if m.admin == nil {
		m.mu.RUnlock()
		return ErrNotInitialized
	}
	saltHex, hashHex, iters := m.admin.SaltHex, m.admin.HashHex, m.admin.Iterations
	m.mu.RUnlock()

	salt, _ := hex.DecodeString(saltHex)
	wantHash, _ := hex.DecodeString(hashHex)
	if iters < minVerifyPBKDF2Iterations() {
		iters = currentPBKDF2Iterations()
	}
	gotHash := pbkdf2SHA256([]byte(currentPass), salt, iters, len(wantHash))
	if subtle.ConstantTimeCompare(gotHash, wantHash) != 1 {
		return ErrInvalidCredentials
	}
	var newSalt [16]byte
	if _, err := rand.Read(newSalt[:]); err != nil {
		return err
	}
	newIters := currentPBKDF2Iterations()
	newHash := pbkdf2SHA256([]byte(newPass), newSalt[:], newIters, 32)

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		m.mu.Unlock()
		return ErrNotInitialized
	}
	prev := *m.admin
	m.admin.SaltHex = hex.EncodeToString(newSalt[:])
	m.admin.HashHex = hex.EncodeToString(newHash)
	m.admin.Iterations = newIters
	adminSnap, adminGen := m.snapshotAdminLocked()
	adminName := m.admin.Username
	m.mu.Unlock()

	if err := m.writeAdminSnapshot(adminSnap, adminGen); err != nil {
		m.mu.Lock()
		*m.admin = prev
		m.adminGen++
		m.mu.Unlock()
		return err
	}
	var keepKey [32]byte
	hasKeep := false
	if len(keepRawSession) > 0 && keepRawSession[0] != "" {
		keepKey = sha256SumString(keepRawSession[0])
		hasKeep = true
	}
	m.mu.Lock()
	m.revokeUserSessionsLocked(adminName, keepKey, hasKeep)
	sessSnap, sessGen := m.snapshotSessionsLocked()
	m.mu.Unlock()
	return m.writeSessionsSnapshot(sessSnap, sessGen)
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
	newIters := currentPBKDF2Iterations()
	newHash := pbkdf2SHA256([]byte(newPass), newSalt[:], newIters, 32)

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin != nil && (username == "" || username == m.admin.Username) {
		prev := *m.admin
		m.admin.SaltHex = hex.EncodeToString(newSalt[:])
		m.admin.HashHex = hex.EncodeToString(newHash)
		m.admin.Iterations = newIters
		adminSnap, adminGen := m.snapshotAdminLocked()
		adminName := m.admin.Username
		m.mu.Unlock()

		if err := m.writeAdminSnapshot(adminSnap, adminGen); err != nil {
			m.mu.Lock()
			*m.admin = prev
			m.adminGen++
			m.mu.Unlock()
			return err
		}
		m.mu.Lock()
		m.revokeUserSessionsLocked(adminName, [32]byte{}, false)
		sessSnap, sessGen := m.snapshotSessionsLocked()
		m.mu.Unlock()
		return m.writeSessionsSnapshot(sessSnap, sessGen)
	}
	u, ok := m.users[username]
	if !ok {
		m.mu.Unlock()
		return store.ErrNotFound
	}
	prevUser := *u
	u.SaltHex = hex.EncodeToString(newSalt[:])
	u.HashHex = hex.EncodeToString(newHash)
	u.Iterations = newIters
	uName := u.Username
	usersSnap, usersGen := m.snapshotUsersLocked()
	m.mu.Unlock()

	if err := m.writeUsersSnapshot(usersSnap, usersGen); err != nil {
		m.mu.Lock()
		*u = prevUser
		m.usersGen++
		m.mu.Unlock()
		return err
	}
	m.mu.Lock()
	m.revokeUserSessionsLocked(uName, [32]byte{}, false)
	sessSnap, sessGen := m.snapshotSessionsLocked()
	m.mu.Unlock()
	return m.writeSessionsSnapshot(sessSnap, sessGen)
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
	iters := currentPBKDF2Iterations()
	hash := pbkdf2SHA256([]byte(password), salt[:], iters, 32)

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if (m.admin != nil && m.admin.Username == username) || m.users[username] != nil {
		m.mu.Unlock()
		return model.UserSummary{}, ErrUserExists
	}
	u := &userRecord{
		Username:   username,
		Role:       role,
		SaltHex:    hex.EncodeToString(salt[:]),
		HashHex:    hex.EncodeToString(hash),
		Iterations: iters,
		CreatedAt:  m.now(),
	}
	m.users[username] = u
	snap, gen := m.snapshotUsersLocked()
	m.mu.Unlock()

	if err := m.writeUsersSnapshot(snap, gen); err != nil {
		m.mu.Lock()
		delete(m.users, username)
		m.usersGen++
		m.mu.Unlock()
		return model.UserSummary{}, err
	}
	return model.UserSummary{Username: u.Username, Role: u.Role, CreatedAt: u.CreatedAt}, nil
}

func (m *Manager) ListUsers() []model.UserSummary {
	m.ensureLoaded()
	m.mu.RLock()
	defer m.mu.RUnlock()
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
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if _, ok := m.users[username]; !ok {
		m.mu.Unlock()
		return store.ErrNotFound
	}
	delete(m.users, username)
	m.revokeUserSessionsLocked(username, [32]byte{}, false)
	sessSnap, sessGen := m.snapshotSessionsLocked()
	usersSnap, usersGen := m.snapshotUsersLocked()
	m.mu.Unlock()

	_ = m.writeSessionsSnapshot(sessSnap, sessGen)
	return m.writeUsersSnapshot(usersSnap, usersGen)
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
	m.ensureLoaded()
	var curKey [32]byte
	hasCur := false
	if currentRawToken != "" {
		curKey = sha256SumString(currentRawToken)
		hasCur = true
	}
	now := m.now()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.SessionSummary, 0, len(m.sessions))
	for key, s := range m.sessions {
		if m.isSessionExpiredLocked(s, now) {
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
			Current:    hasCur && key == curKey,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *Manager) RevokeSession(sessionID string) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	for key, s := range m.sessions {
		if s.ID == sessionID {
			delete(m.sessions, key)
			snap, gen := m.snapshotSessionsLocked()
			m.mu.Unlock()
			return m.writeSessionsSnapshot(snap, gen)
		}
	}
	m.mu.Unlock()
	return store.ErrNotFound
}

func (m *Manager) RevokeOtherSessions(currentRawToken string) (int, error) {
	if currentRawToken == "" {
		return 0, ErrUnauthorized
	}
	curKey := sha256SumString(currentRawToken)
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	removed := 0
	for key := range m.sessions {
		if key != curKey {
			delete(m.sessions, key)
			removed++
		}
	}
	snap, gen := m.snapshotSessionsLocked()
	m.mu.Unlock()

	if err := m.writeSessionsSnapshot(snap, gen); err != nil {
		return 0, err
	}
	return removed, nil
}

func (m *Manager) revokeUserSessionsLocked(username string, keepKey [32]byte, hasKeep bool) {
	for key, s := range m.sessions {
		if s.Username == username && (!hasKeep || key != keepKey) {
			delete(m.sessions, key)
		}
	}
}

// ---- TOTP ----

func (m *Manager) BeginTOTPSetup(issuer string) (secret, otpauthURL string, err error) {
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	secret = base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		m.mu.Unlock()
		return "", "", ErrNotInitialized
	}
	prevPending := m.admin.TOTPPending
	adminUser := m.admin.Username
	m.admin.TOTPPending = secret
	snap, gen := m.snapshotAdminLocked()
	m.mu.Unlock()

	if err := m.writeAdminSnapshot(snap, gen); err != nil {
		m.mu.Lock()
		if m.admin != nil {
			m.admin.TOTPPending = prevPending
			m.adminGen++
		}
		m.mu.Unlock()
		return "", "", err
	}
	if issuer == "" {
		issuer = "Keel"
	}
	label := url.PathEscape(issuer + ":" + adminUser)
	otpauthURL = fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&digits=6&period=30",
		label, url.QueryEscape(secret), url.QueryEscape(issuer))
	return secret, otpauthURL, nil
}

// EnableTOTP activates TOTP after verifying a valid code and revokes all other sessions.
func (m *Manager) EnableTOTP(code string, keepRawSession ...string) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		m.mu.Unlock()
		return ErrNotInitialized
	}
	if m.admin.TOTPPending == "" {
		m.mu.Unlock()
		return errors.New("totp setup has not been started")
	}
	if !VerifyTOTP(m.admin.TOTPPending, code, m.now()) {
		m.mu.Unlock()
		return ErrInvalidTOTP
	}
	prev := *m.admin
	m.admin.TOTPSecret = m.admin.TOTPPending
	m.admin.TOTPPending = ""
	m.admin.TOTPEnabled = true
	m.admin.LastTOTPStep = 0
	adminName := m.admin.Username
	adminSnap, adminGen := m.snapshotAdminLocked()
	m.mu.Unlock()

	if err := m.writeAdminSnapshot(adminSnap, adminGen); err != nil {
		m.mu.Lock()
		*m.admin = prev
		m.adminGen++
		m.mu.Unlock()
		return err
	}
	var keepKey [32]byte
	hasKeep := false
	if len(keepRawSession) > 0 && keepRawSession[0] != "" {
		keepKey = sha256SumString(keepRawSession[0])
		hasKeep = true
	}
	m.mu.Lock()
	m.revokeUserSessionsLocked(adminName, keepKey, hasKeep)
	sessSnap, sessGen := m.snapshotSessionsLocked()
	m.mu.Unlock()
	return m.writeSessionsSnapshot(sessSnap, sessGen)
}

// DisableTOTP disables TOTP after verifying a valid code and revokes all other sessions.
func (m *Manager) DisableTOTP(code string, keepRawSession ...string) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	if m.admin == nil {
		m.mu.Unlock()
		return ErrNotInitialized
	}
	if !m.admin.TOTPEnabled {
		m.mu.Unlock()
		return nil
	}
	if !VerifyTOTP(m.admin.TOTPSecret, code, m.now()) {
		m.mu.Unlock()
		return ErrInvalidTOTP
	}
	prev := *m.admin
	m.admin.TOTPSecret = ""
	m.admin.TOTPPending = ""
	m.admin.TOTPEnabled = false
	m.admin.LastTOTPStep = 0
	adminName := m.admin.Username
	adminSnap, adminGen := m.snapshotAdminLocked()
	m.mu.Unlock()

	if err := m.writeAdminSnapshot(adminSnap, adminGen); err != nil {
		m.mu.Lock()
		*m.admin = prev
		m.adminGen++
		m.mu.Unlock()
		return err
	}
	var keepKey [32]byte
	hasKeep := false
	if len(keepRawSession) > 0 && keepRawSession[0] != "" {
		keepKey = sha256SumString(keepRawSession[0])
		hasKeep = true
	}
	m.mu.Lock()
	m.revokeUserSessionsLocked(adminName, keepKey, hasKeep)
	sessSnap, sessGen := m.snapshotSessionsLocked()
	m.mu.Unlock()
	return m.writeSessionsSnapshot(sessSnap, sessGen)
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
	now := m.now()
	var exp *time.Time
	if ttl > 0 {
		t := now.Add(ttl)
		exp = &t
	}
	hashKey := sha256SumString(raw)
	rec := &tokenRecord{
		ID:        store.NewID("tok"),
		Name:      strings.TrimSpace(name),
		Prefix:    raw[:12],
		HashHex:   hex.EncodeToString(hashKey[:]),
		hashSum:   hashKey,
		Scope:     scope,
		CreatedAt: now,
		ExpiresAt: exp,
	}

	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	m.tokens[hashKey] = rec
	snap, gen := m.snapshotTokensLocked()
	m.mu.Unlock()

	if err := m.writeTokensSnapshot(snap, gen); err != nil {
		m.mu.Lock()
		delete(m.tokens, hashKey)
		m.tokensGen++
		m.mu.Unlock()
		return model.APIToken{}, "", err
	}
	return toPublicToken(*rec), raw, nil
}

func (m *Manager) ListAPITokens() []model.APIToken {
	m.ensureLoaded()
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.APIToken, 0, len(m.tokens))
	for _, t := range m.tokens {
		out = append(out, toPublicToken(*t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *Manager) RevokeAPIToken(id string) error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	for key, t := range m.tokens {
		if t.ID == id {
			delete(m.tokens, key)
			snap, gen := m.snapshotTokensLocked()
			m.mu.Unlock()
			return m.writeTokensSnapshot(snap, gen)
		}
	}
	m.mu.Unlock()
	return store.ErrNotFound
}

func (m *Manager) RevokeAllTokens() error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.Lock()
	m.ensureLoadedLocked()
	m.tokens = make(map[[32]byte]*tokenRecord)
	snap, gen := m.snapshotTokensLocked()
	m.mu.Unlock()
	return m.writeTokensSnapshot(snap, gen)
}

// ValidateAPIToken validates against the in-memory cache under RLock with zero per-request fsync
// and zero-allocation [32]byte SHA-256 key lookup.
// LastUsedAt updates are throttled to once per minute and flushed outside m.mu.
func (m *Manager) ValidateAPIToken(raw string) (Identity, bool) {
	if !strings.HasPrefix(raw, "keel_") {
		return Identity{}, false
	}
	gotKey := sha256SumString(raw)
	now := m.now()

	m.ensureLoaded()
	m.mu.RLock()
	t, ok := m.tokens[gotKey]
	if !ok || subtle.ConstantTimeCompare(t.hashSum[:], gotKey[:]) != 1 {
		m.mu.RUnlock()
		return Identity{}, false
	}
	expired := t.ExpiresAt != nil && !now.Before(*t.ExpiresAt)
	needTouch := !expired && (t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) > time.Minute)
	needFlush := !expired && (m.tokensDirty || needTouch) && now.Sub(m.lastFlush) >= tokenFlushInterval
	id := Identity{
		Kind:      "token",
		TokenID:   t.ID,
		TokenName: t.Name,
		Scope:     t.Scope,
	}
	m.mu.RUnlock()

	if expired {
		m.persistMu.Lock()
		m.mu.Lock()
		t2, exists := m.tokens[gotKey]
		stillExpired := exists && t2.ExpiresAt != nil && !now.Before(*t2.ExpiresAt)
		var snap []tokenRecord
		var gen uint64
		if stillExpired {
			delete(m.tokens, gotKey)
			snap, gen = m.snapshotTokensLocked()
		}
		m.mu.Unlock()
		if stillExpired {
			_ = m.writeTokensSnapshot(snap, gen)
		}
		m.persistMu.Unlock()
		return Identity{}, false
	}
	if needTouch {
		m.mu.Lock()
		if t2, exists := m.tokens[gotKey]; exists {
			if t2.LastUsedAt == nil || now.Sub(*t2.LastUsedAt) > time.Minute {
				tCopy := now
				t2.LastUsedAt = &tCopy
				m.tokensDirty = true
				needFlush = needFlush || now.Sub(m.lastFlush) >= tokenFlushInterval
			}
		}
		m.mu.Unlock()
	}
	if needFlush {
		_ = m.flushTokens()
	}
	return id, true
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

// ---- Persistence helpers (lock order: persistMu -> mu; disk I/O runs outside mu) ----

func (m *Manager) createSessionPersistHeld(username, role, ip, ua string) (string, Identity, error) {
	var rawBuf, csrfBuf [32]byte
	if _, err := rand.Read(rawBuf[:]); err != nil {
		return "", Identity{}, err
	}
	if _, err := rand.Read(csrfBuf[:]); err != nil {
		return "", Identity{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(rawBuf[:])
	csrf := base64.RawURLEncoding.EncodeToString(csrfBuf[:])
	hashKey := sha256SumString(raw)
	now := m.now()
	if role == "" {
		role = model.RoleAdmin
	}

	m.mu.Lock()
	rec := &sessionRecord{
		ID:         store.NewID("ses"),
		TokenHash:  hex.EncodeToString(hashKey[:]),
		Username:   username,
		Role:       role,
		CSRFToken:  csrf,
		IP:         ip,
		UserAgent:  ua,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(m.sessionTTL),
	}
	for k, s := range m.sessions {
		if m.isSessionExpiredLocked(s, now) {
			delete(m.sessions, k)
		}
	}
	m.sessions[hashKey] = rec
	m.lastSessionSweepUnix.Store(now.UnixNano())
	snap, gen := m.snapshotSessionsLocked()
	m.mu.Unlock()

	if err := m.writeSessionsSnapshot(snap, gen); err != nil {
		m.mu.Lock()
		delete(m.sessions, hashKey)
		m.sessionsGen++
		m.mu.Unlock()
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

func (m *Manager) snapshotAdminLocked() (adminRecord, uint64) {
	m.adminGen++
	return *m.admin, m.adminGen
}

// Caller must hold m.persistMu and must NOT hold m.mu.
func (m *Manager) writeAdminSnapshot(rec adminRecord, gen uint64) error {
	m.mu.RLock()
	stale := gen <= m.adminDiskGen
	m.mu.RUnlock()
	if stale {
		return nil
	}
	raw, err := json.MarshalIndent(&rec, "", "  ")
	if err != nil {
		return err
	}
	if err := m.store.WritePrivate(adminRelPath, string(raw)+"\n"); err != nil {
		return err
	}
	m.mu.Lock()
	if gen > m.adminDiskGen {
		m.adminDiskGen = gen
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) snapshotUsersLocked() ([]userRecord, uint64) {
	m.usersGen++
	list := make([]userRecord, 0, len(m.users))
	for _, u := range m.users {
		list = append(list, *u)
	}
	return list, m.usersGen
}

// Caller must hold m.persistMu and must NOT hold m.mu.
func (m *Manager) writeUsersSnapshot(list []userRecord, gen uint64) error {
	m.mu.RLock()
	stale := gen <= m.usersDiskGen
	m.mu.RUnlock()
	if stale {
		return nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Username < list[j].Username })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := m.store.WritePrivate(usersRelPath, string(raw)+"\n"); err != nil {
		return err
	}
	m.mu.Lock()
	if gen > m.usersDiskGen {
		m.usersDiskGen = gen
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) snapshotSessionsLocked() ([]sessionRecord, uint64) {
	m.sessionsGen++
	list := make([]sessionRecord, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, *s)
	}
	return list, m.sessionsGen
}

// Caller must hold m.persistMu and must NOT hold m.mu.
func (m *Manager) writeSessionsSnapshot(list []sessionRecord, gen uint64) error {
	m.mu.RLock()
	stale := gen <= m.sessionsDisk
	m.mu.RUnlock()
	if stale {
		return nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := m.store.WritePrivate(sessionsRelPath, string(raw)+"\n"); err != nil {
		return err
	}
	m.mu.Lock()
	if gen > m.sessionsDisk {
		m.sessionsDisk = gen
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) snapshotTokensLocked() ([]tokenRecord, uint64) {
	m.tokensGen++
	list := make([]tokenRecord, 0, len(m.tokens))
	for _, t := range m.tokens {
		list = append(list, *t)
	}
	return list, m.tokensGen
}

// Caller must hold m.persistMu and must NOT hold m.mu.
func (m *Manager) writeTokensSnapshot(list []tokenRecord, gen uint64) error {
	m.mu.RLock()
	stale := gen <= m.tokensDiskGen
	m.mu.RUnlock()
	if stale {
		return nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := m.store.WritePrivate(tokensRelPath, string(raw)+"\n"); err != nil {
		return err
	}
	now := m.now()
	m.mu.Lock()
	if gen > m.tokensDiskGen {
		m.tokensDiskGen = gen
	}
	if m.tokensGen == gen {
		m.tokensDirty = false
	}
	m.lastFlush = now
	m.mu.Unlock()
	return nil
}

func (m *Manager) flushTokens() error {
	m.persistMu.Lock()
	defer m.persistMu.Unlock()

	m.mu.RLock()
	dirty := m.tokensDirty
	m.mu.RUnlock()
	if !dirty {
		return nil
	}
	m.mu.Lock()
	if !m.tokensDirty {
		m.mu.Unlock()
		return nil
	}
	snap, gen := m.snapshotTokensLocked()
	m.mu.Unlock()
	return m.writeTokensSnapshot(snap, gen)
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

func sha256SumString(s string) [32]byte {
	if len(s) <= 128 {
		var buf [128]byte
		n := copy(buf[:], s)
		return sha256.Sum256(buf[:n])
	}
	return sha256.Sum256([]byte(s))
}

func decodeSHA256Hex(h string) ([32]byte, bool) {
	var out [32]byte
	if len(h) != 64 {
		return out, false
	}
	var src [64]byte
	copy(src[:], h)
	n, err := hex.Decode(out[:], src[:])
	return out, err == nil && n == 32
}
