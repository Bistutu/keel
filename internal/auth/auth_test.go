package auth

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

func TestSetupLoginTOTPReplayAndTokens(t *testing.T) {
	defer SetPBKDF2IterationsForTest(1000)()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	m := New(st)
	m.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	defer m.Close()

	if m.IsInitialized() {
		t.Fatal("expected uninitialized")
	}

	_, sess, id, err := m.SetupAdmin("admin", "StrongPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	if id.CSRFToken == "" || sess == "" || id.SessionID == "" {
		t.Fatal("expected session, session_id, and csrf token")
	}
	if _, _, _, err := m.SetupAdmin("other", "StrongPass!2026"); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("expected ErrAlreadyInitialized, got %v", err)
	}
	if _, _, err := m.Login("admin", "wrongpass", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}

	if _, ok := m.ValidateSession(sess); !ok {
		t.Fatal("expected valid session")
	}
	if err := m.Logout(sess); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.ValidateSession(sess); ok {
		t.Fatal("expected invalidated session after logout")
	}

	secret, otpURL, err := m.BeginTOTPSetup("Keel")
	if err != nil || !strings.HasPrefix(otpURL, "otpauth://totp/") {
		t.Fatalf("bad totp setup: %q err=%v", otpURL, err)
	}
	code, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnableTOTP(code); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Login("admin", "StrongPass!2026", ""); !errors.Is(err, ErrTOTPRequired) {
		t.Fatalf("expected ErrTOTPRequired, got %v", err)
	}
	sess2, _, err := m.Login("admin", "StrongPass!2026", code)
	if err != nil {
		t.Fatalf("first login with valid totp failed: %v", err)
	}
	// Replaying the exact same TOTP step must fail.
	if _, _, err := m.Login("admin", "StrongPass!2026", code); !errors.Is(err, ErrTOTPReplayed) {
		t.Fatalf("expected ErrTOTPReplayed on duplicate step, got %v", err)
	}
	// ChangePassword revokes other sessions (keeps none when omitted).
	if err := m.ChangePassword("StrongPass!2026", "NewStrong!2026"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.ValidateSession(sess2); ok {
		t.Fatal("expected old session revoked after password change")
	}

	// Token creation, cache validation, expiry, and revocation.
	pub, raw, err := m.CreateAPIToken("claude-agent", model.ScopeProposeOnly)
	if err != nil || !strings.HasPrefix(raw, "keel_") {
		t.Fatalf("bad token: %v", err)
	}
	tokID, ok := m.ValidateAPIToken(raw)
	if !ok || tokID.Scope != model.ScopeProposeOnly || tokID.TokenID != pub.ID {
		t.Fatalf("unexpected token identity: %+v ok=%v", tokID, ok)
	}
	if err := m.RevokeAPIToken(pub.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.ValidateAPIToken(raw); ok {
		t.Fatal("expected revoked token to fail")
	}

	_, expRaw, err := m.CreateAPITokenWithExpiry("short-lived", model.ScopeReadOnly, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.ValidateAPIToken(expRaw); !ok {
		t.Fatal("expected non-expired token to validate")
	}
	clockMu.Lock()
	now = now.Add(6 * time.Second)
	clockMu.Unlock()
	if _, ok := m.ValidateAPIToken(expRaw); ok {
		t.Fatal("expected expired token to fail")
	}
}

func TestPBKDF2DefaultIterations(t *testing.T) {
	if pbkdf2Iterations != 210_000 {
		t.Fatalf("pbkdf2Iterations constant = %d, want 210000", pbkdf2Iterations)
	}
	if got := currentPBKDF2Iterations(); got != 210_000 {
		t.Fatalf("default currentPBKDF2Iterations() = %d, want 210000", got)
	}
	restore := SetPBKDF2IterationsForTest(500)
	if got := currentPBKDF2Iterations(); got != 500 {
		restore()
		t.Fatalf("overridden currentPBKDF2Iterations() = %d, want 500", got)
	}
	restore()
	if got := currentPBKDF2Iterations(); got != 210_000 {
		t.Fatalf("restored currentPBKDF2Iterations() = %d, want 210000", got)
	}

	// Verify production SetupAdmin persists 210_000 iterations when no test override is active.
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()
	if _, _, _, err := m.SetupAdmin("admin", "ProdPass!2026"); err != nil {
		t.Fatal(err)
	}
	m.mu.RLock()
	gotIters := m.admin.Iterations
	m.mu.RUnlock()
	if gotIters != 210_000 {
		t.Fatalf("admin.Iterations = %d, want 210000", gotIters)
	}
}

func TestPurgeExpiredAndThrottledSweep(t *testing.T) {
	defer SetPBKDF2IterationsForTest(1000)()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	m := New(st)
	m.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	defer m.Close()

	m.SetSessionPolicy(4*time.Hour, 1*time.Hour)
	_, activeSess, _, err := m.SetupAdmin("admin", "AdminPass!2026")
	if err != nil {
		t.Fatal(err)
	}

	// Create 3 idle sessions that will never be refreshed, plus an expiring API token.
	m.persistMu.Lock()
	dead1, _, err := m.createSessionPersistHeld("admin", model.RoleAdmin, "10.0.0.1", "ua1")
	dead2, _, err2 := m.createSessionPersistHeld("admin", model.RoleAdmin, "10.0.0.2", "ua2")
	m.persistMu.Unlock()
	if err != nil || err2 != nil {
		t.Fatalf("create sessions: %v %v", err, err2)
	}
	_, expTok, err := m.CreateAPITokenWithExpiry("temp", model.ScopeReadOnly, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Advance 45m: keep activeSess alive (within 1h idle TTL); expTok is expired.
	clockMu.Lock()
	now = now.Add(45 * time.Minute)
	clockMu.Unlock()
	if _, ok := m.ValidateSession(activeSess); !ok {
		t.Fatal("expected activeSess valid at +45m")
	}
	if purged := m.PurgeExpired(); purged != 0 {
		// Throttled sweep inside ValidateSession already pruned expTok.
		t.Fatalf("expected throttled sweep to have already purged expTok, remaining purged=%d", purged)
	}
	if _, ok := m.ValidateAPIToken(expTok); ok {
		t.Fatal("expected expired API token purged")
	}

	// Advance another 30m (+75m total): dead1 and dead2 exceed 1h idle TTL, activeSess was touched at +45m (30m idle).
	clockMu.Lock()
	now = now.Add(30 * time.Minute)
	clockMu.Unlock()
	if _, ok := m.ValidateSession(activeSess); !ok {
		t.Fatal("expected activeSess valid at +75m")
	}
	// ValidateSession's throttled sweep (interval 5m, elapsed 30m) should have purged dead1 and dead2.
	m.mu.RLock()
	remaining := len(m.sessions)
	m.mu.RUnlock()
	if remaining != 1 {
		t.Fatalf("expected only 1 live session after throttled sweep, got %d", remaining)
	}
	if _, ok := m.ValidateSession(dead1); ok {
		t.Fatal("expected dead1 expired")
	}
	if _, ok := m.ValidateSession(dead2); ok {
		t.Fatal("expected dead2 expired")
	}

	// Advance past absolute 4h TTL and call PurgeExpired explicitly.
	clockMu.Lock()
	now = now.Add(5 * time.Hour)
	clockMu.Unlock()
	if purged := m.PurgeExpired(); purged != 1 {
		t.Fatalf("expected PurgeExpired to remove final expired session, got %d", purged)
	}
	if purged := m.PurgeExpired(); purged != 0 {
		t.Fatalf("expected second PurgeExpired to be no-op, got %d", purged)
	}
}

func TestMultiUserRBACAndLoginGuard(t *testing.T) {
	defer SetPBKDF2IterationsForTest(1000)()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	m := New(st)
	defer m.Close()

	if _, _, _, err := m.SetupAdmin("admin", "AdminPass!2026"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateUser("viewer1", "ViewerPass!2026", model.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, id, err := m.Login("viewer1", "ViewerPass!2026", ""); err != nil || id.Scope != model.ScopeReadOnly {
		t.Fatalf("expected viewer read_only login, got id=%+v err=%v", id, err)
	}
	if err := m.ResetPassword("viewer1", "ViewerReset!2026"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.Login("viewer1", "ViewerReset!2026", ""); err != nil {
		t.Fatalf("expected login after reset, got %v", err)
	}
	if err := m.DeleteUser("viewer1"); err != nil {
		t.Fatal(err)
	}

	g := NewLoginGuard(2)
	for i := 0; i < 4; i++ {
		if d := g.RecordFailure("1.2.3.4"); d != 0 {
			t.Fatalf("unexpected early lockout at attempt %d: %v", i+1, d)
		}
	}
	if d := g.RecordFailure("1.2.3.4"); d < 10*time.Second {
		t.Fatalf("expected lockout at 5th failure, got %v", d)
	}
	if ok, rem := g.Allow("1.2.3.4"); ok || rem <= 0 {
		t.Fatalf("expected locked out IP, got ok=%v rem=%v", ok, rem)
	}
	g.RecordSuccess("1.2.3.4")
	if ok, _ := g.Allow("1.2.3.4"); !ok {
		t.Fatal("expected Allow after RecordSuccess")
	}
	// Bounded capacity check.
	g.RecordFailure("a")
	g.RecordFailure("b")
	g.RecordFailure("c")
	if len(g.entries) > 2 {
		t.Fatalf("expected LoginGuard capped at 2 entries, got %d", len(g.entries))
	}
}

func TestScopeMatrix(t *testing.T) {
	if !ScopeAllows(model.ScopeProposeOnly, model.ScopeReadOnly) {
		t.Fatal("propose_only should allow read_only")
	}
	if ScopeAllows(model.ScopeProposeOnly, model.ScopeReadSensitive) {
		t.Fatal("propose_only must NOT implicitly allow read_sensitive")
	}
	if ScopeAllows(model.ScopeProposeOnly, model.ScopeOperator) {
		t.Fatal("propose_only must NOT allow operator")
	}
	if ScopeAllows(model.ScopeReadOnly, model.ScopeProposeOnly) {
		t.Fatal("read_only must NOT allow propose_only")
	}
	if !ScopeAllows(model.ScopeOperator, model.ScopeReadSensitive) {
		t.Fatal("operator should allow read_sensitive")
	}
}

func TestConcurrentValidateSessionUnderRevoke(t *testing.T) {
	defer SetPBKDF2IterationsForTest(1000)()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	m := New(st)
	defer m.Close()

	_, keepSess, _, err := m.SetupAdmin("admin", "StrongPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	// Create a second session that must be durably revoked.
	m.persistMu.Lock()
	ephemeral, _, err := m.createSessionPersistHeld("admin", model.RoleAdmin, "127.0.0.1", "test")
	m.persistMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_, rawTok, err := m.CreateAPIToken("ci-token", model.ScopeReadOnly)
	if err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var flushes atomic.Int64
	var wwg sync.WaitGroup
	wwg.Add(1)
	go func() {
		defer wwg.Done()
		for !stop.Load() {
			if _, err := m.RevokeOtherSessions(keepSess); err != nil {
				t.Errorf("RevokeOtherSessions failed: %v", err)
			}
			flushes.Add(1)
		}
	}()

	var lmu sync.Mutex
	var lats []time.Duration
	var rwg sync.WaitGroup
	for g := 0; g < 16; g++ {
		rwg.Add(1)
		go func(gid int) {
			defer rwg.Done()
			local := make([]time.Duration, 0, 200)
			for i := 0; i < 200; i++ {
				t0 := time.Now()
				if _, ok := m.ValidateSession(keepSess); !ok {
					t.Errorf("goroutine %d: keepSess unexpectedly rejected", gid)
				}
				local = append(local, time.Since(t0))
				if i%4 == 0 {
					if _, ok := m.ValidateAPIToken(rawTok); !ok {
						t.Errorf("goroutine %d: rawTok unexpectedly rejected", gid)
					}
				}
			}
			lmu.Lock()
			lats = append(lats, local...)
			lmu.Unlock()
		}(g)
	}
	rwg.Wait()
	stop.Store(true)
	wwg.Wait()

	if _, ok := m.ValidateSession(ephemeral); ok {
		t.Fatal("expected ephemeral session to be revoked in memory")
	}
	// Reload from disk to confirm revocation persisted cleanly with zero lost writes.
	m2 := New(st)
	defer m2.Close()
	if _, ok := m2.ValidateSession(keepSess); !ok {
		t.Fatal("expected keepSess to remain valid on disk")
	}
	if _, ok := m2.ValidateSession(ephemeral); ok {
		t.Fatal("expected ephemeral session to remain revoked on disk")
	}
	if _, ok := m2.ValidateAPIToken(rawTok); !ok {
		t.Fatal("expected rawTok to remain valid on disk")
	}

	slices.Sort(lats)
	p50 := lats[len(lats)/2]
	p95 := lats[len(lats)*95/100]
	p99 := lats[len(lats)*99/100]
	t.Logf("ValidateSession(16g) during %d RevokeOtherSessions fsyncs: n=%d p50=%v p95=%v p99=%v max=%v",
		flushes.Load(), len(lats), p50, p95, p99, lats[len(lats)-1])
}

func BenchmarkValidateSession(b *testing.B) {
	defer SetPBKDF2IterationsForTest(1000)()

	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()

	_, sess, _, err := m.SetupAdmin("admin", "BenchPass!2026")
	if err != nil {
		b.Fatal(err)
	}
	// Warm once so LastSeenAt is recent and loaded is true.
	if _, ok := m.ValidateSession(sess); !ok {
		b.Fatal("warm ValidateSession failed")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := m.ValidateSession(sess); !ok {
			b.Fatal("ValidateSession failed")
		}
	}
}

func BenchmarkValidateAPIToken(b *testing.B) {
	defer SetPBKDF2IterationsForTest(1000)()

	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()

	_, rawTok, err := m.CreateAPIToken("bench-tok", model.ScopeOperator)
	if err != nil {
		b.Fatal(err)
	}
	// Warm once so LastUsedAt is populated and loaded is true.
	if _, ok := m.ValidateAPIToken(rawTok); !ok {
		b.Fatal("warm ValidateAPIToken failed")
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := m.ValidateAPIToken(rawTok); !ok {
			b.Fatal("ValidateAPIToken failed")
		}
	}
}

func TestAuthFullCoverageAndNegativeCases(t *testing.T) {
	defer SetPBKDF2IterationsForTest(1000)()

	// Direct PBKDF2SHA256 & sha256SumString (>128 B) & decodeSHA256Hex edge cases.
	dk := PBKDF2SHA256([]byte("password"), []byte("salt"), 10, 32)
	if len(dk) != 32 {
		t.Fatalf("PBKDF2SHA256 len = %d, want 32", len(dk))
	}
	longSum := sha256SumString(strings.Repeat("x", 200))
	if longSum == ([32]byte{}) {
		t.Fatal("expected non-zero sha256SumString for >128B input")
	}
	if _, ok := decodeSHA256Hex("short"); ok {
		t.Fatal("expected decodeSHA256Hex to reject short string")
	}
	if _, ok := decodeSHA256Hex(strings.Repeat("z", 64)); ok {
		t.Fatal("expected decodeSHA256Hex to reject non-hex string")
	}
	if _, err := GenerateTOTPCode("!!!invalid-base32!!!", time.Now()); err == nil {
		t.Fatal("expected GenerateTOTPCode error on invalid base32")
	}
	if VerifyTOTP("JBSWY3DPEHPK3PXP", "123", time.Now()) {
		t.Fatal("expected VerifyTOTP false on short code")
	}
	if restore := SetPBKDF2IterationsForTest(0); currentPBKDF2Iterations() != 1 {
		restore()
		t.Fatal("expected SetPBKDF2IterationsForTest(0) to clamp to 1")
	} else {
		restore()
	}

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	m := New(st)
	m.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	defer m.Close()

	// Uninitialized errors.
	if _, err := m.UserSummary(); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("UserSummary uninitialized: got %v, want ErrNotFound", err)
	}
	if _, _, err := m.Login("admin", "StrongPass!2026", ""); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("Login uninitialized: got %v, want ErrNotInitialized", err)
	}
	if err := m.ChangePassword("a", "NewStrong!2026"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("ChangePassword uninitialized: got %v", err)
	}
	if _, _, err := m.BeginTOTPSetup(""); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("BeginTOTPSetup uninitialized: got %v", err)
	}
	if err := m.EnableTOTP("123456"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("EnableTOTP uninitialized: got %v", err)
	}
	if err := m.DisableTOTP("123456"); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("DisableTOTP uninitialized: got %v", err)
	}

	// SetupAdmin validation errors.
	if _, _, _, err := m.SetupAdmin("a", "StrongPass!2026"); err == nil {
		t.Fatal("expected username too short error")
	}
	if _, _, _, err := m.SetupAdmin("admin", "short"); err == nil {
		t.Fatal("expected password too short error")
	}

	// Initialize admin + check UserSummary & SetSessionPolicy.
	m.SetSessionPolicy(2*time.Hour, 30*time.Minute)
	_, adminSess1, adminID1, err := m.SetupAdmin("admin", "AdminPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	sum, err := m.UserSummary()
	if err != nil || sum.Username != "admin" || sum.Role != model.RoleAdmin || sum.TOTPEnabled {
		t.Fatalf("unexpected UserSummary: %+v err=%v", sum, err)
	}

	// CreateUser validation & duplicate & ListUsers & RBAC roles.
	if _, err := m.CreateUser("x", "ValidPass!2026", model.RoleViewer); err == nil {
		t.Fatal("expected short username error")
	}
	if _, err := m.CreateUser("bob", "short", model.RoleViewer); err == nil {
		t.Fatal("expected short password error")
	}
	if _, err := m.CreateUser("bob", "ValidPass!2026", "superroot"); err == nil {
		t.Fatal("expected invalid role error")
	}
	if _, err := m.CreateUser("admin", "ValidPass!2026", model.RoleViewer); !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists for admin name, got %v", err)
	}
	if _, err := m.CreateUser("ops1", "OpsPass!2026", model.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateUser("view1", "ViewPass!2026", model.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, err := m.CreateUser("ops1", "OpsPass!2026", model.RoleOperator); !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists for duplicate user, got %v", err)
	}
	users := m.ListUsers()
	if len(users) != 3 || users[0].Username != "admin" || users[1].Username != "ops1" || users[2].Username != "view1" {
		t.Fatalf("unexpected ListUsers: %+v", users)
	}
	if _, id, err := m.LoginWithMeta("ops1", "OpsPass!2026", "", "127.0.0.1", "agent"); err != nil || id.Scope != model.ScopeOperator {
		t.Fatalf("operator login failed: id=%+v err=%v", id, err)
	}
	if _, _, err := m.Login("ghost", "WrongPass!2026", ""); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials for unknown user, got %v", err)
	}
	if err := m.DeleteUser("missing-user"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for DeleteUser(missing), got %v", err)
	}

	// Sessions: ListSessions, RevokeSession, Logout edges, idle expiry, ValidateSession edges.
	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()
	adminSess2, adminID2, err := m.LoginWithMeta("admin", "AdminPass!2026", "", "10.0.0.5", "browser")
	if err != nil {
		t.Fatal(err)
	}
	sessions := m.ListSessions(adminSess2)
	if len(sessions) < 2 {
		t.Fatalf("expected >=2 sessions in ListSessions, got %d", len(sessions))
	}
	foundCurrent := false
	for _, s := range sessions {
		if s.ID == adminID2.SessionID && s.Current {
			foundCurrent = true
		}
	}
	if !foundCurrent {
		t.Fatalf("expected adminSess2 marked Current=true in %+v", sessions)
	}
	if err := m.RevokeSession("ses_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on RevokeSession(missing), got %v", err)
	}
	if err := m.RevokeSession(adminID1.SessionID); err != nil {
		t.Fatalf("RevokeSession(adminID1): %v", err)
	}
	if _, ok := m.ValidateSession(adminSess1); ok {
		t.Fatal("expected revoked session to fail validation")
	}
	if _, ok := m.ValidateSession(""); ok {
		t.Fatal("expected empty session to fail")
	}
	if err := m.Logout(""); err != nil {
		t.Fatalf("Logout empty should be nil, got %v", err)
	}
	if err := m.Logout("nonexistent-token"); err != nil {
		t.Fatalf("Logout nonexistent should be nil, got %v", err)
	}
	if _, err := m.RevokeOtherSessions(""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("RevokeOtherSessions empty expected ErrUnauthorized, got %v", err)
	}

	// Session touch after >1m and idle expiry after >30m.
	clockMu.Lock()
	now = now.Add(5 * time.Minute)
	clockMu.Unlock()
	if _, ok := m.ValidateSession(adminSess2); !ok {
		t.Fatal("expected adminSess2 valid and touched at +5m")
	}
	clockMu.Lock()
	now = now.Add(35 * time.Minute)
	clockMu.Unlock()
	if _, ok := m.ValidateSession(adminSess2); ok {
		t.Fatal("expected adminSess2 to fail after exceeding 30m idleTTL")
	}
	// ListSessions must hide idle-expired sessions too.
	if active := m.ListSessions(""); len(active) != 0 {
		t.Fatalf("expected 0 active sessions after idle expiry, got %+v", active)
	}

	// Re-login & test TOTP Enable (with keepRawSession), invalid codes, and DisableTOTP (with keepRawSession).
	sKeep, _, err := m.Login("admin", "AdminPass!2026", "")
	if err != nil {
		t.Fatal(err)
	}
	sDrop, _, err := m.Login("admin", "AdminPass!2026", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DisableTOTP("000000"); err != nil {
		t.Fatalf("DisableTOTP when not enabled should be no-op, got %v", err)
	}
	if err := m.EnableTOTP("123456"); err == nil {
		t.Fatal("expected EnableTOTP error before BeginTOTPSetup")
	}
	secret, otpURL, err := m.BeginTOTPSetup("")
	if err != nil || !strings.Contains(otpURL, "issuer=Keel") {
		t.Fatalf("BeginTOTPSetup default issuer failed: %q err=%v", otpURL, err)
	}
	if err := m.EnableTOTP("000000"); !errors.Is(err, ErrInvalidTOTP) {
		t.Fatalf("expected ErrInvalidTOTP, got %v", err)
	}
	code, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnableTOTP(code, sKeep); err != nil {
		t.Fatalf("EnableTOTP: %v", err)
	}
	if _, ok := m.ValidateSession(sKeep); !ok {
		t.Fatal("expected sKeep preserved across EnableTOTP")
	}
	if _, ok := m.ValidateSession(sDrop); ok {
		t.Fatal("expected sDrop revoked by EnableTOTP")
	}
	if _, _, err := m.Login("admin", "AdminPass!2026", "000000"); !errors.Is(err, ErrInvalidTOTP) {
		t.Fatalf("expected ErrInvalidTOTP on bad login code, got %v", err)
	}
	if err := m.DisableTOTP("000000"); !errors.Is(err, ErrInvalidTOTP) {
		t.Fatalf("expected ErrInvalidTOTP on DisableTOTP, got %v", err)
	}
	clockMu.Lock()
	now = now.Add(35 * time.Second)
	clockMu.Unlock()
	code2, err := GenerateTOTPCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.DisableTOTP(code2, sKeep); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	if _, ok := m.ValidateSession(sKeep); !ok {
		t.Fatal("expected sKeep preserved across DisableTOTP")
	}

	// ChangePassword & ResetPassword (admin empty username + named user + errors).
	if err := m.ChangePassword("AdminPass!2026", "short"); err == nil {
		t.Fatal("expected ChangePassword short password error")
	}
	if err := m.ChangePassword("WrongCurrent!", "NewPass!2026"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if err := m.ChangePassword("AdminPass!2026", "NewPass!2026", sKeep); err != nil {
		t.Fatalf("ChangePassword keep sKeep: %v", err)
	}
	if _, ok := m.ValidateSession(sKeep); !ok {
		t.Fatal("expected sKeep preserved across ChangePassword")
	}
	if err := m.ResetPassword("admin", "short"); err == nil {
		t.Fatal("expected ResetPassword short password error")
	}
	if err := m.ResetPassword("nobody", "ResetPass!2026"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for ResetPassword(nobody), got %v", err)
	}
	if err := m.ResetPassword("", "AdminReset!2026"); err != nil {
		t.Fatalf("ResetPassword default admin: %v", err)
	}
	if _, ok := m.ValidateSession(sKeep); ok {
		t.Fatal("expected sKeep revoked by ResetPassword")
	}
	if _, _, err := m.Login("admin", "AdminReset!2026", ""); err != nil {
		t.Fatalf("Login after ResetPassword: %v", err)
	}

	// API tokens: validation errors, ListAPITokens, touch+flush, RevokeAPIToken(missing), RevokeAllTokens.
	if _, _, err := m.CreateAPIToken("", model.ScopeReadOnly); err == nil {
		t.Fatal("expected empty token name error")
	}
	if _, _, err := m.CreateAPIToken("bad-scope", "root_god"); err == nil {
		t.Fatal("expected invalid scope error")
	}
	if _, ok := m.ValidateAPIToken("not_a_keel_token"); ok {
		t.Fatal("expected non-keel prefix token rejected")
	}
	if _, ok := m.ValidateAPIToken("keel_does_not_exist"); ok {
		t.Fatal("expected unknown keel token rejected")
	}
	_, raw1, err := m.CreateAPIToken("tok-1", model.ScopeReadOnly)
	if err != nil {
		t.Fatal(err)
	}
	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()
	_, raw2, err := m.CreateAPIToken("tok-2", model.ScopeReadSensitive)
	if err != nil {
		t.Fatal(err)
	}
	toks := m.ListAPITokens()
	if len(toks) != 2 || toks[0].Name != "tok-2" || toks[1].Name != "tok-1" {
		t.Fatalf("unexpected ListAPITokens order: %+v", toks)
	}
	// Advance >2m so ValidateAPIToken touches LastUsedAt AND flushes snapshot to disk.
	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()
	if id, ok := m.ValidateAPIToken(raw1); !ok || id.TokenName != "tok-1" {
		t.Fatalf("ValidateAPIToken(raw1) failed: %+v ok=%v", id, ok)
	}
	if err := m.RevokeAPIToken("tok_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on RevokeAPIToken(missing), got %v", err)
	}
	if err := m.RevokeAllTokens(); err != nil {
		t.Fatalf("RevokeAllTokens: %v", err)
	}
	if _, ok := m.ValidateAPIToken(raw2); ok {
		t.Fatal("expected raw2 revoked by RevokeAllTokens")
	}
	if len(m.ListAPITokens()) != 0 {
		t.Fatal("expected 0 tokens after RevokeAllTokens")
	}

	// ScopeAllows unknown need & LoginGuard default cap + stale expiry.
	if ScopeAllows(model.ScopeReadOnly, "unknown_scope") {
		t.Fatal("expected unknown scope denied")
	}
	g := NewLoginGuard(0)
	if g.maxEntries != 4096 {
		t.Fatalf("NewLoginGuard(0) maxEntries = %d, want 4096", g.maxEntries)
	}
	g.mu.Lock()
	g.entries["stale"] = loginAttempt{failures: 3, lastFail: time.Now().Add(-20 * time.Minute)}
	g.mu.Unlock()
	if ok, _ := g.Allow("stale"); !ok {
		t.Fatal("expected stale LoginGuard entry allowed and cleaned")
	}
	g.RecordFailure("stale")
}
