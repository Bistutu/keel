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
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	m := New(st)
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
	code, err := GenerateTOTPCode(secret, time.Now())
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

	_, expRaw, err := m.CreateAPITokenWithExpiry("short-lived", model.ScopeReadOnly, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if _, ok := m.ValidateAPIToken(expRaw); ok {
		t.Fatal("expected expired token to fail")
	}
}

func TestMultiUserRBACAndLoginGuard(t *testing.T) {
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
