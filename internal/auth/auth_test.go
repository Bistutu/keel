package auth

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

func TestSetupLoginTOTPAndTokens(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := New(st)
	if m.IsInitialized() {
		t.Fatal("expected uninitialized")
	}

	_, sess, id, err := m.SetupAdmin("admin", "StrongPass!2026")
	if err != nil {
		t.Fatal(err)
	}
	if id.CSRFToken == "" || sess == "" {
		t.Fatal("expected session and csrf token")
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
	if _, _, err := m.Login("admin", "StrongPass!2026", code); err != nil {
		t.Fatalf("login with valid totp failed: %v", err)
	}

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
