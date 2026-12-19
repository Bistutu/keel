package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateName(t *testing.T) {
	valid := []string{"a", "0", "web-01", "api_service", "my-site-2", strings.Repeat("a", 63)}
	for _, name := range valid {
		if err := ValidateName(name); err != nil {
			t.Errorf("ValidateName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{"", "-bad", "_bad", "Upper", "a/b", "a..b", "has space", "bad.dot", strings.Repeat("a", 64)}
	for _, name := range invalid {
		if err := ValidateName(name); err == nil {
			t.Errorf("ValidateName(%q) expected error, got nil", name)
		}
	}
}

func TestValidateScopeAndRole(t *testing.T) {
	for _, s := range []string{ScopeReadOnly, ScopeReadSensitive, ScopeProposeOnly, ScopeOperator} {
		if err := ValidateScope(s); err != nil {
			t.Errorf("ValidateScope(%q) unexpected error: %v", s, err)
		}
	}
	for _, s := range []string{"", "admin", "READ_ONLY", "root"} {
		if err := ValidateScope(s); err == nil {
			t.Errorf("ValidateScope(%q) expected error, got nil", s)
		}
	}
	for _, r := range []string{RoleAdmin, RoleOperator, RoleViewer} {
		if err := ValidateRole(r); err != nil {
			t.Errorf("ValidateRole(%q) unexpected error: %v", r, err)
		}
	}
	if err := ValidateRole("superuser"); err == nil {
		t.Fatal("expected error for invalid role")
	}
}

func TestValidateCIDRAndDomain(t *testing.T) {
	for _, ok := range []string{"", "any", "1.2.3.4", "10.0.0.0/8", "2001:db8::/32", "::1"} {
		if err := ValidateCIDR(ok); err != nil {
			t.Errorf("ValidateCIDR(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"1.2.3.999", "10.0.0.0/33", "1.2.3.4 accept", "not-an-ip"} {
		if err := ValidateCIDR(bad); err == nil {
			t.Errorf("ValidateCIDR(%q) expected error, got nil", bad)
		}
	}

	for _, ok := range []string{"localhost", "example.com", "sub.example.com", "*.example.com"} {
		if err := ValidateDomain(ok); err != nil {
			t.Errorf("ValidateDomain(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "bad domain.com", "a;b", "*.*.example.com", "http://example.com"} {
		if err := ValidateDomain(bad); err == nil {
			t.Errorf("ValidateDomain(%q) expected error, got nil", bad)
		}
	}
}

func TestPlanPayloadJSON(t *testing.T) {
	raw := json.RawMessage(`{"name":"demo"}`)
	p := Plan{ID: "plan-1", Payload: raw}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal plan: %v", err)
	}
	var out Plan
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal plan: %v", err)
	}
	if string(out.Payload) != `{"name":"demo"}` {
		t.Fatalf("got payload %q, want %q", string(out.Payload), `{"name":"demo"}`)
	}
}
