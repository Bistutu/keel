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

func TestValidateScope(t *testing.T) {
	for _, s := range []string{ScopeReadOnly, ScopeProposeOnly, ScopeOperator} {
		if err := ValidateScope(s); err != nil {
			t.Errorf("ValidateScope(%q) unexpected error: %v", s, err)
		}
	}
	for _, s := range []string{"", "admin", "READ_ONLY", "root"} {
		if err := ValidateScope(s); err == nil {
			t.Errorf("ValidateScope(%q) expected error, got nil", s)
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
