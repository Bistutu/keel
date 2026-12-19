package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/keel-panel/keel/internal/auth"
	"github.com/keel-panel/keel/internal/firewall"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/plans"
	"github.com/keel-panel/keel/internal/proxy"
	"github.com/keel-panel/keel/internal/runtime"
	"github.com/keel-panel/keel/internal/store"
)

func TestMCPScopeIsolationAndStdioRoundTrip(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)
	srv := New(st, pr, rt, fw, pm, "0.1.0-test", "127.0.0.1:8090")

	// Seed a stack with a secret env var.
	_, _, err = rt.SaveStack(model.Stack{
		Name:        "api",
		ComposeYAML: "services:\n  api:\n    image: alpine\n",
		Env:         map[string]string{"JWT_SECRET": "top-secret-xyz"},
		Enabled:     true,
	}, "admin", "test")
	if err != nil {
		t.Fatal(err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keel_stack","arguments":{"action":"get","name":"api"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"keel_get_secret_env","arguments":{"name":"api"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keel_propose_change","arguments":{"title":"Add blog","resource_type":"site","resource_name":"blog","action":"create","payload":{"name":"blog","domains":["blog.example.com"],"upstream":"http://127.0.0.1:3000","auto_https":true,"enabled":true}}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"keel_approve_plan","arguments":{"id":"fake"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	caller := auth.Identity{Kind: "token", TokenName: "agent", Scope: model.ScopeProposeOnly}
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out, caller); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses (no response for notification), got %d:\n%s", len(lines), out.String())
	}

	// Verify unauthorized tools hidden from tools/list.
	if strings.Contains(lines[1], "keel_approve_plan") || strings.Contains(lines[1], "keel_get_secret_env") {
		t.Fatalf("propose_only tools/list leaked privileged tools: %s", lines[1])
	}
	// Verify secret value redacted on keel_stack get.
	if strings.Contains(lines[2], "top-secret-xyz") {
		t.Fatalf("keel_stack leaked plaintext secret: %s", lines[2])
	}
	// Verify read_sensitive denied for propose_only.
	if !strings.Contains(lines[3], `"isError":true`) {
		t.Fatalf("expected keel_get_secret_env denied for propose_only: %s", lines[3])
	}
	// Verify propose_change created a pending plan without mutating live sites.
	var propResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &propResp); err != nil || propResp.Result.IsError || len(propResp.Result.Content) == 0 {
		t.Fatalf("unexpected propose_change response: %s (err=%v)", lines[4], err)
	}
	var planObj model.Plan
	if err := json.Unmarshal([]byte(propResp.Result.Content[0].Text), &planObj); err != nil || planObj.Status != "pending" {
		t.Fatalf("expected pending plan object, got %+v err=%v", planObj, err)
	}
	if string(planObj.Payload) == "" || !strings.Contains(string(planObj.Payload), "blog.example.com") {
		t.Fatalf("expected human-readable JSON payload, got %q", string(planObj.Payload))
	}
	if sites, _ := pr.ListSites(); len(sites) != 0 {
		t.Fatalf("propose_change must NOT mutate sites: %+v", sites)
	}
	// Verify approve_plan denied for propose_only.
	if !strings.Contains(lines[5], `"isError":true`) {
		t.Fatalf("expected keel_approve_plan denied for propose_only: %s", lines[5])
	}

	// Ensure every line is valid JSON-RPC.
	for i, l := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(l), &obj); err != nil {
			t.Fatalf("line %d is not valid JSON: %v (%q)", i, err, l)
		}
	}
}
