package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/model"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	binName := "keel"
	if runtime.GOOS == "windows" {
		binName = "keel.exe"
	}
	bin := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-o", bin, ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build keel binary failed: %v\n%s", err, string(out))
	}
	return bin
}

func runKeel(t *testing.T, bin string, env []string, stdin string, args ...string) (string, string, error) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func TestCLIWorkflowAndMCPStdio(t *testing.T) {
	bin := buildTestBinary(t)
	dataDir := filepath.Join(t.TempDir(), "data")

	// 1. Version
	out, stderr, err := runKeel(t, bin, nil, "", "version")
	if err != nil {
		t.Fatalf("version failed: %v (%s)", err, stderr)
	}
	if !strings.Contains(out, "keel "+version) {
		t.Fatalf("unexpected version output: %q", out)
	}

	// 2. Unknown command exits non-zero
	if _, _, err := runKeel(t, bin, nil, "", "does-not-exist"); err == nil {
		t.Fatal("expected unknown command to fail")
	}

	// 3. Seed & status --json
	if _, stderr, err := runKeel(t, bin, nil, "", "seed", "--data", dataDir); err != nil {
		t.Fatalf("seed failed: %v (%s)", err, stderr)
	}
	out, stderr, err = runKeel(t, bin, nil, "", "status", "--data", dataDir, "--json")
	if err != nil {
		t.Fatalf("status --json failed: %v (%s)", err, stderr)
	}
	var st map[string]any
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out)
	}
	if int(st["sites"].(float64)) != 2 || int(st["stacks"].(float64)) != 1 || int(st["drift"].(float64)) != 1 || int(st["pending"].(float64)) != 1 {
		t.Fatalf("unexpected seeded counts: sites=%v stacks=%v drift=%v pending=%v", st["sites"], st["stacks"], st["drift"], st["pending"])
	}

	// 4. Drift check
	out, stderr, err = runKeel(t, bin, nil, "", "drift", "--data", dataDir)
	if err != nil {
		t.Fatalf("drift failed: %v (%s)", err, stderr)
	}
	if !strings.Contains(out, "sites/docs.json") {
		t.Fatalf("expected docs.json drift, got: %s", out)
	}

	// 5. Plan list, show, approve
	out, stderr, err = runKeel(t, bin, nil, "", "plan", "list", "--data", dataDir)
	if err != nil {
		t.Fatalf("plan list failed: %v (%s)", err, stderr)
	}
	var plans []model.Plan
	if err := json.Unmarshal([]byte(out), &plans); err != nil || len(plans) != 1 {
		t.Fatalf("expected 1 seeded plan, err=%v out=%s", err, out)
	}
	planID := plans[0].ID

	out, stderr, err = runKeel(t, bin, nil, "", "plan", "show", "--data", dataDir, planID)
	if err != nil {
		t.Fatalf("plan show failed: %v (%s)", err, stderr)
	}
	var shown model.Plan
	if err := json.Unmarshal([]byte(out), &shown); err != nil || shown.ID != planID || shown.Status != "pending" {
		t.Fatalf("unexpected plan show: err=%v plan=%+v", err, shown)
	}

	out, stderr, err = runKeel(t, bin, nil, "", "plan", "approve", "--data", dataDir, planID)
	if err != nil {
		t.Fatalf("plan approve failed: %v (%s)", err, stderr)
	}
	var approved model.Plan
	if err := json.Unmarshal([]byte(out), &approved); err != nil || approved.Status != "applied" {
		t.Fatalf("expected applied plan, err=%v plan=%+v", err, approved)
	}

	// Verify site count increased from 2 -> 3 and pending dropped to 0
	out, stderr, err = runKeel(t, bin, nil, "", "status", "--data", dataDir, "--json")
	if err != nil {
		t.Fatalf("status after approve failed: %v (%s)", err, stderr)
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("decode status json after approve: %v", err)
	}
	if int(st["sites"].(float64)) != 3 || int(st["pending"].(float64)) != 0 {
		t.Fatalf("unexpected post-approve counts: sites=%v pending=%v", st["sites"], st["pending"])
	}

	// 6. Token create / list (secret shown once, never in list)
	out, stderr, err = runKeel(t, bin, nil, "", "token", "create", "--data", dataDir, "--name", "ci-agent", "--scope", model.ScopeProposeOnly)
	if err != nil {
		t.Fatalf("token create failed: %v (%s)", err, stderr)
	}
	var tokResp struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(out), &tokResp); err != nil || tokResp.Secret == "" {
		t.Fatalf("expected token secret once, err=%v out=%s", err, out)
	}
	out, stderr, err = runKeel(t, bin, nil, "", "token", "list", "--data", dataDir)
	if err != nil {
		t.Fatalf("token list failed: %v (%s)", err, stderr)
	}
	if strings.Contains(out, tokResp.Secret) {
		t.Fatal("token list leaked raw token secret")
	}
	if !strings.Contains(out, "ci-agent") {
		t.Fatalf("expected ci-agent in token list, got: %s", out)
	}

	// 7. Encrypted backup
	out, stderr, err = runKeel(t, bin, []string{"KEEL_BACKUP_KEY=TestPassphrase!2026"}, "", "backup", "--data", dataDir, "--passphrase-env", "KEEL_BACKUP_KEY")
	if err != nil {
		t.Fatalf("backup failed: %v (%s)", err, stderr)
	}
	var arch model.BackupArchive
	if err := json.Unmarshal([]byte(out), &arch); err != nil || !arch.Encrypted {
		t.Fatalf("expected encrypted backup archive, err=%v out=%s", err, out)
	}

	// 8. Revisions & rollback
	out, stderr, err = runKeel(t, bin, nil, "", "revisions", "--data", dataDir)
	if err != nil {
		t.Fatalf("revisions failed: %v (%s)", err, stderr)
	}
	var revs []model.Revision
	if err := json.Unmarshal([]byte(out), &revs); err != nil || len(revs) == 0 {
		t.Fatalf("expected revisions, err=%v out=%s", err, out)
	}
	out, stderr, err = runKeel(t, bin, nil, "", "rollback", "--data", dataDir, revs[0].ID)
	if err != nil {
		t.Fatalf("rollback failed: %v (%s)", err, stderr)
	}
	if !strings.Contains(out, "rollback") {
		t.Fatalf("expected rollback revision metadata, got: %s", out)
	}

	// 9. MCP stdio: initialize -> tools/list hides privileged tools -> tools/call propose_change -> plan reject
	mcpInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cli-test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keel_propose_change","arguments":{"title":"Add status site","rationale":"CLI E2E test","resource_type":"site","resource_name":"status","action":"create","payload":{"name":"status","domains":["status.example.com"],"upstream":"http://127.0.0.1:9090","auto_https":true,"force_https":true,"enabled":true}}}}`,
	}, "\n") + "\n"

	out, stderr, err = runKeel(t, bin, nil, mcpInput, "mcp", "--data", dataDir, "--scope", model.ScopeProposeOnly)
	if err != nil {
		t.Fatalf("mcp stdio failed: %v (%s)", err, stderr)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses, got %d:\n%s", len(lines), out)
	}
	if strings.Contains(lines[1], `"keel_approve_plan"`) || strings.Contains(lines[1], `"keel_get_secret_env"`) {
		t.Fatalf("propose_only tools/list leaked privileged tools: %s", lines[1])
	}
	var callResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &callResp); err != nil || callResp.Result.IsError || len(callResp.Result.Content) == 0 {
		t.Fatalf("unexpected mcp propose_change response: err=%v raw=%s", err, lines[2])
	}
	var createdPlan model.Plan
	if err := json.Unmarshal([]byte(callResp.Result.Content[0].Text), &createdPlan); err != nil || createdPlan.Status != "pending" {
		t.Fatalf("expected pending plan from MCP, err=%v text=%s", err, callResp.Result.Content[0].Text)
	}

	out, stderr, err = runKeel(t, bin, nil, "", "plan", "reject", "--data", dataDir, createdPlan.ID, "rejected in regression")
	if err != nil {
		t.Fatalf("plan reject failed: %v (%s)", err, stderr)
	}
	var rejected model.Plan
	if err := json.Unmarshal([]byte(out), &rejected); err != nil || rejected.Status != "rejected" {
		t.Fatalf("expected rejected plan, err=%v out=%s", err, out)
	}
}
