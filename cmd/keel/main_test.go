package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/firewall"
	"github.com/Bistutu/keel/internal/mcp"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/proxy"
	kruntime "github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

var (
	sharedTestBin    string
	sharedTestBinErr error
)

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "keel-cli-testbin-*")
	if err != nil {
		sharedTestBinErr = err
	} else {
		defer os.RemoveAll(tmpDir)
		binName := "keel"
		if runtime.GOOS == "windows" {
			binName = "keel.exe"
		}
		bin := filepath.Join(tmpDir, binName)
		cmd := exec.Command("go", "build", "-ldflags=-X main.commit=testsha -X main.buildDate=2026-12-19", "-o", bin, ".")
		if out, bErr := cmd.CombinedOutput(); bErr != nil {
			sharedTestBinErr = os.NewSyscallError("go build: "+string(out), bErr)
		} else {
			sharedTestBin = bin
		}
	}
	os.Exit(m.Run())
}

func buildTestBinary(t *testing.T) string {
	t.Helper()
	if sharedTestBinErr != nil {
		t.Fatalf("build keel binary failed: %v", sharedTestBinErr)
	}
	if sharedTestBin != "" {
		return sharedTestBin
	}
	binName := "keel"
	if runtime.GOOS == "windows" {
		binName = "keel.exe"
	}
	bin := filepath.Join(t.TempDir(), binName)
	cmd := exec.Command("go", "build", "-ldflags=-X main.commit=testsha -X main.buildDate=2026-12-19", "-o", bin, ".")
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

type staticRT struct {
	code int
}

func (s staticRT) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: s.code,
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func TestHealthURLAndHelpers(t *testing.T) {
	if got := normalizeHealthURL("0.0.0.0:8090"); got != "http://127.0.0.1:8090/healthz" {
		t.Fatalf("unexpected normalized wildcard url: %q", got)
	}
	if got := normalizeHealthURL("[::]:9000"); got != "http://[::1]:9000/healthz" {
		t.Fatalf("unexpected normalized ipv6 wildcard url: %q", got)
	}
	if err := checkHealthURL(&http.Client{Transport: staticRT{code: 200}}, "http://127.0.0.1:8090/healthz"); err != nil {
		t.Fatalf("expected 200 healthcheck pass, got %v", err)
	}
	if err := checkHealthURL(&http.Client{Transport: staticRT{code: 503}}, "http://127.0.0.1:8090/healthz"); err == nil {
		t.Fatal("expected 503 healthcheck failure")
	}
	if lookupChecksum("abc123  keel-linux-amd64\n", "keel-linux-amd64") != "abc123" {
		t.Fatal("lookupChecksum failed")
	}
}

func TestCLIWorkflowAndMCPStdio(t *testing.T) {
	defer auth.SetPBKDF2IterationsForTest(1000)()
	bin := buildTestBinary(t)
	dataDir := filepath.Join(t.TempDir(), "data")

	// 1. Version (plain, --verbose, --json)
	out, stderr, err := runKeel(t, bin, nil, "", "version")
	if err != nil || !strings.Contains(out, "keel "+version) {
		t.Fatalf("version failed: err=%v out=%q stderr=%s", err, out, stderr)
	}
	out, _, err = runKeel(t, bin, nil, "", "version", "--verbose")
	if err != nil || !strings.Contains(out, "testsha") {
		t.Fatalf("version --verbose failed: err=%v out=%q", err, out)
	}
	out, _, err = runKeel(t, bin, nil, "", "version", "--json")
	if err != nil || !strings.Contains(out, `"commit": "testsha"`) {
		t.Fatalf("version --json failed: err=%v out=%q", err, out)
	}

	// 2. Unknown command exits non-zero
	if _, _, err := runKeel(t, bin, nil, "", "does-not-exist"); err == nil {
		t.Fatal("expected unknown command to fail")
	}

	// 3. Doctor --json, service print-unit, upgrade --dry-run, healthcheck failure
	out, stderr, err = runKeel(t, bin, nil, "", "doctor", "--data", dataDir, "--json")
	if err != nil || !strings.Contains(out, `"checks"`) {
		t.Fatalf("doctor --json failed: err=%v out=%s stderr=%s", err, out, stderr)
	}
	var doctorResp struct {
		OK     bool          `json:"ok"`
		Checks []doctorCheck `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &doctorResp); err != nil {
		t.Fatalf("decode doctor json: %v\n%s", err, out)
	}
	if !doctorResp.OK {
		t.Fatalf("expected doctor ok=true with optional tools missing, got: %s", out)
	}
	checkMap := make(map[string]doctorCheck, len(doctorResp.Checks))
	for _, c := range doctorResp.Checks {
		checkMap[c.Name] = c
	}
	for _, opt := range []string{"mysql", "mariadb", "psql", "redis-cli", "sqlite3", "sshd", "fail2ban-client"} {
		c, ok := checkMap["bin:"+opt]
		if !ok {
			t.Fatalf("missing optional doctor probe bin:%s in %s", opt, out)
		}
		if c.Status == "error" {
			t.Fatalf("optional probe bin:%s must not fail doctor: %+v", opt, c)
		}
		if c.Status == "warn" && !strings.Contains(c.Detail, "optional") {
			t.Fatalf("expected optional detail for missing bin:%s, got %+v", opt, c)
		}
	}
	out, _, err = runKeel(t, bin, nil, "", "service", "print-unit", "--profile", "safe", "--data", dataDir)
	if err != nil || !strings.Contains(out, "NoNewPrivileges=true") {
		t.Fatalf("service print-unit safe failed: err=%v out=%s", err, out)
	}
	out, _, err = runKeel(t, bin, nil, "", "service", "print-unit", "--profile", "operator", "--data", dataDir)
	if err != nil || !strings.Contains(out, "CAP_NET_ADMIN") {
		t.Fatalf("service print-unit operator failed: err=%v out=%s", err, out)
	}
	out, _, err = runKeel(t, bin, nil, "", "upgrade", "--dry-run", "--version", "v"+version)
	if err != nil || !strings.Contains(out, "SHA256SUMS.txt") {
		t.Fatalf("upgrade --dry-run failed: err=%v out=%s", err, out)
	}
	if _, _, err := runKeel(t, bin, nil, "", "healthcheck", "--addr", "127.0.0.1:1", "--timeout", "200ms"); err == nil {
		t.Fatal("expected healthcheck against closed port to fail")
	}

	// 4. Reset-password flow (after initializing admin account)
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	am := auth.New(st)
	if _, _, _, err := am.SetupAdmin("admin", "InitialPass!2026"); err != nil {
		t.Fatal(err)
	}
	_ = am.Close()
	_ = st.Close()

	if _, stderr, err := runKeel(t, bin, []string{"KEEL_NEW_PASSWORD=RotatedPass!2026"}, "", "reset-password", "--data", dataDir, "--user", "admin"); err != nil {
		t.Fatalf("reset-password failed: %v (%s)", err, stderr)
	}
	st, err = store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	am = auth.New(st)
	if _, _, err := am.Login("admin", "RotatedPass!2026", ""); err != nil {
		t.Fatalf("login with rotated password failed: %v", err)
	}
	_ = am.Close()
	_ = st.Close()

	// 5. Seed & status --json
	if _, stderr, err := runKeel(t, bin, nil, "", "seed", "--data", dataDir); err != nil {
		t.Fatalf("seed failed: %v (%s)", err, stderr)
	}
	out, stderr, err = runKeel(t, bin, nil, "", "status", "--data", dataDir, "--json")
	if err != nil {
		t.Fatalf("status --json failed: %v (%s)", err, stderr)
	}
	var statusPayload map[string]any
	if err := json.Unmarshal([]byte(out), &statusPayload); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out)
	}
	if int(statusPayload["sites"].(float64)) != 2 || int(statusPayload["stacks"].(float64)) != 1 || int(statusPayload["drift"].(float64)) != 1 || int(statusPayload["pending"].(float64)) != 1 {
		t.Fatalf("unexpected seeded counts: %+v", statusPayload)
	}

	// 6. Drift check
	out, stderr, err = runKeel(t, bin, nil, "", "drift", "--data", dataDir)
	if err != nil || !strings.Contains(out, "sites/docs.json") {
		t.Fatalf("drift failed: err=%v out=%s stderr=%s", err, out, stderr)
	}

	// 7. Plan list, show, approve, rollback
	out, stderr, err = runKeel(t, bin, nil, "", "plan", "list", "--data", dataDir)
	if err != nil {
		t.Fatalf("plan list failed: %v (%s)", err, stderr)
	}
	var listPlans []model.Plan
	if err := json.Unmarshal([]byte(out), &listPlans); err != nil || len(listPlans) != 1 {
		t.Fatalf("expected 1 seeded plan, err=%v out=%s", err, out)
	}
	planID := listPlans[0].ID

	out, stderr, err = runKeel(t, bin, nil, "", "plan", "approve", "--data", dataDir, planID)
	if err != nil {
		t.Fatalf("plan approve failed: %v (%s)", err, stderr)
	}
	var approved model.Plan
	if err := json.Unmarshal([]byte(out), &approved); err != nil || approved.Status != "applied" {
		t.Fatalf("expected applied plan, err=%v plan=%+v", err, approved)
	}

	// 8. Token create / list / revoke
	out, stderr, err = runKeel(t, bin, nil, "", "token", "create", "--data", dataDir, "--name", "ci-agent", "--scope", model.ScopeProposeOnly)
	if err != nil {
		t.Fatalf("token create failed: %v (%s)", err, stderr)
	}
	var tokResp struct {
		Token  model.APIToken `json:"token"`
		Secret string         `json:"secret"`
	}
	if err := json.Unmarshal([]byte(out), &tokResp); err != nil || tokResp.Secret == "" {
		t.Fatalf("expected token secret once, err=%v out=%s", err, out)
	}
	out, _, err = runKeel(t, bin, nil, "", "token", "list", "--data", dataDir)
	if err != nil || strings.Contains(out, tokResp.Secret) {
		t.Fatalf("token list leaked secret or failed: %v", err)
	}
	if _, _, err := runKeel(t, bin, nil, "", "token", "revoke", "--data", dataDir, tokResp.Token.ID); err != nil {
		t.Fatalf("token revoke failed: %v", err)
	}

	// 9. Encrypted KEELENC2 backup
	out, stderr, err = runKeel(t, bin, []string{"KEEL_BACKUP_KEY=TestPassphrase!2026"}, "", "backup", "--data", dataDir, "--passphrase-env", "KEEL_BACKUP_KEY")
	if err != nil {
		t.Fatalf("backup failed: %v (%s)", err, stderr)
	}
	var arch model.BackupArchive
	if err := json.Unmarshal([]byte(out), &arch); err != nil || !arch.Encrypted {
		t.Fatalf("expected encrypted backup archive, err=%v out=%s", err, out)
	}

	// 10. Revisions & rollback
	out, stderr, err = runKeel(t, bin, nil, "", "revisions", "--data", dataDir)
	if err != nil {
		t.Fatalf("revisions failed: %v (%s)", err, stderr)
	}
	var revs []model.Revision
	if err := json.Unmarshal([]byte(out), &revs); err != nil || len(revs) == 0 {
		t.Fatalf("expected revisions, err=%v out=%s", err, out)
	}
	if _, stderr, err := runKeel(t, bin, nil, "", "rollback", "--data", dataDir, revs[0].ID); err != nil {
		t.Fatalf("rollback failed: %v (%s)", err, stderr)
	}

	// 11. MCP stdio scope counts (read_only=17, propose_only=18, operator=20), resources (13), prompts (6), catalog + propose_change
	countTools := func(scope string) int {
		in := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cli-test","version":"1.0"}}}`,
			`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		}, "\n") + "\n"
		o, se, e := runKeel(t, bin, nil, in, "mcp", "--data", dataDir, "--scope", scope)
		if e != nil {
			t.Fatalf("mcp scope=%s failed: %v (%s)", scope, e, se)
		}
		ls := strings.Split(strings.TrimSpace(o), "\n")
		if len(ls) != 2 {
			t.Fatalf("expected 2 lines for scope=%s, got %d:\n%s", scope, len(ls), o)
		}
		var r struct {
			Result struct {
				Tools []json.RawMessage `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(ls[1]), &r); err != nil {
			t.Fatalf("decode tools/list: %v\n%s", err, ls[1])
		}
		return len(r.Result.Tools)
	}
	if c := countTools(model.ScopeReadOnly); c != 17 {
		t.Fatalf("read_only tools count: got %d, want 17", c)
	}
	if c := countTools(model.ScopeProposeOnly); c != 18 {
		t.Fatalf("propose_only tools count: got %d, want 18", c)
	}
	if c := countTools(model.ScopeOperator); c != 20 {
		t.Fatalf("operator tools count: got %d, want 20", c)
	}

	mcpInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cli-test","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/list","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"keel_catalog","arguments":{"action":"list"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keel_propose_change","arguments":{"title":"Add status site","rationale":"CLI E2E test","resource_type":"site","resource_name":"status","action":"create","payload":{"name":"status","domains":["status.example.com"],"upstream":"http://127.0.0.1:9090","auto_https":true,"force_https":true,"enabled":true}}}}`,
	}, "\n") + "\n"
	out, stderr, err = runKeel(t, bin, nil, mcpInput, "mcp", "--data", dataDir, "--scope", model.ScopeProposeOnly)
	if err != nil {
		t.Fatalf("mcp stdio failed: %v (%s)", err, stderr)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 JSON-RPC responses, got %d:\n%s", len(lines), out)
	}
	var resList struct {
		Result struct {
			Resources []json.RawMessage `json:"resources"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(lines[1]), &resList)
	if len(resList.Result.Resources) != 13 {
		t.Fatalf("expected 13 static MCP resources, got %d", len(resList.Result.Resources))
	}
	var prList struct {
		Result struct {
			Prompts []json.RawMessage `json:"prompts"`
		} `json:"result"`
	}
	_ = json.Unmarshal([]byte(lines[2]), &prList)
	if len(prList.Result.Prompts) != 6 {
		t.Fatalf("expected 6 MCP prompts, got %d", len(prList.Result.Prompts))
	}
	if !strings.Contains(lines[3], "vaultwarden") {
		t.Fatalf("expected keel_catalog to list vaultwarden: %s", lines[3])
	}
	var callResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &callResp); err != nil || callResp.Result.IsError || len(callResp.Result.Content) == 0 {
		t.Fatalf("unexpected mcp propose_change response: err=%v raw=%s", err, lines[4])
	}
	var createdPlan model.Plan
	if err := json.Unmarshal([]byte(callResp.Result.Content[0].Text), &createdPlan); err != nil || createdPlan.Status != "pending" {
		t.Fatalf("expected pending plan from MCP, err=%v text=%s", err, callResp.Result.Content[0].Text)
	}
	if _, stderr, err := runKeel(t, bin, nil, "", "plan", "reject", "--data", dataDir, createdPlan.ID, "rejected in regression"); err != nil {
		t.Fatalf("plan reject failed: %v (%s)", err, stderr)
	}

	// 12. MCP stdio parity checks for newly wired v1.1.x optional providers.
	parityInput := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cli-parity","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"drivers"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"connections"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"toolbox"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"ssh_keys"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"hosts"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"keel_docker","arguments":{"action":"convert_run","command":"docker run -d --name demo -p 8080:80 nginx:alpine"}}}`,
	}, "\n") + "\n"
	out, stderr, err = runKeel(t, bin, nil, parityInput, "mcp", "--data", dataDir, "--scope", model.ScopeReadOnly)
	if err != nil {
		t.Fatalf("mcp stdio parity failed: %v (%s)", err, stderr)
	}
	parityLines := strings.Split(strings.TrimSpace(out), "\n")
	if len(parityLines) != 7 {
		t.Fatalf("expected 7 parity JSON-RPC responses, got %d:\n%s", len(parityLines), out)
	}
	assertOKTool := func(line string, substr string, label string) {
		t.Helper()
		var resp struct {
			Result struct {
				IsError bool `json:"isError"`
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"result"`
		}
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("%s decode failed: %v\n%s", label, err, line)
		}
		if resp.Result.IsError || len(resp.Result.Content) == 0 {
			t.Fatalf("%s returned error or empty content: %s", label, line)
		}
		if substr != "" && !strings.Contains(resp.Result.Content[0].Text, substr) {
			t.Fatalf("%s expected %q in %s", label, substr, resp.Result.Content[0].Text)
		}
	}
	assertOKTool(parityLines[1], "sqlite", "keel_database.drivers")
	assertOKTool(parityLines[2], "", "keel_database.connections")
	assertOKTool(parityLines[3], "hostname", "keel_security.toolbox")
	assertOKTool(parityLines[4], "", "keel_security.ssh_keys")
	assertOKTool(parityLines[5], "", "keel_security.hosts")
	assertOKTool(parityLines[6], "nginx:alpine", "keel_docker.convert_run")
}

func TestWireMCPProvidersAndAdapters(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	// Seed certs/meta.json covering ok, expiring, and expired states.
	now := time.Now().UTC()
	meta := []model.CertInfo{
		{ID: "cert-ok", Host: "ok.example.com", NotAfter: now.Add(90 * 24 * time.Hour)},
		{ID: "cert-expiring", Host: "soon.example.com", NotAfter: now.Add(5 * 24 * time.Hour)},
		{ID: "cert-expired", Host: "old.example.com", NotAfter: now.Add(-48 * time.Hour)},
	}
	rawMeta, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.WritePrivate(certsMetaRel, string(rawMeta)); err != nil {
		t.Fatal(err)
	}

	pr := proxy.New(st)
	rt := kruntime.New(st)
	fw := firewall.NewWithOptions(st, true)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)
	m := mcp.New(st, pr, rt, fw, pm, version, "127.0.0.1:8090")
	cleanup := wireMCPProviders(m, st, rt)
	defer cleanup()

	// Exercise all 8 wired providers end-to-end via in-process ServeStdio.
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"unit","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"keel_metrics","arguments":{"action":"current"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"keel_metrics","arguments":{"action":"history","range":"1h"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"keel_docker","arguments":{"action":"info"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"keel_docker","arguments":{"action":"convert_run","command":"docker run -p 8080:80 nginx:alpine"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"keel_certs","arguments":{"action":"list"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"keel_certs","arguments":{"action":"get","id":"cert-ok"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"keel_alerts","arguments":{"action":"rules"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"keel_alerts","arguments":{"action":"channels"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"keel_alerts","arguments":{"action":"events","limit":5}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"keel_cron","arguments":{"action":"list"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"keel_backup","arguments":{"action":"policies"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"keel_backup","arguments":{"action":"list"}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"drivers"}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"keel_database","arguments":{"action":"connections"}}}`,
		`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"ssh"}}}`,
		`{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"ssh_keys"}}}`,
		`{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"fail2ban"}}}`,
		`{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"sessions"}}}`,
		`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"toolbox"}}}`,
		`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"keel_security","arguments":{"action":"hosts"}}}`,
	}, "\n") + "\n"

	var outBuf bytes.Buffer
	caller := auth.Identity{Kind: "cli", Username: "unit-stdio", Scope: model.ScopeReadOnly}
	if err := m.ServeStdio(context.Background(), strings.NewReader(reqs), &outBuf, caller); err != nil {
		t.Fatalf("ServeStdio failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	if len(lines) != 21 {
		t.Fatalf("expected 21 responses, got %d:\n%s", len(lines), outBuf.String())
	}
	if !strings.Contains(lines[4], "nginx:alpine") {
		t.Fatalf("expected convert_run output: %s", lines[4])
	}
	var certsResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[5]), &certsResp); err != nil || certsResp.Result.IsError || len(certsResp.Result.Content) == 0 {
		t.Fatalf("expected valid certs list response, err=%v raw=%s", err, lines[5])
	}
	if !strings.Contains(certsResp.Result.Content[0].Text, `"status":"ok"`) ||
		!strings.Contains(certsResp.Result.Content[0].Text, `"status":"expiring"`) ||
		!strings.Contains(certsResp.Result.Content[0].Text, `"status":"expired"`) {
		t.Fatalf("expected ok/expiring/expired cert statuses in list: %s", certsResp.Result.Content[0].Text)
	}
	if !strings.Contains(lines[6], "ok.example.com") {
		t.Fatalf("expected cert-ok in get: %s", lines[6])
	}
	if !strings.Contains(lines[13], "sqlite") {
		t.Fatalf("expected sqlite driver in keel_database: %s", lines[13])
	}

	// Direct adapter unit checks for cert metadata statuses, report mapping, and helpers.
	loaded := loadCertMetaReadOnly(st)
	if len(loaded) != 3 || loaded[0].Status != "ok" || loaded[1].Status != "expiring" || loaded[2].Status != "expired" {
		t.Fatalf("unexpected cert statuses: %+v", loaded)
	}
	adapter := mcpCertAdapter{st: st}
	if _, err := adapter.GetCert("missing-cert"); err != store.ErrNotFound {
		t.Fatalf("expected ErrNotFound for missing cert, got %v", err)
	}
	if got := reportToCertInfo("id1", "a.example.com", tlsinfo.CertReport{Source: "pem"}); got.Source != "custom" {
		t.Fatalf("expected pem->custom mapping, got %q", got.Source)
	}
	if got := reportToCertInfo("id2", "b.example.com", tlsinfo.CertReport{Source: "generated"}); got.Source != "self_signed" {
		t.Fatalf("expected generated->self_signed mapping, got %q", got.Source)
	}
	if got := shortHashStr("abc"); len(got) != 12 {
		t.Fatalf("expected 12-char short hash, got %q", got)
	}
	if got := shortHashStr(""); got == "" {
		t.Fatal("expected generated ID for empty hash input")
	}
	// Invalid JSON falls back to empty slice cleanly.
	if err := st.WritePrivate(certsMetaRel, "{bad-json"); err != nil {
		t.Fatal(err)
	}
	if got := loadCertMetaReadOnly(st); len(got) != 0 {
		t.Fatalf("expected empty slice on corrupt meta, got %+v", got)
	}
}

func TestCLIHelpersExtended(t *testing.T) {
	if _, err := renderKeelSystemdUnit("/etc/keel", "127.0.0.1:8090", "keel", "invalid"); err == nil {
		t.Fatal("expected error for invalid systemd profile")
	}
	if _, err := renderKeelSystemdUnit("/etc/keel\nbad", "127.0.0.1:8090", "keel", "safe"); err == nil {
		t.Fatal("expected error for newline in systemd unit parameter")
	}
	unit, err := renderKeelSystemdUnit("/etc/keel", "127.0.0.1:8090", "", "operator")
	if err != nil || !strings.Contains(unit, "User=root") {
		t.Fatalf("expected operator unit defaulting to root: err=%v unit=%s", err, unit)
	}
	if got := normalizeHealthURL(""); got != "http://127.0.0.1:8090/healthz" {
		t.Fatalf("unexpected empty normalizeHealthURL: %q", got)
	}
	if got := detectInitSystem(); got == "" {
		t.Fatal("detectInitSystem returned empty string")
	}
	t.Setenv("KEEL_TEST_ENV_HELPER", "set-value")
	if got := envOr("KEEL_TEST_ENV_HELPER", "fallback"); got != "set-value" {
		t.Fatalf("expected set-value, got %q", got)
	}
	if got := envOr("KEEL_TEST_ENV_HELPER_UNSET_XYZ", "fallback"); got != "fallback" {
		t.Fatalf("expected fallback, got %q", got)
	}
	if got := lookupChecksum("deadbeef *keel-linux-arm64\n", "keel-linux-arm64"); got != "deadbeef" {
		t.Fatalf("expected star-prefixed checksum match, got %q", got)
	}
	if got := lookupChecksum("deadbeef keel-other\n", "keel-linux-amd64"); got != "" {
		t.Fatalf("expected empty checksum miss, got %q", got)
	}
}

func TestCLIAuditVerify(t *testing.T) {
	bin := buildTestBinary(t)
	dataDir := filepath.Join(t.TempDir(), "data")

	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := st.AppendAudit(model.AuditEvent{
			Actor: "cli-test", Source: "test", Action: "audit.sample", Target: "item", Summary: "ok-entry",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Unknown subcommand exits non-zero.
	if _, _, err := runKeel(t, bin, nil, "", "audit", "unknown"); err == nil {
		t.Fatal("expected unknown audit subcommand to fail")
	}

	// Human output exits 0.
	out, stderr, err := runKeel(t, bin, nil, "", "audit", "verify", "--data", dataDir)
	if err != nil || !strings.Contains(out, "Audit chain OK:") {
		t.Fatalf("audit verify failed: err=%v out=%q stderr=%q", err, out, stderr)
	}

	// JSON output exits 0 with expected counts.
	out, stderr, err = runKeel(t, bin, nil, "", "audit", "verify", "--data", dataDir, "--json")
	if err != nil {
		t.Fatalf("audit verify --json failed: err=%v stderr=%s", err, stderr)
	}
	var rep store.AuditChainReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("decode audit verify json: %v\n%s", err, out)
	}
	if !rep.OK || rep.TotalEvents != 3 || rep.ChainedEvents != 3 || len(rep.HeadHash) != 64 {
		t.Fatalf("unexpected audit verify report: %+v", rep)
	}

	// Tamper second line and confirm exit code 2 (human and JSON).
	auditPath := filepath.Join(dataDir, "audit", "events.jsonl")
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "ok-entry", "tampered-entry", 1)
	if err := os.WriteFile(auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	out, stderr, err = runKeel(t, bin, nil, "", "audit", "verify", "--data", dataDir, "--json")
	exitErr, ok := err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 2 {
		t.Fatalf("expected exit code 2 on tampered log, got err=%v out=%q stderr=%q", err, out, stderr)
	}
	var badRep store.AuditChainReport
	if err := json.Unmarshal([]byte(out), &badRep); err != nil {
		t.Fatalf("decode broken audit verify json: %v\n%s", err, out)
	}
	if badRep.OK || badRep.FirstBrokenLine != 1 {
		t.Fatalf("expected broken report at line 1, got %+v", badRep)
	}

	_, stderr, err = runKeel(t, bin, nil, "", "audit", "verify", "--data", dataDir)
	exitErr, ok = err.(*exec.ExitError)
	if !ok || exitErr.ExitCode() != 2 || !strings.Contains(stderr, "BROKEN") {
		t.Fatalf("expected exit code 2 and BROKEN message, got err=%v stderr=%q", err, stderr)
	}
}
