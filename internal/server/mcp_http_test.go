package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/testsim"
)

type mcpRPCEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type mcpToolCallResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func doMCP(t *testing.T, h http.Handler, bearer string, payload any) (*httptest.ResponseRecorder, mcpRPCEnvelope) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal mcp payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var env mcpRPCEnvelope
	_ = json.Unmarshal(rec.Body.Bytes(), &env)
	return rec, env
}

func callMCPTool(t *testing.T, h http.Handler, bearer, name string, args map[string]any) mcpToolCallResult {
	t.Helper()
	rec, env := doMCP(t, h, bearer, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": args,
		},
	})
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("tools/call %s RPC failed: status=%d body=%s", name, rec.Code, rec.Body.String())
	}
	var out mcpToolCallResult
	if err := json.Unmarshal(env.Result, &out); err != nil {
		t.Fatalf("unmarshal tool result for %s: %v body=%s", name, err, rec.Body.String())
	}
	return out
}

func toolResultText(res mcpToolCallResult) string {
	if len(res.Content) == 0 {
		return ""
	}
	return res.Content[0].Text
}

func TestMCPHTTPAllProvidersResourcesToolsAndScopeMatrix(t *testing.T) {
	testsim.ActivateShims(t)
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	sshDir := filepath.Join(tmpHome, ".ssh")
	_ = os.MkdirAll(sshDir, 0o700)
	_ = os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte(generateTestEd25519SSHPubKey(t, "mcp@test")+"\n"), 0o600)

	ds := testsim.NewDockerServer(t)
	s3srv := testsim.NewS3Server(t)
	s3srv.EnsureBucket("mcp-bkp")
	wh := testsim.NewWebhookServer(t)
	probeTarget := testsim.NewProbeHTTPTarget(t)
	ca := testsim.NewACMEServer(t)
	caURL, _ := url.Parse(ca.URL())

	srv := newFastTestServer(t, nil)
	srv.SetDockerSocketPathForTest(ds.SockPath())
	srv.SetS3HTTPClientForTest(&http.Client{Timeout: 10 * time.Second})
	if err := srv.SetAlertsHTTPClientForTest(&http.Client{Timeout: 5 * time.Second}); err != nil {
		t.Fatalf("SetAlertsHTTPClientForTest: %v", err)
	}
	if err := srv.SetDBMgrOptionsForTest(dbmgr.Options{}); err != nil {
		t.Fatalf("SetDBMgrOptionsForTest: %v", err)
	}
	if err := srv.SetACMEOptionsForTest(acme.Options{
		HTTPClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &acmeRewriteTransport{caBase: caURL, inner: http.DefaultTransport},
		},
		CloudflareAPIBase: ca.CloudflareAPIBase(),
		AllowInsecureHTTP: true,
		PollInterval:      5 * time.Millisecond,
		PollAttempts:      10,
	}); err != nil {
		t.Fatalf("SetACMEOptionsForTest: %v", err)
	}

	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Mint API tokens across all 4 scopes
	_, roTok := createTokenWithScope(t, h, sess, csrf, "mcp-ro", model.ScopeReadOnly)
	_, sensTok := createTokenWithScope(t, h, sess, csrf, "mcp-sens", model.ScopeReadSensitive)
	_, propTok := createTokenWithScope(t, h, sess, csrf, "mcp-prop", model.ScopeProposeOnly)
	_, opTok := createTokenWithScope(t, h, sess, csrf, "mcp-op", model.ScopeOperator)

	// 1. Auth & HTTP transport boundaries on POST /mcp
	rec, _ := doMCP(t, h, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /mcp without Bearer token expected 401, got %d", rec.Code)
	}
	rec, _ = doMCP(t, h, "keel_bad_token", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("POST /mcp with invalid Bearer token expected 401, got %d", rec.Code)
	}
	// Session cookie alone is NOT accepted on /mcp
	reqCookie := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqCookie.Header.Set("Content-Type", "application/json")
	reqCookie.AddCookie(sess)
	recCookie := httptest.NewRecorder()
	h.ServeHTTP(recCookie, reqCookie)
	if recCookie.Code != http.StatusUnauthorized {
		t.Fatalf("POST /mcp with cookie only expected 401, got %d", recCookie.Code)
	}
	// Wrong Content-Type -> 415
	reqCT := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{}`))
	reqCT.Header.Set("Content-Type", "text/plain")
	reqCT.Header.Set("Authorization", "Bearer "+roTok)
	recCT := httptest.NewRecorder()
	h.ServeHTTP(recCT, reqCT)
	if recCT.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("POST /mcp with text/plain expected 415, got %d", recCT.Code)
	}

	// 2. initialize, ping, notification (202), batch request, prompts/list, prompts/get
	rec, env := doMCP(t, h, roTok, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-03-26"},
	})
	if rec.Code != http.StatusOK || env.Error != nil || !strings.Contains(string(env.Result), `"protocolVersion":"2025-03-26"`) {
		t.Fatalf("MCP initialize failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doMCP(t, h, roTok, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("MCP notification expected 202 Accepted, got %d", rec.Code)
	}
	// JSON-RPC batch
	batchReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"prompts/list"}]`))
	batchReq.Header.Set("Content-Type", "application/json")
	batchReq.Header.Set("Authorization", "Bearer "+roTok)
	batchReq.Header.Set("Accept", "application/json")
	batchRec := httptest.NewRecorder()
	h.ServeHTTP(batchRec, batchReq)
	if batchRec.Code != http.StatusOK || !strings.Contains(batchRec.Body.String(), "prompts") {
		t.Fatalf("MCP batch request failed: %d %s", batchRec.Code, batchRec.Body.String())
	}

	rec, env = doMCP(t, h, roTok, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "prompts/list"})
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("prompts/list failed: %d %s", rec.Code, rec.Body.String())
	}
	var promptsList struct {
		Prompts []struct {
			Name string `json:"name"`
		} `json:"prompts"`
	}
	_ = json.Unmarshal(env.Result, &promptsList)
	if len(promptsList.Prompts) == 0 {
		t.Fatal("expected non-empty MCP prompts list")
	}
	rec, env = doMCP(t, h, roTok, map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "prompts/get",
		"params": map[string]any{"name": "incident_triage", "arguments": map[string]string{"symptom": "502 bad gateway"}},
	})
	if rec.Code != http.StatusOK || env.Error != nil {
		t.Fatalf("prompts/get failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Seed rich server state so EVERY mcp_providers.go adapter returns real data!
	accessLog := filepath.Join(t.TempDir(), "mcp-site.log")
	_ = os.WriteFile(accessLog, []byte(`203.0.113.20 - - [24/Dec/2026:11:00:00 +0000] "GET /ok HTTP/1.1" 200 512 "-" "curl/8.0"`+"\n"), 0o600)
	_, siteResp := doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "mcp-site", "domains": []string{"mcp.example.com"}, "upstream": probeTarget.URL(), "access_log_path": accessLog, "enabled": true,
	}, sess, csrf, "")
	var siteRev struct {
		Revision struct {
			ID string `json:"id"`
		} `json:"revision"`
	}
	_ = json.Unmarshal(siteResp.Data, &siteRev)
	// Also seed sites with empty access_log_path and missing access_log_path to cover all mcpAccessStatsAdapter branches
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "mcp-nolog", "domains": []string{"nolog.example.com"}, "upstream": probeTarget.URL(), "enabled": true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name": "mcp-misslog", "domains": []string{"misslog.example.com"}, "upstream": probeTarget.URL(), "access_log_path": filepath.Join(t.TempDir(), "missing.log"), "enabled": true,
	}, sess, csrf, "")

	const mcpStackSecret = "mcp-secret-env-9988"
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/stacks", map[string]any{
		"name":         "mcp-stack",
		"compose_yaml": "services:\n  app:\n    image: alpine:3.20\n",
		"env":          map[string]string{"DB_SECRET": mcpStackSecret, "APP_ENV": "staging"},
		"enabled":      true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/services", map[string]any{
		"name": "mcp-svc", "exec_start": "/usr/bin/env true", "enabled": true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/certs/self-signed", map[string]any{
		"name": "mcp-cert", "hosts": []string{"mcp.example.com"}, "days": 90,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/alerts/channels", map[string]any{
		"name": "mcp-hook", "type": alerts.ChannelWebhook, "target_url": wh.URL() + "/mcp-alert", "enabled": true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/alerts/rules", map[string]any{
		"name": "MCP CPU", "type": alerts.TypeCPUHigh, "threshold": 50, "for_seconds": 0, "cooldown_minutes": 5, "severity": "warning", "enabled": true,
	}, sess, csrf, "")
	_, _ = srv.alerts.Evaluate(context.Background(), alerts.Snapshot{CPU: 91})

	_, schedResp := doJSON(t, h, http.MethodPost, "/api/v1/schedules", map[string]any{
		"name": "MCP Backup", "task_type": "backup_site_config", "task_params": map[string]string{"site": "mcp-site"}, "cron_expr": "0 4 * * *", "enabled": true,
	}, sess, csrf, "")
	var schedData struct {
		Schedule model.ScheduleTask `json:"schedule"`
	}
	_ = json.Unmarshal(schedResp.Data, &schedData)
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/schedules/"+schedData.Schedule.ID+"/run", nil, sess, csrf, "")

	_, archResp := doJSON(t, h, http.MethodPost, "/api/v1/backups/run", map[string]any{}, sess, csrf, "")
	var arch model.BackupArchive
	_ = json.Unmarshal(archResp.Data, &arch)

	// Probe target
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/probes", map[string]any{
		"name": "mcp-http-probe", "type": "http", "url_or_addr": probeTarget.URL(), "allow_private": true, "interval_seconds": 60, "enabled": true,
	}, sess, csrf, "")

	// ACME order (pending)
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/acme/orders", map[string]any{
		"domains": []string{"acme-mcp.example.com"}, "email": "mcp@example.com", "challenge_type": "http-01", "staging": true,
	}, sess, csrf, "")

	// Real SQLite DB connection for mcpDatabaseAdapter
	var sqlConnID string
	if _, lookErr := exec.LookPath("sqlite3"); lookErr == nil {
		dbFile := filepath.Join(t.TempDir(), "mcp.db")
		if out, cErr := exec.Command("sqlite3", dbFile, "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT); INSERT INTO items(label) VALUES ('alpha');").CombinedOutput(); cErr != nil {
			t.Fatalf("seed mcp sqlite3 db: %v (%s)", cErr, string(out))
		}
		_, connResp := doJSON(t, h, http.MethodPost, "/api/v1/databases/connections", map[string]any{
			"name": "mcp-sqlite", "engine": "sqlite", "file_path": dbFile,
		}, sess, csrf, "")
		var c dbmgr.Connection
		_ = json.Unmarshal(connResp.Data, &c)
		sqlConnID = c.ID
	}

	// 4. Exercise ALL MCP Resources (13 static + 6 templates) — first with S3 unconfigured, then configured!
	rec, env = doMCP(t, h, roTok, map[string]any{"jsonrpc": "2.0", "id": 10, "method": "resources/list"})
	if rec.Code != http.StatusOK || env.Error != nil || !strings.Contains(string(env.Result), "keel://backups/s3") {
		t.Fatalf("resources/list failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, env = doMCP(t, h, roTok, map[string]any{"jsonrpc": "2.0", "id": 11, "method": "resources/templates/list"})
	if rec.Code != http.StatusOK || env.Error != nil || !strings.Contains(string(env.Result), "keel://sites/{name}/access-stats") {
		t.Fatalf("resources/templates/list failed: %d %s", rec.Code, rec.Body.String())
	}

	// Read S3 resource while disabled to cover early-return branch in mcpS3BackupAdapter.ListS3Objects
	rec, env = doMCP(t, h, roTok, map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "resources/read", "params": map[string]string{"uri": "keel://backups/s3"},
	})
	var s3ReadRes struct {
		Contents []struct {
			Text string `json:"text"`
		} `json:"contents"`
	}
	_ = json.Unmarshal(env.Result, &s3ReadRes)
	if rec.Code != http.StatusOK || env.Error != nil || len(s3ReadRes.Contents) == 0 || !strings.Contains(s3ReadRes.Contents[0].Text, `"enabled":false`) {
		t.Fatalf("resources/read keel://backups/s3 disabled failed: %d %s", rec.Code, rec.Body.String())
	}

	// Now configure S3 + upload archive so keel://backups/s3 exercises ListS3Objects live!
	_, _ = doJSON(t, h, http.MethodPut, "/api/v1/backups/s3", map[string]any{
		"endpoint": s3srv.URL(), "region": "us-east-1", "bucket": "mcp-bkp", "prefix": "mcp",
		"access_key_id": "AKIAMCP", "secret_key_name": "mcp_s3_secret", "secret_key": "McpS3Secret!123",
		"use_path_style": true, "allow_insecure_http": true, "enabled": true,
	}, sess, csrf, "")
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/backups/s3/upload", map[string]string{"name": arch.Filename}, sess, csrf, "")

	resourceURIs := []string{
		"keel://overview",
		"keel://topology",
		"keel://drift",
		"keel://plans/pending",
		"keel://audit/recent",
		"keel://certs",
		"keel://databases",
		"keel://security",
		"keel://alerts",
		"keel://acme/orders",
		"keel://probes",
		"keel://backups/s3",
		"keel://audit/verify",
		"keel://sites/mcp-site",
		"keel://sites/mcp-site/access-stats",
		"keel://sites/mcp-nolog/access-stats",
		"keel://sites/mcp-misslog/access-stats",
		"keel://stacks/mcp-stack",
		"keel://services/mcp-svc",
		"keel://logs/audit",
		"keel://revisions/" + siteRev.Revision.ID,
	}
	for i, uri := range resourceURIs {
		rec, env = doMCP(t, h, roTok, map[string]any{
			"jsonrpc": "2.0", "id": 100 + i, "method": "resources/read", "params": map[string]string{"uri": uri},
		})
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("resources/read %s failed: %d %s", uri, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), mcpStackSecret) {
			t.Fatalf("resource %s leaked stack secret!", uri)
		}
	}
	// Missing site access-stats returns RPC error
	_, env = doMCP(t, h, roTok, map[string]any{
		"jsonrpc": "2.0", "id": 199, "method": "resources/read", "params": map[string]string{"uri": "keel://sites/missing-site/access-stats"},
	})
	if env.Error == nil {
		t.Fatal("expected error reading access-stats for nonexistent site")
	}

	// 5. Exercise ALL server/mcp_providers.go adapters via tools/call
	readToolCalls := []struct {
		name string
		args map[string]any
		want string
	}{
		{"keel_status", map[string]any{"view": "overview"}, "proxy_engine"},
		{"keel_status", map[string]any{"view": "metrics_history", "range": "1h"}, "["},
		{"keel_status", map[string]any{"view": "processes", "limit": 5, "sort": "cpu"}, "["},
		{"keel_status", map[string]any{"view": "health"}, "healthy"},
		{"keel_docker", map[string]any{"action": "info"}, "available"},
		{"keel_docker", map[string]any{"action": "containers", "all": true}, "keel-demo-web"},
		{"keel_docker", map[string]any{"action": "images"}, `"repository":"nginx"`},
		{"keel_docker", map[string]any{"action": "volumes"}, "keel-demo-data"},
		{"keel_docker", map[string]any{"action": "networks"}, "bridge"},
		{"keel_docker", map[string]any{"action": "stats"}, "keel-demo-web"},
		{"keel_docker", map[string]any{"action": "convert_run", "command": "docker run -d -p 8080:80 nginx:alpine"}, "nginx:alpine"},
		{"keel_certs", map[string]any{"action": "list"}, "crt_mcp-cert"},
		{"keel_certs", map[string]any{"action": "get", "id": "crt_mcp-cert"}, "mcp.example.com"},
		{"keel_alerts", map[string]any{"action": "rules"}, "MCP CPU"},
		{"keel_alerts", map[string]any{"action": "channels"}, "redacted"},
		{"keel_alerts", map[string]any{"action": "history", "limit": 10}, "MCP CPU"},
		{"keel_cron", map[string]any{"action": "list"}, "MCP Backup"},
		{"keel_cron", map[string]any{"action": "runs", "id": schedData.Schedule.ID, "limit": 10}, "["},
		{"keel_backup", map[string]any{"action": "policies"}, "["},
		{"keel_backup", map[string]any{"action": "list"}, arch.ID},
		{"keel_backup", map[string]any{"action": "verify", "id": arch.ID}, `"ok":true`},
		{"keel_backup", map[string]any{"action": "restore_preview", "id": arch.ID}, "mcp-site"},
		{"keel_database", map[string]any{"action": "drivers"}, "sqlite3"},
		{"keel_database", map[string]any{"action": "connections"}, "mcp-sqlite"},
		{"keel_security", map[string]any{"action": "ssh"}, "available"},
		{"keel_security", map[string]any{"action": "ssh_keys"}, "ssh-ed25519"},
		{"keel_security", map[string]any{"action": "fail2ban"}, "available"},
		{"keel_security", map[string]any{"action": "sessions"}, "["},
		{"keel_security", map[string]any{"action": "toolbox"}, "hostname"},
		{"keel_security", map[string]any{"action": "hosts"}, "["},
	}
	if sqlConnID != "" {
		readToolCalls = append(readToolCalls,
			struct {
				name string
				args map[string]any
				want string
			}{"keel_database", map[string]any{"action": "ping", "conn_id": sqlConnID}, `"ok":true`},
			struct {
				name string
				args map[string]any
				want string
			}{"keel_database", map[string]any{"action": "databases", "conn_id": sqlConnID}, "mcp.db"},
			struct {
				name string
				args map[string]any
				want string
			}{"keel_database", map[string]any{"action": "tables", "conn_id": sqlConnID, "db": "main"}, "items"},
			struct {
				name string
				args map[string]any
				want string
			}{"keel_database", map[string]any{"action": "query_readonly", "conn_id": sqlConnID, "db": "main", "query": "SELECT id, label FROM items;"}, "alpha"},
		)
	}
	for _, tc := range readToolCalls {
		res := callMCPTool(t, h, roTok, tc.name, tc.args)
		txt := toolResultText(res)
		if res.IsError || !strings.Contains(txt, tc.want) {
			t.Fatalf("MCP tool %s(%v) unexpected result: isError=%v text=%s", tc.name, tc.args, res.IsError, txt)
		}
	}
	// Missing cert returns isError=true (covers GetCert ErrNotFound branch)
	if res := callMCPTool(t, h, roTok, "keel_certs", map[string]any{"action": "get", "id": "crt_does_not_exist"}); !res.IsError {
		t.Fatalf("expected isError=true for missing cert get, got %+v", res)
	}
	// Write query via keel_database query_readonly MUST be rejected
	if sqlConnID != "" {
		if res := callMCPTool(t, h, roTok, "keel_database", map[string]any{
			"action": "query_readonly", "conn_id": sqlConnID, "db": "main", "query": "DROP TABLE items;",
		}); !res.IsError {
			t.Fatalf("expected query_readonly to block DROP TABLE, got %+v", res)
		}
	}

	// Also exercise mcpDockerAdapter.Info unavailable branch on a tiny isolated server
	t.Run("docker_adapter_unavailable_branch", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		t.Setenv("DOCKER_HOST", "")
		srv2 := newFastTestServer(t, nil)
		srv2.SetDockerSocketPathForTest(filepath.Join(t.TempDir(), "no.sock"))
		h2 := srv2.Handler()
		s2, c2 := setupAdmin(t, h2, "")
		_, tok2 := createTokenWithScope(t, h2, s2, c2, "ro2", model.ScopeReadOnly)
		res := callMCPTool(t, h2, tok2, "keel_docker", map[string]any{"action": "info"})
		if res.IsError || !strings.Contains(toolResultText(res), `"available":false`) {
			t.Fatalf("expected available=false from mcpDockerAdapter.Info, got %+v", res)
		}
	})

	// 6. Bearer Token Scope Enforcement Matrix across all 4 scopes!
	listToolsFor := func(tok string) string {
		rec, env := doMCP(t, h, tok, map[string]any{"jsonrpc": "2.0", "id": 500, "method": "tools/list"})
		if rec.Code != http.StatusOK || env.Error != nil {
			t.Fatalf("tools/list failed: %d %s", rec.Code, rec.Body.String())
		}
		return string(env.Result)
	}
	roTools := listToolsFor(roTok)
	if strings.Contains(roTools, "keel_get_secret_env") || strings.Contains(roTools, "keel_propose_change") || strings.Contains(roTools, "keel_decide_plan") {
		t.Fatalf("read_only tools/list exposed privileged tools: %s", roTools)
	}
	sensTools := listToolsFor(sensTok)
	if !strings.Contains(sensTools, "keel_get_secret_env") || strings.Contains(sensTools, "keel_propose_change") || strings.Contains(sensTools, "keel_decide_plan") {
		t.Fatalf("read_sensitive tools/list mismatch: %s", sensTools)
	}
	propTools := listToolsFor(propTok)
	if !strings.Contains(propTools, "keel_propose_change") || strings.Contains(propTools, "keel_get_secret_env") || strings.Contains(propTools, "keel_decide_plan") {
		t.Fatalf("propose_only tools/list mismatch: %s", propTools)
	}
	opTools := listToolsFor(opTok)
	if !strings.Contains(opTools, "keel_get_secret_env") || !strings.Contains(opTools, "keel_propose_change") || !strings.Contains(opTools, "keel_decide_plan") {
		t.Fatalf("operator tools/list missing privileged tools: %s", opTools)
	}

	// read_only denied on secret env, propose, decide
	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"keel_get_secret_env", map[string]any{"name": "mcp-stack", "reason": "test"}},
		{"keel_propose_change", map[string]any{"title": "t", "rationale": "r", "resource_type": "site", "resource_name": "s", "action": "create"}},
		{"keel_decide_plan", map[string]any{"action": "approve", "id": "pln_1"}},
	} {
		res := callMCPTool(t, h, roTok, call.tool, call.args)
		if !res.IsError || !strings.Contains(toolResultText(res), "permission denied") {
			t.Fatalf("read_only calling %s must be denied, got %+v", call.tool, res)
		}
	}

	// read_sensitive can read secret env (and emits audit event), denied on propose & decide
	res := callMCPTool(t, h, sensTok, "keel_get_secret_env", map[string]any{
		"name": "mcp-stack", "keys": []string{"DB_SECRET"}, "reason": "diagnose connection",
	})
	if res.IsError || !strings.Contains(toolResultText(res), mcpStackSecret) {
		t.Fatalf("read_sensitive keel_get_secret_env failed: %+v", res)
	}
	if res := callMCPTool(t, h, sensTok, "keel_propose_change", map[string]any{
		"title": "t", "rationale": "r", "resource_type": "site", "resource_name": "s", "action": "create",
	}); !res.IsError {
		t.Fatalf("read_sensitive must not call keel_propose_change, got %+v", res)
	}

	// propose_only can propose a plan, denied on secret env & decide
	res = callMCPTool(t, h, propTok, "keel_propose_change", map[string]any{
		"title":         "MCP proposed site",
		"rationale":     "Route new api domain",
		"resource_type": "site",
		"resource_name": "mcp-proposed",
		"action":        "create",
		"payload": map[string]any{
			"name":       "mcp-proposed",
			"domains":    []string{"proposed.example.com"},
			"upstream":   "http://127.0.0.1:9099",
			"auto_https": true,
			"enabled":    true,
		},
	})
	if res.IsError {
		t.Fatalf("propose_only keel_propose_change failed: %+v", res)
	}
	var proposedPlan model.Plan
	if err := json.Unmarshal([]byte(toolResultText(res)), &proposedPlan); err != nil || proposedPlan.ID == "" {
		t.Fatalf("unmarshal proposed plan: err=%v text=%s", err, toolResultText(res))
	}
	if res := callMCPTool(t, h, propTok, "keel_get_secret_env", map[string]any{"name": "mcp-stack", "reason": "nope"}); !res.IsError {
		t.Fatalf("propose_only must not call keel_get_secret_env, got %+v", res)
	}
	if res := callMCPTool(t, h, propTok, "keel_decide_plan", map[string]any{"action": "approve", "id": proposedPlan.ID}); !res.IsError {
		t.Fatalf("propose_only must not call keel_decide_plan, got %+v", res)
	}

	// operator can approve and rollback the proposed plan via keel_decide_plan
	res = callMCPTool(t, h, opTok, "keel_decide_plan", map[string]any{"action": "approve", "id": proposedPlan.ID})
	if res.IsError || !strings.Contains(toolResultText(res), `"status":"applied"`) {
		t.Fatalf("operator keel_decide_plan approve failed: %+v", res)
	}
	res = callMCPTool(t, h, opTok, "keel_decide_plan", map[string]any{"action": "rollback", "id": proposedPlan.ID})
	if res.IsError || !strings.Contains(toolResultText(res), `"status":"rolled_back"`) {
		t.Fatalf("operator keel_decide_plan rollback failed: %+v", res)
	}
}
