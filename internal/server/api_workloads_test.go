package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/testsim"
)

func TestAPISitesLifecycleProbeStatsRevisionsAndDrift(t *testing.T) {
	probeTarget := testsim.NewProbeHTTPTarget(t)
	drv := &fakeProxyDriver{name: "caddy", available: true}

	srv := newFastTestServer(t, nil)
	srv.SetProxyDriverForTest(drv)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// 1. Empty site list
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/sites", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /sites failed: %d %s", rec.Code, rec.Body.String())
	}

	// Write a realistic access log file for access-stats testing
	accessLogPath := filepath.Join(t.TempDir(), "web-access.log")
	logContent := strings.Join([]string{
		`203.0.113.10 - - [24/Dec/2026:10:00:01 +0000] "GET / HTTP/1.1" 200 1024 "-" "Mozilla/5.0"`,
		`203.0.113.11 - - [24/Dec/2026:10:00:02 +0000] "GET /api/health HTTP/1.1" 200 128 "-" "curl/8.0"`,
		`203.0.113.10 - - [24/Dec/2026:10:00:03 +0000] "GET /missing HTTP/1.1" 404 64 "-" "Mozilla/5.0"`,
		`203.0.113.12 - - [24/Dec/2026:10:00:04 +0000] "POST /submit HTTP/1.1" 502 512 "-" "curl/8.0"`,
	}, "\n") + "\n"
	if err := os.WriteFile(accessLogPath, []byte(logContent), 0o600); err != nil {
		t.Fatalf("write access log: %v", err)
	}

	sitePayload := map[string]any{
		"name":            "shop",
		"domains":         []string{"shop.example.com"},
		"upstream":        probeTarget.URL(),
		"access_log_path": accessLogPath,
		"auto_https":      false,
		"enabled":         true,
	}

	// 2. Preview valid & invalid
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/sites/preview", map[string]any{
		"site": sitePayload, "action": "create",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK || !strings.Contains(string(resp.Data), "shop.example.com") {
		t.Fatalf("POST /sites/preview failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites/preview", map[string]any{
		"site": map[string]any{"name": "../evil"}, "action": "create",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
		t.Fatalf("unexpected preview status for invalid site: %d", rec.Code)
	}

	// 3. Create site (validates through fake proxy driver)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/sites", sitePayload, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /sites failed: %d %s", rec.Code, rec.Body.String())
	}
	vc, _ := drv.counts()
	if vc < 1 {
		t.Fatalf("expected fakeProxyDriver Validate to run on POST /sites, got validate=%d", vc)
	}
	if applyRes, aErr := srv.proxy.ApplyConfig(context.Background(), "admin", "web"); aErr != nil || !applyRes.Reloaded {
		t.Fatalf("ApplyConfig via fakeProxyDriver failed: %+v err=%v", applyRes, aErr)
	}

	// 4. Get site (200 + 404) & Update via PUT
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/sites/shop", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "shop.example.com") {
		t.Fatalf("GET /sites/shop failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/sites/does-not-exist", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /sites/does-not-exist expected 404, got %d", rec.Code)
	}

	sitePayload["domains"] = []string{"shop.example.com", "www.shop.example.com"}
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/sites/shop", sitePayload, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /sites/shop failed: %d %s", rec.Code, rec.Body.String())
	}
	vc2, rc2 := drv.counts()
	if vc2 <= vc || rc2 < 1 {
		t.Fatalf("expected validate to increment on PUT and reload >= 1, got validate=%d->%d reload=%d", vc, vc2, rc2)
	}

	// 5. Probe site (200 healthy, 500 degraded, 404 unknown)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/sites/shop/probe", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK || !strings.Contains(string(resp.Data), `"status":200`) {
		t.Fatalf("POST /sites/shop/probe failed: %d %s", rec.Code, rec.Body.String())
	}
	probeTarget.SetStatus(http.StatusInternalServerError)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/sites/shop/probe", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"status":500`) {
		t.Fatalf("POST /sites/shop/probe 500 target failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites/unknown-site/probe", nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 probing unknown site, got %d", rec.Code)
	}

	// 6. Access stats (real file, missing file, no log path, unknown site)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/sites/shop/access-stats", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"total_requests":4`) {
		t.Fatalf("GET /sites/shop/access-stats failed: %d %s", rec.Code, rec.Body.String())
	}
	// Create second site with missing access log file for fallback & multi-target drift revert
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/sites", map[string]any{
		"name":            "docs",
		"domains":         []string{"docs.example.com"},
		"upstream":        probeTarget.URL(),
		"access_log_path": filepath.Join(t.TempDir(), "missing.log"),
		"enabled":         true,
	}, sess, csrf, "")
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/sites/docs/access-stats", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 empty access stats for missing file, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/sites/missing-site/access-stats", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown site access-stats, got %d", rec.Code)
	}

	// 7. Site revisions
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/sites/shop/revisions", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /sites/shop/revisions failed: %d %s", rec.Code, rec.Body.String())
	}
	var revs []map[string]any
	_ = json.Unmarshal(resp.Data, &revs)
	if len(revs) < 2 {
		t.Fatalf("expected >=2 revisions for shop, got %d", len(revs))
	}

	// 8. Drift detect & revert (validation + single + multi-target)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/drift/revert", map[string]any{"target": "../etc/passwd"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for traversal drift revert target, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/drift/revert", map[string]any{}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty drift revert, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/drift/revert", map[string]any{"target": "sites/nope.json"}, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for non-drifted target, got %d", rec.Code)
	}

	for _, name := range []string{"shop", "docs"} {
		p := filepath.Join(srv.Store().DataDir(), "sites", name+".json")
		raw, _ := os.ReadFile(p)
		_ = os.WriteFile(p, append(raw, []byte("\n")...), 0o640)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/drift/revert", map[string]any{
		"targets": []string{"sites/shop.json", "sites/docs.json"},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"count":2`) {
		t.Fatalf("multi-target POST /drift/revert failed: %d %s", rec.Code, rec.Body.String())
	}

	// 9. Delete site (200 + 404 on repeat)
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/sites/shop", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /sites/shop failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/sites/shop", nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on second DELETE /sites/shop, got %d", rec.Code)
	}
}

func TestAPIStacksAndAppStoreLifecycle(t *testing.T) {
	testsim.ActivateShims(t)
	ds := testsim.NewDockerServer(t)

	srv := newFastTestServer(t, nil)
	srv.SetDockerSocketPathForTest(ds.SockPath())
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	const secretVal = "stack-db-password-ultra-secret"
	stackPayload := map[string]any{
		"name":         "webapp",
		"description":  "Main web stack",
		"compose_yaml": "services:\n  web:\n    image: nginx:alpine\n    ports:\n      - \"18080:80\"\n",
		"env":          map[string]string{"DB_PASS": secretVal, "APP_MODE": "prod"},
		"enabled":      true,
		"auto_restart": true,
	}

	// 1. Preview stack (create, delete, invalid)
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/stacks/preview", map[string]any{
		"stack": stackPayload, "action": "create",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /stacks/preview failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Save stack (POST + PUT) — response MUST mask env!
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/stacks", stackPayload, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK || strings.Contains(rec.Body.String(), secretVal) {
		t.Fatalf("POST /stacks failed or leaked secret env: %d %s", rec.Code, rec.Body.String())
	}
	stackPayload["description"] = "Updated web stack"
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/stacks/webapp", stackPayload, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /stacks/webapp failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. List & Get stack — masked env
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/stacks", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "webapp") || strings.Contains(rec.Body.String(), secretVal) {
		t.Fatalf("GET /stacks failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/stacks/webapp", nil, sess, "", "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), secretVal) {
		t.Fatalf("GET /stacks/webapp failed or leaked secret: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/stacks/no-such-stack", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /stacks/no-such-stack expected 404, got %d", rec.Code)
	}

	// 4. Plaintext secret env endpoint
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/stacks/webapp/env", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), secretVal) {
		t.Fatalf("GET /stacks/webapp/env failed: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Stack actions (up, restart, down, pull, invalid)
	for _, action := range []string{"up", "restart", "pull", "down"} {
		rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/stacks/webapp/action", map[string]string{
			"action": action,
		}, sess, csrf, "")
		if rec.Code != http.StatusOK || !resp.OK {
			t.Fatalf("POST /stacks/webapp/action (%s) failed: %d %s", action, rec.Code, rec.Body.String())
		}
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/stacks/webapp/action", map[string]string{
		"action": "invalid-op",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid stack action, got %d", rec.Code)
	}

	// 6. Stack adopt after external disk edit
	composeAbs := filepath.Join(srv.Store().DataDir(), "stacks", "webapp", "compose.yaml")
	raw, _ := os.ReadFile(composeAbs)
	_ = os.WriteFile(composeAbs, append(raw, []byte("# edited via ssh\n")...), 0o640)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/stacks/webapp/adopt", nil, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /stacks/webapp/adopt failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/stacks/BAD!NAME/adopt", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 adopting invalid stack name, got %d", rec.Code)
	}

	// 7. Delete stack
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/stacks/webapp", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /stacks/webapp failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/stacks/webapp", nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on second DELETE /stacks/webapp, got %d", rec.Code)
	}

	// 8. App Store: list, get, preview, deploy (plan + apply with start_after + error paths)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/apps?lang=en&q=nginx", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "nginx") {
		t.Fatalf("GET /apps failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/apps/nginx?lang=zh", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /apps/nginx failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/apps/no-such-template", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /apps/no-such-template expected 404, got %d", rec.Code)
	}

	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/apps/nginx/preview", map[string]any{
		"values": map[string]string{"APP_NAME": "store-nginx", "HTTP_PORT": "18082"},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "compose_yaml") {
		t.Fatalf("POST /apps/nginx/preview failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/apps/no-such-template/preview", map[string]any{}, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 previewing unknown app, got %d", rec.Code)
	}

	// Deploy mode=plan
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/apps/nginx/deploy", map[string]any{
		"mode":   "plan",
		"values": map[string]string{"APP_NAME": "plan-nginx", "HTTP_PORT": "18083"},
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !strings.Contains(string(resp.Data), `"mode":"plan"`) {
		t.Fatalf("POST /apps/nginx/deploy plan failed: %d %s", rec.Code, rec.Body.String())
	}
	// Deploy mode=apply + start_after
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/apps/nginx/deploy", map[string]any{
		"mode":        "apply",
		"start_after": true,
		"values":      map[string]string{"APP_NAME": "live-nginx", "HTTP_PORT": "18084"},
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated || !strings.Contains(string(resp.Data), `"mode":"apply"`) {
		t.Fatalf("POST /apps/nginx/deploy apply failed: %d %s", rec.Code, rec.Body.String())
	}
	// Invalid mode & unknown template
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/apps/nginx/deploy", map[string]any{"mode": "invalid"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid deploy mode, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/apps/unknown-tpl/deploy", map[string]any{"mode": "plan"}, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deploying unknown template, got %d", rec.Code)
	}
}

func TestAPIDockerExplorerAllRoutesAndSecretRedaction(t *testing.T) {
	t.Run("daemon_unavailable", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		t.Setenv("DOCKER_HOST", "")
		srv := newFastTestServer(t, nil)
		srv.SetDockerSocketPathForTest(filepath.Join(t.TempDir(), "missing.sock"))
		h := srv.Handler()
		sess, _ := setupAdmin(t, h, "")

		rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/docker/info", nil, sess, "", "")
		if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"available":false`) {
			t.Fatalf("expected unavailable docker info, got %d %s", rec.Code, rec.Body.String())
		}
		rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/docker/containers", nil, sess, "", "")
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 when docker unavailable, got %d %s", rec.Code, rec.Body.String())
		}
	})

	srv := newFastTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Now wire live fake Docker Engine Unix socket + POSIX shims (so docker prune never hits host CLI)
	testsim.ActivateShims(t)
	ds := testsim.NewDockerServer(t)
	srv.SetDockerSocketPathForTest(ds.SockPath())

	// 1. Info
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/docker/info", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"available":true`) {
		t.Fatalf("GET /docker/info wired failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. List containers (all=1 and all=0)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/docker/containers?all=1", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /docker/containers failed: %d %s", rec.Code, rec.Body.String())
	}
	var ctrs []struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		State string `json:"state"`
	}
	_ = json.Unmarshal(resp.Data, &ctrs)
	if len(ctrs) < 2 {
		t.Fatalf("expected >=2 seeded containers, got %d", len(ctrs))
	}
	var webID, workerID string
	for _, c := range ctrs {
		if strings.Contains(c.Name, "web") {
			webID = c.ID
		} else if strings.Contains(c.Name, "worker") {
			workerID = c.ID
		}
	}
	if webID == "" || workerID == "" {
		t.Fatalf("missing expected seeded containers: %+v", ctrs)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/docker/containers?all=0", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /docker/containers?all=0 failed: %d", rec.Code)
	}

	// 3. Inspect container — CRITICAL: secret env vars MUST be redacted!
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/docker/containers/"+webID+"/inspect", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /docker/containers/%s/inspect failed: %d %s", webID, rec.Code, rec.Body.String())
	}
	bodyStr := rec.Body.String()
	if !strings.Contains(bodyStr, "POSTGRES_PASSWORD=********") || !strings.Contains(bodyStr, "API_SECRET_TOKEN=********") {
		t.Fatalf("expected redacted Env markers in inspect output: %s", bodyStr)
	}
	for _, leaked := range []string{"super-secret-db-pass", "keel-sim-secret-999", "inline-pass"} {
		if strings.Contains(bodyStr, leaked) {
			t.Fatalf("SECURITY BUG: container inspect leaked secret %q: %s", leaked, bodyStr)
		}
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/docker/containers/!bad-id!/inspect", nil, sess, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid container id inspect, got %d", rec.Code)
	}
	t.Run("inspect_not_found", func(t *testing.T) {
		t.Setenv("KEEL_SIM_FAIL", "docker:inspect")
		rec, _ := doJSON(t, h, http.MethodGet, "/api/v1/docker/containers/deadbeef0000/inspect", nil, sess, "", "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on unknown container inspect, got %d", rec.Code)
		}
	})

	// 4. Container actions: pause, unpause, restart, stop, start, remove + validation errors
	for _, action := range []string{"pause", "unpause", "restart", "stop", "start"} {
		rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/docker/containers/"+webID+"/"+action, nil, sess, csrf, "")
		if rec.Code != http.StatusOK || !resp.OK {
			t.Fatalf("container action %s failed: %d %s", action, rec.Code, rec.Body.String())
		}
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/containers/"+workerID+"/remove", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("container remove failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/containers/!bad/start", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid container id action, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/containers/"+webID+"/explode", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported container action, got %d", rec.Code)
	}

	// 5. Container logs & stats
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/logs/tail?source=container:"+webID+"&lines=20", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "keel-demo-web") {
		t.Fatalf("GET /logs/tail container failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/docker/stats", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /docker/stats failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Images list / pull / remove
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/docker/images", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /docker/images failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/images/pull", map[string]string{"image": "bad image!!"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid OCI ref, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/docker/images/pull", map[string]string{"image": "busybox:1.36"}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /docker/images/pull failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/docker/images/!invalid!", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 removing invalid image id, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/docker/images/busybox:1.36?force=1", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /docker/images/busybox:1.36 failed: %d %s", rec.Code, rec.Body.String())
	}

	// 7. Volumes list / create / remove
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/docker/volumes", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /docker/volumes failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/volumes", map[string]string{"name": "sim-vol-1", "driver": "local"}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /docker/volumes failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/docker/volumes/!bad", nil, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 removing invalid volume name, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/docker/volumes/sim-vol-1", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /docker/volumes/sim-vol-1 failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Networks list / create
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/docker/networks", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /docker/networks failed: %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/networks", map[string]string{"name": "sim-net-1", "driver": "bridge"}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /docker/networks failed: %d %s", rec.Code, rec.Body.String())
	}

	// 9. System DF, Prune (all kinds + invalid), Convert (`docker run`)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/docker/df", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /docker/df failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, kind := range []string{"images", "containers", "volumes", "networks"} {
		rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/docker/prune", map[string]string{"kind": kind}, sess, csrf, "")
		if rec.Code != http.StatusOK || !resp.OK {
			t.Fatalf("POST /docker/prune (%s) failed: %d %s", kind, rec.Code, rec.Body.String())
		}
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/prune", map[string]string{"kind": "unsupported"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsupported prune kind, got %d", rec.Code)
	}

	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/docker/convert", map[string]string{
		"command": "docker run -d --name demo-api -p 8080:80 -e APP_ENV=prod nginx:alpine",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "nginx:alpine") {
		t.Fatalf("POST /docker/convert failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/docker/convert", map[string]string{"command": "echo not docker"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-docker convert command, got %d", rec.Code)
	}

	// 10. Fault-injection error paths across Docker Explorer & volume/network create
	t.Run("docker_fault_paths", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		ds.SetFault("/images/json", http.StatusInternalServerError, `{"message":"images boom"}`)
		ds.SetFault("/volumes/create", http.StatusInternalServerError, `{"message":"vol create boom"}`)
		ds.SetFault("/volumes", http.StatusInternalServerError, `{"message":"volumes boom"}`)
		ds.SetFault("/networks/create", http.StatusInternalServerError, `{"message":"net create boom"}`)
		ds.SetFault("/networks", http.StatusInternalServerError, `{"message":"networks boom"}`)
		ds.SetFault("/system/df", http.StatusInternalServerError, `{"message":"df boom"}`)
		ds.SetFault("/images/create", http.StatusInternalServerError, `{"message":"pull boom"}`)
		defer ds.ClearFaults()

		for _, ep := range []string{"/api/v1/docker/images", "/api/v1/docker/volumes", "/api/v1/docker/networks", "/api/v1/docker/df"} {
			r, _ := doJSON(t, h, http.MethodGet, ep, nil, sess, "", "")
			if r.Code != http.StatusBadGateway {
				t.Fatalf("expected 502 on faulted GET %s, got %d %s", ep, r.Code, r.Body.String())
			}
		}
		if r, _ := doJSON(t, h, http.MethodPost, "/api/v1/docker/volumes", map[string]string{"name": "err-vol", "driver": "local"}, sess, csrf, ""); r.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on faulted POST /docker/volumes, got %d %s", r.Code, r.Body.String())
		}
		if r, _ := doJSON(t, h, http.MethodPost, "/api/v1/docker/networks", map[string]string{"name": "err-net", "driver": "bridge"}, sess, csrf, ""); r.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on faulted POST /docker/networks, got %d %s", r.Code, r.Body.String())
		}
		if r, resp := doJSON(t, h, http.MethodPost, "/api/v1/docker/images/pull", map[string]string{"image": "alpine:latest"}, sess, csrf, ""); r.Code == http.StatusOK && !strings.Contains(string(resp.Data), `"ok":false`) {
			t.Fatalf("expected error or ok=false on faulted POST /docker/images/pull, got %d %s", r.Code, r.Body.String())
		}
	})
}

func TestAPIServicesAllSevenRoutesAndJournal(t *testing.T) {
	testsim.ActivateShims(t)

	srv := newFastTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	svcPayload := map[string]any{
		"name":           "worker-api",
		"description":    "Background worker",
		"exec_start":     "/usr/bin/env sleep 60",
		"working_dir":    "/tmp",
		"user":           "antigravity",
		"restart_policy": "always",
		"enabled":        true,
		"env":            map[string]string{"WORKER_QUEUE": "default"},
	}

	// 1. List (empty)
	rec, _ := doJSON(t, h, http.MethodGet, "/api/v1/services", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /services failed: %d", rec.Code)
	}

	// 2. Preview (create + delete)
	rec, resp := doJSON(t, h, http.MethodPost, "/api/v1/services/preview", map[string]any{
		"service": svcPayload, "action": "create",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK || !strings.Contains(string(resp.Data), "ExecStart=") {
		t.Fatalf("POST /services/preview failed: %d %s", rec.Code, rec.Body.String())
	}

	// 3. Create (POST) & Update (PUT)
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/services", svcPayload, sess, csrf, "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("POST /services failed: %d %s", rec.Code, rec.Body.String())
	}
	svcPayload["description"] = "Updated background worker"
	rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/services/worker-api", svcPayload, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /services/worker-api failed: %d %s", rec.Code, rec.Body.String())
	}

	// 4. Get (200 + 404) & List (populated)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/services/worker-api", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "Updated background worker") {
		t.Fatalf("GET /services/worker-api failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/services/no-such-svc", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /services/no-such-svc expected 404, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/services", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "worker-api") {
		t.Fatalf("GET /services missing worker-api: %d %s", rec.Code, rec.Body.String())
	}

	// 5. Service actions via systemctl shim + invalid action
	for _, action := range []string{"start", "restart", "status", "stop", "enable", "disable"} {
		rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/services/worker-api/action", map[string]string{
			"action": action,
		}, sess, csrf, "")
		if rec.Code != http.StatusOK || !resp.OK {
			t.Fatalf("POST /services/worker-api/action (%s) failed: %d %s", action, rec.Code, rec.Body.String())
		}
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/services/worker-api/action", map[string]string{
		"action": "invalid-op",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid service action, got %d", rec.Code)
	}

	// 6. Journal logs tail & download via journalctl shim
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/logs/tail?source=service:worker-api&lines=20", nil, sess, "", "")
	if rec.Code != http.StatusOK || !resp.OK {
		t.Fatalf("GET /logs/tail service journal failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/logs/download?source=service:worker-api&lines=10", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Disposition"), "keel-logs.log") {
		t.Fatalf("GET /logs/download service failed: %d hdr=%q", rec.Code, rec.Header().Get("Content-Disposition"))
	}

	// 7. Delete (200 + 404 on repeat)
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/services/worker-api", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /services/worker-api failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/services/worker-api", nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on second DELETE /services/worker-api, got %d", rec.Code)
	}
}

func TestAPIFilesFullLifecycleMultipartCSRFAndLogs(t *testing.T) {
	srv := newFastTestServer(t, nil)
	h := srv.Handler()
	sess, csrf := setupAdmin(t, h, "")

	// Configure an extra external file root to cover non-data root branches
	extRoot := t.TempDir()
	rec, _ := doJSON(t, h, http.MethodPut, "/api/v1/settings", map[string]any{
		"instance_name":   "files-test",
		"proxy_engine":    "caddy",
		"deadman_seconds": 30,
		"file_roots":      []string{extRoot},
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("configure file_roots failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. Roots
	rec, resp := doJSON(t, h, http.MethodGet, "/api/v1/files/roots", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"id":"root-1"`) {
		t.Fatalf("GET /files/roots failed: %d %s", rec.Code, rec.Body.String())
	}

	// 2. Mkdir (data root, external root, protected path)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/mkdir", map[string]string{
		"root": "data", "path": "notes/sub",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /files/mkdir data failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/mkdir", map[string]string{
		"root": "root-1", "path": "extdir",
	}, sess, csrf, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /files/mkdir root-1 failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/mkdir", map[string]string{
		"root": "data", "path": "auth/sub",
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 mkdir under protected path, got %d", rec.Code)
	}

	// 3. Preview & Write across data + external root + syntax extensions
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/preview", map[string]string{
		"root": "data", "path": "notes/readme.md", "content": "# Hello Keel\nneedle-token\n",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "Hello Keel") {
		t.Fatalf("POST /files/preview failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/preview", map[string]string{
		"root": "data", "path": "auth/admin.json", "content": "nope",
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 previewing protected path, got %d", rec.Code)
	}

	for _, f := range []struct{ root, path, content string }{
		{"data", "notes/readme.md", "# Hello Keel\nneedle-token\n"},
		{"data", "notes/Caddyfile", ":80 {\n  respond \"ok\"\n}\n"},
		{"data", "notes/Dockerfile", "FROM alpine:3.20\n"},
		{"data", "notes/app.json", `{"k":"v"}`},
		{"data", "notes/app.yaml", "a: 1\n"},
		{"data", "notes/run.sh", "#!/bin/sh\necho hi\n"},
		{"data", "notes/main.go", "package main\n"},
		{"data", "notes/script.py", "print(1)\n"},
		{"data", "notes/index.html", "<h1>hi</h1>"},
		{"data", "notes/style.css", "body{}"},
		{"data", "notes/app.js", "console.log(1)"},
		{"data", "notes/conf.toml", "k = 1\n"},
		{"data", "notes/doc.xml", "<a/>"},
		{"data", "notes/app.log", "INFO started\n"},
		{"data", "notes/app.conf", "x=1\n"},
		{"data", "notes/fw.nft", "table inet keel {}\n"},
		{"root-1", "extdir/ext.txt", "external-content\n"},
	} {
		rec, _ = doJSON(t, h, http.MethodPut, "/api/v1/files/content", map[string]string{
			"root": f.root, "path": f.path, "content": f.content,
		}, sess, csrf, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT /files/content %s:%s failed: %d %s", f.root, f.path, rec.Code, rec.Body.String())
		}
		// Read back to exercise syntax detection
		rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/content?root="+f.root+"&path="+f.path, nil, sess, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /files/content %s:%s failed: %d %s", f.root, f.path, rec.Code, rec.Body.String())
		}
	}

	// Write a binary file directly in notes/ to test stat/read binary detection
	if err := os.WriteFile(filepath.Join(srv.Store().DataDir(), "notes", "bin.dat"), []byte{0x00, 0x01, 0xff, 0xfe}, 0o640); err != nil {
		t.Fatalf("write binary fixture: %v", err)
	}

	// 4. List & Stat (file, dir, binary, missing, protected)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files?root=data&path=notes", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "readme.md") {
		t.Fatalf("GET /files failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files?root=data&path=auth", nil, sess, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 listing protected dir, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/stat?root=data&path=notes/readme.md", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"editable":true`) {
		t.Fatalf("GET /files/stat text failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/stat?root=data&path=notes/bin.dat", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"binary":true`) {
		t.Fatalf("GET /files/stat binary failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/stat?root=data&path=notes/nope.txt", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 stat missing file, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/stat?root=data&path=auth", nil, sess, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 stat protected path, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/content?root=data&path=notes", nil, sess, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reading directory content, got %d", rec.Code)
	}

	// 5. Multipart upload: WITHOUT CSRF -> 403! WITH CSRF -> 201!
	makeUploadReq := func(dir, filename, payload string, withCSRF bool) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("root", "data")
		_ = mw.WriteField("path", dir)
		if filename != "" {
			fw, _ := mw.CreateFormFile("file", filename)
			_, _ = fw.Write([]byte(payload))
		}
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/files/upload", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.AddCookie(sess)
		if withCSRF {
			req.Header.Set("X-Keel-CSRF", csrf)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	upNoCSRF := makeUploadReq("notes", "uploaded.txt", "upload-body-42", false)
	if upNoCSRF.Code != http.StatusForbidden {
		t.Fatalf("multipart upload WITHOUT X-Keel-CSRF must return 403, got %d %s", upNoCSRF.Code, upNoCSRF.Body.String())
	}
	upOK := makeUploadReq("notes", "uploaded.txt", "upload-body-42", true)
	if upOK.Code != http.StatusCreated {
		t.Fatalf("multipart upload WITH X-Keel-CSRF failed: %d %s", upOK.Code, upOK.Body.String())
	}
	upMissingFile := makeUploadReq("notes", "", "", true)
	if upMissingFile.Code != http.StatusBadRequest {
		t.Fatalf("multipart upload without file field expected 400, got %d", upMissingFile.Code)
	}
	upProtected := makeUploadReq("auth", "evil.json", "x", true)
	if upProtected.Code != http.StatusForbidden {
		t.Fatalf("multipart upload into protected dir expected 403, got %d", upProtected.Code)
	}

	// 6. Download (200 + 404 + 403)
	dlReq := httptest.NewRequest(http.MethodGet, "/api/v1/files/download?root=data&path=notes/uploaded.txt", nil)
	dlReq.AddCookie(sess)
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK || dlRec.Body.String() != "upload-body-42" || !strings.Contains(dlRec.Header().Get("Content-Disposition"), "uploaded.txt") {
		t.Fatalf("GET /files/download failed: %d body=%q cd=%q", dlRec.Code, dlRec.Body.String(), dlRec.Header().Get("Content-Disposition"))
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/download?root=data&path=notes/missing.txt", nil, sess, "", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 downloading missing file, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/files/download?root=data&path=auth/admin.json", nil, sess, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 downloading protected file, got %d", rec.Code)
	}

	// 7. Rename, Chmod, Search
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/rename", map[string]string{
		"root": "data", "from": "notes/uploaded.txt", "to": "notes/renamed.txt",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /files/rename failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/rename", map[string]string{
		"root": "data", "from": "notes/renamed.txt", "to": "notes/readme.md",
	}, sess, csrf, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 renaming onto existing file, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/chmod", map[string]string{
		"root": "data", "path": "notes/renamed.txt", "mode": "0640",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /files/chmod valid failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/search?root=data&path=notes&q=needle-token", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "readme.md") {
		t.Fatalf("GET /files/search failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/search?root=data&q=", nil, sess, "", "")
	if rec.Code != http.StatusOK || string(resp.Data) != "[]" {
		t.Fatalf("GET /files/search empty q failed: %d %s", rec.Code, rec.Body.String())
	}

	// 8. Batch copy (including dir via copyPathBounded), move, delete -> trash -> restore -> empty
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "copy", "paths": []string{"notes/renamed.txt"}, "dest": "notes/sub",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "notes/renamed.txt") {
		t.Fatalf("batch copy failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "move", "paths": []string{"notes/sub/renamed.txt"}, "dest": "notes/moved",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "notes/sub/renamed.txt") {
		t.Fatalf("batch move failed: %d %s", rec.Code, rec.Body.String())
	}
	// Move to trash (permanent=false)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "delete", "paths": []string{"notes/moved/renamed.txt"}, "permanent": false,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("batch soft-delete failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/trash?root=data", nil, sess, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /files/trash failed: %d %s", rec.Code, rec.Body.String())
	}
	var trashItems []struct {
		ID           string `json:"id"`
		OriginalPath string `json:"original_path"`
	}
	_ = json.Unmarshal(resp.Data, &trashItems)
	if len(trashItems) == 0 {
		t.Fatalf("expected >=1 trash item, got %s", rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/trash/restore", map[string]string{
		"root": "data", "id": trashItems[0].ID,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /files/trash/restore failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/trash/restore", map[string]string{
		"root": "data", "id": "../bad",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid trash id, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files/trash?root=data", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /files/trash failed: %d %s", rec.Code, rec.Body.String())
	}

	// 9. Archive & Extract (.tar.gz + .zip + unsafe tar symlink rejection)
	for _, ext := range []string{"notes/pack.tar.gz", "notes/pack.zip"} {
		rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/archive", map[string]any{
			"root": "data", "paths": []string{"notes/readme.md"}, "output": ext,
		}, sess, csrf, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /files/archive (%s) failed: %d %s", ext, rec.Code, rec.Body.String())
		}
		rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/extract", map[string]string{
			"root": "data", "path": ext, "dest": "notes/extracted-" + filepath.Ext(ext)[1:],
		}, sess, csrf, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /files/extract (%s) failed: %d %s", ext, rec.Code, rec.Body.String())
		}
	}
	// Craft a tar.gz containing a symlink to verify extract rejects unsafe tar entry types (403)
	evilTarPath := filepath.Join(srv.Store().DataDir(), "notes", "evil.tar.gz")
	{
		var b bytes.Buffer
		gw := gzip.NewWriter(&b)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
		_ = tw.Close()
		_ = gw.Close()
		_ = os.WriteFile(evilTarPath, b.Bytes(), 0o640)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/extract", map[string]string{
		"root": "data", "path": "notes/evil.tar.gz", "dest": "notes/out-evil",
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 extracting tar symlink, got %d %s", rec.Code, rec.Body.String())
	}

	// 10. Remote fetch SSRF guard (bad scheme -> 400, loopback -> 403 ssrf_blocked)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/fetch", map[string]string{
		"root": "data", "url": "ftp://example.com/a", "dest": "notes/f.txt",
	}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-http fetch scheme, got %d", rec.Code)
	}
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/fetch", map[string]string{
		"root": "data", "url": "http://127.0.0.1:1/secret", "dest": "notes/f.txt",
	}, sess, csrf, "")
	if rec.Code != http.StatusForbidden || resp.Error.Code != "ssrf_blocked" {
		t.Fatalf("expected 403 ssrf_blocked fetching loopback, got %d %s", rec.Code, rec.Body.String())
	}

	// 11. Delete file, non-empty dir conflict (409), recursive dir delete (200), top-level system dir (403)
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files?root=data&path=notes/renamed.txt", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /files file failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files?root=data&path=notes/moved", nil, sess, csrf, "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting non-empty dir without recursive, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files?root=data&path=notes/moved&recursive=true", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /files recursive dir failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files?root=data&path=sites", nil, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting top-level system dir sites, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files?root=data&path=notes/no-such-file.txt", nil, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting missing file, got %d", rec.Code)
	}

	// 12. Extra file error & edge paths: recursive dir batch copy, self-copy guard, permanent delete, trash conflict, bad rename/chmod/extract, external delete
	_, _ = doJSON(t, h, http.MethodPut, "/api/v1/files/content", map[string]string{
		"root": "data", "path": "notes/dirsrc/inner.txt", "content": "nested-copy",
	}, sess, csrf, "")
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "copy", "paths": []string{"notes/dirsrc"}, "dest": "notes/dirdst",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "notes/dirsrc") {
		t.Fatalf("recursive dir batch copy failed: %d %s", rec.Code, rec.Body.String())
	}
	// Self-copy error entry, invalid batch action, empty paths, protected dest
	rec, resp = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "copy", "paths": []string{"notes/dirsrc", "notes/missing.txt", "auth/admin.json"}, "dest": "notes/dirsrc/child",
	}, sess, csrf, "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), "cannot copy directory into itself") {
		t.Fatalf("expected self-copy error entry, got %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "delete", "paths": []string{"notes/dirdst"}, "permanent": true,
	}, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("permanent batch dir delete failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{"action": "nope", "paths": []string{"notes/a"}}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid batch action, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{"action": "delete", "paths": []string{}}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty batch paths, got %d", rec.Code)
	}
	// Trash restore conflict (409) & missing (404)
	_, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/batch", map[string]any{
		"root": "data", "action": "delete", "paths": []string{"notes/dirsrc/inner.txt"}, "permanent": false,
	}, sess, csrf, "")
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/files/trash?root=data", nil, sess, "", "")
	var conflictTrash []struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(resp.Data, &conflictTrash)
	if len(conflictTrash) > 0 {
		// Recreate file at original path so restore returns 409 already_exists
		_, _ = doJSON(t, h, http.MethodPut, "/api/v1/files/content", map[string]string{
			"root": "data", "path": "notes/dirsrc/inner.txt", "content": "blocker",
		}, sess, csrf, "")
		rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/trash/restore", map[string]string{
			"root": "data", "id": conflictTrash[0].ID,
		}, sess, csrf, "")
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 trash restore conflict, got %d %s", rec.Code, rec.Body.String())
		}
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/trash/restore", map[string]string{"root": "data", "id": "tr_missing"}, sess, csrf, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 restoring missing trash id, got %d", rec.Code)
	}
	// Rename/Chmod/Extract/Fetch validation & external root delete
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/rename", map[string]string{"root": "data", "from": "", "to": "notes/x"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 renaming empty path, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/rename", map[string]string{"root": "data", "from": "auth/admin.json", "to": "notes/x"}, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 renaming protected path, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/chmod", map[string]string{"root": "data", "path": "notes/readme.md", "mode": "99"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on short chmod mode, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/chmod", map[string]string{"root": "data", "path": "auth/admin.json", "mode": "0600"}, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 chmod protected path, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/archive", map[string]any{"root": "data", "paths": []string{"notes/readme.md"}, "output": "notes/bad.rar"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on unsupported archive ext, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/extract", map[string]string{"root": "data", "path": "notes/readme.md", "dest": "notes/out"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 extracting non-archive, got %d", rec.Code)
	}
	_ = os.WriteFile(filepath.Join(srv.Store().DataDir(), "notes", "bad.zip"), []byte("not-a-zip"), 0o640)
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/extract", map[string]string{"root": "data", "path": "notes/bad.zip", "dest": "notes/out"}, sess, csrf, "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 extracting corrupt zip, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodPost, "/api/v1/files/fetch", map[string]string{"root": "data", "url": "https://example.com/a", "dest": "auth/pwn.json"}, sess, csrf, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 fetching into protected path, got %d", rec.Code)
	}
	rec, _ = doJSON(t, h, http.MethodDelete, "/api/v1/files?root=root-1&path=extdir/ext.txt", nil, sess, csrf, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE external root file failed: %d %s", rec.Code, rec.Body.String())
	}

	// 13. Logs sources, tail, download (all validateLogSource prefixes + invalid targets)
	rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/logs/sources", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(string(resp.Data), `"audit"`) {
		t.Fatalf("GET /logs/sources failed: %d %s", rec.Code, rec.Body.String())
	}
	for _, validSrc := range []string{"", "audit", "keel", "site:demo", "stack:demo"} {
		rec, resp = doJSON(t, h, http.MethodGet, "/api/v1/logs/tail?source="+validSrc+"&lines=10", nil, sess, "", "")
		if rec.Code != http.StatusOK || !resp.OK {
			t.Fatalf("GET /logs/tail source=%q failed: %d %s", validSrc, rec.Code, rec.Body.String())
		}
	}
	for _, badSrc := range []string{"bogus:xyz", "site:BAD!NAME", "stack:BAD!NAME", "service:BAD!NAME", "container:!bad!"} {
		rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/logs/tail?source="+badSrc, nil, sess, "", "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on invalid log source %q, got %d", badSrc, rec.Code)
		}
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/logs/download?source=audit&lines=10", nil, sess, "", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("GET /logs/download audit failed: %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	rec, _ = doJSON(t, h, http.MethodGet, "/api/v1/logs/download?source=bogus:xyz", nil, sess, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid log source download, got %d", rec.Code)
	}
}
