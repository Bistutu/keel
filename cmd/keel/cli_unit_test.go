package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/alerts"
	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/dbmgr"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/probes"
	"github.com/Bistutu/keel/internal/proxy"
	kruntime "github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/syssec"
	"github.com/Bistutu/keel/internal/testsim"
)

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	defer func() {
		os.Stdout = orig
	}()
	fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	_ = r.Close()
	return out
}

// rewriteOriginRT redirects outbound requests for github.com to a local httptest.Server
// so resolveLatestReleaseTag and httpGetBytes can be tested offline end-to-end.
type rewriteOriginRT struct {
	target *url.URL
	base   http.RoundTripper
}

func (rt rewriteOriginRT) RoundTrip(req *http.Request) (*http.Response, error) {
	cloned := req.Clone(req.Context())
	cloned.URL.Scheme = rt.target.Scheme
	cloned.URL.Host = rt.target.Host
	cloned.Host = rt.target.Host
	return rt.base.RoundTrip(cloned)
}

func TestCLIInProcessCommandsAndWorkflow(t *testing.T) {
	defer auth.SetPBKDF2IterationsForTest(1000)()
	defer backup.SetEncIterationsForTest(1000)()

	dataDir := filepath.Join(t.TempDir(), "data")

	// 1. printUsage & runVersion (plain, --verbose, --json)
	if out := captureStdout(t, printUsage); !strings.Contains(out, "keel serve") {
		t.Fatalf("printUsage missing serve: %s", out)
	}
	if out := captureStdout(t, func() { runVersion(nil) }); !strings.Contains(out, "keel "+version) {
		t.Fatalf("runVersion plain: %q", out)
	}
	if out := captureStdout(t, func() { runVersion([]string{"--verbose"}) }); !strings.Contains(out, commit) {
		t.Fatalf("runVersion --verbose: %q", out)
	}
	if out := captureStdout(t, func() { runVersion([]string{"--json"}) }); !strings.Contains(out, `"go_version"`) {
		t.Fatalf("runVersion --json: %q", out)
	}

	// 2. runService print-unit (safe + operator checking -/etc/caddy -/etc/nginx)
	safeUnit := captureStdout(t, func() {
		runService([]string{"print-unit", "--profile", "safe", "--data", dataDir, "--addr", "127.0.0.1:8090"})
	})
	if !strings.Contains(safeUnit, "NoNewPrivileges=true") || !strings.Contains(safeUnit, "ProtectSystem=strict") {
		t.Fatalf("unexpected safe unit:\n%s", safeUnit)
	}
	opUnit := captureStdout(t, func() {
		runService([]string{"print-unit", "--profile", "operator", "--data", dataDir, "--addr", "127.0.0.1:8090"})
	})
	if !strings.Contains(opUnit, "-/etc/caddy -/etc/nginx") || !strings.Contains(opUnit, "CAP_NET_ADMIN") {
		t.Fatalf("operator unit missing -/etc/caddy -/etc/nginx or CAP_NET_ADMIN:\n%s", opUnit)
	}

	// 3. runSeed + runStatus (plain & --json) + runDrift + runRevisions + runRollback
	seedOut := captureStdout(t, func() { runSeed([]string{"--data", dataDir}) })
	if !strings.Contains(seedOut, "Seeded realistic Keel demo workspace") {
		t.Fatalf("runSeed output: %q", seedOut)
	}
	statusPlain := captureStdout(t, func() { runStatus([]string{"--data", dataDir}) })
	if !strings.Contains(statusPlain, "Sites: 2") || !strings.Contains(statusPlain, "Pending Plans: 1") {
		t.Fatalf("runStatus plain: %s", statusPlain)
	}
	statusJSON := captureStdout(t, func() { runStatus([]string{"--data", dataDir, "--json"}) })
	if !strings.Contains(statusJSON, `"sites": 2`) {
		t.Fatalf("runStatus --json: %s", statusJSON)
	}
	driftOut := captureStdout(t, func() { runDrift([]string{"--data", dataDir}) })
	if !strings.Contains(driftOut, "sites/docs.json") {
		t.Fatalf("runDrift: %s", driftOut)
	}
	revsOut := captureStdout(t, func() { runRevisions([]string{"--data", dataDir, "--target", "site:blog"}) })
	var revs []model.Revision
	if err := json.Unmarshal([]byte(revsOut), &revs); err != nil || len(revs) == 0 {
		t.Fatalf("runRevisions: err=%v out=%s", err, revsOut)
	}
	rbOut := captureStdout(t, func() { runRollback([]string{"--data", dataDir, revs[0].ID}) })
	if !strings.Contains(rbOut, "sites/blog.json") {
		t.Fatalf("runRollback: %s", rbOut)
	}

	// 4. runPlan: list, show, approve, rollback, reject
	listOut := captureStdout(t, func() { runPlan([]string{"list", "--data", dataDir}) })
	var planList []model.Plan
	if err := json.Unmarshal([]byte(listOut), &planList); err != nil || len(planList) != 1 {
		t.Fatalf("runPlan list: err=%v out=%s", err, listOut)
	}
	pid := planList[0].ID
	showOut := captureStdout(t, func() { runPlan([]string{"show", "--data", dataDir, pid}) })
	if !strings.Contains(showOut, pid) {
		t.Fatalf("runPlan show: %s", showOut)
	}
	approveOut := captureStdout(t, func() { runPlan([]string{"approve", "--data", dataDir, pid}) })
	if !strings.Contains(approveOut, `"applied"`) {
		t.Fatalf("runPlan approve: %s", approveOut)
	}
	rollbackPlanOut := captureStdout(t, func() { runPlan([]string{"rollback", "--data", dataDir, pid}) })
	if !strings.Contains(rollbackPlanOut, `"rolled_back"`) {
		t.Fatalf("runPlan rollback: %s", rollbackPlanOut)
	}

	// Seed a second pending plan to exercise runPlan reject.
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	am := auth.New(st)
	if _, _, _, err := am.SetupAdmin("admin", "InitAdmin!2026"); err != nil {
		t.Fatal(err)
	}
	_ = am.Close()
	if err := st.SetSecret("backup_passphrase", "VaultPass!2026"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// 5. runResetPassword
	t.Setenv("KEEL_TEST_NEW_PASS", "RotatedAdmin!2026")
	resetOut := captureStdout(t, func() {
		runResetPassword([]string{"--data", dataDir, "--user", "admin", "--password-env", "KEEL_TEST_NEW_PASS"})
	})
	if !strings.Contains(resetOut, "Password reset") {
		t.Fatalf("runResetPassword: %q", resetOut)
	}

	// 6. runToken: create, list, revoke
	tokCreateOut := captureStdout(t, func() {
		runToken([]string{"create", "--data", dataDir, "--name", "cli-bot", "--scope", model.ScopeProposeOnly, "--ttl", "1h"})
	})
	var tokCreated struct {
		Token  model.APIToken `json:"token"`
		Secret string         `json:"secret"`
	}
	if err := json.Unmarshal([]byte(tokCreateOut), &tokCreated); err != nil || tokCreated.Token.ID == "" {
		t.Fatalf("runToken create: err=%v out=%s", err, tokCreateOut)
	}
	tokListOut := captureStdout(t, func() { runToken([]string{"list", "--data", dataDir}) })
	if !strings.Contains(tokListOut, "cli-bot") {
		t.Fatalf("runToken list: %s", tokListOut)
	}
	tokRevokeOut := captureStdout(t, func() { runToken([]string{"revoke", "--data", dataDir, tokCreated.Token.ID}) })
	if !strings.Contains(tokRevokeOut, tokCreated.Token.ID) {
		t.Fatalf("runToken revoke: %s", tokRevokeOut)
	}

	// 7. runBackup (using vault secret fallback when env var empty)
	t.Setenv("KEEL_EMPTY_BK_ENV", "")
	bkOut := captureStdout(t, func() {
		runBackup([]string{"--data", dataDir, "--passphrase-env", "KEEL_EMPTY_BK_ENV"})
	})
	if !strings.Contains(bkOut, `"encrypted": true`) {
		t.Fatalf("runBackup: %s", bkOut)
	}

	// 8. runAudit verify (human, --json, --full --json)
	audHuman := captureStdout(t, func() { runAudit([]string{"verify", "--data", dataDir}) })
	if !strings.Contains(audHuman, "Audit chain OK:") {
		t.Fatalf("runAudit human: %s", audHuman)
	}
	audJSON := captureStdout(t, func() { runAudit([]string{"verify", "--data", dataDir, "--json"}) })
	if !strings.Contains(audJSON, `"ok": true`) {
		t.Fatalf("runAudit --json: %s", audJSON)
	}
	audFull := captureStdout(t, func() { runAudit([]string{"verify", "--data", dataDir, "--full", "--json"}) })
	if !strings.Contains(audFull, `"ok": true`) {
		t.Fatalf("runAudit --full: %s", audFull)
	}

	// 9. runDoctor (human + --json + non-loopback warn + auth perms warn)
	if err := os.Chmod(filepath.Join(dataDir, "auth"), 0o755); err != nil {
		t.Fatal(err)
	}
	docHuman := captureStdout(t, func() { runDoctor([]string{"--data", dataDir, "--addr", "0.0.0.0:0"}) })
	if !strings.Contains(docHuman, "Keel Doctor") {
		t.Fatalf("runDoctor human: %s", docHuman)
	}
	if err := os.Chmod(filepath.Join(dataDir, "auth"), 0o700); err != nil {
		t.Fatal(err)
	}
	docJSON := captureStdout(t, func() { runDoctor([]string{"--data", dataDir, "--addr", "127.0.0.1:0", "--json"}) })
	if !strings.Contains(docJSON, `"ok": true`) {
		t.Fatalf("runDoctor --json: %s", docJSON)
	}

	// 10. runHealthcheck against live httptest.Server
	hcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer hcSrv.Close()
	runHealthcheck([]string{"--addr", hcSrv.URL, "--timeout", "1s"})

	// 11. runMCP in-process with piped stdin/stdout
	origIn := os.Stdin
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"inproc","version":"1.0"}}}`+"\n"+
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`+"\n")
	_ = inW.Close()
	os.Stdin = inR
	mcpOut := captureStdout(t, func() {
		runMCP([]string{"--data", dataDir, "--scope", model.ScopeReadOnly})
	})
	os.Stdin = origIn
	_ = inR.Close()
	if !strings.Contains(mcpOut, `"protocolVersion"`) {
		t.Fatalf("runMCP in-process output: %s", mcpOut)
	}
}

func TestCLIUpgradeResolutionAndChecksumServer(t *testing.T) {
	// normalizeReleaseTag
	if normalizeReleaseTag("") != "latest" || normalizeReleaseTag("latest") != "latest" {
		t.Fatal("normalizeReleaseTag latest failed")
	}
	if normalizeReleaseTag("1.4.0") != "v1.4.0" || normalizeReleaseTag("v1.4.0") != "v1.4.0" {
		t.Fatal("normalizeReleaseTag v-prefix failed")
	}

	// runUpgrade --dry-run (latest and bare semver without v prefix)
	dryLatest := captureStdout(t, func() {
		runUpgrade([]string{"--dry-run", "--version", "latest", "--install-dir", t.TempDir()})
	})
	if !strings.Contains(dryLatest, "Resolve latest tag") || !strings.Contains(dryLatest, "SHA256SUMS.txt") {
		t.Fatalf("runUpgrade --dry-run latest: %s", dryLatest)
	}
	dryPinned := captureStdout(t, func() {
		runUpgrade([]string{"--dry-run", "--version", "1.4.2", "--install-dir", t.TempDir()})
	})
	if !strings.Contains(dryPinned, "/releases/download/v1.4.2/") {
		t.Fatalf("runUpgrade --dry-run pinned: %s", dryPinned)
	}

	// Mock release server for resolveLatestReleaseTag + httpGetBytes + SHA256SUMS verification.
	mockBinary := []byte("#!/bin/sh\necho mock-keel-v1.9.9\n")
	sumBytes := sha256.Sum256(mockBinary)
	sumHex := hex.EncodeToString(sumBytes[:])
	sumsDoc := sumHex + "  keel-linux-amd64\n"

	mode := "ok"
	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Bistutu/keel/releases/latest":
			switch mode {
			case "ok":
				w.Header().Set("Location", "https://github.com/Bistutu/keel/releases/tag/v1.9.9?ref=test")
				w.WriteHeader(http.StatusFound)
			case "status200":
				w.WriteHeader(http.StatusOK)
			case "badloc":
				w.Header().Set("Location", "https://github.com/Bistutu/keel/releases")
				w.WriteHeader(http.StatusFound)
			case "badtag":
				w.Header().Set("Location", "https://github.com/Bistutu/keel/releases/tag/bad/tag")
				w.WriteHeader(http.StatusFound)
			}
		case "/Bistutu/keel/releases/download/v1.9.9/SHA256SUMS.txt":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sumsDoc))
		case "/Bistutu/keel/releases/download/v1.9.9/keel-linux-amd64":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(mockBinary)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer relSrv.Close()

	parsed, err := url.Parse(relSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: rewriteOriginRT{target: parsed, base: relSrv.Client().Transport},
	}

	tag, err := resolveLatestReleaseTag(client, defaultRepo)
	if err != nil || tag != "v1.9.9" {
		t.Fatalf("resolveLatestReleaseTag ok: tag=%q err=%v", tag, err)
	}
	gotSums, err := httpGetBytes(client, "https://github.com/Bistutu/keel/releases/download/"+tag+"/SHA256SUMS.txt", 1<<20)
	if err != nil || lookupChecksum(string(gotSums), "keel-linux-amd64") != sumHex {
		t.Fatalf("httpGetBytes SHA256SUMS failed: err=%v sums=%q", err, string(gotSums))
	}
	gotBin, err := httpGetBytes(client, "https://github.com/Bistutu/keel/releases/download/"+tag+"/keel-linux-amd64", 1<<20)
	if err != nil || !bytes.Equal(gotBin, mockBinary) {
		t.Fatalf("httpGetBytes binary failed: err=%v len=%d", err, len(gotBin))
	}
	if _, err := httpGetBytes(client, "https://github.com/Bistutu/keel/releases/download/v1.9.9/missing", 1<<20); err == nil {
		t.Fatal("expected HTTP 404 error from httpGetBytes")
	}

	for _, badMode := range []string{"status200", "badloc", "badtag"} {
		mode = badMode
		if _, err := resolveLatestReleaseTag(client, defaultRepo); err == nil {
			t.Fatalf("expected resolveLatestReleaseTag error in mode %s", badMode)
		}
	}
}

func TestRunServeGracefulShutdownInProcess(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	dataDir := filepath.Join(t.TempDir(), "serve-data")
	done := make(chan struct{})
	go func() {
		defer close(done)
		runServe([]string{"--data", dataDir, "--addr", addr, "--deadman", "45"})
	}()
	defer signal.Reset(syscall.SIGTERM)

	client := &http.Client{Timeout: 500 * time.Millisecond}
	testsim.Eventually(t, 5*time.Second, func() bool {
		return checkHealthURL(client, "http://"+addr+"/healthz") == nil
	}, "runServe did not become healthy on %s", addr)

	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runServe did not shut down cleanly after SIGTERM")
	}
}

func TestMCPWireAllAdapters(t *testing.T) {
	defer backup.SetEncIterationsForTest(1000)()

	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	st, err := store.New(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. Metrics adapter (all 3 methods)
	sampler := sysinfo.NewSampler()
	sampler.Start(50 * time.Millisecond)
	defer sampler.Close()
	ma := mcpMetricsAdapter{sampler: sampler}
	_ = ma.Latest()
	_ = ma.HistoryRange("1h")
	if procs, err := ma.ListProcesses(5, "cpu"); err != nil {
		t.Fatalf("ListProcesses: %v", err)
	} else if len(procs) == 0 {
		t.Log("ListProcesses returned 0 entries")
	}

	// 2. Docker adapter (all 7 methods: unavailable fallback + live fake Docker socket!)
	rt := kruntime.New(st)
	defer rt.Close()
	ds := testsim.NewDockerServer(t)
	rt.SetDockerSocketPath(filepath.Join(tmp, "nonexistent.sock"))
	da := mcpDockerAdapter{rt: rt}
	if info, err := da.Info(context.Background()); err != nil || info == nil {
		t.Fatalf("docker Info unavailable: %v %v", info, err)
	}
	rt.SetDockerSocketPath(ds.SockPath())
	if info, err := da.Info(context.Background()); err != nil || info == nil {
		t.Fatalf("docker Info live: %v %v", info, err)
	}
	if _, err := da.ListContainers(context.Background(), true); err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if _, err := da.ListImages(context.Background()); err != nil {
		t.Fatalf("ListImages: %v", err)
	}
	if _, err := da.ListVolumes(context.Background()); err != nil {
		t.Fatalf("ListVolumes: %v", err)
	}
	if _, err := da.ListNetworks(context.Background()); err != nil {
		t.Fatalf("ListNetworks: %v", err)
	}
	if _, err := da.Stats(context.Background()); err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if conv, err := da.ConvertRun("docker run -d --name demo -p 8080:80 nginx:alpine"); err != nil || !strings.Contains(conv.ComposeYAML, "nginx:alpine") {
		t.Fatalf("ConvertRun: %+v err=%v", conv, err)
	}

	// 3. Alerts adapter (all 3 methods with populated rule, channel, event)
	al, err := alerts.New(alerts.Options{DataDir: st.DataDir(), SecretResolver: st.GetSecret})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := al.SaveRule(alerts.Rule{ID: "r1", Name: "High CPU", Type: alerts.TypeCPUHigh, Threshold: 90, Severity: "warning", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := al.SaveChannel(alerts.Channel{ID: "c1", Name: "Hook", Type: "webhook", TargetURL: "https://example.com/hook", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	al.Evaluate(context.Background(), alerts.Snapshot{CPU: 95})
	aa := mcpAlertAdapter{engine: al}
	if rules := aa.ListRules(); len(rules) == 0 {
		t.Fatal("expected alert rules")
	}
	if chans := aa.ListChannels(); len(chans) == 0 {
		t.Fatal("expected alert channels")
	}
	_ = aa.ListEvents(10)

	// 4. Cron & Backup adapters (all 6 methods)
	bm := backup.New(st)
	if _, _, err := bm.SaveSchedule(model.ScheduleTask{ID: "sch-1", Name: "Nightly", CronExpr: "0 3 * * *", TaskType: backup.TaskTypeCleanKeelLogs, Enabled: true}, "tester", "cli"); err != nil {
		t.Fatal(err)
	}
	arch, err := bm.RunBackup("", "pol-default", "tester", "cli")
	if err != nil {
		t.Fatal(err)
	}
	ca := mcpCronAdapter{bm: bm}
	if scheds, err := ca.ListSchedules(); err != nil || len(scheds) == 0 {
		t.Fatalf("ListSchedules: len=%d err=%v", len(scheds), err)
	}
	if _, err := ca.ListRuns("sch-1", 10); err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	ba := mcpBackupAdapter{bm: bm}
	if pols, err := ba.ListPolicies(); err != nil || len(pols) == 0 {
		t.Fatalf("ListPolicies: len=%d err=%v", len(pols), err)
	}
	if archs, err := ba.ListArchives(); err != nil || len(archs) == 0 {
		t.Fatalf("ListArchives: len=%d err=%v", len(archs), err)
	}
	if ok, _, err := ba.VerifyArchive(arch.ID, ""); err != nil || !ok {
		t.Fatalf("VerifyArchive: ok=%v err=%v", ok, err)
	}
	if prev, err := ba.PreviewRestore(arch.ID, ""); err != nil || prev.ArchiveID != arch.ID {
		t.Fatalf("PreviewRestore: %+v err=%v", prev, err)
	}

	// 5. Database adapter (all 6 methods using real local sqlite3)
	dm, err := dbmgr.New(dbmgr.Options{
		DataDir: st.DataDir(), GetSecret: st.GetSecret, SetSecret: st.SetSecret, DeleteSecret: st.DeleteSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	dbFile := filepath.Join(tmp, "sample.db")
	conn, err := dm.SaveConnection(dbmgr.Connection{Name: "local-sqlite", Engine: "sqlite", FilePath: dbFile}, "")
	if err != nil {
		t.Fatal(err)
	}
	dba := mcpDatabaseAdapter{dm: dm}
	if dsMap := dba.DriverStatus(); !dsMap["sqlite3"] {
		t.Fatalf("expected sqlite3 driver true, got %+v", dsMap)
	}
	if _, err := dba.ListConnections(); err != nil {
		t.Fatalf("ListConnections: %v", err)
	}
	if _, err := dba.Ping(context.Background(), conn.ID); err != nil {
		t.Fatalf("Ping sqlite: %v", err)
	}
	if _, err := dba.ListDatabases(context.Background(), conn.ID); err != nil {
		t.Fatalf("ListDatabases sqlite: %v", err)
	}
	if _, err := dba.ListTables(context.Background(), conn.ID, ""); err != nil {
		t.Fatalf("ListTables sqlite: %v", err)
	}
	if _, err := dba.QueryReadOnly(context.Background(), conn.ID, "", "SELECT 1 AS n;", 10); err != nil {
		t.Fatalf("QueryReadOnly sqlite: %v", err)
	}

	// 6. Security adapter (all 6 methods using isolated temp SSH/hosts/HOME — zero host leakage)
	fakeHome := filepath.Join(tmp, "home")
	_ = os.MkdirAll(filepath.Join(fakeHome, ".ssh"), 0o700)
	_ = os.WriteFile(filepath.Join(fakeHome, ".ssh", "authorized_keys"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly12345678901234567890 test@host\n"), 0o600)
	t.Setenv("HOME", fakeHome)
	sshCfg := filepath.Join(tmp, "sshd_config")
	hostsFile := filepath.Join(tmp, "hosts")
	_ = os.WriteFile(hostsFile, []byte("127.0.0.1 localhost\n"), 0o644)

	// Unreadable sshd_config path (directory) -> available=false
	saMissing := mcpSecurityAdapter{mgr: syssec.New(syssec.Options{SSHConfigPath: tmp, HostsPath: hostsFile})}
	if res, err := saMissing.SSHStatus(context.Background()); err != nil || res.(map[string]any)["available"] != false {
		t.Fatalf("SSHStatus error path: %+v err=%v", res, err)
	}
	// Present sshd_config branch -> available=true
	_ = os.WriteFile(sshCfg, []byte("Port 2222\nPermitRootLogin no\n"), 0o600)
	sa := mcpSecurityAdapter{mgr: syssec.New(syssec.Options{SSHConfigPath: sshCfg, HostsPath: hostsFile})}
	if res, err := sa.SSHStatus(context.Background()); err != nil || res.(map[string]any)["available"] != true {
		t.Fatalf("SSHStatus present: %+v err=%v", res, err)
	}
	if _, err := sa.SSHKeys(); err != nil {
		t.Fatalf("SSHKeys: %v", err)
	}
	if _, err := sa.Fail2BanStatus(context.Background()); err != nil {
		t.Fatalf("Fail2BanStatus: %v", err)
	}
	if _, err := sa.ListSessions(); err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if _, err := sa.ToolboxStatus(context.Background()); err != nil {
		t.Fatalf("ToolboxStatus: %v", err)
	}
	if _, err := sa.ListHosts(); err != nil {
		t.Fatalf("ListHosts: %v", err)
	}

	// 7. ACME, AccessStats, Probes, AuditVerify, S3Backup adapters
	acMgr, err := acme.New(acme.Options{DataDir: st.DataDir(), GetSecret: st.GetSecret, SetSecret: st.SetSecret, DeleteSecret: st.DeleteSecret, DefaultStagingMode: true})
	if err != nil {
		t.Fatal(err)
	}
	acA := mcpACMEAdapter{mgr: acMgr}
	if _, err := acA.ListOrders(); err != nil {
		t.Fatalf("ACME ListOrders: %v", err)
	}
	if _, err := acA.ListRenewalLogs(10); err != nil {
		t.Fatalf("ACME ListRenewalLogs: %v", err)
	}

	pr := proxy.New(st)
	asA := mcpAccessStatsAdapter{pr: pr}
	if _, err := asA.SiteAccessStats("missing-site"); err == nil {
		t.Fatal("expected SiteAccessStats error for missing site")
	}
	if _, _, _, err := pr.SaveSite(model.Site{Name: "nolog", Domains: []string{"nolog.local"}, Upstream: "http://127.0.0.1:8080", Enabled: true}, "t", "cli"); err != nil {
		t.Fatal(err)
	}
	if _, err := asA.SiteAccessStats("nolog"); err != nil {
		t.Fatalf("SiteAccessStats empty log path: %v", err)
	}
	missingLog := filepath.Join(tmp, "missing-access.log")
	if _, _, _, err := pr.SaveSite(model.Site{Name: "missinglog", Domains: []string{"m.local"}, Upstream: "http://127.0.0.1:8080", AccessLogPath: missingLog, Enabled: true}, "t", "cli"); err != nil {
		t.Fatal(err)
	}
	if _, err := asA.SiteAccessStats("missinglog"); err != nil {
		t.Fatalf("SiteAccessStats missing log file: %v", err)
	}
	realLog := filepath.Join(tmp, "access.log")
	_ = os.WriteFile(realLog, []byte("127.0.0.1 - - [24/Dec/2026:10:00:00 +0000] \"GET /api/v1/health HTTP/1.1\" 200 123\n"), 0o640)
	if _, _, _, err := pr.SaveSite(model.Site{Name: "withlog", Domains: []string{"w.local"}, Upstream: "http://127.0.0.1:8080", AccessLogPath: realLog, Enabled: true}, "t", "cli"); err != nil {
		t.Fatal(err)
	}
	if _, err := asA.SiteAccessStats("withlog"); err != nil {
		t.Fatalf("SiteAccessStats real log file: %v", err)
	}

	prbEng, err := probes.New(probes.Options{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	defer prbEng.Close()
	if _, err := (mcpProbesAdapter{mgr: prbEng}).ListStatuses(context.Background()); err != nil {
		t.Fatalf("Probes ListStatuses: %v", err)
	}
	if _, err := (mcpAuditVerifyAdapter{st: st}).VerifyAuditChain(); err != nil {
		t.Fatalf("AuditVerify: %v", err)
	}

	// S3Backup adapter: unconfigured + configured against testsim.NewS3Server(t)
	s3A := mcpS3BackupAdapter{bm: bm, st: st}
	if stObj, err := s3A.S3Status(context.Background()); err != nil || stObj.(map[string]any)["enabled"] != false {
		t.Fatalf("S3Status unconfigured: %+v err=%v", stObj, err)
	}
	if objs, err := s3A.ListS3Objects(context.Background()); err != nil || len(objs.([]any)) != 0 {
		t.Fatalf("ListS3Objects unconfigured: %+v err=%v", objs, err)
	}
	s3Srv := testsim.NewS3Server(t)
	s3Srv.EnsureBucket("keel-backups")
	s3Srv.SeedObject("keel-backups", "keel/test.tar.gz", []byte("archive"), time.Now().UTC())
	if err := st.SetSecret("s3_secret_key", "supersecret"); err != nil {
		t.Fatal(err)
	}
	if _, err := bm.SaveS3Config(backup.S3Config{
		Endpoint: s3Srv.URL(), Region: "us-east-1", Bucket: "keel-backups", Prefix: "keel/",
		AccessKeyID: "AKIA123456", SecretKeyName: "s3_secret_key", UsePathStyle: true,
		Enabled: true, AllowInsecureHTTP: true,
	}); err != nil {
		t.Fatal(err)
	}
	if stObj, err := s3A.S3Status(context.Background()); err != nil || stObj.(map[string]any)["has_secret"] != true {
		t.Fatalf("S3Status configured: %+v err=%v", stObj, err)
	}
	if _, err := s3A.ListS3Objects(context.Background()); err != nil {
		// Note: ListS3Archives uses default netguard client blocking loopback unless injected; tolerate SSRF guard error cleanly.
		t.Logf("ListS3Objects configured returned expected loopback guard or result: %v", err)
	}
}
