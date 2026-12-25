package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/testsim"
)

func TestRuntimeStacksDockerServicesLogsAndUpdatesSimulated(t *testing.T) {
	_, _, traceFile := testsim.ActivateShims(t)
	dockerSim := testsim.NewDockerServer(t)

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()
	m.SetDockerSocketPath(dockerSim.SockPath())
	ctx := context.Background()

	// 1. Stacks: Preview, Save, Get, Adopt, RunStackAction, Delete
	stSpec := model.Stack{
		Name:        "sim-web",
		Description: "simulated web stack",
		ComposeYAML: "services:\n  web:\n    image: nginx:alpine\n",
		Env:         map[string]string{"API_TOKEN": "super-secret-token", "PORT": "8080"},
		Enabled:     true,
	}
	prevUp, err := m.PreviewStack(stSpec, "update")
	if err != nil || !prevUp.Valid {
		t.Fatalf("PreviewStack update failed: %+v err=%v", prevUp, err)
	}
	if _, _, err := m.SaveStack(stSpec, "tester", "unit"); err != nil {
		t.Fatalf("SaveStack failed: %v", err)
	}
	// Simulate external drift on compose.yaml then AdoptStack
	composeAbs, err := st.SafePath("stacks/sim-web/compose.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(composeAbs, []byte("services:\n  web:\n    image: nginx:1.27-alpine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AdoptStack("sim-web", "tester", "unit"); err != nil {
		t.Fatalf("AdoptStack failed: %v", err)
	}
	for _, action := range []string{"validate", "up", "restart", "pull", "down"} {
		ar, aErr := m.RunStackAction(ctx, "sim-web", action)
		if aErr != nil || !ar.OK {
			t.Fatalf("RunStackAction(%s) failed: %+v err=%v", action, ar, aErr)
		}
	}
	if _, err := m.RunStackAction(ctx, "sim-web", "bogus"); err == nil {
		t.Fatal("expected error for unsupported stack action")
	}
	prevDel, err := m.PreviewStack(stSpec, "delete")
	if err != nil || !prevDel.Valid || prevDel.Risk != "high" {
		t.Fatalf("PreviewStack delete failed: %+v err=%v", prevDel, err)
	}

	// 2. Docker Explorer: DockerInfo, ListContainers, ContainerInspect (secret redaction!),
	// ContainerAction, ContainerStats, PullImage, RemoveImage, ListImages, ListVolumes, ListNetworks, SystemDF, PruneUnused
	info, err := m.DockerInfo(ctx)
	if err != nil || info["available"] != true {
		t.Fatalf("DockerInfo failed: %+v err=%v", info, err)
	}
	ctrs, err := m.ListContainers(ctx, true)
	if err != nil || len(ctrs) == 0 {
		t.Fatalf("ListContainers failed: len=%d err=%v", len(ctrs), err)
	}
	cid := ctrs[0].ID

	inspected, err := m.ContainerInspect(ctx, cid)
	if err != nil {
		t.Fatalf("ContainerInspect via socket failed: %v", err)
	}
	if !strings.Contains(inspected, "********") || strings.Contains(inspected, "supersecret") {
		t.Fatalf("ContainerInspect did not redact secret env:\n%s", inspected)
	}
	if _, err := m.ContainerInspect(ctx, "../bad"); err == nil {
		t.Fatal("expected invalid container ID rejected in ContainerInspect")
	}

	for _, action := range []string{"restart", "stop", "start", "pause", "unpause", "remove"} {
		ar, aErr := m.ContainerAction(ctx, cid, action)
		if aErr != nil || !ar.OK {
			t.Fatalf("ContainerAction(%s) failed: %+v err=%v", action, ar, aErr)
		}
	}
	if _, err := m.ContainerAction(ctx, cid, "explode"); err == nil {
		t.Fatal("expected unsupported container action rejected")
	}
	if _, err := m.ContainerAction(ctx, "; rm -rf /", "start"); err == nil {
		t.Fatal("expected invalid container ID rejected")
	}

	if ar, err := m.PullImage(ctx, "nginx:alpine"); err != nil || !ar.OK {
		t.Fatalf("PullImage failed: %+v err=%v", ar, err)
	}
	if _, err := m.PullImage(ctx, "; bad image"); err == nil {
		t.Fatal("expected invalid image ref rejected in PullImage")
	}
	if ar, err := m.RemoveImage(ctx, "nginx:alpine", true); err != nil || !ar.OK {
		t.Fatalf("RemoveImage failed: %+v err=%v", ar, err)
	}
	if _, err := m.RemoveImage(ctx, "; bad", false); err == nil {
		t.Fatal("expected invalid image ID rejected in RemoveImage")
	}
	if stats, err := m.ContainerStats(ctx); err != nil || len(stats) == 0 {
		t.Fatalf("ContainerStats failed: len=%d err=%v", len(stats), err)
	}
	if imgs, err := m.ListImages(ctx); err != nil || len(imgs) == 0 {
		t.Fatalf("ListImages failed: len=%d err=%v", len(imgs), err)
	}
	if vols, err := m.ListVolumes(ctx); err != nil || len(vols) == 0 {
		t.Fatalf("ListVolumes failed: len=%d err=%v", len(vols), err)
	}
	if nets, err := m.ListNetworks(ctx); err != nil || len(nets) == 0 {
		t.Fatalf("ListNetworks failed: len=%d err=%v", len(nets), err)
	}
	if df, err := m.SystemDF(ctx); err != nil || df.ImagesCount == 0 {
		t.Fatalf("SystemDF failed: %+v err=%v", df, err)
	}
	for _, pruneKind := range []string{"containers", "all", "system"} {
		if pr, err := m.PruneUnused(ctx, pruneKind); err != nil || !pr.OK {
			t.Fatalf("PruneUnused(%q) failed: %+v err=%v", pruneKind, pr, err)
		}
	}

	// 3. Services: SaveService, GetService, ListServices, PreviewService (delete), RunServiceAction, DeleteService
	svcSpec := model.ServiceSpec{
		Name:        "sim-worker",
		Description: "background worker",
		ExecStart:   "/usr/local/bin/worker --serve",
		WorkingDir:  "/srv/worker",
		User:        "worker",
		Env:         map[string]string{"LOG_LEVEL": "info"},
		Enabled:     true,
	}
	if _, _, err := m.SaveService(svcSpec, "tester", "unit"); err != nil {
		t.Fatalf("SaveService failed: %v", err)
	}
	gotSvc, err := m.GetService("sim-worker")
	if err != nil || gotSvc.Name != "sim-worker" {
		t.Fatalf("GetService failed: %+v err=%v", gotSvc, err)
	}
	if _, err := m.GetService("../bad"); err == nil {
		t.Fatal("expected invalid service name rejected")
	}
	svcList, err := m.ListServices()
	if err != nil || len(svcList) != 1 {
		t.Fatalf("ListServices failed: len=%d err=%v", len(svcList), err)
	}
	for _, action := range []string{"start", "status", "restart", "reload", "enable", "disable", "stop"} {
		ar, aErr := m.RunServiceAction(ctx, "sim-worker", action)
		if aErr != nil || !ar.OK {
			t.Fatalf("RunServiceAction(%s) failed: %+v err=%v", action, ar, aErr)
		}
	}
	// install as non-root degrades honestly to DryRun (unless running as root).
	_, _ = m.RunServiceAction(ctx, "sim-worker", "install")
	if _, err := m.RunServiceAction(ctx, "sim-worker", "invalid-act"); err == nil {
		t.Fatal("expected unsupported service action error")
	}
	if prevSvcDel, err := m.PreviewService(svcSpec, "delete"); err != nil || !prevSvcDel.Valid || prevSvcDel.Risk != "high" {
		t.Fatalf("PreviewService delete failed: %+v err=%v", prevSvcDel, err)
	}

	// 4. LogSources, TailLogs, TailLogsSince across audit, stack, container (socket!), service (journalctl!), site
	_ = st.AppendAudit(model.AuditEvent{
		Actor: "admin", Source: "web", Action: "site.save", Target: "demo", Status: "ok", Summary: "saved demo",
	})
	_ = st.AppendAudit(model.AuditEvent{
		Actor: "admin", Source: "web", Action: "auth.login", Target: "127.0.0.1", Status: "denied", Summary: "bad pass",
	})
	_ = st.AppendAudit(model.AuditEvent{
		Actor: "admin", Source: "web", Action: "backup.run", Target: "daily", Status: "error", Summary: "disk full",
	})

	sources := m.LogSources()
	joinedSources := strings.Join(sources, ",")
	if !strings.Contains(joinedSources, "stack:sim-web") || !strings.Contains(joinedSources, "service:sim-worker") {
		t.Fatalf("expected stack and service in LogSources, got %v", sources)
	}

	auditLogs, err := m.TailLogs("audit", 50, "", "")
	if err != nil || len(auditLogs) < 3 {
		t.Fatalf("TailLogs audit failed: len=%d err=%v", len(auditLogs), err)
	}
	errOnly, err := m.TailLogs("audit", 50, "disk", "error")
	if err != nil || len(errOnly) != 1 || errOnly[0].Level != "error" {
		t.Fatalf("TailLogs filtered failed: %+v err=%v", errOnly, err)
	}

	ctrLogs, err := m.TailLogsSince("container", cid, 50, "", "", "")
	if err != nil || len(ctrLogs) == 0 {
		t.Fatalf("TailLogsSince container via socket failed: len=%d err=%v", len(ctrLogs), err)
	}
	stackLogs, err := m.TailLogsSince("stack", "sim-web", 50, "", "", "")
	if err != nil || len(stackLogs) == 0 {
		t.Fatalf("TailLogsSince stack failed: len=%d err=%v", len(stackLogs), err)
	}
	svcLogs, err := m.TailLogsSince("service", "sim-worker", 50, "", "", "")
	if err != nil || len(svcLogs) == 0 {
		t.Fatalf("TailLogsSince service (journalctl) failed: len=%d err=%v", len(svcLogs), err)
	}

	// Site access log tailing
	siteLog := filepath.Join(t.TempDir(), "site.log")
	if err := os.WriteFile(siteLog, []byte("2026-12-20T12:00:01Z GET /health 200\n2026-12-20T12:00:02Z GET /err 500 error\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _ = st.AtomicWrite("sites/demo.json", `{"name":"demo","access_log_path":`+`"`+siteLog+`"}`+"\n", store.WriteMeta{Target: "site:demo", Summary: "seed"})
	siteLogs, err := m.TailLogsSince("site:demo", "", 50, "", "", "")
	if err != nil || len(siteLogs) == 0 {
		t.Fatalf("TailLogsSince site failed: len=%d err=%v", len(siteLogs), err)
	}

	// Cleanup stack & service via DeleteStack / DeleteService
	if _, err := m.DeleteStack("sim-web", "tester", "unit"); err != nil {
		t.Fatalf("DeleteStack failed: %v", err)
	}
	if _, err := m.DeleteService("sim-worker", "tester", "unit"); err != nil {
		t.Fatalf("DeleteService failed: %v", err)
	}

	// 5. parseDnfUpdates & OS updates cache
	var dnf model.OSUpdateInfo
	parseDnfUpdates("Last metadata expiration check: 0:10:00 ago.\n\nopenssl.x86_64 3.0.13-1.el9 baseos\ncurl.x86_64 8.0.1-2.el9 baseos\n", &dnf)
	if dnf.PendingCount != 2 || len(dnf.Packages) != 2 {
		t.Fatalf("unexpected parseDnfUpdates: %+v", dnf)
	}
	InvalidateUpdatesCache()
	upd := ListOSUpdates(ctx)
	if upd.Manager != "apt" || upd.PendingCount == 0 {
		t.Fatalf("expected apt updates from shim, got %+v", upd)
	}

	// Verify shims recorded calls cleanly.
	trace, err := testsim.ReadTrace(traceFile)
	if err != nil || len(trace) == 0 {
		t.Fatalf("expected shim trace entries, got len=%d err=%v", len(trace), err)
	}
}

func TestRuntimeCLIFallbacksConvertConsoleAndUpdates(t *testing.T) {
	// 1. Exercise CLI fallback paths (forcing socket off via SetDockerSocketPath(""))
	fakeDir := writeFakeDocker(t, `
cmd="$1 $2"
case "$cmd" in
  "info --format")
    if [ "$3" = "{{json .}}" ]; then
      echo '{"ServerVersion":"27.1.0","OperatingSystem":"Ubuntu","Architecture":"x86_64","NCPU":4,"MemTotal":8589934592,"Containers":2,"ContainersRunning":1,"ContainersStopped":1,"Images":3}'
    else
      echo "27.1.0"
    fi
    exit 0
    ;;
  "compose version")
    echo "Docker Compose version v2.29.0"
    exit 0
    ;;
  "ps -a")
    if echo "$*" | grep -q "json"; then
      echo '{"ID":"abc123456789","Names":"/api","Image":"nginx:alpine","State":"running","Status":"Up 2h","Ports":"127.0.0.1:8080->80/tcp, 80/tcp","Labels":"com.docker.compose.project=keel-api,com.docker.compose.service=api","CreatedAt":"2026-12-20"}'
      echo '{"ID":"def123456789","Names":"/job","Image":"alpine","State":"exited","Status":"Exited (0)","Ports":"","Labels":"com.docker.compose.project=keel-api,com.docker.compose.service=job","CreatedAt":"2026-12-20"}'
    else
      echo "keel-api|running|Up 2h"
      echo "keel-bad|restarting|Restarting (unhealthy)"
      echo "keel-down|exited|Exited (0)"
    fi
    exit 0
    ;;
  "stats --no-stream")
    echo '{"ID":"abc123456789","Name":"api","CPUPerc":"12.5%","MemUsage":"128MiB / 2GiB"}'
    exit 0
    ;;
  "inspect abc123456789")
    echo '[{"Id":"abc123456789","Config":{"Env":["APP_ENV=prod","DB_PASSWORD=cli-secret"]}}]'
    exit 0
    ;;
  "logs --timestamps")
    echo "2026-12-20T12:00:01Z cli log line ok"
    echo "2026-12-20T12:00:02Z error: cli failure"
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
`)
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()
	m.SetDockerSocketPath("") // force CLI fallback!
	ctx := context.Background()

	info, err := m.DockerInfo(ctx)
	if err != nil || info["server_version"] != "27.1.0" {
		t.Fatalf("CLI DockerInfo failed: %+v err=%v", info, err)
	}
	ctrs, err := m.ListContainers(ctx, true)
	if err != nil || len(ctrs) != 2 || ctrs[0].Project != "keel-api" {
		t.Fatalf("CLI ListContainers failed: %+v err=%v", ctrs, err)
	}
	stats, err := m.ContainerStats(ctx)
	if err != nil || len(stats) != 1 || stats[0].MemUsedBytes != 128*1024*1024 || stats[0].MemLimitBytes != 2*1024*1024*1024 {
		t.Fatalf("CLI ContainerStats failed: %+v err=%v", stats, err)
	}
	insp, err := m.ContainerInspect(ctx, "abc123456789")
	if err != nil || !strings.Contains(insp, "DB_PASSWORD=********") || strings.Contains(insp, "cli-secret") {
		t.Fatalf("CLI ContainerInspect failed/leaked: %s err=%v", insp, err)
	}
	logs, err := m.TailLogsSince("container:abc123456789", "", 50, "", "", "5m")
	if err != nil || len(logs) != 2 {
		t.Fatalf("CLI TailLogsSince with relative since failed: %+v err=%v", logs, err)
	}

	// Also exercise direct CLI fallback in queryAllStackStatuses + helper parsers.
	m.invalidateContainerCache()
	if got := parseIECSize("1.5KiB"); got == 0 {
		t.Fatal("expected non-zero parseIECSize KiB")
	}
	if got := parseIECSize("1GiB"); got != 1024*1024*1024 {
		t.Fatalf("parseIECSize GiB = %d", got)
	}
	if got := parseIECSize("512B"); got != 512 {
		t.Fatalf("parseIECSize B = %d", got)
	}
	if got := formatDockerBytes(512); got != "512B" {
		t.Fatalf("formatDockerBytes 512 = %q", got)
	}
	if got := formatDockerBytes(2 * 1024 * 1024 * 1024); !strings.HasSuffix(got, "GB") {
		t.Fatalf("formatDockerBytes GB = %q", got)
	}
	if got := truncateOutput("abcdef", 3); !strings.Contains(got, "truncated") {
		t.Fatalf("truncateOutput = %q", got)
	}
	if !isSafeSinceToken("5m") || !isSafeSinceToken("2026-12-20T12:00:00Z") || isSafeSinceToken("; rm -rf /") {
		t.Fatal("unexpected isSafeSinceToken results")
	}
	if _, ok := parseSinceCursor("2026-12-20T12:00:00Z"); !ok {
		t.Fatal("expected RFC3339 parseSinceCursor ok")
	}

	// 2. ConvertDockerRun comprehensive flags (multiline, mount, network, label, workdir, user, privileged, platform, cap-add/drop, entrypoint, env-file)
	richRun := `docker container run -d \
		--name "My-App_01" \
		-p 127.0.0.1:8080:80 \
		--mount type=bind,source=/srv/app,target=/data \
		--network app-net \
		--hostname web01 \
		--workdir /app \
		--user 1000:1000 \
		--label env=prod \
		--platform linux/amd64 \
		--cap-add NET_BIND_SERVICE \
		--cap-drop ALL \
		--pull always \
		--privileged \
		--env-file .env.prod \
		-e SOLO_KEY \
		-e SECRET=val123 \
		--entrypoint /bin/sh \
		--memory 256m \
		--cpus 0.5 \
		--restart always \
		alpine:3.20 -c "echo hi"`
	conv, err := ConvertDockerRun(richRun)
	if err != nil {
		t.Fatalf("ConvertDockerRun rich flags failed: %v", err)
	}
	for _, want := range []string{"privileged: true", "working_dir: '/app'", "hostname: 'web01'", "platform: 'linux/amd64'", "cap_add:", "cap_drop:", "entrypoint: '/bin/sh'"} {
		if !strings.Contains(conv.ComposeYAML, want) {
			t.Fatalf("ConvertDockerRun missing %q in:\n%s", want, conv.ComposeYAML)
		}
	}

	// 3. ExecConsole allow-list commands + shell mode
	for _, cmd := range []string{"uname -a", "uptime", "hostname", "id", "whoami", "df -h", "ls -la"} {
		res, err := m.ExecConsole(ctx, cmd, false)
		if err != nil || res.Mode != "allowlist" {
			t.Fatalf("ExecConsole(%q) failed: res=%+v err=%v", cmd, res, err)
		}
	}
	shellRes, err := m.ExecConsole(ctx, "echo shell-ok", true)
	if err != nil || shellRes.Mode != "shell" || !strings.Contains(shellRes.Output, "shell-ok") {
		t.Fatalf("ExecConsole shell mode failed: %+v err=%v", shellRes, err)
	}

	// 4. ValidateService error cases
	for _, bad := range []model.ServiceSpec{
		{Name: "../bad", ExecStart: "/bin/true"},
		{Name: "noexec"},
		{Name: "multilineexec", ExecStart: "/bin/true\nExecStart=/bin/sh"},
		{Name: "badwork", ExecStart: "/bin/true", WorkingDir: "/srv\ninjected"},
		{Name: "badrestart", ExecStart: "/bin/true", RestartPolicy: "always\nUser=root"},
		{Name: "baduser", ExecStart: "/bin/true", User: "root\nExecStart=/bin/sh"},
	} {
		if errs := ValidateService(bad); len(errs) == 0 {
			t.Fatalf("ValidateService(%s) expected validation errors", bad.Name)
		}
	}

	// 5. OS updates fallback paths: dnf, yum, apk, and none
	for _, pm := range []struct {
		bin, out, wantMgr string
	}{
		{"dnf", "curl.x86_64 8.1-1.el9 baseos\n", "dnf"},
		{"yum", "openssl.x86_64 3.1-1.el7 updates\n", "yum"},
		{"apk", "busybox-1.36.1-r1 x86_64 {busybox} [upgradable from: busybox-1.36.1-r0]\n", "apk"},
	} {
		dir := t.TempDir()
		script := "#!/bin/sh\nprintf '" + pm.out + "'\n"
		if err := os.WriteFile(filepath.Join(dir, pm.bin), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir)
		InvalidateUpdatesCache()
		u := ListOSUpdates(ctx)
		if u.Manager != pm.wantMgr || u.PendingCount != 1 {
			t.Fatalf("ListOSUpdates(%s) got %+v", pm.bin, u)
		}
	}
	t.Setenv("PATH", t.TempDir())
	InvalidateUpdatesCache()
	if u := ListOSUpdates(ctx); u.Manager != "none" {
		t.Fatalf("expected manager=none on empty PATH, got %+v", u)
	}
}
