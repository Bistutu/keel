package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

func TestStackMaskingAndValidateCompose(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	saved, _, err := m.SaveStack(model.Stack{
		Name:        "demo-web",
		ComposeYAML: "services:\n  web:\n    image: nginx:alpine\n",
		Env:         map[string]string{"DB_PASSWORD": "super-secret-value", "APP_ENV": "prod"},
		Enabled:     true,
	}, "tester", "unit")
	if err != nil {
		t.Fatalf("SaveStack failed: %v", err)
	}
	if !saved.EnvMasked || saved.Env["DB_PASSWORD"] != "********" {
		t.Fatalf("SaveStack must return masked env, got masked=%v env=%v", saved.EnvMasked, saved.Env)
	}

	got, err := m.GetStack("demo-web")
	if err != nil {
		t.Fatal(err)
	}
	if !got.EnvMasked || got.Env["DB_PASSWORD"] != "********" {
		t.Fatalf("GetStack leaked plaintext env: %+v", got.Env)
	}

	list, err := m.ListStacks()
	if err != nil || len(list) != 1 || !list[0].EnvMasked || list[0].Env["DB_PASSWORD"] != "********" {
		t.Fatalf("ListStacks leaked plaintext env or wrong count: err=%v list=%+v", err, list)
	}

	keys, err := m.GetStackEnvKeys("demo-web")
	if err != nil || len(keys) != 2 {
		t.Fatalf("GetStackEnvKeys failed: %v %v", err, keys)
	}
	vals, err := m.GetStackEnvValues("demo-web")
	if err != nil || vals["DB_PASSWORD"] != "super-secret-value" {
		t.Fatalf("GetStackEnvValues failed: %v %v", err, vals)
	}

	if msgs := ValidateComposeYAML("\tservices:\n\t  a: b"); len(msgs) == 0 {
		t.Fatal("expected tab indentation warning")
	}
}

func TestExecConsoleStrictAllowlistAndLimitBuffer(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	ctx := context.Background()

	for _, bad := range []string{
		"uptime; id",
		"cat /etc/passwd",
		"uname && whoami",
		"rm -rf /",
		"date -s 2020-01-01",
		"ps eww",
		"ps auxe",
		"ps -E",
		"ls /etc",
		"ls ../../",
		"hostname foo",
	} {
		if _, err := m.ExecConsole(ctx, bad, false); err == nil {
			t.Fatalf("expected allowlist to reject %q", bad)
		}
	}

	res, err := m.ExecConsole(ctx, "date -u", false)
	if err != nil || res.ExitCode != 0 || res.Mode != "allowlist" {
		t.Fatalf("expected safe date -u to pass, got res=%+v err=%v", res, err)
	}

	lb := newLimitBuffer(10)
	_, _ = lb.Write([]byte("0123456789abcdef"))
	if !lb.Truncated() || !strings.HasPrefix(lb.String(), "0123456789") {
		t.Fatalf("limitBuffer did not cap output: truncated=%v out=%q", lb.Truncated(), lb.String())
	}
}

func TestConvertDockerRun(t *testing.T) {
	cmd := `docker run -d --name MyApp -p 8080:80 -v /srv/data:/data -v /var/run/docker.sock:/var/run/docker.sock -e FOO=bar --restart unless-stopped --cpus=1.5 -m 512m nginx:alpine nginx -g "daemon off;"`
	res, err := ConvertDockerRun(cmd)
	if err != nil {
		t.Fatalf("ConvertDockerRun failed: %v", err)
	}
	if res.StackName != "myapp" {
		t.Fatalf("expected slug myapp, got %q", res.StackName)
	}
	if res.Env["FOO"] != "bar" {
		t.Fatalf("expected extracted env FOO=bar, got %+v", res.Env)
	}
	if !strings.Contains(res.ComposeYAML, "services:") || !strings.Contains(res.ComposeYAML, "8080:80") || !strings.Contains(res.ComposeYAML, "cpus: '1.5'") {
		t.Fatalf("unexpected compose output:\n%s", res.ComposeYAML)
	}
	if len(res.Warnings) < 2 {
		t.Fatalf("expected warnings for 0.0.0.0 port and docker.sock, got %v", res.Warnings)
	}
	if _, err := ConvertDockerRun("echo hello"); err == nil {
		t.Fatal("expected error for non-docker command")
	}
}

func TestParseOSUpdatesHelpers(t *testing.T) {
	var apt model.OSUpdateInfo
	parseAptUpdates("Inst openssl [3.0.11] (3.0.13 Debian-Security)\nInst curl [8.0] (8.1 Debian)\n", &apt)
	if apt.PendingCount != 2 || apt.SecurityCount != 1 {
		t.Fatalf("unexpected apt parse: %+v", apt)
	}
	var apk model.OSUpdateInfo
	parseApkUpdates("busybox-1.36.1-r1 aarch64 {busybox} [upgradable from: busybox-1.36.1-r0]\n", &apk)
	if apk.PendingCount != 1 {
		t.Fatalf("unexpected apk parse: %+v", apk)
	}
}

func writeFakeDocker(t *testing.T, scriptBody string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "docker")
	content := "#!/bin/sh\n" + scriptBody + "\n"
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
	return dir
}

func TestDockerCreateNetworkAndVolumeValidationAndUnavailable(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	ctx := context.Background()

	var valErr *ValidationError
	for _, tc := range []struct {
		name, driver string
		wantMsg      string
	}{
		{"; rm -rf /", "bridge", "invalid docker network name"},
		{"", "bridge", "invalid docker network name"},
		{"app-net", "custom", "unsupported network driver"},
	} {
		if _, err := m.CreateNetwork(ctx, tc.name, tc.driver); !errors.As(err, &valErr) || valErr.Message != tc.wantMsg {
			t.Fatalf("CreateNetwork(%q, %q) got err=%v, want ValidationError(%q)", tc.name, tc.driver, err, tc.wantMsg)
		}
	}

	for _, tc := range []struct {
		name, driver string
		wantMsg      string
	}{
		{"; rm -rf /", "local", "invalid docker volume name"},
		{"", "local", "invalid docker volume name"},
		{"app-vol", "bad/driver", "invalid docker volume driver"},
	} {
		if _, err := m.CreateVolume(ctx, tc.name, tc.driver); !errors.As(err, &valErr) || valErr.Message != tc.wantMsg {
			t.Fatalf("CreateVolume(%q, %q) got err=%v, want ValidationError(%q)", tc.name, tc.driver, err, tc.wantMsg)
		}
	}

	res, err := m.CreateNetwork(ctx, "app-net", "")
	if !errors.Is(err, ErrDockerUnavailable) || !res.DryRun || res.Command != "docker network create --driver bridge app-net" {
		t.Fatalf("expected ErrDockerUnavailable dry-run for network create, got res=%+v err=%v", res, err)
	}
	res, err = m.CreateVolume(ctx, "app-vol", "")
	if !errors.Is(err, ErrDockerUnavailable) || !res.DryRun || res.Command != "docker volume create --driver local app-vol" {
		t.Fatalf("expected ErrDockerUnavailable dry-run for volume create, got res=%+v err=%v", res, err)
	}
}

func TestDockerCreateAndExplorerWithFakeCLI(t *testing.T) {
	fakeDir := writeFakeDocker(t, `
cmd="$1 $2"
case "$cmd" in
  "info --format")
    echo "27.0.3"
    exit 0
    ;;
  "compose version")
    echo "Docker Compose version v2.29.0"
    exit 0
    ;;
  "network create")
    name="$5"
    if [ "$name" = "fail-net" ]; then
      echo "network already exists" >&2
      exit 1
    fi
    if [ "$name" = "silent-fail" ]; then
      exit 1
    fi
    echo "netid-$4-$5"
    exit 0
    ;;
  "volume create")
    name="$5"
    if [ "$name" = "fail-vol" ]; then
      echo "volume driver failed" >&2
      exit 1
    fi
    if [ "$name" = "silent-vol" ]; then
      exit 1
    fi
    echo "$5"
    exit 0
    ;;
  "network ls")
    echo '{"ID":"abc123","Name":"app-net","Driver":"bridge","Scope":"local"}'
    exit 0
    ;;
  "volume ls")
    echo '{"Name":"app-vol","Driver":"local","Mountpoint":"/var/lib/docker/volumes/app-vol","Scope":"local"}'
    exit 0
    ;;
  "volume rm")
    echo "app-vol"
    exit 0
    ;;
  "images --format")
    echo '{"ID":"sha256:1","Repository":"nginx","Tag":"alpine","Size":"40MB","CreatedSince":"2 days ago"}'
    exit 0
    ;;
  "system df")
    echo '{"Type":"Images","TotalCount":"3","Size":"120MB"}'
    echo '{"Type":"Containers","TotalCount":"2","Size":"12MB"}'
    echo '{"Type":"Local Volumes","TotalCount":"1","Size":"50MB"}'
    echo '{"Type":"Build Cache","TotalCount":"0","Size":"5MB"}'
    exit 0
    ;;
  "info ")
    echo '{"ServerVersion":"27.0.3","ContainersRunning":2}'
    exit 0
    ;;
  "image prune"|"container prune"|"volume prune"|"network prune"|"system prune")
    echo "Total reclaimed space: 0B"
    exit 0
    ;;
  *)
    echo "unexpected args: $@" >&2
    exit 2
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
	ctx := context.Background()

	// Network create success (default + explicit driver) and failures.
	res, err := m.CreateNetwork(ctx, " app-net ", "")
	if err != nil || !res.OK || res.Output != "netid-bridge-app-net" {
		t.Fatalf("CreateNetwork default failed: res=%+v err=%v", res, err)
	}
	res, err = m.CreateNetwork(ctx, "mesh-net", "overlay")
	if err != nil || !res.OK || res.Output != "netid-overlay-mesh-net" {
		t.Fatalf("CreateNetwork overlay failed: res=%+v err=%v", res, err)
	}
	if _, err := m.CreateNetwork(ctx, "fail-net", "bridge"); err == nil || !strings.Contains(err.Error(), "network already exists") {
		t.Fatalf("expected stderr error for fail-net, got %v", err)
	}
	if _, err := m.CreateNetwork(ctx, "silent-fail", "bridge"); err == nil {
		t.Fatal("expected error for silent-fail network")
	}

	// Volume create success (default + explicit driver) and failures.
	res, err = m.CreateVolume(ctx, " app-vol ", "")
	if err != nil || !res.OK || res.Output != "app-vol" {
		t.Fatalf("CreateVolume default failed: res=%+v err=%v", res, err)
	}
	res, err = m.CreateVolume(ctx, "nfs-vol", "nfs-driver")
	if err != nil || !res.OK || res.Command != "docker volume create --driver nfs-driver nfs-vol" {
		t.Fatalf("CreateVolume custom failed: res=%+v err=%v", res, err)
	}
	if _, err := m.CreateVolume(ctx, "fail-vol", "local"); err == nil || !strings.Contains(err.Error(), "volume driver failed") {
		t.Fatalf("expected stderr error for fail-vol, got %v", err)
	}
	if _, err := m.CreateVolume(ctx, "silent-vol", "local"); err == nil {
		t.Fatal("expected error for silent-vol volume")
	}

	// Existing Docker explorer methods exercised cleanly against the same fake CLI.
	nets, err := m.ListNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0].Name != "app-net" {
		t.Fatalf("ListNetworks failed: %+v err=%v", nets, err)
	}
	vols, err := m.ListVolumes(ctx)
	if err != nil || len(vols) != 1 || vols[0].Name != "app-vol" {
		t.Fatalf("ListVolumes failed: %+v err=%v", vols, err)
	}
	if rmRes, err := m.RemoveVolume(ctx, "app-vol"); err != nil || !rmRes.OK {
		t.Fatalf("RemoveVolume failed: %+v err=%v", rmRes, err)
	}
	if _, err := m.RemoveVolume(ctx, "../bad"); err == nil {
		t.Fatal("expected invalid volume name error")
	}
	imgs, err := m.ListImages(ctx)
	if err != nil || len(imgs) != 1 || imgs[0].Repository != "nginx" {
		t.Fatalf("ListImages failed: %+v err=%v", imgs, err)
	}
	df, err := m.SystemDF(ctx)
	if err != nil || df.ImagesCount != 3 || df.ContainersCount != 2 || df.VolumesCount != 1 || df.BuildCacheSize != "5MB" {
		t.Fatalf("SystemDF failed: %+v err=%v", df, err)
	}
	if _, err := m.PruneUnused(ctx, "bogus"); err == nil {
		t.Fatal("expected unsupported prune target error")
	}
	for _, kind := range []string{"images", "containers", "volumes", "networks", "system"} {
		if pr, err := m.PruneUnused(ctx, kind); err != nil || !pr.OK {
			t.Fatalf("PruneUnused(%s) failed: %+v err=%v", kind, pr, err)
		}
	}
	if m.ComposeEngine() != "docker compose" {
		t.Fatalf("expected compose engine 'docker compose', got %q", m.ComposeEngine())
	}
}

func TestListServicesBatchedSystemctlShowAndEmptyStacksSkipDocker(t *testing.T) {
	binDir := t.TempDir()
	logFile := filepath.Join(t.TempDir(), "calls.log")
	systemctlScript := "#!/bin/sh\n" +
		"echo \"systemctl $*\" >> " + logFile + "\n" +
		"printf 'MainPID=4242\\nId=keel-api.service\\nActiveState=active\\nUnitFileState=enabled\\n\\n" +
		"MainPID=0\\nId=keel-worker.service\\nActiveState=inactive\\nUnitFileState=disabled\\n\\n" +
		"MainPID=9001\\nId=keel-cron.service\\nActiveState=activating\\nUnitFileState=enabled\\n'\n"
	dockerScript := "#!/bin/sh\n" +
		"echo \"docker $*\" >> " + logFile + "\n" +
		"echo \"27.0.3\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctlScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "docker"), []byte(dockerScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)

	// Empty stacks directory must NOT spawn docker ps or docker info.
	stacks, err := m.ListStacks()
	if err != nil || len(stacks) != 0 {
		t.Fatalf("expected empty stacks, got %+v err=%v", stacks, err)
	}
	if raw, _ := os.ReadFile(logFile); strings.Contains(string(raw), "docker") {
		t.Fatalf("ListStacks on empty dir unexpectedly called docker:\n%s", string(raw))
	}

	// Seed 3 services (without systemctl side effects during SaveService).
	for _, name := range []string{"api", "worker", "cron"} {
		if _, _, err := m.SaveService(model.ServiceSpec{
			Name:      name,
			ExecStart: "/bin/true",
			Enabled:   true,
		}, "tester", "unit"); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Remove(logFile)

	svcs, err := m.ListServices()
	if err != nil || len(svcs) != 3 {
		t.Fatalf("ListServices failed: len=%d err=%v", len(svcs), err)
	}
	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("expected systemctl log file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "keel-api.service") || !strings.Contains(lines[0], "keel-worker.service") || !strings.Contains(lines[0], "keel-cron.service") {
		t.Fatalf("expected exactly 1 batched systemctl show call, got %d:\n%s", len(lines), string(rawLog))
	}
	byName := make(map[string]model.ServiceSpec, len(svcs))
	for _, s := range svcs {
		byName[s.Name] = s
	}
	if byName["api"].Status != "active" || byName["api"].PID != 4242 || !byName["api"].BootEnabled {
		t.Fatalf("unexpected api state: %+v", byName["api"])
	}
	if byName["worker"].Status != "inactive" || byName["worker"].PID != 0 || byName["worker"].BootEnabled {
		t.Fatalf("unexpected worker state: %+v", byName["worker"])
	}
	if byName["cron"].Status != "activating" || byName["cron"].PID != 9001 || !byName["cron"].BootEnabled {
		t.Fatalf("unexpected cron state: %+v", byName["cron"])
	}

	// Verify capability cache reuses docker probe until invalidated.
	_ = os.Remove(logFile)
	if !m.DockerAvailable() || !m.DockerAvailable() {
		t.Fatal("expected docker available")
	}
	capRaw, _ := os.ReadFile(logFile)
	infoCount1 := strings.Count(string(capRaw), "docker info")
	if infoCount1 != 1 {
		t.Fatalf("expected 1 docker info probe across 2 cached calls, got %d:\n%s", infoCount1, string(capRaw))
	}
	m.InvalidateCapabilityCache()
	if !m.DockerAvailable() {
		t.Fatal("expected docker available after invalidate")
	}
	capRaw, _ = os.ReadFile(logFile)
	if got := strings.Count(string(capRaw), "docker info"); got != 2 {
		t.Fatalf("expected 2 docker info probes after invalidate, got %d:\n%s", got, string(capRaw))
	}
}

func TestListOSUpdatesCacheAndFresh(t *testing.T) {
	binDir := t.TempDir()
	countFile := filepath.Join(t.TempDir(), "apt_count.txt")
	aptScript := "#!/bin/sh\n" +
		"echo x >> " + countFile + "\n" +
		"echo \"Inst curl [8.0] (8.1 Debian)\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "apt-get"), []byte(aptScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	InvalidateUpdatesCache()
	t.Cleanup(InvalidateUpdatesCache)

	ctx := context.Background()
	u1 := ListOSUpdates(ctx)
	u2 := ListOSUpdates(ctx)
	if u1.Manager != "apt" || u1.PendingCount != 1 || u2.PendingCount != 1 {
		t.Fatalf("unexpected updates: u1=%+v u2=%+v", u1, u2)
	}
	// Mutating returned Packages slice must not corrupt cache.
	if len(u1.Packages) > 0 {
		u1.Packages[0] = "tampered"
	}
	u3 := ListOSUpdates(ctx)
	if len(u3.Packages) != 1 || u3.Packages[0] != "curl" {
		t.Fatalf("cache was mutated via caller slice: %+v", u3.Packages)
	}
	raw, _ := os.ReadFile(countFile)
	if got := strings.Count(string(raw), "x"); got != 1 {
		t.Fatalf("expected 1 apt-get invocation across cached calls, got %d", got)
	}
	_ = ListOSUpdatesFresh(ctx)
	raw, _ = os.ReadFile(countFile)
	if got := strings.Count(string(raw), "x"); got != 2 {
		t.Fatalf("expected 2 apt-get invocations after ListOSUpdatesFresh, got %d", got)
	}
}
