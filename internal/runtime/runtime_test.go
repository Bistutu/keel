package runtime

import (
	"context"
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
