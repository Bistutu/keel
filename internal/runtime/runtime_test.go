package runtime

import (
	"context"
	"strings"
	"testing"

	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/store"
)

func TestStackEnvIsolationAndSafeConsole(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mgr := New(st)
	stack := model.Stack{
		Name:        "webapp",
		ComposeYAML: "services:\n  web:\n    image: nginx:alpine\n",
		Env:         map[string]string{"DB_PASS": "super-secret-value", "APP_ENV": "prod"},
		Enabled:     true,
		AutoRestart: true,
	}
	if _, _, err := mgr.SaveStack(stack, "admin", "api"); err != nil {
		t.Fatal(err)
	}
	keys, err := mgr.GetStackEnvKeys("webapp")
	if err != nil || len(keys) != 2 || keys[0] != "APP_ENV" || keys[1] != "DB_PASS" {
		t.Fatalf("unexpected env keys: %+v err=%v", keys, err)
	}
	// Updating with masked secret must keep original value.
	stack.Env = map[string]string{"DB_PASS": "********", "APP_ENV": "staging"}
	saved, _, err := mgr.SaveStack(stack, "admin", "api")
	if err != nil {
		t.Fatal(err)
	}
	if saved.Env["DB_PASS"] != "super-secret-value" || saved.Env["APP_ENV"] != "staging" {
		t.Fatalf("expected secret preserved on mask, got %+v", saved.Env)
	}

	// Safe console must reject shell metacharacters and non-allowlisted commands.
	for _, bad := range []string{"uptime; id", "cat /etc/passwd", "uname && whoami", "rm -rf /"} {
		if _, err := mgr.ExecConsole(context.Background(), bad, false); err == nil {
			t.Fatalf("expected safe console to block %q", bad)
		}
	}
	res, err := mgr.ExecConsole(context.Background(), "uname -s", false)
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Output) == "" {
		t.Fatalf("expected uname -s allowed, got %+v err=%v", res, err)
	}
}
