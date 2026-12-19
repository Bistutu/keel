package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/keel-panel/keel/internal/auth"
	"github.com/keel-panel/keel/internal/backup"
	"github.com/keel-panel/keel/internal/firewall"
	"github.com/keel-panel/keel/internal/mcp"
	"github.com/keel-panel/keel/internal/model"
	"github.com/keel-panel/keel/internal/plans"
	"github.com/keel-panel/keel/internal/proxy"
	"github.com/keel-panel/keel/internal/runtime"
	"github.com/keel-panel/keel/internal/server"
	"github.com/keel-panel/keel/internal/store"
	"github.com/keel-panel/keel/internal/sysinfo"
)

const version = "1.0.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "serve":
		runServe(args)
	case "mcp":
		runMCP(args)
	case "status":
		runStatus(args)
	case "plan":
		runPlan(args)
	case "revisions":
		runRevisions(args)
	case "rollback":
		runRollback(args)
	case "drift":
		runDrift(args)
	case "backup":
		runBackup(args)
	case "token":
		runToken(args)
	case "seed":
		runSeed(args)
	case "version", "--version", "-v":
		fmt.Println("keel " + version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Keel — 透明、可回滚、对人和 AI 都友好的无侵入服务器控制面

Usage:
  keel serve      [--data ./data] [--addr 127.0.0.1:8090] [--allow-shell] [--deadman 60]
  keel mcp        [--data ./data] [--scope propose_only|read_only|read_sensitive|operator]
  keel status     [--data ./data] [--json]
  keel plan       list|show|approve|reject [--data ./data] [id] [reason]
  keel revisions  [--data ./data] [--target ...]
  keel rollback   <revision-id> [--data ./data]
  keel drift      [--data ./data]
  keel backup     [--data ./data] [--passphrase-env KEEL_BACKUP_KEY]
  keel token      create|list [--data ./data] [--name n] [--scope s]
  keel seed       [--data ./data] (populate realistic demo sites, stack, drift & AI plan)
  keel version`)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "Config-as-Source data directory")
	addr := fs.String("addr", envOr("KEEL_BIND_ADDR", "127.0.0.1:8090"), "listen address (default loopback)")
	allowShell := fs.Bool("allow-shell", os.Getenv("KEEL_ALLOW_SHELL") == "true", "enable full interactive shell in console")
	deadman := fs.Int("deadman", 60, "firewall deadman auto-rollback window in seconds")
	_ = fs.Parse(args)

	srv, err := server.New(server.Config{
		DataDir:        *dataDir,
		BindAddr:       *addr,
		AllowShell:     *allowShell,
		DeadmanSeconds: *deadman,
		Version:        version,
	})
	if err != nil {
		fatalf("init server: %v", err)
	}
	defer srv.Close()

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // allow SSE streams
		IdleTimeout:       120 * time.Second,
	}

	fmt.Printf("Keel %s listening on http://%s\n", version, *addr)
	fmt.Printf("Data root (Config-as-Source): %s\n", srv.Store().DataDir())
	fmt.Printf("MCP HTTP endpoint: http://%s/mcp (Bearer token required)\n", *addr)
	if sysinfo.IsNonLoopbackBind(*addr) {
		fmt.Fprintf(os.Stderr, "WARNING: bound to non-loopback address %s — prefer 127.0.0.1 behind SSH tunnel or Tailscale.\n", *addr)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatalf("listen: %v", err)
	}
}

func runMCP(args []string) {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	scope := fs.String("scope", model.ScopeProposeOnly, "caller scope: read_only|read_sensitive|propose_only|operator")
	_ = fs.Parse(args)
	if err := model.ValidateScope(*scope); err != nil {
		fatalf("%v", err)
	}
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)
	m := mcp.New(st, pr, rt, fw, pm, version, "127.0.0.1:8090")
	caller := auth.Identity{Kind: "cli", Username: "stdio-mcp", Scope: *scope}
	fmt.Fprintf(os.Stderr, "Keel MCP stdio server ready (scope=%s, data=%s)\n", *scope, st.DataDir())
	if err := m.ServeStdio(context.Background(), os.Stdin, os.Stdout, caller); err != nil {
		fatalf("mcp stdio: %v", err)
	}
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)
	metrics := sysinfo.Collect()
	sites, _ := pr.ListSites()
	stacks, _ := rt.ListStacks()
	drifts, _ := st.DetectDrift()
	payload := map[string]any{
		"version":  version,
		"host":     metrics,
		"sites":    len(sites),
		"stacks":   len(stacks),
		"drift":    len(drifts),
		"pending":  pm.CountPending(),
		"docker":   rt.DockerAvailable(),
		"git_sync": st.IsGitEnabled(),
		"deadman":  fw.Deadman(),
	}
	if *asJSON {
		printJSON(payload)
		return
	}
	fmt.Printf("Keel %s · %s (%s/%s)\n", version, metrics.Hostname, metrics.OS, metrics.Arch)
	fmt.Printf("CPU: %.1f%% (%d cores)  Mem: %.1f%%  Disk: %.1f%%\n", metrics.CPUPercent, metrics.CPUCores, metrics.MemPercent, metrics.DiskPercent)
	fmt.Printf("Sites: %d  Stacks: %d  Drift: %d  Pending Plans: %d  Docker: %v  Git: %v\n",
		len(sites), len(stacks), len(drifts), pm.CountPending(), rt.DockerAvailable(), st.IsGitEnabled())
}

func runPlan(args []string) {
	if len(args) == 0 {
		fatalf("usage: keel plan list|show|approve|reject [--data ./data] [id]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("plan", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	_ = fs.Parse(args[1:])
	rest := fs.Args()

	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)

	switch sub {
	case "list":
		list, err := pm.List("")
		if err != nil {
			fatalf("%v", err)
		}
		printJSON(list)
	case "show":
		if len(rest) < 1 {
			fatalf("plan id required")
		}
		p, err := pm.Get(rest[0])
		if err != nil {
			fatalf("%v", err)
		}
		printJSON(p)
	case "approve":
		if len(rest) < 1 {
			fatalf("plan id required")
		}
		p, err := pm.Approve(rest[0], "cli-admin", "cli")
		if err != nil {
			fatalf("%v", err)
		}
		printJSON(p)
	case "reject":
		if len(rest) < 1 {
			fatalf("plan id required")
		}
		reason := ""
		if len(rest) > 1 {
			reason = rest[1]
		}
		p, err := pm.Reject(rest[0], "cli-admin", "cli", reason)
		if err != nil {
			fatalf("%v", err)
		}
		printJSON(p)
	default:
		fatalf("unknown plan subcommand: %s", sub)
	}
}

func runRevisions(args []string) {
	fs := flag.NewFlagSet("revisions", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	target := fs.String("target", "", "filter target")
	_ = fs.Parse(args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	revs, err := st.ListRevisions(*target, 50)
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(revs)
}

func runRollback(args []string) {
	fs := flag.NewFlagSet("rollback", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fatalf("usage: keel rollback <revision-id> [--data ./data]")
	}
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	rev, err := st.RollbackRevision(fs.Arg(0), "cli-admin", "cli")
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(rev)
}

func runDrift(args []string) {
	fs := flag.NewFlagSet("drift", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	_ = fs.Parse(args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	items, err := st.DetectDrift()
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(items)
}

func runBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	passEnv := fs.String("passphrase-env", "KEEL_BACKUP_KEY", "env var holding optional encryption passphrase")
	_ = fs.Parse(args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	bm := backup.New(st)
	arch, err := bm.RunBackup(os.Getenv(*passEnv), "pol-default", "cli-admin", "cli")
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(arch)
}

func runToken(args []string) {
	if len(args) == 0 {
		fatalf("usage: keel token create|list [--data ./data] [--name n] [--scope s]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	name := fs.String("name", "", "token name")
	scope := fs.String("scope", model.ScopeProposeOnly, "token scope")
	_ = fs.Parse(args[1:])
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	am := auth.New(st)
	switch sub {
	case "create":
		pub, raw, err := am.CreateAPIToken(*name, *scope)
		if err != nil {
			fatalf("%v", err)
		}
		printJSON(map[string]any{"token": pub, "secret": raw})
	case "list":
		printJSON(am.ListAPITokens())
	default:
		fatalf("unknown token subcommand: %s", sub)
	}
}

func runSeed(args []string) {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	_ = fs.Parse(args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.New(st)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)

	_, _, _, _ = pr.SaveSite(model.Site{
		Name: "blog", Domains: []string{"blog.example.com"}, Upstream: "http://127.0.0.1:4321",
		AutoHTTPS: true, ForceHTTPS: true, WebSocket: true, MaxBodyMB: 20, Enabled: true,
		Headers: map[string]string{"X-Frame-Options": "SAMEORIGIN"},
	}, "seed", "cli")
	_, _, _, _ = pr.SaveSite(model.Site{
		Name: "docs", Domains: []string{"docs.example.com"}, StaticRoot: "/srv/www/docs",
		AutoHTTPS: true, ForceHTTPS: true, Enabled: true,
	}, "seed", "cli")
	_, _, _ = rt.SaveStack(model.Stack{
		Name: "uptime-kuma", Description: "服务可用性监控探针",
		ComposeYAML: "services:\n  kuma:\n    image: louislam/uptime-kuma:1\n    restart: unless-stopped\n    ports:\n      - \"127.0.0.1:3001:3001\"\n",
		Env:         map[string]string{"APP_ENV": "production", "ADMIN_TOKEN": "change-me-secret"},
		Enabled:     true, AutoRestart: true,
	}, "seed", "cli")
	_, _, _ = rt.SaveService(model.ServiceSpec{
		Name: "keel-worker", Description: "Go background task runner",
		ExecStart: "/usr/local/bin/keel-worker --concurrency 2", WorkingDir: "/srv/worker",
		User: "www-data", RestartPolicy: "on-failure", Enabled: true,
	}, "seed", "cli")

	// Seed a pending AI/MCP Change Plan with rich unified diff.
	payload, _ := json.Marshal(model.Site{
		Name: "api-gateway", Domains: []string{"api.example.com"}, Upstream: "http://127.0.0.1:8080",
		AutoHTTPS: true, ForceHTTPS: true, WebSocket: true, MaxBodyMB: 50, Enabled: true,
	})
	_, _ = pm.Create(plans.CreateRequest{
		Title: "Expose api-gateway with WebSocket and 50MB limit", Rationale: "Claude Code detected backend listening on :8080 and proposes a Caddy reverse proxy route.",
		Source: "mcp", Author: "token:claude-code", ResourceType: "site", ResourceName: "api-gateway", Action: "create", Payload: payload,
	})

	// Seed a manual valid-JSON SSH drift item on docs site (remains parseable while triggering SHA-256 drift).
	docsAbs, _ := st.SafePath("sites/docs.json")
	if raw, err := os.ReadFile(docsAbs); err == nil {
		var ds model.Site
		if json.Unmarshal(raw, &ds) == nil {
			ds.Notes = "edited via SSH during incident"
			if b, err := json.MarshalIndent(ds, "", "  "); err == nil {
				_ = os.WriteFile(docsAbs, append(b, '\n'), 0o640)
			}
		}
	}
	fmt.Printf("Seeded realistic Keel demo workspace in %s\n", st.DataDir())
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func envOr(k, fb string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fb
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "keel: "+format+"\n", args...)
	os.Exit(1)
}
