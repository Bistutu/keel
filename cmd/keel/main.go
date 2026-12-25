package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/backup"
	"github.com/Bistutu/keel/internal/firewall"
	"github.com/Bistutu/keel/internal/mcp"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/plans"
	"github.com/Bistutu/keel/internal/proxy"
	"github.com/Bistutu/keel/internal/runtime"
	"github.com/Bistutu/keel/internal/server"
	"github.com/Bistutu/keel/internal/store"
	"github.com/Bistutu/keel/internal/sysinfo"
	"github.com/Bistutu/keel/internal/tlsinfo"
)

// Overridden via -ldflags "-X main.version=... -X main.commit=... -X main.buildDate=..."
var (
	version   = "1.3.0"
	commit    = "dev"
	buildDate = "unknown"
)

const defaultRepo = "Bistutu/keel"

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
	case "doctor":
		runDoctor(args)
	case "healthcheck":
		runHealthcheck(args)
	case "reset-password":
		runResetPassword(args)
	case "service":
		runService(args)
	case "upgrade":
		runUpgrade(args)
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
	case "audit":
		runAudit(args)
	case "seed":
		runSeed(args)
	case "version", "--version", "-v":
		runVersion(args)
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
  keel serve          [--data ./data] [--addr 127.0.0.1:8090] [--allow-shell] [--deadman 60]
  keel mcp            [--data ./data] [--scope propose_only|read_only|read_sensitive|operator] [--addr ...]
  keel status         [--data ./data] [--json]
  keel doctor         [--data ./data] [--addr 127.0.0.1:8090] [--json]
  keel healthcheck    [--addr 127.0.0.1:8090] [--timeout 3s]
  keel reset-password [--data ./data] [--user admin] [--password-env KEEL_NEW_PASSWORD]
  keel service        print-unit [--data /etc/keel] [--addr 127.0.0.1:8090] [--user root] [--profile safe|operator]
  keel upgrade        [--version latest] [--install-dir /usr/local/bin] [--repo Bistutu/keel] [--dry-run]
  keel plan           list|show|approve|reject|rollback [--data ./data] [--confirm-high-risk] [id] [reason]
  keel revisions      [--data ./data] [--target ...]
  keel rollback       <revision-id> [--data ./data]
  keel drift          [--data ./data]
  keel backup         [--data ./data] [--policy pol-default] [--passphrase-env KEEL_BACKUP_KEY]
  keel token          create|list|revoke [--data ./data] [--name n] [--scope s] [--ttl 0] [id]
  keel audit          verify [--data ./data] [--json] [--full]
  keel seed           [--data ./data] (populate demo sites, stack, service, drift & AI plan)
  keel version        [--verbose] [--json]`)
}

func parseFlags(fs *flag.FlagSet, args []string) {
	if err := fs.Parse(args); err != nil {
		fatalf("%v", err)
	}
}

func runVersion(args []string) {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	verbose := fs.Bool("verbose", false, "show commit and build date")
	asJSON := fs.Bool("json", false, "output JSON")
	parseFlags(fs, args)
	if *asJSON {
		printJSON(map[string]string{
			"version":    version,
			"commit":     commit,
			"build_date": buildDate,
			"go_version": goruntime.Version(),
			"os":         goruntime.GOOS,
			"arch":       goruntime.GOARCH,
		})
		return
	}
	if *verbose {
		fmt.Printf("keel %s (%s, %s)\n", version, commit, buildDate)
		return
	}
	fmt.Println("keel " + version)
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "Config-as-Source data directory")
	addr := fs.String("addr", envOr("KEEL_BIND_ADDR", "127.0.0.1:8090"), "listen address (default loopback)")
	allowShell := fs.Bool("allow-shell", os.Getenv("KEEL_ALLOW_SHELL") == "true", "enable full interactive shell in console/terminal")
	deadman := fs.Int("deadman", 60, "firewall deadman auto-rollback window in seconds")
	setupToken := fs.String("setup-token", envOr("KEEL_SETUP_TOKEN", ""), "optional first-run setup token guard")
	parseFlags(fs, args)

	deadmanSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "deadman" {
			deadmanSet = true
		}
	})
	effectiveDeadman := *deadman
	if !deadmanSet {
		effectiveDeadman = 0 // let server defer to saved settings.DeadmanSeconds (default 60)
	} else if effectiveDeadman < 10 {
		fatalf("--deadman must be >= 10 seconds")
	}

	srv, err := server.New(server.Config{
		DataDir:        *dataDir,
		BindAddr:       *addr,
		AllowShell:     *allowShell,
		DeadmanSeconds: effectiveDeadman,
		Version:        version,
		SetupToken:     *setupToken,
	})
	if err != nil {
		fatalf("init server: %v", err)
	}
	defer srv.Close()

	if deadmanSet {
		if settings, sErr := srv.Store().LoadSettings(); sErr == nil && settings.DeadmanSeconds > 0 && settings.DeadmanSeconds != effectiveDeadman {
			fmt.Fprintf(os.Stderr, "NOTE: --deadman=%d passed; saved settings.deadman_seconds=%d applies on firewall edits unless updated in Settings.\n", effectiveDeadman, settings.DeadmanSeconds)
		}
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // allow SSE & WebSocket streams
		IdleTimeout:       120 * time.Second,
	}

	fmt.Printf("Keel %s (%s) listening on http://%s\n", version, commit, *addr)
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

	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatalf("listen: %v", err)
	}
}

func runMCP(args []string) {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	scope := fs.String("scope", model.ScopeProposeOnly, "caller scope: read_only|read_sensitive|propose_only|operator")
	addr := fs.String("addr", "", "panel bind address shown in MCP resources (defaults to settings.bind_addr)")
	parseFlags(fs, args)
	if err := model.ValidateScope(*scope); err != nil {
		fatalf("%v", err)
	}
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	defer st.Close()
	pr := proxy.New(st)
	rt := runtime.New(st)
	// Skip deadman recovery timer in short-lived stdio MCP process to avoid racing daemon.
	fw := firewall.NewWithOptions(st, true)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)

	bindAddr := strings.TrimSpace(*addr)
	if bindAddr == "" {
		if settings, sErr := st.LoadSettings(); sErr == nil && strings.TrimSpace(settings.BindAddr) != "" {
			bindAddr = settings.BindAddr
		} else {
			bindAddr = "127.0.0.1:8090"
		}
	}
	m := mcp.New(st, pr, rt, fw, pm, version, bindAddr)
	cleanupProviders := wireMCPProviders(m, st, rt)
	defer cleanupProviders()
	caller := auth.Identity{Kind: "cli", Username: "stdio-mcp", Scope: *scope}
	fmt.Fprintf(os.Stderr, "Keel MCP stdio server ready (scope=%s, data=%s)\n", *scope, st.DataDir())
	if err := m.ServeStdio(context.Background(), os.Stdin, os.Stdout, caller); err != nil {
		fatalf("mcp stdio: %v", err)
	}
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	asJSON := fs.Bool("json", false, "output JSON")
	parseFlags(fs, args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	defer st.Close()
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.NewWithOptions(st, true)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)
	metrics := sysinfo.Collect()
	sites, _ := pr.ListSites()
	stacks, _ := rt.ListStacks()
	drifts, _ := st.DetectDrift()
	payload := map[string]any{
		"version":         version,
		"host":            metrics,
		"sites":           len(sites),
		"stacks":          len(stacks),
		"drift":           len(drifts),
		"pending":         pm.CountPending(),
		"docker":          rt.DockerAvailable(),
		"compose_engine":  rt.ComposeEngine(),
		"proxy_engine":    pr.DetectEngine(),
		"firewall_driver": fw.DriverName(),
		"git_sync":        st.IsGitEnabled(),
		"deadman":         fw.Deadman(),
	}
	if *asJSON {
		printJSON(payload)
		return
	}
	fmt.Printf("Keel %s · %s (%s/%s)\n", version, metrics.Hostname, metrics.OS, metrics.Arch)
	fmt.Printf("CPU: %.1f%% (%d cores)  Mem: %.1f%%  Disk: %.1f%%  Inode: %.1f%%\n",
		metrics.CPUPercent, metrics.CPUCores, metrics.MemPercent, metrics.DiskPercent, metrics.DiskInodePercent)
	fmt.Printf("Sites: %d  Stacks: %d  Drift: %d  Pending Plans: %d  Docker: %v  Git: %v\n",
		len(sites), len(stacks), len(drifts), pm.CountPending(), rt.DockerAvailable(), st.IsGitEnabled())
}

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "ok" | "warn" | "error"
	Detail string `json:"detail"`
}

func runDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	addr := fs.String("addr", envOr("KEEL_BIND_ADDR", "127.0.0.1:8090"), "configured listen address to check")
	asJSON := fs.Bool("json", false, "output JSON")
	parseFlags(fs, args)

	checks := make([]doctorCheck, 0, 16)
	hasError := false
	addCheck := func(name, status, detail string) {
		if status == "error" {
			hasError = true
		}
		checks = append(checks, doctorCheck{Name: name, Status: status, Detail: detail})
	}

	addCheck("runtime", "ok", fmt.Sprintf("keel %s (%s/%s, %s)", version, goruntime.GOOS, goruntime.GOARCH, goruntime.Version()))
	addCheck("init_system", "ok", detectInitSystem())

	// Data directory writability & auth permissions.
	st, err := store.New(*dataDir)
	if err != nil {
		addCheck("data_dir", "error", fmt.Sprintf("cannot initialize %s: %v", *dataDir, err))
	} else {
		defer st.Close()
		probe := filepath.Join(st.DataDir(), ".doctor-write-test")
		if wErr := os.WriteFile(probe, []byte("ok"), 0o600); wErr != nil {
			addCheck("data_dir", "error", fmt.Sprintf("not writable: %v", wErr))
		} else {
			_ = os.Remove(probe)
			addCheck("data_dir", "ok", st.DataDir()+" (writable)")
		}
		authDir := filepath.Join(st.DataDir(), "auth")
		if fi, sErr := os.Stat(authDir); sErr == nil {
			perm := fi.Mode().Perm()
			if perm&0o077 != 0 {
				addCheck("auth_perms", "warn", fmt.Sprintf("%s has mode %04o (recommend 0700)", authDir, perm))
			} else {
				addCheck("auth_perms", "ok", fmt.Sprintf("mode %04o", perm))
			}
		}
		am := auth.New(st)
		if am.IsInitialized() {
			addCheck("auth_initialized", "ok", "administrator account configured")
		} else {
			addCheck("auth_initialized", "warn", "not initialized yet (run setup wizard or KEEL_SETUP_TOKEN)")
		}
		_ = am.Close()

		if st.IsGitEnabled() {
			addCheck("git_sync", "ok", "enabled in data dir")
		} else {
			addCheck("git_sync", "warn", "disabled or git binary missing")
		}

		rt := runtime.New(st)
		if rt.DockerAvailable() {
			addCheck("docker", "ok", "daemon reachable (compose: "+rt.ComposeEngine()+")")
		} else {
			addCheck("docker", "warn", "daemon unavailable (declarative Compose mode only)")
		}
		pr := proxy.New(st)
		addCheck("proxy_engine", "ok", pr.DetectEngine()+" (driver: "+pr.DriverName()+")")
		fw := firewall.NewWithOptions(st, true)
		defer fw.Close()
		addCheck("firewall_driver", "ok", fw.DriverName())
	}

	// System CA bundle check (catches minimal containers lacking ca-certificates).
	if pool, pErr := x509.SystemCertPool(); pErr != nil || pool == nil {
		addCheck("tls_roots", "warn", "system CA certificate pool unavailable (HTTPS probes/webhooks may fail)")
	} else {
		addCheck("tls_roots", "ok", "system CA pool loaded")
	}

	// Binary availability probes.
	for _, tool := range []string{"git", "caddy", "nginx", "nft", "ufw", "iptables", "systemctl", "certbot", "lsof"} {
		if p, lErr := exec.LookPath(tool); lErr == nil {
			addCheck("bin:"+tool, "ok", p)
		} else {
			addCheck("bin:"+tool, "warn", "not installed")
		}
	}
	// Optional v1.1.0 database & security binaries (missing tools remain informational).
	for _, tool := range []string{"mysql", "mariadb", "psql", "redis-cli", "sqlite3", "sshd", "fail2ban-client"} {
		if p, lErr := exec.LookPath(tool); lErr == nil {
			addCheck("bin:"+tool, "ok", p)
		} else {
			addCheck("bin:"+tool, "warn", "not installed (optional)")
		}
	}

	// Local TLS directories (read-only).
	readableDirs := 0
	for _, d := range tlsinfo.DefaultLocalCertDirs() {
		if fi, sErr := os.Stat(d); sErr == nil && fi.IsDir() {
			readableDirs++
		}
	}
	addCheck("tls_dirs", "ok", fmt.Sprintf("%d standard cert directories accessible", readableDirs))

	// Listen address check.
	if sysinfo.IsNonLoopbackBind(*addr) {
		addCheck("bind_addr", "warn", *addr+" (non-loopback; prefer 127.0.0.1 behind SSH tunnel/Tailscale)")
	} else {
		addCheck("bind_addr", "ok", *addr+" (loopback)")
	}
	if ln, lErr := net.Listen("tcp", *addr); lErr != nil {
		addCheck("port_check", "warn", fmt.Sprintf("%s unavailable or already in use: %v", *addr, lErr))
	} else {
		_ = ln.Close()
		addCheck("port_check", "ok", *addr+" is free")
	}

	if *asJSON {
		printJSON(map[string]any{
			"ok":     !hasError,
			"checks": checks,
		})
	} else {
		fmt.Printf("Keel Doctor (%s)\n", version)
		for _, c := range checks {
			fmt.Printf("  [%-5s] %-18s %s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
		}
	}
	if hasError {
		os.Exit(1)
	}
}

func runHealthcheck(args []string) {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	addr := fs.String("addr", envOr("KEEL_BIND_ADDR", "127.0.0.1:8090"), "host:port or http URL to probe")
	timeout := fs.Duration("timeout", 3*time.Second, "HTTP probe timeout")
	parseFlags(fs, args)

	targetURL := normalizeHealthURL(*addr)
	client := &http.Client{
		Timeout:   *timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	if err := checkHealthURL(client, targetURL); err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed (%s): %v\n", targetURL, err)
		os.Exit(1)
	}
}

func normalizeHealthURL(addr string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		s = "127.0.0.1:8090"
	}
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		s = "http://" + s
	}
	// Rewrite wildcard bind addresses to loopback for local liveness probes.
	s = strings.Replace(s, "://0.0.0.0:", "://127.0.0.1:", 1)
	s = strings.Replace(s, "://[::]:", "://[::1]:", 1)
	if !strings.HasSuffix(s, "/healthz") {
		s = strings.TrimRight(s, "/") + "/healthz"
	}
	return s
}

func checkHealthURL(client *http.Client, targetURL string) error {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func runResetPassword(args []string) {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	user := fs.String("user", "admin", "username to reset password for")
	passEnv := fs.String("password-env", "KEEL_NEW_PASSWORD", "env var holding the new password")
	parseFlags(fs, args)

	newPass := os.Getenv(*passEnv)
	if strings.TrimSpace(newPass) == "" {
		fatalf("env var %s is empty; pass new password via environment (never as a CLI flag)", *passEnv)
	}
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	defer st.Close()
	am := auth.New(st)
	defer am.Close()
	if err := am.ResetPassword(*user, newPass); err != nil {
		fatalf("reset password: %v", err)
	}
	_ = st.AppendAudit(model.AuditEvent{
		Actor:   "cli-admin",
		Source:  "cli",
		Action:  "auth.password_reset",
		Target:  *user,
		Status:  "ok",
		Summary: "reset password and revoked active sessions via CLI",
	})
	fmt.Printf("Password reset for %q and active sessions revoked.\n", *user)
}

func runService(args []string) {
	if len(args) == 0 || args[0] != "print-unit" {
		fatalf("usage: keel service print-unit [--data /etc/keel] [--addr 127.0.0.1:8090] [--user root|keel] [--profile safe|operator]")
	}
	fs := flag.NewFlagSet("service print-unit", flag.ContinueOnError)
	dataDir := fs.String("data", "/etc/keel", "Config-as-Source data directory")
	addr := fs.String("addr", "127.0.0.1:8090", "listen address")
	user := fs.String("user", "", "service user override (defaults: keel for safe, root for operator)")
	profile := fs.String("profile", "safe", "privilege profile: safe|operator")
	parseFlags(fs, args[1:])

	unit, err := renderKeelSystemdUnit(*dataDir, *addr, *user, *profile)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Print(unit)
}

func renderKeelSystemdUnit(dataDir, addr, user, profile string) (string, error) {
	if profile != "safe" && profile != "operator" {
		return "", fmt.Errorf("invalid profile %q (must be safe or operator)", profile)
	}
	if strings.ContainsAny(dataDir+addr+user, "\r\n") {
		return "", errors.New("unit parameters cannot contain newlines")
	}
	binPath, err := os.Executable()
	if err != nil || binPath == "" {
		binPath = "/usr/local/bin/keel"
	}
	if profile == "operator" {
		if user == "" {
			user = "root"
		}
		return fmt.Sprintf(`[Unit]
Description=Keel Server Control Plane (Operator Profile)
Documentation=https://github.com/%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
EnvironmentFile=-/etc/keel.env
ExecStart=%s serve --data %s --addr %s
WorkingDirectory=%s
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0027
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=%s /etc/systemd/system -/etc/caddy -/etc/nginx
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_DAC_OVERRIDE CAP_KILL
LockPersonality=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, defaultRepo, user, binPath, dataDir, addr, dataDir, dataDir), nil
	}
	if user == "" {
		user = "keel"
	}
	return fmt.Sprintf(`[Unit]
Description=Keel Server Control Plane (Config-as-Source)
Documentation=https://github.com/%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
EnvironmentFile=-/etc/keel.env
ExecStart=%s serve --data %s --addr %s
WorkingDirectory=%s
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
UMask=0027

# Hardening (least privilege)
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=%s
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
SystemCallArchitectures=native
MemoryMax=256M
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, defaultRepo, user, user, binPath, dataDir, addr, dataDir, dataDir), nil
}

func normalizeReleaseTag(ver string) string {
	v := strings.TrimSpace(ver)
	if v == "" || v == "latest" {
		return "latest"
	}
	if !strings.HasPrefix(v, "v") {
		return "v" + v
	}
	return v
}

func resolveLatestReleaseTag(client *http.Client, repo string) (string, error) {
	noRedirect := &http.Client{
		Timeout:   30 * time.Second,
		Transport: client.Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	latestURL := fmt.Sprintf("https://github.com/%s/releases/latest", repo)
	req, err := http.NewRequest(http.MethodHead, latestURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return "", fmt.Errorf("unexpected HTTP %d resolving %s", resp.StatusCode, latestURL)
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	const marker = "/releases/tag/"
	idx := strings.LastIndex(loc, marker)
	if idx < 0 {
		return "", fmt.Errorf("unexpected redirect location %q", loc)
	}
	tag := strings.TrimSpace(loc[idx+len(marker):])
	if q := strings.IndexAny(tag, "?#"); q >= 0 {
		tag = tag[:q]
	}
	if tag == "" || strings.ContainsAny(tag, "/\\ \t\r\n") {
		return "", fmt.Errorf("invalid resolved tag %q", tag)
	}
	return tag, nil
}

func runUpgrade(args []string) {
	fs := flag.NewFlagSet("upgrade", flag.ContinueOnError)
	targetVer := fs.String("version", "latest", fmt.Sprintf("release tag to install (e.g. latest or v%s)", version))
	installDir := fs.String("install-dir", "/usr/local/bin", "target directory containing keel binary")
	repo := fs.String("repo", defaultRepo, "GitHub owner/repo")
	dryRun := fs.Bool("dry-run", false, "print download & verification plan without modifying disk")
	parseFlags(fs, args)

	normalizedVer := normalizeReleaseTag(*targetVer)
	binName := fmt.Sprintf("keel-%s-%s", goruntime.GOOS, goruntime.GOARCH)
	if goruntime.GOOS == "linux" && goruntime.GOARCH == "arm" {
		binName = "keel-linux-armv7"
	}
	dest := filepath.Join(*installDir, "keel")

	if *dryRun {
		var baseURL string
		if normalizedVer == "latest" {
			baseURL = fmt.Sprintf("https://github.com/%s/releases/latest/download", *repo)
			fmt.Printf("[dry-run] Resolve latest tag via: https://github.com/%s/releases/latest\n", *repo)
		} else {
			baseURL = fmt.Sprintf("https://github.com/%s/releases/download/%s", *repo, normalizedVer)
		}
		fmt.Printf("[dry-run] Current version: %s (%s)\n", version, commit)
		fmt.Printf("[dry-run] Download binary: %s/%s\n", baseURL, binName)
		fmt.Printf("[dry-run] Download sums:   %s/SHA256SUMS.txt\n", baseURL)
		fmt.Printf("[dry-run] Verify SHA-256 of %s before atomic swap\n", binName)
		fmt.Printf("[dry-run] Backup %s -> %s.prev\n", dest, dest)
		fmt.Printf("[dry-run] Install new binary -> %s (0755)\n", dest)
		fmt.Printf("[dry-run] Rollback hint: mv %s.prev %s && systemctl restart keel\n", dest, dest)
		return
	}

	client := &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}

	resolvedTag := normalizedVer
	if resolvedTag == "latest" {
		tag, err := resolveLatestReleaseTag(client, *repo)
		if err != nil {
			fatalf("resolve latest release tag: %v", err)
		}
		resolvedTag = tag
	}
	baseURL := fmt.Sprintf("https://github.com/%s/releases/download/%s", *repo, resolvedTag)
	binURL := baseURL + "/" + binName
	sumsURL := baseURL + "/SHA256SUMS.txt"

	sumsBody, err := httpGetBytes(client, sumsURL, 1<<20)
	if err != nil {
		fatalf("download SHA256SUMS.txt: %v", err)
	}
	expected := lookupChecksum(string(sumsBody), binName)
	if expected == "" {
		fatalf("checksum entry for %s not found in SHA256SUMS.txt", binName)
	}

	tmpPath := dest + ".new"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		fatalf("create temp file %s: %v", tmpPath, err)
	}
	resp, err := client.Get(binURL)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		fatalf("download binary: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		fatalf("download binary returned HTTP %d", resp.StatusCode)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 128<<20)); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		fatalf("write binary: %v", err)
	}
	_ = f.Close()
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != expected {
		_ = os.Remove(tmpPath)
		fatalf("SHA-256 mismatch! expected=%s actual=%s", expected, actual)
	}
	prev := dest + ".prev"
	if _, err := os.Stat(dest); err == nil {
		_ = os.Rename(dest, prev)
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Rename(prev, dest)
		fatalf("atomic install failed: %v", err)
	}
	fmt.Printf("Upgraded %s to %s (SHA-256 verified: %s)\nRollback: mv %s %s\n", dest, resolvedTag, actual, prev, dest)
}

func httpGetBytes(client *http.Client, url string, maxBytes int64) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func lookupChecksum(sums, filename string) string {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == filename {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func runPlan(args []string) {
	if len(args) == 0 {
		fatalf("usage: keel plan list|show|approve|reject|rollback [--data ./data] [--confirm-high-risk] [id] [reason]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	confirmHigh := fs.Bool("confirm-high-risk", false, "confirm approval or rollback of high-risk plans")
	parseFlags(fs, args[1:])
	rest := fs.Args()

	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	defer st.Close()
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.NewWithOptions(st, true)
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
		p, err := pm.ApproveWithOptions(rest[0], "cli-admin", "cli", plans.ApproveOptions{ConfirmHighRisk: *confirmHigh})
		if err != nil {
			fatalf("%v", err)
		}
		printJSON(p)
	case "rollback":
		if len(rest) < 1 {
			fatalf("plan id required")
		}
		p, err := pm.Rollback(rest[0], "cli-admin", "cli", *confirmHigh)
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
	fs := flag.NewFlagSet("revisions", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	target := fs.String("target", "", "filter target")
	parseFlags(fs, args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	defer st.Close()
	revs, err := st.ListRevisions(*target, 50)
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(revs)
}

func runRollback(args []string) {
	fs := flag.NewFlagSet("rollback", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	parseFlags(fs, args)
	if fs.NArg() < 1 {
		fatalf("usage: keel rollback <revision-id> [--data ./data]")
	}
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	defer st.Close()
	rev, err := st.RollbackRevision(fs.Arg(0), "cli-admin", "cli")
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(rev)
}

func runDrift(args []string) {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	parseFlags(fs, args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	defer st.Close()
	items, err := st.DetectDrift()
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(items)
}

func runBackup(args []string) {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	policyID := fs.String("policy", "pol-default", "backup policy ID")
	passEnv := fs.String("passphrase-env", "KEEL_BACKUP_KEY", "env var holding optional encryption passphrase")
	parseFlags(fs, args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	defer st.Close()
	bm := backup.New(st)
	pass := os.Getenv(*passEnv)
	if pass == "" {
		if sec, sErr := st.GetSecret("backup_passphrase"); sErr == nil {
			pass = sec
		}
	}
	arch, err := bm.RunBackup(pass, *policyID, "cli-admin", "cli")
	if err != nil {
		fatalf("%v", err)
	}
	printJSON(arch)
}

func runToken(args []string) {
	if len(args) == 0 {
		fatalf("usage: keel token create|list|revoke [--data ./data] [--name n] [--scope s] [--ttl 0] [id]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	name := fs.String("name", "", "token name")
	scope := fs.String("scope", model.ScopeProposeOnly, "token scope")
	ttl := fs.Duration("ttl", 0, "optional token expiration duration (e.g. 720h)")
	parseFlags(fs, args[1:])
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("%v", err)
	}
	defer st.Close()
	am := auth.New(st)
	defer am.Close()
	switch sub {
	case "create":
		pub, raw, err := am.CreateAPITokenWithExpiry(*name, *scope, *ttl)
		if err != nil {
			fatalf("%v", err)
		}
		printJSON(map[string]any{"token": pub, "secret": raw})
	case "list":
		printJSON(am.ListAPITokens())
	case "revoke":
		if fs.NArg() < 1 {
			fatalf("token id required")
		}
		if err := am.RevokeAPIToken(fs.Arg(0)); err != nil {
			fatalf("%v", err)
		}
		printJSON(map[string]string{"revoked": fs.Arg(0)})
	default:
		fatalf("unknown token subcommand: %s", sub)
	}
}

func runAudit(args []string) {
	if len(args) == 0 || args[0] != "verify" {
		fatalf("usage: keel audit verify [--data ./data] [--json] [--full]")
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	asJSON := fs.Bool("json", false, "output JSON")
	full := fs.Bool("full", false, "force full scan from byte 0 without checkpoint")
	parseFlags(fs, args[1:])

	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	defer st.Close()

	var (
		report store.AuditChainReport
		verr   error
	)
	if *full {
		report, verr = st.VerifyAuditChainFull()
	} else {
		report, verr = st.VerifyAuditChain()
	}
	if verr != nil {
		fatalf("verify audit chain: %v", verr)
	}
	if *asJSON {
		printJSON(report)
	} else if report.OK {
		head := report.HeadHash
		if head == "" {
			head = "(none)"
		}
		fmt.Printf("Audit chain OK: total=%d chained=%d legacy=%d head=%s\n",
			report.TotalEvents, report.ChainedEvents, report.LegacyUnhashedEvents, head)
	} else {
		fmt.Fprintf(os.Stderr, "Audit chain BROKEN at line %d: %s (total=%d chained=%d legacy=%d)\n",
			report.FirstBrokenLine, report.Reason, report.TotalEvents, report.ChainedEvents, report.LegacyUnhashedEvents)
	}
	if !report.OK {
		os.Exit(2)
	}
}

func runSeed(args []string) {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("KEEL_DATA_DIR", "./data"), "data directory")
	parseFlags(fs, args)
	st, err := store.New(*dataDir)
	if err != nil {
		fatalf("open store: %v", err)
	}
	defer st.Close()
	pr := proxy.New(st)
	rt := runtime.New(st)
	fw := firewall.NewWithOptions(st, true)
	defer fw.Close()
	pm := plans.New(st, pr, rt, fw)

	_, _, _, _ = pr.SaveSite(model.Site{
		Name: "blog", Domains: []string{"blog.example.com"}, Upstream: "http://127.0.0.1:4321",
		AutoHTTPS: true, ForceHTTPS: true, TLSMode: "auto", WebSocket: true, MaxBodyMB: 20, Enabled: true,
		Headers: map[string]string{"X-Frame-Options": "SAMEORIGIN"},
	}, "seed", "cli")
	_, _, _, _ = pr.SaveSite(model.Site{
		Name: "docs", Domains: []string{"docs.example.com"}, StaticRoot: "/srv/www/docs",
		AutoHTTPS: true, ForceHTTPS: true, TLSMode: "auto", Enabled: true,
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

	payload, _ := json.Marshal(model.Site{
		Name: "api-gateway", Domains: []string{"api.example.com"}, Upstream: "http://127.0.0.1:8080",
		AutoHTTPS: true, ForceHTTPS: true, TLSMode: "auto", WebSocket: true, MaxBodyMB: 50, Enabled: true,
	})
	_, _ = pm.Create(plans.CreateRequest{
		Title: "Expose api-gateway with WebSocket and 50MB limit", Rationale: "Claude Code detected backend listening on :8080 and proposes a Caddy reverse proxy route.",
		Source: "mcp", Author: "token:claude-code", ResourceType: "site", ResourceName: "api-gateway", Action: "create", Payload: payload,
	})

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

func detectInitSystem() string {
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		return "systemd"
	}
	if _, err := os.Stat("/sbin/openrc-run"); err == nil {
		return "openrc"
	}
	if goruntime.GOOS == "darwin" {
		return "launchd"
	}
	return "unknown"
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
