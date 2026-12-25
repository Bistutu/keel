package runtime

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

func shortUnixTempDir(tb testing.TB) string {
	tb.Helper()
	dir, err := os.MkdirTemp("/tmp", "kds-*")
	if err != nil {
		return tb.TempDir()
	}
	tb.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startMockDockerSocket(t *testing.T, handler http.Handler) string {
	t.Helper()
	sockPath := filepath.Join(shortUnixTempDir(t), "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sockPath, err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return sockPath
}

func TestDockerUnixSocketAllEndpointsZeroExecve(t *testing.T) {
	var hits atomic.Int64
	var forceErr atomic.Bool

	mux := http.NewServeMux()
	wrap := func(fn func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if forceErr.Load() {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fn(w, r)
		}
	}
	mux.HandleFunc("/_ping", wrap(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	mux.HandleFunc("/containers/json", wrap(func(w http.ResponseWriter, r *http.Request) {
		all := r.URL.Query().Get("all") == "1"
		items := []map[string]any{
			{
				"Id":      "abcdef1234567890",
				"Names":   []string{"/web-app"},
				"Image":   "nginx:alpine",
				"State":   "running",
				"Status":  "Up 2 hours (healthy)",
				"Created": int64(1766246400),
				"Labels": map[string]string{
					"com.docker.compose.project": "keel-web",
					"com.docker.compose.service": "web",
				},
				"Ports": []map[string]any{
					{"IP": "127.0.0.1", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
				},
			},
		}
		if all {
			items = append(items, map[string]any{
				"Id":      "deadbeef12345678",
				"Names":   []string{"/job-old"},
				"Image":   "alpine:3.20",
				"State":   "exited",
				"Status":  "Exited (0) 1 hour ago",
				"Created": int64(1766242800),
				"Labels": map[string]string{
					"com.docker.compose.project": "keel-web",
					"com.docker.compose.service": "job",
				},
			})
		}
		_ = json.NewEncoder(w).Encode(items)
	}))
	mux.HandleFunc("/containers/abcdef123456/stats", wrap(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("stream") != "false" {
			t.Errorf("expected stream=false on stats, got %q", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":   "abcdef1234567890",
			"name": "/web-app",
			"cpu_stats": map[string]any{
				"cpu_usage":        map[string]any{"total_usage": 300_000_000, "percpu_usage": []uint64{1, 1}},
				"system_cpu_usage": 2_000_000_000,
				"online_cpus":      2,
			},
			"precpu_stats": map[string]any{
				"cpu_usage":        map[string]any{"total_usage": 100_000_000},
				"system_cpu_usage": 1_000_000_000,
			},
			"memory_stats": map[string]any{
				"usage": 150 * 1024 * 1024,
				"limit": 512 * 1024 * 1024,
				"stats": map[string]uint64{"inactive_file": 50 * 1024 * 1024},
			},
		})
	}))
	mux.HandleFunc("/images/json", wrap(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Id": "sha256:0123456789abcdef0123", "RepoTags": []string{"nginx:alpine"}, "Size": int64(42_500_000), "Created": int64(1766246400)},
		})
	}))
	mux.HandleFunc("/volumes", wrap(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Volumes": []map[string]any{
				{"Name": "app-data", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/app-data/_data", "Scope": "local"},
			},
		})
	}))
	mux.HandleFunc("/networks", wrap(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Id": "net0123456789abc", "Name": "app-net", "Driver": "bridge", "Scope": "local"},
		})
	}))
	mux.HandleFunc("/system/df", wrap(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Images":     []map[string]any{{"Size": 100_000_000}, {"Size": 20_000_000}},
			"Containers": []map[string]any{{"SizeRw": 5_000_000}},
			"Volumes":    []map[string]any{{"UsageData": map[string]any{"Size": 50_000_000}}},
			"BuildCache": []map[string]any{{"Size": 10_000_000}},
		})
	}))

	sockPath := startMockDockerSocket(t, mux)
	// Point PATH to an empty dir so ANY accidental CLI execve fails immediately!
	t.Setenv("PATH", t.TempDir())

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	m.SetDockerSocketPath(sockPath)
	ctx := context.Background()

	// 1. DockerAvailable -> /_ping
	if !m.DockerAvailable() {
		t.Fatal("expected DockerAvailable via unix socket with empty PATH")
	}

	// 2. ListContainers (all=true)
	ctrs, err := m.ListContainers(ctx, true)
	if err != nil || len(ctrs) != 2 || ctrs[0].ID != "abcdef123456" || ctrs[0].Name != "web-app" || ctrs[0].Project != "keel-web" || ctrs[0].Ports[0] != "127.0.0.1:8080->80/tcp" {
		t.Fatalf("unexpected ListContainers: %+v err=%v", ctrs, err)
	}

	// 3. queryAllStackStatuses via socket
	statuses := m.queryAllStackStatuses()
	if statuses["keel-web"] != "degraded" {
		t.Fatalf("expected keel-web degraded (1 running / 2 total), got %+v", statuses)
	}

	// 4. ContainerStats -> /containers/json?all=0 + /containers/{id}/stats?stream=false
	stats, err := m.ContainerStats(ctx)
	if err != nil || len(stats) != 1 || stats[0].CPUPercent != 40 || stats[0].MemUsedBytes != 100*1024*1024 || stats[0].MemLimitBytes != 512*1024*1024 {
		t.Fatalf("unexpected ContainerStats: %+v err=%v", stats, err)
	}

	// 5. ListImages
	imgs, err := m.ListImages(ctx)
	if err != nil || len(imgs) != 1 || imgs[0].ID != "0123456789ab" || imgs[0].Repository != "nginx" || imgs[0].Tag != "alpine" || imgs[0].Size != "42.5MB" {
		t.Fatalf("unexpected ListImages: %+v err=%v", imgs, err)
	}

	// 6. ListVolumes
	vols, err := m.ListVolumes(ctx)
	if err != nil || len(vols) != 1 || vols[0].Name != "app-data" {
		t.Fatalf("unexpected ListVolumes: %+v err=%v", vols, err)
	}

	// 7. ListNetworks
	nets, err := m.ListNetworks(ctx)
	if err != nil || len(nets) != 1 || nets[0].ID != "net012345678" || nets[0].Name != "app-net" {
		t.Fatalf("unexpected ListNetworks: %+v err=%v", nets, err)
	}

	// 8. SystemDF
	df, err := m.SystemDF(ctx)
	if err != nil || df.ImagesCount != 2 || df.ImagesSize != "120.0MB" || df.ContainersCount != 1 || df.VolumesCount != 1 || df.BuildCacheSize != "10.0MB" {
		t.Fatalf("unexpected SystemDF: %+v err=%v", df, err)
	}

	// Verify ListStacks works end-to-end with zero docker CLI!
	if _, _, err := m.SaveStack(model.Stack{
		Name:        "web",
		ComposeYAML: "services:\n  web:\n    image: nginx:alpine\n",
		Enabled:     true,
	}, "tester", "unit"); err != nil {
		t.Fatal(err)
	}
	stacks, err := m.ListStacks()
	if err != nil || len(stacks) != 1 || stacks[0].Status != "degraded" {
		t.Fatalf("unexpected ListStacks via socket: %+v err=%v", stacks, err)
	}
	if hits.Load() < 8 {
		t.Fatalf("expected >=8 mock socket requests, got %d", hits.Load())
	}

	// Error fallback to CLI when socket returns HTTP 500!
	forceErr.Store(true)
	fakeDir := writeFakeDocker(t, `
if [ "$1" = "info" ]; then
  echo "27.0.3"
  exit 0
fi
if [ "$1" = "compose" ]; then
  exit 0
fi
if [ "$1" = "network" ] && [ "$2" = "ls" ]; then
  echo '{"ID":"cli123","Name":"fallback-net","Driver":"bridge","Scope":"local"}'
  exit 0
fi
exit 1
`)
	t.Setenv("PATH", fakeDir)
	netsFallback, err := m.ListNetworks(ctx)
	if err != nil || len(netsFallback) != 1 || netsFallback[0].Name != "fallback-net" {
		t.Fatalf("expected CLI fallback on socket 500, got %+v err=%v", netsFallback, err)
	}

	// Non-unix DOCKER_HOST disables socket mode automatically.
	m2 := New(st)
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
	if got := m2.resolveDockerSocket(); got != "" {
		t.Fatalf("expected non-unix DOCKER_HOST to disable socket mode, got %q", got)
	}
	t.Setenv("DOCKER_HOST", "unix://"+sockPath)
	if got := m2.resolveDockerSocket(); got != sockPath {
		t.Fatalf("expected unix:// DOCKER_HOST to resolve to %q, got %q", sockPath, got)
	}
}

func TestDockerSocketLiveSmokeIfAccessible(t *testing.T) {
	if _, err := os.Stat(defaultDockerSocketPath); err != nil {
		t.Skip("no /var/run/docker.sock")
	}
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	m.SetDockerSocketPath(defaultDockerSocketPath)
	if ok, handled := m.dockerSockPing(context.Background()); !handled || !ok {
		t.Skip("live /var/run/docker.sock not accessible")
	}
	t0 := time.Now()
	_, err = m.ListContainers(context.Background(), true)
	dt := time.Since(t0)
	if err != nil {
		t.Fatalf("live ListContainers via socket failed: %v", err)
	}
	t.Logf("live /var/run/docker.sock ListContainers took %v (0 execve)", dt)
}

func BenchmarkDockerSockVsCLI_ListContainers(b *testing.B) {
	if _, err := os.Stat(defaultDockerSocketPath); err != nil {
		b.Skip("no /var/run/docker.sock")
	}
	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	b.Run("UnixSocket", func(b *testing.B) {
		m := New(st)
		m.SetDockerSocketPath(defaultDockerSocketPath)
		if !m.DockerAvailable() {
			b.Skip("docker socket unavailable")
		}
		if _, err := m.dockerSockListContainers(ctx, true); err != nil {
			b.Skipf("socket list unavailable: %v", err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := m.ListContainers(ctx, true); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("CLI", func(b *testing.B) {
		m := New(st)
		m.SetDockerSocketPath("")
		if !m.DockerAvailable() {
			b.Skip("docker CLI unavailable")
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := m.ListContainers(ctx, true); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkDockerSock_StackStatuses_Live(b *testing.B) {
	if _, err := os.Stat(defaultDockerSocketPath); err != nil {
		b.Skip("no /var/run/docker.sock")
	}
	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	m.SetDockerSocketPath(defaultDockerSocketPath)
	if ok, handled := m.dockerSockPing(context.Background()); !handled || !ok {
		b.Skip("docker socket unavailable")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.queryAllStackStatuses()
	}
}

func TestDockerSockInfoInspectLogsCacheAndDiscovery(t *testing.T) {
	var listHits atomic.Int64
	var infoHits atomic.Int64
	var inspectHits atomic.Int64
	var logsHits atomic.Int64

	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/info", func(w http.ResponseWriter, _ *http.Request) {
		infoHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ServerVersion":     "27.3.1",
			"OperatingSystem":   "Ubuntu 24.04",
			"Architecture":      "x86_64",
			"NCPU":              4,
			"MemTotal":          8589934592,
			"Containers":        2,
			"ContainersRunning": 1,
			"ContainersStopped": 1,
			"Images":            5,
		})
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		listHits.Add(1)
		time.Sleep(15 * time.Millisecond) // allow concurrent callers to coalesce via singleflight
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{
				"Id":      "abcdef1234567890",
				"Names":   []string{"/api"},
				"Image":   "nginx:alpine",
				"State":   "running",
				"Status":  "Up 1 hour",
				"Created": int64(1766246400),
				"Labels":  map[string]string{"com.docker.compose.project": "keel-api"},
				"Ports":   []map[string]any{{"IP": "127.0.0.1", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}},
			},
			{
				"Id":      "deadbeef12345678",
				"Names":   []string{"/worker"},
				"Image":   "alpine:3.20",
				"State":   "exited",
				"Status":  "Exited (0)",
				"Created": int64(1766246000),
			},
		})
	})
	mux.HandleFunc("/containers/abcdef123456/json", func(w http.ResponseWriter, _ *http.Request) {
		inspectHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":   "abcdef1234567890",
			"Name": "/api",
			"Config": map[string]any{
				"Env": []string{"APP_ENV=prod", "DB_PASSWORD=top-secret-value"},
			},
		})
	})
	mux.HandleFunc("/containers/abcdef123456/logs", func(w http.ResponseWriter, _ *http.Request) {
		logsHits.Add(1)
		// Emit Docker 8-byte multiplexed frames (stdout + stderr).
		writeFrame := func(stream byte, msg string) {
			var hdr [8]byte
			hdr[0] = stream
			hdr[4] = byte(len(msg) >> 24)
			hdr[5] = byte(len(msg) >> 16)
			hdr[6] = byte(len(msg) >> 8)
			hdr[7] = byte(len(msg))
			_, _ = w.Write(hdr[:])
			_, _ = w.Write([]byte(msg))
		}
		writeFrame(1, "2026-12-20T12:00:01Z server started\n")
		writeFrame(2, "2026-12-20T12:00:02Z error: upstream timeout\n")
	})

	sockPath := startMockDockerSocket(t, mux)
	t.Setenv("PATH", t.TempDir())

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()
	m.SetDockerSocketPath(sockPath)
	ctx := context.Background()

	// 1. Direct socket DockerInfo (0 execve)
	info, err := m.DockerInfo(ctx)
	if err != nil || info["server_version"] != "27.3.1" || infoHits.Load() != 1 {
		t.Fatalf("DockerInfo via socket failed: info=%+v hits=%d err=%v", info, infoHits.Load(), err)
	}

	// 2. Direct socket ContainerInspect with mandatory Env secret redaction
	inspected, err := m.ContainerInspect(ctx, "abcdef123456")
	if err != nil || inspectHits.Load() != 1 {
		t.Fatalf("ContainerInspect via socket failed: err=%v hits=%d", err, inspectHits.Load())
	}
	if !containsSubstr(inspected, "DB_PASSWORD=********") || containsSubstr(inspected, "top-secret-value") {
		t.Fatalf("ContainerInspect leaked secret env:\n%s", inspected)
	}

	// 3. Direct socket container logs with 8-byte multiplexed frame demuxing
	logEntries, err := m.TailLogsSince("container:abcdef123456", "", 50, "", "", "")
	if err != nil || logsHits.Load() != 1 || len(logEntries) != 2 {
		t.Fatalf("TailLogsSince via socket failed: len=%d hits=%d err=%v entries=%+v", len(logEntries), logsHits.Load(), err, logEntries)
	}
	if logEntries[0].Message != "server started" || logEntries[1].Level != "error" {
		t.Fatalf("unexpected demuxed log entries: %+v", logEntries)
	}

	// 4. Singleflight + 2s TTL cache + defensive clone + DockerGen
	gen0 := m.DockerGen()
	const waiters = 6
	errCh := make(chan error, waiters)
	for i := 0; i < waiters; i++ {
		all := i%2 == 0
		go func() {
			got, e := m.ListContainers(ctx, all)
			if e != nil {
				errCh <- e
				return
			}
			wantLen := 1
			if all {
				wantLen = 2
			}
			if len(got) != wantLen {
				errCh <- os.ErrInvalid
				return
			}
			// Mutate returned slice to confirm defensive cloning protects cache.
			got[0].Name = "mutated"
			errCh <- nil
		}()
	}
	for i := 0; i < waiters; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent ListContainers failed: %v", err)
		}
	}
	if listHits.Load() != 1 {
		t.Fatalf("expected 1 coalesced socket /containers/json hit across %d concurrent callers, got %d", waiters, listHits.Load())
	}
	if m.DockerGen() <= gen0 {
		t.Fatalf("expected DockerGen to advance after cache refresh: before=%d after=%d", gen0, m.DockerGen())
	}
	// Verify cache entry wasn't mutated by caller and queryAllStackStatuses hits cache (0 new socket requests).
	ctrs2, err := m.ListContainers(ctx, true)
	if err != nil || ctrs2[0].Name != "api" || listHits.Load() != 1 {
		t.Fatalf("cache integrity/hit failed: ctrs=%+v hits=%d err=%v", ctrs2, listHits.Load(), err)
	}
	stMap := m.queryAllStackStatuses()
	if stMap["keel-api"] != "running" || listHits.Load() != 1 {
		t.Fatalf("expected queryAllStackStatuses to reuse cached containers: map=%+v hits=%d", stMap, listHits.Load())
	}

	// Mutation invalidates cache and bumps DockerGen.
	gen1 := m.DockerGen()
	m.invalidateContainerCache()
	if m.DockerGen() <= gen1 {
		t.Fatalf("expected DockerGen bump on invalidation")
	}
	if _, err := m.ListContainers(ctx, true); err != nil || listHits.Load() != 2 {
		t.Fatalf("expected cache miss after invalidation: hits=%d err=%v", listHits.Load(), err)
	}

	// 5. Auto-discovery across rootless XDG_RUNTIME_DIR / Podman / macOS paths
	xdgDir := shortUnixTempDir(t)
	podmanDir := filepath.Join(xdgDir, "podman")
	if err := os.MkdirAll(podmanDir, 0o700); err != nil {
		t.Fatal(err)
	}
	podSock := filepath.Join(podmanDir, "podman.sock")
	ln, err := net.Listen("unix", podSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cands := candidateDockerSockets(xdgDir, "/Users/demo")
	if len(cands) < 6 {
		t.Fatalf("expected >=6 candidate sockets, got %v", cands)
	}
	foundPod := false
	for _, c := range cands {
		if c == podSock {
			foundPod = true
		}
	}
	if !foundPod {
		t.Fatalf("expected %s in candidate sockets %v", podSock, cands)
	}
}

func TestIsSystemdLiveAndPodmanComposeDetection(t *testing.T) {
	// Test IsSystemdLive when /run/systemd/system is absent vs present.
	origRunDir := systemdRunDir
	t.Cleanup(func() { systemdRunDir = origRunDir })

	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)

	systemdRunDir = filepath.Join(t.TempDir(), "missing-systemd-dir")
	if IsSystemdLive() {
		t.Fatal("expected IsSystemdLive() == false when /run/systemd/system does not exist")
	}

	liveDir := t.TempDir()
	systemdRunDir = liveDir
	if !IsSystemdLive() {
		t.Fatal("expected IsSystemdLive() == true when systemctl is on PATH and systemd dir exists")
	}

	// Test podman compose fallback detection.
	podBinDir := t.TempDir()
	podScript := "#!/bin/sh\nif [ \"$1\" = \"compose\" ] && [ \"$2\" = \"version\" ]; then echo 'podman compose 1.0'; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(podBinDir, "podman"), []byte(podScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", podBinDir)
	if eng := detectComposeEngine(); eng != "podman compose" {
		t.Fatalf("expected 'podman compose', got %q", eng)
	}
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func BenchmarkDockerSockInfo(b *testing.B) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("OK")) })
	mux.HandleFunc("/info", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ServerVersion":"27.3.1","OperatingSystem":"Ubuntu 24.04","Architecture":"x86_64","NCPU":4,"MemTotal":8589934592,"Containers":2,"ContainersRunning":2,"ContainersStopped":0,"Images":4}`))
	})
	sockPath := filepath.Join(shortUnixTempDir(b), "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		b.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	b.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()
	m.SetDockerSocketPath(sockPath)
	ctx := context.Background()
	if !m.DockerAvailable() {
		b.Fatal("mock docker socket unavailable")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.DockerInfo(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkListContainersCached(b *testing.B) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("OK")) })
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"abcdef1234567890","Names":["/web"],"Image":"nginx:alpine","State":"running","Status":"Up 1h","Created":1766246400,"Labels":{"com.docker.compose.project":"keel-web"},"Ports":[{"IP":"127.0.0.1","PrivatePort":80,"PublicPort":8080,"Type":"tcp"}]}]`))
	})
	sockPath := filepath.Join(shortUnixTempDir(b), "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		b.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	b.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	st, err := store.New(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	m := New(st)
	defer m.Close()
	m.SetDockerSocketPath(sockPath)
	ctx := context.Background()
	if _, err := m.ListContainers(ctx, true); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.ListContainers(ctx, true); err != nil {
			b.Fatal(err)
		}
	}
}
