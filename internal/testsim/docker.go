// Package testsim provides zero-dependency, race-free local simulation servers
// and POSIX PATH shims for testing Keel without root, Docker, Nginx/Caddy,
// systemd, AWS S3, or external ACME/DNS services.
package testsim

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// RecordedRequest captures an HTTP request received by a simulated server.
type RecordedRequest struct {
	Method   string
	Path     string
	RawQuery string
	Headers  http.Header
	Body     []byte
	Time     time.Time
}

// DockerPort describes a container port binding returned by /containers/json.
type DockerPort struct {
	IP          string `json:"IP,omitempty"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort,omitempty"`
	Type        string `json:"Type"`
}

// DockerLogLine represents a single container stdout (Stream=1) or stderr (Stream=2) line.
type DockerLogLine struct {
	Stream    byte
	Timestamp time.Time
	Text      string
}

// DockerContainerSpec holds in-memory state for a simulated Docker container.
type DockerContainerSpec struct {
	ID            string
	Names         []string
	Image         string
	State         string // "running" | "exited" | "paused" | "restarting"
	Status        string // e.g. "Up 2 hours (healthy)" | "Exited (0) 5 minutes ago"
	Labels        map[string]string
	Created       int64
	Ports         []DockerPort
	Env           []string
	Cmd           []string
	SizeRw        int64
	SizeRootFs    int64
	CPUPercent    float64
	MemUsedBytes  uint64
	MemLimitBytes uint64
	Logs          []DockerLogLine
}

// DockerImageSpec holds in-memory state for a simulated Docker image.
type DockerImageSpec struct {
	ID       string
	RepoTags []string
	Size     int64
	Created  int64
}

// DockerVolumeSpec holds in-memory state for a simulated Docker volume.
type DockerVolumeSpec struct {
	Name       string
	Driver     string
	Mountpoint string
	Scope      string
	Size       int64
}

// DockerNetworkSpec holds in-memory state for a simulated Docker network.
type DockerNetworkSpec struct {
	ID     string
	Name   string
	Driver string
	Scope  string
}

type faultSpec struct {
	status int
	body   string
}

// DockerServer is a stateful in-memory Docker Engine REST server listening on a Unix socket.
type DockerServer struct {
	sockPath string
	listener net.Listener
	server   *http.Server

	mu         sync.Mutex
	containers []*DockerContainerSpec
	images     []*DockerImageSpec
	volumes    []*DockerVolumeSpec
	networks   []*DockerNetworkSpec
	buildCache int64
	faults     map[string]faultSpec
	requests   []RecordedRequest
	seq        int
	closed     bool
}

// NewDockerServer starts a stateful fake Docker Engine Unix socket server in a short
// temporary directory (staying well under macOS's 104-byte sockaddr_un.sun_path limit)
// and registers automatic cleanup.
func NewDockerServer(t testing.TB) *DockerServer {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "kds-*")
	if err != nil {
		dir = t.TempDir()
	} else {
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
	}
	sockPath := filepath.Join(dir, "d.sock")
	srv, err := StartDockerServer(sockPath)
	if err != nil {
		t.Fatalf("testsim.StartDockerServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

// StartDockerServer starts a stateful fake Docker Engine Unix socket server at sockPath.
// Exported for both Go tests and standalone local E2E simulation runners.
func StartDockerServer(sockPath string) (*DockerServer, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("docker socket path is required")
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	ds := newDockerServerState(sockPath, ln)
	ds.server = &http.Server{
		Handler:           ds,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = ds.server.Serve(ln)
	}()
	return ds, nil
}

func newDockerServerState(sockPath string, ln net.Listener) *DockerServer {
	now := time.Now().UTC()
	ts := now.Add(-2 * time.Hour).Unix()
	return &DockerServer{
		sockPath:   sockPath,
		listener:   ln,
		buildCache: 12 * 1000 * 1000,
		faults:     make(map[string]faultSpec),
		containers: []*DockerContainerSpec{
			{
				ID:      "a1b2c3d4e5f60000111122223333444455556666777788889999aaaabbbbcccc",
				Names:   []string{"/keel-demo-web-1"},
				Image:   "nginx:alpine",
				State:   "running",
				Status:  "Up 2 hours (healthy)",
				Created: ts,
				Labels: map[string]string{
					"com.docker.compose.project": "keel-demo",
					"com.docker.compose.service": "web",
				},
				Ports: []DockerPort{
					{IP: "127.0.0.1", PrivatePort: 80, PublicPort: 8080, Type: "tcp"},
				},
				Env: []string{
					"APP_ENV=production",
					"POSTGRES_PASSWORD=super-secret-db-pass",
					"API_SECRET_TOKEN=keel-sim-secret-999",
					"DATABASE_URL=postgres://app:inline-pass@db:5432/app",
				},
				Cmd:           []string{"nginx", "-g", "daemon off;"},
				SizeRw:        4 * 1000 * 1000,
				SizeRootFs:    42 * 1000 * 1000,
				CPUPercent:    12.5,
				MemUsedBytes:  64 * 1024 * 1024,
				MemLimitBytes: 512 * 1024 * 1024,
				Logs: []DockerLogLine{
					{Stream: 1, Timestamp: now.Add(-2 * time.Minute), Text: "keel-demo-web started listening on :80"},
					{Stream: 2, Timestamp: now.Add(-1 * time.Minute), Text: "WARN upstream keepalive timeout reset"},
				},
			},
			{
				ID:      "f0e1d2c3b4a50000111122223333444455556666777788889999aaaabbbbdddd",
				Names:   []string{"/keel-demo-worker-1"},
				Image:   "alpine:3.20",
				State:   "exited",
				Status:  "Exited (0) 10 minutes ago",
				Created: ts,
				Labels: map[string]string{
					"com.docker.compose.project": "keel-worker",
					"com.docker.compose.service": "worker",
				},
				Env: []string{
					"WORKER_MODE=batch",
					"REDIS_PASSWORD=worker-secret-42",
				},
				Cmd:           []string{"/bin/sh", "-c", "echo done"},
				SizeRw:        1 * 1000 * 1000,
				SizeRootFs:    8 * 1000 * 1000,
				CPUPercent:    0,
				MemUsedBytes:  8 * 1024 * 1024,
				MemLimitBytes: 256 * 1024 * 1024,
				Logs: []DockerLogLine{
					{Stream: 1, Timestamp: now.Add(-10 * time.Minute), Text: "worker batch completed cleanly"},
				},
			},
		},
		images: []*DockerImageSpec{
			{
				ID:       "sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
				RepoTags: []string{"nginx:alpine"},
				Size:     42 * 1000 * 1000,
				Created:  ts,
			},
			{
				ID:       "sha256:222233334444555566667777888899990000aaaabbbbccccddddeeeeffff1111",
				RepoTags: []string{"alpine:3.20"},
				Size:     8 * 1000 * 1000,
				Created:  ts,
			},
		},
		volumes: []*DockerVolumeSpec{
			{
				Name:       "keel-demo-data",
				Driver:     "local",
				Mountpoint: "/var/lib/docker/volumes/keel-demo-data/_data",
				Scope:      "local",
				Size:       25 * 1000 * 1000,
			},
		},
		networks: []*DockerNetworkSpec{
			{
				ID:     "99887766554433221100aabbccddeeff00112233445566778899aabbccddeeff",
				Name:   "bridge",
				Driver: "bridge",
				Scope:  "local",
			},
			{
				ID:     "88776655443322110099aabbccddeeff00112233445566778899aabbccddeeff",
				Name:   "keel-demo_default",
				Driver: "bridge",
				Scope:  "local",
			},
		},
	}
}

// SockPath returns the Unix socket path for DOCKER_HOST=unix://<path> or SetDockerSocketPath.
func (d *DockerServer) SockPath() string { return d.sockPath }

// Close gracefully shuts down the fake Docker Unix socket server and removes the socket file.
func (d *DockerServer) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	srv := d.server
	ln := d.listener
	d.mu.Unlock()

	var err error
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = srv.Shutdown(ctx)
	}
	if ln != nil {
		_ = ln.Close()
	}
	_ = os.Remove(d.sockPath)
	return err
}

// SetFault injects an HTTP status error for requests matching pathPrefix (after optional /vX.Y strip).
func (d *DockerServer) SetFault(pathPrefix string, statusCode int, body string) {
	d.mu.Lock()
	d.faults[pathPrefix] = faultSpec{status: statusCode, body: body}
	d.mu.Unlock()
}

// ClearFaults removes all injected faults.
func (d *DockerServer) ClearFaults() {
	d.mu.Lock()
	clear(d.faults)
	d.mu.Unlock()
}

// AddContainer adds or replaces a container in the fake engine state.
func (d *DockerServer) AddContainer(c DockerContainerSpec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cp := cloneDockerContainer(&c)
	for i, existing := range d.containers {
		if existing.ID == cp.ID {
			d.containers[i] = cp
			return
		}
	}
	d.containers = append(d.containers, cp)
}

// Containers returns a snapshot copy of all containers.
func (d *DockerServer) Containers() []DockerContainerSpec {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DockerContainerSpec, len(d.containers))
	for i, c := range d.containers {
		out[i] = *cloneDockerContainer(c)
	}
	return out
}

// Images returns a snapshot copy of all images.
func (d *DockerServer) Images() []DockerImageSpec {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DockerImageSpec, len(d.images))
	for i, im := range d.images {
		cp := *im
		cp.RepoTags = append([]string(nil), im.RepoTags...)
		out[i] = cp
	}
	return out
}

// Volumes returns a snapshot copy of all volumes.
func (d *DockerServer) Volumes() []DockerVolumeSpec {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DockerVolumeSpec, len(d.volumes))
	for i, v := range d.volumes {
		out[i] = *v
	}
	return out
}

// Networks returns a snapshot copy of all networks.
func (d *DockerServer) Networks() []DockerNetworkSpec {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]DockerNetworkSpec, len(d.networks))
	for i, n := range d.networks {
		out[i] = *n
	}
	return out
}

// Requests returns a snapshot of all recorded HTTP requests.
func (d *DockerServer) Requests() []RecordedRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]RecordedRequest, len(d.requests))
	copy(out, d.requests)
	return out
}

// EncodeDockerLogFrame encodes a single line in Docker's 8-byte multiplexed stream framing:
// byte 0 = stream (1=stdout, 2=stderr), bytes 1..3 = 0, bytes 4..7 = big-endian uint32 payload length.
func EncodeDockerLogFrame(stream byte, line string) []byte {
	if stream != 1 && stream != 2 {
		stream = 1
	}
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	payload := []byte(line)
	frame := make([]byte, 8+len(payload))
	frame[0] = stream
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	copy(frame[8:], payload)
	return frame
}

func stripDockerAPIVersion(p string) string {
	if strings.HasPrefix(p, "/v") {
		rest := p[2:]
		if idx := strings.IndexByte(rest, '/'); idx > 0 {
			ver := rest[:idx]
			if len(ver) >= 3 && ver[0] >= '0' && ver[0] <= '9' && strings.Contains(ver, ".") {
				return rest[idx:]
			}
		}
	}
	return p
}

func (d *DockerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	apiPath := stripDockerAPIVersion(r.URL.Path)

	d.mu.Lock()
	d.requests = append(d.requests, RecordedRequest{
		Method:   r.Method,
		Path:     apiPath,
		RawQuery: r.URL.RawQuery,
		Headers:  r.Header.Clone(),
		Body:     body,
		Time:     time.Now().UTC(),
	})
	for prefix, f := range d.faults {
		if strings.HasPrefix(apiPath, prefix) {
			d.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.status)
			if f.body != "" {
				_, _ = io.WriteString(w, f.body)
			} else {
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "injected docker fault"})
			}
			return
		}
	}
	d.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && apiPath == "/_ping":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("API-Version", "1.45")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "OK")
		return

	case r.Method == http.MethodGet && apiPath == "/version":
		writeTestJSON(w, http.StatusOK, map[string]any{
			"Version":    "27.3.1-sim",
			"ApiVersion": "1.45",
			"Os":         "linux",
			"Arch":       "amd64",
		})
		return

	case r.Method == http.MethodGet && apiPath == "/info":
		d.handleInfo(w)
		return

	case r.Method == http.MethodGet && apiPath == "/containers/json":
		d.handleContainersList(w, r)
		return

	case r.Method == http.MethodPost && apiPath == "/containers/prune":
		d.handleContainersPrune(w)
		return

	case strings.HasPrefix(apiPath, "/containers/"):
		d.handleContainerRoute(w, r, strings.TrimPrefix(apiPath, "/containers/"))
		return

	case r.Method == http.MethodGet && apiPath == "/images/json":
		d.handleImagesList(w)
		return

	case r.Method == http.MethodPost && apiPath == "/images/create":
		d.handleImagePull(w, r)
		return

	case r.Method == http.MethodPost && apiPath == "/images/prune":
		d.handleImagesPrune(w)
		return

	case r.Method == http.MethodDelete && strings.HasPrefix(apiPath, "/images/"):
		d.handleImageDelete(w, strings.TrimPrefix(apiPath, "/images/"))
		return

	case r.Method == http.MethodGet && apiPath == "/volumes":
		d.handleVolumesList(w)
		return

	case r.Method == http.MethodPost && apiPath == "/volumes/create":
		d.handleVolumeCreate(w, body)
		return

	case r.Method == http.MethodPost && apiPath == "/volumes/prune":
		d.handleVolumesPrune(w)
		return

	case r.Method == http.MethodDelete && strings.HasPrefix(apiPath, "/volumes/"):
		d.handleVolumeDelete(w, strings.TrimPrefix(apiPath, "/volumes/"))
		return

	case r.Method == http.MethodGet && apiPath == "/networks":
		d.handleNetworksList(w)
		return

	case r.Method == http.MethodPost && apiPath == "/networks/create":
		d.handleNetworkCreate(w, body)
		return

	case r.Method == http.MethodPost && apiPath == "/networks/prune":
		d.handleNetworksPrune(w)
		return

	case r.Method == http.MethodDelete && strings.HasPrefix(apiPath, "/networks/"):
		d.handleNetworkDelete(w, strings.TrimPrefix(apiPath, "/networks/"))
		return

	case r.Method == http.MethodGet && apiPath == "/system/df":
		d.handleSystemDF(w)
		return

	default:
		writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "page not found: " + apiPath})
	}
}

func (d *DockerServer) handleInfo(w http.ResponseWriter) {
	d.mu.Lock()
	running, stopped := 0, 0
	for _, c := range d.containers {
		if strings.EqualFold(c.State, "running") {
			running++
		} else {
			stopped++
		}
	}
	totalC := len(d.containers)
	totalI := len(d.images)
	d.mu.Unlock()

	writeTestJSON(w, http.StatusOK, map[string]any{
		"ID":                "SIM-DOCKER-ENGINE",
		"ServerVersion":     "27.3.1-sim",
		"Containers":        totalC,
		"ContainersRunning": running,
		"ContainersPaused":  0,
		"ContainersStopped": stopped,
		"Images":            totalI,
		"Driver":            "overlay2",
		"OperatingSystem":   "Ubuntu 24.04 LTS (testsim)",
		"NCPU":              4,
		"MemTotal":          int64(8 * 1024 * 1024 * 1024),
	})
}

func (d *DockerServer) handleContainersList(w http.ResponseWriter, r *http.Request) {
	allParam := strings.ToLower(r.URL.Query().Get("all"))
	showAll := allParam == "1" || allParam == "true"

	d.mu.Lock()
	out := make([]map[string]any, 0, len(d.containers))
	for _, c := range d.containers {
		if !showAll && !strings.EqualFold(c.State, "running") {
			continue
		}
		out = append(out, map[string]any{
			"Id":      c.ID,
			"Names":   append([]string(nil), c.Names...),
			"Image":   c.Image,
			"State":   c.State,
			"Status":  c.Status,
			"Labels":  cloneStringMap(c.Labels),
			"Created": c.Created,
			"Ports":   append([]DockerPort(nil), c.Ports...),
		})
	}
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, out)
}

func (d *DockerServer) findContainerLocked(ref string) (int, *DockerContainerSpec) {
	ref = strings.TrimPrefix(ref, "/")
	for i, c := range d.containers {
		if c.ID == ref || (len(ref) >= 6 && strings.HasPrefix(c.ID, ref)) {
			return i, c
		}
		for _, n := range c.Names {
			if strings.TrimPrefix(n, "/") == ref {
				return i, c
			}
		}
	}
	return -1, nil
}

func (d *DockerServer) handleContainerRoute(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	id := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	switch {
	case r.Method == http.MethodGet && action == "json":
		d.mu.Lock()
		_, c := d.findContainerLocked(id)
		var resp map[string]any
		if c != nil {
			name := ""
			if len(c.Names) > 0 {
				name = c.Names[0]
			}
			resp = map[string]any{
				"Id":      c.ID,
				"Name":    name,
				"Created": time.Unix(c.Created, 0).UTC().Format(time.RFC3339Nano),
				"State": map[string]any{
					"Status":  c.State,
					"Running": strings.EqualFold(c.State, "running"),
					"Pid":     4242,
				},
				"Config": map[string]any{
					"Image":  c.Image,
					"Env":    append([]string(nil), c.Env...),
					"Cmd":    append([]string(nil), c.Cmd...),
					"Labels": cloneStringMap(c.Labels),
				},
				"HostConfig": map[string]any{
					"Memory": c.MemLimitBytes,
				},
				"NetworkSettings": map[string]any{
					"IPAddress": "172.18.0.2",
				},
			}
		}
		d.mu.Unlock()
		if resp == nil {
			writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "No such container: " + id})
			return
		}
		writeTestJSON(w, http.StatusOK, resp)
		return

	case r.Method == http.MethodPost && (action == "start" || action == "stop" || action == "restart" || action == "pause" || action == "unpause"):
		d.mu.Lock()
		_, c := d.findContainerLocked(id)
		if c == nil {
			d.mu.Unlock()
			writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "No such container: " + id})
			return
		}
		switch action {
		case "start", "restart", "unpause":
			c.State = "running"
			c.Status = "Up Less than a second"
		case "stop":
			c.State = "exited"
			c.Status = "Exited (0) Less than a second ago"
		case "pause":
			c.State = "paused"
			c.Status = "Up 2 hours (Paused)"
		}
		d.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return

	case r.Method == http.MethodDelete && action == "":
		d.mu.Lock()
		idx, _ := d.findContainerLocked(id)
		if idx < 0 {
			d.mu.Unlock()
			writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "No such container: " + id})
			return
		}
		d.containers = append(d.containers[:idx], d.containers[idx+1:]...)
		d.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return

	case r.Method == http.MethodGet && action == "logs":
		d.handleContainerLogs(w, r, id)
		return

	case r.Method == http.MethodGet && action == "stats":
		d.handleContainerStats(w, id)
		return

	default:
		writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "unsupported container endpoint"})
	}
}

func (d *DockerServer) handleContainerLogs(w http.ResponseWriter, r *http.Request, id string) {
	q := r.URL.Query()
	wantOut := q.Get("stdout") != "0"
	wantErr := q.Get("stderr") != "0"
	wantTS := q.Get("timestamps") == "1" || strings.EqualFold(q.Get("timestamps"), "true")
	tailN := 0
	if rawTail := q.Get("tail"); rawTail != "" && rawTail != "all" {
		if n, err := strconv.Atoi(rawTail); err == nil && n > 0 {
			tailN = n
		}
	}

	d.mu.Lock()
	_, c := d.findContainerLocked(id)
	if c == nil {
		d.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "No such container: " + id})
		return
	}
	lines := append([]DockerLogLine(nil), c.Logs...)
	d.mu.Unlock()

	var filtered []DockerLogLine
	for _, ln := range lines {
		if ln.Stream == 2 && !wantErr {
			continue
		}
		if ln.Stream != 2 && !wantOut {
			continue
		}
		filtered = append(filtered, ln)
	}
	if tailN > 0 && len(filtered) > tailN {
		filtered = filtered[len(filtered)-tailN:]
	}

	var buf bytes.Buffer
	for _, ln := range filtered {
		txt := ln.Text
		if wantTS {
			ts := ln.Timestamp
			if ts.IsZero() {
				ts = time.Now().UTC()
			}
			txt = ts.UTC().Format(time.RFC3339Nano) + " " + txt
		}
		buf.Write(EncodeDockerLogFrame(ln.Stream, txt))
	}
	w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (d *DockerServer) handleContainerStats(w http.ResponseWriter, id string) {
	d.mu.Lock()
	_, c := d.findContainerLocked(id)
	if c == nil {
		d.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "No such container: " + id})
		return
	}
	cid := c.ID
	name := ""
	if len(c.Names) > 0 {
		name = c.Names[0]
	}
	cpuPct := c.CPUPercent
	memUsed := c.MemUsedBytes
	memLimit := c.MemLimitBytes
	d.mu.Unlock()

	// Construct cpu_stats / precpu_stats so (cpuDelta/sysDelta)*onlineCPUs*100 == cpuPct.
	const sysDelta uint64 = 10_000_000_000
	const onlineCPUs uint32 = 2
	cpuDelta := uint64((cpuPct / 100.0) * float64(sysDelta) / float64(onlineCPUs))
	const cacheBytes uint64 = 4 * 1024 * 1024

	writeTestJSON(w, http.StatusOK, map[string]any{
		"id":   cid,
		"name": name,
		"cpu_stats": map[string]any{
			"cpu_usage": map[string]any{
				"total_usage":  uint64(1_000_000_000) + cpuDelta,
				"percpu_usage": []uint64{500_000_000, 500_000_000},
			},
			"system_cpu_usage": uint64(50_000_000_000) + sysDelta,
			"online_cpus":      onlineCPUs,
		},
		"precpu_stats": map[string]any{
			"cpu_usage": map[string]any{
				"total_usage": uint64(1_000_000_000),
			},
			"system_cpu_usage": uint64(50_000_000_000),
		},
		"memory_stats": map[string]any{
			"usage": memUsed + cacheBytes,
			"limit": memLimit,
			"stats": map[string]uint64{
				"inactive_file": cacheBytes,
			},
		},
	})
}

func (d *DockerServer) handleImagesList(w http.ResponseWriter) {
	d.mu.Lock()
	out := make([]map[string]any, 0, len(d.images))
	for _, im := range d.images {
		out = append(out, map[string]any{
			"Id":       im.ID,
			"RepoTags": append([]string(nil), im.RepoTags...),
			"Size":     im.Size,
			"Created":  im.Created,
		})
	}
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, out)
}

func (d *DockerServer) handleImagePull(w http.ResponseWriter, r *http.Request) {
	from := strings.TrimSpace(r.URL.Query().Get("fromImage"))
	tag := strings.TrimSpace(r.URL.Query().Get("tag"))
	if from == "" {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"message": "fromImage is required"})
		return
	}
	ref := from
	if tag != "" && !strings.Contains(from, ":") {
		ref = from + ":" + tag
	} else if !strings.Contains(from, ":") {
		ref = from + ":latest"
	}

	d.mu.Lock()
	d.seq++
	id := fmt.Sprintf("sha256:%064x", d.seq+1000)
	exists := false
	for _, im := range d.images {
		for _, rt := range im.RepoTags {
			if rt == ref {
				exists = true
				break
			}
		}
	}
	if !exists {
		d.images = append(d.images, &DockerImageSpec{
			ID:       id,
			RepoTags: []string{ref},
			Size:     24 * 1000 * 1000,
			Created:  time.Now().UTC().Unix(),
		})
	}
	d.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `{"status":"Pulling from %s"}`+"\n"+`{"status":"Status: Downloaded newer image for %s"}`+"\n", from, ref)
}

func (d *DockerServer) handleImageDelete(w http.ResponseWriter, ref string) {
	d.mu.Lock()
	idx := -1
	for i, im := range d.images {
		short := strings.TrimPrefix(im.ID, "sha256:")
		if im.ID == ref || short == ref || strings.HasPrefix(short, ref) {
			idx = i
			break
		}
		for _, rt := range im.RepoTags {
			if rt == ref {
				idx = i
				break
			}
		}
	}
	if idx < 0 {
		d.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "No such image: " + ref})
		return
	}
	removedID := d.images[idx].ID
	d.images = append(d.images[:idx], d.images[idx+1:]...)
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, []map[string]string{{"Deleted": removedID}})
}

func (d *DockerServer) handleVolumesList(w http.ResponseWriter) {
	d.mu.Lock()
	vols := make([]map[string]any, 0, len(d.volumes))
	for _, v := range d.volumes {
		vols = append(vols, map[string]any{
			"Name":       v.Name,
			"Driver":     v.Driver,
			"Mountpoint": v.Mountpoint,
			"Scope":      v.Scope,
		})
	}
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, map[string]any{"Volumes": vols, "Warnings": nil})
}

func (d *DockerServer) handleVolumeCreate(w http.ResponseWriter, body []byte) {
	var req struct {
		Name   string `json:"Name"`
		Driver string `json:"Driver"`
	}
	_ = json.Unmarshal(body, &req)
	if strings.TrimSpace(req.Name) == "" {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"message": "volume name required"})
		return
	}
	if req.Driver == "" {
		req.Driver = "local"
	}
	v := &DockerVolumeSpec{
		Name:       req.Name,
		Driver:     req.Driver,
		Mountpoint: "/var/lib/docker/volumes/" + req.Name + "/_data",
		Scope:      "local",
	}
	d.mu.Lock()
	d.volumes = append(d.volumes, v)
	d.mu.Unlock()
	writeTestJSON(w, http.StatusCreated, map[string]any{
		"Name":       v.Name,
		"Driver":     v.Driver,
		"Mountpoint": v.Mountpoint,
		"Scope":      v.Scope,
	})
}

func (d *DockerServer) handleVolumeDelete(w http.ResponseWriter, name string) {
	d.mu.Lock()
	idx := -1
	for i, v := range d.volumes {
		if v.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		d.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "no such volume: " + name})
		return
	}
	d.volumes = append(d.volumes[:idx], d.volumes[idx+1:]...)
	d.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (d *DockerServer) handleNetworksList(w http.ResponseWriter) {
	d.mu.Lock()
	out := make([]map[string]any, 0, len(d.networks))
	for _, n := range d.networks {
		out = append(out, map[string]any{
			"Id":     n.ID,
			"Name":   n.Name,
			"Driver": n.Driver,
			"Scope":  n.Scope,
		})
	}
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, out)
}

func (d *DockerServer) handleNetworkCreate(w http.ResponseWriter, body []byte) {
	var req struct {
		Name   string `json:"Name"`
		Driver string `json:"Driver"`
	}
	_ = json.Unmarshal(body, &req)
	if strings.TrimSpace(req.Name) == "" {
		writeTestJSON(w, http.StatusBadRequest, map[string]string{"message": "network name required"})
		return
	}
	if req.Driver == "" {
		req.Driver = "bridge"
	}
	d.mu.Lock()
	d.seq++
	id := fmt.Sprintf("net%061x", d.seq+2000)
	d.networks = append(d.networks, &DockerNetworkSpec{
		ID:     id,
		Name:   req.Name,
		Driver: req.Driver,
		Scope:  "local",
	})
	d.mu.Unlock()
	writeTestJSON(w, http.StatusCreated, map[string]any{"Id": id, "Warning": ""})
}

func (d *DockerServer) handleNetworkDelete(w http.ResponseWriter, ref string) {
	d.mu.Lock()
	idx := -1
	for i, n := range d.networks {
		if n.ID == ref || n.Name == ref || strings.HasPrefix(n.ID, ref) {
			idx = i
			break
		}
	}
	if idx < 0 {
		d.mu.Unlock()
		writeTestJSON(w, http.StatusNotFound, map[string]string{"message": "network not found: " + ref})
		return
	}
	d.networks = append(d.networks[:idx], d.networks[idx+1:]...)
	d.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (d *DockerServer) handleSystemDF(w http.ResponseWriter) {
	d.mu.Lock()
	imgs := make([]map[string]any, 0, len(d.images))
	for _, im := range d.images {
		imgs = append(imgs, map[string]any{"Id": im.ID, "Size": im.Size})
	}
	ctrs := make([]map[string]any, 0, len(d.containers))
	for _, c := range d.containers {
		ctrs = append(ctrs, map[string]any{"Id": c.ID, "SizeRw": c.SizeRw, "SizeRootFs": c.SizeRootFs})
	}
	vols := make([]map[string]any, 0, len(d.volumes))
	for _, v := range d.volumes {
		vols = append(vols, map[string]any{"Name": v.Name, "UsageData": map[string]any{"Size": v.Size}})
	}
	cache := []map[string]any{{"Size": d.buildCache}}
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, map[string]any{
		"Images":     imgs,
		"Containers": ctrs,
		"Volumes":    vols,
		"BuildCache": cache,
	})
}

func (d *DockerServer) handleContainersPrune(w http.ResponseWriter) {
	d.mu.Lock()
	var kept []*DockerContainerSpec
	var deleted []string
	var reclaimed int64
	for _, c := range d.containers {
		if strings.EqualFold(c.State, "running") {
			kept = append(kept, c)
		} else {
			deleted = append(deleted, c.ID)
			reclaimed += c.SizeRw
		}
	}
	d.containers = kept
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, map[string]any{
		"ContainersDeleted": deleted,
		"SpaceReclaimed":    reclaimed,
	})
}

func (d *DockerServer) handleImagesPrune(w http.ResponseWriter) {
	d.mu.Lock()
	used := make(map[string]bool)
	for _, c := range d.containers {
		used[c.Image] = true
	}
	var kept []*DockerImageSpec
	var deleted []map[string]string
	var reclaimed int64
	for _, im := range d.images {
		inUse := false
		for _, rt := range im.RepoTags {
			if used[rt] {
				inUse = true
				break
			}
		}
		if inUse {
			kept = append(kept, im)
		} else {
			deleted = append(deleted, map[string]string{"Deleted": im.ID})
			reclaimed += im.Size
		}
	}
	d.images = kept
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, map[string]any{
		"ImagesDeleted":  deleted,
		"SpaceReclaimed": reclaimed,
	})
}

func (d *DockerServer) handleVolumesPrune(w http.ResponseWriter) {
	d.mu.Lock()
	var deleted []string
	var reclaimed int64
	for _, v := range d.volumes {
		deleted = append(deleted, v.Name)
		reclaimed += v.Size
	}
	d.volumes = nil
	d.mu.Unlock()
	writeTestJSON(w, http.StatusOK, map[string]any{
		"VolumesDeleted": deleted,
		"SpaceReclaimed": reclaimed,
	})
}

func (d *DockerServer) handleNetworksPrune(w http.ResponseWriter) {
	d.mu.Lock()
	var kept []*DockerNetworkSpec
	var deleted []string
	for _, n := range d.networks {
		if n.Name == "bridge" || n.Name == "host" || n.Name == "none" {
			kept = append(kept, n)
		} else {
			deleted = append(deleted, n.Name)
		}
	}
	d.networks = kept
	d.mu.Unlock()
	sort.Strings(deleted)
	writeTestJSON(w, http.StatusOK, map[string]any{
		"NetworksDeleted": deleted,
	})
}

func cloneDockerContainer(c *DockerContainerSpec) *DockerContainerSpec {
	cp := *c
	cp.Names = append([]string(nil), c.Names...)
	cp.Labels = cloneStringMap(c.Labels)
	cp.Ports = append([]DockerPort(nil), c.Ports...)
	cp.Env = append([]string(nil), c.Env...)
	cp.Cmd = append([]string(nil), c.Cmd...)
	cp.Logs = append([]DockerLogLine(nil), c.Logs...)
	return &cp
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func writeTestJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
