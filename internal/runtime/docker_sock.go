package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

const (
	defaultDockerSocketPath = "/var/run/docker.sock"
	maxDockerSockBodyBytes  = 4 << 20 // 4 MiB cap prevents OOM on huge responses
)

var standardBinDirs = []string{
	"/usr/bin/",
	"/usr/local/bin/",
	"/bin/",
	"/sbin/",
	"/usr/sbin/",
	"/snap/bin/",
	"/opt/homebrew/bin/",
	"/run/current-system/sw/bin/",
}

type dockerSockClient struct {
	path   string
	client *http.Client
}

// SetDockerSocketPath explicitly configures the Unix socket path for direct
// Docker Engine API calls. Passing "" disables direct socket mode and forces
// docker CLI fallback.
func (m *Manager) SetDockerSocketPath(sockPath string) {
	m.mu.Lock()
	m.dockerSockOverride = strings.TrimSpace(sockPath)
	m.dockerSockSet = true
	m.dockerSock = nil
	m.dockerChecked = time.Time{}
	m.dockerAvail = false
	m.composeEngine = ""
	m.mu.Unlock()
}

// resolveDockerSocket returns the Unix socket path to use for direct Engine API
// requests, or "" when Keel should fall back to the docker CLI.
func (m *Manager) resolveDockerSocket() string {
	m.mu.Lock()
	overrideSet := m.dockerSockSet
	overridePath := m.dockerSockOverride
	m.mu.Unlock()

	if overrideSet {
		return overridePath
	}
	if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); dh != "" {
		if strings.HasPrefix(dh, "unix://") {
			return strings.TrimPrefix(dh, "unix://")
		}
		// Non-unix DOCKER_HOST (e.g. tcp:// or ssh://) falls back to docker CLI.
		return ""
	}
	// If PATH overrides docker with a custom binary (e.g. fake CLI in tests),
	// or PATH contains no standard system dirs and no docker binary, use CLI mode.
	if p, err := exec.LookPath("docker"); err == nil {
		if !isStandardBinPath(p) {
			return ""
		}
	} else if !pathHasStandardDir(os.Getenv("PATH")) {
		return ""
	}
	return defaultDockerSocketPath
}

func isStandardBinPath(p string) bool {
	for _, prefix := range standardBinDirs {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func pathHasStandardDir(pathEnv string) bool {
	for _, dir := range strings.Split(pathEnv, string(os.PathListSeparator)) {
		if dir == "" {
			continue
		}
		if !strings.HasSuffix(dir, "/") {
			dir += "/"
		}
		if isStandardBinPath(dir) {
			return true
		}
	}
	return false
}

func (m *Manager) getDockerSockClient(sockPath string) *http.Client {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dockerSock != nil && m.dockerSock.path == sockPath {
		return m.dockerSock.client
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		DisableCompression:  true,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	}
	c := &http.Client{Transport: tr}
	m.dockerSock = &dockerSockClient{path: sockPath, client: c}
	return c
}

func (m *Manager) dockerSockGET(ctx context.Context, timeout time.Duration, apiPath string) ([]byte, int, error) {
	sockPath := m.resolveDockerSocket()
	if sockPath == "" {
		return nil, 0, errDockerSockDisabled
	}
	fi, err := os.Stat(sockPath)
	if err != nil {
		return nil, 0, err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return nil, 0, fmt.Errorf("docker socket path %q is not a unix socket", sockPath)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "http://docker"+apiPath, nil)
	if err != nil {
		return nil, 0, err
	}
	client := m.getDockerSockClient(sockPath)
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	body, rErr := io.ReadAll(io.LimitReader(resp.Body, maxDockerSockBodyBytes+1))
	if rErr != nil {
		return nil, resp.StatusCode, rErr
	}
	if len(body) > maxDockerSockBodyBytes {
		return nil, resp.StatusCode, fmt.Errorf("docker socket response for %s exceeded %d bytes", apiPath, maxDockerSockBodyBytes)
	}
	return body, resp.StatusCode, nil
}

var errDockerSockDisabled = errors.New("docker unix socket mode disabled")

func (m *Manager) dockerSockPing(ctx context.Context) (bool, bool) {
	sockPath := m.resolveDockerSocket()
	if sockPath == "" {
		return false, false
	}
	_, status, err := m.dockerSockGET(ctx, 2*time.Second, "/_ping")
	if err != nil || status != http.StatusOK {
		return false, false
	}
	return true, true
}

func (m *Manager) dockerSockListContainers(ctx context.Context, all bool) ([]model.DockerContainer, error) {
	apiPath := "/containers/json?all=0"
	if all {
		apiPath = "/containers/json?all=1"
	}
	body, status, err := m.dockerSockGET(ctx, 5*time.Second, apiPath)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("docker socket %s returned HTTP %d", apiPath, status)
	}
	var raw []struct {
		ID      string            `json:"Id"`
		Names   []string          `json:"Names"`
		Image   string            `json:"Image"`
		State   string            `json:"State"`
		Status  string            `json:"Status"`
		Labels  map[string]string `json:"Labels"`
		Created int64             `json:"Created"`
		Ports   []struct {
			IP          string `json:"IP"`
			PrivatePort int    `json:"PrivatePort"`
			PublicPort  int    `json:"PublicPort"`
			Type        string `json:"Type"`
		} `json:"Ports"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	list := make([]model.DockerContainer, 0, len(raw))
	for _, rc := range raw {
		id := rc.ID
		if len(id) > 12 {
			id = id[:12]
		}
		name := ""
		if len(rc.Names) > 0 {
			name = strings.TrimPrefix(rc.Names[0], "/")
		}
		var ports []string
		for _, p := range rc.Ports {
			typ := p.Type
			if typ == "" {
				typ = "tcp"
			}
			if p.PublicPort > 0 {
				ip := p.IP
				if ip == "" {
					ip = "0.0.0.0"
				}
				ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", ip, p.PublicPort, p.PrivatePort, typ))
			} else if p.PrivatePort > 0 {
				ports = append(ports, fmt.Sprintf("%d/%s", p.PrivatePort, typ))
			}
		}
		createdAt := ""
		if rc.Created > 0 {
			createdAt = time.Unix(rc.Created, 0).UTC().Format("2006-01-02 15:04:05 +0000 UTC")
		}
		list = append(list, model.DockerContainer{
			ID:        id,
			Name:      name,
			Image:     rc.Image,
			Project:   rc.Labels["com.docker.compose.project"],
			Service:   rc.Labels["com.docker.compose.service"],
			State:     strings.ToLower(rc.State),
			Status:    rc.Status,
			Ports:     ports,
			CreatedAt: createdAt,
		})
	}
	return list, nil
}

func (m *Manager) dockerSockStackStatuses() (map[string]string, error) {
	containers, err := m.dockerSockListContainers(context.Background(), true)
	if err != nil {
		return nil, err
	}
	counts := make(map[string]struct{ running, total, unhealthy int })
	for _, c := range containers {
		if c.Project == "" {
			continue
		}
		state := strings.ToLower(c.State)
		status := strings.ToLower(c.Status)
		cnt := counts[c.Project]
		cnt.total++
		if state == "running" {
			cnt.running++
		}
		if strings.Contains(status, "unhealthy") || state == "restarting" || state == "dead" {
			cnt.unhealthy++
		}
		counts[c.Project] = cnt
	}
	res := make(map[string]string, len(counts))
	for proj, cnt := range counts {
		switch {
		case cnt.unhealthy > 0:
			res[proj] = "unhealthy"
		case cnt.running == cnt.total && cnt.total > 0:
			res[proj] = "running"
		case cnt.running > 0:
			res[proj] = "degraded"
		default:
			res[proj] = "stopped"
		}
	}
	return res, nil
}

type dockerStatsPayload struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	CPUStats struct {
		CPUUsage struct {
			TotalUsage  uint64   `json:"total_usage"`
			PercpuUsage []uint64 `json:"percpu_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
		OnlineCPUs     uint32 `json:"online_cpus"`
	} `json:"cpu_stats"`
	PreCPUStats struct {
		CPUUsage struct {
			TotalUsage uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		SystemCPUUsage uint64 `json:"system_cpu_usage"`
	} `json:"precpu_stats"`
	MemoryStats struct {
		Usage uint64            `json:"usage"`
		Limit uint64            `json:"limit"`
		Stats map[string]uint64 `json:"stats"`
	} `json:"memory_stats"`
}

func (m *Manager) dockerSockContainerStatsByID(ctx context.Context, id string) (model.DockerContainer, error) {
	body, status, err := m.dockerSockGET(ctx, 6*time.Second, "/containers/"+url.PathEscape(id)+"/stats?stream=false")
	if err != nil {
		return model.DockerContainer{}, err
	}
	if status != http.StatusOK {
		return model.DockerContainer{}, fmt.Errorf("docker socket stats returned HTTP %d", status)
	}
	var st dockerStatsPayload
	if err := json.Unmarshal(body, &st); err != nil {
		return model.DockerContainer{}, err
	}
	cid := st.ID
	if cid == "" {
		cid = id
	}
	if len(cid) > 12 {
		cid = cid[:12]
	}
	cpuDelta := float64(0)
	if st.CPUStats.CPUUsage.TotalUsage >= st.PreCPUStats.CPUUsage.TotalUsage {
		cpuDelta = float64(st.CPUStats.CPUUsage.TotalUsage - st.PreCPUStats.CPUUsage.TotalUsage)
	}
	sysDelta := float64(0)
	if st.CPUStats.SystemCPUUsage >= st.PreCPUStats.SystemCPUUsage {
		sysDelta = float64(st.CPUStats.SystemCPUUsage - st.PreCPUStats.SystemCPUUsage)
	}
	onlineCPUs := float64(st.CPUStats.OnlineCPUs)
	if onlineCPUs == 0 {
		onlineCPUs = float64(len(st.CPUStats.CPUUsage.PercpuUsage))
	}
	if onlineCPUs == 0 {
		onlineCPUs = 1
	}
	cpuPerc := 0.0
	if sysDelta > 0 && cpuDelta > 0 {
		cpuPerc = (cpuDelta / sysDelta) * onlineCPUs * 100.0
		cpuPerc = float64(int(cpuPerc*100+0.5)) / 100
	}
	memUsed := st.MemoryStats.Usage
	if sub := st.MemoryStats.Stats["inactive_file"]; sub > 0 && memUsed >= sub {
		memUsed -= sub
	} else if sub := st.MemoryStats.Stats["cache"]; sub > 0 && memUsed >= sub {
		memUsed -= sub
	}
	return model.DockerContainer{
		ID:            cid,
		Name:          strings.TrimPrefix(st.Name, "/"),
		CPUPercent:    cpuPerc,
		MemUsedBytes:  memUsed,
		MemLimitBytes: st.MemoryStats.Limit,
	}, nil
}

func (m *Manager) dockerSockContainerStats(ctx context.Context) ([]model.DockerContainer, error) {
	running, err := m.dockerSockListContainers(ctx, false)
	if err != nil {
		return nil, err
	}
	if len(running) == 0 {
		return []model.DockerContainer{}, nil
	}
	out := make([]model.DockerContainer, len(running))
	okFlags := make([]bool, len(running))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, c := range running {
		i, c := i, c
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			st, sErr := m.dockerSockContainerStatsByID(ctx, c.ID)
			if sErr != nil {
				return
			}
			if st.Name == "" {
				st.Name = c.Name
			}
			out[i] = st
			okFlags[i] = true
		}()
	}
	wg.Wait()
	res := make([]model.DockerContainer, 0, len(running))
	for i, ok := range okFlags {
		if ok {
			res = append(res, out[i])
		}
	}
	return res, nil
}

func (m *Manager) dockerSockListImages(ctx context.Context) ([]model.DockerImage, error) {
	body, status, err := m.dockerSockGET(ctx, 5*time.Second, "/images/json")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("docker socket /images/json returned HTTP %d", status)
	}
	var raw []struct {
		ID       string   `json:"Id"`
		RepoTags []string `json:"RepoTags"`
		Size     int64    `json:"Size"`
		Created  int64    `json:"Created"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	list := make([]model.DockerImage, 0, len(raw))
	for _, ri := range raw {
		id := strings.TrimPrefix(ri.ID, "sha256:")
		if len(id) > 12 {
			id = id[:12]
		}
		createdAt := ""
		if ri.Created > 0 {
			createdAt = time.Unix(ri.Created, 0).UTC().Format("2006-01-02 15:04:05 +0000 UTC")
		}
		sizeStr := formatDockerBytes(ri.Size)
		if len(ri.RepoTags) == 0 {
			list = append(list, model.DockerImage{
				ID:         id,
				Repository: "<none>",
				Tag:        "<none>",
				Size:       sizeStr,
				CreatedAt:  createdAt,
			})
			continue
		}
		for _, rt := range ri.RepoTags {
			repo, tag := "<none>", "<none>"
			if rt != "" && rt != "<none>:<none>" {
				if idx := strings.LastIndexByte(rt, ':'); idx > strings.LastIndexByte(rt, '/') {
					repo, tag = rt[:idx], rt[idx+1:]
				} else {
					repo = rt
				}
			}
			list = append(list, model.DockerImage{
				ID:         id,
				Repository: repo,
				Tag:        tag,
				Size:       sizeStr,
				CreatedAt:  createdAt,
			})
		}
	}
	return list, nil
}

func (m *Manager) dockerSockListVolumes(ctx context.Context) ([]model.DockerVolume, error) {
	body, status, err := m.dockerSockGET(ctx, 5*time.Second, "/volumes")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("docker socket /volumes returned HTTP %d", status)
	}
	var resp struct {
		Volumes []struct {
			Name       string `json:"Name"`
			Driver     string `json:"Driver"`
			Mountpoint string `json:"Mountpoint"`
			Scope      string `json:"Scope"`
		} `json:"Volumes"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	list := make([]model.DockerVolume, 0, len(resp.Volumes))
	for _, rv := range resp.Volumes {
		list = append(list, model.DockerVolume{
			Name:       rv.Name,
			Driver:     rv.Driver,
			Mountpoint: rv.Mountpoint,
			Scope:      rv.Scope,
		})
	}
	return list, nil
}

func (m *Manager) dockerSockListNetworks(ctx context.Context) ([]model.DockerNetwork, error) {
	body, status, err := m.dockerSockGET(ctx, 5*time.Second, "/networks")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("docker socket /networks returned HTTP %d", status)
	}
	var raw []struct {
		ID     string `json:"Id"`
		Name   string `json:"Name"`
		Driver string `json:"Driver"`
		Scope  string `json:"Scope"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	list := make([]model.DockerNetwork, 0, len(raw))
	for _, rn := range raw {
		id := rn.ID
		if len(id) > 12 {
			id = id[:12]
		}
		list = append(list, model.DockerNetwork{
			ID:     id,
			Name:   rn.Name,
			Driver: rn.Driver,
			Scope:  rn.Scope,
		})
	}
	return list, nil
}

func (m *Manager) dockerSockSystemDF(ctx context.Context) (model.DockerSystemDF, error) {
	body, status, err := m.dockerSockGET(ctx, 6*time.Second, "/system/df")
	if err != nil {
		return model.DockerSystemDF{}, err
	}
	if status != http.StatusOK {
		return model.DockerSystemDF{}, fmt.Errorf("docker socket /system/df returned HTTP %d", status)
	}
	var raw struct {
		Images []struct {
			Size int64 `json:"Size"`
		} `json:"Images"`
		Containers []struct {
			SizeRw     int64 `json:"SizeRw"`
			SizeRootFs int64 `json:"SizeRootFs"`
		} `json:"Containers"`
		Volumes []struct {
			UsageData *struct {
				Size int64 `json:"Size"`
			} `json:"UsageData"`
		} `json:"Volumes"`
		BuildCache []struct {
			Size int64 `json:"Size"`
		} `json:"BuildCache"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return model.DockerSystemDF{}, err
	}
	var imgBytes, ctrBytes, volBytes, cacheBytes int64
	for _, im := range raw.Images {
		if im.Size > 0 {
			imgBytes += im.Size
		}
	}
	for _, c := range raw.Containers {
		if c.SizeRw > 0 {
			ctrBytes += c.SizeRw
		}
	}
	for _, v := range raw.Volumes {
		if v.UsageData != nil && v.UsageData.Size > 0 {
			volBytes += v.UsageData.Size
		}
	}
	for _, bc := range raw.BuildCache {
		if bc.Size > 0 {
			cacheBytes += bc.Size
		}
	}
	return model.DockerSystemDF{
		ImagesCount:     len(raw.Images),
		ImagesSize:      formatDockerBytes(imgBytes),
		ContainersCount: len(raw.Containers),
		ContainersSize:  formatDockerBytes(ctrBytes),
		VolumesCount:    len(raw.Volumes),
		VolumesSize:     formatDockerBytes(volBytes),
		BuildCacheSize:  formatDockerBytes(cacheBytes),
	}, nil
}

func formatDockerBytes(b int64) string {
	if b <= 0 {
		return "0B"
	}
	const (
		kb = 1000.0
		mb = 1000.0 * kb
		gb = 1000.0 * mb
	)
	fb := float64(b)
	switch {
	case fb >= gb:
		return fmt.Sprintf("%.2fGB", fb/gb)
	case fb >= mb:
		return fmt.Sprintf("%.1fMB", fb/mb)
	case fb >= kb:
		return fmt.Sprintf("%.1fkB", fb/kb)
	default:
		return fmt.Sprintf("%dB", b)
	}
}
