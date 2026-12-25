package runtime

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

const (
	maxOSUpdatePackages = 100
	osUpdatesCacheTTL   = 5 * time.Minute
)

var (
	osUpdatesMu      sync.Mutex
	osUpdatesProbeMu sync.Mutex
	osUpdatesCached  model.OSUpdateInfo
	osUpdatesAt      time.Time
	osUpdatesPath    string
)

// InvalidateUpdatesCache clears the cached OS update check result.
func InvalidateUpdatesCache() {
	osUpdatesMu.Lock()
	osUpdatesCached = model.OSUpdateInfo{}
	osUpdatesAt = time.Time{}
	osUpdatesPath = ""
	osUpdatesMu.Unlock()
}

func cloneOSUpdateInfo(in model.OSUpdateInfo) model.OSUpdateInfo {
	if len(in.Packages) > 0 {
		pkgs := make([]string, len(in.Packages))
		copy(pkgs, in.Packages)
		in.Packages = pkgs
	}
	return in
}

// ListOSUpdates returns cached pending OS package updates (5-minute TTL),
// falling back to ListOSUpdatesFresh when stale or uncached.
func ListOSUpdates(ctx context.Context) model.OSUpdateInfo {
	curPath := os.Getenv("PATH")
	osUpdatesMu.Lock()
	if osUpdatesPath == curPath && !osUpdatesAt.IsZero() && time.Since(osUpdatesAt) < osUpdatesCacheTTL {
		out := cloneOSUpdateInfo(osUpdatesCached)
		osUpdatesMu.Unlock()
		return out
	}
	osUpdatesMu.Unlock()

	osUpdatesProbeMu.Lock()
	defer osUpdatesProbeMu.Unlock()

	curPath = os.Getenv("PATH")
	osUpdatesMu.Lock()
	if osUpdatesPath == curPath && !osUpdatesAt.IsZero() && time.Since(osUpdatesAt) < osUpdatesCacheTTL {
		out := cloneOSUpdateInfo(osUpdatesCached)
		osUpdatesMu.Unlock()
		return out
	}
	osUpdatesMu.Unlock()

	return listOSUpdatesAndStore(ctx, curPath)
}

// ListOSUpdatesFresh bypasses the 5-minute cache and performs a strictly read-only
// check for pending OS package updates using local package-manager caches.
func ListOSUpdatesFresh(ctx context.Context) model.OSUpdateInfo {
	osUpdatesProbeMu.Lock()
	defer osUpdatesProbeMu.Unlock()
	return listOSUpdatesAndStore(ctx, os.Getenv("PATH"))
}

func listOSUpdatesAndStore(ctx context.Context, curPath string) model.OSUpdateInfo {
	info := model.OSUpdateInfo{
		Manager:   "none",
		CheckedAt: time.Now().UTC(),
	}
	switch {
	case hasBinary("apt-get"):
		info.Manager = "apt"
		out := runBoundedText(ctx, 5*time.Second, "apt-get", "-s", "upgrade")
		parseAptUpdates(out, &info)
	case hasBinary("dnf"):
		info.Manager = "dnf"
		out := runBoundedText(ctx, 5*time.Second, "dnf", "check-update", "-q", "--cacheonly")
		parseDnfUpdates(out, &info)
	case hasBinary("yum"):
		info.Manager = "yum"
		out := runBoundedText(ctx, 5*time.Second, "yum", "check-update", "-q", "-C")
		parseDnfUpdates(out, &info)
	case hasBinary("apk"):
		info.Manager = "apk"
		out := runBoundedText(ctx, 5*time.Second, "apk", "list", "-u")
		parseApkUpdates(out, &info)
	}
	osUpdatesMu.Lock()
	osUpdatesCached = cloneOSUpdateInfo(info)
	osUpdatesAt = time.Now()
	osUpdatesPath = curPath
	osUpdatesMu.Unlock()
	return info
}

func runBoundedText(ctx context.Context, timeout time.Duration, name string, args ...string) string {
	if ctx == nil {
		ctx = context.Background()
	}
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(c, name, args...)
	buf := newLimitBuffer(128 * 1024)
	cmd.Stdout = buf
	cmd.Stderr = buf
	_ = cmd.Run() // dnf check-update exits 100 when updates are available
	return buf.String()
}

func parseAptUpdates(out string, info *model.OSUpdateInfo) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		info.PendingCount++
		if strings.Contains(strings.ToLower(line), "security") {
			info.SecurityCount++
		}
		if len(info.Packages) < maxOSUpdatePackages {
			info.Packages = append(info.Packages, fields[1])
		}
	}
}

func parseDnfUpdates(out string, info *model.OSUpdateInfo) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Obsoleting") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.Contains(fields[0], ".") {
			continue
		}
		info.PendingCount++
		if len(info.Packages) < maxOSUpdatePackages {
			info.Packages = append(info.Packages, fields[0]+" "+fields[1])
		}
	}
}

func parseApkUpdates(out string, info *model.OSUpdateInfo) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.Contains(line, "[upgradable") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		info.PendingCount++
		if len(info.Packages) < maxOSUpdatePackages {
			info.Packages = append(info.Packages, fields[0])
		}
	}
}
