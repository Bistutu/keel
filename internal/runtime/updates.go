package runtime

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/Bistutu/keel/internal/model"
)

const maxOSUpdatePackages = 100

// ListOSUpdates performs a strictly read-only check for pending OS package updates
// using local package-manager caches (apt-get -s, dnf --cacheonly, apk list -u).
// Returns Manager="none" gracefully on unsupported hosts (e.g., macOS or distroless).
func ListOSUpdates(ctx context.Context) model.OSUpdateInfo {
	info := model.OSUpdateInfo{
		Manager:   "none",
		CheckedAt: time.Now().UTC(),
	}
	if _, err := exec.LookPath("apt-get"); err == nil {
		info.Manager = "apt"
		out := runBoundedText(ctx, 5*time.Second, "apt-get", "-s", "upgrade")
		parseAptUpdates(out, &info)
		return info
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		info.Manager = "dnf"
		out := runBoundedText(ctx, 5*time.Second, "dnf", "check-update", "-q", "--cacheonly")
		parseDnfUpdates(out, &info)
		return info
	}
	if _, err := exec.LookPath("apk"); err == nil {
		info.Manager = "apk"
		out := runBoundedText(ctx, 5*time.Second, "apk", "list", "-u")
		parseApkUpdates(out, &info)
		return info
	}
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
