package proxy

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultMaxTailBytes int64 = 2 << 20 // 2 MiB
	maxRecentErrors           = 50
)

var (
	blockedAccessLogPrefixes = []string{
		"/etc",
		"/private/etc",
		"/proc",
		"/sys",
		"/dev",
		"/boot",
		"/root",
	}
	blockedAccessLogSegments = map[string]bool{
		".ssh":   true,
		".gnupg": true,
		".aws":   true,
		".kube":  true,
	}
)

// ValidateAccessLogPath validates that raw is a safe absolute file path and does
// not target private/system-secret directories (e.g., /etc, /proc, /sys, /dev,
// /boot, /root, or dotfiles directories like .ssh).
func ValidateAccessLogPath(raw string) error {
	lp := strings.TrimSpace(raw)
	if !strings.HasPrefix(lp, "/") || strings.Contains(lp, "..") || strings.ContainsAny(lp, "\x00\r\n\t ;{}'\"`\\") {
		return errors.New("must be a safe absolute path")
	}
	cleaned := filepath.ToSlash(filepath.Clean(lp))
	if cleaned == "/" || cleaned == "." {
		return errors.New("must be a safe absolute path")
	}
	lower := strings.ToLower(cleaned)
	for _, prefix := range blockedAccessLogPrefixes {
		if lower == prefix || strings.HasPrefix(lower, prefix+"/") {
			return errors.New("must not point to a private or system directory")
		}
	}
	for _, seg := range strings.Split(lower, "/") {
		if blockedAccessLogSegments[seg] {
			return errors.New("must not point to a private or system directory")
		}
	}
	return nil
}

type CountItem struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type LogSample struct {
	Time     string `json:"time,omitempty"`
	ClientIP string `json:"client_ip,omitempty"`
	Method   string `json:"method,omitempty"`
	Path     string `json:"path,omitempty"`
	Status   int    `json:"status"`
	Bytes    int64  `json:"bytes"`
	Raw      string `json:"raw,omitempty"`
}

type AccessStats struct {
	TotalRequests int64       `json:"total_requests"`
	TotalBytes    int64       `json:"total_bytes"`
	Status2xx     int64       `json:"status_2xx"`
	Status3xx     int64       `json:"status_3xx"`
	Status4xx     int64       `json:"status_4xx"`
	Status5xx     int64       `json:"status_5xx"`
	TopPaths      []CountItem `json:"top_paths"`
	TopIPs        []CountItem `json:"top_ips"`
	RecentErrors  []LogSample `json:"recent_errors"`
	Truncated     bool        `json:"truncated,omitempty"`
}

var nginxCombinedRe = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+[^"]*)?"\s+(\d{3})\s+(\d+|-)`)

type caddyJSONLine struct {
	TS      any   `json:"ts"`
	Status  int   `json:"status"`
	Size    int64 `json:"size"`
	Request struct {
		RemoteIP string `json:"remote_ip"`
		ClientIP string `json:"client_ip"`
		Method   string `json:"method"`
		URI      string `json:"uri"`
	} `json:"request"`
}

// AnalyzeAccessLogFile reads at most the trailing maxTailBytes (default 2 MiB) of path
// and parses both Nginx combined format and Caddy JSON access log entries.
// It rejects symlinks, non-regular files, and paths inside private/system directories.
func AnalyzeAccessLogFile(path string, maxTailBytes int64, topN int) (AccessStats, error) {
	if maxTailBytes <= 0 {
		maxTailBytes = defaultMaxTailBytes
	}
	if err := ValidateAccessLogPath(path); err != nil {
		return AccessStats{}, errors.New("access_log_path " + err.Error())
	}
	cleaned := filepath.Clean(strings.TrimSpace(path))
	linfo, err := os.Lstat(cleaned)
	if err != nil {
		return AccessStats{}, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return AccessStats{}, errors.New("access_log_path must not be a symlink")
	}
	if !linfo.Mode().IsRegular() {
		return AccessStats{}, errors.New("access_log_path must be a regular file")
	}
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return AccessStats{}, err
	}
	if err := ValidateAccessLogPath(resolved); err != nil {
		return AccessStats{}, errors.New("access_log_path " + err.Error())
	}
	f, err := os.Open(resolved)
	if err != nil {
		return AccessStats{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return AccessStats{}, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(linfo, info) {
		return AccessStats{}, errors.New("access_log_path changed during open")
	}
	truncated := false
	if info.Size() > maxTailBytes {
		truncated = true
		if _, err := f.Seek(info.Size()-maxTailBytes, io.SeekStart); err != nil {
			return AccessStats{}, err
		}
	}
	var reader io.Reader = f
	if truncated {
		// Discard partial leading line after seek.
		br := bufio.NewReader(f)
		_, _ = br.ReadBytes('\n')
		reader = br
	}
	stats := AnalyzeAccessLogReader(reader, topN)
	stats.Truncated = truncated
	return stats, nil
}

// AnalyzeAccessLogReader parses mixed Nginx combined and Caddy JSON log lines safely.
func AnalyzeAccessLogReader(r io.Reader, topN int) AccessStats {
	if topN <= 0 || topN > 100 {
		topN = 10
	}
	stats := AccessStats{
		TopPaths:     []CountItem{},
		TopIPs:       []CountItem{},
		RecentErrors: []LogSample{},
	}
	pathCounts := make(map[string]int)
	ipCounts := make(map[string]int)

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		sample, ok := parseAccessLine(line)
		if !ok {
			continue
		}
		stats.TotalRequests++
		stats.TotalBytes += sample.Bytes
		switch {
		case sample.Status >= 200 && sample.Status < 300:
			stats.Status2xx++
		case sample.Status >= 300 && sample.Status < 400:
			stats.Status3xx++
		case sample.Status >= 400 && sample.Status < 500:
			stats.Status4xx++
		case sample.Status >= 500 && sample.Status < 600:
			stats.Status5xx++
		}
		if sample.Path != "" {
			basePath := sample.Path
			if idx := strings.IndexByte(basePath, '?'); idx >= 0 {
				basePath = basePath[:idx]
			}
			pathCounts[basePath]++
		}
		if sample.ClientIP != "" {
			ipCounts[sample.ClientIP]++
		}
		if sample.Status >= 400 {
			if len(line) > 300 {
				sample.Raw = line[:300]
			} else {
				sample.Raw = line
			}
			if len(stats.RecentErrors) >= maxRecentErrors {
				copy(stats.RecentErrors, stats.RecentErrors[1:])
				stats.RecentErrors[maxRecentErrors-1] = sample
			} else {
				stats.RecentErrors = append(stats.RecentErrors, sample)
			}
		}
	}

	stats.TopPaths = topCounts(pathCounts, topN)
	stats.TopIPs = topCounts(ipCounts, topN)
	// Newest errors first.
	for i, j := 0, len(stats.RecentErrors)-1; i < j; i, j = i+1, j-1 {
		stats.RecentErrors[i], stats.RecentErrors[j] = stats.RecentErrors[j], stats.RecentErrors[i]
	}
	return stats
}

func parseAccessLine(line string) (LogSample, bool) {
	if strings.HasPrefix(line, "{") {
		var c caddyJSONLine
		if err := json.Unmarshal([]byte(line), &c); err == nil && c.Status >= 100 && c.Status < 600 {
			ip := c.Request.ClientIP
			if ip == "" {
				ip = c.Request.RemoteIP
			}
			ts := ""
			switch v := c.TS.(type) {
			case string:
				ts = v
			case float64:
				ts = strconv.FormatFloat(v, 'f', 3, 64)
			}
			return LogSample{
				Time:     ts,
				ClientIP: ip,
				Method:   c.Request.Method,
				Path:     c.Request.URI,
				Status:   c.Status,
				Bytes:    c.Size,
			}, true
		}
		return LogSample{}, false
	}

	m := nginxCombinedRe.FindStringSubmatch(line)
	if len(m) != 7 {
		return LogSample{}, false
	}
	status, err := strconv.Atoi(m[5])
	if err != nil {
		return LogSample{}, false
	}
	var bytesSent int64
	if m[6] != "-" {
		bytesSent, _ = strconv.ParseInt(m[6], 10, 64)
	}
	return LogSample{
		Time:     m[2],
		ClientIP: m[1],
		Method:   m[3],
		Path:     m[4],
		Status:   status,
		Bytes:    bytesSent,
	}, true
}

func topCounts(m map[string]int, limit int) []CountItem {
	items := make([]CountItem, 0, len(m))
	for k, v := range m {
		items = append(items, CountItem{Key: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Key < items[j].Key
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}
