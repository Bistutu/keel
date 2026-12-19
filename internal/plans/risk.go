package plans

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/store"
)

const redactedPlaceholder = "<redacted:stored-in-vault>"

func riskRank(r string) int {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "high", "critical":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 2
	}
}

func maxRisk(a, b string) string {
	if riskRank(b) > riskRank(a) {
		return b
	}
	if a == "" {
		return "medium"
	}
	return a
}

func appendUnique(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst)+len(items))
	for _, s := range dst {
		seen[s] = true
	}
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" || seen[it] {
			continue
		}
		seen[it] = true
		dst = append(dst, it)
	}
	return dst
}

// isPlanPathBlocked enforces store.FilePolicy plus firewall/deadman.json.
func isPlanPathBlocked(rel string) (string, error) {
	norm, err := store.CanonicalRel(rel)
	if err != nil {
		return "", fmt.Errorf("invalid target path %q: %w", rel, err)
	}
	if norm == "" {
		return "", store.ErrProtected
	}
	if norm == "firewall/deadman.json" {
		return "", fmt.Errorf("%w: firewall/deadman.json cannot be modified via plans", store.ErrProtected)
	}
	if !store.IsEditableRel(norm) {
		return "", fmt.Errorf("%w: path %q is protected or secret", store.ErrProtected, norm)
	}
	return norm, nil
}

func classifyFileRisk(norm string) (string, []string) {
	lower := strings.ToLower(norm)
	switch {
	case strings.HasPrefix(lower, "firewall/"):
		return "high", []string{"modifies firewall configuration (" + norm + ")"}
	case strings.HasPrefix(lower, "sites/"),
		strings.HasPrefix(lower, "reverse-proxy/"),
		strings.HasPrefix(lower, "stacks/"),
		strings.HasPrefix(lower, "services/"):
		return "medium", []string{"modifies managed config directly (" + norm + "); typed resource plan recommended"}
	case strings.HasPrefix(lower, "www/"), strings.HasPrefix(lower, "static/"), strings.HasPrefix(lower, "docs/"):
		return "low", []string{"edits static or documentation file (" + norm + ")"}
	default:
		return "medium", []string{"modifies file " + norm}
	}
}

func assessSiteRisk(s model.Site, action, baseRisk string) (string, []string) {
	risk := baseRisk
	var reasons []string
	if action == "delete" {
		return "high", []string{fmt.Sprintf("deletes site %q and regenerates reverse-proxy config", s.Name)}
	}
	if s.Upstream == "" && s.StaticRoot != "" && risk == "" {
		risk = "low"
	}
	if risk == "" {
		risk = "medium"
	}
	isLocalOnly := len(s.Domains) > 0
	for _, d := range s.Domains {
		ld := strings.ToLower(strings.TrimSpace(d))
		if ld != "localhost" && !strings.HasPrefix(ld, "127.") && !strings.HasSuffix(ld, ".local") {
			isLocalOnly = false
			break
		}
	}
	if s.Enabled && !isLocalOnly && (!s.AutoHTTPS && s.TLSMode != "custom") {
		risk = maxRisk(risk, "high")
		reasons = append(reasons, "disables HTTPS/TLS on non-local domain")
	}
	if s.Enabled && !isLocalOnly && s.TLSMode == "off" {
		risk = maxRisk(risk, "high")
		reasons = append(reasons, "explicitly sets tls_mode=off on non-local domain")
	}
	if len(reasons) == 0 {
		if risk == "low" {
			reasons = append(reasons, fmt.Sprintf("static site %s change", s.Name))
		} else {
			reasons = append(reasons, fmt.Sprintf("reverse-proxy site %s %s", s.Name, action))
		}
	}
	return risk, reasons
}

func assessStackRisk(s model.Stack, action, baseRisk string) (string, []string) {
	if action == "delete" {
		return "high", []string{fmt.Sprintf("deletes Compose stack %q", s.Name)}
	}
	risk := maxRisk(baseRisk, "medium")
	var reasons []string
	lower := strings.ToLower(s.ComposeYAML)
	if strings.Contains(lower, "privileged: true") || strings.Contains(lower, "privileged:true") {
		risk = "high"
		reasons = append(reasons, "Compose stack requests privileged: true container")
	}
	if strings.Contains(lower, "/var/run/docker.sock") {
		risk = "high"
		reasons = append(reasons, "Compose stack mounts host Docker socket (/var/run/docker.sock)")
	}
	if strings.Contains(lower, "network_mode: host") || strings.Contains(lower, "network_mode: \"host\"") || strings.Contains(lower, "network_mode: 'host'") {
		risk = "high"
		reasons = append(reasons, "Compose stack uses host networking (network_mode: host)")
	}
	if strings.Contains(lower, "pid: host") || strings.Contains(lower, "pid: \"host\"") {
		risk = "high"
		reasons = append(reasons, "Compose stack shares host PID namespace")
	}
	for _, capName := range []string{"sys_admin", "net_admin", "all"} {
		if strings.Contains(lower, "cap_add") && strings.Contains(lower, capName) {
			risk = "high"
			reasons = append(reasons, "Compose stack adds elevated Linux capability ("+strings.ToUpper(capName)+")")
			break
		}
	}
	for _, dbPort := range []string{"3306", "5432", "6379", "27017", "2375", "2376"} {
		if exposesPublicPort(lower, dbPort) {
			risk = "high"
			reasons = append(reasons, fmt.Sprintf("Compose stack may expose sensitive port %s publicly (bind 127.0.0.1:%s:...)", dbPort, dbPort))
		}
	}
	if len(reasons) == 0 {
		reasons = append(reasons, fmt.Sprintf("Compose stack %s %s", s.Name, action))
	}
	return risk, reasons
}

func exposesPublicPort(lowerYAML, port string) bool {
	for _, line := range strings.Split(lowerYAML, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "-") {
			continue
		}
		val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "-")), `"'`)
		if strings.Contains(val, "127.0.0.1:") || strings.Contains(val, "[::1]:") {
			continue
		}
		if strings.HasPrefix(val, "0.0.0.0:"+port+":") || strings.HasPrefix(val, port+":") || strings.HasPrefix(val, "[::]:"+port+":") {
			return true
		}
	}
	return false
}

func assessServiceRisk(s model.ServiceSpec, action, baseRisk string) (string, []string) {
	if action == "delete" {
		return "high", []string{fmt.Sprintf("deletes systemd service %q", s.Name)}
	}
	risk := maxRisk(baseRisk, "medium")
	var reasons []string
	if strings.EqualFold(strings.TrimSpace(s.User), "root") {
		risk = "high"
		reasons = append(reasons, "service runs as root user")
	}
	cmd := strings.ToLower(s.ExecStart)
	if strings.Contains(cmd, "sh -c") || strings.Contains(cmd, "bash -c") || strings.Contains(cmd, "/bin/sh ") {
		risk = "high"
		reasons = append(reasons, "service ExecStart invokes a shell interpreter")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, fmt.Sprintf("systemd service %s %s", s.Name, action))
	}
	return risk, reasons
}

func assessFirewallRisk(fw model.FirewallState, baseRisk string) (string, []string) {
	risk := maxRisk(baseRisk, "high")
	var reasons []string
	if !fw.Enabled {
		reasons = append(reasons, "disables host firewall completely")
	}
	if fw.Enabled && !fw.DockerGuard {
		reasons = append(reasons, "disables DOCKER-USER guard chain (published container ports may bypass firewall)")
	}
	protected := fw.ProtectedPorts
	if len(protected) == 0 {
		protected = []int{22}
	}
	allowsPort := func(port int) bool {
		ps := fmt.Sprintf("%d", port)
		for _, r := range fw.Rules {
			if !r.Enabled || r.Action != "allow" || r.Direction != "in" {
				continue
			}
			if r.Protocol != "tcp" && r.Protocol != "any" {
				continue
			}
			if r.Port == "" || r.Port == "any" || r.Port == ps {
				return true
			}
		}
		return false
	}
	deniesPort := func(port int) bool {
		ps := fmt.Sprintf("%d", port)
		for _, r := range fw.Rules {
			if !r.Enabled || r.Action != "deny" || r.Direction != "in" {
				continue
			}
			if r.Protocol != "tcp" && r.Protocol != "any" {
				continue
			}
			if r.Port == "" || r.Port == "any" || r.Port == ps {
				return true
			}
		}
		return false
	}
	for _, p := range protected {
		if fw.Enabled && deniesPort(p) {
			reasons = append(reasons, fmt.Sprintf("explicitly denies protected inbound port %d/tcp", p))
		} else if fw.Enabled && fw.DefaultInbound == "deny" && !allowsPort(p) {
			reasons = append(reasons, fmt.Sprintf("default_inbound=deny without allow rule for protected port %d/tcp", p))
		}
	}
	for _, r := range fw.Rules {
		if !r.Enabled || r.Action != "allow" || r.Direction != "in" {
			continue
		}
		src := strings.TrimSpace(strings.ToLower(r.Source))
		if src != "" && src != "any" && src != "0.0.0.0/0" && src != "::/0" {
			continue
		}
		switch r.Port {
		case "2375", "2376", "3306", "5432", "6379", "27017":
			reasons = append(reasons, fmt.Sprintf("exposes sensitive port %s publicly from %s", r.Port, defaultStr(src, "any")))
		}
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "modifies firewall rules (Deadman auto-rollback timer will arm on apply)")
	}
	return risk, reasons
}

func redactEnvMap(env map[string]string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	out := make(map[string]string, len(env))
	for k := range env {
		out[k] = redactedPlaceholder
	}
	return out
}

func redactDiffEnvLines(unified string) string {
	if unified == "" {
		return ""
	}
	lines := strings.Split(unified, "\n")
	for i, line := range lines {
		if len(line) < 2 {
			continue
		}
		prefix := line[:1]
		if prefix != "+" && prefix != "-" && prefix != " " {
			continue
		}
		if strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
			continue
		}
		body := line[1:]
		eq := strings.IndexByte(body, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(body[:eq])
		if isLikelyEnvKey(key) {
			lines[i] = prefix + body[:eq+1] + redactedPlaceholder
		}
	}
	return strings.Join(lines, "\n")
}

func isLikelyEnvKey(key string) bool {
	if key == "" || len(key) > 80 {
		return false
	}
	for _, r := range key {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return false
		}
	}
	upper := strings.ToUpper(key)
	for _, marker := range []string{"SECRET", "TOKEN", "PASS", "KEY", "CREDENTIAL", "AUTH", "PRIVATE", "DSN", "URI"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	return false
}

func sanitizeStackForStorage(s model.Stack) (model.Stack, bool) {
	hasSecrets := len(s.Env) > 0
	sCopy := s
	if hasSecrets {
		sCopy.Env = redactEnvMap(s.Env)
		sCopy.EnvMasked = true
	}
	return sCopy, hasSecrets
}

func sanitizePreviewText(path, text string) string {
	lower := strings.ToLower(filepath.ToSlash(path))
	if strings.HasSuffix(lower, ".env") {
		keys := make([]string, 0)
		for _, line := range strings.Split(text, "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if eq := strings.IndexByte(t, '='); eq > 0 {
				keys = append(keys, strings.TrimSpace(t[:eq])+"="+redactedPlaceholder)
			}
		}
		sort.Strings(keys)
		return strings.Join(keys, "\n")
	}
	return text
}

func marshalCompactJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return json.RawMessage(b)
}

func defaultStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}
