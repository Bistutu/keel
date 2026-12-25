package topology

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Bistutu/keel/internal/model"
)

// Options provides optional v1.0.1 enrichment (TLS certificates and live Docker containers)
// while keeping Build() backwards-compatible for existing callers.
type Options struct {
	Certs      []model.CertInfo
	Containers []model.DockerContainer
}

// Build constructs the real routing graph: Domain -> Proxy -> Upstream/Stack/Service -> Listening Port.
func Build(
	sites []model.Site,
	stacks []model.Stack,
	services []model.ServiceSpec,
	ports []model.ListeningPort,
	proxyEngine string,
) model.TopologyGraph {
	return BuildWithOptions(sites, stacks, services, ports, proxyEngine, Options{})
}

// BuildWithOptions enriches the routing graph with TLS certificate expiry status
// and live Docker container states/published ports.
func BuildWithOptions(
	sites []model.Site,
	stacks []model.Stack,
	services []model.ServiceSpec,
	ports []model.ListeningPort,
	proxyEngine string,
	opts Options,
) model.TopologyGraph {
	portMap := make(map[int]model.ListeningPort, len(ports))
	for _, p := range ports {
		portMap[p.Port] = p
	}
	certMap := indexCertsByHost(opts.Certs)
	containersByProject := indexContainersByProject(opts.Containers)
	containersByPort := indexContainersByPort(opts.Containers)

	nodeSeen := make(map[string]bool, len(sites)*2+len(stacks)+len(services)+1)
	nodes := make([]model.TopologyNode, 0, len(sites)*2+len(stacks)+len(services)+1)
	edges := make([]model.TopologyEdge, 0, len(sites)*3)
	addNode := func(n model.TopologyNode) {
		if nodeSeen[n.ID] {
			return
		}
		nodeSeen[n.ID] = true
		nodes = append(nodes, n)
	}

	proxyID := "proxy:" + defaultStr(proxyEngine, "caddy")
	addNode(model.TopologyNode{
		ID:     proxyID,
		Kind:   "proxy",
		Label:  strings.ToUpper(defaultStr(proxyEngine, "caddy")),
		Sub:    "Config-as-Source",
		Status: "ok",
		Route:  "sites",
	})

	broken := 0
	certWarnings := 0
	stackDown := 0

	for _, s := range sites {
		status := "ok"
		if !s.Enabled {
			status = "info"
		}
		for _, d := range s.Domains {
			domID := "domain:" + s.Name + ":" + d
			sub := tlsLabel(s)
			domStatus := status
			if cert, ok := lookupCert(certMap, d); ok {
				switch cert.Status {
				case "expired", "error":
					domStatus = "danger"
					sub = fmt.Sprintf("TLS %s (%dd)", cert.Status, cert.DaysRemaining)
					if s.Enabled {
						certWarnings++
					}
				case "expiring":
					if domStatus == "ok" {
						domStatus = "warn"
					}
					sub = fmt.Sprintf("TLS expires in %dd", cert.DaysRemaining)
					if s.Enabled {
						certWarnings++
					}
				default:
					if cert.DaysRemaining > 0 {
						sub = fmt.Sprintf("TLS ok (%dd)", cert.DaysRemaining)
						if cert.DaysRemaining < 30 {
							if domStatus == "ok" {
								domStatus = "warn"
							}
							if s.Enabled {
								certWarnings++
							}
						}
					}
				}
			}
			addNode(model.TopologyNode{
				ID:     domID,
				Kind:   "domain",
				Label:  d,
				Sub:    sub,
				Status: domStatus,
				Route:  "sites",
			})
			edges = append(edges, model.TopologyEdge{From: domID, To: proxyID, OK: s.Enabled && domStatus != "danger"})
		}

		if s.Upstream != "" {
			upID := "upstream:" + s.Name
			portNum := extractPort(s.Upstream)
			pInfo, listening := portMap[portNum]
			upStatus := "ok"
			sub := "unverified port"
			if s.LastProbe != nil && !s.LastProbe.OK && s.Enabled {
				upStatus = "danger"
				sub = fmt.Sprintf("probe failed: %s", defaultStr(s.LastProbe.Error, fmt.Sprintf("HTTP %d", s.LastProbe.Status)))
				broken++
			} else if portNum > 0 {
				if listening {
					sub = fmt.Sprintf(":%d · %s", portNum, defaultStr(pInfo.Process, "listening"))
				} else {
					upStatus = "warn"
					sub = fmt.Sprintf(":%d not listening", portNum)
					if s.Enabled {
						broken++
					}
				}
			}
			addNode(model.TopologyNode{
				ID:     upID,
				Kind:   "upstream",
				Label:  s.Name + " → " + s.Upstream,
				Sub:    sub,
				Status: upStatus,
				Route:  "sites",
			})
			edges = append(edges, model.TopologyEdge{From: proxyID, To: upID, Label: s.Name, OK: upStatus == "ok"})

			// O(1) lookup linking upstream port to matching Docker container/stack when observable.
			if portNum > 0 {
				if c, ok := containersByPort[portNum]; ok {
					targetID := "container:" + c.ID
					if c.Project != "" {
						targetID = "stack:" + strings.TrimPrefix(c.Project, "keel-")
					}
					edges = append(edges, model.TopologyEdge{
						From:  upID,
						To:    targetID,
						Label: ":" + strconv.Itoa(portNum),
						OK:    strings.EqualFold(c.State, "running"),
					})
					if s.Enabled && !strings.EqualFold(c.State, "running") {
						stackDown++
					}
				}
			}
		} else if s.StaticRoot != "" {
			stID := "static:" + s.Name
			addNode(model.TopologyNode{
				ID:     stID,
				Kind:   "upstream",
				Label:  s.StaticRoot,
				Sub:    "static files",
				Status: "ok",
				Route:  "sites",
			})
			edges = append(edges, model.TopologyEdge{From: proxyID, To: stID, Label: "file_server", OK: true})
		}
	}

	for _, st := range stacks {
		stStatus := "info"
		ctrs := containersByProject[st.Name]
		running := 0
		for _, c := range ctrs {
			if strings.EqualFold(c.State, "running") {
				running++
			}
		}
		if len(ctrs) > 0 {
			if running == len(ctrs) {
				stStatus = "ok"
			} else if running == 0 {
				stStatus = "danger"
				if st.Enabled {
					stackDown++
				}
			} else {
				stStatus = "warn"
			}
		} else if st.Status == "running" {
			stStatus = "ok"
		} else if st.Status == "error" || st.Status == "unhealthy" {
			stStatus = "danger"
			if st.Enabled {
				stackDown++
			}
		} else if st.Drifted {
			stStatus = "warn"
		}
		sub := "compose · " + st.Status
		if len(ctrs) > 0 {
			sub = fmt.Sprintf("compose · %d/%d running", running, len(ctrs))
		}
		if st.Drifted {
			sub += " (drift)"
		}
		addNode(model.TopologyNode{
			ID:     "stack:" + st.Name,
			Kind:   "stack",
			Label:  st.Name,
			Sub:    sub,
			Status: stStatus,
			Route:  "containers",
		})
	}

	for _, sv := range services {
		svStatus := "ok"
		sub := "systemd"
		switch strings.ToLower(sv.Status) {
		case "failed", "error":
			svStatus = "danger"
			sub = "systemd · " + sv.Status
		case "inactive", "stopped":
			if sv.Enabled {
				svStatus = "warn"
			} else {
				svStatus = "info"
			}
			sub = "systemd · " + sv.Status
		case "active", "running":
			svStatus = "ok"
			if sv.PID > 0 {
				sub = fmt.Sprintf("systemd · PID %d", sv.PID)
			}
		}
		addNode(model.TopologyNode{
			ID:     "service:" + sv.Name,
			Kind:   "service",
			Label:  sv.Name,
			Sub:    sub,
			Status: svStatus,
			Route:  "services",
		})
	}

	return model.TopologyGraph{
		Nodes: nodes,
		Edges: edges,
		Stats: map[string]int{
			"nodes":         len(nodes),
			"edges":         len(edges),
			"broken":        broken,
			"cert_warnings": certWarnings,
			"stack_down":    stackDown,
		},
	}
}

func indexCertsByHost(certs []model.CertInfo) map[string]model.CertInfo {
	out := make(map[string]model.CertInfo, len(certs)*2)
	for _, c := range certs {
		if h := strings.ToLower(strings.TrimSpace(c.Host)); h != "" {
			out[h] = c
		}
		for _, san := range c.SANs {
			if s := strings.ToLower(strings.TrimSpace(san)); s != "" {
				out[s] = c
			}
		}
	}
	return out
}

func lookupCert(m map[string]model.CertInfo, domain string) (model.CertInfo, bool) {
	d := strings.ToLower(strings.TrimSpace(domain))
	if c, ok := m[d]; ok {
		return c, true
	}
	if dot := strings.IndexByte(d, '.'); dot > 0 {
		if c, ok := m["*"+d[dot:]]; ok {
			return c, true
		}
	}
	return model.CertInfo{}, false
}

func indexContainersByProject(ctrs []model.DockerContainer) map[string][]model.DockerContainer {
	out := make(map[string][]model.DockerContainer)
	for _, c := range ctrs {
		key := strings.TrimPrefix(strings.TrimSpace(c.Project), "keel-")
		if key != "" {
			out[key] = append(out[key], c)
		}
	}
	return out
}

func indexContainersByPort(ctrs []model.DockerContainer) map[int]model.DockerContainer {
	if len(ctrs) == 0 {
		return nil
	}
	out := make(map[int]model.DockerContainer, len(ctrs))
	for _, c := range ctrs {
		for _, p := range c.Ports {
			arrow := strings.Index(p, "->")
			if arrow <= 0 {
				continue
			}
			left := p[:arrow]
			colon := strings.LastIndexByte(left, ':')
			if colon < 0 || colon+1 >= len(left) {
				continue
			}
			portSpec := left[colon+1:]
			if dash := strings.IndexByte(portSpec, '-'); dash > 0 {
				startPort, err1 := strconv.Atoi(portSpec[:dash])
				endPort, err2 := strconv.Atoi(portSpec[dash+1:])
				if err1 == nil && err2 == nil && startPort > 0 && endPort >= startPort && endPort-startPort <= 64 {
					for port := startPort; port <= endPort; port++ {
						if _, exists := out[port]; !exists {
							out[port] = c
						}
					}
				}
				continue
			}
			if port, err := strconv.Atoi(portSpec); err == nil && port > 0 {
				if _, exists := out[port]; !exists {
					out[port] = c
				}
			}
		}
	}
	return out
}

func tlsLabel(s model.Site) string {
	switch strings.ToLower(s.TLSMode) {
	case "custom":
		return "Custom TLS"
	case "off":
		return "HTTP"
	case "auto":
		return "Auto HTTPS"
	default:
		if s.AutoHTTPS {
			return "Auto HTTPS"
		}
		return "HTTP"
	}
}

func extractPort(rawURL string) int {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0
	}
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	if u.Scheme == "https" {
		return 443
	}
	if u.Scheme == "http" {
		return 80
	}
	return 0
}

func defaultStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}
