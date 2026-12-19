package topology

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/keel-panel/keel/internal/model"
)

// Build constructs the real routing graph: Domain -> Proxy -> Upstream/Stack/Service -> Listening Port.
func Build(
	sites []model.Site,
	stacks []model.Stack,
	services []model.ServiceSpec,
	ports []model.ListeningPort,
	proxyEngine string,
) model.TopologyGraph {
	portMap := make(map[int]model.ListeningPort, len(ports))
	for _, p := range ports {
		portMap[p.Port] = p
	}
	nodeSeen := make(map[string]bool)
	nodes := make([]model.TopologyNode, 0)
	edges := make([]model.TopologyEdge, 0)
	addNode := func(n model.TopologyNode) {
		if nodeSeen[n.ID] {
			return
		}
		nodeSeen[n.ID] = true
		nodes = append(nodes, n)
	}

	proxyID := "proxy:" + proxyEngine
	addNode(model.TopologyNode{
		ID:     proxyID,
		Kind:   "proxy",
		Label:  strings.ToUpper(proxyEngine),
		Sub:    "Config-as-Source",
		Status: "ok",
		Route:  "sites",
	})

	broken := 0
	for _, s := range sites {
		status := "ok"
		if !s.Enabled {
			status = "info"
		}
		for _, d := range s.Domains {
			domID := "domain:" + s.Name + ":" + d
			addNode(model.TopologyNode{
				ID:     domID,
				Kind:   "domain",
				Label:  d,
				Sub:    ternary(s.AutoHTTPS, "Auto HTTPS", "HTTP"),
				Status: status,
				Route:  "sites",
			})
			edges = append(edges, model.TopologyEdge{From: domID, To: proxyID, OK: s.Enabled})
		}
		if s.Upstream != "" {
			upID := "upstream:" + s.Name
			portNum := extractPort(s.Upstream)
			pInfo, listening := portMap[portNum]
			upStatus := "ok"
			sub := "unverified port"
			if portNum > 0 {
				if listening {
					sub = fmt.Sprintf(":%d · %s", portNum, pInfo.Process)
				} else {
					upStatus = "warn"
					sub = fmt.Sprintf(":%d 未检测到监听", portNum)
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
		if st.Status == "running" {
			stStatus = "ok"
		} else if st.Status == "error" || st.Status == "unhealthy" {
			stStatus = "danger"
		} else if st.Drifted {
			stStatus = "warn"
		}
		addNode(model.TopologyNode{
			ID:     "stack:" + st.Name,
			Kind:   "stack",
			Label:  st.Name,
			Sub:    "compose · " + st.Status + ternary(st.Drifted, " (drift)", ""),
			Status: stStatus,
			Route:  "stacks",
		})
	}

	for _, sv := range services {
		addNode(model.TopologyNode{
			ID:     "service:" + sv.Name,
			Kind:   "service",
			Label:  sv.Name,
			Sub:    "systemd",
			Status: "ok",
			Route:  "services",
		})
	}

	return model.TopologyGraph{
		Nodes: nodes,
		Edges: edges,
		Stats: map[string]int{
			"nodes":  len(nodes),
			"edges":  len(edges),
			"broken": broken,
		},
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

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
