//go:build ignore

// Standalone local simulation daemon for live E2E and Playwright browser tests.
// Usage:
//
//	go run ./internal/testsim/simdaemon.go --docker-sock /tmp/keel-sim/docker.sock --ready-file /tmp/keel-sim/endpoints.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Bistutu/keel/internal/testsim"
)

func main() {
	dockerSock := flag.String("docker-sock", filepath.Join(os.TempDir(), "keel-sim-docker.sock"), "fake Docker Unix socket path")
	readyFile := flag.String("ready-file", "", "optional JSON file path written once all servers are listening")
	s3Bucket := flag.String("s3-bucket", "keel-backups", "default pre-created S3 bucket")
	http01Base := flag.String("http01-base", "", "optional live Keel base URL for ACME HTTP-01 callback verification")
	flag.Parse()

	ds, err := testsim.StartDockerServer(*dockerSock)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start docker sim: %v\n", err)
		os.Exit(1)
	}
	defer ds.Close()

	s3 := testsim.StartS3Server()
	s3.EnsureBucket(*s3Bucket)
	defer s3.Close()

	acme, err := testsim.StartACMEServer()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start acme sim: %v\n", err)
		os.Exit(1)
	}
	if *http01Base != "" {
		acme.SetHTTP01CallbackBase(*http01Base, nil)
	}
	defer acme.Close()

	wh := testsim.StartWebhookServer()
	defer wh.Close()

	httpProbe := testsim.StartProbeHTTPTarget()
	defer httpProbe.Close()

	tcpProbe, err := testsim.StartProbeTCPTarget()
	if err != nil {
		fmt.Fprintf(os.Stderr, "start tcp probe sim: %v\n", err)
		os.Exit(1)
	}
	defer tcpProbe.Close()

	endpoints := map[string]string{
		"docker_sock":     ds.SockPath(),
		"s3_url":          s3.URL(),
		"s3_bucket":       *s3Bucket,
		"acme_url":        acme.URL(),
		"acme_dir_url":    acme.DirectoryURL(),
		"cf_api_base":     acme.CloudflareAPIBase(),
		"alidns_api_base": acme.AliDNSAPIBase(),
		"dnspod_api_base": acme.DNSPodAPIBase(),
		"webhook_url":     wh.URL(),
		"probe_http_url":  httpProbe.URL(),
		"probe_tcp_addr":  tcpProbe.Addr(),
	}
	raw, _ := json.MarshalIndent(endpoints, "", "  ")
	if *readyFile != "" {
		if err := os.MkdirAll(filepath.Dir(*readyFile), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir ready-file dir: %v\n", err)
			os.Exit(1)
		}
		tmp := *readyFile + ".tmp"
		if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "write ready-file: %v\n", err)
			os.Exit(1)
		}
		if err := os.Rename(tmp, *readyFile); err != nil {
			fmt.Fprintf(os.Stderr, "rename ready-file: %v\n", err)
			os.Exit(1)
		}
	}
	fmt.Println(string(raw))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
}
