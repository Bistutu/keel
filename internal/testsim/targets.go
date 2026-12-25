package testsim

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// WebhookDelivery captures one notification delivery sent by Keel's alerts engine.
type WebhookDelivery struct {
	Method    string
	Path      string
	RawQuery  string
	Headers   http.Header
	Signature string // X-Keel-Signature header (if present)
	Body      []byte
	Time      time.Time
}

type webhookOverride struct {
	status int
	body   string
}

// WebhookServer records outbound webhook/Slack/Discord/Telegram/DingTalk/Feishu/WeCom/Bark/Ntfy requests.
type WebhookServer struct {
	srv *httptest.Server

	mu         sync.Mutex
	deliveries []WebhookDelivery
	overrides  map[string]webhookOverride
}

// NewWebhookServer starts a fake alert notification receiver and registers t.Cleanup.
func NewWebhookServer(t testing.TB) *WebhookServer {
	t.Helper()
	w := StartWebhookServer()
	t.Cleanup(w.Close)
	return w
}

// StartWebhookServer starts a standalone fake alert notification receiver.
func StartWebhookServer() *WebhookServer {
	ws := &WebhookServer{
		overrides: make(map[string]webhookOverride),
	}
	ws.srv = httptest.NewServer(ws)
	return ws
}

// URL returns the base URL of the webhook receiver.
func (w *WebhookServer) URL() string { return w.srv.URL }

// Close shuts down the webhook receiver.
func (w *WebhookServer) Close() {
	if w.srv != nil {
		w.srv.Close()
	}
}

// SetResponse configures a custom HTTP status and body for paths starting with pathPrefix.
func (w *WebhookServer) SetResponse(pathPrefix string, status int, body string) {
	w.mu.Lock()
	w.overrides[pathPrefix] = webhookOverride{status: status, body: body}
	w.mu.Unlock()
}

// ClearResponses resets all custom response overrides.
func (w *WebhookServer) ClearResponses() {
	w.mu.Lock()
	clear(w.overrides)
	w.mu.Unlock()
}

// Deliveries returns a snapshot of all recorded deliveries.
func (w *WebhookServer) Deliveries() []WebhookDelivery {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]WebhookDelivery, len(w.deliveries))
	for i, d := range w.deliveries {
		d.Body = append([]byte(nil), d.Body...)
		out[i] = d
	}
	return out
}

// Reset clears recorded deliveries.
func (w *WebhookServer) Reset() {
	w.mu.Lock()
	w.deliveries = nil
	w.mu.Unlock()
}

// VerifyKeelHMAC verifies X-Keel-Signature ("sha256=<hex>") against secret and delivery body.
func VerifyKeelHMAC(d WebhookDelivery, secret string) bool {
	if secret == "" || !strings.HasPrefix(d.Signature, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(d.Body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(d.Signature), []byte(want)) == 1
}

func (w *WebhookServer) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	delivery := WebhookDelivery{
		Method:    r.Method,
		Path:      r.URL.Path,
		RawQuery:  r.URL.RawQuery,
		Headers:   r.Header.Clone(),
		Signature: r.Header.Get("X-Keel-Signature"),
		Body:      body,
		Time:      time.Now().UTC(),
	}

	w.mu.Lock()
	w.deliveries = append(w.deliveries, delivery)
	var ov *webhookOverride
	for prefix, candidate := range w.overrides {
		if strings.HasPrefix(r.URL.Path, prefix) {
			c := candidate
			ov = &c
			break
		}
	}
	w.mu.Unlock()

	if ov != nil {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(ov.status)
		_, _ = io.WriteString(rw, ov.body)
		return
	}

	// Default channel-compatible success responses for all 9 Keel alert channel types.
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	if strings.HasPrefix(r.URL.Path, "/bark") {
		_, _ = io.WriteString(rw, `{"code":200,"message":"success"}`)
		return
	}
	_, _ = io.WriteString(rw, `{"ok":true,"errcode":0,"code":0,"message":"ok"}`)
}

// ProbeHTTPTarget is a toggleable HTTP uptime probe target (200/500/slow latency).
type ProbeHTTPTarget struct {
	srv *httptest.Server

	mu     sync.Mutex
	status int
	body   string
	delay  time.Duration
	hits   atomic.Int64
}

// NewProbeHTTPTarget starts a toggleable HTTP probe target and registers t.Cleanup.
func NewProbeHTTPTarget(t testing.TB) *ProbeHTTPTarget {
	t.Helper()
	p := StartProbeHTTPTarget()
	t.Cleanup(p.Close)
	return p
}

// StartProbeHTTPTarget starts a standalone toggleable HTTP probe target.
func StartProbeHTTPTarget() *ProbeHTTPTarget {
	p := &ProbeHTTPTarget{
		status: http.StatusOK,
		body:   "ok",
	}
	p.srv = httptest.NewServer(p)
	return p
}

// URL returns the probe target URL.
func (p *ProbeHTTPTarget) URL() string { return p.srv.URL }

// Close shuts down the HTTP probe target.
func (p *ProbeHTTPTarget) Close() {
	if p.srv != nil {
		p.srv.Close()
	}
}

// SetStatus sets the HTTP status code returned on subsequent probes.
func (p *ProbeHTTPTarget) SetStatus(code int) {
	p.mu.Lock()
	p.status = code
	p.mu.Unlock()
}

// SetBody sets the response body returned on subsequent probes.
func (p *ProbeHTTPTarget) SetBody(body string) {
	p.mu.Lock()
	p.body = body
	p.mu.Unlock()
}

// SetDelay sets an artificial response delay to test slow-latency and timeout handling.
func (p *ProbeHTTPTarget) SetDelay(d time.Duration) {
	p.mu.Lock()
	p.delay = d
	p.mu.Unlock()
}

// Hits returns the total number of HTTP probe requests received.
func (p *ProbeHTTPTarget) Hits() int64 { return p.hits.Load() }

func (p *ProbeHTTPTarget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.hits.Add(1)
	p.mu.Lock()
	st := p.status
	body := p.body
	delay := p.delay
	p.mu.Unlock()

	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(st)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

// ProbeTCPTarget is a loopback TCP listener target that can be stopped and restarted
// on the same address to simulate TCP service outages and recoveries.
type ProbeTCPTarget struct {
	mu       sync.Mutex
	addr     string
	ln       net.Listener
	wg       sync.WaitGroup
	accepts  atomic.Int64
	shutdown bool
}

// NewProbeTCPTarget starts a loopback TCP probe target and registers t.Cleanup.
func NewProbeTCPTarget(t testing.TB) *ProbeTCPTarget {
	t.Helper()
	p, err := StartProbeTCPTarget()
	if err != nil {
		t.Fatalf("testsim.StartProbeTCPTarget: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// StartProbeTCPTarget binds an ephemeral 127.0.0.1 TCP port for uptime probe testing.
func StartProbeTCPTarget() (*ProbeTCPTarget, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &ProbeTCPTarget{
		addr: ln.Addr().String(),
		ln:   ln,
	}
	p.startAcceptLoop(ln)
	return p, nil
}

func (p *ProbeTCPTarget) startAcceptLoop(ln net.Listener) {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			p.accepts.Add(1)
			_ = conn.Close()
		}
	}()
}

// Addr returns the host:port address of the TCP target.
func (p *ProbeTCPTarget) Addr() string { return p.addr }

// AcceptCount returns the number of TCP connections accepted.
func (p *ProbeTCPTarget) AcceptCount() int64 { return p.accepts.Load() }

// Stop closes the listener without marking the target permanently closed, simulating downtime.
func (p *ProbeTCPTarget) Stop() error {
	p.mu.Lock()
	ln := p.ln
	p.ln = nil
	p.mu.Unlock()
	if ln != nil {
		err := ln.Close()
		p.wg.Wait()
		return err
	}
	return nil
}

// Restart re-binds the TCP listener on the original address after Stop().
func (p *ProbeTCPTarget) Restart() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shutdown {
		return fmt.Errorf("probe TCP target is closed")
	}
	if p.ln != nil {
		return nil
	}
	ln, err := net.Listen("tcp", p.addr)
	if err != nil {
		return err
	}
	p.ln = ln
	p.startAcceptLoop(ln)
	return nil
}

// Close permanently stops the TCP probe target.
func (p *ProbeTCPTarget) Close() error {
	p.mu.Lock()
	p.shutdown = true
	ln := p.ln
	p.ln = nil
	p.mu.Unlock()
	if ln != nil {
		err := ln.Close()
		p.wg.Wait()
		return err
	}
	return nil
}

// Eventually polls cond with fast adaptive backoff (2ms -> 25ms) until it returns true
// or timeout elapses, eliminating brittle fixed time.Sleep waits in concurrent tests.
func Eventually(t testing.TB, timeout time.Duration, cond func() bool, msgAndArgs ...any) {
	t.Helper()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	interval := 2 * time.Millisecond
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(interval)
		if interval < 25*time.Millisecond {
			interval *= 2
			if interval > 25*time.Millisecond {
				interval = 25 * time.Millisecond
			}
		}
	}
	if len(msgAndArgs) > 0 {
		if format, ok := msgAndArgs[0].(string); ok {
			t.Fatalf("condition not met within %v: "+format, append([]any{timeout}, msgAndArgs[1:]...)...)
			return
		}
	}
	t.Fatalf("condition not met within %v", timeout)
}

// EventuallyErr polls fn until it returns nil or timeout elapses, reporting the last error on failure.
func EventuallyErr(t testing.TB, timeout time.Duration, fn func() error, msgAndArgs ...any) {
	t.Helper()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	interval := 2 * time.Millisecond
	var lastErr error
	for {
		lastErr = fn()
		if lastErr == nil {
			return
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(interval)
		if interval < 25*time.Millisecond {
			interval *= 2
			if interval > 25*time.Millisecond {
				interval = 25 * time.Millisecond
			}
		}
	}
	prefix := fmt.Sprintf("condition not met within %v (last error: %v)", timeout, lastErr)
	if len(msgAndArgs) > 0 {
		if format, ok := msgAndArgs[0].(string); ok {
			t.Fatalf(prefix+": "+format, msgAndArgs[1:]...)
			return
		}
	}
	t.Fatal(prefix)
}
