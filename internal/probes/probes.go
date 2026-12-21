package probes

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Bistutu/keel/internal/netguard"
)

const (
	TypeHTTP = "http"
	TypeTCP  = "tcp"

	StateUnknown = "unknown"
	StateUp      = "up"
	StateDown    = "down"

	DefaultTimeoutSeconds      = 5
	MaxTimeoutSeconds          = 60
	DefaultIntervalSeconds     = 60
	MinIntervalSeconds         = 10
	MaxIntervalSeconds         = 86400
	DefaultMaxHistory          = 100
	DefaultConcurrency         = 4
	defaultTickInterval        = 5 * time.Second
	defaultResultFlushInterval = 30 * time.Second
	maxBodyDiscardBytes        = 4096
	maxNameLen                 = 120
	maxErrorLen                = 240

	targetsRelPath = "probes/targets.json"
	resultsRelPath = "probes/results.json"
)

var (
	ErrNotFound    = errors.New("probe target not found")
	ErrInvalid     = errors.New("invalid probe target")
	ErrStoreNeeded = errors.New("probe store is required")

	safeIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
)

// Store persists probe targets and bounded results atomically via private files.
// *store.Store satisfies this interface directly.
type Store interface {
	ReadPrivate(rel string) (string, error)
	WritePrivate(rel, content string) error
}

// Target defines an active HTTP/HTTPS or TCP uptime probe target.
type Target struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Type            string    `json:"type"` // "http" | "tcp"
	URLOrAddr       string    `json:"url_or_addr"`
	Method          string    `json:"method,omitempty"`          // "GET" (default) | "HEAD"
	ExpectedStatus  int       `json:"expected_status,omitempty"` // 0 => 200..399
	TimeoutSeconds  int       `json:"timeout_seconds"`
	IntervalSeconds int       `json:"interval_seconds"`
	AllowPrivate    bool      `json:"allow_private"`
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Result records a single HTTP/TCP probe execution.
type Result struct {
	TargetID    string    `json:"target_id"`
	OK          bool      `json:"ok"`
	StatusCode  int       `json:"status_code,omitempty"`
	LatencyMS   int64     `json:"latency_ms"`
	TLSDaysLeft *int      `json:"tls_days_left,omitempty"`
	Error       string    `json:"error,omitempty"`
	CheckedAt   time.Time `json:"checked_at"`
}

// TargetStatus summarizes a target's current health and rolling uptime window.
type TargetStatus struct {
	Target              Target  `json:"target"`
	Latest              *Result `json:"latest,omitempty"`
	UptimePct           float64 `json:"uptime_pct"`
	ConsecutiveFailures int     `json:"consecutive_failures"`
	State               string  `json:"state"` // "unknown" | "up" | "down"
	Samples             int     `json:"samples"`
}

// TransitionFunc is invoked (without holding Engine locks) when a target's
// State changes between "unknown", "up", and "down".
type TransitionFunc func(status TargetStatus, prevState string)

// HTTPClientFactory builds an HTTP client for a given timeout and SSRF policy.
type HTTPClientFactory func(timeout time.Duration, allowPrivate bool) *http.Client

// Options configures a probe Engine.
type Options struct {
	Store             Store
	MaxHistory        int
	Concurrency       int
	TickInterval      time.Duration
	FlushInterval     time.Duration
	OnTransition      TransitionFunc
	HTTPClientFactory HTTPClientFactory
}

// Engine manages probe target CRUD, bounded execution, rolling uptime state,
// persistence, and lifecycle goroutines.
type Engine struct {
	store             Store
	maxHistory        int
	concurrency       int
	tickInterval      time.Duration
	flushInterval     time.Duration
	onTransition      TransitionFunc
	httpClientFactory HTTPClientFactory

	mu           sync.Mutex
	targets      []Target
	history      map[string][]Result // targetID -> oldest-to-newest bounded ring
	resultsDirty bool
	inFlight     map[string]bool

	lifeMu  sync.Mutex
	started bool
	closed  bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// New constructs a probe Engine and loads persisted targets/results if present.
func New(opts Options) (*Engine, error) {
	if opts.Store == nil {
		return nil, ErrStoreNeeded
	}
	maxHist := opts.MaxHistory
	if maxHist <= 0 {
		maxHist = DefaultMaxHistory
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = DefaultConcurrency
	}
	tick := opts.TickInterval
	if tick <= 0 {
		tick = defaultTickInterval
	}
	flush := opts.FlushInterval
	if flush <= 0 {
		flush = defaultResultFlushInterval
	}
	factory := opts.HTTPClientFactory
	if factory == nil {
		factory = netguard.NewSafeClient
	}
	e := &Engine{
		store:             opts.Store,
		maxHistory:        maxHist,
		concurrency:       conc,
		tickInterval:      tick,
		flushInterval:     flush,
		onTransition:      opts.OnTransition,
		httpClientFactory: factory,
		history:           make(map[string][]Result),
		inFlight:          make(map[string]bool),
	}
	e.loadLocked()
	return e, nil
}

func (e *Engine) loadLocked() {
	if raw, err := e.store.ReadPrivate(targetsRelPath); err == nil {
		var list []Target
		if json.Unmarshal([]byte(raw), &list) == nil {
			e.targets = list
		}
	}
	if raw, err := e.store.ReadPrivate(resultsRelPath); err == nil {
		var hist map[string][]Result
		if json.Unmarshal([]byte(raw), &hist) == nil && hist != nil {
			for id, entries := range hist {
				if len(entries) > e.maxHistory {
					entries = entries[len(entries)-e.maxHistory:]
				}
				e.history[id] = entries
			}
		}
	}
}

func (e *Engine) saveTargetsLocked() error {
	raw, err := json.MarshalIndent(e.targets, "", "  ")
	if err != nil {
		return err
	}
	return e.store.WritePrivate(targetsRelPath, string(raw)+"\n")
}

func (e *Engine) saveResultsLocked() error {
	raw, err := json.Marshal(e.history)
	if err != nil {
		return err
	}
	if err := e.store.WritePrivate(resultsRelPath, string(raw)+"\n"); err != nil {
		return err
	}
	e.resultsDirty = false
	return nil
}

// Flush synchronously persists dirty in-memory probe results to probes/results.json.
func (e *Engine) Flush() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.resultsDirty {
		return nil
	}
	return e.saveResultsLocked()
}

// ListTargets returns a sorted copy of all configured probe targets.
func (e *Engine) ListTargets() []Target {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Target, len(e.targets))
	copy(out, e.targets)
	sortTargets(out)
	return out
}

// GetTarget returns a single configured target by ID.
func (e *Engine) GetTarget(id string) (Target, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range e.targets {
		if t.ID == id {
			return t, nil
		}
	}
	return Target{}, ErrNotFound
}

// SaveTarget validates and creates or updates a probe target in probes/targets.json.
func (e *Engine) SaveTarget(t Target) (Target, error) {
	norm, err := normalizeAndValidateTarget(t)
	if err != nil {
		return Target{}, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now().UTC()
	idx := -1
	for i := range e.targets {
		if e.targets[i].ID == norm.ID {
			idx = i
			break
		}
	}
	if idx >= 0 {
		norm.CreatedAt = e.targets[idx].CreatedAt
		if norm.CreatedAt.IsZero() {
			norm.CreatedAt = now
		}
		norm.UpdatedAt = now
		e.targets[idx] = norm
	} else {
		norm.CreatedAt = now
		norm.UpdatedAt = now
		e.targets = append(e.targets, norm)
	}
	if err := e.saveTargetsLocked(); err != nil {
		return Target{}, err
	}
	return norm, nil
}

// DeleteTarget removes a probe target and its stored result history.
func (e *Engine) DeleteTarget(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	idx := -1
	for i := range e.targets {
		if e.targets[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrNotFound
	}
	e.targets = append(e.targets[:idx], e.targets[idx+1:]...)
	delete(e.history, id)
	if err := e.saveTargetsLocked(); err != nil {
		return err
	}
	return e.saveResultsLocked()
}

// ListStatuses returns sorted TargetStatus snapshots for all targets.
func (e *Engine) ListStatuses() []TargetStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]TargetStatus, 0, len(e.targets))
	for _, t := range e.targets {
		out = append(out, computeStatus(t, e.history[t.ID]))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target.Name != out[j].Target.Name {
			return out[i].Target.Name < out[j].Target.Name
		}
		return out[i].Target.ID < out[j].Target.ID
	})
	return out
}

// GetStatus returns the current status snapshot for one target.
func (e *Engine) GetStatus(id string) (TargetStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range e.targets {
		if t.ID == id {
			return computeStatus(t, e.history[id]), nil
		}
	}
	return TargetStatus{}, ErrNotFound
}

// GetHistory returns up to limit recent results for id, newest first.
func (e *Engine) GetHistory(id string, limit int) ([]Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	found := false
	for _, t := range e.targets {
		if t.ID == id {
			found = true
			break
		}
	}
	if !found {
		return nil, ErrNotFound
	}
	hist := e.history[id]
	if len(hist) == 0 {
		return []Result{}, nil
	}
	if limit <= 0 || limit > len(hist) {
		limit = len(hist)
	}
	out := make([]Result, 0, limit)
	for i := len(hist) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, cloneResult(hist[i]))
	}
	return out, nil
}

// ProbeTarget immediately runs a single probe for id, updates bounded history
// (marked dirty for coalesced Flush/Close persistence), and emits OnTransition if state changed.
func (e *Engine) ProbeTarget(ctx context.Context, id string) (TargetStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	var target Target
	found := false
	for _, t := range e.targets {
		if t.ID == id {
			target = t
			found = true
			break
		}
	}
	if !found {
		e.mu.Unlock()
		return TargetStatus{}, ErrNotFound
	}
	if e.inFlight[id] {
		status := computeStatus(target, e.history[id])
		e.mu.Unlock()
		return status, nil
	}
	e.inFlight[id] = true
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		delete(e.inFlight, id)
		e.mu.Unlock()
	}()

	res := e.executeProbe(ctx, target)
	status, prevState, ok := e.recordResult(target.ID, res)
	if !ok {
		return TargetStatus{}, ErrNotFound
	}
	if e.onTransition != nil && status.State != prevState {
		e.onTransition(status, prevState)
	}
	return status, nil
}

// ProbeDue executes all enabled targets whose interval has elapsed using bounded concurrency.
// Disabled, not-yet-due, and already in-flight targets are skipped.
func (e *Engine) ProbeDue(ctx context.Context) []TargetStatus {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil
	}
	now := time.Now().UTC()

	e.mu.Lock()
	var due []Target
	for _, t := range e.targets {
		if !t.Enabled || e.inFlight[t.ID] {
			continue
		}
		hist := e.history[t.ID]
		if len(hist) > 0 {
			last := hist[len(hist)-1]
			elapsed := now.Sub(last.CheckedAt)
			if elapsed >= 0 && elapsed < time.Duration(t.IntervalSeconds)*time.Second {
				continue
			}
		}
		e.inFlight[t.ID] = true
		due = append(due, t)
	}
	e.mu.Unlock()

	if len(due) == 0 {
		return nil
	}

	sem := make(chan struct{}, e.concurrency)
	var wg sync.WaitGroup
	var resMu sync.Mutex
	out := make([]TargetStatus, 0, len(due))

	for _, target := range due {
		target := target
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				e.mu.Lock()
				delete(e.inFlight, target.ID)
				e.mu.Unlock()
			}()

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			if ctx.Err() != nil {
				return
			}
			res := e.executeProbe(ctx, target)
			// Skip recording synthetic cancellation results during shutdown.
			if ctx.Err() != nil && !res.OK {
				return
			}
			status, prevState, ok := e.recordResult(target.ID, res)
			if !ok {
				return
			}
			resMu.Lock()
			out = append(out, status)
			resMu.Unlock()
			if e.onTransition != nil && status.State != prevState {
				e.onTransition(status, prevState)
			}
		}()
	}
	wg.Wait()
	return out
}

// Start launches the background probe loop until ctx is canceled or Close is called.
// Repeated calls to Start or calls after Close are safe no-ops.
func (e *Engine) Start(ctx context.Context) {
	if e == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.lifeMu.Lock()
	if e.started || e.closed {
		e.lifeMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	e.started = true
	e.wg.Add(1)
	e.lifeMu.Unlock()

	go func() {
		defer e.wg.Done()
		defer func() { _ = e.Flush() }()
		_ = e.ProbeDue(runCtx)
		ticker := time.NewTicker(e.tickInterval)
		defer ticker.Stop()
		flushTicker := time.NewTicker(e.flushInterval)
		defer flushTicker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_ = e.ProbeDue(runCtx)
			case <-flushTicker.C:
				_ = e.Flush()
			}
		}
	}()
}

// Close cancels the background loop, waits for all probe goroutines to finish,
// and synchronously flushes any dirty in-memory probe results to disk.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.lifeMu.Lock()
	e.closed = true
	cancel := e.cancel
	e.lifeMu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.wg.Wait()
	_ = e.Flush()
}

func (e *Engine) recordResult(targetID string, res Result) (TargetStatus, string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	var target Target
	found := false
	for _, t := range e.targets {
		if t.ID == targetID {
			target = t
			found = true
			break
		}
	}
	if !found {
		return TargetStatus{}, "", false
	}

	prev := computeStatus(target, e.history[targetID])
	hist := append(e.history[targetID], res)
	if len(hist) > e.maxHistory {
		hist = append([]Result(nil), hist[len(hist)-e.maxHistory:]...)
	}
	e.history[targetID] = hist
	e.resultsDirty = true
	next := computeStatus(target, hist)
	return next, prev.State, true
}

func (e *Engine) executeProbe(ctx context.Context, target Target) Result {
	switch target.Type {
	case TypeHTTP:
		return e.probeHTTP(ctx, target)
	case TypeTCP:
		return probeTCP(ctx, target)
	default:
		return Result{
			TargetID:  target.ID,
			OK:        false,
			Error:     fmt.Sprintf("unsupported probe type %q", target.Type),
			CheckedAt: time.Now().UTC(),
		}
	}
}

func (e *Engine) probeHTTP(ctx context.Context, target Target) Result {
	timeout := time.Duration(target.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = DefaultTimeoutSeconds * time.Second
	}
	method := target.Method
	if method == "" {
		method = http.MethodGet
	}
	checkedAt := time.Now().UTC()
	res := Result{
		TargetID:  target.ID,
		CheckedAt: checkedAt,
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, method, target.URLOrAddr, nil)
	if err != nil {
		res.Error = sanitizeError(err)
		return res
	}
	req.Header.Set("User-Agent", "keel-probe/1.0")

	client := e.httpClientFactory(timeout, target.AllowPrivate)
	start := time.Now()
	resp, err := client.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = sanitizeError(err)
		return res
	}
	if resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyDiscardBytes))
		_ = resp.Body.Close()
	}

	res.StatusCode = resp.StatusCode
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		days := int(math.Floor(resp.TLS.PeerCertificates[0].NotAfter.Sub(checkedAt).Hours() / 24.0))
		res.TLSDaysLeft = &days
	}

	if target.ExpectedStatus > 0 {
		res.OK = resp.StatusCode == target.ExpectedStatus
	} else {
		res.OK = resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	if !res.OK {
		res.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
	}
	return res
}

func probeTCP(ctx context.Context, target Target) Result {
	timeout := time.Duration(target.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = DefaultTimeoutSeconds * time.Second
	}
	checkedAt := time.Now().UTC()
	res := Result{
		TargetID:  target.ID,
		CheckedAt: checkedAt,
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dial := netguard.SafeDialContext(timeout, target.AllowPrivate)
	start := time.Now()
	conn, err := dial(probeCtx, "tcp", target.URLOrAddr)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = sanitizeError(err)
		return res
	}
	_ = conn.Close()
	res.OK = true
	return res
}

func computeStatus(target Target, history []Result) TargetStatus {
	st := TargetStatus{
		Target:  target,
		State:   StateUnknown,
		Samples: len(history),
	}
	if len(history) == 0 {
		return st
	}
	latest := cloneResult(history[len(history)-1])
	st.Latest = &latest

	upCount := 0
	for _, r := range history {
		if r.OK {
			upCount++
		}
	}
	st.UptimePct = math.Round((float64(upCount)/float64(len(history)))*10000) / 100

	for i := len(history) - 1; i >= 0; i-- {
		if history[i].OK {
			break
		}
		st.ConsecutiveFailures++
	}
	if latest.OK {
		st.State = StateUp
	} else {
		st.State = StateDown
	}
	return st
}

func cloneResult(r Result) Result {
	if r.TLSDaysLeft != nil {
		v := *r.TLSDaysLeft
		r.TLSDaysLeft = &v
	}
	return r
}

func normalizeAndValidateTarget(t Target) (Target, error) {
	t.ID = strings.TrimSpace(t.ID)
	t.Name = strings.TrimSpace(t.Name)
	t.Type = strings.ToLower(strings.TrimSpace(t.Type))
	t.URLOrAddr = strings.TrimSpace(t.URLOrAddr)
	t.Method = strings.ToUpper(strings.TrimSpace(t.Method))

	if t.ID == "" {
		t.ID = newProbeID()
	} else if !safeIDRe.MatchString(t.ID) {
		return Target{}, fmt.Errorf("%w: invalid target id %q", ErrInvalid, t.ID)
	}
	if t.Name == "" {
		return Target{}, fmt.Errorf("%w: name is required", ErrInvalid)
	}
	if len(t.Name) > maxNameLen {
		return Target{}, fmt.Errorf("%w: name exceeds %d characters", ErrInvalid, maxNameLen)
	}
	if t.URLOrAddr == "" {
		return Target{}, fmt.Errorf("%w: url_or_addr is required", ErrInvalid)
	}

	switch t.Type {
	case TypeHTTP:
		u, err := url.Parse(t.URLOrAddr)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return Target{}, fmt.Errorf("%w: http probe requires a valid http:// or https:// URL", ErrInvalid)
		}
		if u.User != nil {
			return Target{}, fmt.Errorf("%w: URL userinfo credentials are not permitted", ErrInvalid)
		}
		if t.Method == "" {
			t.Method = http.MethodGet
		}
		if t.Method != http.MethodGet && t.Method != http.MethodHead {
			return Target{}, fmt.Errorf("%w: unsupported HTTP method %q (expected GET or HEAD)", ErrInvalid, t.Method)
		}
		if t.ExpectedStatus != 0 && (t.ExpectedStatus < 100 || t.ExpectedStatus > 599) {
			return Target{}, fmt.Errorf("%w: expected_status must be 0 or 100..599", ErrInvalid)
		}
	case TypeTCP:
		host, portStr, err := net.SplitHostPort(t.URLOrAddr)
		if err != nil || strings.TrimSpace(host) == "" {
			return Target{}, fmt.Errorf("%w: tcp probe requires host:port", ErrInvalid)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return Target{}, fmt.Errorf("%w: tcp probe port must be 1..65535", ErrInvalid)
		}
		t.Method = ""
		t.ExpectedStatus = 0
	default:
		return Target{}, fmt.Errorf("%w: type must be %q or %q", ErrInvalid, TypeHTTP, TypeTCP)
	}

	if t.TimeoutSeconds == 0 {
		t.TimeoutSeconds = DefaultTimeoutSeconds
	}
	if t.TimeoutSeconds < 1 || t.TimeoutSeconds > MaxTimeoutSeconds {
		return Target{}, fmt.Errorf("%w: timeout_seconds must be 1..%d", ErrInvalid, MaxTimeoutSeconds)
	}
	if t.IntervalSeconds == 0 {
		t.IntervalSeconds = DefaultIntervalSeconds
	}
	if t.IntervalSeconds < MinIntervalSeconds || t.IntervalSeconds > MaxIntervalSeconds {
		return Target{}, fmt.Errorf("%w: interval_seconds must be %d..%d", ErrInvalid, MinIntervalSeconds, MaxIntervalSeconds)
	}
	return t, nil
}

func sortTargets(list []Target) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Name != list[j].Name {
			return list[i].Name < list[j].Name
		}
		return list[i].ID < list[j].ID
	})
}

func sanitizeError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\r", " "), "\n", " ")
	if len(msg) > maxErrorLen {
		return msg[:maxErrorLen] + "..."
	}
	return msg
}

func newProbeID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "prb_" + hex.EncodeToString(b[:])
}
