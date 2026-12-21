package probes

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bistutu/keel/internal/netguard"
	"github.com/Bistutu/keel/internal/store"
)

func newTestEngine(t *testing.T, opts Options) (*Engine, *store.Store) {
	t.Helper()
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	opts.Store = st
	eng, err := New(opts)
	if err != nil {
		t.Fatalf("probes.New: %v", err)
	}
	t.Cleanup(eng.Close)
	return eng, st
}

// tlsClientFactory returns an HTTP client that keeps netguard's IP-pinned dialer
// and redirect blocking while trusting an httptest.NewTLSServer's test cert.
func tlsClientFactory(tlsCfg *tls.Config) HTTPClientFactory {
	return func(timeout time.Duration, allowPrivate bool) *http.Client {
		tr := &http.Transport{
			Proxy:                 nil,
			DialContext:           netguard.SafeDialContext(timeout, allowPrivate),
			TLSClientConfig:       tlsCfg.Clone(),
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
		}
		return &http.Client{
			Timeout:   timeout,
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
}

func TestValidationAndErrors(t *testing.T) {
	if _, err := New(Options{}); !errors.Is(err, ErrStoreNeeded) {
		t.Fatalf("expected ErrStoreNeeded, got %v", err)
	}
	eng, _ := newTestEngine(t, Options{})

	invalid := []Target{
		{Name: "", Type: TypeHTTP, URLOrAddr: "https://example.com"},
		{ID: "../bad", Name: "bad-id", Type: TypeHTTP, URLOrAddr: "https://example.com"},
		{Name: "long", Type: TypeHTTP, URLOrAddr: "https://example.com", TimeoutSeconds: 61},
		{Name: "fast", Type: TypeHTTP, URLOrAddr: "https://example.com", IntervalSeconds: 5},
		{Name: "slow", Type: TypeHTTP, URLOrAddr: "https://example.com", IntervalSeconds: 86401},
		{Name: "ftp", Type: TypeHTTP, URLOrAddr: "ftp://example.com/file"},
		{Name: "creds", Type: TypeHTTP, URLOrAddr: "https://user:secret@example.com"},
		{Name: "post", Type: TypeHTTP, URLOrAddr: "https://example.com", Method: "POST"},
		{Name: "status", Type: TypeHTTP, URLOrAddr: "https://example.com", ExpectedStatus: 999},
		{Name: "bad-tcp", Type: TypeTCP, URLOrAddr: "not-host-port"},
		{Name: "bad-port", Type: TypeTCP, URLOrAddr: "127.0.0.1:70000"},
		{Name: "bad-type", Type: "icmp", URLOrAddr: "127.0.0.1"},
	}
	for _, tc := range invalid {
		if _, err := eng.SaveTarget(tc); !errors.Is(err, ErrInvalid) {
			t.Errorf("SaveTarget(%+v) err = %v, want ErrInvalid", tc, err)
		}
	}

	if _, err := eng.GetTarget("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetTarget missing = %v, want ErrNotFound", err)
	}
	if err := eng.DeleteTarget("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("DeleteTarget missing = %v, want ErrNotFound", err)
	}
	if _, err := eng.ProbeTarget(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ProbeTarget missing = %v, want ErrNotFound", err)
	}
	if _, err := eng.GetHistory("missing", 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetHistory missing = %v, want ErrNotFound", err)
	}
}

func TestCRUDAndPersistence(t *testing.T) {
	eng, st := newTestEngine(t, Options{})
	saved, err := eng.SaveTarget(Target{
		Name:      "Example Web",
		Type:      TypeHTTP,
		URLOrAddr: "https://example.com/healthz",
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("SaveTarget: %v", err)
	}
	if saved.ID == "" || saved.Method != http.MethodGet || saved.TimeoutSeconds != DefaultTimeoutSeconds || saved.IntervalSeconds != DefaultIntervalSeconds {
		t.Fatalf("unexpected normalized target: %+v", saved)
	}

	// Update preserves CreatedAt.
	updated, err := eng.SaveTarget(Target{
		ID:              saved.ID,
		Name:            "Example Web v2",
		Type:            TypeHTTP,
		URLOrAddr:       "https://example.com/readyz",
		Method:          "head",
		ExpectedStatus:  204,
		TimeoutSeconds:  3,
		IntervalSeconds: 30,
		Enabled:         false,
	})
	if err != nil {
		t.Fatalf("SaveTarget update: %v", err)
	}
	if !updated.CreatedAt.Equal(saved.CreatedAt) || updated.Method != http.MethodHead || updated.ExpectedStatus != 204 {
		t.Fatalf("unexpected updated target: %+v", updated)
	}

	// Reload from disk via a second Engine instance.
	reloaded, err := New(Options{Store: st})
	if err != nil {
		t.Fatalf("reload New: %v", err)
	}
	defer reloaded.Close()
	list := reloaded.ListTargets()
	if len(list) != 1 || list[0].ID != saved.ID || list[0].Name != "Example Web v2" {
		t.Fatalf("reloaded targets = %+v", list)
	}
	statuses := reloaded.ListStatuses()
	if len(statuses) != 1 || statuses[0].State != StateUnknown || statuses[0].Samples != 0 {
		t.Fatalf("unexpected initial status: %+v", statuses)
	}

	// Delete removes target and persists.
	if err := reloaded.DeleteTarget(saved.ID); err != nil {
		t.Fatalf("DeleteTarget: %v", err)
	}
	if got := reloaded.ListTargets(); len(got) != 0 {
		t.Fatalf("expected 0 targets after delete, got %+v", got)
	}
}

func TestHTTPProbe200_500_BodyCap_AndTLSExpiry(t *testing.T) {
	var modeMu sync.Mutex
	statusCode := http.StatusOK
	bigBody := strings.Repeat("x", 64*1024)

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modeMu.Lock()
		code := statusCode
		modeMu.Unlock()
		w.WriteHeader(code)
		_, _ = w.Write([]byte(bigBody))
	}))
	defer ts.Close()

	// Derive TLS config trusting ts's self-signed certificate.
	baseTr := ts.Client().Transport.(*http.Transport)
	eng, _ := newTestEngine(t, Options{
		HTTPClientFactory: tlsClientFactory(baseTr.TLSClientConfig),
	})

	tgt, err := eng.SaveTarget(Target{
		Name:         "TLS Health",
		Type:         TypeHTTP,
		URLOrAddr:    ts.URL,
		AllowPrivate: true,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("SaveTarget: %v", err)
	}

	// 1. 200 OK + TLS days left populated.
	st, err := eng.ProbeTarget(context.Background(), tgt.ID)
	if err != nil {
		t.Fatalf("ProbeTarget 200: %v", err)
	}
	if st.State != StateUp || st.Latest == nil || !st.Latest.OK || st.Latest.StatusCode != 200 {
		t.Fatalf("expected up/200, got %+v", st)
	}
	if st.Latest.TLSDaysLeft == nil || *st.Latest.TLSDaysLeft < 0 {
		t.Fatalf("expected non-negative TLSDaysLeft for TLS cert, got %+v", st.Latest.TLSDaysLeft)
	}
	if st.UptimePct != 100 || st.ConsecutiveFailures != 0 || st.Samples != 1 {
		t.Fatalf("unexpected metrics after 200: %+v", st)
	}

	// 2. 500 Internal Server Error transitions to down and updates uptime/failures.
	modeMu.Lock()
	statusCode = http.StatusInternalServerError
	modeMu.Unlock()

	st, err = eng.ProbeTarget(context.Background(), tgt.ID)
	if err != nil {
		t.Fatalf("ProbeTarget 500: %v", err)
	}
	if st.State != StateDown || st.Latest == nil || st.Latest.OK || st.Latest.StatusCode != 500 {
		t.Fatalf("expected down/500, got %+v", st)
	}
	if st.UptimePct != 50 || st.ConsecutiveFailures != 1 || st.Samples != 2 {
		t.Fatalf("unexpected metrics after 500: %+v", st)
	}

	// 3. ExpectedStatus exact match (500 == 500 => up).
	tgt.ExpectedStatus = http.StatusInternalServerError
	if _, err := eng.SaveTarget(tgt); err != nil {
		t.Fatalf("SaveTarget ExpectedStatus: %v", err)
	}
	st, err = eng.ProbeTarget(context.Background(), tgt.ID)
	if err != nil {
		t.Fatalf("ProbeTarget expected 500: %v", err)
	}
	if st.State != StateUp || st.ConsecutiveFailures != 0 {
		t.Fatalf("expected up when ExpectedStatus=500 matches, got %+v", st)
	}
}

func TestTCPProbeUpDownAndSSRF(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	eng, _ := newTestEngine(t, Options{})

	// 1. TCP loopback blocked when AllowPrivate == false.
	blockedTCP, err := eng.SaveTarget(Target{
		Name:         "Blocked Loopback TCP",
		Type:         TypeTCP,
		URLOrAddr:    addr,
		AllowPrivate: false,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("SaveTarget blockedTCP: %v", err)
	}
	st, err := eng.ProbeTarget(context.Background(), blockedTCP.ID)
	if err != nil {
		t.Fatalf("ProbeTarget blockedTCP: %v", err)
	}
	if st.State != StateDown || !strings.Contains(st.Latest.Error, netguard.ErrBlockedAddress.Error()) {
		t.Fatalf("expected SSRF block on loopback TCP, got %+v", st.Latest)
	}

	// 2. TCP loopback allowed when AllowPrivate == true.
	allowedTCP, err := eng.SaveTarget(Target{
		Name:         "Allowed Loopback TCP",
		Type:         TypeTCP,
		URLOrAddr:    addr,
		AllowPrivate: true,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("SaveTarget allowedTCP: %v", err)
	}
	st, err = eng.ProbeTarget(context.Background(), allowedTCP.ID)
	if err != nil {
		t.Fatalf("ProbeTarget allowedTCP: %v", err)
	}
	if st.State != StateUp || st.Latest == nil || !st.Latest.OK {
		t.Fatalf("expected allowed TCP probe up, got %+v", st)
	}

	// 3. Closing listener causes TCP probe failure.
	_ = ln.Close()
	st, err = eng.ProbeTarget(context.Background(), allowedTCP.ID)
	if err != nil {
		t.Fatalf("ProbeTarget closed TCP: %v", err)
	}
	if st.State != StateDown || st.ConsecutiveFailures != 1 {
		t.Fatalf("expected TCP down after listener close, got %+v", st)
	}

	// 4. HTTP loopback blocked when AllowPrivate == false.
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer hs.Close()

	blockedHTTP, err := eng.SaveTarget(Target{
		Name:         "Blocked Loopback HTTP",
		Type:         TypeHTTP,
		URLOrAddr:    hs.URL,
		AllowPrivate: false,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("SaveTarget blockedHTTP: %v", err)
	}
	st, err = eng.ProbeTarget(context.Background(), blockedHTTP.ID)
	if err != nil {
		t.Fatalf("ProbeTarget blockedHTTP: %v", err)
	}
	if st.State != StateDown || !strings.Contains(st.Latest.Error, netguard.ErrBlockedAddress.Error()) {
		t.Fatalf("expected SSRF block on loopback HTTP, got %+v", st.Latest)
	}

	// 5. Cloud metadata endpoint always blocked even when AllowPrivate == true.
	metaHTTP, err := eng.SaveTarget(Target{
		Name:         "Metadata HTTP",
		Type:         TypeHTTP,
		URLOrAddr:    "http://169.254.169.254/latest/meta-data/",
		AllowPrivate: true,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("SaveTarget metaHTTP: %v", err)
	}
	st, err = eng.ProbeTarget(context.Background(), metaHTTP.ID)
	if err != nil {
		t.Fatalf("ProbeTarget metaHTTP: %v", err)
	}
	if st.State != StateDown || !strings.Contains(st.Latest.Error, netguard.ErrBlockedAddress.Error()) {
		t.Fatalf("expected metadata IP always blocked, got %+v", st.Latest)
	}
}

func TestUptimeRingBufferCapAndTransitions(t *testing.T) {
	var mu sync.Mutex
	code := http.StatusOK
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		c := code
		mu.Unlock()
		w.WriteHeader(c)
	}))
	defer hs.Close()

	type transition struct {
		prev string
		next string
	}
	var trMu sync.Mutex
	var transitions []transition

	eng, _ := newTestEngine(t, Options{
		MaxHistory: 5,
		OnTransition: func(status TargetStatus, prevState string) {
			trMu.Lock()
			transitions = append(transitions, transition{prev: prevState, next: status.State})
			trMu.Unlock()
		},
	})

	tgt, err := eng.SaveTarget(Target{
		Name:         "Ring Probe",
		Type:         TypeHTTP,
		URLOrAddr:    hs.URL,
		AllowPrivate: true,
		Enabled:      true,
	})
	if err != nil {
		t.Fatalf("SaveTarget: %v", err)
	}

	// Sequence: OK, OK, FAIL, FAIL, OK, OK, OK (last 5 = FAIL, FAIL, OK, OK, OK => 60% uptime).
	seq := []int{200, 200, 500, 500, 200, 200, 200}
	for _, c := range seq {
		mu.Lock()
		code = c
		mu.Unlock()
		if _, err := eng.ProbeTarget(context.Background(), tgt.ID); err != nil {
			t.Fatalf("ProbeTarget(%d): %v", c, err)
		}
	}

	st, err := eng.GetStatus(tgt.ID)
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if st.Samples != 5 || st.UptimePct != 60 || st.ConsecutiveFailures != 0 || st.State != StateUp {
		t.Fatalf("unexpected ring buffer status: %+v", st)
	}
	hist, err := eng.GetHistory(tgt.ID, 10)
	if err != nil {
		t.Fatalf("GetHistory: %v", err)
	}
	if len(hist) != 5 || hist[0].StatusCode != 200 || hist[4].StatusCode != 500 {
		t.Fatalf("expected newest-first capped history of 5, got %+v", hist)
	}

	trMu.Lock()
	defer trMu.Unlock()
	wantTr := []transition{
		{prev: StateUnknown, next: StateUp},
		{prev: StateUp, next: StateDown},
		{prev: StateDown, next: StateUp},
	}
	if len(transitions) != len(wantTr) {
		t.Fatalf("transitions = %+v, want %+v", transitions, wantTr)
	}
	for i := range wantTr {
		if transitions[i] != wantTr[i] {
			t.Fatalf("transition[%d] = %+v, want %+v", i, transitions[i], wantTr[i])
		}
	}
}

func TestProbeDueAndStartCloseUnderRace(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer hs.Close()

	eng, st := newTestEngine(t, Options{
		Concurrency:  2,
		TickInterval: 5 * time.Millisecond,
	})

	enabledDue, err := eng.SaveTarget(Target{
		Name:            "Enabled Due",
		Type:            TypeHTTP,
		URLOrAddr:       hs.URL,
		AllowPrivate:    true,
		IntervalSeconds: 60,
		Enabled:         true,
	})
	if err != nil {
		t.Fatalf("SaveTarget enabledDue: %v", err)
	}
	disabledTgt, err := eng.SaveTarget(Target{
		Name:            "Disabled",
		Type:            TypeHTTP,
		URLOrAddr:       hs.URL,
		AllowPrivate:    true,
		IntervalSeconds: 60,
		Enabled:         false,
	})
	if err != nil {
		t.Fatalf("SaveTarget disabled: %v", err)
	}

	// First ProbeDue runs only enabledDue.
	got := eng.ProbeDue(context.Background())
	if len(got) != 1 || got[0].Target.ID != enabledDue.ID {
		t.Fatalf("first ProbeDue = %+v, want only %s", got, enabledDue.ID)
	}
	// Immediate second ProbeDue skips enabledDue (not yet due) and disabledTgt.
	if second := eng.ProbeDue(context.Background()); len(second) != 0 {
		t.Fatalf("second ProbeDue = %+v, want empty", second)
	}
	if dis, err := eng.GetStatus(disabledTgt.ID); err != nil || dis.State != StateUnknown {
		t.Fatalf("disabled target must remain unknown, got %+v err=%v", dis, err)
	}

	// Seed stale result on disk and verify Start executes ProbeDue cleanly & Close joins under -race.
	staleMap := map[string][]Result{
		enabledDue.ID: {{
			TargetID:  enabledDue.ID,
			OK:        false,
			CheckedAt: time.Now().UTC().Add(-2 * time.Minute),
		}},
	}
	raw, _ := json.Marshal(staleMap)
	if err := st.WritePrivate(resultsRelPath, string(raw)+"\n"); err != nil {
		t.Fatalf("WritePrivate stale: %v", err)
	}
	eng2, err := New(Options{
		Store:        st,
		Concurrency:  2,
		TickInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New eng2: %v", err)
	}
	// Verify results.json file exists on disk with 0600 permissions.
	if info, statErr := os.Stat(st.DataDir() + "/" + resultsRelPath); statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected %s with mode 0600, stat=%v err=%v", resultsRelPath, info, statErr)
	}

	eng2.Start(context.Background())
	eng2.Start(context.Background()) // idempotent
	time.Sleep(25 * time.Millisecond)

	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			eng2.Close()
		}()
	}
	wg.Wait()

	final, err := eng2.GetStatus(enabledDue.ID)
	if err != nil || final.State != StateUp || final.Samples != 2 {
		t.Fatalf("expected eng2 to probe stale target back to up with 2 samples, got %+v err=%v", final, err)
	}
}

type countingProbeStore struct {
	mu           sync.Mutex
	inner        Store
	resultWrites int
}

func (c *countingProbeStore) ReadPrivate(rel string) (string, error) {
	return c.inner.ReadPrivate(rel)
}

func (c *countingProbeStore) WritePrivate(rel, content string) error {
	if rel == resultsRelPath {
		c.mu.Lock()
		c.resultWrites++
		c.mu.Unlock()
	}
	return c.inner.WritePrivate(rel, content)
}

func (c *countingProbeStore) writes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resultWrites
}

func TestCoalescedResultsFlushAndCompactJSON(t *testing.T) {
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer hs.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cs := &countingProbeStore{inner: st}

	eng, err := New(Options{
		Store:         cs,
		FlushInterval: 10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	tgt, err := eng.SaveTarget(Target{
		Name:         "Coalesce Test",
		Type:         TypeHTTP,
		URLOrAddr:    hs.URL,
		AllowPrivate: true,
		Enabled:      true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 5 probe runs must NOT rewrite results.json per sample.
	for i := 0; i < 5; i++ {
		if _, err := eng.ProbeTarget(context.Background(), tgt.ID); err != nil {
			t.Fatalf("probe %d: %v", i, err)
		}
	}
	if w := cs.writes(); w != 0 {
		t.Fatalf("expected 0 results.json writes before Flush/Close, got %d", w)
	}

	// Explicit Flush writes once as compact JSON; second Flush is a no-op.
	if err := eng.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if w := cs.writes(); w != 1 {
		t.Fatalf("expected 1 results.json write after Flush, got %d", w)
	}
	raw, err := st.ReadPrivate(resultsRelPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "\n  ") {
		t.Fatalf("expected compact JSON in results.json, got indented:\n%s", raw)
	}
	if err := eng.Flush(); err != nil {
		t.Fatalf("second Flush: %v", err)
	}
	if w := cs.writes(); w != 1 {
		t.Fatalf("expected clean second Flush to be a no-op, got %d writes", w)
	}

	// One more probe followed by Close() must persist on shutdown.
	if _, err := eng.ProbeTarget(context.Background(), tgt.ID); err != nil {
		t.Fatal(err)
	}
	eng.Close()
	if w := cs.writes(); w != 2 {
		t.Fatalf("expected Close() to flush dirty sample (2 writes total), got %d", w)
	}

	reloaded, err := New(Options{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	hist, err := reloaded.GetHistory(tgt.ID, 10)
	if err != nil || len(hist) != 6 {
		t.Fatalf("expected 6 persisted samples after reload, got len=%d err=%v", len(hist), err)
	}
}
