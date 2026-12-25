package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bistutu/keel/internal/auth"
	"github.com/Bistutu/keel/internal/model"
	"github.com/Bistutu/keel/internal/runtime"
)

const (
	defaultLogPollInterval    = 1500 * time.Millisecond
	defaultEventsTickInterval = 3 * time.Second
	defaultEventsCountsEvery  = 15 * time.Second
	defaultSSEHeartbeat       = 20 * time.Second
	defaultLogTailLines       = 120
	logSubBufCap              = 16
	eventsSubBufCap           = 16
	maxLogSeenEntries         = 1000
	maxSSESubscribers         = 64
	maxPooledEtagBufBytes     = 64 << 10
)

var (
	errHubClosed          = errors.New("stream hub is closed")
	errTooManySubscribers = errors.New("too many concurrent SSE subscribers")
)

// ---- Shared Log Fan-Out Hub ----

type logBatch struct {
	entries   []runtime.LogEntry
	truncated bool
}

type logSubscriber struct {
	ch          chan logBatch
	query       string
	level       string
	since       string
	initialSent bool
	closed      atomic.Bool
}

type logStream struct {
	source    string
	tailFn    func(source string, lines int) ([]runtime.LogEntry, error)
	mu        sync.Mutex
	subs      map[*logSubscriber]struct{}
	recent    []runtime.LogEntry
	seen      map[string]struct{}
	warmed    bool
	cancel    context.CancelFunc
	done      chan struct{}
	pollCount atomic.Int64
}

type logFanoutHub struct {
	mu           sync.Mutex
	closed       bool
	pollInterval time.Duration
	tailFn       func(source string, lines int) ([]runtime.LogEntry, error)
	streams      map[string]*logStream
	totalSubs    int
	wg           sync.WaitGroup
}

func newLogFanoutHub(pollInterval time.Duration, tailFn func(source string, lines int) ([]runtime.LogEntry, error)) *logFanoutHub {
	if pollInterval <= 0 {
		pollInterval = defaultLogPollInterval
	}
	return &logFanoutHub{
		pollInterval: pollInterval,
		tailFn:       tailFn,
		streams:      make(map[string]*logStream),
	}
}

func (h *logFanoutHub) Close() {
	h.mu.Lock()
	h.closed = true
	toStop := make([]*logStream, 0, len(h.streams))
	for src, st := range h.streams {
		toStop = append(toStop, st)
		delete(h.streams, src)
	}
	h.totalSubs = 0
	h.mu.Unlock()
	for _, st := range toStop {
		st.cancel()
	}
	h.wg.Wait()
}

func (h *logFanoutHub) activeStreams() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams)
}

func (h *logFanoutHub) subscribe(source, query, level, since string) (*logSubscriber, *logStream, func(), error) {
	sub := &logSubscriber{
		ch:    make(chan logBatch, logSubBufCap),
		query: strings.ToLower(strings.TrimSpace(query)),
		level: strings.ToLower(strings.TrimSpace(level)),
		since: strings.TrimSpace(since),
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, nil, nil, errHubClosed
	}
	if h.totalSubs >= maxSSESubscribers {
		h.mu.Unlock()
		return nil, nil, nil, errTooManySubscribers
	}
	st, ok := h.streams[source]
	if !ok {
		ctx, cancel := context.WithCancel(context.Background())
		st = &logStream{
			source: source,
			tailFn: h.tailFn,
			subs:   make(map[*logSubscriber]struct{}),
			seen:   make(map[string]struct{}),
			cancel: cancel,
			done:   make(chan struct{}),
		}
		h.streams[source] = st
		h.wg.Add(1)
		go h.runStream(ctx, st)
	}
	st.mu.Lock()
	st.subs[sub] = struct{}{}
	h.totalSubs++
	if st.warmed {
		initEntries := filterLogEntries(st.recent, sub.query, sub.level, sub.since)
		sub.initialSent = true
		enqueueLogBatch(sub, logBatch{entries: initEntries})
	}
	st.mu.Unlock()
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			sub.closed.Store(true)
			h.mu.Lock()
			st.mu.Lock()
			if _, existed := st.subs[sub]; existed {
				delete(st.subs, sub)
				if h.totalSubs > 0 {
					h.totalSubs--
				}
			}
			empty := len(st.subs) == 0
			st.mu.Unlock()
			if empty && h.streams[source] == st {
				delete(h.streams, source)
				st.cancel()
			}
			h.mu.Unlock()
		})
	}
	return sub, st, unsub, nil
}

func (h *logFanoutHub) runStream(ctx context.Context, st *logStream) {
	defer func() {
		h.mu.Lock()
		if h.streams[st.source] == st {
			delete(h.streams, st.source)
		}
		h.mu.Unlock()
		close(st.done)
		h.wg.Done()
	}()

	h.pollStream(st, true)
	ticker := time.NewTicker(h.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.pollStream(st, false)
		}
	}
}

func (h *logFanoutHub) pollStream(st *logStream, initial bool) {
	if st.tailFn == nil {
		return
	}
	st.pollCount.Add(1)
	entries, err := st.tailFn(st.source, defaultLogTailLines)

	st.mu.Lock()
	defer st.mu.Unlock()

	if err != nil {
		if initial || !st.warmed {
			st.warmed = true
			for sub := range st.subs {
				if !sub.initialSent {
					sub.initialSent = true
					enqueueLogBatch(sub, logBatch{entries: nil})
				}
			}
		}
		return
	}

	delta := make([]runtime.LogEntry, 0, len(entries))
	for _, e := range entries {
		k := logEntryKey(e)
		if _, exists := st.seen[k]; exists {
			continue
		}
		st.seen[k] = struct{}{}
		delta = append(delta, e)
	}
	// Keep seen map bounded for long-lived streams.
	if len(st.seen) > maxLogSeenEntries {
		rebuilt := make(map[string]struct{}, len(entries))
		for _, e := range entries {
			rebuilt[logEntryKey(e)] = struct{}{}
		}
		st.seen = rebuilt
	}
	st.recent = append(st.recent[:0], entries...)
	st.warmed = true

	for sub := range st.subs {
		if !sub.initialSent {
			sub.initialSent = true
			initEntries := filterLogEntries(st.recent, sub.query, sub.level, sub.since)
			enqueueLogBatch(sub, logBatch{entries: initEntries})
			continue
		}
		if len(delta) == 0 {
			continue
		}
		matched := filterLogEntries(delta, sub.query, sub.level, "")
		if len(matched) > 0 {
			enqueueLogBatch(sub, logBatch{entries: matched})
		}
	}
}

func enqueueLogBatch(sub *logSubscriber, b logBatch) {
	if sub.closed.Load() {
		return
	}
	select {
	case sub.ch <- b:
		return
	default:
	}
	// Slow subscriber: drop oldest pending batch so fast subscribers never stall.
	select {
	case <-sub.ch:
	default:
	}
	b.truncated = true
	select {
	case sub.ch <- b:
	default:
	}
}

func logEntryKey(e runtime.LogEntry) string {
	return e.Timestamp + "|" + e.Source + "|" + e.Message
}

func filterLogEntries(entries []runtime.LogEntry, query, level, since string) []runtime.LogEntry {
	if len(entries) == 0 {
		return nil
	}
	var out []runtime.LogEntry
	for _, e := range entries {
		if since != "" && e.Timestamp != "" && e.Timestamp <= since {
			continue
		}
		if level != "" && !strings.EqualFold(e.Level, level) {
			continue
		}
		if query != "" &&
			!strings.Contains(strings.ToLower(e.Message), query) &&
			!strings.Contains(strings.ToLower(e.Source), query) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (s *Server) initStreamHubs() {
	s.logHub = newLogFanoutHub(defaultLogPollInterval, func(source string, lines int) ([]runtime.LogEntry, error) {
		return s.runtime.TailLogsSince(source, "", lines, "", "", "")
	})
	s.eventsHub = newEventsFanoutHub(s, defaultEventsTickInterval, defaultEventsCountsEvery)
}

func (s *Server) handleStreamLogs(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	q := r.URL.Query()
	source, err := s.validateLogSource(q.Get("source"), q.Get("target"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "logs_error", err.Error())
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "sse_unsupported", "streaming unsupported")
		return
	}
	if s.logHub == nil {
		writeErr(w, http.StatusServiceUnavailable, "logs_unavailable", "log stream hub is not initialized")
		return
	}

	sub, st, unsub, err := s.logHub.subscribe(
		source,
		q.Get("q"),
		q.Get("level"),
		q.Get("since"),
	)
	if err != nil {
		if errors.Is(err, errTooManySubscribers) {
			writeErr(w, http.StatusTooManyRequests, "rate_limited", err.Error())
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "logs_unavailable", err.Error())
		return
	}
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	hbTicker := time.NewTicker(defaultSSEHeartbeat)
	defer hbTicker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-st.done:
			return
		case batch := <-sub.ch:
			if batch.truncated {
				if _, wErr := fmt.Fprint(w, "event: overflow\ndata: {\"dropped\":true}\n\n"); wErr != nil {
					return
				}
			}
			if len(batch.entries) == 0 {
				if _, wErr := fmt.Fprint(w, "event: logs\ndata: []\n\n"); wErr != nil {
					return
				}
			} else {
				b, _ := json.Marshal(batch.entries)
				if _, wErr := fmt.Fprintf(w, "event: logs\ndata: %s\n\n", b); wErr != nil {
					return
				}
			}
			flusher.Flush()
		case <-hbTicker.C:
			if _, wErr := fmt.Fprint(w, ": keepalive\n\n"); wErr != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// ---- Multiplexed /api/v1/events SSE Hub ----

type eventFrame struct {
	event     string
	data      []byte
	truncated bool
}

type eventsSubscriber struct {
	ch     chan eventFrame
	closed atomic.Bool
}

type eventsStatePayload struct {
	Counts       map[string]int      `json:"counts"`
	Deadman      model.DeadmanStatus `json:"deadman"`
	AlertsFiring int                 `json:"alerts_firing"`
}

type eventsSnapshotPayload struct {
	Counts       map[string]int      `json:"counts"`
	Deadman      model.DeadmanStatus `json:"deadman"`
	AlertsFiring int                 `json:"alerts_firing"`
	Metric       model.HostMetrics   `json:"metric"`
	History      []model.MetricPoint `json:"history,omitempty"`
}

type eventsFanoutHub struct {
	srv         *Server
	tickEvery   time.Duration
	countsEvery time.Duration

	mu              sync.Mutex
	closed          bool
	subs            map[*eventsSubscriber]struct{}
	cancel          context.CancelFunc
	done            chan struct{}
	lastCounts      map[string]int
	lastCountsT     time.Time
	lastMetricT     time.Time
	lastStateSet    bool
	lastStateCounts map[string]int
	lastDeadman     model.DeadmanStatus
	lastAlertsFire  int
	lastStateJS     []byte
	wg              sync.WaitGroup
}

func newEventsFanoutHub(srv *Server, tickEvery, countsEvery time.Duration) *eventsFanoutHub {
	if tickEvery <= 0 {
		tickEvery = defaultEventsTickInterval
	}
	if countsEvery <= 0 {
		countsEvery = defaultEventsCountsEvery
	}
	return &eventsFanoutHub{
		srv:         srv,
		tickEvery:   tickEvery,
		countsEvery: countsEvery,
		subs:        make(map[*eventsSubscriber]struct{}),
	}
}

func (h *eventsFanoutHub) Close() {
	h.mu.Lock()
	h.closed = true
	cancel := h.cancel
	h.cancel = nil
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	h.wg.Wait()
}

func (h *eventsFanoutHub) activeSubscribers() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

func (h *eventsFanoutHub) subscribe(rng string) (*eventsSubscriber, eventFrame, <-chan struct{}, func(), error) {
	sub := &eventsSubscriber{ch: make(chan eventFrame, eventsSubBufCap)}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, eventFrame{}, nil, nil, errHubClosed
	}
	if len(h.subs) >= maxSSESubscribers {
		h.mu.Unlock()
		return nil, eventFrame{}, nil, nil, errTooManySubscribers
	}
	if h.cancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		h.cancel = cancel
		h.done = done
		h.wg.Add(1)
		go h.run(ctx, done)
	}
	done := h.done
	h.subs[sub] = struct{}{}
	cachedCounts := cloneCountsMap(h.lastCounts)
	needCounts := h.lastCountsT.IsZero() || time.Since(h.lastCountsT) >= h.countsEvery
	h.mu.Unlock()

	if needCounts {
		cachedCounts = h.srv.collectEventCounts()
		h.mu.Lock()
		h.lastCounts = cloneCountsMap(cachedCounts)
		h.lastCountsT = time.Now()
		h.mu.Unlock()
	}
	metric := model.HostMetrics{}
	if h.srv.sampler != nil {
		metric = h.srv.sampler.Latest()
	}
	snap := eventsSnapshotPayload{
		Counts:       cachedCounts,
		Deadman:      h.srv.eventDeadman(),
		AlertsFiring: h.srv.countFiringAlerts(),
		Metric:       metric,
	}
	if rng != "" && h.srv.sampler != nil {
		snap.History = h.srv.sampler.HistoryRange(rng)
	}
	raw, _ := json.Marshal(snap)

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			sub.closed.Store(true)
			h.mu.Lock()
			delete(h.subs, sub)
			var cancel context.CancelFunc
			if len(h.subs) == 0 && h.cancel != nil {
				cancel = h.cancel
				h.cancel = nil
			}
			h.mu.Unlock()
			if cancel != nil {
				cancel()
			}
		})
	}
	return sub, eventFrame{event: "snapshot", data: raw}, done, unsub, nil
}

func (h *eventsFanoutHub) run(ctx context.Context, done chan struct{}) {
	defer func() {
		close(done)
		h.wg.Done()
	}()
	ticker := time.NewTicker(h.tickEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.tick()
		}
	}
}

func equalCountsMap(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func equalDeadmanStatus(a, b model.DeadmanStatus) bool {
	if a.Active != b.Active ||
		a.Driver != b.Driver ||
		a.RevisionID != b.RevisionID ||
		a.RemainingSeconds != b.RemainingSeconds ||
		a.Summary != b.Summary {
		return false
	}
	if (a.ArmedAt == nil) != (b.ArmedAt == nil) {
		return false
	}
	if a.ArmedAt != nil && !a.ArmedAt.Equal(*b.ArmedAt) {
		return false
	}
	if (a.ExpiresAt == nil) != (b.ExpiresAt == nil) {
		return false
	}
	if a.ExpiresAt != nil && !a.ExpiresAt.Equal(*b.ExpiresAt) {
		return false
	}
	return true
}

func (h *eventsFanoutHub) tick() {
	now := time.Now()
	var metricFrame *eventFrame
	if h.srv.sampler != nil {
		m := h.srv.sampler.Latest()
		h.mu.Lock()
		changed := !m.CollectedAt.IsZero() && !m.CollectedAt.Equal(h.lastMetricT)
		if changed {
			h.lastMetricT = m.CollectedAt
		}
		h.mu.Unlock()
		if changed {
			b, err := json.Marshal(m)
			if err == nil {
				metricFrame = &eventFrame{event: "metric", data: b}
			}
		}
	}

	h.mu.Lock()
	refreshCounts := h.lastCountsT.IsZero() || now.Sub(h.lastCountsT) >= h.countsEvery
	counts := cloneCountsMap(h.lastCounts)
	h.mu.Unlock()
	if refreshCounts {
		counts = h.srv.collectEventCounts()
		h.mu.Lock()
		h.lastCounts = cloneCountsMap(counts)
		h.lastCountsT = now
		h.mu.Unlock()
	}

	dm := h.srv.eventDeadman()
	firing := h.srv.countFiringAlerts()

	// Compare summary state fields before json.Marshal to avoid steady-state allocs every 3s.
	h.mu.Lock()
	stateUnchanged := h.lastStateSet &&
		h.lastAlertsFire == firing &&
		equalDeadmanStatus(h.lastDeadman, dm) &&
		equalCountsMap(h.lastStateCounts, counts)
	h.mu.Unlock()

	var stateFrame *eventFrame
	if !stateUnchanged {
		state := eventsStatePayload{
			Counts:       counts,
			Deadman:      dm,
			AlertsFiring: firing,
		}
		if stateJS, err := json.Marshal(state); err == nil {
			h.mu.Lock()
			if !bytes.Equal(stateJS, h.lastStateJS) {
				h.lastStateJS = stateJS
				stateFrame = &eventFrame{event: "state", data: stateJS}
			}
			h.lastStateCounts = cloneCountsMap(counts)
			h.lastDeadman = dm
			h.lastAlertsFire = firing
			h.lastStateSet = true
			h.mu.Unlock()
		}
	}

	if metricFrame == nil && stateFrame == nil {
		return
	}
	h.mu.Lock()
	for sub := range h.subs {
		if metricFrame != nil {
			enqueueEventFrame(sub, *metricFrame)
		}
		if stateFrame != nil {
			enqueueEventFrame(sub, *stateFrame)
		}
	}
	h.mu.Unlock()
}

func enqueueEventFrame(sub *eventsSubscriber, f eventFrame) {
	if sub.closed.Load() {
		return
	}
	select {
	case sub.ch <- f:
		return
	default:
	}
	select {
	case <-sub.ch:
	default:
	}
	f.truncated = true
	select {
	case sub.ch <- f:
	default:
	}
}

func (s *Server) collectEventCounts() map[string]int {
	counts := map[string]int{}
	if s.proxy != nil {
		if sites, err := s.proxy.ListSites(); err == nil {
			counts["sites"] = len(sites)
		}
	}
	if s.runtime != nil {
		if stacks, err := s.runtime.ListStacks(); err == nil {
			counts["stacks"] = len(stacks)
		}
		if svcs, err := s.runtime.ListServices(); err == nil {
			counts["services"] = len(svcs)
		}
	}
	if s.store != nil {
		if drifts, err := s.store.DetectDrift(); err == nil {
			counts["drift"] = len(drifts)
		}
	}
	if s.plans != nil {
		counts["pending_plans"] = s.plans.CountPending()
	}
	return counts
}

func (s *Server) eventDeadman() model.DeadmanStatus {
	if s.firewall == nil {
		return model.DeadmanStatus{}
	}
	return s.firewall.Deadman()
}

func (s *Server) countFiringAlerts() int {
	if s.alerts == nil {
		return 0
	}
	firing := 0
	for _, st := range s.alerts.State() {
		if st.Firing {
			firing++
		}
	}
	return firing
}

func cloneCountsMap(src map[string]int) map[string]int {
	dst := make(map[string]int, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request, id auth.Identity) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "sse_unsupported", "streaming unsupported")
		return
	}
	if s.eventsHub == nil {
		writeErr(w, http.StatusServiceUnavailable, "events_unavailable", "events hub is not initialized")
		return
	}
	rng := ""
	if r.URL.RawQuery != "" {
		rng = strings.TrimSpace(r.URL.Query().Get("range"))
	}
	sub, initial, done, unsub, err := s.eventsHub.subscribe(rng)
	if err != nil {
		if errors.Is(err, errTooManySubscribers) {
			writeErr(w, http.StatusTooManyRequests, "rate_limited", err.Error())
			return
		}
		writeErr(w, http.StatusServiceUnavailable, "events_unavailable", err.Error())
		return
	}
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, wErr := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", initial.event, initial.data); wErr != nil {
		return
	}
	flusher.Flush()

	hbTicker := time.NewTicker(defaultSSEHeartbeat)
	defer hbTicker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-done:
			return
		case frame := <-sub.ch:
			if frame.truncated {
				if _, wErr := fmt.Fprint(w, "event: overflow\ndata: {\"dropped\":true}\n\n"); wErr != nil {
					return
				}
			}
			if _, wErr := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", frame.event, frame.data); wErr != nil {
				return
			}
			flusher.Flush()
		case <-hbTicker.C:
			if _, wErr := fmt.Fprint(w, ": keepalive\n\n"); wErr != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// ---- Weak ETag Helpers for Polled Read APIs ----

var etagBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 2048))
	},
}

func putEtagBuf(buf *bytes.Buffer) {
	if buf != nil && buf.Cap() <= maxPooledEtagBufBytes {
		buf.Reset()
		etagBufPool.Put(buf)
	}
}

func weakETag(data []byte) string {
	sum := sha256.Sum256(data)
	var out [20]byte // W/" + 16 hex + "
	out[0] = 'W'
	out[1] = '/'
	out[2] = '"'
	hex.Encode(out[3:19], sum[:8])
	out[19] = '"'
	return string(out[:])
}

func ifNoneMatchMatches(header, etag string) bool {
	if header == "" || etag == "" {
		return false
	}
	if header == etag {
		return true
	}
	norm := strings.TrimPrefix(etag, "W/")
	for len(header) > 0 {
		var part string
		if idx := strings.IndexByte(header, ','); idx >= 0 {
			part = header[:idx]
			header = header[idx+1:]
		} else {
			part = header
			header = ""
		}
		cand := strings.TrimSpace(part)
		if cand == "*" || strings.TrimPrefix(cand, "W/") == norm {
			return true
		}
	}
	return false
}

func writeOKWithETag(w http.ResponseWriter, r *http.Request, status int, data any) {
	buf := etagBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer putEtagBuf(buf)

	if err := json.NewEncoder(buf).Encode(apiEnvelope{OK: true, Data: data}); err != nil {
		writeErr(w, http.StatusInternalServerError, "encode_error", err.Error())
		return
	}
	payload := buf.Bytes()
	etag := weakETag(payload)
	h := w.Header()
	h["Content-Type"] = hdrJSONCT
	h["Cache-Control"] = hdrNoCache
	h["Etag"] = []string{etag}
	if ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h["Content-Length"] = []string{strconv.Itoa(len(payload))}
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

type etagCaptureWriter struct {
	header http.Header
	status int
	buf    *bytes.Buffer
}

func (c *etagCaptureWriter) Header() http.Header         { return c.header }
func (c *etagCaptureWriter) WriteHeader(statusCode int)  { c.status = statusCode }
func (c *etagCaptureWriter) Write(p []byte) (int, error) { return c.buf.Write(p) }

func withWeakETag(next authedHandler) authedHandler {
	return func(w http.ResponseWriter, r *http.Request, id auth.Identity) {
		buf := etagBufPool.Get().(*bytes.Buffer)
		buf.Reset()
		defer putEtagBuf(buf)

		cw := &etagCaptureWriter{
			header: make(http.Header),
			status: http.StatusOK,
			buf:    buf,
		}
		next(cw, r, id)
		h := w.Header()
		for k, vals := range cw.header {
			if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Cache-Control") {
				continue
			}
			for _, v := range vals {
				h.Add(k, v)
			}
		}
		if cw.status == http.StatusOK && cw.buf.Len() > 0 {
			payload := cw.buf.Bytes()
			etag := weakETag(payload)
			h["Etag"] = []string{etag}
			h["Cache-Control"] = hdrNoCache
			if ifNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			h["Content-Length"] = []string{strconv.Itoa(len(payload))}
			w.WriteHeader(cw.status)
			_, _ = w.Write(payload)
			return
		}
		if cc := cw.header.Get("Cache-Control"); cc != "" {
			h.Set("Cache-Control", cc)
		}
		w.WriteHeader(cw.status)
		if cw.buf.Len() > 0 {
			_, _ = w.Write(cw.buf.Bytes())
		}
	}
}
