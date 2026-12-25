// Package alerts implements a pure-stdlib alerting rules engine and
// multi-channel notification dispatcher (Webhook w/ HMAC-SHA256, Slack, Discord,
// Telegram) with sustain windows, cooldown deduplication, quiet hours, and
// auto-resolve events. Secrets are never stored in channels.json or returned.
package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxEventsFileBytes  = 2 * 1024 * 1024
	maxResponseBody     = 4096
	recentEventsRingCap = 128
)

// Supported rule types.
const (
	TypeCPUHigh       = "cpu_high"
	TypeMemHigh       = "mem_high"
	TypeDiskHigh      = "disk_high"
	TypeInodeHigh     = "inode_high"
	TypeServiceDown   = "service_down"
	TypeCertExpiring  = "cert_expiring"
	TypeDriftDetected = "drift_detected"
	TypeBackupFailed  = "backup_failed"
	TypeProbeDown     = "probe_down"
)

// Supported channel types.
const (
	ChannelWebhook  = "webhook"
	ChannelSlack    = "slack"
	ChannelDiscord  = "discord"
	ChannelTelegram = "telegram"
	ChannelDingTalk = "dingtalk"
	ChannelFeishu   = "feishu"
	ChannelWeCom    = "wecom"
	ChannelBark     = "bark"
	ChannelNtfy     = "ntfy"
)

var (
	// ErrNotFound is returned when a rule or channel ID does not exist.
	ErrNotFound = errors.New("alert resource not found")
	idRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	botTokenRe  = regexp.MustCompile(`/bot[^/]+/`)
	signQueryRe = regexp.MustCompile(`([?&]sign=)[^&\s"]+`)
)

// SecretResolver fetches a channel secret (webhook HMAC key or Telegram bot token)
// from a protected secret vault without ever storing plaintext in channels.json.
type SecretResolver func(key string) (string, error)

// Options configures an Engine instance.
type Options struct {
	DataDir        string
	HTTPClient     *http.Client
	SecretResolver SecretResolver
	Now            func() time.Time
}

// Rule defines an alert condition and notification policy.
type Rule struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Type            string    `json:"type"`
	Target          string    `json:"target,omitempty"`
	Threshold       float64   `json:"threshold"`
	ForSeconds      int       `json:"for_seconds"`
	CooldownMinutes int       `json:"cooldown_minutes"`
	Severity        string    `json:"severity"` // critical|warning|info
	ChannelIDs      []string  `json:"channel_ids,omitempty"`
	QuietHours      string    `json:"quiet_hours,omitempty"` // e.g. "22:00-07:00"
	Enabled         bool      `json:"enabled"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Channel describes a notification destination. Secrets are referenced by SecretKey.
type Channel struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"` // webhook|slack|discord|telegram
	TargetURL string    `json:"target_url,omitempty"`
	SecretKey string    `json:"secret_key,omitempty"`
	ChatID    string    `json:"chat_id,omitempty"`
	HasSecret bool      `json:"has_secret"`
	Enabled   bool      `json:"enabled"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Snapshot supplies the current host/panel state evaluated by the engine.
type Snapshot struct {
	CPU           float64
	Mem           float64
	Disk          float64
	Inode         float64
	DownServices  []string
	DownProbes    []string
	ExpiringCerts map[string]int // cert target -> days remaining
	DriftCount    int
	BackupFailed  bool
}

// RuleState tracks runtime evaluation state across ticks.
type RuleState struct {
	PendingSince   *time.Time `json:"pending_since,omitempty"`
	Firing         bool       `json:"firing"`
	LastNotifiedAt *time.Time `json:"last_notified_at,omitempty"`
	LastResolvedAt *time.Time `json:"last_resolved_at,omitempty"`
	LastValue      float64    `json:"last_value"`
	LastMessage    string     `json:"last_message,omitempty"`
}

// DeliveryResult records one outbound notification attempt.
type DeliveryResult struct {
	ChannelID   string `json:"channel_id"`
	ChannelName string `json:"channel_name"`
	Type        string `json:"type"`
	OK          bool   `json:"ok"`
	StatusCode  int    `json:"status_code,omitempty"`
	Suppressed  bool   `json:"suppressed,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Event represents a firing or resolved alert transition.
type Event struct {
	ID             string           `json:"id"`
	RuleID         string           `json:"rule_id"`
	RuleName       string           `json:"rule_name"`
	RuleType       string           `json:"rule_type"`
	Status         string           `json:"status"` // firing|resolved
	Severity       string           `json:"severity"`
	Value          float64          `json:"value"`
	Threshold      float64          `json:"threshold"`
	Message        string           `json:"message"`
	ChannelResults []DeliveryResult `json:"channel_results,omitempty"`
	Timestamp      time.Time        `json:"timestamp"`
}

// Engine evaluates alert rules, persists state/history, and dispatches alerts.
type Engine struct {
	mu           sync.RWMutex
	dir          string
	client       *http.Client
	secrets      SecretResolver
	now          func() time.Time
	rules        []Rule
	channels     []Channel
	states       map[string]RuleState
	eventsGen    atomic.Uint64
	recentRing   [recentEventsRingCap]Event
	recentHead   int
	recentCount  int
	recentHasAll bool
}

// New creates an Engine backed by <DataDir>/alerts/.
func New(opts Options) (*Engine, error) {
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("alerts DataDir is required")
	}
	dir := filepath.Join(opts.DataDir, "alerts")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{Proxy: nil},
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	e := &Engine{
		dir:      dir,
		client:   client,
		secrets:  opts.SecretResolver,
		now:      nowFn,
		rules:    []Rule{},
		channels: []Channel{},
		states:   make(map[string]RuleState),
	}
	e.loadLocked()
	return e, nil
}

// EventsGen returns a monotonically increasing generation counter bumped whenever
// alert events are appended or modified.
func (e *Engine) EventsGen() uint64 {
	return e.eventsGen.Load()
}

func (e *Engine) rulesPath() string    { return filepath.Join(e.dir, "rules.json") }
func (e *Engine) channelsPath() string { return filepath.Join(e.dir, "channels.json") }
func (e *Engine) statePath() string    { return filepath.Join(e.dir, "state.json") }
func (e *Engine) eventsPath() string   { return filepath.Join(e.dir, "events.jsonl") }

func (e *Engine) loadLocked() {
	if b, err := os.ReadFile(e.rulesPath()); err == nil {
		_ = json.Unmarshal(b, &e.rules)
	}
	if b, err := os.ReadFile(e.channelsPath()); err == nil {
		_ = json.Unmarshal(b, &e.channels)
	}
	if b, err := os.ReadFile(e.statePath()); err == nil {
		_ = json.Unmarshal(b, &e.states)
	}
	if e.states == nil {
		e.states = make(map[string]RuleState)
	}
	e.loadRecentEventsLocked()
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (e *Engine) saveJSONLocked(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'))
}

// ListRules returns a copy of all configured alert rules.
func (e *Engine) ListRules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Rule, len(e.rules))
	for i, r := range e.rules {
		r.ChannelIDs = append([]string(nil), r.ChannelIDs...)
		out[i] = r
	}
	return out
}

// SaveRule validates and upserts an alert rule.
func (e *Engine) SaveRule(r Rule) (Rule, error) {
	if err := ValidateRule(&r); err != nil {
		return Rule{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if r.ID == "" {
		r.ID = "rule-" + randID()
	}
	if !idRe.MatchString(r.ID) {
		return Rule{}, fmt.Errorf("invalid rule id %q", r.ID)
	}
	r.UpdatedAt = e.now().UTC()
	r.ChannelIDs = append([]string(nil), r.ChannelIDs...)

	updated := false
	for i := range e.rules {
		if e.rules[i].ID == r.ID {
			e.rules[i] = r
			updated = true
			break
		}
	}
	if !updated {
		e.rules = append(e.rules, r)
	}
	if err := e.saveJSONLocked(e.rulesPath(), e.rules); err != nil {
		return Rule{}, err
	}
	return r, nil
}

// DeleteRule removes a rule and its runtime state.
func (e *Engine) DeleteRule(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.rules {
		if e.rules[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrNotFound
	}
	e.rules = append(e.rules[:idx], e.rules[idx+1:]...)
	delete(e.states, id)
	if err := e.saveJSONLocked(e.rulesPath(), e.rules); err != nil {
		return err
	}
	return e.saveJSONLocked(e.statePath(), e.states)
}

// ListChannels returns all channels with HasSecret computed dynamically; secrets are never included.
func (e *Engine) ListChannels() []Channel {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Channel, len(e.channels))
	for i, ch := range e.channels {
		ch.HasSecret = e.hasSecret(ch.SecretKey)
		out[i] = ch
	}
	return out
}

// SaveChannel validates and upserts a notification channel.
func (e *Engine) SaveChannel(c Channel) (Channel, error) {
	if err := ValidateChannel(&c); err != nil {
		return Channel{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if c.ID == "" {
		c.ID = "ch-" + randID()
	}
	if !idRe.MatchString(c.ID) {
		return Channel{}, fmt.Errorf("invalid channel id %q", c.ID)
	}
	c.UpdatedAt = e.now().UTC()
	c.HasSecret = e.hasSecret(c.SecretKey)

	updated := false
	for i := range e.channels {
		if e.channels[i].ID == c.ID {
			e.channels[i] = c
			updated = true
			break
		}
	}
	if !updated {
		e.channels = append(e.channels, c)
	}
	if err := e.saveJSONLocked(e.channelsPath(), e.channels); err != nil {
		return Channel{}, err
	}
	return c, nil
}

// DeleteChannel removes a channel by ID.
func (e *Engine) DeleteChannel(id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	idx := -1
	for i := range e.channels {
		if e.channels[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrNotFound
	}
	e.channels = append(e.channels[:idx], e.channels[idx+1:]...)
	return e.saveJSONLocked(e.channelsPath(), e.channels)
}

// State returns a snapshot of all per-rule runtime states.
func (e *Engine) State() map[string]RuleState {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := make(map[string]RuleState, len(e.states))
	for k, v := range e.states {
		cp[k] = v
	}
	return cp
}

func cloneEvent(ev Event) Event {
	if len(ev.ChannelResults) > 0 {
		ev.ChannelResults = append([]DeliveryResult(nil), ev.ChannelResults...)
	}
	return ev
}

func (e *Engine) pushRecentLocked(ev Event) {
	if e.recentCount == recentEventsRingCap {
		e.recentHasAll = false
	}
	e.recentRing[e.recentHead] = cloneEvent(ev)
	e.recentHead = (e.recentHead + 1) % recentEventsRingCap
	if e.recentCount < recentEventsRingCap {
		e.recentCount++
	}
}

func (e *Engine) loadRecentEventsLocked() {
	e.recentHead = 0
	e.recentCount = 0
	e.recentHasAll = true
	evs := e.readEventsTailLocked(recentEventsRingCap + 1)
	if len(evs) > recentEventsRingCap {
		evs = evs[:recentEventsRingCap]
		e.recentHasAll = false
	}
	for i := len(evs) - 1; i >= 0; i-- {
		e.recentRing[e.recentHead] = cloneEvent(evs[i])
		e.recentHead = (e.recentHead + 1) % recentEventsRingCap
		e.recentCount++
	}
}

// ListEvents returns the most recent alert events (newest first). Recent reads
// satisfied by the 128-entry in-memory ring buffer perform zero disk I/O; larger
// requests fall back to tail-seeking events.jsonl under RLock.
func (e *Engine) ListEvents(limit int) []Event {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit <= e.recentCount || e.recentHasAll {
		n := e.recentCount
		if limit < n {
			n = limit
		}
		out := make([]Event, n)
		idx := e.recentHead
		for i := 0; i < n; i++ {
			idx--
			if idx < 0 {
				idx = recentEventsRingCap - 1
			}
			out[i] = cloneEvent(e.recentRing[idx])
		}
		return out
	}
	return e.readEventsTailLocked(limit)
}

func (e *Engine) readEventsTailLocked(limit int) []Event {
	f, err := os.Open(e.eventsPath())
	if err != nil {
		return []Event{}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return []Event{}
	}
	size := info.Size()
	var chunkSize int64 = 32 * 1024
	for {
		if chunkSize > size {
			chunkSize = size
		}
		offset := size - chunkSize
		buf := make([]byte, chunkSize)
		n, rErr := f.ReadAt(buf, offset)
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return []Event{}
		}
		buf = buf[:n]
		if offset > 0 {
			// Drop leading partial line when reading mid-file.
			nl := bytes.IndexByte(buf, '\n')
			if nl < 0 {
				if chunkSize >= size {
					return []Event{}
				}
				chunkSize *= 2
				continue
			}
			buf = buf[nl+1:]
		}
		out := parseTailEvents(buf, limit)
		if len(out) >= limit || offset == 0 {
			return out
		}
		chunkSize *= 2
	}
}

func parseTailEvents(buf []byte, limit int) []Event {
	out := make([]Event, 0, min(limit, 16))
	end := len(buf)
	for end > 0 && len(out) < limit {
		start := bytes.LastIndexByte(buf[:end], '\n')
		lineStart := start + 1
		line := bytes.TrimSpace(buf[lineStart:end])
		end = start
		if len(line) == 0 {
			continue
		}
		var ev Event
		if json.Unmarshal(line, &ev) == nil {
			out = append(out, ev)
		}
	}
	return out
}

// Evaluate checks all enabled rules against snap, updates sustain/cooldown state,
// persists transitions, and dispatches outbound notifications outside the lock.
func (e *Engine) Evaluate(ctx context.Context, snap Snapshot) ([]Event, error) {
	return e.EvaluateTypes(ctx, snap, nil)
}

// EvaluateTypes checks enabled rules whose Type is present in types (or all
// enabled rules when types is nil) against snap, updates sustain/cooldown
// state, persists transitions, and dispatches outbound notifications outside
// the lock. Unselected rules keep their existing pending/firing state.
func (e *Engine) EvaluateTypes(ctx context.Context, snap Snapshot, types map[string]bool) ([]Event, error) {
	now := e.now().UTC()
	type dispatchJob struct {
		ev       Event
		channels []Channel
		quiet    bool
	}
	var jobs []dispatchJob

	e.mu.Lock()
	chMap := make(map[string]Channel, len(e.channels))
	for _, ch := range e.channels {
		chMap[ch.ID] = ch
	}

	dirty := false
	for _, r := range e.rules {
		if !r.Enabled {
			continue
		}
		if types != nil && !types[r.Type] {
			continue
		}
		triggered, val, msg := evalCondition(r, snap)
		st := e.states[r.ID]
		prev := st
		st.LastValue = val
		st.LastMessage = msg

		if triggered {
			if st.PendingSince == nil {
				t := now
				st.PendingSince = &t
				dirty = true
			}
			sustained := now.Sub(*st.PendingSince) >= time.Duration(r.ForSeconds)*time.Second
			cooldownOK := st.LastNotifiedAt == nil ||
				(r.CooldownMinutes > 0 && now.Sub(*st.LastNotifiedAt) >= time.Duration(r.CooldownMinutes)*time.Minute)

			if sustained && (!st.Firing || cooldownOK) {
				st.Firing = true
				t := now
				st.LastNotifiedAt = &t
				dirty = true
				ev := Event{
					ID:        "alt-" + randID(),
					RuleID:    r.ID,
					RuleName:  r.Name,
					RuleType:  r.Type,
					Status:    "firing",
					Severity:  r.Severity,
					Value:     val,
					Threshold: r.Threshold,
					Message:   msg,
					Timestamp: now,
				}
				jobs = append(jobs, dispatchJob{
					ev:       ev,
					channels: pickChannels(chMap, r.ChannelIDs),
					quiet:    inQuietHours(r.QuietHours, now),
				})
			}
		} else {
			if st.PendingSince != nil {
				st.PendingSince = nil
				dirty = true
			}
			if st.Firing {
				st.Firing = false
				t := now
				st.LastResolvedAt = &t
				dirty = true
				ev := Event{
					ID:        "alt-" + randID(),
					RuleID:    r.ID,
					RuleName:  r.Name,
					RuleType:  r.Type,
					Status:    "resolved",
					Severity:  r.Severity,
					Value:     val,
					Threshold: r.Threshold,
					Message:   fmt.Sprintf("%s 已恢复正常", r.Name),
					Timestamp: now,
				}
				jobs = append(jobs, dispatchJob{
					ev:       ev,
					channels: pickChannels(chMap, r.ChannelIDs),
					quiet:    inQuietHours(r.QuietHours, now),
				})
			}
		}

		// Update live LastValue/LastMessage in memory without marking state.json dirty on jitter alone.
		if st != prev {
			e.states[r.ID] = st
		}
	}
	if dirty {
		_ = e.saveJSONLocked(e.statePath(), e.states)
	}
	e.mu.Unlock()

	emitted := make([]Event, 0, len(jobs))
	for _, job := range jobs {
		results := make([]DeliveryResult, 0, len(job.channels))
		for _, ch := range job.channels {
			if !ch.Enabled {
				continue
			}
			if job.quiet {
				results = append(results, DeliveryResult{
					ChannelID:   ch.ID,
					ChannelName: ch.Name,
					Type:        ch.Type,
					OK:          true,
					Suppressed:  true,
				})
				continue
			}
			results = append(results, e.send(ctx, ch, job.ev))
		}
		job.ev.ChannelResults = results
		emitted = append(emitted, job.ev)
		e.appendEvent(job.ev)
	}
	return emitted, nil
}

// TestChannel sends a synthetic test alert to a configured channel.
func (e *Engine) TestChannel(ctx context.Context, channelID string) (DeliveryResult, error) {
	e.mu.Lock()
	var target *Channel
	for i := range e.channels {
		if e.channels[i].ID == channelID {
			cp := e.channels[i]
			target = &cp
			break
		}
	}
	e.mu.Unlock()
	if target == nil {
		return DeliveryResult{}, ErrNotFound
	}
	ev := Event{
		ID:        "test-" + randID(),
		RuleID:    "test",
		RuleName:  "Keel 通知渠道测试",
		RuleType:  "test",
		Status:    "firing",
		Severity:  "info",
		Message:   "这是一条来自 Keel 的告警通道连通性测试消息。",
		Timestamp: e.now().UTC(),
	}
	res := e.send(ctx, *target, ev)
	return res, nil
}

func (e *Engine) send(ctx context.Context, ch Channel, ev Event) DeliveryResult {
	res := DeliveryResult{
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		Type:        ch.Type,
	}
	secret := ""
	if ch.SecretKey != "" && e.secrets != nil {
		if s, err := e.secrets(ch.SecretKey); err == nil {
			secret = s
		}
	}

	var targetURL string
	var body []byte
	var err error
	contentType := "application/json"
	text := formatTextMessage(ev)
	title := formatTitle(ev)

	switch ch.Type {
	case ChannelWebhook:
		targetURL = ch.TargetURL
		body, err = json.Marshal(ev)
	case ChannelSlack:
		targetURL = ch.TargetURL
		body, err = json.Marshal(map[string]string{"text": text})
	case ChannelDiscord:
		targetURL = ch.TargetURL
		body, err = json.Marshal(map[string]string{"content": text})
	case ChannelTelegram:
		if secret == "" {
			res.Error = "telegram bot token secret is missing"
			return res
		}
		if ch.TargetURL != "" {
			targetURL = ch.TargetURL
		} else {
			targetURL = fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", secret)
		}
		body, err = json.Marshal(map[string]string{
			"chat_id": ch.ChatID,
			"text":    text,
		})
	case ChannelDingTalk:
		targetURL = ch.TargetURL
		if secret != "" {
			ts := strconv.FormatInt(e.now().UTC().UnixMilli(), 10)
			targetURL, err = appendDingTalkSign(targetURL, ts, secret)
		}
		if err == nil {
			body, err = json.Marshal(map[string]any{
				"msgtype": "text",
				"text":    map[string]string{"content": text},
			})
		}
	case ChannelFeishu:
		targetURL = ch.TargetURL
		payload := map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": text},
		}
		if secret != "" {
			ts := strconv.FormatInt(e.now().UTC().Unix(), 10)
			payload["timestamp"] = ts
			payload["sign"] = signFeishu(ts, secret)
		}
		body, err = json.Marshal(payload)
	case ChannelWeCom:
		targetURL = ch.TargetURL
		body, err = json.Marshal(map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]string{"content": formatMarkdownMessage(ev)},
		})
	case ChannelBark:
		targetURL = ch.TargetURL
		msgBody := ev.Message
		if msgBody == "" {
			msgBody = text
		}
		body, err = json.Marshal(map[string]string{
			"title": title,
			"body":  msgBody,
			"group": "keel",
			"level": barkLevel(ev),
		})
	case ChannelNtfy:
		targetURL = ch.TargetURL
		contentType = "text/plain; charset=utf-8"
		body = []byte(text)
	default:
		res.Error = fmt.Sprintf("unsupported channel type %q", ch.Type)
		return res
	}
	if err != nil {
		res.Error = redactSecret(err.Error(), secret)
		return res
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		res.Error = redactSecret(err.Error(), secret)
		return res
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "Keel-Alerts/1.0")
	switch ch.Type {
	case ChannelWebhook:
		req.Header.Set("X-Keel-Event", "alert")
		if secret != "" {
			req.Header.Set("X-Keel-Signature", SignPayload(body, secret))
		}
	case ChannelBark:
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
	case ChannelNtfy:
		req.Header.Set("Title", sanitizeHeaderValue(title))
		req.Header.Set("Priority", ntfyPriority(ev))
		req.Header.Set("Tags", ntfyTags(ev))
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
	}

	resp, err := e.client.Do(req)
	if err != nil {
		res.Error = redactSecret(err.Error(), secret)
		return res
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody))
	res.StatusCode = resp.StatusCode
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if pErr := checkProviderResponse(ch.Type, respBody, secret); pErr != "" {
			res.Error = pErr
			return res
		}
		res.OK = true
		return res
	}
	res.Error = fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode)
	return res
}

// SignPayload returns "sha256=<hex>" HMAC-SHA256 signature for webhook payloads.
func SignPayload(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func signDingTalk(timestamp, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "\n" + secret))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func appendDingTalkSign(rawURL, timestamp, secret string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("timestamp", timestamp)
	q.Set("sign", signDingTalk(timestamp, secret))
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func signFeishu(timestamp, secret string) string {
	mac := hmac.New(sha256.New, []byte(timestamp+"\n"+secret))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func checkProviderResponse(chType string, body []byte, secret string) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	switch chType {
	case ChannelDingTalk, ChannelWeCom:
		var r struct {
			ErrCode int    `json:"errcode"`
			ErrMsg  string `json:"errmsg"`
		}
		if json.Unmarshal(trimmed, &r) == nil && r.ErrCode != 0 {
			return fmt.Sprintf("%s error %d: %s", chType, r.ErrCode, redactSecret(r.ErrMsg, secret))
		}
	case ChannelFeishu:
		var r struct {
			Code          int    `json:"code"`
			Msg           string `json:"msg"`
			StatusCode    int    `json:"StatusCode"`
			StatusMessage string `json:"StatusMessage"`
		}
		if json.Unmarshal(trimmed, &r) == nil {
			if r.Code != 0 {
				return fmt.Sprintf("feishu error %d: %s", r.Code, redactSecret(r.Msg, secret))
			}
			if r.StatusCode != 0 {
				return fmt.Sprintf("feishu error %d: %s", r.StatusCode, redactSecret(r.StatusMessage, secret))
			}
		}
	case ChannelBark:
		var r struct {
			Code    *int   `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(trimmed, &r) == nil && r.Code != nil && *r.Code != 0 && (*r.Code < 200 || *r.Code >= 300) {
			return fmt.Sprintf("bark error %d: %s", *r.Code, redactSecret(r.Message, secret))
		}
	}
	return ""
}

func (e *Engine) appendEvent(ev Event) {
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if fi, err := os.Stat(e.eventsPath()); err == nil && fi.Size() >= maxEventsFileBytes {
		if os.Rename(e.eventsPath(), e.eventsPath()+".1") == nil {
			e.recentHead = 0
			e.recentCount = 0
			e.recentHasAll = true
		}
	}
	f, err := os.OpenFile(e.eventsPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, wErr := f.Write(append(b, '\n'))
	_ = f.Close()
	if wErr != nil {
		return
	}
	e.pushRecentLocked(ev)
	e.eventsGen.Add(1)
}

func (e *Engine) hasSecret(key string) bool {
	if key == "" || e.secrets == nil {
		return false
	}
	v, err := e.secrets(key)
	return err == nil && v != ""
}

func evalCondition(r Rule, snap Snapshot) (triggered bool, value float64, msg string) {
	switch r.Type {
	case TypeCPUHigh:
		return snap.CPU >= r.Threshold, snap.CPU, fmt.Sprintf("%s: CPU %.1f%% >= %.1f%%", r.Name, snap.CPU, r.Threshold)
	case TypeMemHigh:
		return snap.Mem >= r.Threshold, snap.Mem, fmt.Sprintf("%s: 内存 %.1f%% >= %.1f%%", r.Name, snap.Mem, r.Threshold)
	case TypeDiskHigh:
		return snap.Disk >= r.Threshold, snap.Disk, fmt.Sprintf("%s: 磁盘 %.1f%% >= %.1f%%", r.Name, snap.Disk, r.Threshold)
	case TypeInodeHigh:
		return snap.Inode >= r.Threshold, snap.Inode, fmt.Sprintf("%s: Inode %.1f%% >= %.1f%%", r.Name, snap.Inode, r.Threshold)
	case TypeServiceDown:
		if r.Target != "" {
			for _, s := range snap.DownServices {
				if s == r.Target {
					return true, 1, fmt.Sprintf("%s: 服务 %s 异常/停止", r.Name, s)
				}
			}
			return false, 0, ""
		}
		if len(snap.DownServices) > 0 {
			return true, float64(len(snap.DownServices)), fmt.Sprintf("%s: %d 个服务异常 (%s)", r.Name, len(snap.DownServices), strings.Join(snap.DownServices, ", "))
		}
		return false, 0, ""
	case TypeCertExpiring:
		thr := int(r.Threshold)
		if thr <= 0 {
			thr = 30
		}
		var hits []string
		minDays := 0
		for target, days := range snap.ExpiringCerts {
			if r.Target != "" && r.Target != target {
				continue
			}
			if days <= thr {
				if len(hits) == 0 || days < minDays {
					minDays = days
				}
				hits = append(hits, fmt.Sprintf("%s(%dd)", target, days))
			}
		}
		if len(hits) > 0 {
			return true, float64(minDays), fmt.Sprintf("%s: 证书即将过期 %s", r.Name, strings.Join(hits, ", "))
		}
		return false, 0, ""
	case TypeDriftDetected:
		thr := int(r.Threshold)
		if thr <= 0 {
			thr = 1
		}
		if snap.DriftCount >= thr {
			return true, float64(snap.DriftCount), fmt.Sprintf("%s: 检测到 %d 处配置漂移", r.Name, snap.DriftCount)
		}
		return false, float64(snap.DriftCount), ""
	case TypeBackupFailed:
		if snap.BackupFailed {
			return true, 1, fmt.Sprintf("%s: 最近一次备份任务失败", r.Name)
		}
		return false, 0, ""
	case TypeProbeDown:
		target := strings.TrimSpace(r.Target)
		if target != "" && target != "*" {
			for _, p := range snap.DownProbes {
				if p == target {
					return true, 1, fmt.Sprintf("%s: probe %s is down", r.Name, p)
				}
			}
			return false, 0, ""
		}
		if len(snap.DownProbes) > 0 {
			return true, float64(len(snap.DownProbes)), fmt.Sprintf("%s: %d probe(s) down (%s)", r.Name, len(snap.DownProbes), strings.Join(snap.DownProbes, ", "))
		}
		return false, 0, ""
	default:
		return false, 0, ""
	}
}

// ValidateRule checks rule fields and applies sensible defaults.
func ValidateRule(r *Rule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return errors.New("rule name is required")
	}
	switch r.Type {
	case TypeCPUHigh, TypeMemHigh, TypeDiskHigh, TypeInodeHigh,
		TypeServiceDown, TypeCertExpiring, TypeDriftDetected, TypeBackupFailed, TypeProbeDown:
	default:
		return fmt.Errorf("unsupported rule type %q", r.Type)
	}
	if r.Severity == "" {
		r.Severity = "warning"
	}
	switch r.Severity {
	case "critical", "warning", "info":
	default:
		return fmt.Errorf("invalid severity %q", r.Severity)
	}
	if r.ForSeconds < 0 {
		return errors.New("for_seconds cannot be negative")
	}
	if r.CooldownMinutes < 0 {
		return errors.New("cooldown_minutes cannot be negative")
	}
	if r.QuietHours != "" {
		if err := ValidateQuietHours(r.QuietHours); err != nil {
			return err
		}
	}
	return nil
}

// ValidateChannel checks channel fields without requiring plaintext secrets.
func ValidateChannel(c *Channel) error {
	c.Name = strings.TrimSpace(c.Name)
	if c.Name == "" {
		return errors.New("channel name is required")
	}
	switch c.Type {
	case ChannelWebhook, ChannelSlack, ChannelDiscord,
		ChannelDingTalk, ChannelFeishu, ChannelWeCom,
		ChannelBark, ChannelNtfy:
		c.TargetURL = strings.TrimSpace(c.TargetURL)
		if !strings.HasPrefix(c.TargetURL, "https://") && !strings.HasPrefix(c.TargetURL, "http://") {
			return errors.New("channel target_url must start with http:// or https://")
		}
	case ChannelTelegram:
		if strings.TrimSpace(c.ChatID) == "" {
			return errors.New("telegram chat_id is required")
		}
		if c.TargetURL != "" && !strings.HasPrefix(c.TargetURL, "https://") && !strings.HasPrefix(c.TargetURL, "http://") {
			return errors.New("telegram target_url override must start with http:// or https://")
		}
	default:
		return fmt.Errorf("unsupported channel type %q", c.Type)
	}
	return nil
}

// ValidateQuietHours validates "HH:MM-HH:MM" 24-hour UTC quiet window syntax.
func ValidateQuietHours(expr string) error {
	parts := strings.Split(strings.TrimSpace(expr), "-")
	if len(parts) != 2 {
		return fmt.Errorf("quiet_hours must use HH:MM-HH:MM format (got %q)", expr)
	}
	if _, err := parseHHMM(parts[0]); err != nil {
		return err
	}
	if _, err := parseHHMM(parts[1]); err != nil {
		return err
	}
	return nil
}

// inQuietHours checks whether t falls inside the "HH:MM-HH:MM" window (supports overnight spans).
func inQuietHours(expr string, t time.Time) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	parts := strings.Split(expr, "-")
	if len(parts) != 2 {
		return false
	}
	start, err1 := parseHHMM(parts[0])
	end, err2 := parseHHMM(parts[1])
	if err1 != nil || err2 != nil || start == end {
		return false
	}
	cur := t.UTC().Hour()*60 + t.UTC().Minute()
	if start < end {
		return cur >= start && cur < end
	}
	// Overnight range, e.g. 22:00-07:00.
	return cur >= start || cur < end
}

func parseHHMM(s string) (int, error) {
	p := strings.Split(strings.TrimSpace(s), ":")
	if len(p) != 2 {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	h, err1 := strconv.Atoi(p[0])
	m, err2 := strconv.Atoi(p[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	return h*60 + m, nil
}

func pickChannels(m map[string]Channel, ids []string) []Channel {
	out := make([]Channel, 0, len(ids))
	for _, id := range ids {
		if ch, ok := m[id]; ok {
			out = append(out, ch)
		}
	}
	return out
}

func statusLabel(ev Event) string {
	if ev.Status == "resolved" {
		return "RESOLVED"
	}
	return "FIRING"
}

func formatTitle(ev Event) string {
	return fmt.Sprintf("[%s][%s] %s", statusLabel(ev), strings.ToUpper(ev.Severity), ev.RuleName)
}

func formatTextMessage(ev Event) string {
	return fmt.Sprintf("%s — %s", formatTitle(ev), ev.Message)
}

func formatMarkdownMessage(ev Event) string {
	return fmt.Sprintf("**%s**\n%s", formatTitle(ev), ev.Message)
}

func barkLevel(ev Event) string {
	if ev.Status == "resolved" {
		return "passive"
	}
	switch ev.Severity {
	case "critical":
		return "critical"
	case "warning":
		return "timeSensitive"
	default:
		return "active"
	}
}

func ntfyPriority(ev Event) string {
	if ev.Status == "resolved" {
		return "low"
	}
	switch ev.Severity {
	case "critical":
		return "urgent"
	case "warning":
		return "high"
	default:
		return "default"
	}
}

func ntfyTags(ev Event) string {
	if ev.Status == "resolved" {
		return "white_check_mark"
	}
	switch ev.Severity {
	case "critical":
		return "rotating_light"
	case "warning":
		return "warning"
	default:
		return "information_source"
	}
}

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func redactBotToken(s string) string {
	return botTokenRe.ReplaceAllString(s, "/bot[REDACTED]/")
}

func redactSecret(s, secret string) string {
	s = redactBotToken(s)
	s = signQueryRe.ReplaceAllString(s, `${1}[REDACTED]`)
	if secret != "" {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
		if esc := url.QueryEscape(secret); esc != "" && esc != secret {
			s = strings.ReplaceAll(s, esc, "[REDACTED]")
		}
	}
	return s
}

func randID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
