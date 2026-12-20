package server

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Bistutu/keel/internal/acme"
	"github.com/Bistutu/keel/internal/model"
)

const (
	acmeAutoRenewConfigRel      = "acme/auto_renew.json"
	defaultACMEAutoRenewEnabled = true
	defaultACMEAutoRenewDays    = 30
	defaultACMEIntervalHours    = 24
	minACMEAutoRenewDays        = 1
	maxACMEAutoRenewDays        = 90
	minACMEIntervalHours        = 1
	maxACMEIntervalHours        = 168
	defaultACMELoopTick         = time.Hour
	defaultACMEStartupDelay     = 10 * time.Second
	defaultACMERunTimeout       = 5 * time.Minute
)

// ACMEAutoRenewConfig stores the lightweight scheduler settings and last-run
// summary in acme/auto_renew.json without altering model.Settings.
type ACMEAutoRenewConfig struct {
	Enabled       bool   `json:"enabled"`
	WithinDays    int    `json:"within_days"`
	IntervalHours int    `json:"interval_hours"`
	LastRunAt     string `json:"last_run_at"`
	LastSummary   string `json:"last_summary"`
}

func defaultACMEAutoRenewConfig() ACMEAutoRenewConfig {
	return ACMEAutoRenewConfig{
		Enabled:       defaultACMEAutoRenewEnabled,
		WithinDays:    defaultACMEAutoRenewDays,
		IntervalHours: defaultACMEIntervalHours,
		LastRunAt:     "",
		LastSummary:   "",
	}
}

func validateACMEAutoRenewConfig(cfg ACMEAutoRenewConfig) error {
	if cfg.WithinDays < minACMEAutoRenewDays || cfg.WithinDays > maxACMEAutoRenewDays {
		return fmt.Errorf("within_days must be between %d and %d", minACMEAutoRenewDays, maxACMEAutoRenewDays)
	}
	if cfg.IntervalHours < minACMEIntervalHours || cfg.IntervalHours > maxACMEIntervalHours {
		return fmt.Errorf("interval_hours must be between %d and %d", minACMEIntervalHours, maxACMEIntervalHours)
	}
	return nil
}

func (s *Server) loadACMEAutoRenewConfig() ACMEAutoRenewConfig {
	if s == nil || s.store == nil {
		return defaultACMEAutoRenewConfig()
	}
	s.acmeCfgMu.Lock()
	defer s.acmeCfgMu.Unlock()
	return s.loadACMEAutoRenewConfigLocked()
}

func (s *Server) loadACMEAutoRenewConfigLocked() ACMEAutoRenewConfig {
	cfg := defaultACMEAutoRenewConfig()
	if s == nil || s.store == nil {
		return cfg
	}
	raw, err := s.store.ReadPrivate(acmeAutoRenewConfigRel)
	if err != nil {
		return cfg
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return defaultACMEAutoRenewConfig()
	}
	if cfg.WithinDays < minACMEAutoRenewDays || cfg.WithinDays > maxACMEAutoRenewDays {
		cfg.WithinDays = defaultACMEAutoRenewDays
	}
	if cfg.IntervalHours < minACMEIntervalHours || cfg.IntervalHours > maxACMEIntervalHours {
		cfg.IntervalHours = defaultACMEIntervalHours
	}
	return cfg
}

func (s *Server) saveACMEAutoRenewConfigLocked(cfg ACMEAutoRenewConfig) error {
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return s.store.WritePrivate(acmeAutoRenewConfigRel, string(raw)+"\n")
}

// startACMELoop launches a bounded background goroutine that periodically checks
// whether due ACME orders need renewal until stopACMELoop is called.
func (s *Server) startACMELoop() {
	if s == nil || s.acme == nil || s.store == nil {
		return
	}
	tick := s.acmeTickInterval
	if tick <= 0 {
		tick = defaultACMELoopTick
	}
	delay := s.acmeStartDelay
	if delay == 0 {
		delay = defaultACMEStartupDelay
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.acmeCancel = cancel
	s.acmeWG.Add(1)
	go func() {
		defer s.acmeWG.Done()
		if delay > 0 {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				_, _ = s.runACMEAutoRenewOnce(ctx)
			}
		} else {
			if ctx.Err() != nil {
				return
			}
			_, _ = s.runACMEAutoRenewOnce(ctx)
		}
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.runACMEAutoRenewOnce(ctx)
			}
		}
	}()
}

// stopACMELoop cancels the ACME auto-renewal loop and waits for it to exit.
// It must be called before closing s.store.
func (s *Server) stopACMELoop() {
	if s == nil {
		return
	}
	s.acmeStopOnce.Do(func() {
		if s.acmeCancel != nil {
			s.acmeCancel()
		}
	})
	s.acmeWG.Wait()
}

// runACMEAutoRenewOnce performs a single non-overlapping auto-renewal check.
// It skips silently when disabled or when last_run_at + interval_hours has not elapsed.
func (s *Server) runACMEAutoRenewOnce(ctx context.Context) ([]acme.RenewResult, error) {
	if s == nil || s.acme == nil || s.store == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !s.acmeRunMu.TryLock() {
		return nil, nil
	}
	defer s.acmeRunMu.Unlock()

	now := time.Now().UTC()
	s.acmeCfgMu.Lock()
	cfg := s.loadACMEAutoRenewConfigLocked()
	s.acmeCfgMu.Unlock()

	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.LastRunAt != "" {
		if lastRun, err := time.Parse(time.RFC3339Nano, cfg.LastRunAt); err == nil {
			elapsed := now.Sub(lastRun)
			if elapsed >= 0 && elapsed < time.Duration(cfg.IntervalHours)*time.Hour {
				return nil, nil
			}
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, defaultACMERunTimeout)
	defer cancel()
	results, err := s.acme.RenewDue(runCtx, cfg.WithinDays)
	if ctx.Err() != nil && len(results) == 0 && err == nil {
		return results, ctx.Err()
	}

	renewed, manual, failed := 0, 0, 0
	for _, rr := range results {
		switch {
		case rr.Renewed:
			renewed++
		case rr.Status == "manual_action_required":
			manual++
		default:
			failed++
		}
	}
	var summary string
	switch {
	case err != nil:
		summary = "error: " + err.Error()
	case len(results) == 0:
		summary = "no orders due for renewal"
	default:
		summary = fmt.Sprintf("checked %d due order(s): %d renewed, %d manual, %d failed", len(results), renewed, manual, failed)
	}

	s.acmeCfgMu.Lock()
	updated := s.loadACMEAutoRenewConfigLocked()
	updated.LastRunAt = time.Now().UTC().Format(time.RFC3339)
	updated.LastSummary = summary
	_ = s.saveACMEAutoRenewConfigLocked(updated)
	s.acmeCfgMu.Unlock()

	if err != nil || renewed > 0 || failed > 0 {
		status := "ok"
		if err != nil || (failed > 0 && renewed == 0) {
			status = "error"
		}
		_ = s.store.AppendAudit(model.AuditEvent{
			Actor:   "system",
			Source:  "scheduler",
			Action:  "acme.auto_renew",
			Target:  fmt.Sprintf("within_%dd", cfg.WithinDays),
			Status:  status,
			Summary: summary,
		})
	}
	return results, err
}
