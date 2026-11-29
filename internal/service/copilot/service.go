// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package copilot

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"mibee-steward/internal/config"
	"mibee-steward/internal/domain"
	settingsvc "mibee-steward/internal/service"
	"mibee-steward/internal/service/diagnostics"
)

var (
	ErrDisabled      = errors.New("copilot is disabled")
	ErrNotConfigured = errors.New("copilot provider is not configured")
	ErrQuota         = errors.New("copilot daily budget exhausted")
	ErrBusy          = errors.New("copilot explanation already in progress for this device")
)

type runtimeState struct {
	cfg        config.CopilotConfig
	provider   Provider
	sem        chan struct{}
	configured bool
	source     string
}

type ExplainResult struct {
	Explanation  domain.CopilotExplanation
	EvidenceHash string
	InputTokens  int
	Duration     time.Duration
}

type Service struct {
	db        *sql.DB
	base      config.CopilotConfig
	settings  *settingsvc.SettingsService
	diagnoses *diagnostics.Service
	now       func() time.Time

	mu       sync.RWMutex
	runtime  *runtimeState
	inFlight sync.Map
}

func NewService(db *sql.DB, cfg config.CopilotConfig, settings *settingsvc.SettingsService) *Service {
	config.NormalizeCopilot(&cfg)
	s := &Service{
		db: db, base: cfg, settings: settings,
		diagnoses: diagnostics.NewService(db), now: time.Now,
	}
	s.reload()
	if settings != nil {
		settings.SetSubscriber(settingsvc.SettingCopilot, func(json.RawMessage) { s.reload() })
	}
	return s
}

// Reload resolves overlay > config and constructs a provider only when enabled.
// A malformed overlay fails closed instead of silently re-enabling YAML AI.
func (s *Service) Reload() { s.reload() }

func (s *Service) reload() {
	cfg := s.base
	source := "config"
	malformed := false
	if s.settings != nil && s.settings.Has(settingsvc.SettingCopilot) {
		source = "overlay"
		var policy config.CopilotPolicy
		if !s.settings.Get(settingsvc.SettingCopilot, &policy) {
			malformed = true
			cfg.Enabled = false
		} else {
			cfg = policy.Apply(cfg)
		}
	}
	config.NormalizeCopilot(&cfg)
	state := &runtimeState{cfg: cfg, source: source}
	if !malformed {
		if err := config.ValidateCopilot(cfg); err == nil && cfg.Enabled {
			if provider, providerErr := NewOpenAIProvider(cfg); providerErr == nil {
				state.provider = provider
				state.configured = true
				state.sem = make(chan struct{}, cfg.MaxConcurrency)
			}
		}
	}
	s.mu.Lock()
	s.runtime = state
	s.mu.Unlock()
}

func (s *Service) snapshot() *runtimeState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.runtime
}

func (s *Service) Effective() (config.CopilotConfig, bool, string) {
	state := s.snapshot()
	return state.cfg, state.configured, state.source
}

// ValidatePolicy applies a secret-free overlay to the startup config (which is
// the only API-key source) before the settings handler persists it.
func (s *Service) ValidatePolicy(policy config.CopilotPolicy) error {
	return config.ValidateCopilot(policy.Apply(s.base))
}

func (s *Service) Status() domain.CopilotStatus {
	state := s.snapshot()
	return domain.CopilotStatus{
		Enabled:        state.cfg.Enabled && state.configured,
		Configured:     state.configured,
		ProviderModel:  state.cfg.Provider.Model,
		TimeoutSeconds: state.cfg.TimeoutSeconds,
	}
}

func (s *Service) ExplainDiagnosis(ctx context.Context, deviceID int64, locale string) (ExplainResult, error) {
	state := s.snapshot()
	if !state.cfg.Enabled {
		return ExplainResult{}, ErrDisabled
	}
	if !state.configured || state.provider == nil {
		return ExplainResult{}, ErrNotConfigured
	}
	if _, loaded := s.inFlight.LoadOrStore(deviceID, struct{}{}); loaded {
		return ExplainResult{}, ErrBusy
	}
	defer s.inFlight.Delete(deviceID)

	timeout := time.Duration(state.cfg.TimeoutSeconds) * time.Second
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	started := s.now()

	select {
	case state.sem <- struct{}{}:
		defer func() { <-state.sem }()
	case <-requestCtx.Done():
		return ExplainResult{}, requestCtx.Err()
	}

	diagnosis, err := s.diagnoses.Diagnose(requestCtx, deviceID)
	if err != nil {
		return ExplainResult{}, err
	}
	prepared, err := PrepareDiagnosis(diagnosis, locale, started, state.cfg)
	if err != nil {
		return ExplainResult{}, err
	}
	reserved := prepared.InputTokens + state.cfg.MaxOutputTokens
	day := started.UTC().Format("2006-01-02")
	if err := s.reserve(requestCtx, day, reserved, state.cfg); err != nil {
		return ExplainResult{}, err
	}

	completion, providerErr := state.provider.Complete(requestCtx, prepared.Prompt)
	if providerErr != nil {
		if isDefiniteProviderRejection(providerErr) {
			_ = s.release(requestCtx, day, reserved)
		}
		return ExplainResult{}, providerErr
	}
	actual := completion.Usage.TotalTokens
	if actual < prepared.InputTokens {
		actual = prepared.InputTokens
	}
	// The explanation itself remains valid; a ledger settle failure is
	// observable through logs/audit and must not turn provider success into
	// a user-facing failure. The reservation stays charged conservatively.
	_ = s.settle(requestCtx, day, reserved, actual)
	explanation, err := ParseExplanation(completion.Content, preparedPayload(diagnosis, locale, started), state.cfg.Provider.Type, state.cfg.Provider.Model, started, completion.Usage)
	if err != nil {
		return ExplainResult{}, err
	}
	return ExplainResult{
		Explanation: explanation, EvidenceHash: prepared.PayloadHash,
		InputTokens: prepared.InputTokens, Duration: s.now().Sub(started),
	}, nil
}

// preparedPayload is reconstructed only for deterministic output validation.
// It contains the same typed allowlist and never retains the discarded map.
func preparedPayload(d *domain.DeviceNetworkDiagnosis, locale string, now time.Time) evidencePayload {
	cfg := config.CopilotConfig{MaxInputBytes: 1 << 20, MaxInputTokens: 1 << 20}
	prepared, _ := PrepareDiagnosis(d, locale, now, cfg)
	var payload evidencePayload
	_ = json.Unmarshal([]byte(prepared.Prompt.User), &payload)
	return payload
}

func isDefiniteProviderRejection(err error) bool {
	var providerErr *ProviderError
	if !errors.As(err, &providerErr) {
		return false
	}
	switch providerErr.Class {
	case "encode", "request":
		return true
	case "upstream_status":
		return providerErr.Status >= 400 && providerErr.Status < 500 && providerErr.Status != httpStatusTooManyRequests && providerErr.Status != httpStatusRequestTimeout
	default:
		return false
	}
}

const (
	httpStatusTooManyRequests = 429
	httpStatusRequestTimeout  = 408
)

func (s *Service) reserve(ctx context.Context, day string, tokens int, cfg config.CopilotConfig) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), `ROLLBACK`) }()
	var requests, used, reserved int
	if err := conn.QueryRowContext(ctx, `SELECT requests, tokens_used, tokens_reserved FROM copilot_daily_usage WHERE day=?`, day).Scan(&requests, &used, &reserved); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if requests >= cfg.MaxRequestsPerDay || used+reserved+tokens > cfg.MaxTokensPerDay {
		return ErrQuota
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO copilot_daily_usage(day, requests, tokens_used, tokens_reserved, updated_at)
		VALUES(?, 1, 0, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(day) DO UPDATE SET requests=requests+1, tokens_reserved=tokens_reserved+excluded.tokens_reserved, updated_at=CURRENT_TIMESTAMP`, day, tokens)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `COMMIT`)
	return err
}

func (s *Service) release(ctx context.Context, day string, tokens int) error {
	return s.adjust(context.WithoutCancel(ctx), day, -1, -tokens, 0)
}

func (s *Service) settle(ctx context.Context, day string, reserved, actual int) error {
	return s.adjust(context.WithoutCancel(ctx), day, 0, -reserved, actual)
}

func (s *Service) adjust(ctx context.Context, day string, requestDelta, reservedDelta, usedDelta int) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), `ROLLBACK`) }()
	_, err = conn.ExecContext(ctx, `UPDATE copilot_daily_usage SET
		requests=MAX(0, requests+?), tokens_reserved=MAX(0, tokens_reserved+?), tokens_used=tokens_used+?, updated_at=CURRENT_TIMESTAMP
		WHERE day=?`, requestDelta, reservedDelta, usedDelta, day)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `COMMIT`)
	return err
}

func (s *Service) Usage(ctx context.Context, day string) (requests, tokens int, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT requests, tokens_used+tokens_reserved FROM copilot_daily_usage WHERE day=?`, day).Scan(&requests, &tokens)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, nil
	}
	return requests, tokens, err
}
