// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"mibee-steward/internal/agentupdate"
	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/version"
)

// Agent update service errors. Handlers map these to HTTP statuses.
var (
	ErrAgentNotFound                  = errors.New("agent not found")
	ErrAgentUpdateInProgress          = errors.New("an agent update or rollback is already in progress")
	ErrAgentCannotUpdate              = errors.New("agent cannot self-update")
	ErrAgentAlreadyCurrent            = errors.New("agent is already at the target version")
	ErrAgentManifestUnavailable       = errors.New("signed agent manifest unavailable")
	ErrAgentUpdatePolicyInvalid       = errors.New("invalid agent update policy")
	ErrAgentUpdateSettingsUnavailable = errors.New("settings overlay unavailable")
	ErrAgentArtifactNotFound          = errors.New("agent update artifact not found")
)

// AgentUpdateReconcilerState is the last reconciler pass snapshot.
type AgentUpdateReconcilerState struct {
	LastRunAt  string `json:"last_run_at,omitempty"`
	LastQueued int    `json:"last_queued"`
	LastError  string `json:"last_error,omitempty"`
	InFlight   int    `json:"in_flight"`
}

// AgentUpdateOverview is the policy/manifest/reconciler read model.
type AgentUpdateOverview struct {
	Policy                  config.AgentUpdatePolicy   `json:"policy"`
	Manifest                agentupdate.State          `json:"manifest"`
	RemoteOpsEnabled        bool                       `json:"remote_ops_enabled"`
	OfflineThresholdMinutes int                        `json:"offline_threshold_minutes"`
	Reconciler              AgentUpdateReconcilerState `json:"reconciler"`
}

// FleetAgentStatus is one enriched fleet-status row for the agents UI.
type FleetAgentStatus struct {
	AgentID            string    `json:"agent_id"`
	Version            string    `json:"version"`
	VersionNormalized  string    `json:"version_normalized"`
	VersionState       string    `json:"version_state"`
	MinVersionOK       bool      `json:"min_version_ok"`
	GoVersion          string    `json:"go_version"`
	Hostname           string    `json:"hostname"`
	UptimeSeconds      int64     `json:"uptime_seconds"`
	ClockOffsetSeconds float64   `json:"clock_offset_seconds"`
	ScansTotal         int64     `json:"scans_total"`
	FingerprintRev     string    `json:"fingerprint_rev"`
	SupportedModules   string    `json:"supported_modules"`
	SupportedCommands  string    `json:"supported_commands"`
	LastSourceIP       string    `json:"last_source_ip"`
	SntpOffsetMs       float64   `json:"sntp_offset_ms"`
	OS                 string    `json:"os"`
	Arch               string    `json:"arch"`
	InstallMode        string    `json:"install_mode"`
	UpdateCapable      bool      `json:"update_capable"`
	UpdateReason       string    `json:"update_reason"`
	UpdateInFlight     bool      `json:"update_in_flight"`
	LastReportAt       time.Time `json:"last_report_at"`
}

// FleetStatusEnvelope is the GET /api/v1/agents/status response.
type FleetStatusEnvelope struct {
	Agents           []FleetAgentStatus         `json:"agents"`
	Total            int                        `json:"total"`
	Policy           config.AgentUpdatePolicy   `json:"policy"`
	Manifest         agentupdate.State          `json:"manifest"`
	Reconciler       AgentUpdateReconcilerState `json:"reconciler"`
	RemoteOpsEnabled bool                       `json:"remote_ops_enabled"`
}

// AgentUpdateReconcileResult reports what one reconciler pass did.
type AgentUpdateReconcileResult struct {
	Queued   int `json:"queued"`
	InFlight int `json:"in_flight"`
}

// AgentUpdateService owns the desired-version policy, manual upgrade /
// rollback enqueueing and the background convergence reconciler.
type AgentUpdateService struct {
	queries      *db.Queries
	cmdSvc       *AgentCommandService
	manager      *agentupdate.Manager
	settings     *SettingsService
	basePolicy   config.AgentUpdatePolicy
	offlineAfter time.Duration
	remoteOps    bool
	cooldown     time.Duration
	now          func() time.Time
	kick         chan struct{}

	mu         sync.Mutex
	lastRun    time.Time
	lastQueued int
	lastErr    string
	inFlight   int
}

// NewAgentUpdateService builds the agent update service from startup config.
// settings may be nil (config-only mode: policy PUTs return 503).
func NewAgentUpdateService(
	queries *db.Queries,
	cmdSvc *AgentCommandService,
	manager *agentupdate.Manager,
	cfg *config.Config,
	settings *SettingsService,
	logger *slog.Logger,
) *AgentUpdateService {
	base := config.AgentFleetPolicyFromConfig(cfg)
	offlineMin := 10
	remoteOps := false
	if cfg != nil {
		if cfg.AgentFleet.OfflineThresholdMinutes > 0 {
			offlineMin = cfg.AgentFleet.OfflineThresholdMinutes
		}
		remoteOps = cfg.AgentFleet.RemoteOpsEnabled
	}
	return &AgentUpdateService{
		queries:      queries,
		cmdSvc:       cmdSvc,
		manager:      manager,
		settings:     settings,
		basePolicy:   base,
		offlineAfter: time.Duration(offlineMin) * time.Minute,
		remoteOps:    remoteOps,
		cooldown:     30 * time.Minute,
		now:          time.Now,
		kick:         make(chan struct{}, 1),
	}
}

// SetClock overrides the clock (tests).
func (s *AgentUpdateService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// EffectivePolicy merges the settings overlay over the startup config.
func (s *AgentUpdateService) EffectivePolicy() config.AgentUpdatePolicy {
	p := s.basePolicy
	if s.settings != nil {
		var stored config.AgentUpdatePolicy
		if s.settings.Get(SettingAgentFleetUpdatePolicy, &stored) {
			p = stored
		}
	}
	p.Normalize()
	return p
}

// MinAgentVersion returns the runtime minimum agent version ("" disables the
// gate). Wired into AgentCommandService.SetMinVersionSource.
func (s *AgentUpdateService) MinAgentVersion() string {
	return s.EffectivePolicy().MinAgentVersion
}

// ManifestState returns the current signed-manifest availability snapshot.
func (s *AgentUpdateService) ManifestState() agentupdate.State {
	if s.manager == nil {
		return agentupdate.State{Error: "agent update manager is not configured"}
	}
	return s.manager.State()
}

// Manifest returns the active signed manifest (nil when unavailable).
func (s *AgentUpdateService) Manifest() *agentupdate.Manifest {
	if s.manager == nil {
		return nil
	}
	return s.manager.Current()
}

// OpenArtifact opens the active manifest's artifact for os/arch for
// download by an authenticated agent.
func (s *AgentUpdateService) OpenArtifact(osName, arch string) (agentupdate.Artifact, io.ReadCloser, error) {
	if s.manager == nil || s.manager.Current() == nil {
		return agentupdate.Artifact{}, nil, ErrAgentManifestUnavailable
	}
	artifact, ok := s.manager.ArtifactFor(osName, arch)
	if !ok {
		return agentupdate.Artifact{}, nil, ErrAgentArtifactNotFound
	}
	rc, err := s.manager.OpenArtifact(artifact)
	if err != nil {
		return agentupdate.Artifact{}, nil, err
	}
	return artifact, rc, nil
}

// Overview returns policy + manifest + reconciler state.
func (s *AgentUpdateService) Overview() AgentUpdateOverview {
	s.mu.Lock()
	rec := AgentUpdateReconcilerState{
		LastQueued: s.lastQueued,
		LastError:  s.lastErr,
		InFlight:   s.inFlight,
	}
	if !s.lastRun.IsZero() {
		rec.LastRunAt = s.lastRun.UTC().Format(time.RFC3339)
	}
	s.mu.Unlock()
	offlineMin := int(s.offlineAfter / time.Minute)
	return AgentUpdateOverview{
		Policy:                  s.EffectivePolicy(),
		Manifest:                s.ManifestState(),
		RemoteOpsEnabled:        s.remoteOps,
		OfflineThresholdMinutes: offlineMin,
		Reconciler:              rec,
	}
}

// SetPolicy validates and persists the runtime policy overlay.
func (s *AgentUpdateService) SetPolicy(ctx context.Context, p config.AgentUpdatePolicy) (config.AgentUpdatePolicy, error) {
	p.Normalize()
	if err := p.Validate(); err != nil {
		return p, fmt.Errorf("%w: %v", ErrAgentUpdatePolicyInvalid, err)
	}
	if p.DesiredVersion != "" {
		if s.manager == nil {
			return p, fmt.Errorf("%w: agent update manager is not configured", ErrAgentManifestUnavailable)
		}
		m := s.manager.Current()
		if m == nil {
			st := s.manager.State()
			reason := st.Error
			if reason == "" {
				reason = "no signed manifest is loaded"
			}
			return p, fmt.Errorf("%w: %s", ErrAgentManifestUnavailable, reason)
		}
		if !version.Equal(m.Version, p.DesiredVersion) {
			return p, fmt.Errorf("%w: desired_version %s does not match the available signed manifest %s", ErrAgentUpdatePolicyInvalid, p.DesiredVersion, m.Version)
		}
		p.DesiredVersion = m.Version
	}
	if s.settings == nil {
		return p, ErrAgentUpdateSettingsUnavailable
	}
	if err := s.settings.Set(ctx, SettingAgentFleetUpdatePolicy, p); err != nil {
		return p, err
	}
	s.notify()
	return p, nil
}

func (s *AgentUpdateService) notify() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *AgentUpdateService) recordReconcile(at time.Time, queued int, errMsg string, inFlight int) {
	s.mu.Lock()
	s.lastRun = at
	s.lastQueued = queued
	s.lastErr = errMsg
	s.inFlight = inFlight
	s.mu.Unlock()
}

func (s *AgentUpdateService) setReconcileError(at time.Time, err error) {
	s.mu.Lock()
	s.lastRun = at
	s.lastQueued = 0
	s.lastErr = err.Error()
	s.mu.Unlock()
}

func supportsCommand(list, command string) bool {
	for _, part := range strings.Split(list, ",") {
		if strings.TrimSpace(part) == command {
			return true
		}
	}
	return false
}

func updateCommandPayload(manifest *agentupdate.Manifest, artifact agentupdate.Artifact) map[string]interface{} {
	compression := artifact.Compression
	if compression == "" {
		compression = "none"
	}
	return map[string]interface{}{
		"version":       manifest.Version,
		"os":            artifact.OS,
		"arch":          artifact.Arch,
		"filename":      artifact.Filename,
		"sha256":        artifact.SHA256,
		"size":          artifact.Size,
		"compression":   compression,
		"download_path": "/api/v1/agents/update/artifacts/" + artifact.OS + "/" + artifact.Arch,
	}
}

func (s *AgentUpdateService) loadAgentStatus(ctx context.Context, agentID string) (db.AgentStatus, error) {
	if strings.TrimSpace(agentID) == "" {
		return db.AgentStatus{}, ErrAgentIDRequired
	}
	if !s.remoteOps {
		return db.AgentStatus{}, ErrRemoteOpsDisabled
	}
	st, err := s.queries.GetAgentStatus(ctx, agentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.AgentStatus{}, fmt.Errorf("%w: %s", ErrAgentNotFound, agentID)
		}
		return db.AgentStatus{}, err
	}
	return st, nil
}

func (s *AgentUpdateService) ensureNoInFlight(ctx context.Context, agentID string) error {
	cmds, err := s.queries.ListInFlightAgentUpdateCommands(ctx)
	if err != nil {
		return err
	}
	for _, c := range cmds {
		if c.AgentID == agentID {
			return fmt.Errorf("%w for agent %s", ErrAgentUpdateInProgress, agentID)
		}
	}
	return nil
}

// Upgrade enqueues a signed-manifest update for one agent.
func (s *AgentUpdateService) Upgrade(ctx context.Context, agentID string) (db.AgentCommand, error) {
	st, err := s.loadAgentStatus(ctx, agentID)
	if err != nil {
		return db.AgentCommand{}, err
	}
	if st.UpdateCapable != 1 {
		reason := strings.TrimSpace(st.UpdateReason)
		if reason == "" {
			reason = "agent binary directory is not writable; update manually via the package manager"
		}
		return db.AgentCommand{}, fmt.Errorf("%w: %s", ErrAgentCannotUpdate, reason)
	}
	if !supportsCommand(st.SupportedCommands, "agent-update") {
		return db.AgentCommand{}, fmt.Errorf("%w: agent does not advertise agent-update support", ErrAgentCannotUpdate)
	}
	m := s.Manifest()
	if m == nil {
		stt := s.ManifestState()
		reason := stt.Error
		if reason == "" {
			reason = "no signed manifest is loaded"
		}
		return db.AgentCommand{}, fmt.Errorf("%w: %s", ErrAgentManifestUnavailable, reason)
	}
	if version.Equal(st.Version, m.Version) {
		return db.AgentCommand{}, fmt.Errorf("%w: %s", ErrAgentAlreadyCurrent, m.Version)
	}
	artifact, ok := m.LookupArtifact(st.Os, st.Arch)
	if !ok {
		return db.AgentCommand{}, fmt.Errorf("%w: manifest %s has no artifact for %s/%s", ErrAgentCannotUpdate, m.Version, st.Os, st.Arch)
	}
	if err := s.ensureNoInFlight(ctx, agentID); err != nil {
		return db.AgentCommand{}, err
	}
	row, err := s.cmdSvc.Enqueue(ctx, agentID, "agent-update", updateCommandPayload(m, artifact))
	if err != nil {
		return db.AgentCommand{}, err
	}
	s.notify()
	return row, nil
}

// Rollback enqueues a rollback to the agent's locally retained previous binary
// and database backup. Center cannot supply arbitrary historical versions.
func (s *AgentUpdateService) Rollback(ctx context.Context, agentID string) (db.AgentCommand, error) {
	st, err := s.loadAgentStatus(ctx, agentID)
	if err != nil {
		return db.AgentCommand{}, err
	}
	if st.UpdateCapable != 1 {
		reason := strings.TrimSpace(st.UpdateReason)
		if reason == "" {
			reason = "agent binary directory is not writable; manage rollback via the package manager"
		}
		return db.AgentCommand{}, fmt.Errorf("%w: %s", ErrAgentCannotUpdate, reason)
	}
	if !supportsCommand(st.SupportedCommands, "agent-rollback") {
		return db.AgentCommand{}, fmt.Errorf("%w: agent does not advertise agent-rollback support", ErrAgentCannotUpdate)
	}
	if err := s.ensureNoInFlight(ctx, agentID); err != nil {
		return db.AgentCommand{}, err
	}
	row, err := s.cmdSvc.Enqueue(ctx, agentID, "agent-rollback", map[string]interface{}{
		"from_version": version.Normalize(st.Version),
	})
	if err != nil {
		return db.AgentCommand{}, err
	}
	s.notify()
	return row, nil
}

// Reconcile performs one convergence pass: enqueue updates for outdated
// eligible online agents up to the policy batch concurrency.
func (s *AgentUpdateService) Reconcile(ctx context.Context) (AgentUpdateReconcileResult, error) {
	now := s.now().UTC()
	result := AgentUpdateReconcileResult{}
	policy := s.EffectivePolicy()
	if !policy.AutoConverge || policy.DesiredVersion == "" {
		s.recordReconcile(now, 0, "", 0)
		return result, nil
	}
	fail := func(err error) (AgentUpdateReconcileResult, error) {
		s.setReconcileError(now, err)
		return result, err
	}
	if !s.remoteOps {
		return fail(ErrRemoteOpsDisabled)
	}
	if s.manager == nil {
		return fail(ErrAgentManifestUnavailable)
	}
	m := s.manager.Current()
	if m == nil {
		st := s.manager.State()
		reason := st.Error
		if reason == "" {
			reason = "no signed manifest is loaded"
		}
		return fail(fmt.Errorf("%w: %s", ErrAgentManifestUnavailable, reason))
	}
	if !version.Equal(m.Version, policy.DesiredVersion) {
		return fail(fmt.Errorf("%w: desired_version %s does not match available manifest %s", ErrAgentUpdatePolicyInvalid, policy.DesiredVersion, m.Version))
	}
	inFlight, err := s.queries.ListInFlightAgentUpdateCommands(ctx)
	if err != nil {
		return fail(err)
	}
	inFlightByAgent := make(map[string]bool, len(inFlight))
	for _, c := range inFlight {
		inFlightByAgent[c.AgentID] = true
	}
	total := len(inFlight)
	latest, err := s.queries.ListLatestAgentUpdateCommands(ctx)
	if err != nil {
		return fail(err)
	}
	latestByAgent := make(map[string]db.ListLatestAgentUpdateCommandsRow, len(latest))
	for _, c := range latest {
		latestByAgent[c.AgentID] = c
	}
	agents, err := s.queries.ListAgentStatus(ctx)
	if err != nil {
		return fail(err)
	}
	target := m.Version
	var lastErr string
	for _, a := range agents {
		if total >= policy.BatchSize {
			break
		}
		if inFlightByAgent[a.AgentID] {
			continue
		}
		if a.UpdateCapable != 1 {
			continue
		}
		if !supportsCommand(a.SupportedCommands, "agent-update") {
			continue
		}
		if now.Sub(a.LastReportAt) > s.offlineAfter {
			continue
		}
		if version.Compare(a.Version, target) >= 0 {
			continue
		}
		artifact, ok := m.LookupArtifact(a.Os, a.Arch)
		if !ok {
			continue
		}
		if c, ok := latestByAgent[a.AgentID]; ok && (c.Status == "done" || c.Status == "failed") {
			if now.Sub(c.CreatedAt) < s.cooldown {
				continue
			}
		}
		if _, err := s.cmdSvc.Enqueue(ctx, a.AgentID, "agent-update", updateCommandPayload(m, artifact)); err != nil {
			lastErr = err.Error()
			slog.Warn("agent update reconcile: enqueue failed", "agent_id", a.AgentID, "error", err)
			continue
		}
		total++
		result.Queued++
		inFlightByAgent[a.AgentID] = true
	}
	result.InFlight = total
	s.recordReconcile(now, result.Queued, lastErr, total)
	return result, nil
}

// RunLoop reconciles periodically until ctx ends. interval <= 0 defaults to
// 30 seconds. Policy changes kick an immediate pass.
func (s *AgentUpdateService) RunLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	tick := func() {
		if _, err := s.Reconcile(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("agent update reconciler", "error", err)
		}
	}
	tick()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		case <-s.kick:
			tick()
		}
	}
}

// FleetStatus returns enriched fleet rows plus policy/manifest/reconciler
// state for the agents UI.
func (s *AgentUpdateService) FleetStatus(ctx context.Context) (FleetStatusEnvelope, error) {
	rows, err := s.queries.ListAgentStatus(ctx)
	if err != nil {
		return FleetStatusEnvelope{}, err
	}
	policy := s.EffectivePolicy()
	ov := s.Overview()
	target := policy.DesiredVersion
	if ov.Manifest.Available && ov.Manifest.Version != "" {
		target = ov.Manifest.Version
	}
	inFlight, err := s.queries.ListInFlightAgentUpdateCommands(ctx)
	if err != nil {
		inFlight = nil
	}
	inFlightByAgent := make(map[string]bool, len(inFlight))
	for _, c := range inFlight {
		inFlightByAgent[c.AgentID] = true
	}
	agents := make([]FleetAgentStatus, 0, len(rows))
	for _, r := range rows {
		norm := version.Normalize(r.Version)
		state := "unknown"
		if target != "" && !version.IsDev(r.Version) {
			switch {
			case version.Compare(r.Version, target) < 0:
				state = "outdated"
			case version.Compare(r.Version, target) > 0:
				state = "ahead"
			default:
				state = "current"
			}
		}
		minOK := policy.MinAgentVersion == "" || version.AtLeast(r.Version, policy.MinAgentVersion)
		agents = append(agents, FleetAgentStatus{
			AgentID:            r.AgentID,
			Version:            r.Version,
			VersionNormalized:  norm,
			VersionState:       state,
			MinVersionOK:       minOK,
			GoVersion:          r.GoVersion,
			Hostname:           r.Hostname,
			UptimeSeconds:      r.UptimeSeconds,
			ClockOffsetSeconds: r.ClockOffsetSeconds,
			ScansTotal:         r.ScansTotal,
			FingerprintRev:     r.FingerprintRev,
			SupportedModules:   r.SupportedModules,
			SupportedCommands:  r.SupportedCommands,
			LastSourceIP:       r.LastSourceIp,
			SntpOffsetMs:       r.SntpOffsetMs,
			OS:                 r.Os,
			Arch:               r.Arch,
			InstallMode:        r.InstallMode,
			UpdateCapable:      r.UpdateCapable == 1,
			UpdateReason:       r.UpdateReason,
			UpdateInFlight:     inFlightByAgent[r.AgentID],
			LastReportAt:       r.LastReportAt,
		})
	}
	return FleetStatusEnvelope{
		Agents:           agents,
		Total:            len(agents),
		Policy:           policy,
		Manifest:         ov.Manifest,
		Reconciler:       ov.Reconciler,
		RemoteOpsEnabled: ov.RemoteOpsEnabled,
	}, nil
}
