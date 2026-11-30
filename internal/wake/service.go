// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package wake

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

// AgentEnqueuer is the slice of service.AgentCommandService the wake service
// needs. Keeping it an interface avoids an import cycle (the route layer owns
// both) and makes the dispatch path trivially fake-able in tests.
type AgentEnqueuer interface {
	Enqueue(ctx context.Context, agentID, command string, payload map[string]interface{}) (db.AgentCommand, error)
}

// AuditEntry is the wake service's audit projection. The routes layer adapts
// service.AuditRepository to AuditLogger.
type AuditEntry struct {
	UserID       *int64
	Action       string
	ResourceType string
	ResourceID   string
	IPAddress    string
	UserAgent    string
	Details      string
}

// AuditLogger writes an audit row. Nil is allowed (tests / degraded mode).
type AuditLogger interface {
	Log(ctx context.Context, entry AuditEntry)
}

// Service owns the wake action state machine, sender resolution, verification
// loop, and cron scheduler.
type Service struct {
	db       *sql.DB
	q        *db.Queries
	cfg      config.WakeConfig
	agent    AgentEnqueuer
	local    LocalSender
	auditLog AuditLogger
	logger   *slog.Logger
	now      func() time.Time

	startOnce sync.Once
	stopOnce  sync.Once
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

// NewService constructs the wake service and ensures the additive schema is
// present. A nil logger falls back to slog.Default; a nil audit logger simply
// disables audit writes (the route wiring normally supplies one).
func NewService(ctx context.Context, dbConn *sql.DB, cfg config.WakeConfig, agent AgentEnqueuer, audit AuditLogger, logger *slog.Logger) (*Service, error) {
	if dbConn == nil {
		return nil, errors.New("wake: nil database")
	}
	if err := EnsureSchema(ctx, dbConn); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	cfg = normalizeConfig(cfg)
	return &Service{
		db:       dbConn,
		q:        db.New(dbConn),
		cfg:      cfg,
		agent:    agent,
		local:    SystemLocalSender{},
		auditLog: audit,
		logger:   logger,
		now:      func() time.Time { return time.Now().UTC() },
		stopCh:   make(chan struct{}),
	}, nil
}

// normalizeConfig mirrors config.normalizeWake for callers that construct the
// service directly (tests, embedders) without going through config.Load.
func normalizeConfig(c config.WakeConfig) config.WakeConfig {
	if c.DefaultPort <= 0 {
		c.DefaultPort = 9
	}
	if c.Repeat <= 0 {
		c.Repeat = 3
	}
	if c.CooldownSeconds <= 0 {
		c.CooldownSeconds = 30
	}
	if c.VerifyTimeoutSeconds <= 0 {
		c.VerifyTimeoutSeconds = 300
	}
	if c.AgentStaleSeconds <= 0 {
		c.AgentStaleSeconds = 300
	}
	return c
}

// SetLocalSender injects a fake sender (tests) or a platform-specific one.
func (s *Service) SetLocalSender(sender LocalSender) {
	if sender != nil {
		s.local = sender
	}
}

// Config returns the effective wake tuning (read-only copy).
func (s *Service) Config() config.WakeConfig { return s.cfg }

// Start launches the verifier, cron scheduler, and retention loops. Safe to
// call more than once; Stop is idempotent.
func (s *Service) Start(ctx context.Context) {
	s.startOnce.Do(func() {
		s.wg.Add(3)
		go s.verifyLoop(ctx)
		go s.scheduleLoop(ctx)
		go s.cleanupLoop(ctx)
	})
}

// Stop terminates the background loops and waits for them to exit.
func (s *Service) Stop() {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.wg.Wait()
}

// Request performs one wake attempt. It returns the persisted attempt even
// when the sender fails, so callers/UI can show the history row.
func (s *Service) Request(ctx context.Context, deviceID int64, req domain.WakeRequest) (domain.WakeAttempt, error) {
	if !s.cfg.Enabled {
		return domain.WakeAttempt{}, ErrWakeDisabled
	}
	if req.Source == "" {
		req.Source = domain.WakeSourceManual
	}
	if req.Source != domain.WakeSourceManual && req.Source != domain.WakeSourceSchedule {
		req.Source = domain.WakeSourceManual
	}
	device, err := s.q.GetDevice(ctx, deviceID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.WakeAttempt{}, ErrDeviceNotFound
		}
		return domain.WakeAttempt{}, err
	}
	wcfg, err := s.wakeConfig(ctx, deviceID)
	if err != nil {
		return domain.WakeAttempt{}, err
	}
	if !wcfg.Enabled {
		return domain.WakeAttempt{}, ErrDeviceWakeOff
	}
	if device.Status == string(domain.StatusOnline) && !req.Force {
		return domain.WakeAttempt{}, ErrDeviceOnline
	}
	macStr, mac, err := resolveDeviceMAC(device, wcfg)
	if err != nil {
		return domain.WakeAttempt{}, err
	}
	ip := net.ParseIP(strings.TrimSpace(device.IpAddress))
	if ip == nil || ip.To4() == nil {
		return domain.WakeAttempt{}, ErrNoIP
	}
	ip = ip.To4()
	port := wcfg.Port
	if port <= 0 {
		port = s.cfg.DefaultPort
	}
	if port < 1 || port > 65535 {
		port = s.cfg.DefaultPort
	}
	if err := s.checkCooldown(ctx, deviceID); err != nil {
		return domain.WakeAttempt{}, err
	}
	kind, senderID, target, agentID, err := s.resolveSender(ctx, device, wcfg, req.Sender)
	if err != nil {
		return domain.WakeAttempt{}, err
	}
	// An explicit broadcast override is honored by the center; agents receive
	// it in the payload and validate it against their own interface table.
	if kind == domain.WakeSenderCenter && target != nil && wcfg.BroadcastOverride != "" {
		if b := net.ParseIP(strings.TrimSpace(wcfg.BroadcastOverride)); b != nil && b.To4() != nil {
			target.Broadcast = b.To4()
		}
	}

	attemptRow, err := s.q.CreateWakeAttempt(ctx, db.CreateWakeAttemptParams{
		DeviceID:    deviceID,
		RequestedBy: req.UserID,
		Source:      req.Source,
		ScheduleID:  req.ScheduleID,
		SenderKind:  kind,
		SenderID:    senderID,
		Mac:         macStr,
		Ip:          ip.String(),
		Broadcast:   "",
		Port:        int64(port),
		Status:      domain.WakeAttemptQueued,
	})
	if err != nil {
		return domain.WakeAttempt{}, fmt.Errorf("wake: create attempt: %w", err)
	}
	attempt := toWakeAttempt(attemptRow)
	now := s.now()

	if kind == domain.WakeSenderAgent {
		payload := map[string]interface{}{
			"device_id": deviceID,
			"mac":       macStr,
			"ip":        ip.String(),
			"port":      port,
			"repeat":    s.cfg.Repeat,
		}
		if wcfg.BroadcastOverride != "" {
			payload["broadcast"] = wcfg.BroadcastOverride
		}
		cmd, eerr := s.agent.Enqueue(ctx, agentID, "wake", payload)
		if eerr != nil {
			_ = s.q.MarkWakeAttemptFailed(ctx, db.MarkWakeAttemptFailedParams{
				Error:       eerr.Error(),
				CompletedAt: &now,
				ID:          attempt.ID,
			})
			s.touchCapability(ctx, deviceID, domain.WakeCapabilityFailed, "failed", now)
			attempt.Status = domain.WakeAttemptFailed
			attempt.Error = eerr.Error()
			attempt.CompletedAt = &now
			s.logAttempt(ctx, attempt, req, domain.WakeAttemptFailed, eerr.Error())
			return attempt, fmt.Errorf("%w: %v", ErrSendFailed, eerr)
		}
		if err := s.q.SetWakeAttemptAgentCommand(ctx, db.SetWakeAttemptAgentCommandParams{
			AgentCommandID: &cmd.ID,
			ID:             attempt.ID,
		}); err != nil {
			s.logger.Warn("wake: persist agent command link failed", "attempt_id", attempt.ID, "command_id", cmd.ID, "error", err)
		}
		attempt.AgentCommandID = &cmd.ID
		s.touchCapability(ctx, deviceID, "", "queued", now)
		s.logAttempt(ctx, attempt, req, domain.WakeAttemptQueued, "")
		return attempt, nil
	}

	// Center-local send.
	if target == nil {
		return attempt, ErrNoSender
	}
	if err := s.local.Send(ctx, *target, mac, port, s.cfg.Repeat); err != nil {
		_ = s.q.MarkWakeAttemptFailed(ctx, db.MarkWakeAttemptFailedParams{
			Error:       err.Error(),
			CompletedAt: &now,
			ID:          attempt.ID,
		})
		s.touchCapability(ctx, deviceID, domain.WakeCapabilityFailed, "failed", now)
		attempt.Status = domain.WakeAttemptFailed
		attempt.Error = err.Error()
		attempt.CompletedAt = &now
		s.logAttempt(ctx, attempt, req, domain.WakeAttemptFailed, err.Error())
		return attempt, fmt.Errorf("%w: %v", ErrSendFailed, err)
	}
	sentAt := s.now()
	bcast := target.Broadcast.String()
	if err := s.q.MarkWakeAttemptSent(ctx, db.MarkWakeAttemptSentParams{
		Broadcast: bcast,
		SentAt:    &sentAt,
		ID:        attempt.ID,
	}); err != nil {
		return attempt, fmt.Errorf("wake: mark sent: %w", err)
	}
	attempt.Status = domain.WakeAttemptSent
	attempt.Broadcast = bcast
	attempt.SentAt = &sentAt
	s.touchCapability(ctx, deviceID, "", "sent", sentAt)
	s.logAttempt(ctx, attempt, req, domain.WakeAttemptSent, "")
	return attempt, nil
}

// Status returns the device-detail wake card projection: effective config,
// latest attempt, and sender availability.
func (s *Service) Status(ctx context.Context, deviceID int64) (domain.WakeStatus, error) {
	device, err := s.q.GetDevice(ctx, deviceID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.WakeStatus{}, ErrDeviceNotFound
		}
		return domain.WakeStatus{}, err
	}
	wcfg, err := s.wakeConfig(ctx, deviceID)
	if err != nil {
		return domain.WakeStatus{}, err
	}
	out := domain.WakeStatus{
		Enabled:       s.cfg.Enabled,
		Config:        wcfg,
		RemoteEnabled: s.cfg.Remote.Enabled,
	}
	if latest, lerr := s.q.GetLatestWakeAttemptForDevice(ctx, deviceID); lerr == nil {
		a := toWakeAttempt(latest)
		out.LatestAttempt = &a
	} else if !errors.Is(lerr, sql.ErrNoRows) {
		return out, lerr
	}
	if !s.cfg.Enabled {
		out.Reason = "wake_disabled"
		return out, nil
	}
	if !wcfg.Enabled {
		out.Reason = "device_wake_disabled"
		return out, nil
	}
	if _, _, err := resolveDeviceMAC(device, wcfg); err != nil {
		out.Reason = "no_mac"
		return out, nil
	}
	if ip := net.ParseIP(strings.TrimSpace(device.IpAddress)); ip == nil || ip.To4() == nil {
		out.Reason = "no_ip"
		return out, nil
	}
	if device.Status == string(domain.StatusOnline) {
		out.Reason = "device_online"
		return out, nil
	}
	kind, senderID, _, _, rerr := s.resolveSender(ctx, device, wcfg, "")
	if rerr != nil {
		out.Reason = rerr.Error()
		return out, nil
	}
	out.Available = true
	out.SenderKind = kind
	out.SenderID = senderID
	return out, nil
}

// UpdateConfig applies per-device overrides and returns the effective config.
func (s *Service) UpdateConfig(ctx context.Context, deviceID int64, in domain.WakeConfigInput, actor Actor) (domain.WakeConfig, error) {
	if _, err := s.q.GetDevice(ctx, deviceID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.WakeConfig{}, ErrDeviceNotFound
		}
		return domain.WakeConfig{}, err
	}
	wcfg, err := s.wakeConfig(ctx, deviceID)
	if err != nil {
		return domain.WakeConfig{}, err
	}
	if in.Enabled != nil {
		wcfg.Enabled = *in.Enabled
	}
	if in.MACOverride != nil {
		raw := strings.TrimSpace(*in.MACOverride)
		if raw == "" {
			wcfg.MACOverride = ""
		} else {
			norm, nerr := NormalizeMAC(raw)
			if nerr != nil {
				return domain.WakeConfig{}, nerr
			}
			wcfg.MACOverride = norm
		}
	}
	if in.BroadcastOverride != nil {
		raw := strings.TrimSpace(*in.BroadcastOverride)
		if raw == "" {
			wcfg.BroadcastOverride = ""
		} else {
			b := net.ParseIP(raw)
			if b == nil || b.To4() == nil || b.IsUnspecified() || b.IsMulticast() {
				return domain.WakeConfig{}, ErrBroadcastInvalid
			}
			wcfg.BroadcastOverride = b.To4().String()
		}
	}
	if in.Port != nil {
		if *in.Port < 1 || *in.Port > 65535 {
			return domain.WakeConfig{}, ErrPortInvalid
		}
		wcfg.Port = *in.Port
	}
	enabled := int64(0)
	if wcfg.Enabled {
		enabled = 1
	}
	row, err := s.q.UpsertWakeConfig(ctx, db.UpsertWakeConfigParams{
		DeviceID:          deviceID,
		Enabled:           enabled,
		MacOverride:       wcfg.MACOverride,
		BroadcastOverride: wcfg.BroadcastOverride,
		Port:              int64(wcfg.Port),
	})
	if err != nil {
		return domain.WakeConfig{}, err
	}
	s.audit(ctx, actor, "device.wake_config", "device", strconv.FormatInt(deviceID, 10),
		fmt.Sprintf(`{"enabled":%t,"mac_override":%q,"broadcast_override":%q,"port":%d}`,
			wcfg.Enabled, wcfg.MACOverride, wcfg.BroadcastOverride, wcfg.Port))
	return toWakeConfig(row), nil
}

// ListAttempts returns the newest-first attempt history for one device.
func (s *Service) ListAttempts(ctx context.Context, deviceID int64, limit, offset int) ([]domain.WakeAttempt, int, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.q.ListWakeAttemptsByDevice(ctx, db.ListWakeAttemptsByDeviceParams{
		DeviceID: deviceID,
		Limit:    int64(limit),
		Offset:   int64(offset),
	})
	if err != nil {
		return nil, 0, err
	}
	total, err := s.q.CountWakeAttemptsByDevice(ctx, deviceID)
	if err != nil {
		total = int64(len(rows))
	}
	out := make([]domain.WakeAttempt, 0, len(rows))
	for _, row := range rows {
		out = append(out, toWakeAttempt(row))
	}
	return out, int(total), nil
}

// OnAgentCommandComplete is the command-channel completion hook. The handler
// calls it after persisting the command result; only `wake` commands match.
func (s *Service) OnAgentCommandComplete(ctx context.Context, commandID int64, status, result string) {
	cmd, err := s.q.GetAgentCommand(ctx, commandID)
	if err != nil || cmd.Command != "wake" {
		return
	}
	attempt, err := s.q.GetWakeAttemptByAgentCommand(ctx, &commandID)
	if err != nil {
		return
	}
	// Terminal attempts are immutable. A late completion after the TTL must
	// not resurrect an expired row (the packet was never supposed to fire).
	if attempt.Status != domain.WakeAttemptQueued && attempt.Status != domain.WakeAttemptSent {
		return
	}
	now := s.now()
	if status == "failed" {
		msg := resultError(result)
		if msg == "" {
			msg = "agent failed the wake command"
		}
		_ = s.q.MarkWakeAttemptFailed(ctx, db.MarkWakeAttemptFailedParams{
			Error:       msg,
			CompletedAt: &now,
			ID:          attempt.ID,
		})
		s.touchCapability(ctx, attempt.DeviceID, domain.WakeCapabilityFailed, "failed", now)
		s.touchScheduleStatus(ctx, attempt.ID, domain.WakeAttemptFailed)
		return
	}
	bcast := ""
	var parsed struct {
		Broadcast string `json:"broadcast"`
		Error     string `json:"error"`
	}
	if json.Unmarshal([]byte(result), &parsed) == nil {
		bcast = parsed.Broadcast
	}
	if err := s.q.MarkWakeAttemptSent(ctx, db.MarkWakeAttemptSentParams{
		Broadcast: bcast,
		SentAt:    &now,
		ID:        attempt.ID,
	}); err != nil {
		s.logger.Warn("wake: mark agent attempt sent failed", "attempt_id", attempt.ID, "error", err)
		return
	}
	s.touchCapability(ctx, attempt.DeviceID, "", "sent", now)
	s.touchScheduleStatus(ctx, attempt.ID, domain.WakeAttemptSent)
}

// touchScheduleStatus keeps the schedule card's last_status in step with the
// attempt's terminal/transition state. The WHERE clause only matches a schedule
// whose last_attempt_id is this attempt; manual attempts are a no-op.
func (s *Service) touchScheduleStatus(ctx context.Context, attemptID int64, status string) {
	if err := s.q.UpdateWakeScheduleStatusByAttempt(ctx, db.UpdateWakeScheduleStatusByAttemptParams{
		LastStatus:    status,
		LastAttemptID: &attemptID,
	}); err != nil {
		s.logger.Debug("wake: update schedule status failed", "attempt_id", attemptID, "error", err)
	}
}

// Actor carries the request identity for audit rows.
type Actor struct {
	UserID    *int64
	IPAddress string
	UserAgent string
}

func (s *Service) wakeConfig(ctx context.Context, deviceID int64) (domain.WakeConfig, error) {
	row, err := s.q.GetWakeConfig(ctx, deviceID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.WakeConfig{
				DeviceID:   deviceID,
				Enabled:    true,
				Port:       s.cfg.DefaultPort,
				Capability: domain.WakeCapabilityUnknown,
			}, nil
		}
		return domain.WakeConfig{}, err
	}
	return toWakeConfig(row), nil
}

func (s *Service) checkCooldown(ctx context.Context, deviceID int64) error {
	if s.cfg.CooldownSeconds <= 0 {
		return nil
	}
	latest, err := s.q.GetLatestWakeAttemptForDevice(ctx, deviceID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if s.now().Sub(latest.CreatedAt) < time.Duration(s.cfg.CooldownSeconds)*time.Second {
		return ErrCooldown
	}
	return nil
}

func (s *Service) resolveSender(ctx context.Context, device db.Device, wcfg domain.WakeConfig, requested string) (kind, senderID string, target *LocalTarget, agentID string, err error) {
	requested = strings.ToLower(strings.TrimSpace(requested))
	switch requested {
	case domain.WakeSenderRemote:
		if !s.cfg.Remote.Enabled {
			return "", "", nil, "", ErrRemoteNotEnabled
		}
		return "", "", nil, "", ErrRemoteNotImplemented
	case domain.WakeSenderCenter:
		ip := net.ParseIP(strings.TrimSpace(device.IpAddress))
		if ip == nil || ip.To4() == nil {
			return "", "", nil, "", ErrNoIP
		}
		t, rerr := s.resolveLocalTarget(ip.To4(), wcfg.BroadcastOverride)
		if rerr != nil {
			return "", "", nil, "", fmt.Errorf("%w: %s", ErrNoSender, device.IpAddress)
		}
		if verr := s.validateBroadcastOverride(wcfg.BroadcastOverride); verr != nil {
			return "", "", nil, "", verr
		}
		return domain.WakeSenderCenter, "", &t, "", nil
	case domain.WakeSenderAgent:
		if s.agent == nil {
			return "", "", nil, "", ErrNoSender
		}
		aid, aerr := s.agentForDevice(ctx, device)
		if aerr != nil {
			return "", "", nil, "", aerr
		}
		if aerr := s.ensureAgentReady(ctx, aid); aerr != nil {
			return "", "", nil, "", aerr
		}
		return domain.WakeSenderAgent, aid, nil, aid, nil
	}

	// Auto: prefer the center when the target is on-link (zero queue latency);
	// otherwise dispatch to the network's agent (NAT/remote sites).
	if ip := net.ParseIP(strings.TrimSpace(device.IpAddress)); ip != nil && ip.To4() != nil {
		if t, rerr := s.resolveLocalTarget(ip.To4(), wcfg.BroadcastOverride); rerr == nil {
			if verr := s.validateBroadcastOverride(wcfg.BroadcastOverride); verr != nil {
				return "", "", nil, "", verr
			}
			return domain.WakeSenderCenter, "", &t, "", nil
		}
	}
	if s.agent == nil {
		return "", "", nil, "", ErrNoSender
	}
	aid, aerr := s.agentForDevice(ctx, device)
	if aerr != nil {
		return "", "", nil, "", aerr
	}
	if aerr := s.ensureAgentReady(ctx, aid); aerr != nil {
		return "", "", nil, "", aerr
	}
	return domain.WakeSenderAgent, aid, nil, aid, nil
}

// resolveLocalTarget prefers the interface containing the target IP; when the
// device is not on-link for the center but the operator supplied a broadcast
// override, the override's subnet selects the interface instead.
func (s *Service) resolveLocalTarget(ip net.IP, override string) (LocalTarget, error) {
	// A valid override chooses the interface by its own subnet; this keeps
	// the socket's source IP on the same NIC as the broadcast destination.
	if b := net.ParseIP(strings.TrimSpace(override)); b != nil && b.To4() != nil {
		if target, err := s.local.Resolve(b.To4()); err == nil && target.Broadcast.Equal(b.To4()) {
			return target, nil
		}
	}
	if target, err := s.local.Resolve(ip); err == nil {
		return target, nil
	}
	return LocalTarget{}, ErrNoSender
}

// validateBroadcastOverride requires the override to be the directed broadcast
// of one of the sender's own interfaces (or empty). Without this, an operator
// could aim the center's magic packet at an arbitrary address.
func (s *Service) validateBroadcastOverride(override string) error {
	override = strings.TrimSpace(override)
	if override == "" {
		return nil
	}
	b := net.ParseIP(override)
	if b == nil || b.To4() == nil {
		return ErrBroadcastInvalid
	}
	t, err := s.local.Resolve(b.To4())
	if err != nil || !t.Broadcast.Equal(b.To4()) {
		return ErrBroadcastInvalid
	}
	return nil
}

func (s *Service) agentForDevice(ctx context.Context, device db.Device) (string, error) {
	if device.NetworkID == nil {
		return "", ErrNoSender
	}
	netRow, err := s.q.GetNetwork(ctx, *device.NetworkID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNoSender
		}
		return "", err
	}
	if netRow.AgentID == nil || strings.TrimSpace(*netRow.AgentID) == "" {
		return "", ErrNoSender
	}
	return strings.TrimSpace(*netRow.AgentID), nil
}

func (s *Service) ensureAgentReady(ctx context.Context, agentID string) error {
	status, err := s.q.GetAgentStatus(ctx, agentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAgentOffline
		}
		return err
	}
	if s.now().Sub(status.LastReportAt) > time.Duration(s.cfg.AgentStaleSeconds)*time.Second {
		return ErrAgentOffline
	}
	if !containsCSV(status.SupportedCommands, "wake") {
		return ErrAgentUnsupported
	}
	return nil
}

func (s *Service) touchCapability(ctx context.Context, deviceID int64, capability, result string, at time.Time) {
	// The INSERT branch needs a valid CHECK value; '' is only meaningful for
	// the UPDATE branch ("leave the evidence column alone"). If no config row
	// exists yet (the common first-wake case), seed it as unknown.
	if capability == "" {
		if _, err := s.q.GetWakeConfig(ctx, deviceID); errors.Is(err, sql.ErrNoRows) {
			capability = domain.WakeCapabilityUnknown
		}
	}
	var verifiedAt *time.Time
	if capability == domain.WakeCapabilityVerified {
		verifiedAt = &at
	}
	if err := s.q.TouchWakeCapability(ctx, db.TouchWakeCapabilityParams{
		DeviceID:       deviceID,
		WakeCapability: capability,
		VerifiedAt:     verifiedAt,
		LastWakeResult: result,
		LastWakeAt:     &at,
	}); err != nil {
		s.logger.Warn("wake: touch capability failed", "device_id", deviceID, "error", err)
	}
}

func (s *Service) logAttempt(ctx context.Context, attempt domain.WakeAttempt, req domain.WakeRequest, status, errMsg string) {
	details := map[string]interface{}{
		"attempt_id":  attempt.ID,
		"source":      req.Source,
		"schedule_id": req.ScheduleID,
		"sender":      attempt.SenderKind,
		"sender_id":   attempt.SenderID,
		"mac":         attempt.MAC,
		"ip":          attempt.IP,
		"port":        attempt.Port,
		"status":      status,
	}
	if errMsg != "" {
		details["error"] = errMsg
	}
	raw, _ := json.Marshal(details)
	s.audit(ctx, Actor{UserID: req.UserID, IPAddress: req.IPAddress, UserAgent: req.UserAgent},
		"device.wake", "device", strconv.FormatInt(attempt.DeviceID, 10), string(raw))
}

func (s *Service) audit(ctx context.Context, actor Actor, action, resourceType, resourceID, details string) {
	if s.auditLog == nil {
		return
	}
	s.auditLog.Log(ctx, AuditEntry{
		UserID:       actor.UserID,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		IPAddress:    actor.IPAddress,
		UserAgent:    actor.UserAgent,
		Details:      details,
	})
}

func resolveDeviceMAC(device db.Device, wcfg domain.WakeConfig) (string, net.HardwareAddr, error) {
	raw := strings.TrimSpace(wcfg.MACOverride)
	if raw == "" {
		raw = strings.TrimSpace(device.MacAddress)
	}
	if raw == "" && device.ScanMac != nil {
		raw = strings.TrimSpace(*device.ScanMac)
	}
	if raw == "" {
		return "", nil, ErrNoMAC
	}
	mac, err := ParseMAC(raw)
	if err != nil {
		return "", nil, err
	}
	return strings.ToLower(mac.String()), mac, nil
}

func toWakeConfig(row db.DeviceWakeConfig) domain.WakeConfig {
	return domain.WakeConfig{
		DeviceID:          row.DeviceID,
		Enabled:           row.Enabled != 0,
		MACOverride:       row.MacOverride,
		BroadcastOverride: row.BroadcastOverride,
		Port:              int(row.Port),
		Capability:        row.WakeCapability,
		VerifiedAt:        row.VerifiedAt,
		LastWakeResult:    row.LastWakeResult,
		LastWakeAt:        row.LastWakeAt,
	}
}

func toWakeAttempt(row db.WakeAttempt) domain.WakeAttempt {
	return domain.WakeAttempt{
		ID:             row.ID,
		DeviceID:       row.DeviceID,
		RequestedBy:    row.RequestedBy,
		Source:         row.Source,
		ScheduleID:     row.ScheduleID,
		SenderKind:     row.SenderKind,
		SenderID:       row.SenderID,
		MAC:            row.Mac,
		IP:             row.Ip,
		Broadcast:      row.Broadcast,
		Port:           int(row.Port),
		Status:         row.Status,
		Error:          row.Error,
		AgentCommandID: row.AgentCommandID,
		CreatedAt:      row.CreatedAt,
		SentAt:         row.SentAt,
		OnlineAt:       row.OnlineAt,
		CompletedAt:    row.CompletedAt,
	}
}

func containsCSV(csv, want string) bool {
	for _, part := range strings.Split(csv, ",") {
		if strings.EqualFold(strings.TrimSpace(part), want) {
			return true
		}
	}
	return false
}

func resultError(result string) string {
	var m map[string]interface{}
	if json.Unmarshal([]byte(result), &m) == nil {
		if s, ok := m["error"].(string); ok {
			return s
		}
	}
	return strings.TrimSpace(result)
}
