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
	"errors"
	"fmt"
	"strings"
	"time"

	// Embed the IANA database: the center is often deployed on OpenWrt /
	// minimal containers without /usr/share/zoneinfo, and wake schedules
	// expose an IANA timezone picker. ~450 KB in the single binary is the
	// cost of "Asia/Shanghai" working everywhere.
	_ "time/tzdata"

	"github.com/robfig/cron/v3"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

const (
	verifyTick   = 5 * time.Second
	scheduleTick = 30 * time.Second
	cleanupTick  = time.Hour
	// commandTTL is deliberately fixed: the agent fast-lane poll and the ack
	// guard in db/queries/agent_commands.sql both use the same 90s literal.
	// Making it configurable would require threading the value through both
	// queries; a fixed, documented TTL is safer than three drifting sources.
	commandTTL    = 90 * time.Second
	attemptMaxAge = 90 * 24 * time.Hour
)

func (s *Service) verifyLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(verifyTick)
	defer ticker.Stop()
	s.VerifyOnce(ctx)
	for {
		select {
		case <-s.stopCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.VerifyOnce(ctx)
		}
	}
}

// VerifyOnce reconciles open attempts against the device ledger. "Online" is
// only trusted when the device's online_since/last_seen timestamp is at or
// after the packet send time; a stale online flag (or a forced wake of an
// already-online device) must not masquerade as a successful wake.
func (s *Service) VerifyOnce(ctx context.Context) {
	rows, err := s.q.ListOpenWakeAttempts(ctx, 200)
	if err != nil {
		s.logger.Warn("wake: list open attempts failed", "error", err)
		return
	}
	now := s.now()
	for _, a := range rows {
		switch a.Status {
		case domain.WakeAttemptQueued:
			if now.Sub(a.CreatedAt) > commandTTL {
				_ = s.q.MarkWakeAttemptExpired(ctx, db.MarkWakeAttemptExpiredParams{
					Error:       "agent did not pick up the wake command before the TTL",
					CompletedAt: &now,
					ID:          a.ID,
				})
				s.touchCapability(ctx, a.DeviceID, "", domain.WakeAttemptExpired, now)
				s.touchScheduleStatus(ctx, a.ID, domain.WakeAttemptExpired)
			}
		case domain.WakeAttemptSent:
			device, derr := s.q.GetDevice(ctx, a.DeviceID)
			if derr != nil {
				continue
			}
			if device.Status == string(domain.StatusOnline) && observedAfter(device, a.SentAt) {
				onlineAt := now
				if device.OnlineSince != nil && !device.OnlineSince.IsZero() {
					onlineAt = *device.OnlineSince
				} else if device.LastSeen != nil && !device.LastSeen.IsZero() {
					onlineAt = *device.LastSeen
				}
				_ = s.q.MarkWakeAttemptOnline(ctx, db.MarkWakeAttemptOnlineParams{
					OnlineAt:    &onlineAt,
					CompletedAt: &now,
					ID:          a.ID,
				})
				s.touchCapability(ctx, a.DeviceID, domain.WakeCapabilityVerified, domain.WakeAttemptOnline, now)
				s.touchScheduleStatus(ctx, a.ID, domain.WakeAttemptOnline)
				continue
			}
			if a.SentAt != nil && now.Sub(*a.SentAt) > time.Duration(s.cfg.VerifyTimeoutSeconds)*time.Second {
				_ = s.q.MarkWakeAttemptTimeout(ctx, db.MarkWakeAttemptTimeoutParams{
					Error:       "no observed online transition within the verification window",
					CompletedAt: &now,
					ID:          a.ID,
				})
				s.touchCapability(ctx, a.DeviceID, domain.WakeCapabilityFailed, domain.WakeAttemptTimeout, now)
				s.touchScheduleStatus(ctx, a.ID, domain.WakeAttemptTimeout)
			}
		}
	}
}

func observedAfter(device db.Device, sentAt *time.Time) bool {
	if sentAt == nil {
		return false
	}
	if device.OnlineSince != nil && !device.OnlineSince.IsZero() {
		return !device.OnlineSince.Before(*sentAt)
	}
	if device.LastSeen != nil && !device.LastSeen.IsZero() {
		return !device.LastSeen.Before(*sentAt)
	}
	return false
}

func (s *Service) scheduleLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(scheduleTick)
	defer ticker.Stop()
	s.ScheduleOnce(ctx)
	for {
		select {
		case <-s.stopCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.ScheduleOnce(ctx)
		}
	}
}

// ScheduleOnce evaluates due schedules and triggers their wake attempts. It is
// exported so tests can drive one tick deterministically.
func (s *Service) ScheduleOnce(ctx context.Context) {
	if !s.cfg.Enabled {
		return
	}
	now := s.now()
	due, err := s.q.ListDueWakeSchedules(ctx, db.ListDueWakeSchedulesParams{
		NextRunAt: &now,
		Limit:     50,
	})
	if err != nil {
		s.logger.Warn("wake: list due schedules failed", "error", err)
		return
	}
	for _, row := range due {
		next, nerr := NextRun(row.CronExpr, row.Timezone, now)
		if nerr != nil {
			// A broken expression must not wedge the ticker. Record the error
			// and leave next_run_at NULL so it is not retried forever.
			_ = s.q.MarkWakeScheduleRun(ctx, db.MarkWakeScheduleRunParams{
				LastRunAt:  &now,
				NextRunAt:  nil,
				LastStatus: "invalid_cron: " + nerr.Error(),
				ID:         row.ID,
			})
			s.logger.Warn("wake: schedule has invalid cron", "schedule_id", row.ID, "error", nerr)
			continue
		}
		// Advance the schedule BEFORE dispatching so a slow Request cannot
		// cause the same tick to fire twice.
		_ = s.q.MarkWakeScheduleRun(ctx, db.MarkWakeScheduleRunParams{
			LastRunAt:     &now,
			NextRunAt:     &next,
			LastAttemptID: row.LastAttemptID,
			LastStatus:    "running",
			ID:            row.ID,
		})
		sid := row.ID
		attempt, rerr := s.Request(ctx, row.DeviceID, domain.WakeRequest{
			Source:     domain.WakeSourceSchedule,
			ScheduleID: &sid,
		})
		status := "failed"
		var attemptID *int64
		if attempt.ID > 0 {
			attemptID = &attempt.ID
			status = attempt.Status
		}
		switch {
		case rerr == nil:
			// status already set from the attempt
		case errors.Is(rerr, ErrDeviceOnline):
			status = "skipped_online"
		case errors.Is(rerr, ErrCooldown):
			status = "skipped_cooldown"
		case errors.Is(rerr, ErrDeviceWakeOff):
			status = "skipped_device_disabled"
		default:
			status = "failed: " + rerr.Error()
		}
		if err := s.q.MarkWakeScheduleRun(ctx, db.MarkWakeScheduleRunParams{
			LastRunAt:     &now,
			NextRunAt:     &next,
			LastAttemptID: attemptID,
			LastStatus:    status,
			ID:            row.ID,
		}); err != nil {
			s.logger.Warn("wake: mark schedule run failed", "schedule_id", row.ID, "error", err)
		}
	}
}

// NextRun computes the next UTC instant for a 5-field cron expression in the
// schedule's timezone. Empty timezone = server local time. Supports @daily and
// friends via cron.Descriptor.
func NextRun(expr, timezone string, now time.Time) (time.Time, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return time.Time{}, ErrInvalidCron
	}
	loc := time.Local
	if strings.TrimSpace(timezone) != "" {
		l, err := time.LoadLocation(strings.TrimSpace(timezone))
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: %s", ErrInvalidTimezone, timezone)
		}
		loc = l
	}
	parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)
	sched, err := parser.Parse(expr)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrInvalidCron, err)
	}
	next := sched.Next(now.In(loc))
	if next.IsZero() {
		return time.Time{}, ErrInvalidCron
	}
	return next.UTC(), nil
}

func (s *Service) cleanupLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(cleanupTick)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n, err := s.q.DeleteOldWakeAttempts(ctx, s.now().Add(-attemptMaxAge)); err == nil && n > 0 {
				s.logger.Debug("wake: pruned old attempts", "rows", n)
			}
			// Stale wake commands are already filtered out of the fast-lane
			// query; this is just queue hygiene, so the hourly sweep is enough.
			if n, err := s.q.DeleteStalePendingWakeCommands(ctx); err == nil && n > 0 {
				s.logger.Debug("wake: pruned stale wake commands", "rows", n)
			}
		}
	}
}
