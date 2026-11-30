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
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

// ListSchedules returns schedules visible in the caller's network scope.
// Schedules are few, so scope filtering happens in memory; pagination is a UI
// concern and can be added if a deployment ever proves otherwise.
func (s *Service) ListSchedules(ctx context.Context, scope domain.Scope) ([]domain.WakeSchedule, error) {
	rows, err := s.q.ListWakeSchedules(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.WakeSchedule, 0, len(rows))
	for _, row := range rows {
		if !scope.IsGlobal() && (row.NetworkID == nil || !scope.AllowsNetwork(*row.NetworkID)) {
			continue
		}
		out = append(out, domain.WakeSchedule{
			ID:            row.ID,
			DeviceID:      row.DeviceID,
			DeviceName:    row.DeviceName,
			DeviceIP:      row.DeviceIp,
			NetworkID:     row.NetworkID,
			DeviceStatus:  row.DeviceStatus,
			Name:          row.Name,
			CronExpr:      row.CronExpr,
			Timezone:      row.Timezone,
			Enabled:       row.Enabled != 0,
			NextRunAt:     row.NextRunAt,
			LastRunAt:     row.LastRunAt,
			LastAttemptID: row.LastAttemptID,
			LastStatus:    row.LastStatus,
			CreatedBy:     row.CreatedBy,
			CreatedAt:     row.CreatedAt,
			UpdatedAt:     row.UpdatedAt,
		})
	}
	return out, nil
}

// CreateSchedule validates the cron expression/timezone and inserts a rule.
func (s *Service) CreateSchedule(ctx context.Context, in domain.WakeScheduleInput, actor Actor) (domain.WakeSchedule, error) {
	device, err := s.scopedDevice(ctx, in.DeviceID, domain.ScopeFromContext(ctx))
	if err != nil {
		return domain.WakeSchedule{}, err
	}
	expr := strings.TrimSpace(in.CronExpr)
	tz := strings.TrimSpace(in.Timezone)
	next, nerr := NextRun(expr, tz, s.now())
	if nerr != nil {
		return domain.WakeSchedule{}, nerr
	}
	enabled := int64(1)
	if in.Enabled != nil && !*in.Enabled {
		enabled = 0
		next = time.Time{} // disabled rules have no next run
	}
	var nextPtr *time.Time
	if !next.IsZero() {
		nextPtr = &next
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = device.Name + " wake"
	}
	row, err := s.q.CreateWakeSchedule(ctx, db.CreateWakeScheduleParams{
		DeviceID:  device.ID,
		Name:      name,
		CronExpr:  expr,
		Timezone:  tz,
		Enabled:   enabled,
		NextRunAt: nextPtr,
		CreatedBy: actor.UserID,
	})
	if err != nil {
		return domain.WakeSchedule{}, err
	}
	s.audit(ctx, actor, "device.wake_schedule_create", "wake_schedule", strconv.FormatInt(row.ID, 10),
		fmt.Sprintf(`{"device_id":%d,"cron_expr":%q,"timezone":%q,"enabled":%t}`, row.DeviceID, row.CronExpr, row.Timezone, row.Enabled != 0))
	return scheduleFromRow(row, device), nil
}

// UpdateSchedule edits an existing rule. Device reassignment is deliberately
// not supported (delete + recreate is clearer and keeps the audit trail).
func (s *Service) UpdateSchedule(ctx context.Context, id int64, in domain.WakeScheduleInput, actor Actor) (domain.WakeSchedule, error) {
	row, err := s.q.GetWakeSchedule(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.WakeSchedule{}, ErrScheduleNotFound
		}
		return domain.WakeSchedule{}, err
	}
	device, err := s.scopedDevice(ctx, row.DeviceID, domain.ScopeFromContext(ctx))
	if err != nil {
		return domain.WakeSchedule{}, err
	}
	if in.DeviceID != 0 && in.DeviceID != row.DeviceID {
		return domain.WakeSchedule{}, errors.New("wake: schedule device cannot be changed; create a new schedule")
	}
	expr := strings.TrimSpace(in.CronExpr)
	if expr == "" {
		expr = row.CronExpr
	}
	tz := strings.TrimSpace(in.Timezone)
	if in.Timezone == "" {
		tz = row.Timezone
	}
	enabled := row.Enabled != 0
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = row.Name
	}
	var nextPtr *time.Time
	if enabled {
		next, nerr := NextRun(expr, tz, s.now())
		if nerr != nil {
			return domain.WakeSchedule{}, nerr
		}
		nextPtr = &next
	}
	enabledInt := int64(0)
	if enabled {
		enabledInt = 1
	}
	updated, err := s.q.UpdateWakeSchedule(ctx, db.UpdateWakeScheduleParams{
		Name:      name,
		CronExpr:  expr,
		Timezone:  tz,
		Enabled:   enabledInt,
		NextRunAt: nextPtr,
		ID:        id,
	})
	if err != nil {
		return domain.WakeSchedule{}, err
	}
	s.audit(ctx, actor, "device.wake_schedule_update", "wake_schedule", strconv.FormatInt(id, 10),
		fmt.Sprintf(`{"device_id":%d,"cron_expr":%q,"timezone":%q,"enabled":%t}`, updated.DeviceID, updated.CronExpr, updated.Timezone, updated.Enabled != 0))
	return scheduleFromRow(updated, device), nil
}

// DeleteSchedule removes a rule.
func (s *Service) DeleteSchedule(ctx context.Context, id int64, actor Actor) error {
	row, err := s.q.GetWakeSchedule(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrScheduleNotFound
		}
		return err
	}
	if _, err := s.scopedDevice(ctx, row.DeviceID, domain.ScopeFromContext(ctx)); err != nil {
		return err
	}
	n, err := s.q.DeleteWakeSchedule(ctx, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrScheduleNotFound
	}
	s.audit(ctx, actor, "device.wake_schedule_delete", "wake_schedule", strconv.FormatInt(id, 10),
		fmt.Sprintf(`{"device_id":%d}`, row.DeviceID))
	return nil
}

// TriggerSchedule runs a schedule now without changing its next_run_at.
func (s *Service) TriggerSchedule(ctx context.Context, id int64, actor Actor) (domain.WakeAttempt, error) {
	row, err := s.q.GetWakeSchedule(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.WakeAttempt{}, ErrScheduleNotFound
		}
		return domain.WakeAttempt{}, err
	}
	if _, err := s.scopedDevice(ctx, row.DeviceID, domain.ScopeFromContext(ctx)); err != nil {
		return domain.WakeAttempt{}, err
	}
	sid := row.ID
	attempt, err := s.Request(ctx, row.DeviceID, domain.WakeRequest{
		Source:     domain.WakeSourceSchedule,
		ScheduleID: &sid,
		UserID:     actor.UserID,
		IPAddress:  actor.IPAddress,
		UserAgent:  actor.UserAgent,
	})
	if err != nil {
		// A failed send can still have persisted an attempt; surface it on the
		// schedule card so "run now" failures are not invisible.
		if attempt.ID > 0 {
			_ = s.q.SetWakeScheduleLastAttempt(ctx, db.SetWakeScheduleLastAttemptParams{
				LastAttemptID: &attempt.ID,
				LastStatus:    attempt.Status,
				ID:            row.ID,
			})
		}
		return attempt, err
	}
	if err := s.q.SetWakeScheduleLastAttempt(ctx, db.SetWakeScheduleLastAttemptParams{
		LastAttemptID: &attempt.ID,
		LastStatus:    attempt.Status,
		ID:            row.ID,
	}); err != nil {
		s.logger.Warn("wake: set schedule last attempt failed", "schedule_id", row.ID, "error", err)
	}
	return attempt, nil
}

func (s *Service) scopedDevice(ctx context.Context, deviceID int64, scope domain.Scope) (db.Device, error) {
	device, err := s.q.GetDevice(ctx, deviceID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return db.Device{}, ErrScheduleDevice
		}
		return db.Device{}, err
	}
	if !scope.IsGlobal() && (device.NetworkID == nil || !scope.AllowsNetwork(*device.NetworkID)) {
		return db.Device{}, ErrDeviceOutOfScope
	}
	return device, nil
}

func scheduleFromRow(row db.WakeSchedule, device db.Device) domain.WakeSchedule {
	return domain.WakeSchedule{
		ID:            row.ID,
		DeviceID:      row.DeviceID,
		DeviceName:    device.Name,
		DeviceIP:      device.IpAddress,
		NetworkID:     device.NetworkID,
		DeviceStatus:  device.Status,
		Name:          row.Name,
		CronExpr:      row.CronExpr,
		Timezone:      row.Timezone,
		Enabled:       row.Enabled != 0,
		NextRunAt:     row.NextRunAt,
		LastRunAt:     row.LastRunAt,
		LastAttemptID: row.LastAttemptID,
		LastStatus:    row.LastStatus,
		CreatedBy:     row.CreatedBy,
		CreatedAt:     row.CreatedAt,
		UpdatedAt:     row.UpdatedAt,
	}
}
