// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2"
)

var (
	ErrBatchEmptyIDs       = errors.New("no IDs provided")
	ErrBatchSelfDelete     = errors.New("cannot delete yourself")
	ErrBatchInvalidStatus  = errors.New("invalid device status")
	ErrBatchInvalidNetwork = errors.New("invalid or unknown network")
	ErrBatchPartialDelete  = errors.New("some IDs were not found")

	// ErrRemoteManagedDevice: the batch touches a device mirrored from an
	// agent-managed or federated-peer network (#379) - read-only, the whole
	// batch is rejected.
	ErrRemoteManagedDevice = errors.New("device is managed by network origin (reporting agent or federated peer) and is read-only")
)

// BatchService handles batch operations for devices and users.
type BatchService struct {
	db    *sql.DB
	audit *AuditRepository
}

// NewBatchService creates a new BatchService.
func NewBatchService(db *sql.DB, audit *AuditRepository) *BatchService {
	return &BatchService{db: db, audit: audit}
}

// DeleteDevices deletes multiple devices by IDs in a single transaction.
// Returns the number of devices actually deleted.
func (s *BatchService) DeleteDevices(ctx context.Context, ids []int64, userID int64) (int64, error) {
	if remote, err := s.remoteManagedDevices(ctx, ids); err == nil && len(remote) > 0 {
		return 0, ErrRemoteManagedDevice
	}
	if len(ids) == 0 {
		return 0, ErrBatchEmptyIDs
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // rollback errors (sql.ErrTxDone after commit) are expected

	q := db.New(tx).WithTx(tx)
	var totalDeleted int64

	for _, id := range ids {
		// Bound probe targets detach first (#606), same as the single delete.
		if _, err := q.DetachProbeTargetsFromDevice(ctx, &id); err != nil {
			return 0, fmt.Errorf("failed to detach probe targets for device %d: %w", id, err)
		}
		affected, err := q.DeleteDevice(ctx, id)
		if err != nil {
			return 0, fmt.Errorf("failed to delete device %d: %w", id, err)
		}
		totalDeleted += affected
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}

	// Audit log
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = fmt.Sprintf("%d", id)
	}
	s.audit.Log(ctx, AuditLog{
		UserID:       &userID,
		Action:       "admin.device.batch_delete",
		ResourceType: "device",
		ResourceID:   strings.Join(idStrs, ","),
		Details:      fmt.Sprintf("deleted %d devices", totalDeleted),
	})

	return totalDeleted, nil
}

// UpdateDeviceStatuses updates the status for multiple devices in a single transaction.
// Returns the number of devices actually updated.
func (s *BatchService) UpdateDeviceStatuses(ctx context.Context, ids []int64, status string, userID int64) (int64, error) {
	if remote, err := s.remoteManagedDevices(ctx, ids); err == nil && len(remote) > 0 {
		return 0, ErrRemoteManagedDevice
	}
	if len(ids) == 0 {
		return 0, ErrBatchEmptyIDs
	}

	// Validate status
	if !isValidDeviceStatus(status) {
		return 0, ErrBatchInvalidStatus
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // rollback errors (sql.ErrTxDone after commit) are expected

	// Use raw SQL for batch status update, more efficient than looping UpdateDevice
	// since we only change one field. status is bound 3×: once for SET, twice for
	// the offline_since CASE branches (flip-to-offline stamps, flip-to-online
	// clears). The stamp is RFC3339 (scannerv2.DBTime) like every other engine
	// writer — SQLite CURRENT_TIMESTAMP emits a space-separated form that
	// string-compares as OLDER than any same-day RFC3339 cutoff. Archived rows
	// and merge tombstones are excluded: a manual status write on an archived
	// row must not start its restore clock (only an observation of the device
	// itself may), and tombstones are invisible to the lifecycle.
	now := scannerv2.DBTime(time.Now())
	placeholders := make([]string, len(ids))
	args := make([]interface{}, 0, len(ids)+5)
	args = append(args, status, status, now, status, now)
	for i, id := range ids {
		placeholders[i] = "?"
		args = append(args, id)
	}

	query := fmt.Sprintf(
		`UPDATE devices SET
			status = ?,
			offline_since = CASE
				WHEN ? = 'offline' AND status != 'offline' THEN ?
				WHEN ? = 'online' THEN NULL
				ELSE offline_since
			END,
			updated_at = ?
		WHERE id IN (%s) AND archived_at IS NULL AND identity_merged_into IS NULL`,
		strings.Join(placeholders, ","),
	)

	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("failed to update device statuses: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}

	affected, _ := result.RowsAffected()

	// Audit log
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = fmt.Sprintf("%d", id)
	}
	s.audit.Log(ctx, AuditLog{
		UserID:       &userID,
		Action:       "admin.device.batch_update_status",
		ResourceType: "device",
		ResourceID:   strings.Join(idStrs, ","),
		Details:      fmt.Sprintf("set status=%s for %d devices", status, affected),
	})

	return affected, nil
}

// UpdateDeviceNetworks moves multiple devices to another logical network in
// one transaction. network_id must be a known network; agent-managed devices
// are rejected because their ownership belongs to the reporting network.
func (s *BatchService) UpdateDeviceNetworks(ctx context.Context, ids []int64, networkID int64, userID int64) (int64, error) {
	if remote, err := s.remoteManagedDevices(ctx, ids); err == nil && len(remote) > 0 {
		return 0, ErrRemoteManagedDevice
	}
	if len(ids) == 0 {
		return 0, ErrBatchEmptyIDs
	}
	if networkID <= 0 {
		return 0, ErrBatchInvalidNetwork
	}
	// Existence-only check: networks.created_at is DATETIME and the generated
	// GetNetwork scan is time.Time-sensitive on some SQLite builds. A 1-column
	// probe works on every deployment and is all reassignment needs.
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM networks WHERE id = ?`, networkID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrBatchInvalidNetwork
		}
		return 0, fmt.Errorf("failed to resolve network: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Skip rows that already have a live twin at the same IP in the target
	// network: the (ip_address, network_id) unique index would reject the
	// whole batch. Skips are reported, never silent (#network-ownership).
	conflictRows, err := tx.QueryContext(ctx, `
		SELECT d.id FROM devices d
		WHERE d.id IN (`+strings.TrimRight(strings.Repeat("?,", len(ids)), ",")+`)
		  AND EXISTS (
			SELECT 1 FROM devices t
			WHERE t.ip_address = d.ip_address AND t.network_id = ?
			  AND t.archived_at IS NULL AND t.id != d.id
		  )`, func() []any {
		qargs := make([]any, 0, len(ids)+1)
		for _, id := range ids {
			qargs = append(qargs, id)
		}
		return append(qargs, networkID)
	}()...)
	if err != nil {
		return 0, fmt.Errorf("failed to check network conflicts: %w", err)
	}
	skip := map[int64]bool{}
	for conflictRows.Next() {
		var id int64
		if err := conflictRows.Scan(&id); err == nil {
			skip[id] = true
		}
	}
	_ = conflictRows.Close()

	movable := make([]int64, 0, len(ids))
	for _, id := range ids {
		if !skip[id] {
			movable = append(movable, id)
		}
	}
	if len(movable) == 0 {
		return 0, nil
	}
	ids = movable

	placeholders := make([]string, len(ids))
	args := make([]interface{}, 0, len(ids)+1)
	args = append(args, networkID)
	for i, id := range ids {
		placeholders[i] = "?"
		args = append(args, id)
	}
	query := fmt.Sprintf(
		`UPDATE devices SET network_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id IN (%s)`,
		strings.Join(placeholders, ","),
	)
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("failed to update device networks: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}
	affected, _ := result.RowsAffected()

	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = fmt.Sprintf("%d", id)
	}
	s.audit.Log(ctx, AuditLog{
		UserID:       &userID,
		Action:       "admin.device.batch_update_network",
		ResourceType: "device",
		ResourceID:   strings.Join(idStrs, ","),
		Details:      fmt.Sprintf("moved %d devices to network=%d", affected, networkID),
	})
	return affected, nil
}

// DeleteUsers deletes multiple users by IDs in a single transaction.
// Prevents self-deletion. Returns the number of users actually deleted.
func (s *BatchService) DeleteUsers(ctx context.Context, ids []int64, currentUserID int64) (int64, error) {
	if len(ids) == 0 {
		return 0, ErrBatchEmptyIDs
	}

	// Check for self-delete
	for _, id := range ids {
		if id == currentUserID {
			return 0, ErrBatchSelfDelete
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // rollback errors (sql.ErrTxDone after commit) are expected

	q := db.New(tx).WithTx(tx)
	var totalDeleted int64

	for _, id := range ids {
		affected, err := q.DeleteUser(ctx, id)
		if err != nil {
			return 0, fmt.Errorf("failed to delete user %d: %w", id, err)
		}
		totalDeleted += affected
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit transaction: %w", err)
	}

	// Audit log
	idStrs := make([]string, len(ids))
	for i, id := range ids {
		idStrs[i] = fmt.Sprintf("%d", id)
	}
	s.audit.Log(ctx, AuditLog{
		UserID:       &currentUserID,
		Action:       "admin.user.batch_delete",
		ResourceType: "user",
		ResourceID:   strings.Join(idStrs, ","),
		Details:      fmt.Sprintf("deleted %d users", totalDeleted),
	})

	return totalDeleted, nil
}

// isValidDeviceStatus checks if the given status is a valid device status.
func isValidDeviceStatus(status string) bool {
	switch domain.DeviceStatus(status) {
	case domain.StatusOnline, domain.StatusOffline, domain.StatusUnknown:
		return true
	}
	return false
}

// remoteManagedDevices returns the subset of ids sitting in an agent-managed
// network (networks.agent_id non-empty, #379). Empty error result means
// "could not determine" - the call is allowed through, the same graceful
// degradation the route fence uses.
func (s *BatchService) remoteManagedDevices(ctx context.Context, ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id FROM devices d
		JOIN networks n ON d.network_id = n.id
		WHERE n.agent_id IS NOT NULL AND n.agent_id != ''
		  AND d.id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}
