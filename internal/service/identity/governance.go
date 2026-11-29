// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package identity

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"mibee-steward/internal/domain"
)

var (
	ErrInvalidIdentityOperation = errors.New("invalid identity operation")
	ErrIdentityConflict         = errors.New("identity operation conflicts with current state")
	ErrIdentityForbidden        = errors.New("identity operation is outside scope or origin")
	ErrIdentityIPConflict       = errors.New("identity undo conflicts with an active IP slot")
)

// MergeInput is the explicit human request to soft-merge two device rows.
type MergeInput struct {
	SourceDeviceID int64  `json:"source_device_id"`
	TargetDeviceID int64  `json:"target_device_id"`
	Reason         string `json:"reason"`
}

// UndoInput records why an active merge is being reversed.
type UndoInput struct {
	Reason string `json:"reason"`
}

// AliasInput is the explicit human request to trust a MAC as a device alias.
type AliasInput struct {
	MACAddress string `json:"mac_address"`
	DeviceID   int64  `json:"device_id"`
	Note       string `json:"note"`
}

// AliasRevokeInput records why an approved alias is being revoked.
type AliasRevokeInput struct {
	Reason string `json:"reason"`
}

type queryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type identityDeviceState struct {
	ID              int64
	Name            string
	IPAddress       string
	MACAddress      string
	NetworkID       sql.NullInt64
	ArchivedAt      sql.NullTime
	ArchivePin      string
	ArchiveOverride sql.NullInt64
	MergedInto      sql.NullInt64
}

// Merge creates a reversible identity link and archives the source without
// deleting or rekeying its historical rows. Every participant is authorized in
// the same transaction; candidate scores never call this method.
func (s *Service) Merge(ctx context.Context, scope domain.Scope, actorID int64, in MergeInput) (domain.IdentityMerge, error) {
	reason, err := cleanRequiredReason(in.Reason)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	if in.SourceDeviceID <= 0 || in.TargetDeviceID <= 0 || in.SourceDeviceID == in.TargetDeviceID {
		return domain.IdentityMerge{}, fmt.Errorf("%w: source and target must be distinct positive device ids", ErrInvalidIdentityOperation)
	}
	if actorID <= 0 {
		return domain.IdentityMerge{}, fmt.Errorf("%w: actor is required", ErrInvalidIdentityOperation)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	defer func() { _ = tx.Rollback() }()

	source, err := s.loadDeviceState(ctx, tx, in.SourceDeviceID)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	target, err := s.loadDeviceState(ctx, tx, in.TargetDeviceID)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	if err := authorizeIdentityDevice(ctx, tx, scope, source); err != nil {
		return domain.IdentityMerge{}, err
	}
	if err := authorizeIdentityDevice(ctx, tx, scope, target); err != nil {
		return domain.IdentityMerge{}, err
	}
	if source.MergedInto.Valid {
		return domain.IdentityMerge{}, fmt.Errorf("%w: source is already merged", ErrIdentityConflict)
	}
	if target.MergedInto.Valid || target.ArchivedAt.Valid {
		return domain.IdentityMerge{}, fmt.Errorf("%w: target must be an active independent device", ErrIdentityConflict)
	}
	var sourceIsTarget int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_merges WHERE target_device_id=? AND status='active'`, source.ID).Scan(&sourceIsTarget); err != nil {
		return domain.IdentityMerge{}, err
	}
	if sourceIsTarget != 0 {
		return domain.IdentityMerge{}, fmt.Errorf("%w: source is already a canonical target; merge chains are not allowed", ErrIdentityConflict)
	}

	macs, err := s.sourceMACs(ctx, tx, source)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	existing, err := approvedAliasTargets(ctx, tx, macs)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	for mac, aliasDeviceID := range existing {
		canonical, canonErr := canonicalDeviceID(ctx, tx, aliasDeviceID)
		if canonErr != nil {
			return domain.IdentityMerge{}, canonErr
		}
		if canonical != source.ID && canonical != target.ID {
			return domain.IdentityMerge{}, fmt.Errorf("%w: mac %s is already approved for another device", ErrIdentityConflict, mac)
		}
	}

	now := s.now().UTC()
	result, err := tx.ExecContext(ctx, `INSERT INTO identity_merges
		(source_device_id, target_device_id, status, reason, source_archived_at,
		 source_archive_pin, source_archive_offline_days_override, created_by, created_at)
		VALUES(?, ?, 'active', ?, ?, ?, ?, ?, ?)`,
		source.ID, target.ID, reason, nullableTime(source.ArchivedAt), source.ArchivePin,
		nullableInt64(source.ArchiveOverride), actorID, now)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	mergeID, err := result.LastInsertId()
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	updated, err := tx.ExecContext(ctx, `UPDATE devices SET
		identity_merged_into=?, archived_at=COALESCE(archived_at, ?), archive_pin='force_archive', updated_at=?
		WHERE id=? AND identity_merged_into IS NULL`, target.ID, now, now, source.ID)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	if n, rowsErr := updated.RowsAffected(); rowsErr != nil || n != 1 {
		return domain.IdentityMerge{}, fmt.Errorf("%w: source merge state changed concurrently", ErrIdentityConflict)
	}
	for _, mac := range macs {
		if _, approved := existing[mac]; approved {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO identity_mac_aliases
			(mac_address, device_id, status, note, merge_id, created_by, created_at)
			VALUES(?, ?, 'approved', ?, ?, ?, ?)`, mac, target.ID, "created by explicit device merge", mergeID, actorID, now); err != nil {
			return domain.IdentityMerge{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return domain.IdentityMerge{}, err
	}
	return s.getMerge(ctx, mergeID)
}

// UndoMerge reverses an active soft merge as a new durable state transition.
// If restoring the source would collide with a live IP slot, the operation is
// rejected atomically and remains active.
func (s *Service) UndoMerge(ctx context.Context, scope domain.Scope, actorID int64, mergeID int64, in UndoInput) (domain.IdentityMerge, error) {
	reason, err := cleanRequiredReason(in.Reason)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	if mergeID <= 0 || actorID <= 0 {
		return domain.IdentityMerge{}, fmt.Errorf("%w: merge id and actor are required", ErrInvalidIdentityOperation)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	defer func() { _ = tx.Rollback() }()

	merge, err := s.getMergeOn(ctx, tx, mergeID)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	source, err := s.loadDeviceState(ctx, tx, merge.SourceDeviceID)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	target, err := s.loadDeviceState(ctx, tx, merge.TargetDeviceID)
	if err != nil {
		return domain.IdentityMerge{}, err
	}
	if err := authorizeIdentityDevice(ctx, tx, scope, source); err != nil {
		return domain.IdentityMerge{}, err
	}
	if err := authorizeIdentityDevice(ctx, tx, scope, target); err != nil {
		return domain.IdentityMerge{}, err
	}
	if merge.Status != "active" || !source.MergedInto.Valid || source.MergedInto.Int64 != target.ID {
		return domain.IdentityMerge{}, fmt.Errorf("%w: merge is not active", ErrIdentityConflict)
	}
	if merge.SourceArchivedAt == nil {
		conflict, conflictErr := identityIPSlotConflict(ctx, tx, source)
		if conflictErr != nil {
			return domain.IdentityMerge{}, conflictErr
		}
		if conflict {
			return domain.IdentityMerge{}, ErrIdentityIPConflict
		}
	}

	now := s.now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE identity_mac_aliases SET status='revoked', revoked_by=?, revoked_at=?, revocation_reason=?
		WHERE merge_id=? AND status='approved'`, actorID, now, reason, mergeID); err != nil {
		return domain.IdentityMerge{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET identity_merged_into=NULL, archived_at=?, archive_pin=?,
		archive_offline_days_override=?, updated_at=? WHERE id=?`, nullableTimePtr(merge.SourceArchivedAt),
		merge.SourceArchivePin, nullableInt64Ptr(merge.SourceArchiveOfflineOverride), now, source.ID); err != nil {
		return domain.IdentityMerge{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE identity_merges SET status='undone', undone_by=?, undone_at=?, undo_reason=? WHERE id=? AND status='active'`,
		actorID, now, reason, mergeID); err != nil {
		return domain.IdentityMerge{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.IdentityMerge{}, err
	}
	return s.getMerge(ctx, mergeID)
}

// ApproveAlias records a human-approved MAC alias. Revoked decisions remain in
// history; re-approval inserts a new row rather than erasing the old one.
func (s *Service) ApproveAlias(ctx context.Context, scope domain.Scope, actorID int64, in AliasInput) (domain.IdentityAlias, error) {
	mac, err := normalizeIdentityMAC(in.MACAddress)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	note := strings.TrimSpace(in.Note)
	if len(note) > 500 {
		return domain.IdentityAlias{}, fmt.Errorf("%w: alias note exceeds 500 characters", ErrInvalidIdentityOperation)
	}
	if in.DeviceID <= 0 || actorID <= 0 {
		return domain.IdentityAlias{}, fmt.Errorf("%w: device id and actor are required", ErrInvalidIdentityOperation)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	defer func() { _ = tx.Rollback() }()
	device, err := s.loadDeviceState(ctx, tx, in.DeviceID)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	if err := authorizeIdentityDevice(ctx, tx, scope, device); err != nil {
		return domain.IdentityAlias{}, err
	}
	if device.MergedInto.Valid || device.ArchivedAt.Valid {
		return domain.IdentityAlias{}, fmt.Errorf("%w: alias target must be an active independent device", ErrIdentityConflict)
	}
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM identity_mac_aliases WHERE mac_address=? AND status='approved'`, mac).Scan(&existing); err != nil {
		return domain.IdentityAlias{}, err
	}
	if existing != 0 {
		return domain.IdentityAlias{}, fmt.Errorf("%w: mac already has an approved alias", ErrIdentityConflict)
	}
	now := s.now().UTC()
	result, err := tx.ExecContext(ctx, `INSERT INTO identity_mac_aliases
		(mac_address, device_id, status, note, created_by, created_at) VALUES(?, ?, 'approved', ?, ?, ?)`,
		mac, device.ID, note, actorID, now)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.IdentityAlias{}, err
	}
	return s.getAlias(ctx, id)
}

// RevokeAlias reverses an approved alias while preserving its audit history.
func (s *Service) RevokeAlias(ctx context.Context, scope domain.Scope, actorID int64, aliasID int64, in AliasRevokeInput) (domain.IdentityAlias, error) {
	reason, err := cleanRequiredReason(in.Reason)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	if aliasID <= 0 || actorID <= 0 {
		return domain.IdentityAlias{}, fmt.Errorf("%w: alias id and actor are required", ErrInvalidIdentityOperation)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	defer func() { _ = tx.Rollback() }()
	alias, err := s.getAliasOn(ctx, tx, aliasID)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	device, err := s.loadDeviceState(ctx, tx, alias.DeviceID)
	if err != nil {
		return domain.IdentityAlias{}, err
	}
	if err := authorizeIdentityDevice(ctx, tx, scope, device); err != nil {
		return domain.IdentityAlias{}, err
	}
	if alias.MergeID != nil {
		merge, mergeErr := s.getMergeOn(ctx, tx, *alias.MergeID)
		if mergeErr != nil {
			return domain.IdentityAlias{}, mergeErr
		}
		source, sourceErr := s.loadDeviceState(ctx, tx, merge.SourceDeviceID)
		if sourceErr != nil {
			return domain.IdentityAlias{}, sourceErr
		}
		if err := authorizeIdentityDevice(ctx, tx, scope, source); err != nil {
			return domain.IdentityAlias{}, err
		}
	}
	if alias.Status != "approved" {
		return domain.IdentityAlias{}, fmt.Errorf("%w: alias is not approved", ErrIdentityConflict)
	}
	now := s.now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE identity_mac_aliases SET status='revoked', revoked_by=?, revoked_at=?, revocation_reason=? WHERE id=? AND status='approved'`,
		actorID, now, reason, aliasID); err != nil {
		return domain.IdentityAlias{}, err
	}
	if err := tx.Commit(); err != nil {
		return domain.IdentityAlias{}, err
	}
	return s.getAlias(ctx, aliasID)
}

// ListMerges returns scoped durable merge history.
func (s *Service) ListMerges(ctx context.Context, scope domain.Scope, status string, limit, offset int) (domain.IdentityMergeList, error) {
	status, limit, offset, err := normalizeIdentityList(status, "active", limit, offset)
	if err != nil {
		return domain.IdentityMergeList{}, err
	}
	where, args := mergeScope(scope)
	query := `SELECT m.id, m.source_device_id, m.target_device_id, s.name, t.name,
		s.ip_address, t.ip_address, s.mac_address, t.mac_address, m.status, m.reason,
		m.created_by, m.created_at, m.undone_by, m.undone_at, m.undo_reason,
		m.source_archived_at, m.source_archive_pin, m.source_archive_offline_days_override
		FROM identity_merges m JOIN devices s ON s.id=m.source_device_id JOIN devices t ON t.id=m.target_device_id
		WHERE (?='all' OR m.status=?)` + where + ` ORDER BY m.created_at DESC, m.id DESC LIMIT ? OFFSET ?`
	args = append([]any{status, status}, args...)
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return domain.IdentityMergeList{}, err
	}
	defer rows.Close()
	merges := make([]domain.IdentityMerge, 0)
	for rows.Next() {
		merge, scanErr := scanMerge(rows)
		if scanErr != nil {
			return domain.IdentityMergeList{}, scanErr
		}
		merges = append(merges, merge)
	}
	if err := rows.Err(); err != nil {
		return domain.IdentityMergeList{}, err
	}
	countQuery := `SELECT COUNT(*) FROM identity_merges m JOIN devices s ON s.id=m.source_device_id JOIN devices t ON t.id=m.target_device_id WHERE (?='all' OR m.status=?)` + where
	countArgs := append([]any{status, status}, argsForScope(scope)...)
	var total int
	if err := s.db.QueryRowContext(ctx, countQuery, countArgs...).Scan(&total); err != nil {
		return domain.IdentityMergeList{}, err
	}
	return domain.IdentityMergeList{Merges: merges, Total: total, Limit: limit, Offset: offset}, nil
}

// ListAliases returns the scoped approved/revoked MAC alias registry.
func (s *Service) ListAliases(ctx context.Context, scope domain.Scope, status string, limit, offset int) (domain.IdentityAliasList, error) {
	status, limit, offset, err := normalizeIdentityList(status, "approved", limit, offset)
	if err != nil {
		return domain.IdentityAliasList{}, err
	}
	scopeSQL, scopeArgs := scopeClause(scope, "d")
	mergeScopeSQL, mergeScopeArgs := aliasMergeScope(scope)
	query := `SELECT a.id, a.mac_address, a.device_id, d.name, a.status, a.note, a.merge_id,
		a.created_by, a.created_at, a.revoked_by, a.revoked_at, a.revocation_reason
		FROM identity_mac_aliases a JOIN devices d ON d.id=a.device_id
		WHERE (?='all' OR a.status=?)` + scopeSQL + mergeScopeSQL + ` ORDER BY a.created_at DESC, a.id DESC LIMIT ? OFFSET ?`
	args := append([]any{status, status}, scopeArgs...)
	args = append(args, mergeScopeArgs...)
	args = append(args, limit, offset)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return domain.IdentityAliasList{}, err
	}
	defer rows.Close()
	aliases := make([]domain.IdentityAlias, 0)
	for rows.Next() {
		alias, scanErr := scanAlias(rows)
		if scanErr != nil {
			return domain.IdentityAliasList{}, scanErr
		}
		aliases = append(aliases, alias)
	}
	if err := rows.Err(); err != nil {
		return domain.IdentityAliasList{}, err
	}
	countQuery := `SELECT COUNT(*) FROM identity_mac_aliases a JOIN devices d ON d.id=a.device_id WHERE (?='all' OR a.status=?)` + scopeSQL + mergeScopeSQL
	countArgs := append([]any{status, status}, scopeArgs...)
	countArgs = append(countArgs, mergeScopeArgs...)
	var total int
	if err := s.db.QueryRowContext(ctx, countQuery, countArgs...).Scan(&total); err != nil {
		return domain.IdentityAliasList{}, err
	}
	return domain.IdentityAliasList{Aliases: aliases, Total: total, Limit: limit, Offset: offset}, nil
}

func (s *Service) getMerge(ctx context.Context, id int64) (domain.IdentityMerge, error) {
	return s.getMergeOn(ctx, s.db, id)
}

func (s *Service) getMergeOn(ctx context.Context, q queryRower, id int64) (domain.IdentityMerge, error) {
	return scanMerge(q.QueryRowContext(ctx, `SELECT m.id, m.source_device_id, m.target_device_id, s.name, t.name,
		s.ip_address, t.ip_address, s.mac_address, t.mac_address, m.status, m.reason,
		m.created_by, m.created_at, m.undone_by, m.undone_at, m.undo_reason,
		m.source_archived_at, m.source_archive_pin, m.source_archive_offline_days_override
		FROM identity_merges m JOIN devices s ON s.id=m.source_device_id JOIN devices t ON t.id=m.target_device_id WHERE m.id=?`, id))
}

func scanMerge(row rowScanner) (domain.IdentityMerge, error) {
	var merge domain.IdentityMerge
	var createdAt sql.NullTime
	var undoneAt sql.NullTime
	var sourceArchivedAt sql.NullTime
	var undoneBy, sourceOverride sql.NullInt64
	if err := row.Scan(&merge.ID, &merge.SourceDeviceID, &merge.TargetDeviceID, &merge.SourceName, &merge.TargetName,
		&merge.SourceIPAddress, &merge.TargetIPAddress, &merge.SourceMACAddress, &merge.TargetMACAddress,
		&merge.Status, &merge.Reason, &merge.CreatedBy, &createdAt, &undoneBy, &undoneAt, &merge.UndoReason,
		&sourceArchivedAt, &merge.SourceArchivePin, &sourceOverride); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return merge, ErrDeviceNotFound
		}
		return merge, err
	}
	merge.CreatedAt = createdAt.Time
	if undoneBy.Valid {
		id := undoneBy.Int64
		merge.UndoneBy = &id
	}
	if undoneAt.Valid {
		t := undoneAt.Time
		merge.UndoneAt = &t
	}
	if sourceArchivedAt.Valid {
		t := sourceArchivedAt.Time
		merge.SourceArchivedAt = &t
	}
	if sourceOverride.Valid {
		v := sourceOverride.Int64
		merge.SourceArchiveOfflineOverride = &v
	}
	return merge, nil
}

func (s *Service) getAlias(ctx context.Context, id int64) (domain.IdentityAlias, error) {
	return s.getAliasOn(ctx, s.db, id)
}

func (s *Service) getAliasOn(ctx context.Context, q queryRower, id int64) (domain.IdentityAlias, error) {
	return scanAlias(q.QueryRowContext(ctx, `SELECT a.id, a.mac_address, a.device_id, d.name, a.status, a.note, a.merge_id,
		a.created_by, a.created_at, a.revoked_by, a.revoked_at, a.revocation_reason
		FROM identity_mac_aliases a JOIN devices d ON d.id=a.device_id WHERE a.id=?`, id))
}

func scanAlias(row rowScanner) (domain.IdentityAlias, error) {
	var alias domain.IdentityAlias
	var createdAt sql.NullTime
	var revokedAt sql.NullTime
	var mergeID, revokedBy sql.NullInt64
	if err := row.Scan(&alias.ID, &alias.MACAddress, &alias.DeviceID, &alias.DeviceName, &alias.Status, &alias.Note,
		&mergeID, &alias.CreatedBy, &createdAt, &revokedBy, &revokedAt, &alias.RevocationReason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return alias, ErrDeviceNotFound
		}
		return alias, err
	}
	alias.CreatedAt = createdAt.Time
	if mergeID.Valid {
		id := mergeID.Int64
		alias.MergeID = &id
	}
	if revokedBy.Valid {
		id := revokedBy.Int64
		alias.RevokedBy = &id
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		alias.RevokedAt = &t
	}
	return alias, nil
}

func (s *Service) loadDeviceState(ctx context.Context, q queryRower, id int64) (identityDeviceState, error) {
	var device identityDeviceState
	err := q.QueryRowContext(ctx, `SELECT id, name, ip_address, mac_address, network_id, archived_at,
		archive_pin, archive_offline_days_override, identity_merged_into FROM devices WHERE id=?`, id).Scan(
		&device.ID, &device.Name, &device.IPAddress, &device.MACAddress, &device.NetworkID, &device.ArchivedAt,
		&device.ArchivePin, &device.ArchiveOverride, &device.MergedInto)
	if errors.Is(err, sql.ErrNoRows) {
		return device, ErrDeviceNotFound
	}
	return device, err
}

func authorizeIdentityDevice(ctx context.Context, q queryRower, scope domain.Scope, device identityDeviceState) error {
	if !scope.IsGlobal() && (!device.NetworkID.Valid || !scope.AllowsNetwork(device.NetworkID.Int64)) {
		return ErrIdentityForbidden
	}
	var agentID sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT n.agent_id FROM devices d LEFT JOIN networks n ON n.id=d.network_id WHERE d.id=?`, device.ID).Scan(&agentID); err != nil {
		return err
	}
	if agentID.Valid && strings.TrimSpace(agentID.String) != "" {
		return ErrIdentityForbidden
	}
	return nil
}

func (s *Service) sourceMACs(ctx context.Context, q queryRower, source identityDeviceState) ([]string, error) {
	set := make(map[string]struct{})
	add := func(raw string) {
		if mac, err := normalizeIdentityMAC(raw); err == nil {
			set[mac] = struct{}{}
		}
	}
	add(source.MACAddress)
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT mac_address FROM device_interfaces WHERE device_id=? AND mac_address<>''`, source.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var mac string
		if err := rows.Scan(&mac); err != nil {
			_ = rows.Close()
			return nil, err
		}
		add(mac)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(set))
	for mac := range set {
		out = append(out, mac)
	}
	sort.Strings(out)
	return out, nil
}

func approvedAliasTargets(ctx context.Context, q queryRower, macs []string) (map[string]int64, error) {
	out := make(map[string]int64)
	if len(macs) == 0 {
		return out, nil
	}
	query := `SELECT mac_address, device_id FROM identity_mac_aliases WHERE status='approved' AND mac_address IN (` + placeholders(len(macs)) + `)`
	args := make([]any, len(macs))
	for i, mac := range macs {
		args[i] = mac
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var mac string
		var id int64
		if err := rows.Scan(&mac, &id); err != nil {
			return nil, err
		}
		out[mac] = id
	}
	return out, rows.Err()
}

func canonicalDeviceID(ctx context.Context, q queryRower, id int64) (int64, error) {
	var canonical int64
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(identity_merged_into, id) FROM devices WHERE id=?`, id).Scan(&canonical); err != nil {
		return 0, err
	}
	return canonical, nil
}

func identityIPSlotConflict(ctx context.Context, q queryRower, source identityDeviceState) (bool, error) {
	networkSQL, networkArgs := identityNetworkMatch(source.NetworkID)
	args := append([]any{source.IPAddress}, networkArgs...)
	args = append(args, source.ID)
	var id int64
	err := q.QueryRowContext(ctx, `SELECT id FROM devices WHERE ip_address=? AND `+networkSQL+` AND id<>? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func identityNetworkMatch(networkID sql.NullInt64) (string, []any) {
	if networkID.Valid {
		return "network_id = ?", []any{networkID.Int64}
	}
	return "network_id IS NULL", nil
}

func normalizeIdentityMAC(raw string) (string, error) {
	mac, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(mac) != 6 {
		return "", fmt.Errorf("%w: invalid unicast MAC address", ErrInvalidIdentityOperation)
	}
	normalized := strings.ToLower(mac.String())
	if mac[0]&0x01 != 0 || normalized == "00:00:00:00:00:00" || normalized == "ff:ff:ff:ff:ff:ff" {
		return "", fmt.Errorf("%w: invalid unicast MAC address", ErrInvalidIdentityOperation)
	}
	return normalized, nil
}

func cleanRequiredReason(raw string) (string, error) {
	reason := strings.TrimSpace(raw)
	if reason == "" || len(reason) > 500 {
		return "", fmt.Errorf("%w: reason must contain 1..500 characters", ErrInvalidIdentityOperation)
	}
	return reason, nil
}

func normalizeIdentityList(status, defaultStatus string, limit, offset int) (string, int, int, error) {
	if status == "" {
		status = defaultStatus
	}
	if status != "active" && status != "undone" && status != "approved" && status != "revoked" && status != "all" {
		return "", 0, 0, fmt.Errorf("%w: unknown status %q", ErrInvalidIdentityOperation, status)
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		return "", 0, 0, fmt.Errorf("%w: offset must be >= 0", ErrInvalidIdentityOperation)
	}
	return status, limit, offset, nil
}

func mergeScope(scope domain.Scope) (string, []any) {
	sourceSQL, sourceArgs := scopeClause(scope, "s")
	targetSQL, targetArgs := scopeClause(scope, "t")
	return sourceSQL + targetSQL, append(sourceArgs, targetArgs...)
}

func aliasMergeScope(scope domain.Scope) (string, []any) {
	if scope.IsGlobal() {
		return "", nil
	}
	sourceSQL, sourceArgs := scopeClause(scope, "ms")
	targetSQL, targetArgs := scopeClause(scope, "mt")
	clause := ` AND (a.merge_id IS NULL OR EXISTS (
		SELECT 1 FROM identity_merges m
		JOIN devices ms ON ms.id=m.source_device_id
		JOIN devices mt ON mt.id=m.target_device_id
		WHERE m.id=a.merge_id` + sourceSQL + targetSQL + `))`
	return clause, append(sourceArgs, targetArgs...)
}

func argsForScope(scope domain.Scope) []any {
	_, args := mergeScope(scope)
	return args
}

func nullableTime(value sql.NullTime) any {
	if !value.Valid {
		return nil
	}
	return value.Time
}

func nullableTimePtr(value *time.Time) any {
	if value == nil {
		return nil
	}
	return *value
}

func nullableInt64(value sql.NullInt64) any {
	if !value.Valid {
		return nil
	}
	return value.Int64
}

func nullableInt64Ptr(value *int64) any {
	if value == nil {
		return nil
	}
	return *value
}
