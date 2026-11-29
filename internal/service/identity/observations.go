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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"mibee-steward/internal/domain"
)

// CenterObservation is the bounded center-local DHCP/ARP fact persisted by the
// passive discovery sources. It deliberately excludes raw packets and arbitrary
// payloads; Details is filtered to a small allowlist before storage.
type CenterObservation struct {
	Source     string
	IPAddress  string
	MACAddress string
	NetworkID  int64
	ObservedAt time.Time
	Details    map[string]string
}

// RecordCenterObservation persists one idempotent center-local observation.
// Discovery failures are logged by the caller and never block device discovery.
func (s *Service) RecordCenterObservation(ctx context.Context, in CenterObservation) error {
	kind, err := observationKind(in.Source)
	if err != nil {
		return err
	}
	ip := net.ParseIP(strings.TrimSpace(in.IPAddress))
	if ip == nil {
		return fmt.Errorf("%w: observation IP is invalid", ErrInvalidIdentityOperation)
	}
	mac, err := normalizeIdentityMAC(in.MACAddress)
	if err != nil {
		return err
	}
	observedAt := in.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = s.now().UTC()
	}
	details := filterObservationDetails(in.Details)
	rawDetails, err := json.Marshal(details)
	if err != nil {
		return err
	}
	correlation := "ip:" + ip.String()
	if kind == "dhcp_lease" {
		correlation = "mac:" + mac
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte(strings.Join([]string{in.Source, kind, ip.String(), mac, observedAt.Format(time.RFC3339Nano)}, "\x00")))
	eventKey := hex.EncodeToString(hash.Sum(nil))
	deviceID, err := s.resolveObservationDevice(ctx, mac)
	if err != nil {
		return err
	}
	var networkID any
	if in.NetworkID > 0 {
		networkID = in.NetworkID
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR IGNORE INTO identity_observations
		(event_key, device_id, kind, source, network_id, mac_address, ip_address,
		 correlation_key, details_json, observed_at, received_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		eventKey, deviceID, kind, in.Source, networkID, mac, ip.String(), correlation,
		string(rawDetails), observedAt, s.now().UTC())
	return err
}

// Timeline returns the causal center-local observation stream plus durable
// merge/alias decisions for one device and its actively merged sources.
func (s *Service) Timeline(ctx context.Context, scope domain.Scope, deviceID int64, limit int) (domain.IdentityTimeline, error) {
	if deviceID <= 0 {
		return domain.IdentityTimeline{}, fmt.Errorf("%w: device id is required", ErrInvalidIdentityOperation)
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	device, err := s.loadDeviceState(ctx, s.db, deviceID)
	if err != nil {
		return domain.IdentityTimeline{}, err
	}
	if err := authorizeIdentityDevice(ctx, s.db, scope, device); err != nil {
		return domain.IdentityTimeline{}, err
	}

	related := map[int64]struct{}{deviceID: {}}
	allowedMergeIDs := make(map[int64]struct{})
	events := make([]domain.IdentityTimelineEvent, 0)
	mergeRows, err := s.db.QueryContext(ctx, `SELECT m.id, m.source_device_id, m.target_device_id, s.name, t.name,
		s.ip_address, t.ip_address, s.mac_address, t.mac_address, m.status, m.reason,
		m.created_by, m.created_at, m.undone_by, m.undone_at, m.undo_reason,
		m.source_archived_at, m.source_archive_pin, m.source_archive_offline_days_override
		FROM identity_merges m JOIN devices s ON s.id=m.source_device_id JOIN devices t ON t.id=m.target_device_id
		WHERE m.source_device_id=? OR m.target_device_id=? ORDER BY m.created_at DESC, m.id DESC`, deviceID, deviceID)
	if err != nil {
		return domain.IdentityTimeline{}, err
	}
	merges := make([]domain.IdentityMerge, 0)
	for mergeRows.Next() {
		merge, scanErr := scanMerge(mergeRows)
		if scanErr != nil {
			_ = mergeRows.Close()
			return domain.IdentityTimeline{}, scanErr
		}
		merges = append(merges, merge)
	}
	if err := mergeRows.Err(); err != nil {
		_ = mergeRows.Close()
		return domain.IdentityTimeline{}, err
	}
	if err := mergeRows.Close(); err != nil {
		return domain.IdentityTimeline{}, err
	}
	for _, merge := range merges {
		if !scope.IsGlobal() {
			allowed, scopeErr := identityParticipantsInScope(ctx, s.db, scope, merge.SourceDeviceID, merge.TargetDeviceID)
			if scopeErr != nil {
				return domain.IdentityTimeline{}, scopeErr
			}
			if !allowed {
				continue
			}
		}
		allowedMergeIDs[merge.ID] = struct{}{}
		related[merge.SourceDeviceID] = struct{}{}
		related[merge.TargetDeviceID] = struct{}{}
		actor := merge.CreatedBy
		events = append(events, domain.IdentityTimelineEvent{
			ID: fmt.Sprintf("merge:%d", merge.ID), Kind: "merge", OccurredAt: merge.CreatedAt, RecordedAt: merge.CreatedAt,
			DeviceID: int64Ptr(merge.TargetDeviceID), SourceDeviceID: int64Ptr(merge.SourceDeviceID),
			MACAddress: merge.SourceMACAddress, IPAddress: merge.SourceIPAddress, Source: "identity_governance",
			CorrelationKey: fmt.Sprintf("merge:%d", merge.ID),
			Summary:        fmt.Sprintf("Merged device #%d (%s) into #%d (%s)", merge.SourceDeviceID, merge.SourceName, merge.TargetDeviceID, merge.TargetName),
			Details:        map[string]string{"reason": merge.Reason}, ActorUserID: &actor,
		})
		if merge.UndoneAt != nil {
			undoActor := int64(0)
			if merge.UndoneBy != nil {
				undoActor = *merge.UndoneBy
			}
			var undoActorPtr *int64
			if undoActor != 0 {
				undoActorPtr = &undoActor
			}
			events = append(events, domain.IdentityTimelineEvent{
				ID: fmt.Sprintf("merge_undo:%d", merge.ID), Kind: "merge_undo", OccurredAt: *merge.UndoneAt, RecordedAt: *merge.UndoneAt,
				DeviceID: int64Ptr(merge.TargetDeviceID), SourceDeviceID: int64Ptr(merge.SourceDeviceID),
				MACAddress: merge.SourceMACAddress, IPAddress: merge.SourceIPAddress, Source: "identity_governance",
				CorrelationKey: fmt.Sprintf("merge:%d", merge.ID),
				Summary:        fmt.Sprintf("Undid merge of device #%d into #%d", merge.SourceDeviceID, merge.TargetDeviceID),
				Details:        map[string]string{"reason": merge.UndoReason}, ActorUserID: undoActorPtr,
			})
		}
	}

	relatedIDs := sortedInt64Set(related)
	macSet := make(map[string]struct{})
	deviceRows, err := s.db.QueryContext(ctx, `SELECT id, mac_address, scan_attributes FROM devices WHERE id IN (`+placeholders(len(relatedIDs))+`)`, int64Args(relatedIDs)...)
	if err != nil {
		return domain.IdentityTimeline{}, err
	}
	for deviceRows.Next() {
		var ignored int64
		var mac, attrs string
		if err := deviceRows.Scan(&ignored, &mac, &attrs); err != nil {
			_ = deviceRows.Close()
			return domain.IdentityTimeline{}, err
		}
		if normalized, macErr := normalizeIdentityMAC(mac); macErr == nil {
			macSet[normalized] = struct{}{}
		}
		for _, alias := range parseMACAliases(attrs) {
			if normalized, macErr := normalizeIdentityMAC(alias); macErr == nil {
				macSet[normalized] = struct{}{}
			}
		}
	}
	if err := deviceRows.Err(); err != nil {
		_ = deviceRows.Close()
		return domain.IdentityTimeline{}, err
	}
	if err := deviceRows.Close(); err != nil {
		return domain.IdentityTimeline{}, err
	}

	aliasRows, err := s.db.QueryContext(ctx, `SELECT a.id, a.mac_address, a.device_id, d.name, a.status, a.note, a.merge_id,
		a.created_by, a.created_at, a.revoked_by, a.revoked_at, a.revocation_reason
		FROM identity_mac_aliases a JOIN devices d ON d.id=a.device_id
		WHERE a.device_id IN (`+placeholders(len(relatedIDs))+`) ORDER BY a.created_at DESC, a.id DESC`, int64Args(relatedIDs)...)
	if err != nil {
		return domain.IdentityTimeline{}, err
	}
	for aliasRows.Next() {
		alias, scanErr := scanAlias(aliasRows)
		if scanErr != nil {
			_ = aliasRows.Close()
			return domain.IdentityTimeline{}, scanErr
		}
		if !scope.IsGlobal() && alias.MergeID != nil {
			if _, allowed := allowedMergeIDs[*alias.MergeID]; !allowed {
				continue
			}
		}
		if alias.Status == "approved" {
			macSet[alias.MACAddress] = struct{}{}
		}
		actor := alias.CreatedBy
		kind := "alias_approved"
		summary := fmt.Sprintf("Approved MAC alias %s for device #%d (%s)", alias.MACAddress, alias.DeviceID, alias.DeviceName)
		details := map[string]string{"note": alias.Note}
		occurred := alias.CreatedAt
		if alias.Status == "revoked" && alias.RevokedAt != nil {
			kind = "alias_revoked"
			summary = fmt.Sprintf("Revoked MAC alias %s for device #%d (%s)", alias.MACAddress, alias.DeviceID, alias.DeviceName)
			details["reason"] = alias.RevocationReason
			occurred = *alias.RevokedAt
			if alias.RevokedBy != nil {
				actor = *alias.RevokedBy
			}
		}
		events = append(events, domain.IdentityTimelineEvent{
			ID: fmt.Sprintf("alias:%d", alias.ID), Kind: kind, OccurredAt: occurred, RecordedAt: occurred,
			DeviceID: int64Ptr(alias.DeviceID), MACAddress: alias.MACAddress, Source: "identity_governance",
			CorrelationKey: "mac:" + alias.MACAddress, Summary: summary, Details: details, ActorUserID: &actor,
		})
	}
	if err := aliasRows.Err(); err != nil {
		_ = aliasRows.Close()
		return domain.IdentityTimeline{}, err
	}
	if err := aliasRows.Close(); err != nil {
		return domain.IdentityTimeline{}, err
	}

	macs := make([]string, 0, len(macSet))
	for mac := range macSet {
		macs = append(macs, mac)
	}
	sort.Strings(macs)
	observationWhere := `device_id IN (` + placeholders(len(relatedIDs)) + `)`
	observationArgs := int64Args(relatedIDs)
	if len(macs) > 0 {
		observationWhere += ` OR mac_address IN (` + placeholders(len(macs)) + `)`
		observationArgs = append(observationArgs, stringArgs(macs)...)
	}
	if !scope.IsGlobal() {
		observationWhere = `(` + observationWhere + `)`
		if len(scope.NetworkIDs) == 0 {
			return domain.IdentityTimeline{DeviceID: deviceID, CenterLocalOnly: true, Events: []domain.IdentityTimelineEvent{}, Limit: limit}, nil
		}
		observationWhere += ` AND network_id IN (` + placeholders(len(scope.NetworkIDs)) + `)`
		observationArgs = append(observationArgs, int64Args(scope.NetworkIDs)...)
	}
	observationRows, err := s.db.QueryContext(ctx, `SELECT id, device_id, kind, source, mac_address, ip_address,
		correlation_key, details_json, observed_at, received_at FROM identity_observations
		WHERE `+observationWhere+` ORDER BY observed_at DESC, id DESC LIMIT ?`, append(observationArgs, limit)...)
	if err != nil {
		return domain.IdentityTimeline{}, err
	}
	for observationRows.Next() {
		var id int64
		var device sql.NullInt64
		var kind, source, mac, ip, correlation, rawDetails string
		var observedAt, receivedAt sql.NullTime
		if err := observationRows.Scan(&id, &device, &kind, &source, &mac, &ip, &correlation, &rawDetails, &observedAt, &receivedAt); err != nil {
			_ = observationRows.Close()
			return domain.IdentityTimeline{}, err
		}
		details := make(map[string]string)
		_ = json.Unmarshal([]byte(rawDetails), &details)
		summary := "ARP cache entry observed"
		if kind == "dhcp_lease" {
			summary = "DHCP lease observed"
		}
		summary += fmt.Sprintf(" for %s (%s)", ip, mac)
		var devicePtr *int64
		if device.Valid {
			devicePtr = int64Ptr(device.Int64)
		}
		events = append(events, domain.IdentityTimelineEvent{
			ID: fmt.Sprintf("observation:%d", id), Kind: kind, OccurredAt: observedAt.Time, RecordedAt: receivedAt.Time,
			DeviceID: devicePtr, MACAddress: mac, IPAddress: ip, Source: source,
			CorrelationKey: correlation, Summary: summary, Details: details,
		})
	}
	if err := observationRows.Err(); err != nil {
		_ = observationRows.Close()
		return domain.IdentityTimeline{}, err
	}
	if err := observationRows.Close(); err != nil {
		return domain.IdentityTimeline{}, err
	}

	sort.SliceStable(events, func(i, j int) bool {
		if events[i].OccurredAt.Equal(events[j].OccurredAt) {
			return events[i].ID > events[j].ID
		}
		return events[i].OccurredAt.After(events[j].OccurredAt)
	})
	if len(events) > limit {
		events = events[:limit]
	}
	return domain.IdentityTimeline{DeviceID: deviceID, CenterLocalOnly: true, Events: events, Limit: limit}, nil
}

func identityParticipantsInScope(ctx context.Context, q queryRower, scope domain.Scope, ids ...int64) (bool, error) {
	if len(ids) == 0 {
		return true, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	scopeSQL, scopeArgs := scopeClause(scope, "d")
	args = append(args, scopeArgs...)
	var count int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices d WHERE d.id IN (`+placeholders(len(ids))+`)`+scopeSQL, args...).Scan(&count)
	return count == len(ids), err
}

func (s *Service) resolveObservationDevice(ctx context.Context, mac string) (any, error) {
	var deviceID int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(d.identity_merged_into, d.id) FROM devices d
		JOIN identity_mac_aliases a ON a.device_id=d.id
		WHERE a.mac_address=? AND a.status='approved'
		ORDER BY (d.identity_merged_into IS NULL) DESC, d.last_seen DESC LIMIT 1`, mac).Scan(&deviceID)
	if err == nil {
		return deviceID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(identity_merged_into, id) FROM devices WHERE mac_address=?
		ORDER BY (identity_merged_into IS NULL) DESC, last_seen DESC LIMIT 1`, mac).Scan(&deviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return deviceID, nil
}

func observationKind(source string) (string, error) {
	switch source {
	case "arp_cache":
		return "arp_cache", nil
	case "dhcp_leases":
		return "dhcp_lease", nil
	default:
		return "", fmt.Errorf("%w: unsupported center observation source %q", ErrInvalidIdentityOperation, source)
	}
}

func filterObservationDetails(input map[string]string) map[string]string {
	out := make(map[string]string)
	for _, key := range []string{"interface", "lease_expires_at", "hostname"} {
		if value := strings.TrimSpace(input[key]); value != "" && len(value) <= 256 {
			out[key] = value
		}
	}
	return out
}

func int64Ptr(value int64) *int64 {
	return &value
}

func sortedInt64Set(set map[int64]struct{}) []int64 {
	out := make([]int64, 0, len(set))
	for value := range set {
		out = append(out, value)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func int64Args(values []int64) []any {
	out := make([]any, len(values))
	for i, value := range values {
		out[i] = value
	}
	return out
}

func stringArgs(values []string) []any {
	out := make([]any, len(values))
	for i, value := range values {
		out[i] = value
	}
	return out
}
