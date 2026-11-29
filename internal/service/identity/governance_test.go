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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	dbsql "mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

func seedIdentityActor(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, 'x', 'operator')`,
		uuid.NewString(), uuid.NewString()+"@example.test")
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func TestMergeUndoPreservesSourceAndHistory(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	networkID := seedNetwork(t, db, "identity-lan")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	source := seedDevice(t, db, deviceSeedOptions{
		name: "source", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "online", firstSeen: now, lastSeen: now,
		attrs: map[string]any{"mac_aliases": []string{"AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03"}},
	})
	target := seedDevice(t, db, deviceSeedOptions{
		name: "target", mac: "aa:bb:cc:dd:ee:03", networkID: net, status: "online", firstSeen: now, lastSeen: now,
	})
	_, err := db.Exec(`INSERT INTO device_interfaces (device_id, if_index, mac_address, first_seen, last_seen)
		VALUES (?, 2, 'aa:bb:cc:dd:ee:02', ?, ?)`, source, now, now)
	require.NoError(t, err)

	merge, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{
		SourceDeviceID: source, TargetDeviceID: target, Reason: "same chassis, second NIC",
	})
	require.NoError(t, err)
	require.Equal(t, "active", merge.Status)
	require.Equal(t, source, merge.SourceDeviceID)
	require.Equal(t, target, merge.TargetDeviceID)

	var mergedInto int64
	var archivedAt sql.NullTime
	var pin string
	require.NoError(t, db.QueryRow(`SELECT identity_merged_into, archived_at, archive_pin FROM devices WHERE id=?`, source).Scan(&mergedInto, &archivedAt, &pin))
	require.Equal(t, target, mergedInto)
	require.True(t, archivedAt.Valid)
	require.Equal(t, "force_archive", pin)

	var aliases int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_mac_aliases WHERE merge_id=? AND status='approved'`, merge.ID).Scan(&aliases))
	require.Equal(t, 2, aliases)
	var rawAliasApproved bool
	require.NoError(t, db.QueryRow(`SELECT EXISTS(SELECT 1 FROM identity_mac_aliases WHERE mac_address='aa:bb:cc:dd:ee:03' AND status='approved')`).Scan(&rawAliasApproved))
	require.False(t, rawAliasApproved, "raw scanner aliases never become approved aliases automatically")
	_, err = svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{SourceDeviceID: source, TargetDeviceID: target, Reason: "again"})
	require.ErrorIs(t, err, ErrIdentityConflict)
	_, err = svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:04", DeviceID: source})
	require.ErrorIs(t, err, ErrIdentityConflict)

	queries := dbsql.New(db)
	deleted, err := queries.DeleteDevice(context.Background(), target)
	require.NoError(t, err)
	require.Zero(t, deleted, "an active merge target cannot be physically deleted")
	deleted, err = queries.DeleteDevice(context.Background(), source)
	require.NoError(t, err)
	require.Zero(t, deleted, "an identity tombstone cannot be physically deleted")

	candidates, err := svc.Candidates(context.Background(), domain.Scope{Global: true}, CandidateFilter{DeviceIDs: []int64{source}})
	require.NoError(t, err)
	require.Zero(t, candidates.Total)

	undone, err := svc.UndoMerge(context.Background(), domain.Scope{Global: true}, actor, merge.ID, UndoInput{Reason: "operator confirmed distinct assets"})
	require.NoError(t, err)
	require.Equal(t, "undone", undone.Status)
	require.NotNil(t, undone.UndoneAt)
	require.Equal(t, "operator confirmed distinct assets", undone.UndoReason)
	_, err = svc.UndoMerge(context.Background(), domain.Scope{Global: true}, actor, merge.ID, UndoInput{Reason: "again"})
	require.ErrorIs(t, err, ErrIdentityConflict)

	var link sql.NullInt64
	require.NoError(t, db.QueryRow(`SELECT identity_merged_into FROM devices WHERE id=?`, source).Scan(&link))
	require.False(t, link.Valid)
	require.NoError(t, db.QueryRow(`SELECT archived_at FROM devices WHERE id=?`, source).Scan(&archivedAt))
	require.False(t, archivedAt.Valid)
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_mac_aliases WHERE merge_id=? AND status='approved'`, merge.ID).Scan(&aliases))
	require.Zero(t, aliases)
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_mac_aliases WHERE merge_id=? AND status='revoked'`, merge.ID).Scan(&aliases))
	require.Equal(t, 2, aliases)

	var sourceRows int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM devices WHERE id=?`, source).Scan(&sourceRows))
	require.Equal(t, 1, sourceRows)
}

func TestMergeRejectsChainsAndUndoIPConflict(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	networkID := seedNetwork(t, db, "identity-lan")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	a := seedDevice(t, db, deviceSeedOptions{name: "a", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	b := seedDevice(t, db, deviceSeedOptions{name: "b", mac: "aa:bb:cc:dd:ee:02", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	c := seedDevice(t, db, deviceSeedOptions{name: "c", mac: "aa:bb:cc:dd:ee:03", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	d := seedDevice(t, db, deviceSeedOptions{name: "d", mac: "aa:bb:cc:dd:ee:04", networkID: net, status: "online", firstSeen: now, lastSeen: now})

	merge, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{SourceDeviceID: a, TargetDeviceID: b, Reason: "duplicate"})
	require.NoError(t, err)
	_, err = svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{SourceDeviceID: c, TargetDeviceID: b, Reason: "second duplicate"})
	require.NoError(t, err, "multiple duplicate sources may share one canonical target")
	_, err = svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{SourceDeviceID: b, TargetDeviceID: d, Reason: "chain"})
	require.ErrorIs(t, err, ErrIdentityConflict)

	var sourceIP string
	require.NoError(t, db.QueryRow(`SELECT ip_address FROM devices WHERE id=?`, a).Scan(&sourceIP))
	occupant := seedDevice(t, db, deviceSeedOptions{name: "occupant", mac: "aa:bb:cc:dd:ee:04", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	_, err = db.Exec(`UPDATE devices SET ip_address=? WHERE id=?`, sourceIP, occupant)
	require.NoError(t, err)
	_, err = svc.UndoMerge(context.Background(), domain.Scope{Global: true}, actor, merge.ID, UndoInput{Reason: "try restore"})
	require.ErrorIs(t, err, ErrIdentityIPConflict)
	current, err := svc.getMerge(context.Background(), merge.ID)
	require.NoError(t, err)
	require.Equal(t, "active", current.Status)
}

func TestAliasApprovalRevocationAndReapproval(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	networkID := seedNetwork(t, db, "identity-lan")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	device := seedDevice(t, db, deviceSeedOptions{name: "asset", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "online", firstSeen: now, lastSeen: now})

	alias, err := svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{MACAddress: "AA-BB-CC-DD-EE-02", DeviceID: device, Note: "second interface"})
	require.NoError(t, err)
	require.Equal(t, "aa:bb:cc:dd:ee:02", alias.MACAddress)
	require.Equal(t, "approved", alias.Status)
	_, err = svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{MACAddress: alias.MACAddress, DeviceID: device})
	require.ErrorIs(t, err, ErrIdentityConflict)

	revoked, err := svc.RevokeAlias(context.Background(), domain.Scope{Global: true}, actor, alias.ID, AliasRevokeInput{Reason: "interface retired"})
	require.NoError(t, err)
	require.Equal(t, "revoked", revoked.Status)
	require.NotNil(t, revoked.RevokedAt)

	reapproved, err := svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{MACAddress: alias.MACAddress, DeviceID: device, Note: "returned"})
	require.NoError(t, err)
	require.NotEqual(t, alias.ID, reapproved.ID)
	history, err := svc.ListAliases(context.Background(), domain.Scope{Global: true}, "all", 50, 0)
	require.NoError(t, err)
	require.Len(t, history.Aliases, 2)
}

func TestIdentityScopeAndRemoteOriginFences(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	localNetwork := seedNetwork(t, db, "local")
	remoteNetwork := seedNetwork(t, db, "remote")
	_, err := db.Exec(`UPDATE networks SET agent_id='agent-1' WHERE id=?`, remoteNetwork)
	require.NoError(t, err)
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	local := seedDevice(t, db, deviceSeedOptions{name: "local", mac: "aa:bb:cc:dd:ee:01", networkID: sql.NullInt64{Int64: localNetwork, Valid: true}, status: "online", firstSeen: now, lastSeen: now})
	remote := seedDevice(t, db, deviceSeedOptions{name: "remote", mac: "aa:bb:cc:dd:ee:02", networkID: sql.NullInt64{Int64: remoteNetwork, Valid: true}, status: "online", firstSeen: now, lastSeen: now})

	_, err = svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{SourceDeviceID: local, TargetDeviceID: remote, Reason: "mirrored"})
	require.ErrorIs(t, err, ErrIdentityForbidden)
	restricted := domain.Scope{NetworkIDs: []int64{localNetwork}}
	_, err = svc.Merge(context.Background(), restricted, actor, MergeInput{SourceDeviceID: local, TargetDeviceID: remote, Reason: "out of scope"})
	require.ErrorIs(t, err, ErrIdentityForbidden)
}

func TestCenterObservationTimelineIsIdempotentAndCausal(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	networkID := seedNetwork(t, db, "identity-lan")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	source := seedDevice(t, db, deviceSeedOptions{name: "source", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	target := seedDevice(t, db, deviceSeedOptions{name: "target", mac: "aa:bb:cc:dd:ee:03", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	merge, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{SourceDeviceID: source, TargetDeviceID: target, Reason: "same asset"})
	require.NoError(t, err)

	dhcp := CenterObservation{Source: "dhcp_leases", IPAddress: "192.0.2.50", MACAddress: "AA:BB:CC:DD:EE:01", NetworkID: networkID, ObservedAt: now.Add(time.Minute), Details: map[string]string{"hostname": "asset", "lease_expires_at": now.Add(12 * time.Hour).Format(time.RFC3339), "unsafe": "drop"}}
	require.NoError(t, svc.RecordCenterObservation(context.Background(), dhcp))
	require.NoError(t, svc.RecordCenterObservation(context.Background(), dhcp))
	arp := CenterObservation{Source: "arp_cache", IPAddress: "192.0.2.50", MACAddress: "aa:bb:cc:dd:ee:01", NetworkID: networkID, ObservedAt: now.Add(2 * time.Minute), Details: map[string]string{"interface": "eth0"}}
	require.NoError(t, svc.RecordCenterObservation(context.Background(), arp))

	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_observations`).Scan(&count))
	require.Equal(t, 2, count)
	timeline, err := svc.Timeline(context.Background(), domain.Scope{Global: true}, target, 100)
	require.NoError(t, err)
	require.True(t, timeline.CenterLocalOnly)
	require.Len(t, timeline.Events, 4)
	require.Equal(t, "arp_cache", timeline.Events[0].Kind)
	require.Equal(t, "dhcp_lease", timeline.Events[1].Kind)
	require.Equal(t, "mac:aa:bb:cc:dd:ee:01", timeline.Events[1].CorrelationKey)
	require.NotContains(t, timeline.Events[1].Details, "unsafe")
	require.Equal(t, "merge", timeline.Events[2].Kind)
	require.Equal(t, merge.ID, mustParseID(t, timeline.Events[2].ID))
	require.Equal(t, "alias_approved", timeline.Events[3].Kind)

	require.NoError(t, svc.RecordCenterObservation(context.Background(), CenterObservation{
		Source: "arp_cache", IPAddress: "192.0.2.51", MACAddress: targetMAC(t, db, target), NetworkID: networkID,
	}))
	manualAlias, err := svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:88", DeviceID: target, Note: "manual"})
	require.NoError(t, err)
	_, err = svc.RevokeAlias(context.Background(), domain.Scope{Global: true}, actor, manualAlias.ID, AliasRevokeInput{Reason: "removed"})
	require.NoError(t, err)
	_, err = svc.UndoMerge(context.Background(), domain.Scope{Global: true}, actor, merge.ID, UndoInput{Reason: "distinct"})
	require.NoError(t, err)
	timeline, err = svc.Timeline(context.Background(), domain.Scope{Global: true}, target, 100)
	require.NoError(t, err)
	kinds := make(map[string]bool)
	for _, event := range timeline.Events {
		kinds[event.Kind] = true
	}
	require.True(t, kinds["merge_undo"])
	require.True(t, kinds["alias_revoked"])
	require.True(t, kinds["arp_cache"])
	timeline, err = svc.Timeline(context.Background(), domain.Scope{Global: true}, target, 1)
	require.NoError(t, err)
	require.Len(t, timeline.Events, 1)
}

func targetMAC(t *testing.T, db *sql.DB, id int64) string {
	t.Helper()
	var mac string
	require.NoError(t, db.QueryRow(`SELECT mac_address FROM devices WHERE id=?`, id).Scan(&mac))
	return mac
}

func TestTimelineDoesNotLeakCrossScopeMergeParticipants(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	net1 := seedNetwork(t, db, "scope-one")
	net2 := seedNetwork(t, db, "scope-two")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	source := seedDevice(t, db, deviceSeedOptions{name: "source", mac: "aa:bb:cc:dd:ee:01", networkID: sql.NullInt64{Int64: net1, Valid: true}, status: "online", firstSeen: now, lastSeen: now})
	target := seedDevice(t, db, deviceSeedOptions{name: "target", mac: "aa:bb:cc:dd:ee:02", networkID: sql.NullInt64{Int64: net2, Valid: true}, status: "online", firstSeen: now, lastSeen: now})
	_, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{SourceDeviceID: source, TargetDeviceID: target, Reason: "cross-network duplicate"})
	require.NoError(t, err)
	require.NoError(t, svc.RecordCenterObservation(context.Background(), CenterObservation{
		Source: "dhcp_leases", IPAddress: "192.0.2.50", MACAddress: "aa:bb:cc:dd:ee:01", NetworkID: net1, ObservedAt: now,
	}))

	global, err := svc.Timeline(context.Background(), domain.Scope{Global: true}, target, 100)
	require.NoError(t, err)
	require.NotEmpty(t, global.Events)
	restricted, err := svc.Timeline(context.Background(), domain.Scope{NetworkIDs: []int64{net2}}, target, 100)
	require.NoError(t, err)
	require.Empty(t, restricted.Events, "cross-scope source identity and observations must not leak into the target timeline")
	globalAliases, err := svc.ListAliases(context.Background(), domain.Scope{Global: true}, "all", 50, 0)
	require.NoError(t, err)
	require.Len(t, globalAliases.Aliases, 1)
	restrictedAliases, err := svc.ListAliases(context.Background(), domain.Scope{NetworkIDs: []int64{net2}}, "all", 50, 0)
	require.NoError(t, err)
	require.Empty(t, restrictedAliases.Aliases, "merge-created aliases must not reveal an out-of-scope source MAC")
	_, err = svc.RevokeAlias(context.Background(), domain.Scope{NetworkIDs: []int64{net2}}, actor, globalAliases.Aliases[0].ID, AliasRevokeInput{Reason: "out of scope"})
	require.ErrorIs(t, err, ErrIdentityForbidden)
}

func TestIdentityGovernanceHelpers(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	require.Nil(t, nullableTime(sql.NullTime{}))
	require.Equal(t, now, nullableTime(sql.NullTime{Time: now, Valid: true}))
	require.Nil(t, nullableTimePtr(nil))
	require.Equal(t, now, nullableTimePtr(&now))
	require.Nil(t, nullableInt64(sql.NullInt64{}))
	require.Equal(t, int64(7), nullableInt64(sql.NullInt64{Int64: 7, Valid: true}))
	value := int64(8)
	require.Nil(t, nullableInt64Ptr(nil))
	require.Equal(t, value, nullableInt64Ptr(&value))

	status, limit, offset, err := normalizeIdentityList("", "active", 0, 0)
	require.NoError(t, err)
	require.Equal(t, "active", status)
	require.Equal(t, 50, limit)
	require.Zero(t, offset)
	status, limit, offset, err = normalizeIdentityList("all", "approved", 999, 4)
	require.NoError(t, err)
	require.Equal(t, "all", status)
	require.Equal(t, 200, limit)
	require.Equal(t, 4, offset)
	_, _, _, err = normalizeIdentityList("unknown", "active", 50, 0)
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, _, _, err = normalizeIdentityList("all", "active", 50, -1)
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)

	mac, err := normalizeIdentityMAC("AA-BB-CC-DD-EE-02")
	require.NoError(t, err)
	require.Equal(t, "aa:bb:cc:dd:ee:02", mac)
	for _, invalid := range []string{"", "not-a-mac", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01"} {
		_, err := normalizeIdentityMAC(invalid)
		require.ErrorIs(t, err, ErrInvalidIdentityOperation, invalid)
	}

	svc, db := newService(t)
	id := seedDevice(t, db, deviceSeedOptions{name: "canonical", mac: "aa:bb:cc:dd:ee:01", status: "online"})
	canonical, err := canonicalDeviceID(context.Background(), db, id)
	require.NoError(t, err)
	require.Equal(t, id, canonical)
	_, err = canonicalDeviceID(context.Background(), db, 99999)
	require.Error(t, err)
	_, err = svc.getMerge(context.Background(), 99999)
	require.ErrorIs(t, err, ErrDeviceNotFound)
	_, err = svc.getAlias(context.Background(), 99999)
	require.ErrorIs(t, err, ErrDeviceNotFound)
	macs, err := svc.sourceMACs(context.Background(), db, identityDeviceState{ID: id})
	require.NoError(t, err)
	require.Empty(t, macs)
	approved, err := approvedAliasTargets(context.Background(), db, nil)
	require.NoError(t, err)
	require.Empty(t, approved)
	closed, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	require.NoError(t, closed.Close())
	_, err = svc.sourceMACs(context.Background(), closed, identityDeviceState{ID: id})
	require.Error(t, err)
	_, err = approvedAliasTargets(context.Background(), closed, []string{"aa:bb:cc:dd:ee:01"})
	require.Error(t, err)

	kind, err := observationKind("arp_cache")
	require.NoError(t, err)
	require.Equal(t, "arp_cache", kind)
	kind, err = observationKind("dhcp_leases")
	require.NoError(t, err)
	require.Equal(t, "dhcp_lease", kind)
	_, err = observationKind("raw_packet")
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
}

func TestIdentityGovernanceValidationAndNotFound(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	networkID := seedNetwork(t, db, "identity-validation")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	a := seedDevice(t, db, deviceSeedOptions{name: "a", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	b := seedDevice(t, db, deviceSeedOptions{name: "b", mac: "aa:bb:cc:dd:ee:02", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	ctx := context.Background()
	scope := domain.Scope{Global: true}

	_, err := svc.Merge(ctx, scope, actor, MergeInput{SourceDeviceID: a, TargetDeviceID: b})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.Merge(ctx, scope, actor, MergeInput{SourceDeviceID: a, TargetDeviceID: a, Reason: "same"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.Merge(ctx, scope, 0, MergeInput{SourceDeviceID: a, TargetDeviceID: b, Reason: "actor"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.Merge(ctx, scope, actor, MergeInput{SourceDeviceID: 99999, TargetDeviceID: b, Reason: "missing"})
	require.ErrorIs(t, err, ErrDeviceNotFound)
	_, err = svc.Merge(ctx, scope, actor, MergeInput{SourceDeviceID: a, TargetDeviceID: 99999, Reason: "missing"})
	require.ErrorIs(t, err, ErrDeviceNotFound)

	_, err = svc.UndoMerge(ctx, scope, actor, 0, UndoInput{Reason: "missing"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.UndoMerge(ctx, scope, 0, 1, UndoInput{Reason: "actor"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.UndoMerge(ctx, scope, actor, 1, UndoInput{})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.UndoMerge(ctx, scope, actor, 99999, UndoInput{Reason: "missing"})
	require.ErrorIs(t, err, ErrDeviceNotFound)

	_, err = svc.ApproveAlias(ctx, scope, actor, AliasInput{MACAddress: "bad", DeviceID: b})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.ApproveAlias(ctx, scope, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:03", DeviceID: b, Note: strings.Repeat("x", 501)})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.ApproveAlias(ctx, scope, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:03", DeviceID: 0})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.ApproveAlias(ctx, scope, 0, AliasInput{MACAddress: "aa:bb:cc:dd:ee:03", DeviceID: b})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.ApproveAlias(ctx, scope, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:03", DeviceID: 99999})
	require.ErrorIs(t, err, ErrDeviceNotFound)

	_, err = svc.RevokeAlias(ctx, scope, actor, 0, AliasRevokeInput{Reason: "missing"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.RevokeAlias(ctx, scope, 0, 1, AliasRevokeInput{Reason: "actor"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.RevokeAlias(ctx, scope, actor, 1, AliasRevokeInput{})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.RevokeAlias(ctx, scope, actor, 99999, AliasRevokeInput{Reason: "missing"})
	require.ErrorIs(t, err, ErrDeviceNotFound)

	_, _, _, err = normalizeIdentityList("approved", "active", 50, 0)
	require.NoError(t, err)
	_, err = svc.ListMerges(ctx, scope, "bogus", 50, 0)
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.ListMerges(ctx, scope, "all", 50, -1)
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.ListAliases(ctx, scope, "bogus", 50, 0)
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.ListAliases(ctx, scope, "all", 50, -1)
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	merges, err := svc.ListMerges(ctx, scope, "", 0, 0)
	require.NoError(t, err)
	require.Equal(t, 50, merges.Limit)
	aliases, err := svc.ListAliases(ctx, scope, "", 0, 0)
	require.NoError(t, err)
	require.Equal(t, 50, aliases.Limit)

	err = svc.RecordCenterObservation(ctx, CenterObservation{Source: "raw_packet", IPAddress: "192.0.2.1", MACAddress: "aa:bb:cc:dd:ee:01"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	err = svc.RecordCenterObservation(ctx, CenterObservation{Source: "arp_cache", IPAddress: "bad", MACAddress: "aa:bb:cc:dd:ee:01"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	err = svc.RecordCenterObservation(ctx, CenterObservation{Source: "arp_cache", IPAddress: "192.0.2.1", MACAddress: "bad"})
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.Timeline(ctx, scope, 0, 100)
	require.ErrorIs(t, err, ErrInvalidIdentityOperation)
	_, err = svc.Timeline(ctx, scope, 99999, 100)
	require.ErrorIs(t, err, ErrDeviceNotFound)
	_, err = svc.Timeline(ctx, domain.Scope{NetworkIDs: []int64{99999}}, b, 100)
	require.ErrorIs(t, err, ErrIdentityForbidden)

	archived := seedDevice(t, db, deviceSeedOptions{name: "archived", mac: "aa:bb:cc:dd:ee:04", networkID: net, status: "offline", archived: true, firstSeen: now, lastSeen: now})
	_, err = svc.Merge(ctx, scope, actor, MergeInput{SourceDeviceID: a, TargetDeviceID: archived, Reason: "archived target"})
	require.ErrorIs(t, err, ErrIdentityConflict)
	_, err = svc.ApproveAlias(ctx, scope, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:05", DeviceID: archived})
	require.ErrorIs(t, err, ErrIdentityConflict)

	alias, err := svc.ApproveAlias(ctx, scope, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:03", DeviceID: b, Note: "approved"})
	require.NoError(t, err)
	_, err = svc.RevokeAlias(ctx, scope, actor, alias.ID, AliasRevokeInput{Reason: "retired"})
	require.NoError(t, err)
	_, err = svc.RevokeAlias(ctx, scope, actor, alias.ID, AliasRevokeInput{Reason: "again"})
	require.ErrorIs(t, err, ErrIdentityConflict)
}

func TestMergeUndoRestoresArchivedSourceMetadata(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	networkID := seedNetwork(t, db, "identity-archive")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	source := seedDevice(t, db, deviceSeedOptions{
		name: "archived-source", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "offline",
		archived: true, firstSeen: now.Add(-time.Hour), lastSeen: now,
	})
	target := seedDevice(t, db, deviceSeedOptions{
		name: "active-target", mac: "aa:bb:cc:dd:ee:02", networkID: net, status: "online", firstSeen: now, lastSeen: now,
	})
	_, err := db.Exec(`UPDATE devices SET archive_pin='', archive_offline_days_override=17 WHERE id=?`, source)
	require.NoError(t, err)

	merge, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{
		SourceDeviceID: source, TargetDeviceID: target, Reason: "duplicate archived row",
	})
	require.NoError(t, err)
	require.NotNil(t, merge.SourceArchivedAt)
	require.Equal(t, now, *merge.SourceArchivedAt)
	require.Empty(t, merge.SourceArchivePin)
	require.NotNil(t, merge.SourceArchiveOfflineOverride)
	require.Equal(t, int64(17), *merge.SourceArchiveOfflineOverride)

	// An already archived source may be restored even if its old IP is now live;
	// only a source that was active before the merge needs the IP-slot guard.
	occupant := seedDevice(t, db, deviceSeedOptions{
		name: "ip-occupant", mac: "aa:bb:cc:dd:ee:03", networkID: net, status: "online", firstSeen: now, lastSeen: now,
	})
	var sourceIP string
	require.NoError(t, db.QueryRow(`SELECT ip_address FROM devices WHERE id=?`, source).Scan(&sourceIP))
	_, err = db.Exec(`UPDATE devices SET ip_address=? WHERE id=?`, sourceIP, occupant)
	require.NoError(t, err)
	undone, err := svc.UndoMerge(context.Background(), domain.Scope{Global: true}, actor, merge.ID, UndoInput{Reason: "restore archive"})
	require.NoError(t, err)
	require.Equal(t, "undone", undone.Status)

	var archivedAt sql.NullTime
	var pin string
	var override sql.NullInt64
	require.NoError(t, db.QueryRow(`SELECT archived_at, archive_pin, archive_offline_days_override FROM devices WHERE id=?`, source).
		Scan(&archivedAt, &pin, &override))
	require.True(t, archivedAt.Valid)
	require.Equal(t, now, archivedAt.Time)
	require.Empty(t, pin)
	require.True(t, override.Valid)
	require.Equal(t, int64(17), override.Int64)
	var mergedInto sql.NullInt64
	require.NoError(t, db.QueryRow(`SELECT identity_merged_into FROM devices WHERE id=?`, source).Scan(&mergedInto))
	require.False(t, mergedInto.Valid)
}

func TestMergeReusesApprovedSourceAliasAndRejectsForeignAlias(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	networkID := seedNetwork(t, db, "identity-alias-conflict")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	source := seedDevice(t, db, deviceSeedOptions{name: "source", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	target := seedDevice(t, db, deviceSeedOptions{name: "target", mac: "aa:bb:cc:dd:ee:03", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	_, err := db.Exec(`INSERT INTO device_interfaces (device_id, if_index, mac_address, first_seen, last_seen)
		VALUES (?, 2, 'aa:bb:cc:dd:ee:02', ?, ?)`, source, now, now)
	require.NoError(t, err)
	existing, err := svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{
		MACAddress: "aa:bb:cc:dd:ee:02", DeviceID: source, Note: "already approved",
	})
	require.NoError(t, err)

	merge, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{
		SourceDeviceID: source, TargetDeviceID: target, Reason: "same chassis",
	})
	require.NoError(t, err)
	var duplicateCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_mac_aliases WHERE mac_address='aa:bb:cc:dd:ee:02'`).Scan(&duplicateCount))
	require.Equal(t, 1, duplicateCount)
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_mac_aliases WHERE id=? AND merge_id IS NULL AND status='approved'`, existing.ID).Scan(&duplicateCount))
	require.Equal(t, 1, duplicateCount)
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_mac_aliases WHERE mac_address='aa:bb:cc:dd:ee:01' AND merge_id=? AND status='approved'`, merge.ID).Scan(&duplicateCount))
	require.Equal(t, 1, duplicateCount)

	other := seedDevice(t, db, deviceSeedOptions{name: "other", mac: "aa:bb:cc:dd:ee:06", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	foreignSource := seedDevice(t, db, deviceSeedOptions{name: "foreign-source", mac: "aa:bb:cc:dd:ee:04", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	foreignTarget := seedDevice(t, db, deviceSeedOptions{name: "foreign-target", mac: "aa:bb:cc:dd:ee:05", networkID: net, status: "online", firstSeen: now, lastSeen: now})
	_, err = svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{
		MACAddress: "aa:bb:cc:dd:ee:04", DeviceID: other,
	})
	require.NoError(t, err)
	_, err = svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{
		SourceDeviceID: foreignSource, TargetDeviceID: foreignTarget, Reason: "must not steal alias",
	})
	require.ErrorIs(t, err, ErrIdentityConflict)
}

func TestUndoMergeWithoutNetworkUsesNullIPSlot(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	source := seedDevice(t, db, deviceSeedOptions{name: "source", mac: "aa:bb:cc:dd:ee:01", status: "online", firstSeen: now, lastSeen: now})
	target := seedDevice(t, db, deviceSeedOptions{name: "target", mac: "aa:bb:cc:dd:ee:02", status: "online", firstSeen: now, lastSeen: now})
	occupant := seedDevice(t, db, deviceSeedOptions{name: "occupant", mac: "aa:bb:cc:dd:ee:03", status: "online", firstSeen: now, lastSeen: now})
	merge, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{
		SourceDeviceID: source, TargetDeviceID: target, Reason: "duplicate",
	})
	require.NoError(t, err)
	var sourceIP string
	require.NoError(t, db.QueryRow(`SELECT ip_address FROM devices WHERE id=?`, source).Scan(&sourceIP))
	_, err = db.Exec(`UPDATE devices SET ip_address=? WHERE id=?`, sourceIP, occupant)
	require.NoError(t, err)
	_, err = svc.UndoMerge(context.Background(), domain.Scope{Global: true}, actor, merge.ID, UndoInput{Reason: "restore"})
	require.ErrorIs(t, err, ErrIdentityIPConflict)
}

func TestIdentityListsExposeScopedDurableHistory(t *testing.T) {
	svc, db := newService(t)
	actor := seedIdentityActor(t, db)
	localNetwork := seedNetwork(t, db, "history-local")
	remoteNetwork := seedNetwork(t, db, "history-remote")
	local := sql.NullInt64{Int64: localNetwork, Valid: true}
	remote := sql.NullInt64{Int64: remoteNetwork, Valid: true}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	source := seedDevice(t, db, deviceSeedOptions{name: "source", mac: "aa:bb:cc:dd:ee:01", networkID: local, status: "online", firstSeen: now, lastSeen: now})
	target := seedDevice(t, db, deviceSeedOptions{name: "target", mac: "aa:bb:cc:dd:ee:02", networkID: local, status: "online", firstSeen: now, lastSeen: now})
	other := seedDevice(t, db, deviceSeedOptions{name: "other", mac: "aa:bb:cc:dd:ee:03", networkID: remote, status: "online", firstSeen: now, lastSeen: now})
	merge, err := svc.Merge(context.Background(), domain.Scope{Global: true}, actor, MergeInput{
		SourceDeviceID: source, TargetDeviceID: target, Reason: "duplicate",
	})
	require.NoError(t, err)
	_, err = svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:88", DeviceID: target})
	require.NoError(t, err)
	_, err = svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, actor, AliasInput{MACAddress: "aa:bb:cc:dd:ee:99", DeviceID: other})
	require.NoError(t, err)

	scope := domain.Scope{NetworkIDs: []int64{localNetwork}}
	merges, err := svc.ListMerges(context.Background(), scope, "all", 50, 0)
	require.NoError(t, err)
	require.Equal(t, 1, merges.Total)
	require.Len(t, merges.Merges, 1)
	require.Equal(t, merge.ID, merges.Merges[0].ID)
	_, err = svc.UndoMerge(context.Background(), scope, actor, merge.ID, UndoInput{Reason: "distinct"})
	require.NoError(t, err)
	active, err := svc.ListMerges(context.Background(), scope, "active", 50, 0)
	require.NoError(t, err)
	require.Zero(t, active.Total)
	undone, err := svc.ListMerges(context.Background(), scope, "undone", 50, 0)
	require.NoError(t, err)
	require.Equal(t, 1, undone.Total)
	require.Equal(t, "undone", undone.Merges[0].Status)

	aliases, err := svc.ListAliases(context.Background(), scope, "all", 50, 0)
	require.NoError(t, err)
	require.Equal(t, 2, aliases.Total)
	require.Len(t, aliases.Aliases, 2)
	approved, err := svc.ListAliases(context.Background(), scope, "approved", 50, 0)
	require.NoError(t, err)
	require.Equal(t, 1, approved.Total)
	revoked, err := svc.ListAliases(context.Background(), scope, "revoked", 50, 0)
	require.NoError(t, err)
	require.Equal(t, 1, revoked.Total)
	global, err := svc.ListAliases(context.Background(), domain.Scope{Global: true}, "all", 50, 0)
	require.NoError(t, err)
	require.Equal(t, 3, global.Total)
}

func TestCenterObservationResolutionAndDefaults(t *testing.T) {
	svc, db := newService(t)
	networkID := seedNetwork(t, db, "observation-defaults")
	net := sql.NullInt64{Int64: networkID, Valid: true}
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	device := seedDevice(t, db, deviceSeedOptions{name: "asset", mac: "aa:bb:cc:dd:ee:01", networkID: net, status: "online", firstSeen: now, lastSeen: now})

	resolved, err := svc.resolveObservationDevice(context.Background(), "aa:bb:cc:dd:ee:01")
	require.NoError(t, err)
	require.Equal(t, device, resolved)
	resolved, err = svc.resolveObservationDevice(context.Background(), "aa:bb:cc:dd:ee:02")
	require.NoError(t, err)
	require.Nil(t, resolved)
	alias, err := svc.ApproveAlias(context.Background(), domain.Scope{Global: true}, seedIdentityActor(t, db), AliasInput{
		MACAddress: "aa:bb:cc:dd:ee:02", DeviceID: device,
	})
	require.NoError(t, err)
	resolved, err = svc.resolveObservationDevice(context.Background(), alias.MACAddress)
	require.NoError(t, err)
	require.Equal(t, device, resolved)
	require.NoError(t, svc.RecordCenterObservation(context.Background(), CenterObservation{
		Source: "dhcp_leases", IPAddress: "192.0.2.201", MACAddress: alias.MACAddress,
		NetworkID: networkID, ObservedAt: now,
	}))
	var resolvedDevice, resolvedNetwork int64
	require.NoError(t, db.QueryRow(`SELECT device_id, network_id FROM identity_observations WHERE mac_address=?`, alias.MACAddress).
		Scan(&resolvedDevice, &resolvedNetwork))
	require.Equal(t, device, resolvedDevice)
	require.Equal(t, networkID, resolvedNetwork)

	require.NoError(t, svc.RecordCenterObservation(context.Background(), CenterObservation{
		Source: "arp_cache", IPAddress: "192.0.2.200", MACAddress: "aa:bb:cc:dd:ee:fe",
		Details: map[string]string{"interface": " eth0 ", "hostname": strings.Repeat("x", 257)},
	}))
	var deviceID sql.NullInt64
	var network sql.NullInt64
	var observedAt sql.NullTime
	var details string
	require.NoError(t, db.QueryRow(`SELECT device_id, network_id, observed_at, details_json FROM identity_observations WHERE mac_address='aa:bb:cc:dd:ee:fe'`).
		Scan(&deviceID, &network, &observedAt, &details))
	require.False(t, deviceID.Valid)
	require.False(t, network.Valid)
	require.True(t, observedAt.Valid)
	require.Equal(t, svc.now().UTC(), observedAt.Time)
	require.JSONEq(t, `{"interface":"eth0"}`, details)

	timeline, err := svc.Timeline(context.Background(), domain.Scope{Global: true}, device, 999)
	require.NoError(t, err)
	require.Equal(t, 500, timeline.Limit)
}

func mustParseID(t *testing.T, value string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(strings.TrimPrefix(value, "merge:"), 10, 64)
	require.NoError(t, err)
	return id
}
