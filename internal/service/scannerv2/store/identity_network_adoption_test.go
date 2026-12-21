// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package store

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/service/scannerv2"
)

// addNetwork inserts a network row and returns its id.
func addNetwork(t *testing.T, db *sql.DB, name, cidr string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO networks (name, cidr, created_at, updated_at)
		VALUES (?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, name, cidr)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

// TestResolveDeviceIdentity_MACMatch_UnattributedRowAdoptsNetwork pins the
// field-found 2026-12-13 duplicate: a center-scanned row sat in the legacy
// "default" network (no cidr) while the same MAC was reported by an agent
// bound to lan-62. The row must migrate into the observing network instead of
// staying unassigned (and instead of spawning a twin).
func TestResolveDeviceIdentity_MACMatch_UnattributedRowAdoptsNetwork(t *testing.T) {
	repo, _, db, ctx := resolveRepo(t, 1) // network 1: 10.0.0.0/24 (attributed)
	defID := addNetwork(t, db, "default", "")
	lan := sql.NullInt64{Int64: 1, Valid: true}
	mac := "aa:bb:cc:dd:ee:01"
	devID := seedDeviceRow(t, db, "10.0.0.5", mac, sql.NullInt64{Int64: defID, Valid: true})

	res, err := repo.ResolveDeviceIdentity(ctx, mac, "10.0.0.5", lan)
	require.NoError(t, err)
	require.Equal(t, devID, res.TargetID)
	require.True(t, res.Roamed, "unattributed row seen by a scoped vantage must migrate")

	// A MAC-less placeholder already occupies the target slot (the old agent's
	// duplicate). The roam retry must evict it.
	seedDeviceRow(t, db, "10.0.0.5", "", lan)
	_, err = repo.ApplyDeviceIdentity(ctx, scannerv2.IdentityWrite{
		TargetID: devID, Roamed: true,
		IP: "10.0.0.5", MAC: mac, NetworkID: lan,
	})
	require.NoError(t, err)

	var netID int64
	require.NoError(t, db.QueryRow(`SELECT network_id FROM devices WHERE id = ?`, devID).Scan(&netID))
	require.Equal(t, int64(1), netID, "asset now belongs to the observing network")
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM devices WHERE ip_address = '10.0.0.5'`),
		"the MAC-less placeholder was evicted, one row remains")
}

// TestResolveDeviceIdentity_NoMAC_AdoptsUnattributedRow is the same adoption
// for an agent that cannot report a MAC at all: identity must fall back to the
// address and adopt the richer unassigned row, never mint a duplicate.
func TestResolveDeviceIdentity_NoMAC_AdoptsUnattributedRow(t *testing.T) {
	repo, _, db, ctx := resolveRepo(t, 1)
	defID := addNetwork(t, db, "default", "")
	lan := sql.NullInt64{Int64: 1, Valid: true}
	devID := seedDeviceRow(t, db, "10.0.0.7", "aa:bb:cc:dd:ee:02", sql.NullInt64{Int64: defID, Valid: true})

	res, err := repo.ResolveDeviceIdentity(ctx, "", "10.0.0.7", lan)
	require.NoError(t, err)
	require.Equal(t, devID, res.TargetID)
	require.True(t, res.Roamed, "MAC-less sighting adopts the unassigned row and migrates it")
}

// TestResolveDeviceIdentity_MACMatch_AttributedOtherNetworkStays: adoption is
// only for UNATTRIBUTED rows. A device that already lives in a real network
// (a cidr that contains the IP) must not be stolen by another network's report
// (overlapping segments, dual-homed vantages).
func TestResolveDeviceIdentity_MACMatch_AttributedOtherNetworkStays(t *testing.T) {
	repo, _, db, ctx := resolveRepo(t, 1)
	other := addNetwork(t, db, "lan-other", "10.0.0.0/24")
	mac := "aa:bb:cc:dd:ee:03"
	devID := seedDeviceRow(t, db, "10.0.0.5", mac, sql.NullInt64{Int64: other, Valid: true})

	res, err := repo.ResolveDeviceIdentity(ctx, mac, "10.0.0.5", sql.NullInt64{Int64: 1, Valid: true})
	require.NoError(t, err)
	require.Equal(t, devID, res.TargetID)
	require.False(t, res.Roamed, "an attributed network keeps its asset")
}
