// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package store

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestResolveDeviceIdentity_MergedSourceResolvesToCanonicalTarget(t *testing.T) {
	repo, nid, db, ctx := resolveRepo(t, 1)
	source := seedDeviceRow(t, db, "10.0.0.5", "aa:bb:cc:dd:ee:01", nid)
	target := seedDeviceRow(t, db, "10.0.0.6", "aa:bb:cc:dd:ee:02", nid)
	_, err := db.Exec(`UPDATE devices SET identity_merged_into=?, archived_at=?, archive_pin='force_archive' WHERE id=?`,
		target, time.Now().UTC(), source)
	require.NoError(t, err)

	res, err := repo.ResolveDeviceIdentity(ctx, "AA:BB:CC:DD:EE:01", "10.0.0.9", nid)
	require.NoError(t, err)
	require.Equal(t, target, res.TargetID)
	require.True(t, res.Roamed, "the canonical asset follows the merged source MAC to its new address")
	require.False(t, res.IsNew)

	res, err = repo.ResolveDeviceIdentity(ctx, "", "10.0.0.5", nid)
	require.NoError(t, err)
	require.True(t, res.IsNew, "a merged source never holds a live IP slot")
}

func TestResolveDeviceIdentity_ApprovedAliasWinsOverRawRows(t *testing.T) {
	repo, nid, db, ctx := resolveRepo(t, 1)
	raw := seedDeviceRow(t, db, "10.0.0.5", "aa:bb:cc:dd:ee:01", nid)
	target := seedDeviceRow(t, db, "10.0.0.6", "aa:bb:cc:dd:ee:02", nid)
	_, err := db.Exec(`INSERT INTO users (username, email, password_hash, role) VALUES ('alias-user', 'alias@example.test', 'x', 'operator')`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO identity_mac_aliases (mac_address, device_id, status, note, created_by)
		VALUES ('aa:bb:cc:dd:ee:01', ?, 'approved', 'human confirmed', 1)`, target)
	require.NoError(t, err)

	res, err := repo.ResolveDeviceIdentity(ctx, "AA-BB-CC-DD-EE-01", "10.0.0.9", nid)
	require.NoError(t, err)
	require.Equal(t, target, res.TargetID)
	require.NotEqual(t, raw, res.TargetID)
}
