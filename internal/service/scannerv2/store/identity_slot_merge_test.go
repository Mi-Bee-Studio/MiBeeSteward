// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package store

import (
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/service/scannerv2"
)

// TestResolveDeviceIdentity_MAClessHolderAtTarget_IsRoam pins the 2026-12-14
// fix: a MAC-matched row at .5 and a MAC-less placeholder at .9 is the same
// asset, so the scan at .9 must roam the row onto .9 (and evict the
// placeholder), not leave .9 offline while updating .5.
func TestResolveDeviceIdentity_MAClessHolderAtTarget_IsRoam(t *testing.T) {
	repo, nid, db, ctx := resolveRepo(t, 1)
	mac := "aa:bb:cc:dd:ee:01"
	src := seedDeviceRow(t, db, "10.0.0.5", mac, nid)
	_ = seedDeviceRow(t, db, "10.0.0.9", "", nid)

	res, err := repo.ResolveDeviceIdentity(ctx, mac, "10.0.0.9", nid)
	require.NoError(t, err)
	require.Equal(t, src, res.TargetID)
	require.True(t, res.Roamed, "placeholder at the scanned slot must be replaced by the real row")

	_, err = repo.ApplyDeviceIdentity(ctx, scannerv2.IdentityWrite{
		TargetID: src, Roamed: true, IP: "10.0.0.9", MAC: mac, NetworkID: nid,
	})
	require.NoError(t, err)
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM devices WHERE ip_address = '10.0.0.9'`),
		"placeholder evicted, one row at the scanned IP")
}

// TestResolveDeviceIdentity_SameMACHolderAtTarget_IsRoam covers the duplicate
// identity case: two rows already carry the same MAC at different IPs. The
// scan at the stale twin's IP must consolidate them, not update the old row
// in place and leave the scanned IP offline.
func TestResolveDeviceIdentity_SameMACHolderAtTarget_IsRoam(t *testing.T) {
	repo, nid, db, ctx := resolveRepo(t, 1)
	mac := "aa:bb:cc:dd:ee:02"
	src := seedDeviceRow(t, db, "10.0.0.5", mac, nid) // online → MAC-primary winner
	_ = seedDeviceRow(t, db, "10.0.0.9", mac, nid)    // offline duplicate
	_, _ = db.Exec(`UPDATE devices SET status='offline' WHERE ip_address='10.0.0.9'`)

	res, err := repo.ResolveDeviceIdentity(ctx, mac, "10.0.0.9", nid)
	require.NoError(t, err)
	require.Equal(t, src, res.TargetID)
	require.True(t, res.Roamed, "same-MAC duplicate at the scanned slot is a roam, not a plain update")

	_, err = repo.ApplyDeviceIdentity(ctx, scannerv2.IdentityWrite{
		TargetID: src, Roamed: true, IP: "10.0.0.9", MAC: mac, NetworkID: nid,
	})
	require.NoError(t, err)
	require.Equal(t, 1, countRows(t, db, `SELECT COUNT(*) FROM devices WHERE mac_address = ?`, mac),
		"duplicate consolidated to one row")
	var ip string
	require.NoError(t, db.QueryRow(`SELECT ip_address FROM devices WHERE id = ?`, src).Scan(&ip))
	require.Equal(t, "10.0.0.9", ip)
}
