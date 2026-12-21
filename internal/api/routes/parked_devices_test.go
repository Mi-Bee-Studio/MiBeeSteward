// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package routes

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/testutil"
)

// TestPruneSupersededParkedDevices pins the parked-artifact cleanup: a
// #park: holder with a live same-MAC successor is archived; a holder whose
// device has not been re-seen is kept.
func TestPruneSupersededParkedDevices(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	parkedSuperseded := seedReconcileDevice(t, db, "#park:1", "aa:bb:cc:dd:ee:01", nullInt(1), "park-1")
	_ = seedReconcileDevice(t, db, "10.0.0.5", "aa:bb:cc:dd:ee:01", nullInt(1), "live-1")
	parkedOrphan := seedReconcileDevice(t, db, "#park:2", "aa:bb:cc:dd:ee:02", nullInt(1), "park-2")

	n := PruneSupersededParkedDevices(context.Background(), db, nil)
	require.Equal(t, 1, n)

	var archived any
	require.NoError(t, db.QueryRow(`SELECT archived_at FROM devices WHERE id = ?`, parkedSuperseded).Scan(&archived))
	require.NotNil(t, archived, "superseded parked row archived")
	require.NoError(t, db.QueryRow(`SELECT archived_at FROM devices WHERE id = ?`, parkedOrphan).Scan(&archived))
	require.Nil(t, archived, "parked row without a successor kept")
}

// TestDemoteParkedDevices pins the startup repair for parked rows that were
// left "online" by the older park path (no address, but counted online and
// probed at the "#park:" sentinel). Only the online row flips; a parked row
// already offline keeps its offline_since.
func TestDemoteParkedDevices(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	onlineParked := seedReconcileDevice(t, db, "#park:7", "aa:bb:cc:dd:ee:07", nullInt(1), "park-online")
	_, err = db.Exec(`UPDATE devices SET status='online', offline_since=NULL WHERE id = ?`, onlineParked)
	require.NoError(t, err)

	offlineParked := seedReconcileDevice(t, db, "#park:8", "aa:bb:cc:dd:ee:08", nullInt(1), "park-offline")
	_, err = db.Exec(`UPDATE devices SET offline_since='2026-01-01T00:00:00Z' WHERE id = ?`, offlineParked)
	require.NoError(t, err)

	n := DemoteParkedDevices(context.Background(), db, nil)
	require.Equal(t, 1, n)

	var status string
	var since any
	require.NoError(t, db.QueryRow(`SELECT status, offline_since FROM devices WHERE id = ?`, onlineParked).Scan(&status, &since))
	require.Equal(t, "offline", status)
	require.NotNil(t, since, "offline_since stamped on the demoted row")

	require.NoError(t, db.QueryRow(`SELECT status, offline_since FROM devices WHERE id = ?`, offlineParked).Scan(&status, &since))
	require.Equal(t, "offline", status)
	require.NotNil(t, since, "existing offline_since preserved")
}
