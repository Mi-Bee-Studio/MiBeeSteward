// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package routes

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	"mibee-steward/internal/testutil"
)

// TestResolveNetworkID_RemovesEmptyDefault pins the legacy placeholder cleanup:
// with a configured network name, an EMPTY "default" row is deleted instead of
// lingering in the network-center as a third, device-less network.
func TestResolveNetworkID_RemovesEmptyDefault(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	_, err = db.Exec(`INSERT INTO networks (name) VALUES ('default')`)
	require.NoError(t, err)

	cfg := &config.Config{Network: config.NetworkConfig{Name: "lan-x", CIDR: "192.168.90.0/24"}}
	id := resolveNetworkID(db, cfg)
	require.NotZero(t, id)

	var name string
	require.NoError(t, db.QueryRow(`SELECT name FROM networks WHERE id = ?`, id).Scan(&name))
	require.Equal(t, "lan-x", name)
	var defCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM networks WHERE name = 'default'`).Scan(&defCount))
	require.Zero(t, defCount, "empty legacy default removed")
}

// TestResolveNetworkID_KeepsPopulatedDefault: a default row that owns devices is
// real inventory, not a placeholder; it must survive a configured-name boot.
func TestResolveNetworkID_KeepsPopulatedDefault(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	res, err := db.Exec(`INSERT INTO networks (name) VALUES ('default')`)
	require.NoError(t, err)
	defID, _ := res.LastInsertId()
	_ = seedReconcileDevice(t, db, "10.9.0.5", "aa:bb:cc:dd:ee:99", sql.NullInt64{Int64: defID, Valid: true}, "def-cleanup-device")

	cfg := &config.Config{Network: config.NetworkConfig{Name: "lan-y", CIDR: "192.168.91.0/24"}}
	_ = resolveNetworkID(db, cfg)

	var defCount, devCount int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM networks WHERE name = 'default'`).Scan(&defCount))
	require.Equal(t, 1, defCount, "populated default kept")
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM devices WHERE network_id = ?`, defID).Scan(&devCount))
	require.Equal(t, 1, devCount)
}
