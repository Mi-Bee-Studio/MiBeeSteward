// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package routes

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/testutil"
)

func seedReconcileDevice(t *testing.T, db *sql.DB, ip, mac string, netID sql.NullInt64, uuid string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id, first_seen, last_seen, last_scanned_at, created_at, updated_at)
		VALUES (?, ?, 'other', ?, ?, 'offline', 'scanner_v2', '{}', ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		uuid, ip, ip, mac, netID)
	require.NoError(t, err)
	id, _ := res.LastInsertId()
	return id
}

// TestReconcileUnattributedDevices_MovesAndMergesPlaceholder pins the upgrade
// repair: an offline MAC-bearing row in the legacy default pool and its
// MAC-less agent twin in the real network end up as ONE row in the real
// network, with the placeholder archived and its heartbeat config removed.
func TestReconcileUnattributedDevices_MovesAndMergesPlaceholder(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	res, err := db.Exec(`INSERT INTO networks (name, cidr) VALUES ('lan-62', '192.168.62.0/24')`)
	require.NoError(t, err)
	lan62, _ := res.LastInsertId()
	res, err = db.Exec(`INSERT INTO networks (name, cidr) VALUES ('default', '')`)
	require.NoError(t, err)
	def, _ := res.LastInsertId()

	src := seedReconcileDevice(t, db, "192.168.62.10", "aa:bb:cc:dd:ee:10", sql.NullInt64{Int64: def, Valid: true}, "rc-src")
	holder := seedReconcileDevice(t, db, "192.168.62.10", "", sql.NullInt64{Int64: lan62, Valid: true}, "rc-holder")
	_, err = db.Exec(`INSERT INTO heartbeat_configs (device_id, method, target, interval_seconds, timeout_seconds, enabled)
		VALUES (?, 'icmp', '192.168.62.10', 30, 2, 1)`, holder)
	require.NoError(t, err)

	// A real device already owning its plot must be left alone.
	occupied := seedReconcileDevice(t, db, "192.168.62.20", "bb:bb:bb:bb:bb:20", sql.NullInt64{Int64: def, Valid: true}, "rc-occupied")
	_ = seedReconcileDevice(t, db, "192.168.62.20", "cc:cc:cc:cc:cc:20", sql.NullInt64{Int64: lan62, Valid: true}, "rc-real")

	moved, merged := ReconcileUnattributedDevices(context.Background(), db, nil)
	require.Equal(t, 1, moved)
	require.Equal(t, 1, merged)

	var srcNet int64
	require.NoError(t, db.QueryRow(`SELECT network_id FROM devices WHERE id = ?`, src).Scan(&srcNet))
	require.Equal(t, lan62, srcNet, "MAC-bearing row moved into the real network")

	var archived any
	var mergedInto any
	var pin string
	require.NoError(t, db.QueryRow(`SELECT archived_at, identity_merged_into, archive_pin FROM devices WHERE id = ?`, holder).Scan(&archived, &mergedInto, &pin))
	require.NotNil(t, archived, "MAC-less placeholder archived")
	require.Nil(t, mergedInto, "placeholder archived WITHOUT an identity tombstone (visible/restorable on the archive page)")
	require.Equal(t, "force_archive", pin, "placeholder pinned out of the auto-restore path")

	var hb int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM heartbeat_configs WHERE device_id = ?`, holder).Scan(&hb))
	require.Zero(t, hb, "placeholder's heartbeat config removed")

	var occupiedNet int64
	require.NoError(t, db.QueryRow(`SELECT network_id FROM devices WHERE id = ?`, occupied).Scan(&occupiedNet))
	require.Equal(t, def, occupiedNet, "a slot held by a real MAC is not stolen")
}
