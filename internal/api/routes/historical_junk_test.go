// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package routes

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/testutil"
)

func seedJunkDevice(t *testing.T, db *sql.DB, name, mac, status string, lastSeen time.Time, attrs string) int64 {
	t.Helper()
	ip := "10.0.0." + name[len(name)-1:]
	res, err := db.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, detected_services, first_seen, last_seen, last_scanned_at, created_at, updated_at)
		VALUES (?, ?, 'other', ?, ?, ?, 'scanner_v2', ?, '[]', CURRENT_TIMESTAMP, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		uuid.NewString(), name, ip, mac, status, attrs, lastSeen.UTC().Format("2006-01-02T15:04:05Z"))
	require.NoError(t, err)
	id, _ := res.LastInsertId()
	return id
}

// TestPruneHistoricalJunk pins the two artifact classes: identity-less offline
// ghosts and duplicate-hostname collisions. A row with real hostname evidence,
// and the live MAC-bearing member of a duplicate name, survive.
func TestPruneHistoricalJunk(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	old := time.Now().Add(-7 * time.Hour)

	ghost := seedJunkDevice(t, db, "10.0.0.1", "", "offline", old, `{"scan_source":"scanner_v2","inferred_type":"other"}`)
	recentGhost := seedJunkDevice(t, db, "10.0.0.2", "", "offline", time.Now().Add(-time.Hour), `{"scan_source":"scanner_v2","inferred_type":"other"}`)
	realHost := seedJunkDevice(t, db, "real-host", "", "offline", old, `{"hostname":"real-host"}`)
	dupOffline := seedJunkDevice(t, db, "dup-host", "", "offline", old, `{"scan_source":"scanner_v2"}`)
	_ = seedJunkDevice(t, db, "dup-host", "aa:bb:cc:dd:ee:01", "online", time.Now(), `{"scan_source":"scanner_v2"}`)
	_ = seedJunkDevice(t, db, "dup-host", "", "offline", old, `{}`)
	_ = seedJunkDevice(t, db, "dup-host", "", "offline", old, `{}`)

	n := PruneHistoricalJunk(context.Background(), db, nil)
	require.GreaterOrEqual(t, n, 3, "identity-less ghosts archived")

	archived := func(id int64) any {
		var v any
		require.NoError(t, db.QueryRow(`SELECT archived_at FROM devices WHERE id = ?`, id).Scan(&v))
		return v
	}
	require.NotNil(t, archived(ghost), "identity-less ghost archived")
	require.Nil(t, archived(recentGhost), "a ghost offline for only one hour stays (six-hour shelf)")
	require.NotNil(t, archived(dupOffline), "duplicate-hostname offline row archived")
	require.Nil(t, archived(realHost), "real hostname evidence keeps the row")
}
