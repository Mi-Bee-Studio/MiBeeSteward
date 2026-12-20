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

// TestHealProtocolDeviceTypes pins the promotion of a generic pc type when the
// row already carries protocol evidence: a camera/RTSP service → camera, a
// MIoT "single-board computer" description → embedded. A plain pc stays put.
func TestHealProtocolDeviceTypes(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	camera := seedReconcileDevice(t, db, "10.0.0.41", "", nullInt(1), "cam")
	_, err = db.Exec(`UPDATE devices SET type='pc', detected_services=? WHERE id=?`,
		`[{"port":8554,"name":"camera"},{"port":8554,"name":"rtsp"}]`, camera)
	require.NoError(t, err)

	sbc := seedReconcileDevice(t, db, "10.0.0.150", "", nullInt(1), "sbc")
	_, err = db.Exec(`UPDATE devices SET type='pc', scan_attributes=? WHERE id=?`,
		`{"inferred_description":"single-board computer","inferred_model":"m3"}`, sbc)
	require.NoError(t, err)

	proxyPC := seedReconcileDevice(t, db, "10.0.0.51", "50:46:5d:30:6f:57", nullInt(1), "proxy-pc")
	_, err = db.Exec(`UPDATE devices SET type='pc', detected_services=? WHERE id=?`,
		`[{"port":8554,"name":"camera"}]`, proxyPC)
	require.NoError(t, err)

	plain := seedReconcileDevice(t, db, "10.0.0.60", "", nullInt(1), "plain")
	_, err = db.Exec(`UPDATE devices SET type='pc', detected_services=? WHERE id=?`,
		`[{"port":22,"name":"ssh"}]`, plain)
	require.NoError(t, err)

	n := HealProtocolDeviceTypes(context.Background(), db, nil)
	require.Equal(t, 2, n)

	var typ string
	require.NoError(t, db.QueryRow(`SELECT type FROM devices WHERE id=?`, camera).Scan(&typ))
	require.Equal(t, "camera", typ)
	require.NoError(t, db.QueryRow(`SELECT type FROM devices WHERE id=?`, sbc).Scan(&typ))
	require.Equal(t, "embedded", typ)
	require.NoError(t, db.QueryRow(`SELECT type FROM devices WHERE id=?`, plain).Scan(&typ))
	require.Equal(t, "pc", typ, "a plain pc must not be re-typed")
	require.NoError(t, db.QueryRow(`SELECT type FROM devices WHERE id=?`, proxyPC).Scan(&typ))
	require.Equal(t, "pc", typ, "a MAC-bearing proxy host keeps its own type")
}
