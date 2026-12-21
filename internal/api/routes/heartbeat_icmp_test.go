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

// TestEnsureICMPHeartbeats pins the liveness backfill: a device with only a
// service (TCP) config gets an ICMP config so host liveness is independent of
// the service; an existing ICMP config is not duplicated; a device with no
// configs at all is left for discovery seeding.
func TestEnsureICMPHeartbeats(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	tcpOnly := seedReconcileDevice(t, db, "10.0.0.10", "aa:bb:cc:dd:ee:10", nullInt(1), "tcp-only")
	_, err = db.Exec(`INSERT INTO heartbeat_configs (device_id, method, target, interval_seconds, timeout_seconds, enabled) VALUES (?, 'tcp', '10.0.0.10:22', 30, 5, 1)`, tcpOnly)
	require.NoError(t, err)

	hasICMP := seedReconcileDevice(t, db, "10.0.0.11", "aa:bb:cc:dd:ee:11", nullInt(1), "has-icmp")
	_, err = db.Exec(`INSERT INTO heartbeat_configs (device_id, method, target, interval_seconds, timeout_seconds, enabled) VALUES (?, 'icmp', '10.0.0.11', 30, 5, 1)`, hasICMP)
	require.NoError(t, err)

	noConfigs := seedReconcileDevice(t, db, "10.0.0.12", "aa:bb:cc:dd:ee:12", nullInt(1), "none")

	n := EnsureICMPHeartbeats(context.Background(), db, nil)
	require.Equal(t, 1, n)

	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM heartbeat_configs WHERE device_id=? AND method='icmp'`, tcpOnly).Scan(&count))
	require.Equal(t, 1, count, "TCP-only device gains exactly one ICMP config")
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM heartbeat_configs WHERE device_id=? AND method='icmp'`, hasICMP).Scan(&count))
	require.Equal(t, 1, count, "existing ICMP config not duplicated")
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM heartbeat_configs WHERE device_id=?`, noConfigs).Scan(&count))
	require.Zero(t, count, "discovery seeds configs for bare devices")
}
