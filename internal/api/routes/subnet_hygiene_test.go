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

// TestPruneInvalidSubnets pins the startup hygiene pass: host routes and
// foreign-interface segments are removed, real in-network segments stay, and a
// network with no cidr keeps its non-host-route rows (nothing to compare).
func TestPruneInvalidSubnets(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	res, err := db.Exec(`INSERT INTO networks (name, cidr) VALUES ('lan-63', '192.168.63.0/24')`)
	require.NoError(t, err)
	lan63, _ := res.LastInsertId()
	res, err = db.Exec(`INSERT INTO networks (name, cidr) VALUES ('unconfigured', '')`)
	require.NoError(t, err)
	unconfigured, _ := res.LastInsertId()

	seed := func(netID int64, cidr string) {
		_, err := db.Exec(`INSERT INTO subnets (network_id, cidr, metadata, first_seen, last_seen)
			VALUES (?, ?, '{}', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, netID, cidr)
		require.NoError(t, err)
	}
	seed(lan63, "192.168.63.0/24")     // keep
	seed(lan63, "10.10.1.1/32")        // host route
	seed(lan63, "192.168.193.0/24")    // foreign (ZeroTier)
	seed(lan63, "192.168.62.0/24")     // foreign (other arm)
	seed(unconfigured, "10.99.0.0/24") // keep: no geometry
	seed(unconfigured, "10.99.0.1/32") // host route

	pruned := PruneInvalidSubnets(context.Background(), db, nil)
	require.Equal(t, 4, pruned)

	rows, err := db.Query(`SELECT network_id, cidr FROM subnets ORDER BY network_id, cidr`)
	require.NoError(t, err)
	defer rows.Close()
	var got []string
	for rows.Next() {
		var id int64
		var cidr string
		require.NoError(t, rows.Scan(&id, &cidr))
		got = append(got, cidr)
	}
	require.ElementsMatch(t, []string{"192.168.63.0/24", "10.99.0.0/24"}, got)
}
