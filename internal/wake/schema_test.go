// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package wake

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/testutil"
)

// Existing databases predate the wake tables; EnsureSchema is the additive
// upgrade path that must recreate all three without a SchemaVersion bump.
func TestEnsureSchemaRecreatesWakeTables(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	for _, stmt := range []string{
		`DROP TABLE IF EXISTS wake_schedules`,
		`DROP TABLE IF EXISTS wake_attempts`,
		`DROP TABLE IF EXISTS device_wake_configs`,
	} {
		_, err := conn.Exec(stmt)
		require.NoError(t, err)
	}

	require.NoError(t, EnsureSchema(context.Background(), conn))
	for _, table := range []string{"device_wake_configs", "wake_attempts", "wake_schedules"} {
		var n int
		require.NoError(t, conn.QueryRow(
			`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n))
		require.Equal(t, 1, n, "table %s was not recreated", table)
	}
}
