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

// TestPruneStaleAgentStatus pins the fleet hygiene rule: a status row survives
// only while its agent has an active token. Revoked scanners and deleted peer
// tokens must not linger as phantom offline agents.
func TestPruneStaleAgentStatus(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })

	_, err = db.Exec(`INSERT INTO agent_status (agent_id) VALUES ('active'), ('revoked'), ('gone')`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO agent_tokens (agent_id, token_hash, name) VALUES ('active', 'h1', 'live')`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO agent_tokens (agent_id, token_hash, name, revoked_at) VALUES ('revoked', 'h2', 'old', CURRENT_TIMESTAMP)`)
	require.NoError(t, err)

	n := PruneStaleAgentStatus(context.Background(), db, nil)
	require.Equal(t, 2, n)

	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM agent_status WHERE agent_id = 'active'`).Scan(&count))
	require.Equal(t, 1, count, "active agent kept")
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM agent_status WHERE agent_id IN ('revoked','gone')`).Scan(&count))
	require.Zero(t, count, "revoked/deleted agents pruned")
}
