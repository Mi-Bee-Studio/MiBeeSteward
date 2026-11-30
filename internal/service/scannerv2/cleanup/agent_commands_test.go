// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later. See LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not
// accommodate; see LICENSE-COMMERCIAL.md.

package cleanup

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	"mibee-steward/internal/testutil"
)

// TestPruneAgentCommands pins the new agent_commands sweep: only TERMINAL
// commands (done/failed) past the window are deleted. Pending/acknowledged
// rows are still queued work and recent terminal rows are the admin command
// history. created_at is SQLite CURRENT_TIMESTAMP text, so the cutoff must use
// the space-separated form (an RFC3339 "T" would mis-sort and delete nothing).
func TestPruneAgentCommands(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	ctx := context.Background()

	old := time.Now().UTC().AddDate(0, 0, -10).Format("2006-01-02 15:04:05")
	recent := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02 15:04:05")
	seed := []struct {
		agent, status, created string
	}{
		{"a1", "done", old},
		{"a1", "failed", old},
		{"a1", "pending", old},      // queued work: never pruned
		{"a1", "acknowledged", old}, // in flight: never pruned
		{"a1", "done", recent},
	}
	for _, s := range seed {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO agent_commands (agent_id, command, payload, status, created_at) VALUES (?, 'probe', '{"p":1}', ?, ?)`,
			s.agent, s.status, s.created)
		require.NoError(t, err)
	}

	svc := New(nil, nil, nil, conn, nil, config.RetentionConfig{AgentCommandsDays: 7})
	svc.pruneAgentCommands(ctx)

	var total int
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT count(*) FROM agent_commands`).Scan(&total))
	require.Equal(t, 3, total, "old terminal rows must be gone; pending/acknowledged/recent kept")

	var pending, acked, recentDone int
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT count(*) FROM agent_commands WHERE status='pending'`).Scan(&pending))
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT count(*) FROM agent_commands WHERE status='acknowledged'`).Scan(&acked))
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT count(*) FROM agent_commands WHERE status='done'`).Scan(&recentDone))
	require.Equal(t, 1, pending)
	require.Equal(t, 1, acked)
	require.Equal(t, 1, recentDone)
}

// TestPruneAgentCommandsZeroDays pins the disabled-window guard: a zero value
// means "use the default" at config load, and the sweeper itself must never
// interpret it as "delete everything".
func TestPruneAgentCommandsZeroDays(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	ctx := context.Background()
	_, err = conn.ExecContext(ctx,
		`INSERT INTO agent_commands (agent_id, command, status, created_at) VALUES ('a1', 'probe', 'done', '2020-01-01 00:00:00')`)
	require.NoError(t, err)

	svc := New(nil, nil, nil, conn, nil, config.RetentionConfig{})
	svc.pruneAgentCommands(ctx)

	var n int
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT count(*) FROM agent_commands`).Scan(&n))
	require.Equal(t, 1, n)
}
