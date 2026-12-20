// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"database/sql"
	"log/slog"
)

// PruneStaleAgentStatus deletes fleet-status rows whose agent has no ACTIVE
// token. A revoked scanner (a retired local agent, a clean-vantage instance
// that was replaced) or a deleted peer token leaves its last_report row
// behind; without this the collectors page shows a phantom offline agent
// forever. An agent that reports with a valid token re-creates its row on the
// next report, so this is safe and idempotent. Runs at startup.
func PruneStaleAgentStatus(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	res, err := dbConn.ExecContext(ctx, `
		DELETE FROM agent_status
		WHERE agent_id NOT IN (
			SELECT agent_id FROM agent_tokens WHERE revoked_at IS NULL
		)`)
	if err != nil {
		logger.Warn("fleet hygiene: stale agent status prune failed", "error", err)
		return 0
	}
	n, _ := res.RowsAffected()
	return int(n)
}
