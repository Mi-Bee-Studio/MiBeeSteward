// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"database/sql"
	"log/slog"
)

// runStartupHygiene heals databases written by older builds before the router
// starts serving. Every pass is idempotent and fail-soft (logged, never fatal).
// Extracted from NewRouter so the main assembly stays focused on wiring.
func runStartupHygiene(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) {
	if n := PruneInvalidSubnets(ctx, dbConn, logger); n > 0 {
		logger.Info("subnet hygiene: pruned invalid observed subnets", "rows", n)
	}
	if moved, merged := ReconcileUnattributedDevices(ctx, dbConn, logger); moved > 0 {
		logger.Info("device hygiene: migrated unattributed devices", "moved", moved, "placeholders_merged", merged)
	}
	if n := EnsureICMPHeartbeats(ctx, dbConn, logger); n > 0 {
		logger.Info("device hygiene: added missing ICMP heartbeat configs", "rows", n)
	}
	if n := HealProtocolDeviceTypes(ctx, dbConn, logger); n > 0 {
		logger.Info("device hygiene: promoted protocol-evidenced device types", "rows", n)
	}
	if n := HealStaleMACIdentity(ctx, dbConn, logger); n > 0 {
		logger.Info("device hygiene: healed stale MAC-derived identity", "rows", n)
	}
	if n := DemoteParkedDevices(ctx, dbConn, logger); n > 0 {
		logger.Info("device hygiene: demoted parked devices to offline", "rows", n)
	}
	if n := PruneSupersededParkedDevices(ctx, dbConn, logger); n > 0 {
		logger.Info("device hygiene: archived superseded parked devices", "rows", n)
	}
	if n := PruneHistoricalJunk(ctx, dbConn, logger); n > 0 {
		logger.Info("device hygiene: archived historical scan artifacts", "rows", n)
	}
	if n := PruneStaleAgentStatus(ctx, dbConn, logger); n > 0 {
		logger.Info("fleet hygiene: pruned stale agent status rows", "rows", n)
	}
}
