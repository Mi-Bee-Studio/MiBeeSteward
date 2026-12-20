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
	"time"
)

// PruneSupersededParkedDevices archives parked slot holders (#park:<id>) that
// have a LIVE same-MAC successor at a real address. A parked row is an
// internal placeholder created when a locally-administered (proxy-ARP /
// randomized) MAC claimed a real device's slot; once the clean vantage
// re-creates the device at its real address, the parked twin only inflates the
// inventory and cannot be archived through the API (agent-managed networks
// are read-only to users). A parked row WITHOUT a successor is kept: that
// device has not been re-seen yet and its identity/history is still useful.
//
// Idempotent; runs at startup with the other hygiene passes.
func PruneSupersededParkedDevices(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := time.Now().UTC()
	res, err := dbConn.ExecContext(ctx, `
		UPDATE devices SET archived_at = ?, archive_pin = 'force_archive', updated_at = ?
		WHERE ip_address LIKE '#park:%'
		  AND archived_at IS NULL AND identity_merged_into IS NULL
		  AND mac_address <> ''
		  AND EXISTS (
		    SELECT 1 FROM devices s
		    WHERE s.mac_address = devices.mac_address
		      AND s.id <> devices.id
		      AND s.archived_at IS NULL AND s.identity_merged_into IS NULL
		      AND s.ip_address NOT LIKE '#park:%' AND s.ip_address <> ''
		  )`, now, now)
	if err != nil {
		logger.Warn("device hygiene: parked-device prune failed", "error", err)
		return 0
	}
	n, _ := res.RowsAffected()
	return int(n)
}

// DemoteParkedDevices marks parked slot holders (#park:<id>) offline. A parked
// row carries no address, so it cannot be online: a stale "online" badge
// inflated the dashboard online count, and the heartbeat prober kept dialing
// the sentinel ("probe failed ... lookup #park:83"). The holder flips back to
// online through the normal scan path when its real address returns.
//
// Idempotent; runs at startup with the other hygiene passes and repairs rows
// parked before the park path started carrying the status flip.
func DemoteParkedDevices(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := time.Now().UTC()
	res, err := dbConn.ExecContext(ctx, `
		UPDATE devices SET status = 'offline',
		       offline_since = COALESCE(offline_since, ?),
		       updated_at = ?
		WHERE ip_address LIKE '#park:%' AND status = 'online'`, now, now)
	if err != nil {
		logger.Warn("device hygiene: parked-device demote failed", "error", err)
		return 0
	}
	n, _ := res.RowsAffected()
	return int(n)
}
