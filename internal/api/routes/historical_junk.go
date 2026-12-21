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

// PruneHistoricalJunk archives scan-artifact device rows that carry no real
// identity and have been offline long enough that they cannot be a transient
// miss:
//
//  1. no MAC, no detected services, no hostname/os/vendor attributes, offline
//     for more than six hours — the ICMP-only ghosts the pre-proxy-guard
//     agents created by the hundred (field-found 2026-12-14: 60+ rows across
//     lan-62/lan-63 with names like "192.168.63.205");
//  2. no MAC, offline, and a non-IP name shared by more than three live rows —
//     the "old-pc-server.tail1a481.ts.net" DNS-collision artifact where one
//     hostname was stamped onto every historical address.
//
// A real device that comes back is re-created by the next scan (archived rows
// are excluded from identity resolution), so this is a reversible shelf, not a
// delete. Runs at startup with the other hygiene passes; idempotent.
func PruneHistoricalJunk(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := time.Now().UTC()
	// The six-hour shelf documented above must be enforced in SQL: without it
	// a host that went offline minutes ago (but had no MAC/services yet) was
	// archived on the next startup — field-seen: a scan-created 192.168.63.240
	// row archived five minutes after discovery. Mixed timestamp formats are
	// normalized with datetime().
	shelf := now.Add(-6 * time.Hour).Format("2006-01-02T15:04:05Z")
	total := 0

	res, err := dbConn.ExecContext(ctx, `
		UPDATE devices SET archived_at = ?, archive_pin = 'force_archive', updated_at = ?
		WHERE archived_at IS NULL AND identity_merged_into IS NULL
		  AND (mac_address IS NULL OR mac_address = '')
		  AND status <> 'online'
		  AND datetime(COALESCE(last_seen, updated_at, created_at)) < datetime(?)
		  AND (detected_services IS NULL OR detected_services IN ('', '[]', 'null'))
		  AND COALESCE(json_extract(scan_attributes, '$.hostname'), '') = ''
		  AND COALESCE(json_extract(scan_attributes, '$.os'), '') = ''
		  AND COALESCE(json_extract(scan_attributes, '$.vendor'), '') = ''`, now, now, shelf)
	if err != nil {
		logger.Warn("device hygiene: historical junk prune failed", "error", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		total += int(n)
	}

	res, err = dbConn.ExecContext(ctx, `
		UPDATE devices SET archived_at = ?, archive_pin = 'force_archive', updated_at = ?
		WHERE archived_at IS NULL AND identity_merged_into IS NULL
		  AND (mac_address IS NULL OR mac_address = '')
		  AND status <> 'online'
		  AND datetime(COALESCE(last_seen, updated_at, created_at)) < datetime(?)
		  AND name <> '' AND name <> ip_address
		  AND name IN (
		    SELECT name FROM devices
		    WHERE archived_at IS NULL AND identity_merged_into IS NULL
		      AND name <> '' AND name <> ip_address
		    GROUP BY name HAVING COUNT(*) > 3
		  )`, now, now, shelf)
	if err != nil {
		logger.Warn("device hygiene: duplicate-hostname prune failed", "error", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		total += int(n)
	}

	return total
}
