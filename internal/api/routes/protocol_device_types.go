// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package routes

import (
	"context"
	"database/sql"
	"log/slog"
	"time"
)

// HealProtocolDeviceTypes promotes devices.type from generic pc/other to the
// protocol-evidenced type the row already carries in its service/attribute
// columns. The classifier can land on "pc" from a generic SSH banner while the
// camera/RTSP handlers proved the device is a camera (and a MIoT "single-board
// computer" description proves an SBC); the fill-when-empty identity update
// then keeps "pc" forever. Only rows with that protocol evidence are touched.
func HealProtocolDeviceTypes(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := time.Now().UTC()
	changed := 0
	if res, err := dbConn.ExecContext(ctx, `
		UPDATE devices SET type = 'camera', updated_at = ?
		WHERE archived_at IS NULL AND identity_merged_into IS NULL
		  AND type IN ('', 'unknown', 'other', 'pc')
		  -- MAC-less rows are proxied/shadow devices: the protocol service is the
		  -- only identity signal. A row WITH a MAC is classified from its own
		  -- evidence; do not re-type a proxy host from the services it relays.
		  AND mac_address = ''
		  AND json_valid(detected_services)
		  AND EXISTS (
		    SELECT 1 FROM json_each(devices.detected_services)
		    WHERE json_extract(value, '$.name') IN ('camera', 'rtsp')
		  )`, now); err != nil {
		logger.Warn("device hygiene: camera type promotion failed", "error", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		changed += int(n)
	}
	if res, err := dbConn.ExecContext(ctx, `
		UPDATE devices SET type = 'embedded', updated_at = ?
		WHERE archived_at IS NULL AND identity_merged_into IS NULL
		  AND type IN ('', 'unknown', 'other', 'pc')
		  AND mac_address = ''
		  AND scan_attributes LIKE '%single-board computer%'`, now); err != nil {
		logger.Warn("device hygiene: embedded type promotion failed", "error", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		changed += int(n)
	}
	if changed > 0 {
		logger.Info("device hygiene: promoted protocol-evidenced device types", "rows", changed)
	}
	return changed
}
