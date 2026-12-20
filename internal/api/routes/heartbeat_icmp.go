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

// EnsureICMPHeartbeats adds an ICMP heartbeat config to every live device that
// already has heartbeat configs but no ICMP one. The heartbeat verdict is "any
// config succeeds ⇒ online"; a device whose only configs are service probes
// (TCP/HTTP) is marked offline whenever that service stops, even though the
// host is up and the scanner just saw it answer ICMP. Host liveness and
// service health must be independent signals.
//
// Devices with no heartbeat configs at all are left alone (the scanner seeds
// them on discovery); parked/archived rows are skipped. Idempotent.
func EnsureICMPHeartbeats(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := time.Now().UTC()
	res, err := dbConn.ExecContext(ctx, `
		INSERT INTO heartbeat_configs
		    (device_id, method, target, interval_seconds, timeout_seconds,
		     snmp_community, snmp_oid, enabled, created_at, updated_at)
		SELECT d.id, 'icmp', d.ip_address, 30, 5, 'public',
		       '1.3.6.1.2.1.1.3.0', 1, ?, ?
		FROM devices d
		WHERE d.archived_at IS NULL AND d.identity_merged_into IS NULL
		  AND d.ip_address <> '' AND d.ip_address NOT LIKE '#park:%'
		  AND EXISTS (SELECT 1 FROM heartbeat_configs hc WHERE hc.device_id = d.id)
		  AND NOT EXISTS (
		    SELECT 1 FROM heartbeat_configs hc
		    WHERE hc.device_id = d.id AND hc.method = 'icmp'
		  )`, now, now)
	if err != nil {
		logger.Warn("device hygiene: ICMP heartbeat backfill failed", "error", err)
		return 0
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		logger.Info("device hygiene: added missing ICMP heartbeat configs", "rows", n)
	}
	return int(n)
}
