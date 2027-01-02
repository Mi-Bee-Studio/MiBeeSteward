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
	"net"
	"time"

	"mibee-steward/internal/cidrutil"
)

// ReconcileUnattributedDevices heals the legacy "default" pool: a device that
// was first recorded before its network row existed (or by a center whose
// config had no network.name) sits in a network with no cidr. When its address
// falls inside a real network, the asset belongs to that network. The runtime
// identity resolver adopts such rows on the next report; this pass handles the
// ones that are offline right now, so the registry is correct without waiting
// for every device to come back online.
//
// The move is only safe when the target (ip, network) slot is free or held by
// a MAC-less placeholder. A placeholder is the agent-reported twin of the same
// addressed asset (field-found 2026-12-13: 28 default rows + 28 lan-62
// placeholders for the same hosts). It is archived (force_archive pin, no
// identity tombstone) and its heartbeat configs are removed, then the richer
// MAC-bearing row moves in. A slot held by a DIFFERENT real MAC is a genuine
// conflict and is left alone.
//
// Idempotent; runs at startup after PruneInvalidSubnets.
func ReconcileUnattributedDevices(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) (moved, merged int) {
	if dbConn == nil {
		return 0, 0
	}
	if logger == nil {
		logger = slog.Default()
	}

	type scopedNet struct {
		id    int64
		ipnet *net.IPNet
		bits  int
	}
	var nets []scopedNet
	nrows, err := dbConn.QueryContext(ctx, `SELECT id, COALESCE(cidr, '') FROM networks`)
	if err != nil {
		logger.Warn("device reconcile: networks load failed", "error", err)
		return 0, 0
	}
	for nrows.Next() {
		var id int64
		var cidr string
		if err := nrows.Scan(&id, &cidr); err != nil {
			continue
		}
		parsed, perr := cidrutil.ParseNetwork(cidr)
		if perr != nil || parsed == nil {
			continue
		}
		bits, _ := parsed.Mask.Size()
		nets = append(nets, scopedNet{id: id, ipnet: parsed, bits: bits})
	}
	_ = nrows.Close()

	type orphan struct {
		id int64
		ip string
	}
	var orphans []orphan
	orows, err := dbConn.QueryContext(ctx, `
		SELECT d.id, d.ip_address FROM devices d
		LEFT JOIN networks n ON n.id = d.network_id
		WHERE d.archived_at IS NULL AND d.identity_merged_into IS NULL
		  AND d.ip_address <> ''
		  AND (d.network_id IS NULL OR COALESCE(n.cidr, '') = '')`)
	if err != nil {
		logger.Warn("device reconcile: unattributed devices load failed", "error", err)
		return 0, 0
	}
	for orows.Next() {
		var o orphan
		if err := orows.Scan(&o.id, &o.ip); err != nil {
			continue
		}
		orphans = append(orphans, o)
	}
	_ = orows.Close()

	now := time.Now().UTC()
	for _, o := range orphans {
		ip := net.ParseIP(o.ip)
		if ip == nil {
			continue
		}
		var target int64
		bestBits := -1
		for _, n := range nets {
			if n.ipnet.Contains(ip) && n.bits > bestBits {
				bestBits = n.bits
				target = n.id
			}
		}
		if target == 0 {
			continue
		}

		var holderID int64
		var holderMAC string
		herr := dbConn.QueryRowContext(ctx, `
			SELECT id, mac_address FROM devices
			WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ?
			LIMIT 1`, o.ip, target, o.id).Scan(&holderID, &holderMAC)
		if herr != nil && herr != sql.ErrNoRows {
			logger.Warn("device reconcile: slot lookup failed", "device_id", o.id, "ip", o.ip, "error", herr)
			continue
		}
		if herr == nil && holderMAC != "" {
			continue // a real device owns the slot; never overwrite it
		}

		tx, terr := dbConn.BeginTx(ctx, nil)
		if terr != nil {
			logger.Warn("device reconcile: begin failed", "device_id", o.id, "error", terr)
			continue
		}
		if herr == nil {
			// Archive the placeholder WITHOUT identity_merged_into: that column
			// is the identity-merge tombstone (a merge record must exist to
			// undo it) — a bare tombstone is invisible to every list, cannot be
			// restored (ErrIdentityMerged), cannot be deleted, and has no undo
			// path (manual SQL only). Archived is enough: the row leaves the
			// live library and frees the (ip, network) slot (the partial unique
			// index ignores archived rows), it stays visible and manageable on
			// the archive page, and it can never be re-adopted by scans (slot
			// lookups exclude archived rows; it holds no MAC).
			if _, aerr := tx.ExecContext(ctx, `
				UPDATE devices SET archived_at = ?, archive_pin = 'force_archive', updated_at = ?
				WHERE id = ? AND archived_at IS NULL AND identity_merged_into IS NULL`, now, now, holderID); aerr != nil {
				_ = tx.Rollback()
				logger.Warn("device reconcile: archive placeholder failed", "holder_id", holderID, "error", aerr)
				continue
			}
			if _, derr := tx.ExecContext(ctx, `DELETE FROM heartbeat_configs WHERE device_id = ?`, holderID); derr != nil {
				_ = tx.Rollback()
				logger.Warn("device reconcile: placeholder heartbeat cleanup failed", "holder_id", holderID, "error", derr)
				continue
			}
		}
		// A moved row whose last sighting predates the scan cadence must not
		// keep a stale status='online': the network-center would count a ghost.
		// The regular lost sweeper would fix it eventually; doing it here makes
		// the upgrade-time counts honest immediately.
		staleBefore := now.Add(-15 * time.Minute)
		if _, merr := tx.ExecContext(ctx, `
			UPDATE devices SET network_id = ?,
			    status = CASE WHEN last_seen < ? THEN 'offline' ELSE status END,
			    offline_since = CASE WHEN last_seen < ? AND status = 'online' THEN ? ELSE offline_since END,
			    updated_at = ?
			WHERE id = ? AND archived_at IS NULL`,
			target, staleBefore, staleBefore, now, now, o.id); merr != nil {
			_ = tx.Rollback()
			logger.Warn("device reconcile: move failed", "device_id", o.id, "ip", o.ip, "target_network", target, "error", merr)
			continue
		}
		if cerr := tx.Commit(); cerr != nil {
			logger.Warn("device reconcile: commit failed", "device_id", o.id, "error", cerr)
			continue
		}
		moved++
		if herr == nil {
			merged++
		}
	}
	return moved, merged
}
