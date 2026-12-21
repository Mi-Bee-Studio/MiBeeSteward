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

	"mibee-steward/internal/cidrutil"
)

// PruneInvalidSubnets removes observed-subnet rows that cannot describe a
// segment of the network they are filed under:
//
//   - host routes (/32, /128) are addresses, not segments — a PPPoE peer or a
//     single-interface agent used to add one per report;
//   - subnets outside the network's own cidr belong to another interface the
//     agent owns (ZeroTier, Docker, the other arm of a multi-homed router).
//
// The agent-report path filters new rows at ingest; this pass heals databases
// written before that filter existed. It is idempotent and safe to run on
// every start. A network with no cidr keeps its non-host-route rows: without
// geometry there is nothing to compare against.
func PruneInvalidSubnets(ctx context.Context, dbConn *sql.DB, logger *slog.Logger) int {
	if dbConn == nil {
		return 0
	}
	if logger == nil {
		logger = slog.Default()
	}
	nets := map[int64]*net.IPNet{}
	rows, err := dbConn.QueryContext(ctx, `SELECT id, COALESCE(cidr, '') FROM networks`)
	if err != nil {
		logger.Warn("subnet hygiene: networks load failed", "error", err)
		return 0
	}
	for rows.Next() {
		var id int64
		var cidr string
		if err := rows.Scan(&id, &cidr); err != nil {
			continue
		}
		if parsed, perr := cidrutil.ParseNetwork(cidr); perr == nil && parsed != nil {
			nets[id] = parsed
		}
	}
	_ = rows.Close()

	type subnetRow struct {
		id        int64
		networkID int64
		cidr      string
	}
	var all []subnetRow
	srows, err := dbConn.QueryContext(ctx, `SELECT id, network_id, cidr FROM subnets`)
	if err != nil {
		logger.Warn("subnet hygiene: subnets load failed", "error", err)
		return 0
	}
	for srows.Next() {
		var s subnetRow
		if err := srows.Scan(&s.id, &s.networkID, &s.cidr); err != nil {
			continue
		}
		all = append(all, s)
	}
	_ = srows.Close()

	pruned := 0
	for _, s := range all {
		parsed, perr := cidrutil.ParseNetwork(s.cidr)
		drop := perr != nil || parsed == nil || parsed.IP == nil
		if !drop {
			if ones, bits := parsed.Mask.Size(); ones >= bits {
				drop = true // host route
			}
		}
		if !drop {
			if boundary := nets[s.networkID]; boundary != nil && !boundary.Contains(parsed.IP) {
				drop = true // belongs to another interface/segment
			}
		}
		if !drop {
			continue
		}
		if _, derr := dbConn.ExecContext(ctx, `DELETE FROM subnets WHERE id = ?`, s.id); derr != nil {
			logger.Warn("subnet hygiene: delete failed", "subnet_id", s.id, "cidr", s.cidr, "error", derr)
			continue
		}
		pruned++
	}
	return pruned
}
