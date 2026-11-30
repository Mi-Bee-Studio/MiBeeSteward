// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package probehist

// SchemaSQL is the additive DDL for data/probe_history.db: the two
// append-only series that used to dominate the main database's size and write
// churn.
//
//   - probe_results: one row per probe execution (~35k rows/day on a
//     117-target center, plus its three indexes — the single largest object in
//     the main DB before the split);
//   - vantage_hostnet: the agent HostNet sampler series (#746).
//
// Both keep the main schema's column order so the ATTACH-based migration can
// copy them row-for-row. The FK to probe_targets is intentionally absent: it
// is a side database (the FK was never enforced anyway — foreign_keys pragma
// is off — and the referenced table lives in another file).
//
// This follows the heartbeat.db/probe_ext.db side-database pattern: additive
// CREATE TABLE IF NOT EXISTS DDL with no version stamp, so shipping it never
// bumps SchemaVersion and existing deployments upgrade by replacing the binary.
const SchemaSQL = `
CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('success', 'fail', 'timeout')),
    latency_ms REAL NOT NULL DEFAULT 0,
    status_code INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    tls_version TEXT NOT NULL DEFAULT '',
    cert_not_after TEXT NOT NULL DEFAULT '',
    cert_trusted INTEGER NOT NULL DEFAULT -1 CHECK(cert_trusted IN (-1, 0, 1)),
    checked_at TEXT NOT NULL DEFAULT '',
    vantage TEXT NOT NULL DEFAULT 'center',
    loss_pct REAL NOT NULL DEFAULT 0,
    jitter_ms REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_probe_results_target_time ON probe_results(target_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_probe_results_checked_at ON probe_results(checked_at);
CREATE INDEX IF NOT EXISTS idx_probe_results_target_vantage_time ON probe_results(target_id, vantage, checked_at DESC);

CREATE TABLE IF NOT EXISTS vantage_hostnet (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vantage TEXT NOT NULL,
    checked_at TEXT NOT NULL DEFAULT '',
    iface_stats TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(iface_stats)),
    default_route TEXT NOT NULL DEFAULT '',
    dns_ms REAL NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_vantage_hostnet_vantage_time ON vantage_hostnet(vantage, checked_at DESC);
`

// column lists. The migration copy and the view triggers both name columns
// explicitly so a column-order drift between the main schema and this side
// database cannot silently corrupt either side.
var (
	probeResultColumns = []string{
		"id", "target_id", "status", "latency_ms", "status_code", "error_message",
		"tls_version", "cert_not_after", "cert_trusted", "checked_at", "vantage",
		"loss_pct", "jitter_ms",
	}
	hostnetColumns = []string{
		"id", "vantage", "checked_at", "iface_stats", "default_route", "dns_ms", "note",
	}
)
