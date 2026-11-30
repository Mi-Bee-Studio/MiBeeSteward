// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package wake

import (
	"context"
	"database/sql"
	"fmt"
)

// wakeSchema is the ADDITIVE part of the main schema (fresh installs get the
// same DDL from db/schema.sql). It exists because the project's main-schema
// policy rejects databases whose SchemaVersion differs; adding a new feature
// must not force every existing deployment to recreate its database. Every
// statement is idempotent, and the one ALTER is guarded by a column probe.
const wakeSchema = `
CREATE TABLE IF NOT EXISTS device_wake_configs (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 1,
    mac_override TEXT NOT NULL DEFAULT '',
    broadcast_override TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 9,
    wake_capability TEXT NOT NULL DEFAULT 'unknown' CHECK(wake_capability IN ('unknown', 'verified', 'failed')),
    verified_at DATETIME,
    last_wake_result TEXT NOT NULL DEFAULT '',
    last_wake_at DATETIME,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS wake_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    requested_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    source TEXT NOT NULL DEFAULT 'manual' CHECK(source IN ('manual', 'schedule')),
    schedule_id INTEGER,
    sender_kind TEXT NOT NULL DEFAULT '',
    sender_id TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    broadcast TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 9,
    status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued', 'sent', 'online', 'timeout', 'failed', 'expired')),
    error TEXT NOT NULL DEFAULT '',
    agent_command_id INTEGER REFERENCES agent_commands(id) ON DELETE SET NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    sent_at DATETIME,
    online_at DATETIME,
    completed_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_wake_attempts_device ON wake_attempts(device_id, id);
CREATE INDEX IF NOT EXISTS idx_wake_attempts_status ON wake_attempts(status, created_at);
CREATE INDEX IF NOT EXISTS idx_wake_attempts_agent_command ON wake_attempts(agent_command_id);

CREATE TABLE IF NOT EXISTS wake_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    cron_expr TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at DATETIME,
    last_run_at DATETIME,
    last_attempt_id INTEGER REFERENCES wake_attempts(id) ON DELETE SET NULL,
    last_status TEXT NOT NULL DEFAULT '',
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_wake_schedules_due ON wake_schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_wake_schedules_device ON wake_schedules(device_id);
`

// EnsureSchema installs the additive wake tables and the agent capability
// column on an existing database. Safe to call on every boot and in tests.
func EnsureSchema(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, wakeSchema); err != nil {
		return fmt.Errorf("create wake schema: %w", err)
	}
	has, err := columnExists(ctx, db, "agent_status", "supported_commands")
	if err != nil {
		return fmt.Errorf("probe agent_status.supported_commands: %w", err)
	}
	if !has {
		if _, err := db.ExecContext(ctx,
			`ALTER TABLE agent_status ADD COLUMN supported_commands TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add agent_status.supported_commands: %w", err)
		}
	}
	return nil
}

func columnExists(ctx context.Context, db *sql.DB, table, column string) (bool, error) {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}
