// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package agentupdate

import (
	"context"
	"database/sql"
	"fmt"
)

// EnsureSchema installs the additive agent-update columns on agent_status.
// Fresh installs get the same columns from db/schema.sql; existing databases
// keep their SchemaVersion and are upgraded in place here (same pattern as
// wake.EnsureSchema/agentnetworks.EnsureSchema). Safe to call on every boot.
func EnsureSchema(ctx context.Context, db *sql.DB) error {
	columns := []struct {
		name string
		ddl  string
	}{
		{"os", `ALTER TABLE agent_status ADD COLUMN os TEXT NOT NULL DEFAULT ''`},
		{"arch", `ALTER TABLE agent_status ADD COLUMN arch TEXT NOT NULL DEFAULT ''`},
		{"install_mode", `ALTER TABLE agent_status ADD COLUMN install_mode TEXT NOT NULL DEFAULT ''`},
		{"update_capable", `ALTER TABLE agent_status ADD COLUMN update_capable INTEGER NOT NULL DEFAULT 0`},
		{"update_reason", `ALTER TABLE agent_status ADD COLUMN update_reason TEXT NOT NULL DEFAULT ''`},
	}
	for _, col := range columns {
		has, err := columnExists(ctx, db, "agent_status", col.name)
		if err != nil {
			return fmt.Errorf("probe agent_status.%s: %w", col.name, err)
		}
		if has {
			continue
		}
		if _, err := db.ExecContext(ctx, col.ddl); err != nil {
			return fmt.Errorf("add agent_status.%s: %w", col.name, err)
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
