// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

// Package probehist owns data/probe_history.db, the side database that holds
// the two append-only probe series (probe_results, vantage_hostnet).
//
// The split is transparent to the rest of the codebase: the application's
// main DB handle attaches this file on every pooled connection and installs
// TEMP VIEWs + INSTEAD OF triggers under the bare table names
// (internal/dbopen.OpenWithAttach), so the sqlc-generated queries — including
// joins against main-DB tables such as probe_targets — keep working unchanged
// while the rows physically live here. Startup migrates the legacy rows out
// of the main DB once (Migrate) before the application handle is opened; after
// that the legacy main tables stay behind, empty and unreferenced.
package probehist

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"mibee-steward/internal/dbopen"
)

// PathFor derives the side-database path from the main DB path: same
// directory, "probe_history.db" (mirroring probe_ext.db / heartbeat.db).
func PathFor(mainDBPath string) string {
	if mainDBPath == "" {
		mainDBPath = "./data/mibee.db"
	}
	return filepath.Join(filepath.Dir(mainDBPath), "probe_history.db")
}

var pragmas = []string{
	"journal_mode=WAL",
	"busy_timeout=5000",
	"synchronous=NORMAL",
}

// Ensure creates the side database (and its parent directory) if needed and
// applies the additive schema. Safe to call on every boot.
func Ensure(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("probe history: create dir: %w", err)
	}
	db, err := dbopen.Open(path, pragmas...)
	if err != nil {
		return fmt.Errorf("probe history: open %s: %w", path, err)
	}
	defer db.Close()
	if _, err := db.Exec(SchemaSQL); err != nil {
		return fmt.Errorf("probe history: apply schema: %w", err)
	}
	return nil
}

// InitSQL returns the per-connection bootstrap for the application handle:
// attach the side database as "hist", then shadow each migrated table with a
// TEMP VIEW plus INSTEAD OF INSERT/DELETE/UPDATE triggers that forward to the
// attached copy. Every pooled connection runs these statements as it opens, so
// unqualified references keep working on all connections.
//
// The writes are forwarded explicitly (id included): an application INSERT
// omits id, NEW.id is NULL, and the side table's AUTOINCREMENT assigns the
// real id. DELETEs match on id, which is the table's primary key.
func InitSQL(historyPath string) []string {
	attach := `ATTACH DATABASE '` + strings.ReplaceAll(historyPath, "'", "''") + `' AS hist`
	out := []string{attach}
	for _, t := range tables {
		cols := strings.Join(t.columns, ", ")
		vals := make([]string, len(t.columns))
		for i, c := range t.columns {
			vals[i] = "NEW." + c
		}
		update := make([]string, 0, len(t.columns)-1)
		for _, c := range t.columns {
			if c == "id" {
				continue
			}
			update = append(update, c+" = NEW."+c)
		}
		out = append(out,
			fmt.Sprintf(`CREATE TEMP VIEW %s AS SELECT * FROM hist.%s`, t.name, t.name),
			fmt.Sprintf(`CREATE TEMP TRIGGER %s_insert INSTEAD OF INSERT ON %s BEGIN
				INSERT INTO hist.%s (%s) VALUES (%s);
			END`, t.name, t.name, t.name, cols, strings.Join(vals, ", ")),
			fmt.Sprintf(`CREATE TEMP TRIGGER %s_delete INSTEAD OF DELETE ON %s BEGIN
				DELETE FROM hist.%s WHERE id = OLD.id;
			END`, t.name, t.name, t.name),
			fmt.Sprintf(`CREATE TEMP TRIGGER %s_update INSTEAD OF UPDATE ON %s BEGIN
				UPDATE hist.%s SET %s WHERE id = OLD.id;
			END`, t.name, t.name, t.name, strings.Join(update, ", ")),
		)
	}
	return out
}

type table struct {
	name    string
	columns []string
}

var tables = []table{
	{name: "probe_results", columns: probeResultColumns},
	{name: "vantage_hostnet", columns: hostnetColumns},
}

// Migrate moves the legacy probe_results/vantage_hostnet rows from the main
// database into the side database, then deletes them from the main copy. It is
// idempotent (INSERT OR IGNORE on the id key) and safe on a fresh install (no
// main file or no rows -> no-op). The delete only happens after a per-table
// row-count verification, so a partial copy leaves the source untouched and
// returns an error instead of silently losing history.
//
// Must run BEFORE the application opens its attached handle: the TEMP VIEWs
// hide the legacy tables, and the engine would start assigning conflicting
// ids under them.
func Migrate(ctx context.Context, mainDBPath, historyPath string) error {
	if _, err := os.Stat(mainDBPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	db, err := dbopen.Open(historyPath, pragmas...)
	if err != nil {
		return fmt.Errorf("probe history: migrate open: %w", err)
	}
	defer db.Close()

	attach := `ATTACH DATABASE '` + strings.ReplaceAll(mainDBPath, "'", "''") + `' AS legacy`
	if _, err := db.ExecContext(ctx, attach); err != nil {
		return fmt.Errorf("probe history: attach legacy: %w", err)
	}
	defer func() { _, _ = db.Exec(`DETACH DATABASE legacy`) }()

	var present int
	if err := db.QueryRowContext(ctx,
		`SELECT count(*) FROM legacy.sqlite_master WHERE type = 'table' AND name IN ('probe_results', 'vantage_hostnet')`).Scan(&present); err != nil {
		return fmt.Errorf("probe history: inspect legacy: %w", err)
	}
	if present == 0 {
		return nil // fresh database (or pre-probe schema)
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("probe history: migrate tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, t := range tables {
		cols := strings.Join(t.columns, ", ")
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO `+t.name+` (`+cols+`) SELECT `+cols+` FROM legacy.`+t.name); err != nil {
			return fmt.Errorf("probe history: copy %s: %w", t.name, err)
		}
		var legacyRows, copied int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM legacy.`+t.name).Scan(&legacyRows); err != nil {
			return fmt.Errorf("probe history: count legacy %s: %w", t.name, err)
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM `+t.name+` WHERE id IN (SELECT id FROM legacy.`+t.name+`)`).Scan(&copied); err != nil {
			return fmt.Errorf("probe history: verify %s: %w", t.name, err)
		}
		if legacyRows != copied {
			return fmt.Errorf("probe history: %s copy verification failed (%d/%d) - legacy rows kept", t.name, copied, legacyRows)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM legacy.`+t.name); err != nil {
			return fmt.Errorf("probe history: delete legacy %s: %w", t.name, err)
		}
		if legacyRows > 0 {
			slog.Info("probe history: migrated rows out of the main DB", "table", t.name, "rows", legacyRows)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("probe history: commit migration: %w", err)
	}
	return nil
}
