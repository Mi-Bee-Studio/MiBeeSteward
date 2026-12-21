// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package dbopen

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"

	_ "modernc.org/sqlite" // registers the driver used by the template handle
)

// OpenWithAttach is Open with a per-connection bootstrap: initSQL runs on
// EVERY pooled connection as it is created, before database/sql hands it out.
// The probe-history split uses it to ATTACH data/probe_history.db and install
// TEMP VIEWs + INSTEAD OF triggers under the migrated table names, which makes
// the split transparent to every unqualified query (including joins against
// main-DB tables) while the rows live in the side file.
//
// Per-connection setup is the only correct scope for ATTACH and TEMP objects:
// a plain Exec on the *sql.DB reaches whichever connection happened to serve
// it and leaves the rest of the pool without the views (the same lesson as the
// DSN pragmas, #252).
func OpenWithAttach(path string, initSQL []string, pragmas ...string) (*sql.DB, error) {
	return OpenWithAttachTxLock(path, "", initSQL, pragmas...)
}

// OpenWithAttachTxLock is OpenWithAttach plus modernc.org/sqlite's _txlock DSN
// parameter ("immediate" or "deferred"). "immediate" makes every explicit
// transaction take the write lock at BEGIN, so a read-then-write transaction
// cannot fail its lock upgrade with SQLITE_BUSY_SNAPSHOT (517) when another
// writer commits in between (the field-seen "database is locked (517)" that
// busy_timeout cannot retry; see OpenTxLock).
func OpenWithAttachTxLock(path, txlock string, initSQL []string, pragmas ...string) (*sql.DB, error) {
	if txlock != "" && strings.ContainsAny(txlock, "()&#?= ") {
		return nil, fmt.Errorf("dbopen: invalid txlock %q", txlock)
	}
	dsn, err := DSN(path, pragmas...)
	if err != nil {
		return nil, err
	}
	if txlock != "" {
		sep := "&"
		if !strings.Contains(dsn, "?") {
			sep = "?"
		}
		dsn += sep + "_txlock=" + txlock
	}
	// Reuse the driver instance registered by modernc (including any global
	// registrations) instead of constructing a fresh one.
	tmpl, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	drv := tmpl.Driver()
	_ = tmpl.Close()

	db := sql.OpenDB(&initConnector{drv: drv, dsn: dsn, init: initSQL})
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("dbopen: ping attached %s: %w", path, err)
	}
	return db, nil
}

// initConnector opens one connection with the given DSN (so modernc applies
// the DSN _pragma parameters) and then runs the bootstrap statements on it.
type initConnector struct {
	drv  driver.Driver
	dsn  string
	init []string
}

func (c *initConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	if len(c.init) == 0 {
		return conn, nil
	}
	ex, ok := conn.(driver.ExecerContext)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("dbopen: driver connection does not support ExecerContext")
	}
	for _, q := range c.init {
		if _, err := ex.ExecContext(ctx, q, nil); err != nil {
			conn.Close()
			return nil, fmt.Errorf("dbopen: connection init %q: %w", q, err)
		}
	}
	return conn, nil
}

func (c *initConnector) Driver() driver.Driver { return c.drv }
