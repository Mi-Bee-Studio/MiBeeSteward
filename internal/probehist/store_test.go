// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package probehist

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	dbsql "mibee-steward/db"
	"mibee-steward/internal/dbopen"
)

// seedMainDB creates a main database at path with the production schema plus
// one probe target and one legacy row in each split table.
func seedMainDB(t *testing.T, path string) {
	t.Helper()
	db, err := dbopen.Open(path, pragmas...)
	require.NoError(t, err)
	defer db.Close()
	_, err = db.Exec(dbsql.SchemaSQL)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO probe_targets (id, name, module, target, interval_seconds, timeout_seconds, enabled, notes, vantage, source, created_at, updated_at)
		VALUES (7, 'sys-target', 'icmp', '203.0.113.7', 60, 10, 1, '', 'center', 'system', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO probe_results
		(target_id, status, latency_ms, status_code, error_message, tls_version, cert_not_after, cert_trusted, checked_at, vantage, loss_pct, jitter_ms)
		VALUES (7, 'success', 11.5, 0, '', '', '', -1, '2026-11-26T01:00:00Z', 'center', 1.5, 2.5)`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO vantage_hostnet (vantage, checked_at, iface_stats, default_route, dns_ms, note)
		VALUES ('agent:edge', '2026-11-26T01:00:00Z', '{"eth0":{"rx_errors":1}}', 'eth0|192.0.2.1', 4.2, 'seed')`)
	require.NoError(t, err)
}

func countRows(t *testing.T, path, query string) int {
	t.Helper()
	db, err := dbopen.Open(path, pragmas...)
	require.NoError(t, err)
	defer db.Close()
	var n int
	require.NoError(t, db.QueryRow(query).Scan(&n))
	return n
}

func TestMigrateCopiesAndEmptiesLegacy(t *testing.T) {
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "mibee.db")
	histPath := PathFor(mainPath)
	require.Equal(t, filepath.Join(dir, "probe_history.db"), histPath)
	require.NoError(t, Ensure(histPath))
	seedMainDB(t, mainPath)
	ctx := context.Background()

	require.NoError(t, Migrate(ctx, mainPath, histPath))

	// Side database now holds the rows.
	require.Equal(t, 1, countRows(t, histPath, `SELECT count(*) FROM probe_results`))
	require.Equal(t, 1, countRows(t, histPath, `SELECT count(*) FROM vantage_hostnet`))
	// Legacy main copies are empty.
	require.Equal(t, 0, countRows(t, mainPath, `SELECT count(*) FROM probe_results`))
	require.Equal(t, 0, countRows(t, mainPath, `SELECT count(*) FROM vantage_hostnet`))

	// Idempotent: a second run copies nothing and errors nowhere.
	require.NoError(t, Migrate(ctx, mainPath, histPath))
	require.Equal(t, 1, countRows(t, histPath, `SELECT count(*) FROM probe_results`))
}

// TestAttachedHandleRoutesReadsAndWrites is the transparency contract: with
// the application handle opened through OpenWithAttach, unqualified queries
// hit the side database — including joins against main-DB tables — and
// INSERT/UPDATE/DELETE flow through the INSTEAD OF triggers.
func TestAttachedHandleRoutesReadsAndWrites(t *testing.T) {
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "mibee.db")
	histPath := PathFor(mainPath)
	require.NoError(t, Ensure(histPath))
	seedMainDB(t, mainPath)
	ctx := context.Background()
	require.NoError(t, Migrate(ctx, mainPath, histPath))

	db, err := dbopen.OpenWithAttach(mainPath, InitSQL(histPath), pragmas...)
	require.NoError(t, err)
	defer db.Close()
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)

	// Join across the shadow view and a main-DB table.
	var name string
	var n int
	require.NoError(t, db.QueryRowContext(ctx,
		`SELECT pt.name, COUNT(*) FROM probe_results pr JOIN probe_targets pt ON pt.id = pr.target_id GROUP BY pt.name`).Scan(&name, &n))
	require.Equal(t, "sys-target", name)
	require.Equal(t, 1, n)

	// INSERT with the sqlc column set (no id): the trigger forwards to the
	// side table and its AUTOINCREMENT assigns the id.
	_, err = db.ExecContext(ctx, `INSERT INTO probe_results
		(target_id, status, latency_ms, status_code, error_message, tls_version, cert_not_after, cert_trusted, checked_at, vantage, loss_pct, jitter_ms)
		VALUES (7, 'timeout', 0, 0, 'timeout', '', '', -1, '2026-11-27T01:00:00Z', 'center', 0, 0)`)
	require.NoError(t, err)
	require.Equal(t, 2, countRows(t, histPath, `SELECT count(*) FROM probe_results`))

	// UPDATE through the view.
	_, err = db.ExecContext(ctx, `UPDATE probe_results SET status = 'success', latency_ms = 9.5 WHERE checked_at = '2026-11-27T01:00:00Z'`)
	require.NoError(t, err)
	hist, err := dbopen.Open(histPath, pragmas...)
	require.NoError(t, err)
	defer hist.Close()
	var status string
	var latency float64
	require.NoError(t, hist.QueryRow(`SELECT status, latency_ms FROM probe_results WHERE checked_at = '2026-11-27T01:00:00Z'`).Scan(&status, &latency))
	require.Equal(t, "success", status)
	require.InDelta(t, 9.5, latency, 1e-9)

	// The sqlc retention shape: DELETE ... WHERE id IN (SELECT ...).
	_, err = db.ExecContext(ctx, `DELETE FROM probe_results WHERE id IN (
		SELECT id FROM probe_results WHERE checked_at < '2026-11-27T00:00:00Z')`)
	require.NoError(t, err)
	require.Equal(t, 1, countRows(t, histPath, `SELECT count(*) FROM probe_results`))

	// hostnet: insert all columns through the view, then read them back.
	_, err = db.ExecContext(ctx, `INSERT INTO vantage_hostnet (vantage, checked_at, iface_stats, default_route, dns_ms, note)
		VALUES ('agent:other', '2026-11-27T01:00:00Z', '{"eth1":{}}', 'eth1|192.0.2.2', 1.25, 'x')`)
	require.NoError(t, err)
	var route, note string
	var dns float64
	require.NoError(t, hist.QueryRow(`SELECT default_route, dns_ms, note FROM vantage_hostnet WHERE vantage = 'agent:other'`).Scan(&route, &dns, &note))
	require.Equal(t, "eth1|192.0.2.2", route)
	require.InDelta(t, 1.25, dns, 1e-9)
	require.Equal(t, "x", note)

	// Every pooled connection carries the shadow objects: concurrent reads on
	// a two-connection pool must all resolve the view.
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var c int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM vantage_hostnet`).Scan(&c); err != nil {
				errs <- err
				return
			}
			if c != 2 {
				errs <- os.ErrInvalid
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}
