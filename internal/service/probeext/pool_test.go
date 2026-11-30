// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package probeext

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
)

// TestOpenStorePragmasReachEveryPooledConnection pins the DSN-level PRAGMA
// wiring. OpenStore hands `?_pragma=...` to the driver so each pooled
// connection opens with WAL + busy_timeout + synchronous already set; the old
// per-connection `conn.Exec("PRAGMA …")` loop configured exactly ONE pool
// member, and with MaxOpenConns > 1 every other handle would silently run at
// busy_timeout=0 (instant SQLITE_BUSY instead of waiting) — a contention bug
// that only shows up under real load.
func TestOpenStorePragmasReachEveryPooledConnection(t *testing.T) {
	store := openTestStore(t)
	db := store.Conn()

	// Check out every pool slot at once: each *sql.Conn is then a distinct
	// physical connection, so the PRAGMA reads below cannot accidentally
	// reuse the single handle the old one-off Exec happened to configure.
	const slots = 4
	conns := make([]*sql.Conn, 0, slots)
	for i := 0; i < slots; i++ {
		c, err := db.Conn(context.Background())
		if err != nil {
			t.Fatalf("checkout %d: %v", i, err)
		}
		defer c.Close()
		conns = append(conns, c)
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	record := func(err error) {
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}
	for i, c := range conns {
		wg.Add(1)
		go func(i int, c *sql.Conn) {
			defer wg.Done()
			ctx := context.Background()
			var journal string
			if err := c.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journal); err != nil {
				record(fmt.Errorf("conn %d journal_mode: %w", i, err))
				return
			}
			if journal != "wal" {
				record(fmt.Errorf("conn %d journal_mode = %q, want wal", i, journal))
			}
			var timeout int
			if err := c.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&timeout); err != nil {
				record(fmt.Errorf("conn %d busy_timeout: %w", i, err))
				return
			}
			if timeout < 5000 {
				record(fmt.Errorf("conn %d busy_timeout = %d, want >= 5000", i, timeout))
			}
		}(i, c)
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("pooled connection opened without probe_ext PRAGMAs: %v", errs[0])
	}
}
