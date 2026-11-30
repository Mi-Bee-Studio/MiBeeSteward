// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package probeext

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// pathSamplesPerGroup is the per-(target, vantage) path history depth. Override
// with MIBEE_PERF_SAMPLES to test a bigger backlog:
//
//	MIBEE_PERF_DIAG=1 MIBEE_PERF_SAMPLES=4000 go test ./internal/service/probeext -run TestPerfDiag -v
var pathSamplesPerGroup = func() int {
	if v := os.Getenv("MIBEE_PERF_SAMPLES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 500
}()

// seedEgress fills egress_rounds with roundsPerVantage × len(sources) rows for
// each vantage, one round a minute apart (the collector's cadence).
func seedEgress(t *testing.T, s *Store, vantages []string, sources []string, roundsPerVantage int, start time.Time) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO egress_rounds (vantage, round_at, source, kind, ok, ip, asn, as_name, ms, err)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '')`)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	for _, v := range vantages {
		for r := 0; r < roundsPerVantage; r++ {
			at := start.Add(time.Duration(r) * time.Minute).UTC().Format(time.RFC3339)
			for i, src := range sources {
				ip := fmt.Sprintf("203.0.113.%d", i+1)
				if _, err := stmt.ExecContext(ctx, v, at, src, "http", 1, ip, "64512", "EXAMPLE-AS", 12.5); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// seedPaths fills path_samples with samplesPerGroup rows for every
// (target, vantage) pair — what 30 days of baseline tracing looks like.
func seedPaths(t *testing.T, s *Store, targets int, vantages []string, samplesPerGroup int, start time.Time) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO path_samples (target_id, vantage, target_name, resolved_ip, method, end_state,
		                           reached_ttl, reply_ttl, visible_hops, hops, trigger, err, traced_at)
		 VALUES (?, ?, ?, ?, 'tcp', 'reached', 12, 64, 8, ?, 'baseline', '', ?)`)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	hops := `[{"ttl":1,"ip":"192.168.1.1","ms":1},{"ttl":2,"ip":"10.0.0.1","ms":5}]`
	// Spread the group's samples across the 30-day retention window so the
	// seed shape (history depth per group) is what production reaches.
	spacing := 30 * 24 * time.Hour / time.Duration(samplesPerGroup)
	for id := 1; id <= targets; id++ {
		for _, v := range vantages {
			for i := 0; i < samplesPerGroup; i++ {
				at := start.Add(time.Duration(i) * spacing).UTC().Format(time.RFC3339)
				if _, err := stmt.ExecContext(ctx, int64(id), v, fmt.Sprintf("target-%d", id), "198.51.100.10", hops, at); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func countRows(t *testing.T, s *Store, table string) int64 {
	t.Helper()
	var n int64
	if err := s.conn.QueryRowContext(context.Background(), `SELECT count(*) FROM `+table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPerfDiagEgressAndPaths measures the two slow read paths at a data volume
// a 30-day deployment actually reaches. It seeds ~500k rows, so it is opt-in:
//
//	MIBEE_PERF_DIAG=1 go test ./internal/service/probeext -run TestPerfDiag -v
//	MIBEE_PERF_DIAG=1 MIBEE_PERF_SAMPLES=4000 ...   # a month of path history
func TestPerfDiagEgressAndPaths(t *testing.T) {
	if os.Getenv("MIBEE_PERF_DIAG") == "" {
		t.Skip("set MIBEE_PERF_DIAG=1 to run the probe_ext read-path benchmark")
	}
	s, err := OpenStore(filepath.Join(t.TempDir(), "probe_ext.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()

	start := time.Now().Add(-30 * 24 * time.Hour)
	vantages := []string{"center", "agent:r68s", "agent:nanopineo"}
	sources := []string{"icanhazip", "stun", "dns", "local"}

	seedEgress(t, s, vantages, sources, 30*24*60, start) // one round a minute, 30 days
	seedPaths(t, s, 50, vantages, pathSamplesPerGroup, start)

	t.Logf("egress_rounds=%d path_samples=%d", countRows(t, s, "egress_rounds"), countRows(t, s, "path_samples"))

	timeQuery := func(name string, fn func()) {
		t0 := time.Now()
		fn()
		t.Logf("%-28s %s", name, time.Since(t0).Round(time.Millisecond))
	}

	var egress []EgressVantageView
	timeQuery("LatestEgress(24h)", func() {
		var err error
		egress, err = s.LatestEgress(ctx, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("  → %d vantage views", len(egress))

	var paths []PathSample
	timeQuery("LatestPaths", func() {
		var err error
		paths, err = s.LatestPaths(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("  → %d path rows", len(paths))

	// Cutoff 15 days out: the table spans 30 days, so this measures deleting a
	// large backlog — the first-boot catch-up shape. Prune deletes in bounded
	// batches (pruneBatch) so each statement's write lock is short.
	timeQuery("Prune(15d backlog)", func() {
		if err := s.Prune(ctx, time.Now().UTC().AddDate(0, 0, -15).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	})
}
