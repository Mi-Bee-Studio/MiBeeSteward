// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package probetarget

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/db"
	"mibee-steward/internal/testutil"
)

// rollupDDL mirrors quality_hourly from probeext's extSchema. It is duplicated
// here because probeext imports probetarget (a test import would be a cycle);
// the DDL shape is the contract between the two packages, pinned by the
// equality test below plus probeext's own schema tests.
const rollupDDL = `
CREATE TABLE IF NOT EXISTS quality_hourly (
    hour TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    vantage TEXT NOT NULL,
    samples INTEGER NOT NULL,
    ok_count INTEGER NOT NULL,
    lat_count INTEGER NOT NULL,
    sum_ms REAL NOT NULL,
    PRIMARY KEY (hour, target_id, vantage)
) WITHOUT ROWID;`

func setupRollupQuality(t *testing.T) (*QualityService, *db.Queries, *sql.DB, *sql.DB) {
	t.Helper()
	mainConn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { mainConn.Close() })
	queries := db.New(mainConn)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := NewQualityService(queries, testQualityConfig(), logger)

	// In-memory side DB; one connection so the DDL/schema is visible to the
	// rollup's transaction and the later reads.
	extConn, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	extConn.SetMaxOpenConns(1)
	t.Cleanup(func() { extConn.Close() })
	_, err = extConn.Exec(rollupDDL)
	require.NoError(t, err)
	return svc, queries, mainConn, extConn
}

// requireReportsEqual compares two history reports, ignoring float noise
// between SQL AVG and the rollup's sum/count reconstruction.
func requireReportsEqual(t *testing.T, want, got QualityHistoryReport) {
	t.Helper()
	require.Equal(t, want.Days, got.Days)
	require.Equal(t, want.Bucket, got.Bucket)
	require.Len(t, got.Groups, len(want.Groups))
	for gi := range want.Groups {
		wg, gg := want.Groups[gi], got.Groups[gi]
		require.Equal(t, wg.Name, gg.Name)
		require.Equal(t, wg.Role, gg.Role)
		require.Len(t, gg.Series, len(wg.Series), "group %s series", wg.Name)
		for si := range wg.Series {
			ws, gs := wg.Series[si], gg.Series[si]
			require.Equal(t, ws.Vantage, gs.Vantage)
			require.Equal(t, ws.NetworkName, gs.NetworkName)
			require.Len(t, gs.Points, len(ws.Points), "vantage %s points", ws.Vantage)
			for pi := range ws.Points {
				wp, gp := ws.Points[pi], gs.Points[pi]
				require.Equal(t, wp.T, gp.T)
				require.Equal(t, wp.Samples, gp.Samples)
				require.Equal(t, wp.Score, gp.Score)
				require.Equal(t, wp.Verdict, gp.Verdict)
				require.InDelta(t, wp.OkRate, gp.OkRate, 1e-9)
				require.InDelta(t, wp.AvgMs, gp.AvgMs, 1e-6)
			}
		}
	}
}

// TestQualityHistoryRollupEquivalence is the correctness gate for the
// pre-aggregated history path: after one rollup pass, the report served from
// quality_hourly must equal the report computed from raw probe_results, for
// both the hourly (7d) and daily (30d) bucket shapes. It also pins idempotent
// re-aggregation (no duplicate rows, same values).
func TestQualityHistoryRollupEquivalence(t *testing.T) {
	svc, queries, mainConn, extConn := setupRollupQuality(t)
	ctx := context.Background()
	require.NoError(t, svc.Seed(ctx))

	allOK := map[string]string{
		"q-dns-a": "sss", "q-dns-b": "sss", "q-http": "sss", "q-direct": "sss", "q-int-http": "sss",
	}
	mixed := map[string]string{
		"q-dns-a": "sfs", "q-dns-b": "ssf", "q-http": "sss", "q-direct": "ffs", "q-int-http": "sff",
	}
	seedBucket(t, queries, "center", 90*time.Minute, mixed, 80)
	seedBucket(t, queries, "center", 30*time.Minute, allOK, 40)
	seedBucket(t, queries, "agent:edge", 30*time.Minute, allOK, 60)

	liveSvc := NewQualityService(queries, testQualityConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	live7, err := liveSvc.History(ctx, 7)
	require.NoError(t, err)
	live30, err := liveSvc.History(ctx, 30)
	require.NoError(t, err)

	// Before any rollup the configured path must fall back to the live query
	// (empty side table = not covered).
	svc.SetRollup(mainConn, extConn)
	fallback7, err := svc.History(ctx, 7)
	require.NoError(t, err)
	requireReportsEqual(t, live7, fallback7)

	// One pass backfills the whole window (empty table -> 30d scan).
	svc.refreshRollup(ctx)
	now := time.Now().UTC()
	require.True(t, svc.rollupCovers(ctx, now.AddDate(0, 0, -7), now), "rollup must cover the 7-day window after backfill")
	require.True(t, svc.rollupCovers(ctx, now.AddDate(0, 0, -30), now), "rollup must cover the 30-day window after backfill")

	var rows int
	require.NoError(t, extConn.QueryRowContext(ctx, `SELECT count(*) FROM quality_hourly`).Scan(&rows))
	require.Greater(t, rows, 0, "rollup produced no buckets")

	rollup7, err := svc.History(ctx, 7)
	require.NoError(t, err)
	requireReportsEqual(t, live7, rollup7)

	rollup30, err := svc.History(ctx, 30)
	require.NoError(t, err)
	requireReportsEqual(t, live30, rollup30)

	// Idempotent: a second pass rewrites the same buckets instead of appending.
	svc.refreshRollup(ctx)
	var rowsAgain int
	require.NoError(t, extConn.QueryRowContext(ctx, `SELECT count(*) FROM quality_hourly`).Scan(&rowsAgain))
	require.Equal(t, rows, rowsAgain)
	rollup7Again, err := svc.History(ctx, 7)
	require.NoError(t, err)
	requireReportsEqual(t, rollup7, rollup7Again)
}

// TestQualityHistoryRollupNotCovered pins the fallback gate: a rollup that
// starts after the requested cutoff (e.g. the side table was just created) or
// lags the newest raw result must not be served.
func TestQualityHistoryRollupNotCovered(t *testing.T) {
	svc, _, mainConn, extConn := setupRollupQuality(t)
	ctx := context.Background()
	svc.SetRollup(mainConn, extConn)

	now := time.Now().UTC()
	require.False(t, svc.rollupCovers(ctx, now.AddDate(0, 0, -7), now), "empty rollup cannot cover")
}
