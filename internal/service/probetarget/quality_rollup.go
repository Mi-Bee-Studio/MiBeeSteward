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
	"fmt"
	"time"
)

// Quality-history rollup.
//
// The trend endpoint (/probe-quality/history?days=7|30) used to aggregate
// probe_results directly. That table is the highest-volume series in the main
// DB (~35k rows/day on a 117-target center) and the SQL grouping cost seconds
// per request on ARM boards (measured: 4.4s for 7 days on an Orange Pi Zero 3,
// where only ~8 days of raw history existed — a full 30 days would be worse).
//
// This service keeps a compact per-(hour, target, vantage) aggregate in
// probe_ext.db (side database, additive DDL, same pattern as egress/path data)
// and History prefers it once it covers the requested window. Refreshes are
// idempotent upserts, so late-arriving agent rows and the current partial hour
// are simply recomputed on the next tick.
const (
	// rollupRetentionDays caps the side table. The trend endpoint serves at
	// most 30 days; 90 leaves headroom without letting the table grow forever.
	rollupRetentionDays = 90
	// rollupRefreshInterval re-aggregates recent hours. The chart tolerates a
	// few minutes of lag and the write volume is one upsert per
	// target/vantage/hour, so this is cheap even on a Pi.
	rollupRefreshInterval = 5 * time.Minute
	// rollupChunkHours bounds one backfill statement's scan window.
	rollupChunkHours = 6
)

// qualityHourLayout is the stored bucket format: the first 13 characters of
// the RFC3339 UTC checked_at ("2026-11-27T07"). It is also the PK prefix, so
// window reads are an ordered range scan.
const qualityHourLayout = "2006-01-02T15"

// rollupQuerier is the read slice the rollup needs from the main DB
// (*sql.DB and dbopen.BusyRetry both satisfy it).
type rollupQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// SetRollup wires the pre-aggregated history path. nil (either handle) keeps
// the live SQL aggregation — the default in tests and for installations
// without the probe_ext side store.
func (s *QualityService) SetRollup(mainDB rollupQuerier, extDB *sql.DB) *QualityService {
	s.rollupMain = mainDB
	s.rollupExt = extDB
	s.historyMu.Lock()
	s.historyCache = nil
	s.historyMu.Unlock()
	return s
}

// StartRollup launches the background aggregator. The first pass backfills up
// to 30 days when the side table is empty; every tick afterwards re-aggregates
// the last few hours (late rows + the current partial hour) and catches up
// from the last stored hour after downtime.
func (s *QualityService) StartRollup(ctx context.Context) {
	if s.rollupMain == nil || s.rollupExt == nil {
		return
	}
	go func() {
		// Let the engines/probe seeds settle before the first scan; the
		// history chart is not on the startup critical path.
		select {
		case <-ctx.Done():
			return
		case <-time.After(45 * time.Second):
		}
		s.refreshRollup(ctx)
		ticker := time.NewTicker(rollupRefreshInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.refreshRollup(ctx)
			}
		}
	}()
}

// refreshRollup aggregates raw probe_results into quality_hourly. Safe to call
// concurrently with reads (WAL) and idempotent across runs.
func (s *QualityService) refreshRollup(ctx context.Context) {
	// Nothing to aggregate when no system quality target is enabled — avoid
	// re-scanning 30 days every tick on an empty configuration.
	var systemTargets int
	if err := s.rollupMain.QueryRowContext(ctx,
		`SELECT count(*) FROM probe_targets WHERE source = 'system' AND enabled = 1`).Scan(&systemTargets); err != nil || systemTargets == 0 {
		return
	}

	now := time.Now().UTC()
	// Include the current partial hour: its bucket is rewritten on every tick
	// as more results land.
	end := now.Truncate(time.Hour).Add(time.Hour)
	from := now.Add(-3 * time.Hour).Truncate(time.Hour)

	var maxAgg sql.NullString
	if err := s.rollupExt.QueryRowContext(ctx, `SELECT max(hour) FROM quality_hourly`).Scan(&maxAgg); err == nil && maxAgg.Valid {
		if t, perr := time.Parse(qualityHourLayout, maxAgg.String); perr == nil {
			// Re-aggregate the last two stored hours: agent result batches can
			// arrive with checked_at slightly in the past.
			if candidate := t.Add(-2 * time.Hour); candidate.Before(from) {
				from = candidate
			}
		}
	} else {
		// Empty side table: first boot (or a fresh side database) needs the
		// full history window.
		from = now.AddDate(0, 0, -30).Truncate(time.Hour)
	}

	for cursor := from; cursor.Before(end); cursor = cursor.Add(rollupChunkHours * time.Hour) {
		if ctx.Err() != nil {
			return
		}
		chunkEnd := cursor.Add(rollupChunkHours * time.Hour)
		if chunkEnd.After(end) {
			chunkEnd = end
		}
		if err := s.rollupRange(ctx, cursor, chunkEnd); err != nil {
			s.logger.Warn("quality rollup: range failed", "from", cursor.Format(time.RFC3339), "to", chunkEnd.Format(time.RFC3339), "error", err)
			return
		}
	}
	s.pruneRollup(ctx, now.AddDate(0, 0, -rollupRetentionDays))
}

// rollupRange aggregates one [from, to) window and upserts the buckets.
func (s *QualityService) rollupRange(ctx context.Context, from, to time.Time) error {
	rows, err := s.rollupMain.QueryContext(ctx, `
		SELECT substr(pr.checked_at, 1, 13) AS hour,
		       pr.target_id, pr.vantage,
		       COUNT(*) AS samples,
		       SUM(CASE WHEN pr.status = 'success' THEN 1 ELSE 0 END) AS ok_count,
		       SUM(CASE WHEN pr.status = 'success' AND pr.latency_ms > 0 THEN 1 ELSE 0 END) AS lat_count,
		       COALESCE(SUM(CASE WHEN pr.status = 'success' AND pr.latency_ms > 0 THEN pr.latency_ms END), 0) AS sum_ms
		FROM probe_results pr
		JOIN probe_targets pt ON pt.id = pr.target_id
		WHERE pr.checked_at >= ? AND pr.checked_at < ?
		  AND pt.source = 'system' AND pt.enabled = 1
		GROUP BY hour, pr.target_id, pr.vantage`,
		from.Format(time.RFC3339), to.Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("aggregate: %w", err)
	}
	defer rows.Close()

	tx, err := s.rollupExt.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO quality_hourly (hour, target_id, vantage, samples, ok_count, lat_count, sum_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(hour, target_id, vantage) DO UPDATE SET
		  samples = excluded.samples,
		  ok_count = excluded.ok_count,
		  lat_count = excluded.lat_count,
		  sum_ms = excluded.sum_ms`)
	if err != nil {
		return fmt.Errorf("prepare upsert: %w", err)
	}
	defer stmt.Close()

	upserted := 0
	for rows.Next() {
		var (
			hour, vantage    string
			targetID         int64
			samples, okCount int64
			latCount         int64
			sumMs            float64
		)
		if err := rows.Scan(&hour, &targetID, &vantage, &samples, &okCount, &latCount, &sumMs); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
		if _, err := stmt.ExecContext(ctx, hour, targetID, vantage, samples, okCount, latCount, sumMs); err != nil {
			return fmt.Errorf("upsert: %w", err)
		}
		upserted++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("rows: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	if upserted > 0 {
		s.logger.Debug("quality rollup: range stored", "from", from.Format(time.RFC3339), "to", to.Format(time.RFC3339), "buckets", upserted)
	}
	return nil
}

func (s *QualityService) pruneRollup(ctx context.Context, cutoff time.Time) {
	if _, err := s.rollupExt.ExecContext(ctx,
		`DELETE FROM quality_hourly WHERE hour < ?`, cutoff.UTC().Format(qualityHourLayout)); err != nil {
		s.logger.Warn("quality rollup: prune failed", "error", err)
	}
}

// rollupCovers reports whether the aggregate table can serve the requested
// window: it must start at (or before) the cutoff hour — or at the earliest
// raw row when the probe history is younger than the window, since empty hours
// produce no rows — and it must be at least as fresh as the newest raw result.
// A stale rollup (e.g. the side database was unavailable for hours) falls back
// to the live query rather than serving a truncated chart.
func (s *QualityService) rollupCovers(ctx context.Context, cutoff, _ time.Time) bool {
	if s.rollupExt == nil || s.rollupMain == nil {
		return false
	}
	var minAgg, maxAgg sql.NullString
	if err := s.rollupExt.QueryRowContext(ctx, `SELECT min(hour), max(hour) FROM quality_hourly`).Scan(&minAgg, &maxAgg); err != nil || !minAgg.Valid || !maxAgg.Valid {
		return false
	}
	required := cutoff.Truncate(time.Hour)

	var earliest, latest sql.NullString
	if err := s.rollupMain.QueryRowContext(ctx, `SELECT min(checked_at), max(checked_at) FROM probe_results`).Scan(&earliest, &latest); err != nil {
		return false
	}
	if earliest.Valid {
		if t, err := time.Parse(time.RFC3339, earliest.String); err == nil && t.After(required) {
			required = t.Truncate(time.Hour)
		}
	}
	if minAgg.String > required.Format(qualityHourLayout) {
		return false
	}
	if latest.Valid {
		if t, err := time.Parse(time.RFC3339, latest.String); err == nil && maxAgg.String < t.Truncate(time.Hour).Format(qualityHourLayout) {
			return false
		}
	}
	return true
}

// rollupHistoryRows reads the aggregate table in the same row shape the live
// query produces. Hourly buckets for days<=7, daily (summed hours) beyond —
// mirroring the live query's substr() bucketing.
func (s *QualityService) rollupHistoryRows(ctx context.Context, days int, cutoff time.Time) ([]historyBucketRow, error) {
	from := cutoff.Truncate(time.Hour).Format(qualityHourLayout)
	query := `SELECT hour AS bucket, target_id, vantage, samples, ok_count, lat_count, sum_ms
	          FROM quality_hourly WHERE hour >= ?
	          ORDER BY hour, target_id, vantage`
	if days > 7 {
		query = `SELECT substr(hour, 1, 10) AS bucket, target_id, vantage,
		                SUM(samples), SUM(ok_count), SUM(lat_count), SUM(sum_ms)
		         FROM quality_hourly WHERE hour >= ?
		         GROUP BY bucket, target_id, vantage
		         ORDER BY bucket, target_id, vantage`
	}
	rows, err := s.rollupExt.QueryContext(ctx, query, from)
	if err != nil {
		return nil, fmt.Errorf("rollup read: %w", err)
	}
	defer rows.Close()
	var out []historyBucketRow
	for rows.Next() {
		var (
			r        historyBucketRow
			latCount int64
			sumMs    float64
		)
		if err := rows.Scan(&r.Bucket, &r.TargetID, &r.Vantage, &r.Samples, &r.OkCount, &latCount, &sumMs); err != nil {
			return nil, fmt.Errorf("rollup scan: %w", err)
		}
		if latCount > 0 {
			r.AvgMs = sumMs / float64(latCount)
			r.HasAvg = true
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rollup rows: %w", err)
	}
	return out, nil
}
