// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not
// accommodate; see LICENSE-COMMERCIAL.md.

package cleanup

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	sqldb "mibee-steward/internal/db"
	"mibee-steward/internal/service/probe"
	"mibee-steward/internal/service/probeext"
	"mibee-steward/internal/testutil"
)

// TestPruneProbeExt pins the probe_ext.db retention sweep (#716/#718/#719 +
// #717 phases): rows older than the window disappear from ALL tables, fresh
// rows stay.
func TestPruneProbeExt(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	queries := sqldb.New(conn)
	store, err := probeext.OpenStore(filepath.Join(t.TempDir(), "probe_ext.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })
	ctx := context.Background()

	old := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339)
	fresh := time.Now().UTC().Format(time.RFC3339)
	if err := store.InsertEgressRound(ctx, []probeext.EgressRow{
		{Vantage: "center", RoundAt: old, Source: "s1", Kind: "http", OK: true, IP: "93.184.216.1"},
		{Vantage: "center", RoundAt: fresh, Source: "s2", Kind: "http", OK: true, IP: "93.184.216.2"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertPathSample(ctx, probeext.PathSample{TargetID: 1, Vantage: "center", Method: "tcp", EndState: "reached", TracedAt: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertPathSample(ctx, probeext.PathSample{TargetID: 2, Vantage: "center", Method: "tcp", EndState: "reached", TracedAt: fresh}); err != nil {
		t.Fatal(err)
	}
	require.NoError(t, store.StorePhase(ctx, 1, "http", "center", old, 50, &probe.Phases{ResolvedIP: "93.184.216.3", ConnectMs: 20}))
	require.NoError(t, store.StorePhase(ctx, 2, "http", "center", fresh, 51, &probe.Phases{ResolvedIP: "93.184.216.4", ConnectMs: 21}))

	svc := New(queries, nil, nil, nil, store.Conn(), config.RetentionConfig{ProbeExtDays: 1, ProbePhasesDays: 1})
	svc.pruneProbeExt(ctx)

	var rounds int
	if err := store.Conn().QueryRowContext(ctx, `SELECT count(*) FROM egress_rounds`).Scan(&rounds); err != nil {
		t.Fatal(err)
	}
	if rounds != 1 {
		t.Fatalf("egress_rounds left %d, want only the fresh round", rounds)
	}
	var samples int
	if err := store.Conn().QueryRowContext(ctx, `SELECT count(*) FROM path_samples`).Scan(&samples); err != nil {
		t.Fatal(err)
	}
	if samples != 1 {
		t.Fatalf("path_samples left %d, want only the fresh sample", samples)
	}
	var phases int
	if err := store.Conn().QueryRowContext(ctx, `SELECT count(*) FROM probe_phases`).Scan(&phases); err != nil {
		t.Fatal(err)
	}
	if phases != 1 {
		t.Fatalf("probe_phases left %d, want only the fresh row", phases)
	}
}

// TestPruneProbeExtSeparatePhaseWindow pins the split windows: egress/path
// rows follow ProbeExtDays, probe_phases follows the tighter ProbePhasesDays.
func TestPruneProbeExtSeparatePhaseWindow(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	queries := sqldb.New(conn)
	store, err := probeext.OpenStore(filepath.Join(t.TempDir(), "probe_ext.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })
	ctx := context.Background()

	old := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339)
	require.NoError(t, store.InsertEgressRound(ctx, []probeext.EgressRow{
		{Vantage: "center", RoundAt: old, Source: "s1", Kind: "http", OK: true},
	}))
	_, err = store.InsertPathSample(ctx, probeext.PathSample{TargetID: 1, Vantage: "center", Method: "tcp", EndState: "reached", TracedAt: old})
	require.NoError(t, err)
	require.NoError(t, store.StorePhase(ctx, 1, "http", "center", old, 50, &probe.Phases{ResolvedIP: "93.184.216.3", ConnectMs: 20}))

	svc := New(queries, nil, nil, nil, store.Conn(), config.RetentionConfig{ProbeExtDays: 30, ProbePhasesDays: 1})
	svc.pruneProbeExt(ctx)

	var rounds, samples, phases int
	require.NoError(t, store.Conn().QueryRowContext(ctx, `SELECT count(*) FROM egress_rounds`).Scan(&rounds))
	require.NoError(t, store.Conn().QueryRowContext(ctx, `SELECT count(*) FROM path_samples`).Scan(&samples))
	require.NoError(t, store.Conn().QueryRowContext(ctx, `SELECT count(*) FROM probe_phases`).Scan(&phases))
	require.Equal(t, 1, rounds, "egress follows the 30-day window")
	require.Equal(t, 1, samples, "paths follow the 30-day window")
	require.Equal(t, 0, phases, "phases follow the 1-day window")
}

// TestPruneVantageHostnetWindow pins the dedicated vantage_hostnet window
// (#746): it used to follow ProbeResultsDays (30d); the series is wide
// (~1KB/sample) and attribution only reads the newest samples, so it has its
// own tighter window now.
func TestPruneVantageHostnetWindow(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	queries := sqldb.New(conn)
	ctx := context.Background()

	old := time.Now().UTC().AddDate(0, 0, -10).Format(time.RFC3339)
	fresh := time.Now().UTC().Format(time.RFC3339)
	for _, ts := range []string{old, fresh} {
		_, err := conn.ExecContext(ctx,
			`INSERT INTO vantage_hostnet (vantage, checked_at, iface_stats) VALUES ('agent:x', ?, '{}')`, ts)
		require.NoError(t, err)
	}

	svc := New(queries, nil, nil, nil, nil, config.RetentionConfig{VantageHostnetDays: 7, ProbeResultsDays: 30})
	svc.pruneVantageHostnet(ctx)

	var n int
	require.NoError(t, conn.QueryRowContext(ctx, `SELECT count(*) FROM vantage_hostnet`).Scan(&n))
	require.Equal(t, 1, n, "10-day-old sample must be pruned by the 7-day window")
}

// TestPruneProbeExtZeroDays pins the disabled window guard.
func TestPruneProbeExtZeroDays(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	queries := sqldb.New(conn)
	store, err := probeext.OpenStore(filepath.Join(t.TempDir(), "probe_ext.db"))
	require.NoError(t, err)
	t.Cleanup(func() { store.Close() })
	ctx := context.Background()
	require.NoError(t, store.InsertEgressRound(ctx, []probeext.EgressRow{
		{Vantage: "center", RoundAt: "2020-01-01T00:00:00Z", Source: "s", Kind: "http", OK: true},
	}))
	svc := New(queries, nil, nil, nil, store.Conn(), config.RetentionConfig{})
	svc.pruneProbeExt(ctx) // days<=0: nothing deleted
	var n int
	if err := store.Conn().QueryRowContext(ctx, `SELECT count(*) FROM egress_rounds`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("zero-day guard deleted rows: %d", n)
	}
}
