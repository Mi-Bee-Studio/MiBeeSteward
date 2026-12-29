// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"mibee-steward/internal/db"
	"mibee-steward/internal/metrics"
	"mibee-steward/internal/service/workerutil"
)

// The Prometheus collectors themselves live in internal/metrics (neutral
// package) so the service layer can increment them without an
// handler→service→handler import cycle (#238). These aliases keep the
// historical handler.Mibee* references working.

// MetricsHandler returns an http.Handler that serves Prometheus metrics.
func MetricsHandler() http.Handler {
	return promhttp.Handler()
}

// StartDeviceMetricsRefresher seeds the device gauges once immediately, then
// recomputes them on a fixed ticker until ctx is cancelled (#333). The gauges
// are Reset+Set snapshots of DB state, without periodic refresh they froze at
// the process-start snapshot and drifted from reality in BOTH directions
// (SQL-side cleanups left counts inflated; devices discovered after startup
// were never counted) until restart. Two aggregate COUNTs per tick; cheap.
func StartDeviceMetricsRefresher(ctx context.Context, dbtx db.DBTX, interval time.Duration) {
	UpdateDeviceMetrics(ctx, dbtx)
	timeout := interval
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	workerutil.Periodic(ctx, interval, timeout, "device-metrics", func(cycle context.Context) error {
		UpdateDeviceMetrics(cycle, dbtx)
		return nil
	})
}

// UpdateDeviceMetrics queries the database and updates the MibeeDevicesTotal gauge.
func UpdateDeviceMetrics(ctx context.Context, dbtx db.DBTX) {
	q := db.New(dbtx)

	statuses, err := q.CountByStatus(ctx)
	if err != nil {
		return
	}

	// Reset all device gauges before setting new values to handle
	// label combinations that no longer exist.
	metrics.MibeeDevicesTotal.Reset()

	for _, s := range statuses {
		metrics.MibeeDevicesTotal.WithLabelValues(s.Status, "").Set(float64(s.Count))
	}

	// Identification-tier breakdown (#282), same json_extract tiers as the
	// fingerprint coverage report. Never fails the caller.
	metrics.MibeeFingerprintIdentified.Reset()
	var protocol, heuristic, unidentified int64
	if err := dbtx.QueryRowContext(ctx, `
		SELECT
		  COALESCE(SUM(CASE WHEN json_extract(scan_attributes,'$.inferred_type_source')='protocol' THEN 1 ELSE 0 END),0),
		  COALESCE(SUM(CASE WHEN json_extract(scan_attributes,'$.inferred_type_source')='heuristic' THEN 1 ELSE 0 END),0),
		  COALESCE(SUM(CASE WHEN COALESCE(json_extract(scan_attributes,'$.inferred_type'),'other')='other' THEN 1 ELSE 0 END),0)
		FROM devices`).Scan(&protocol, &heuristic, &unidentified); err == nil {
		metrics.MibeeFingerprintIdentified.WithLabelValues("protocol").Set(float64(protocol))
		metrics.MibeeFingerprintIdentified.WithLabelValues("heuristic").Set(float64(heuristic))
		metrics.MibeeFingerprintIdentified.WithLabelValues("unidentified").Set(float64(unidentified))
	}
}
