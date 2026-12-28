// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package metrics

import "github.com/prometheus/client_golang/prometheus"

// Internal background-worker health signals (B4): one bounded loop shares
// these collectors across all Periodic workers, keyed by worker name.
var (
	MibeeWorkerTicksTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "mibee_worker_ticks_total",
			Help: "Completed periodic worker ticks by result (ok/error/timeout)",
		},
		[]string{"worker", "result"},
	)
	MibeeWorkerTickDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "mibee_worker_tick_duration_seconds",
			Help:    "Duration of periodic worker ticks",
			Buckets: []float64{0.01, 0.05, 0.1, 0.5, 1, 2, 5, 10, 30, 60},
		},
		[]string{"worker"},
	)
	MibeeWorkerLastTickTimestampSeconds = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "mibee_worker_last_tick_timestamp_seconds",
			Help: "Unix timestamp of the last completed periodic worker tick",
		},
		[]string{"worker"},
	)
)
