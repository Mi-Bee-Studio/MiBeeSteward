// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

// Package workerutil provides bounded background-loop primitives used by
// center services: every cycle has a deadline, ticks never overlap, and
// cancellation terminates the in-flight cycle cleanly before returning.
package workerutil

import (
	"context"
	"log/slog"
	"time"

	"mibee-steward/internal/metrics"
)

// Periodic runs fn once per interval until ctx is cancelled. Each invocation
// gets its own context derived from ctx with cycleTimeout, so a stalled tick
// cannot wedge the worker forever or overlap the next one. fn errors are
// logged and never stop the loop (matching the fail-soft posture of collectors).
func Periodic(ctx context.Context, interval, cycleTimeout time.Duration, name string, fn func(context.Context) error) {
	if interval <= 0 {
		interval = time.Second
	}
	if cycleTimeout <= 0 || cycleTimeout > interval {
		cycleTimeout = interval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		cycleCtx, cancel := context.WithTimeout(ctx, cycleTimeout)
		start := time.Now()
		var tickErr error
		done := make(chan struct{})
		go func() {
			tickErr = fn(cycleCtx) // safe to read after <-done (channel close is happens-before)
			close(done)
		}()
		var result string
		select {
		case <-done:
			switch {
			case tickErr != nil && cycleCtx.Err() == context.DeadlineExceeded:
				result = "timeout"
			case tickErr != nil:
				result = "error"
				slog.Warn("periodic worker tick failed", "worker", name, "error", tickErr)
			default:
				result = "ok"
			}
			cancel()
		case <-ctx.Done():
			cancel()
			<-done
			return
		}
		metrics.MibeeWorkerTicksTotal.WithLabelValues(name, result).Inc()
		metrics.MibeeWorkerTickDurationSeconds.WithLabelValues(name).Observe(time.Since(start).Seconds())
		metrics.MibeeWorkerLastTickTimestampSeconds.WithLabelValues(name).SetToCurrentTime()
	}
}
