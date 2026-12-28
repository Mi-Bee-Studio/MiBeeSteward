// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package workerutil_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/service/workerutil"
)

func TestPeriodic_BoundedAndCancellable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		workerutil.Periodic(ctx, 10*time.Millisecond, 5*time.Millisecond, "test", func(cycle context.Context) error {
			calls.Add(1)
			<-cycle.Done() // simulate a stalled tick that must be bounded
			return cycle.Err()
		})
	}()
	require.Eventually(t, func() bool { return calls.Load() >= 2 }, time.Second, 5*time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("periodic worker did not terminate on cancellation")
	}
}
