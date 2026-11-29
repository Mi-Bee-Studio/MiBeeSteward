// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package discovery

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRecordIdentityObservationPersistsBoundedCenterFacts(t *testing.T) {
	db := memoryDB(t)
	svc := New(Config{}, &fakeSink{}, nil, db, 0, nil, nil)
	ev := NewHostEvent{
		IP: "10.0.0.50", MAC: "AA:BB:CC:DD:EE:50", Source: "dhcp_leases", ObservedAt: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC),
		Details: map[string]string{"hostname": "sensor", "lease_expires_at": "2026-12-01T00:00:00Z", "raw_payload": "must not persist"},
	}
	svc.recordIdentityObservation(context.Background(), ev)
	svc.recordIdentityObservation(context.Background(), ev)

	var count int
	require.NoError(t, db.QueryRow(`SELECT COUNT(*) FROM identity_observations`).Scan(&count))
	require.Equal(t, 1, count)
	var kind, mac, details string
	require.NoError(t, db.QueryRow(`SELECT kind, mac_address, details_json FROM identity_observations`).Scan(&kind, &mac, &details))
	require.Equal(t, "dhcp_lease", kind)
	require.Equal(t, "aa:bb:cc:dd:ee:50", mac)
	require.Contains(t, details, "sensor")
	require.NotContains(t, details, "raw_payload")
}
