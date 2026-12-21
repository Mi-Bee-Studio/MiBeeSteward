// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package scannerv2

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// TestNoopRepositoryIsInert pins every no-op method: they must swallow input
// and return zero values, never error or panic (they are the default wiring for
// ad-hoc scans and tests).
func TestNoopRepositoryIsInert(t *testing.T) {
	var repo Repository = NoopRepository{}
	ctx := context.Background()

	if err := repo.RecordEvidence(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordServices(ctx, "device", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordDevice(ctx, "device", DeviceRef{}); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordHeartbeats(ctx, "device", nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordNeighbors(ctx, "device", "192.0.2.1", nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordNeighborsByMAC(ctx, "device", nil); err != nil {
		t.Fatal(err)
	}
	if id, err := repo.AnchorLocalInterfaces(ctx, sql.NullInt64{}, nil); err != nil || id != 0 {
		t.Fatalf("AnchorLocalInterfaces = %d, %v", id, err)
	}
	if err := repo.RecordInterfaces(ctx, "device", nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordRoutes(ctx, "device", nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordSighting(ctx, 1, "device", "192.0.2.1", sql.NullInt64{}, "aa:bb:cc:dd:ee:ff", "host", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpsertNetworkPresence(ctx, 1, 1, "192.0.2.1", "online", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.EnrichDeviceByMAC(ctx, "aa:bb:cc:dd:ee:ff", nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordTLSCerts(ctx, "device", nil); err != nil {
		t.Fatal(err)
	}
	res, err := repo.ResolveDeviceIdentity(ctx, "aa:bb:cc:dd:ee:ff", "192.0.2.1", sql.NullInt64{})
	if err != nil || !res.IsNew {
		t.Fatalf("ResolveDeviceIdentity = %+v, %v; want IsNew", res, err)
	}
	if id, err := repo.ApplyDeviceIdentity(ctx, IdentityWrite{}); err != nil || id != 0 {
		t.Fatalf("ApplyDeviceIdentity = %d, %v", id, err)
	}
	if n, err := repo.BackfillHostServiceUUIDs(ctx); err != nil || n != 0 {
		t.Fatalf("BackfillHostServiceUUIDs = %d, %v", n, err)
	}
}
