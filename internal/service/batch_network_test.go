// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBatchService_UpdateDeviceNetworks pins the generic network reassignment
// used by the UI's batch "move to network" action.
func TestBatchService_UpdateDeviceNetworks(t *testing.T) {
	d := setupBatchTestDB(t)
	defer d.Close()
	auditRepo := NewAuditRepository(d)
	svc := NewBatchService(d, auditRepo)
	ctx := context.Background()

	_, err := d.ExecContext(ctx, `INSERT INTO networks (id, name) VALUES (42, 'target-net')`)
	require.NoError(t, err)
	ids := batchInsertDevices(t, d, 3)

	updated, err := svc.UpdateDeviceNetworks(ctx, ids, 999, 42)
	assert.Equal(t, int64(0), updated)
	assert.ErrorIs(t, err, ErrBatchInvalidNetwork)

	updated, err = svc.UpdateDeviceNetworks(ctx, ids, 42, 42)
	require.NoError(t, err)
	assert.Equal(t, int64(3), updated)
	for _, id := range ids {
		var nid int64
		require.NoError(t, d.QueryRowContext(ctx, "SELECT network_id FROM devices WHERE id = ?", id).Scan(&nid))
		assert.Equal(t, int64(42), nid)
	}
}
