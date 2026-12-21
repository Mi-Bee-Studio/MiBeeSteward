// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/domain"
	"mibee-steward/internal/testutil"
)

func TestDeviceSystemRepositoryListAll(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	ctx := context.Background()
	repo := NewDeviceSystemRepository(conn)

	res, err := conn.ExecContext(ctx, `INSERT INTO networks (name) VALUES ('lan')`)
	require.NoError(t, err)
	netID, err := res.LastInsertId()
	require.NoError(t, err)
	res, err = conn.ExecContext(ctx, `INSERT INTO devices (device_uuid, name, ip_address, type, network_id, status) VALUES ('uuid-sys', 'sys-dev', '192.0.2.9', 'server', ?, 'online')`, netID)
	require.NoError(t, err)
	devID, err := res.LastInsertId()
	require.NoError(t, err)

	created, err := repo.Create(ctx, devID, domain.CreateDeviceSystemRequest{Name: "portal", Category: "web_app", EntryURL: "http://example.test"})
	require.NoError(t, err)
	require.NotZero(t, created.ID)

	all, err := repo.ListAll(ctx, domain.DeviceSystemFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, all, 1)
	byCat, err := repo.ListAll(ctx, domain.DeviceSystemFilter{Category: "web_app", Limit: 10})
	require.NoError(t, err)
	require.Len(t, byCat, 1)
	none, err := repo.ListAll(ctx, domain.DeviceSystemFilter{Category: "database", Limit: 10})
	require.NoError(t, err)
	require.Empty(t, none)
}
