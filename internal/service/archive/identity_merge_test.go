// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package archive

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/testutil"
)

func TestIdentityTombstoneCannotBeRestoredByArchiveEngine(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	now := time.Now().UTC()
	target := insertDevice(t, conn, "target", "manual", "online", "aa:bb:cc:dd:ee:02", "192.0.2.2", nil, nil, nil)
	source := insertDevice(t, conn, "source", "scanner_v2", "online", "aa:bb:cc:dd:ee:01", "192.0.2.1", nil, &now, &now)
	_, err = conn.Exec(`UPDATE devices SET identity_merged_into=?, archive_pin='force_archive' WHERE id=?`, target, source)
	require.NoError(t, err)

	svc := newSvc(t, conn)
	err = svc.RestoreDeviceManually(context.Background(), source, true)
	require.ErrorIs(t, err, ErrIdentityMerged)
	err = svc.SetThresholdOverride(context.Background(), source, 14)
	require.ErrorIs(t, err, ErrIdentityMerged)
	err = svc.SetPin(context.Background(), source, PinNone)
	require.ErrorIs(t, err, ErrIdentityMerged)
	svc.runOnce(context.Background())
	archived, pin, _ := deviceState(t, conn, source)
	require.True(t, archived)
	require.Equal(t, PinForceArchive, pin)

	items, total, err := svc.ListArchived(context.Background(), 50, 0)
	require.NoError(t, err)
	require.Zero(t, total)
	require.Empty(t, items, "identity tombstones are governed in Identity v1, not the asset archive")
}
