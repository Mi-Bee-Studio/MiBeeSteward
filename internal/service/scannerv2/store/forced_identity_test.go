// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package store

import (
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/service/scannerv2"
)

// TestApply_ForceIdentity_ReplacesProxyIdentity pins the proxied-row heal: the
// fill-when-empty name/brand guards and the json_patch merge would keep the
// proxy host's identity forever, so ForceIdentity must replace all of it.
func TestApply_ForceIdentity_ReplacesProxyIdentity(t *testing.T) {
	repo, nid, conn, ctx := resolveRepo(t, 1)
	id := seedDeviceRow(t, conn, "10.0.0.41", "", nid)
	_, err := conn.Exec(`UPDATE devices SET name='notebook-asus', brand='ASUSTek Computer',
		scan_attributes='{"hostname":"notebook-asus","vendor":"ASUSTek Computer","oui_vendor":"ASUSTek Computer"}'
		WHERE id = ?`, id)
	require.NoError(t, err)

	_, err = repo.ApplyDeviceIdentity(ctx, scannerv2.IdentityWrite{
		TargetID: id, IP: "10.0.0.41", NetworkID: nid,
		Name: "mibee-eye", Type: "camera", Brand: "",
		ScanAttributesJSON: `{"hostname":"mibee-eye","inferred_type":"camera"}`,
		ForceIdentity:      true,
	})
	require.NoError(t, err)

	var name, brand, devType, attrs string
	require.NoError(t, conn.QueryRow(
		`SELECT name, brand, type, scan_attributes FROM devices WHERE id = ?`, id).
		Scan(&name, &brand, &devType, &attrs))
	require.Equal(t, "mibee-eye", name, "proxy host name replaced")
	require.Empty(t, brand, "proxy OUI brand cleared")
	require.Equal(t, "camera", devType, "protocol type replaces the heuristic")
	require.NotContains(t, attrs, "ASUSTek", "proxy vendor keys removed from attributes")
	require.Contains(t, attrs, "mibee-eye")
}

// TestRecordDevice_KeepsGatewayProfileAttributes: the scan enrichment path runs
// before the device bridge and used to REPLACE scan_attributes, wiping the
// gateway NAT profile written by the probe (a concurrent scan erased lan-63's
// profile minutes after it was recorded). It must merge engine-owned sections.
func TestRecordDevice_KeepsGatewayProfileAttributes(t *testing.T) {
	repo, nid, conn, ctx := resolveRepo(t, 1)
	id := seedDeviceRow(t, conn, "10.0.0.1", "aa:bb:cc:dd:ee:01", nid)
	_, err := conn.Exec(`UPDATE devices SET scan_attributes = ?
		WHERE id = ?`,
		`{"gateway":{"nat_mapping":"edm","checked_at":"2026-12-14T00:00:00Z"},"vendor":"old"}`, id)
	require.NoError(t, err)

	require.NoError(t, repo.RecordDevice(ctx, "10.0.0.1", scannerv2.DeviceRef{
		IP: "10.0.0.1",
		Fields: map[string]string{
			"mac":      "aa:bb:cc:dd:ee:01",
			"vendor":   "new-vendor",
			"hostname": "host-1",
		},
	}))

	var attrs string
	require.NoError(t, conn.QueryRow(
		`SELECT scan_attributes FROM devices WHERE id = ?`, id).Scan(&attrs))
	require.Contains(t, attrs, `"gateway"`, "engine-owned gateway profile survives a scan enrich")
	require.Contains(t, attrs, "edm")
	require.Contains(t, attrs, "new-vendor", "the scan's own attributes still land")
}

// TestApply_ForceIdentity_EmptyNameAndTypeKeepStored: a proxied report with no
// hostname/protocol verdict carries empty Name/Type; the forced UPDATE must
// keep the stored values instead of blanking the row or reverting the type.
func TestApply_ForceIdentity_EmptyNameAndTypeKeepStored(t *testing.T) {
	repo, nid, conn, ctx := resolveRepo(t, 1)
	id := seedDeviceRow(t, conn, "10.0.0.41", "dc:85:de:6b:43:24", nid)
	_, err := conn.Exec(`UPDATE devices SET name='mibee-eye', type='camera', brand='ASUSTek Computer',
		scan_attributes='{"hostname":"mibee-eye","vendor":"ASUSTek Computer"}'
		WHERE id = ?`, id)
	require.NoError(t, err)

	_, err = repo.ApplyDeviceIdentity(ctx, scannerv2.IdentityWrite{
		TargetID: id, IP: "10.0.0.41", NetworkID: nid,
		Name: "", Type: "", Brand: "",
		ScanAttributesJSON: `{"hostname":"mibee-eye"}`,
		ForceIdentity:      true,
	})
	require.NoError(t, err)

	var name, devType, brand, attrs string
	require.NoError(t, conn.QueryRow(
		`SELECT name, type, brand, scan_attributes FROM devices WHERE id = ?`, id).
		Scan(&name, &devType, &brand, &attrs))
	require.Equal(t, "mibee-eye", name, "empty report name keeps the stored name")
	require.Equal(t, "camera", devType, "empty report type keeps the stored type")
	require.Empty(t, brand, "empty report brand still clears the proxy brand")
	require.NotContains(t, attrs, "ASUSTek")
}
