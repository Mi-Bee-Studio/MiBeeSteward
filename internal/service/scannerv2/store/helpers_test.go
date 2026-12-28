// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package store

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2"
)

func TestPureStoreHelpers(t *testing.T) {
	require.Equal(t, "aa:bb:cc:dd:ee:ff", NormalizeMAC("AA-BB-CC-DD-EE-FF"))
	require.Equal(t, "aa:bb:cc:dd:ee:ff", NormalizeMAC("aa:bb:cc:dd:ee:ff"))
	require.Equal(t, "", NormalizeMAC("not-a-mac"))
	require.Equal(t, "", NormalizeMAC(""))

	require.Equal(t, "02:00:00:00:00:01", normalizeScannerMAC("02-00-00-00-00-01"))
	require.Equal(t, "garbage", normalizeScannerMAC(" GARBAGE "))

	require.True(t, IsLocallyAdministeredMAC("02:00:00:00:00:01"))
	require.False(t, IsLocallyAdministeredMAC("00:11:22:33:44:55"))
	require.False(t, IsLocallyAdministeredMAC("invalid"))
	require.True(t, IsMulticastMAC("01:00:5e:00:00:01"))
	require.False(t, IsMulticastMAC("00:11:22:33:44:55"))
	require.False(t, IsMulticastMAC("bad"))
	require.True(t, macBitSet("02:00:00:00:00:01", 0x02))
	require.False(t, macBitSet("", 0x02))

	require.Equal(t, "?,?,?", placeholders(3))
	require.Equal(t, "", placeholders(0))
	require.Equal(t, 24, cidrPrefixBits("192.168.62.0/24"))
	require.Equal(t, 64, cidrPrefixBits("fe80::/64"))
	require.Equal(t, -1, cidrPrefixBits("not-a-cidr"))

	require.Equal(t, "my-host.local", firstPlausibleHostnameStore("", "my-host.local", "other"))
	require.Equal(t, "192.168.1.1", firstPlausibleHostnameStore("", "192.168.1.1", "localhost"))
	require.Equal(t, "", firstPlausibleHostnameStore("", ""))
	require.Equal(t, 1, boolToInt(true))
	require.Equal(t, 0, boolToInt(false))

	clause, args := identityNetworkClause(sql.NullInt64{Int64: 7, Valid: true})
	require.Contains(t, clause, "network_id = ?")
	require.Equal(t, []any{int64(7)}, args)
	clause, args = identityNetworkClause(sql.NullInt64{})
	require.Contains(t, clause, "network_id IS NULL")
	require.Empty(t, args)

	require.Equal(t, "a", firstPlausibleHostnameStore("a", "b"))
	_ = domain.ScanAttributes{}
	_ = scannerv2.DeviceRef{}
}
