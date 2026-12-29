// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler

import (
	"testing"

	"mibee-steward/internal/db"

	"github.com/stretchr/testify/require"
)

func TestSSHAlias(t *testing.T) {
	used := map[string]bool{}
	require.Equal(t, "web-01", sshAlias("web-01", "10.0.0.1", used))
	require.Equal(t, "10-0-0-2", sshAlias("", "10.0.0.2", used))
	require.Equal(t, "NAS-Box", sshAlias("NAS Box", "10.0.0.3", used))
	// Name collision → IP fallback.
	require.Equal(t, "10-0-0-4", sshAlias("web-01", "10.0.0.4", used))
}

func TestSSHPortOf(t *testing.T) {
	require.Equal(t, 2222, sshPortOf(`[{"port":2222,"name":"ssh","protocol":"tcp"}]`))
	require.Equal(t, 22, sshPortOf(`[{"port":22,"name":"ssh","protocol":"tcp"}]`))
	require.Equal(t, 0, sshPortOf(`[{"port":80,"name":"http","protocol":"tcp"}]`))
	require.Equal(t, 0, sshPortOf(""))
	require.Equal(t, 0, sshPortOf("not-json"))
}

func TestNetboxAddress(t *testing.T) {
	require.Equal(t, "10.0.0.1/24", netboxAddress("10.0.0.1", "10.0.0.0/24"))
	require.Equal(t, "10.0.0.1/16", netboxAddress("10.0.0.1", "10.0.0.0/16"))
	require.Equal(t, "10.0.0.1/32", netboxAddress("10.0.0.1", ""))
}

func TestZabbixTechnicalName(t *testing.T) {
	used := map[string]bool{}
	require.Equal(t, "steward-10-0-0-1", zabbixTechnicalName("10.0.0.1", used))
	require.Equal(t, "steward-10-0-0-2", zabbixTechnicalName("10.0.0.2", used))
}

func TestParseOptionalID(t *testing.T) {
	require.EqualValues(t, 3, parseOptionalID("3"))
	require.EqualValues(t, 0, parseOptionalID(""))
	require.EqualValues(t, 0, parseOptionalID("abc"))
	require.EqualValues(t, 0, parseOptionalID("-1"))
}

func TestSSHUserFor(t *testing.T) {
	id := int64(7)
	d := db.Device{}
	require.Equal(t, "", sshUserFor(d, nil, ""))
	require.Equal(t, "root", sshUserFor(d, nil, "root"), "fallback applies without linked credential")
	d.SshCredentialID = &id
	require.Equal(t, "admin", sshUserFor(d, map[int64]string{7: "admin"}, "root"), "credential wins")
	require.Equal(t, "root", sshUserFor(d, map[int64]string{7: ""}, "root"), "empty username falls back")
}

func TestTruncateOrDefaultAndNetLookups(t *testing.T) {
	require.Equal(t, "abc", truncate("abc", 5))
	got := truncate("abcdef", 5)
	require.Equal(t, 5, len([]rune(got)))
	require.Equal(t, "x", orDefault("", "x"))
	require.Equal(t, "y", orDefault("y", "x"))

	id := int64(3)
	require.Equal(t, "", netNameFor(nil, map[int64]string{3: "n"}))
	require.Equal(t, "n", netNameFor(&id, map[int64]string{3: "n"}))
	require.Equal(t, "", netCidrFor(nil, map[int64]string{3: "n/24"}))
	require.Equal(t, "n/24", netCidrFor(&id, map[int64]string{3: "n/24"}))
}

func TestNetboxDNSName(t *testing.T) {
	require.Equal(t, "R68s", netboxDNSName("R68s"))
	require.Equal(t, "", netboxDNSName("10.0.0.1"), "a bare IP is not a DNS name")
	require.Equal(t, "", netboxDNSName(""))
}
