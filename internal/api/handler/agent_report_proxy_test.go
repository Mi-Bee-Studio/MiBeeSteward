// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text.

package handler

import (
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

// TestSharedMACStripIPs pins the owner-anchored proxy-ARP rule used by the
// agent-report ingest.
func TestSharedMACStripIPs(t *testing.T) {
	row := func(ip, mac, status, name, hostname string) db.ListNetworkDevicePresenceStateRow {
		return db.ListNetworkDevicePresenceStateRow{
			IpAddress: ip, MacAddress: mac, Status: status, Name: name, Hostname: hostname,
		}
	}
	host := func(ip, mac, hostname string) domain.ReportedHost {
		return domain.ReportedHost{IP: ip, MAC: mac, Hostname: hostname, Alive: true}
	}

	t.Run("owner in batch keeps the MAC", func(t *testing.T) {
		rows := []db.ListNetworkDevicePresenceStateRow{
			row("10.0.0.51", "aa:bb:cc:dd:ee:51", "online", "notebook", "notebook"),
		}
		hosts := []domain.ReportedHost{
			host("10.0.0.41", "aa:bb:cc:dd:ee:51", ""),
			host("10.0.0.51", "aa:bb:cc:dd:ee:51", "notebook"),
		}
		strip := sharedMACStripIPs(rows, hosts)
		require.True(t, strip["10.0.0.41"])
		require.False(t, strip["10.0.0.51"])
	})

	t.Run("owner elsewhere: matching hostname is the roam target", func(t *testing.T) {
		rows := []db.ListNetworkDevicePresenceStateRow{
			row("10.0.0.119", "f2:b4:29:02:d2:33", "online", "192.168.62.207", "XiaoMiRepeater"),
		}
		hosts := []domain.ReportedHost{
			host("10.0.0.207", "f2:b4:29:02:d2:33", "espressif"),
			host("10.0.0.236", "f2:b4:29:02:d2:33", "XiaoMiRepeater"),
		}
		strip := sharedMACStripIPs(rows, hosts)
		require.False(t, strip["10.0.0.236"], "same identity at a new address = roam, keep")
		require.True(t, strip["10.0.0.207"], "different host behind the proxy MAC = strip")
	})

	t.Run("owner elsewhere: no match strips every proxied address", func(t *testing.T) {
		rows := []db.ListNetworkDevicePresenceStateRow{
			row("10.0.0.119", "f2:b4:29:02:d2:33", "online", "192.168.62.207", "XiaoMiRepeater"),
		}
		hosts := []domain.ReportedHost{
			host("10.0.0.207", "f2:b4:29:02:d2:33", "espressif"),
			host("10.0.0.236", "f2:b4:29:02:d2:33", "DZCOM"),
		}
		strip := sharedMACStripIPs(rows, hosts)
		require.True(t, strip["10.0.0.207"])
		require.True(t, strip["10.0.0.236"])
	})

	t.Run("parked owner returns by matching identity", func(t *testing.T) {
		rows := []db.ListNetworkDevicePresenceStateRow{
			row("#park:116", "cc:b5:d1:76:be:3d", "offline",
				"viomi-waterheater-e42_mibtBE3D", "viomi-waterheater-e42_mibtBE3D"),
		}
		hosts := []domain.ReportedHost{
			host("10.0.0.197", "cc:b5:d1:76:be:3d", "viomi-waterheater-e42_mibtBE3D"),
		}
		strip := sharedMACStripIPs(rows, hosts)
		require.Empty(t, strip, "parked identity roams back to its reported address")
	})

	t.Run("unknown MAC is left to the bridge", func(t *testing.T) {
		hosts := []domain.ReportedHost{
			host("10.0.0.10", "aa:bb:cc:dd:ee:10", ""),
			host("10.0.0.11", "aa:bb:cc:dd:ee:10", ""),
		}
		require.Empty(t, sharedMACStripIPs(nil, hosts))
	})

	t.Run("FQDN and short label match", func(t *testing.T) {
		require.True(t, sameHostName("nanopim3", "nanopim3.tail1a481.ts.net"))
		require.True(t, sameHostName("nanopim3.tail1a481.ts.net", "nanopim3"))
		require.False(t, sameHostName("notebook-asus", "nanopim3"))
	})
}
