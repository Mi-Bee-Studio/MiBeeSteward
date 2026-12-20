// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package runner

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/service/scannerv2"
)

// TestStripProxyMACs pins the local-scan batch guard: a MAC answering for more
// than four addresses is proxy ARP, stripped; a unique MAC survives.
func TestStripProxyMACs(t *testing.T) {
	mk := func(ip, mac string) scannerv2.HostReport {
		return scannerv2.HostReport{
			IP:     ip,
			Alive:  true,
			Device: scannerv2.DeviceRef{Fields: map[string]string{"mac": mac}},
		}
	}
	proxy := "2a:6c:07:0b:24:cd"
	var reports []scannerv2.HostReport
	for i := 1; i <= 5; i++ {
		reports = append(reports, mk(fmt.Sprintf("192.168.62.%d", i), proxy))
	}
	reports = append(reports, mk("192.168.62.99", "aa:bb:cc:dd:ee:99"))

	n := stripProxyMACs(reports)
	require.Equal(t, 5, n)
	for i := 0; i < 5; i++ {
		require.Empty(t, reportMAC(reports[i]), "proxy MAC stripped from host %d", i)
	}
	require.Equal(t, "aa:bb:cc:dd:ee:99", reportMAC(reports[5]), "unique MAC kept")
}

// TestStripProxyMACs_ThresholdKept: a MAC at exactly four addresses is a
// plausible multi-homed host, not proxy ARP; it must survive.
func TestStripProxyMACs_ThresholdKept(t *testing.T) {
	mk := func(ip string) scannerv2.HostReport {
		return scannerv2.HostReport{
			IP:     ip,
			Alive:  true,
			Device: scannerv2.DeviceRef{Fields: map[string]string{"mac": "aa:bb:cc:dd:ee:01"}},
		}
	}
	reports := []scannerv2.HostReport{mk("10.0.0.1"), mk("10.0.0.2"), mk("10.0.0.3"), mk("10.0.0.4")}
	require.Zero(t, stripProxyMACs(reports))
	require.Equal(t, "aa:bb:cc:dd:ee:01", reportMAC(reports[0]))
}

// TestStripSharedMACs_KeepsOwnerAddress pins the proxy-ARP alias rule: when the
// batch reports one MAC at two live addresses and the owner row sits at one of
// them, only the other address loses the MAC, so it can become its own row.
func TestStripSharedMACs_KeepsOwnerAddress(t *testing.T) {
	rn, _, _ := setupChangeDetectDB(t)
	ctx := context.Background()

	// Owner row: the notebook at .51 with MAC aa:bb:cc:dd:ee:51.
	_, _ = rn.applyDeviceBridge(ctx, reportFor("192.168.63.51", "pc", "", "aa:bb:cc:dd:ee:51"), rn.networkID, "")

	reports := []scannerv2.HostReport{
		reportFor("192.168.63.41", "camera", "mibee", "aa:bb:cc:dd:ee:51"),
		reportFor("192.168.63.51", "pc", "", "aa:bb:cc:dd:ee:51"),
	}
	n := rn.stripSharedMACs(ctx, reports)
	require.Equal(t, 1, n)
	require.Empty(t, reportMAC(reports[0]), "proxied address loses the shared MAC")
	require.Equal(t, "aa:bb:cc:dd:ee:51", reportMAC(reports[1]), "owner address keeps it")
	require.True(t, reports[0].Proxied, "stripped report must force-replace its stored identity")
	require.False(t, reports[1].Proxied, "owner report keeps the merge semantics")
	require.Equal(t, "1", reports[1].Device.Fields["proxy_services"], "owner marks services as proxy-observed")
}

// TestStripSharedMACs_NoOwnerLeavesBatch: with no inventory row anchored in the
// batch, a repeated MAC may be a genuinely new multi-homed host; nothing is
// stripped.
func TestStripSharedMACs_NoOwnerLeavesBatch(t *testing.T) {
	rn, _, _ := setupChangeDetectDB(t)
	ctx := context.Background()

	reports := []scannerv2.HostReport{
		reportFor("192.168.63.41", "camera", "", "aa:bb:cc:dd:ee:52"),
		reportFor("192.168.63.51", "pc", "", "aa:bb:cc:dd:ee:52"),
	}
	require.Zero(t, rn.stripSharedMACs(ctx, reports))
	require.Equal(t, "aa:bb:cc:dd:ee:52", reportMAC(reports[0]))
	require.Equal(t, "aa:bb:cc:dd:ee:52", reportMAC(reports[1]))
}

// TestStripSharedMACs_OwnerOutsideBatch: the owner row exists but sits at an
// address this scan did not report (offline elsewhere); the two live addresses
// are not enough evidence to pick a primary, so the batch is left alone.
func TestStripSharedMACs_OwnerOutsideBatch(t *testing.T) {
	rn, _, _ := setupChangeDetectDB(t)
	ctx := context.Background()

	_, _ = rn.applyDeviceBridge(ctx, reportFor("192.168.63.99", "pc", "", "aa:bb:cc:dd:ee:53"), rn.networkID, "")
	reports := []scannerv2.HostReport{
		reportFor("192.168.63.41", "camera", "", "aa:bb:cc:dd:ee:53"),
		reportFor("192.168.63.51", "pc", "", "aa:bb:cc:dd:ee:53"),
	}
	require.Zero(t, rn.stripSharedMACs(ctx, reports))
}

// TestStripSharedMACs_DropsProxyIdentity: the proxied address must not inherit
// the owner's rDNS name, OUI vendor or hostname-heuristic type. With the owner
// hostname gone and camera/RTSP services present, the report falls back to the
// protocol verdict instead of "pc".
func TestStripSharedMACs_DropsProxyIdentity(t *testing.T) {
	rn, _, _ := setupChangeDetectDB(t)
	ctx := context.Background()

	// Owner row name is what rDNS returns for the proxied address.
	_, _ = rn.applyDeviceBridge(ctx, reportFor("192.168.63.51", "pc", "", "aa:bb:cc:dd:ee:54"), rn.networkID, "")

	proxy := scannerv2.HostReport{
		IP:    "192.168.63.41",
		Alive: true,
		Device: scannerv2.DeviceRef{Fields: map[string]string{
			"mac":            "aa:bb:cc:dd:ee:54",
			"node_hostname":  "192.168.63.51",
			"inferred_type":  "pc",
			"inferred_brand": "ASUSTek Computer",
			"oui_vendor":     "ASUSTek Computer",
		}},
		Evidence: []scannerv2.Evidence{
			{Kind: "mac", RawData: map[string]string{
				"mac": "aa:bb:cc:dd:ee:54", "vendor": "ASUSTek Computer",
				"oui_prefix": "aabbcc", "oui_vendor": "ASUSTek Computer", "device": "eth0",
			}},
			{Kind: "hostname", RawData: map[string]string{"hostname": "192.168.63.51"}},
		},
		Services: []scannerv2.ServiceIdentity{{Service: "camera", Port: 8554}},
	}
	owner := reportFor("192.168.63.51", "pc", "", "aa:bb:cc:dd:ee:54")

	require.Equal(t, 1, rn.stripSharedMACs(ctx, []scannerv2.HostReport{proxy, owner}))
	require.Empty(t, reportMAC(proxy))
	require.Empty(t, proxy.Device.Fields["node_hostname"], "owner rDNS must not name the proxied row")
	require.Empty(t, proxy.Device.Fields["inferred_brand"], "owner OUI vendor must not brand the proxied row")
	require.Empty(t, proxy.Device.Fields["oui_vendor"])
	require.Equal(t, "camera", proxy.Device.Fields["inferred_type"], "protocol verdict replaces the hostname heuristic")
	require.Equal(t, "protocol", proxy.Device.Fields["inferred_type_source"])
	for _, e := range proxy.Evidence {
		if e.Kind == "hostname" {
			require.Empty(t, e.RawData["hostname"])
		}
		if e.Kind == "mac" {
			require.Empty(t, e.RawData["vendor"])
			require.Empty(t, e.RawData["oui_vendor"])
		}
	}
}

// TestStripSharedMACs_AnchorsOnMACColumn: the owner row may carry its MAC only
// in devices.mac_address (scan_attributes.mac absent — pre-fold rows, or rows
// whose attrs.mac was healed away). Anchoring only on the JSON misses it and
// the row ping-pongs across the proxied addresses, leaving one IP row-less.
func TestStripSharedMACs_AnchorsOnMACColumn(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()

	_, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('mac-column-owner', 'rpi', 'other', '192.168.63.128', 'dc:a6:32:d5:90:f0', 'online', 'scanner_v2', '{}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)

	reports := []scannerv2.HostReport{
		reportFor("192.168.63.11", "other", "", "dc:a6:32:d5:90:f0"),
		reportFor("192.168.63.128", "other", "", "dc:a6:32:d5:90:f0"),
	}
	n := rn.stripSharedMACs(ctx, reports)
	require.Equal(t, 1, n)
	require.Empty(t, reportMAC(reports[0]), "proxied address loses the shared MAC")
	require.Equal(t, "dc:a6:32:d5:90:f0", reportMAC(reports[1]), "MAC-column owner keeps it")
}

// TestStripSharedMACs_OwnerOutsideBatch_MismatchStrips: when the MAC owner is
// not among the reported addresses and the report's identity differs, the
// address is a proxied occupant. Without this the bridge treated it as a
// device replacement and force-overwrote the shadow row (field-seen .41
// camera → server). The report must lose the MAC and be marked Proxied.
func TestStripSharedMACs_OwnerOutsideBatch_MismatchStrips(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()
	_, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('owner-notebook', 'notebook-asus', 'pc', '192.168.63.51', '50:46:5d:30:6f:57', 'online', 'scanner_v2', '{"hostname":"notebook-asus"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)

	reports := []scannerv2.HostReport{reportFor("192.168.63.41", "camera", "", "50:46:5d:30:6f:57")}
	reports[0].Device.Fields["node_hostname"] = "mibee-eye"
	n := rn.stripSharedMACs(ctx, reports)
	require.Equal(t, 1, n)
	require.Empty(t, reportMAC(reports[0]), "proxied address loses the proxy MAC")
	require.True(t, reports[0].Proxied, "identity is force-replaced from this report")
	require.Equal(t, "mibee-eye", reports[0].Device.Fields["node_hostname"], "the report keeps its own identity")
}

// TestStripSharedMACs_OwnerOutsideBatch_MatchKeeps: the same identity at a new
// address is a roam; the MAC stays so the bridge can move the owner row.
func TestStripSharedMACs_OwnerOutsideBatch_MatchKeeps(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()
	_, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('owner-repeater', 'XiaoMiRepeater', 'iot', '192.168.62.119', 'f2:b4:29:02:d2:33', 'online', 'scanner_v2', '{"hostname":"XiaoMiRepeater"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)

	reports := []scannerv2.HostReport{reportFor("192.168.62.236", "iot", "", "f2:b4:29:02:d2:33")}
	reports[0].Device.Fields["node_hostname"] = "XiaoMiRepeater"
	require.Zero(t, rn.stripSharedMACs(ctx, reports), "same identity is a roam, not a proxy")
	require.Equal(t, "f2:b4:29:02:d2:33", reportMAC(reports[0]))
}

// TestStripSharedMACs_ColumnBeatsStaleJSONCopy: the pre-strip enrich can stamp
// the scanned proxy MAC into the ip-holder's scan_attributes.mac. The column
// owner (.51) must win over that JSON copy (.41), or the shadow row anchors on
// itself, skips the strip, and is force-retyped by the bridge.
func TestStripSharedMACs_ColumnBeatsStaleJSONCopy(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()
	_, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('ip-holder-41', 'mibee-eye', 'camera', '192.168.63.41', 'dc:85:de:6b:43:24', 'online', 'scanner_v2', '{"mac":"50:46:5d:30:6f:57","hostname":"mibee-eye"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)
	_, err = conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('column-owner-51', 'notebook-asus', 'pc', '192.168.63.51', '50:46:5d:30:6f:57', 'online', 'scanner_v2', '{"hostname":"notebook-asus"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)

	reports := []scannerv2.HostReport{
		reportFor("192.168.63.41", "camera", "", "50:46:5d:30:6f:57"),
		reportFor("192.168.63.51", "pc", "", "50:46:5d:30:6f:57"),
	}
	reports[0].Device.Fields["node_hostname"] = "mibee-eye"
	reports[1].Device.Fields["node_hostname"] = "notebook-asus"

	require.Equal(t, 1, rn.stripSharedMACs(ctx, reports))
	require.Empty(t, reportMAC(reports[0]), "ip-holder shadow loses the proxy MAC")
	require.True(t, reports[0].Proxied)
	require.Equal(t, "50:46:5d:30:6f:57", reportMAC(reports[1]), "column owner keeps it")
}

// TestStripProxyReport_NoHostnameKeepsName: a proxied report without its own
// hostname must not force the IP over an already-learned name.
func TestStripProxyReport_NoHostnameKeepsName(t *testing.T) {
	rn, _, _ := setupChangeDetectDB(t)
	rep := reportFor("192.168.63.41", "server", "", "")
	rep.Device.Fields = map[string]string{"inferred_type": "server"}
	stripProxyReport(&rep, "notebook-asus")
	require.Equal(t, "1", rep.Device.Fields["keep_name"])
	iw := rn.buildIdentityWrite(rep, "", "", "", "", "", rn.networkID)
	require.Empty(t, iw.Name, "no hostname in the report -> keep the stored name")
}

// TestStripSharedMACs_OccupiedIPNotARoamTarget: an address already held by a
// different non-empty MAC is a real device, never the proxy owner's roam
// target — even when the proxy's rDNS echoes the owner name. This is the .41
// case (holder dc:85 camera, proxy MAC 50:46, rDNS notebook-asus).
func TestStripSharedMACs_OccupiedIPNotARoamTarget(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()
	_, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('holder-camera-41', 'mibee-eye', 'camera', '192.168.63.41', 'dc:85:de:6b:43:24', 'online', 'scanner_v2', '{"hostname":"mibee-eye"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)
	_, err = conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('owner-notebook-51b', 'notebook-asus', 'pc', '192.168.63.51', '50:46:5d:30:6f:57', 'online', 'scanner_v2', '{"hostname":"notebook-asus"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)

	reports := []scannerv2.HostReport{reportFor("192.168.63.41", "server", "", "50:46:5d:30:6f:57")}
	reports[0].Device.Fields["node_hostname"] = "notebook-asus" // proxy rDNS echo
	require.Equal(t, 1, rn.stripSharedMACs(ctx, reports))
	require.Empty(t, reportMAC(reports[0]))
	require.True(t, reports[0].Proxied)
}

// TestStripProxyReport_DropsProxyHeuristicType: a proxied report classified as
// "server" from the proxy's SSH banner must not force that type over the
// stored camera verdict; the type is dropped so the forced UPDATE keeps it.
func TestStripProxyReport_DropsProxyHeuristicType(t *testing.T) {
	rep := reportFor("192.168.63.41", "server", "", "")
	rep.Device.Fields = map[string]string{"inferred_type": "server", "inferred_type_source": "heuristic"}
	stripProxyReport(&rep, "notebook-asus")
	_, hasType := rep.Device.Fields["inferred_type"]
	require.False(t, hasType, "proxy host's heuristic type is dropped")
	require.Equal(t, "1", rep.Device.Fields["keep_name"])
}

// TestReconcileProtocolTypes: the stored protocol verdict wins over a proxy
// host's heuristic type (camera stays camera after a scan forced server).
func TestReconcileProtocolTypes(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()
	res, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('reconcile-cam', 'mibee-eye', 'server', '192.168.63.41', '', 'online', 'scanner_v2', '{"inferred_type":"camera","inferred_type_source":"protocol"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)
	cam, _ := res.LastInsertId()
	res, err = conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('reconcile-server', 'notebook-asus', 'server', '192.168.63.51', '50:46:5d:30:6f:57', 'online', 'scanner_v2', '{"inferred_type":"server","inferred_type_source":"protocol"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)
	server, _ := res.LastInsertId()
	res, err = conn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, status, scan_source, scan_attributes, network_id)
		VALUES ('reconcile-proxy-host', 'notebook-asus', 'server', '192.168.63.50', '50:46:5d:30:6f:57', 'online', 'scanner_v2', '{"inferred_type":"camera","inferred_type_source":"protocol"}', ?)`, rn.networkID.Int64)
	require.NoError(t, err)
	proxyHost, _ := res.LastInsertId()

	rn.reconcileProtocolTypes(ctx)
	var typ string
	require.NoError(t, conn.QueryRow(`SELECT type FROM devices WHERE id=?`, cam).Scan(&typ))
	require.Equal(t, "camera", typ, "protocol camera verdict restored")
	require.NoError(t, conn.QueryRow(`SELECT type FROM devices WHERE id=?`, server).Scan(&typ))
	require.Equal(t, "server", typ, "a genuine server verdict is untouched")
	require.NoError(t, conn.QueryRow(`SELECT type FROM devices WHERE id=?`, proxyHost).Scan(&typ))
	require.Equal(t, "server", typ, "a MAC-bearing proxy host is not re-typed from relayed services")
}
