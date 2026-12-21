// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package runner

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/changedetect"
	"mibee-steward/internal/db"
	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/store"
	"mibee-steward/internal/testutil"
)

// These characterization tests pin behaviors that the #159 consolidation
// (moving device_bridge.go's raw SQL onto the Repository interface) must
// preserve. They exist because a survey of the two identity-writing paths
// (device_bridge.go vs store.RecordDevice) found these behaviors load-bearing
// but UNTESTED, a refactor without a baseline could silently regress them.
//
// This file adds NO production code; it only locks current behavior so PR 2 of
// #159 (the actual SQL move) has a safety net.

// reportForTyped builds a HostReport with an explicit inferred_type_source
// ("protocol" / "heuristic" / ""), reportFor omits it, so tests of
// applyTypeStickiness (which keys on the stored source) need this variant.
func reportForTyped(ip, devType, brand, mac, typeSource string) scannerv2.HostReport {
	r := reportFor(ip, devType, brand, mac)
	r.Device.Fields["inferred_type_source"] = typeSource
	return r
}

// baselineDeviceRow extends deviceRow with the type column for the type-
// stickiness assertions.
type baselineDeviceRow struct {
	ID    int64
	IP    string
	MAC   string
	Type  string
	Brand string
	Name  string
}

func fetchBaselineDevice(t *testing.T, conn *sql.DB, ip string) baselineDeviceRow {
	t.Helper()
	var r baselineDeviceRow
	err := conn.QueryRow(
		`SELECT id, ip_address, mac_address, type, brand, name FROM devices WHERE ip_address = ?`, ip).
		Scan(&r.ID, &r.IP, &r.MAC, &r.Type, &r.Brand, &r.Name)
	require.NoError(t, err)
	return r
}

// TestApplyDeviceBridge_TypeStickiness_PreservesProtocolType is the
// characterization test for applyTypeStickiness (device_bridge.go:408). A
// device previously identified by PROTOCOL evidence (SNMP/RTSP/ONVIF;
// trustworthy) must NOT downgrade to a weaker type just because one rescan's
// protocol probe timed out (yielding only a heuristic/unknown verdict). This
// is the core anti-flap mechanism; dropping it would reintroduce the
// other↔router type churn the bridge explicitly fights.
func TestApplyDeviceBridge_TypeStickiness_PreservesProtocolType(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()

	// Scan 1: SNMP-classified router (protocol source).
	_, _ = rn.applyDeviceBridge(ctx,
		reportForTyped("10.0.0.1", "router", "cisco", "aa:bb:cc:dd:ee:01", "protocol"),
		rn.networkID, "")

	// Scan 2: same device, MAC/IP identical, but this time the protocol probe
	// failed so only a weak "other" heuristic verdict is available. The stored
	// "router" (protocol) type MUST survive.
	_, _ = rn.applyDeviceBridge(ctx,
		reportForTyped("10.0.0.1", "other", "cisco", "aa:bb:cc:dd:ee:01", "heuristic"),
		rn.networkID, "")

	require.Equal(t, 1, countDevices(t, conn), "same device, no split")
	d := fetchBaselineDevice(t, conn, "10.0.0.1")
	require.Equal(t, "router", d.Type,
		"protocol-stored type must survive a heuristic-only rescan (anti-flap)")
}

// TestApplyDeviceBridge_RealTypeIsStickyOnRescan pins a DUAL-GATE behavior the
// survey uncovered: applyTypeStickiness (Go) would allow a protocol→protocol
// re-identification, BUT buildExistingUpdate's SQL CASE guard
// (device_bridge.go:703, `type = CASE WHEN (type=” OR 'unknown' OR 'other')
// AND ?!=” THEN ? ELSE type`) blocks ANY change once a real (non-empty/
// non-unknown/non-other) type is stored. The net effect: a normal re-scan
// NEVER transitions one real type to another (e.g. embedded→router); only
// unknown/other types are refinable. This is a subtle, load-bearing
// interaction that a consolidation could silently break.
func TestApplyDeviceBridge_RealTypeIsStickyOnRescan(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()

	_, _ = rn.applyDeviceBridge(ctx,
		reportForTyped("10.0.0.2", "embedded", "", "aa:bb:cc:dd:ee:02", "protocol"),
		rn.networkID, "")
	// Re-scan: even a protocol-sourced re-identification to "router" does NOT
	// overwrite the stored "embedded", the SQL CASE keeps the first real type.
	_, _ = rn.applyDeviceBridge(ctx,
		reportForTyped("10.0.0.2", "router", "", "aa:bb:cc:dd:ee:02", "protocol"),
		rn.networkID, "")

	d := fetchBaselineDevice(t, conn, "10.0.0.2")
	require.Equal(t, "embedded", d.Type,
		"a stored REAL type must survive any normal re-scan (SQL CASE guard + Go stickiness, dual-gate)")
}

// TestApplyDeviceBridge_HeuristicTypeIsRefinable confirms a heuristic-stored
// type IS refinable by a later scan (stickiness only protects "protocol"
// sources, a heuristic type may improve as more evidence arrives).
func TestApplyDeviceBridge_HeuristicTypeIsRefinable(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()

	_, _ = rn.applyDeviceBridge(ctx,
		reportForTyped("10.0.0.3", "other", "", "aa:bb:cc:dd:ee:03", "heuristic"),
		rn.networkID, "")
	_, _ = rn.applyDeviceBridge(ctx,
		reportForTyped("10.0.0.3", "camera", "hikvision", "aa:bb:cc:dd:ee:03", "protocol"),
		rn.networkID, "")

	d := fetchBaselineDevice(t, conn, "10.0.0.3")
	require.Equal(t, "camera", d.Type,
		"heuristic-stored type must accept a stronger later verdict")
}

// TestApplyDeviceBridge_RoamToOccupiedIP_EvictsPlaceholder pins the 2026-12-14
// fix for the split this file used to characterize: a MAC-bearing device roams
// to an IP occupied by a stale MAC-less placeholder. The resolver now marks the
// scan as a roam (the placeholder is the same addressed asset), and the
// apply-time retry evicts it, so the physical host ends as ONE row at the
// scanned IP with its real MAC. The old behavior left two rows and kept the
// host at its previous IP.
func TestApplyDeviceBridge_RoamToOccupiedIP_EvictsPlaceholder(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()

	// Seed a real device at .10 with a MAC.
	_, _ = rn.applyDeviceBridge(ctx,
		reportFor("192.168.1.10", "camera", "hikvision", "de:ad:be:ef:10:10"),
		rn.networkID, "")

	// Seed a stale mac-less placeholder at .20 (occupying the roam target).
	_, err := conn.Exec(`INSERT INTO devices (name, type, ip_address, mac_address, status, scan_source,
		scan_attributes, network_id, first_seen, last_seen, last_scanned_at, created_at, updated_at)
		VALUES ('192.168.1.20','other','192.168.1.20','','online','scanner_v2','{}',?,?,?,?,?,?)`,
		rn.networkID, baselineNow(), baselineNow(), baselineNow(), baselineNow(), baselineNow())
	require.NoError(t, err)

	// The .10 device roams to .20 (same MAC).
	_, _ = rn.applyDeviceBridge(ctx,
		reportFor("192.168.1.20", "camera", "hikvision", "de:ad:be:ef:10:10"),
		rn.networkID, "")

	require.Equal(t, 1, countDevices(t, conn),
		"roam onto a MAC-less placeholder consolidates to one row")
	relocated := fetchBaselineDevice(t, conn, "192.168.1.20")
	require.Equal(t, "de:ad:be:ef:10:10", relocated.MAC,
		"the real identity survives the relocation")
	require.Equal(t, "192.168.1.20", relocated.IP)
}

// TestApplyDeviceBridge_NullNetworkID pins the legacy single-instance identity
// path (networkID.Valid == false). Before multi-network support, devices had no
// network_id; the bridge must still resolve + upsert them via the
// network_id IS NULL branches. This is the path an instance runs when no network
// is configured (some standalone deployments).
func TestApplyDeviceBridge_NullNetworkID(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	queries := db.New(conn)
	// Runner with NO network (mirrors standalone pre-network-config startup).
	rn := New(nil, queries, conn, nil, 0, nil)
	rn.networkID = sql.NullInt64{}                                    // explicit: NULL network
	rn.SetRepo(store.NewSQLiteRepository(conn, store.Options{}, nil)) // NULL-network identity repo
	rn.SetChangeRecorder(changedetect.NewDBRecorder(queries, nil, 0, nil))
	ctx := context.Background()

	// First discovery, INSERT with network_id NULL.
	_, _ = rn.applyDeviceBridge(ctx,
		reportFor("172.16.0.5", "embedded", "", "aa:bb:cc:dd:ee:05"),
		rn.networkID, "")
	require.Equal(t, 1, countDevices(t, conn))

	// Rescan, resolve via the NULL-network lookup, UPDATE in place (no split).
	_, _ = rn.applyDeviceBridge(ctx,
		reportFor("172.16.0.5", "embedded", "raspberry", "aa:bb:cc:dd:ee:05"),
		rn.networkID, "")
	require.Equal(t, 1, countDevices(t, conn), "rescan must not split the device")

	var nid sql.NullInt64
	var mac string
	require.NoError(t, conn.QueryRow(
		`SELECT network_id, mac_address FROM devices WHERE ip_address = '172.16.0.5'`).Scan(&nid, &mac))
	require.False(t, nid.Valid, "network_id must remain NULL on the legacy path")
	require.Equal(t, "aa:bb:cc:dd:ee:05", mac)
}

// TestRecordDevice_OverlapsBridge_ForceOverwriteWins pins the column-overlap
// behavior between store.RecordDevice (force-overwrite mac/brand) and the
// bridge (fill-when-empty), which run sequentially on every scan (store first
// in the orchestrator, then the bridge in the runner). The current NET effect
// is that RecordDevice's force-overwrite lands first and the bridge's
// fill-when-empty guards then see a non-empty value and skip. A consolidation
// that moves identity writing onto the Repository must preserve this net effect
// - otherwise mac/brand semantics flip for every overlapping rescan.
func TestRecordDevice_OverlapsBridge_ForceOverwriteWins(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()

	// Scan 1: device discovered with MAC=A, brand=X via the bridge.
	_, _ = rn.applyDeviceBridge(ctx,
		reportFor("10.0.0.9", "embedded", "vendor-x", "aa:bb:cc:dd:ee:09"),
		rn.networkID, "")

	// Scan 2: the orchestrator's RecordDevice runs FIRST (as it does in
	// production) with an UPDATED MAC=B and brand=Y, then the bridge runs.
	var nid int64
	if rn.networkID.Valid {
		nid = rn.networkID.Int64
	}
	repo := store.NewSQLiteRepository(conn, store.Options{NetworkID: nid}, nil)
	require.NoError(t, repo.RecordDevice(ctx, "10.0.0.9", scannerv2.DeviceRef{
		IP:    "10.0.0.9",
		Type:  "embedded",
		Brand: "vendor-y",
		Fields: map[string]string{
			"mac": "bb:bb:bb:bb:bb:09",
		},
	}))
	// Then the bridge runs (rescan with the identity it stored).
	_, _ = rn.applyDeviceBridge(ctx,
		reportFor("10.0.0.9", "embedded", "vendor-x", "aa:bb:cc:dd:ee:09"),
		rn.networkID, "")

	// NET effect: RecordDevice's force-overwrite of brand=Y wins (it landed
	// first; the bridge's fill-when-empty guards skipped because the stored
	// value was now non-empty). The MAC assertion changed with the takeover
	// fix (2026-09-29): a re-reported MAC that no longer matches the row
	// (RecordDevice force-set B mid-cycle) used to make the bridge's INSERT
	// fail on the (ip, network_id) unique index — which is how B survived —
	// and the report's data was dropped (field-found: dropped agent reports).
	// That slot-takeover now resolves to the holder row and force-sets the
	// reported MAC, so the bridge's A wins the MAC. In production both writers
	// derive from the same HostReport and agree on the MAC; the disagreement
	// manufactured here is the documented exception.
	d := fetchBaselineDevice(t, conn, "10.0.0.9")
	require.Equal(t, "vendor-y", d.Brand,
		"RecordDevice force-overwrite of brand must win over the bridge's fill-when-empty (sequence-order net effect)")
	require.Equal(t, "aa:bb:cc:dd:ee:09", d.MAC,
		"slot-takeover force-sets the reported MAC (the dropped-report fix); RecordDevice's mid-cycle MAC flip is the documented exception")
}

// baselineNow is a fixed timestamp string for direct INSERT helpers in these
// baseline tests. Kept local + uniquely named to avoid colliding with helpers
// in other test files of this package.
func baselineNow() string {
	return "2026-08-11T00:00:00Z"
}

// A discovery-synthesized report carries inferred_type "unknown", which is
// NOT in the devices.type CHECK enum. Live-caught on the agent passive path:
// the create failed with "CHECK constraint failed: type IN (...)" and the
// host never landed. The bridge must coerce out-of-enum values to the "" path
// (heuristic ladder, then the "other" default) instead of feeding them to the
// INSERT.
func TestApplyDeviceBridge_UnknownTypeCoercedToOther(t *testing.T) {
	rn, _, conn := setupChangeDetectDB(t)
	ctx := context.Background()

	isNew, _ := rn.applyDeviceBridge(ctx, reportFor("10.0.0.77", "unknown", "", "aa:bb:cc:dd:ee:77"), rn.NetworkID(), "")
	require.True(t, isNew, "out-of-enum type must not fail the create")

	row := fetchBaselineDevice(t, conn, "10.0.0.77")
	require.Equal(t, "other", row.Type, "unknown falls back to the schema default")

	// A heuristic still gets its chance: a hostname carrying a strong signal
	// upgrades the coerced type instead of defaulting to other.
	isNew2, _ := rn.applyDeviceBridge(ctx, func() scannerv2.HostReport {
		r := reportFor("10.0.0.78", "unknown", "", "aa:bb:cc:dd:ee:78")
		r.Device.Fields["node_hostname"] = "nas-synology-78"
		return r
	}(), rn.NetworkID(), "")
	require.True(t, isNew2)
	row2 := fetchBaselineDevice(t, conn, "10.0.0.78")
	require.Equal(t, "nas", row2.Type, "hostname heuristic applies after the coercion")
}
