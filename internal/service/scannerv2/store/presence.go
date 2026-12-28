// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

// Package store provides the SQLite implementation of scannerv2.Repository.
//
// It uses raw database/sql (not sqlc) so the v2 persistence layer stays
// self-contained and queryable without the code-generation step. The v1
// sqlc-generated code (internal/db) remains untouched for the legacy engine.
//
// Tables (defined in db/schema.sql):
//   - service_evidence: raw probe evidence (sampled)
//   - host_services:    classified service identities per host
//   - devices:          enriched device fields (existing table, upserted)
//   - heartbeat_configs: generated heartbeat specs (existing table)
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"strings"
	"time"

	"mibee-steward/internal/domain"

	"mibee-steward/internal/service/scannerv2"
)

// SQLiteRepository implements scannerv2.Repository against a *sql.DB.
//
// persistRawEvidence gates writing to service_evidence (off by default to
// RecordNeighbors persists L2 adjacency edges (LLDP/CDP/Bridge-MIB/ARP) for the
// device at ip. It resolves ip → device_id (MAC-primary, then (ip, network_id)
// fallback, same identity rule as RecordDevice), then upserts each neighbor on
// (device_id, neighbor_mac, protocol). The neighbor's MAC is the cross-agent
// merge key; neighbor_device_id is left NULL (reconciled later when/if the
// neighbor is scanned). Failures are logged and never abort a scan.
func (r *SQLiteRepository) RecordNeighbors(ctx context.Context, ip, agentID string, neighbors []scannerv2.NeighborSpec) error {
	if len(neighbors) == 0 {
		return nil
	}
	deviceID, err := r.resolveDeviceID(ctx, ip)
	if err != nil || deviceID == 0 {
		// Device not yet persisted (the orchestrator may call RecordNeighbors
		// before RecordDevice lands). Skip, the next scan re-discovers.
		r.logger.Debug("record neighbors: device not found", "ip", ip)
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	now := scannerv2.DBTime(time.Now())
	var networkID sql.NullInt64
	_ = tx.QueryRowContext(ctx, `SELECT network_id FROM devices WHERE id = ?`, deviceID).Scan(&networkID)

	for _, n := range neighbors {
		if n.NeighborMAC == "" || n.Protocol == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_neighbors (device_id, neighbor_mac, protocol, local_port, remote_port, network_id, agent_id, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, neighbor_mac, protocol) DO UPDATE SET
				local_port = CASE WHEN excluded.local_port != '' THEN excluded.local_port ELSE device_neighbors.local_port END,
				remote_port = CASE WHEN excluded.remote_port != '' THEN excluded.remote_port ELSE device_neighbors.remote_port END,
				agent_id = CASE WHEN excluded.agent_id != '' THEN excluded.agent_id ELSE device_neighbors.agent_id END,
				last_seen = excluded.last_seen`,
			deviceID, n.NeighborMAC, n.Protocol, n.LocalPort, n.RemotePort, networkID, agentID, now, now); err != nil {
			r.logger.Debug("upsert neighbor failed", "ip", ip, "neighbor_mac", n.NeighborMAC, "error", err)
		}
	}
	return tx.Commit()
}

// RecordNeighborsByMAC persists L2 adjacency for the device identified by the
// surveyed interface's MAC — the key the LLDP/CDP frame listeners actually
// hold (#501). MAC-keyed mirror of RecordNeighbors: the local end resolves
// globally by canonical MAC (freshest row wins when duplicates exist), then
// the same (device_id, neighbor_mac, protocol) upsert applies, including the
// empty-port-preserving merge. Unknown MAC is a logged skip, not an error —
// the listener host simply isn't in the inventory (yet).
func (r *SQLiteRepository) RecordNeighborsByMAC(ctx context.Context, localMAC string, neighbors []scannerv2.NeighborSpec) error {
	if len(neighbors) == 0 {
		return nil
	}
	mac := NormalizeMAC(localMAC)
	if mac == "" {
		return nil
	}
	var deviceID int64
	var networkID sql.NullInt64
	// Ordering aligned with ResolveDeviceIdentity (#539 item 14): prefer the
	// online row, then freshest — the two resolvers must pick the same device
	// when duplicate MAC rows exist, or neighbors and identity updates land
	// on different devices.
	err := r.db.QueryRowContext(ctx,
		`SELECT id, network_id FROM devices WHERE mac_address = ?
		 ORDER BY (status='online') DESC, last_seen DESC LIMIT 1`, mac).
		Scan(&deviceID, &networkID)
	if err != nil {
		r.logger.Debug("record neighbors by mac: device not found", "mac", mac)
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	now := scannerv2.DBTime(time.Now())
	for _, n := range neighbors {
		if n.NeighborMAC == "" || n.Protocol == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_neighbors (device_id, neighbor_mac, protocol, local_port, remote_port, network_id, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, neighbor_mac, protocol) DO UPDATE SET
				local_port = CASE WHEN excluded.local_port != '' THEN excluded.local_port ELSE device_neighbors.local_port END,
				remote_port = CASE WHEN excluded.remote_port != '' THEN excluded.remote_port ELSE device_neighbors.remote_port END,
				last_seen = excluded.last_seen`,
			deviceID, NormalizeMAC(n.NeighborMAC), n.Protocol, n.LocalPort, n.RemotePort, networkID, now, now); err != nil {
			r.logger.Debug("upsert neighbor failed", "mac", mac, "neighbor_mac", n.NeighborMAC, "error", err)
		}
	}
	return tx.Commit()
}

// AnchorLocalInterfaces fills the MAC into device rows sitting on the scan
// center's own interface IPs (#522). The center's self-scan can never learn
// its own MACs: ARP to a local address takes the kernel's loopback shortcut,
// no wire frame is ever seen — so the center's device row stayed MAC-less and
// every MAC-keyed neighbor source (LLDP/CDP frame listeners, hostapd edges)
// silently dropped its rows for lack of a local anchor.
//
// Fill-empty-only (a learned MAC on the row is trusted as-is), scoped by the
// per-call network (same clause as the identity methods — a same-string IP in
// a foreign network is not ours to touch). Returns the number of rows
// anchored; failures on one pair don't abort the rest.
func (r *SQLiteRepository) AnchorLocalInterfaces(ctx context.Context, networkID sql.NullInt64, pairs []scannerv2.IPMACPair) (int64, error) {
	if len(pairs) == 0 {
		return 0, nil
	}
	netClause, netArg := identityNetworkClause(networkID)

	var anchored int64
	for _, p := range pairs {
		mac := NormalizeMAC(p.MAC)
		if mac == "" || p.IP == "" || scannerv2.CarriesNoLocation(p.IP) {
			continue
		}
		res, err := r.db.ExecContext(ctx, `
			UPDATE devices SET mac_address = ?, updated_at = ?
			WHERE ip_address = ? AND `+netClause+` AND (mac_address IS NULL OR mac_address = '') AND archived_at IS NULL`,
			append([]any{mac, scannerv2.DBTime(time.Now()), p.IP}, netArg...)...)
		if err != nil {
			r.logger.Debug("anchor local interface failed", "ip", p.IP, "error", err)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			anchored += n
		}
	}
	return anchored, nil
}

// RecordSighting upserts one address observation into device_sightings
// (#527/#529): the same (device, ip, mac, vantage, source) tuple refreshes
// last_seen and bumps see_count; a changed tuple appends history. Failures
// return to the caller (writers log-and-continue like every persistence tail).
func (r *SQLiteRepository) RecordSighting(ctx context.Context, deviceID int64, ip, mac string, networkID sql.NullInt64, vantage, source string, at time.Time) error {
	if deviceID == 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO device_sightings (device_id, ip_address, mac_address, network_id, vantage, source, first_seen, last_seen, see_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(device_id, ip_address, mac_address, vantage, source) DO UPDATE SET
			last_seen = CASE WHEN excluded.last_seen > device_sightings.last_seen THEN excluded.last_seen ELSE device_sightings.last_seen END,
			see_count = device_sightings.see_count + 1`,
		deviceID, ip, NormalizeMAC(mac), networkID, vantage, source,
		scannerv2.DBTime(at), scannerv2.DBTime(at))
	return err
}

// UpsertNetworkPresence records that the device is actively present in a
// network at an address (#526): the multi-homed identity layer behind the
// single graph node. Same (device, network) refreshes ip/vantage/last_seen.
func (r *SQLiteRepository) UpsertNetworkPresence(ctx context.Context, deviceID, networkID int64, ip, vantage string, at time.Time) error {
	if deviceID == 0 || networkID <= 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO device_network_presence (device_id, network_id, ip_address, vantage, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id, network_id) DO UPDATE SET
			ip_address = excluded.ip_address,
			vantage = excluded.vantage,
			last_seen = excluded.last_seen`,
		deviceID, networkID, ip, vantage, scannerv2.DBTime(at), scannerv2.DBTime(at))
	return err
}

// HasFreshPresenceOutside answers the multi-homed decision input (#526): does
// the device hold a presence row in ANY network other than the reporting one,
// refreshed within maxAge? True while a foreign network still sees the asset
// (dual-homed router: don't roam the row); false once every other presence
// went stale (the asset moved: relocate).
func (r *SQLiteRepository) HasFreshPresenceOutside(ctx context.Context, deviceID, reportingNetworkID int64, maxAge time.Duration) bool {
	if deviceID == 0 {
		return false
	}
	var n int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM device_network_presence
		 WHERE device_id = ? AND network_id != ? AND last_seen >= ?`,
		deviceID, reportingNetworkID, scannerv2.DBTime(time.Now().UTC().Add(-maxAge))).Scan(&n)
	return err == nil && n > 0
}

// ListNetworkPresences returns the device's per-network presence rows for the
// topology node (which segments the asset bridges, and at which addresses).
func (r *SQLiteRepository) ListNetworkPresences(ctx context.Context, deviceID int64) ([]scannerv2.NetworkPresence, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT network_id, ip_address, vantage, first_seen, last_seen
		 FROM device_network_presence WHERE device_id = ? ORDER BY network_id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scannerv2.NetworkPresence
	for rows.Next() {
		var p scannerv2.NetworkPresence
		var first, last string
		if err := rows.Scan(&p.NetworkID, &p.IPAddress, &p.Vantage, &first, &last); err != nil {
			continue
		}
		p.FirstSeen, _ = time.Parse(time.RFC3339, first)
		p.LastSeen, _ = time.Parse(time.RFC3339, last)
		out = append(out, p)
	}
	return out, rows.Err()
}

// RecordInterfaces upserts the device's interface census (#529). One row per
// (device, ifIndex); a re-walk refreshes the mutable fields (names change,
// IPs move with DHCP) while first_seen survives. Ports that vanished from a
// later walk keep their last row (frozen last_seen) - the census is history,
// not deletion.
func (r *SQLiteRepository) recordInterfaces(ctx context.Context, deviceID int64, specs []scannerv2.InterfaceSpec) error {
	if deviceID == 0 || len(specs) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	now := scannerv2.DBTime(time.Now())
	for _, sp := range specs {
		if sp.IfIndex <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_interfaces (device_id, if_index, if_name, if_descr, mac_address, ip_address, speed, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, if_index) DO UPDATE SET
				if_name = CASE WHEN excluded.if_name != '' THEN excluded.if_name ELSE device_interfaces.if_name END,
				if_descr = CASE WHEN excluded.if_descr != '' THEN excluded.if_descr ELSE device_interfaces.if_descr END,
				mac_address = CASE WHEN excluded.mac_address != '' THEN excluded.mac_address ELSE device_interfaces.mac_address END,
				ip_address = CASE WHEN excluded.ip_address != '' THEN excluded.ip_address ELSE device_interfaces.ip_address END,
				speed = CASE WHEN excluded.speed > 0 THEN excluded.speed ELSE device_interfaces.speed END,
				last_seen = excluded.last_seen`,
			deviceID, sp.IfIndex, sp.IfName, sp.IfDescr, NormalizeMAC(sp.MAC), sp.IP, sp.Speed, now, now); err != nil {
			r.logger.Debug("record interface failed", "device_id", deviceID, "if_index", sp.IfIndex, "error", err)
		}
	}
	return tx.Commit()
}

// RecordRoutes materializes route-table edges (#528). Each route whose next
// hop resolves to a KNOWN device (by ip, any network - preferring the freshest
// row like the identity resolvers) becomes one topology edge
// (router -> next hop, edge_type l3, via route-table). Routes sharing the same
// hop device collapse onto the UNIQUE(from,to,edge_type) edge; the more
// specific destination subnet (shorter CIDR prefix length) wins the metadata.
// Self/zero next hops and unresolvable hops are skipped - the raw rows stay
// in service_evidence for audit.
func (r *SQLiteRepository) recordRoutes(ctx context.Context, deviceID int64, routes []scannerv2.RouteSpec) error {
	if deviceID == 0 || len(routes) == 0 {
		return nil
	}
	now := scannerv2.DBTime(time.Now())
	for _, rt := range routes {
		if rt.NextHop == "" || rt.NextHop == "0.0.0.0" {
			continue
		}
		var toID int64
		err := r.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE ip_address = ? AND id != ?
			 ORDER BY (archived_at IS NULL) DESC, (status='online') DESC, last_seen DESC LIMIT 1`,
			rt.NextHop, deviceID).Scan(&toID)
		if err != nil {
			continue // next hop not in the inventory (yet)
		}
		meta := map[string]string{
			"dest_subnet": rt.DestCIDR,
			"next_hop":    rt.NextHop,
			"route_proto": rt.Proto,
		}
		// Same-hop routes collapse onto one edge; the more specific
		// destination subnet (longer prefix) is the one worth showing.
		var existing string
		_ = r.db.QueryRowContext(ctx,
			`SELECT metadata FROM topology_edges WHERE from_device_id = ? AND to_device_id = ? AND edge_type = 'l3'`,
			deviceID, toID).Scan(&existing)
		if existing != "" {
			var prev map[string]string
			if json.Unmarshal([]byte(existing), &prev) == nil {
				if cidrPrefixBits(prev["dest_subnet"]) >= cidrPrefixBits(rt.DestCIDR) {
					meta["dest_subnet"] = prev["dest_subnet"]
					if v := prev["route_proto"]; v != "" {
						meta["route_proto"] = v
					}
				}
			}
		}
		metaJSON, _ := json.Marshal(meta)
		if _, err := r.db.ExecContext(ctx, `
			INSERT INTO topology_edges (from_device_id, to_device_id, edge_type, via_protocol, confidence, metadata, first_seen, last_seen)
			VALUES (?, ?, 'l3', 'route-table', 0.7, ?, ?, ?)
			ON CONFLICT(from_device_id, to_device_id, edge_type) DO UPDATE SET
				metadata = json_patch(metadata, excluded.metadata),
				confidence = MAX(confidence, excluded.confidence),
				last_seen = excluded.last_seen`,
			deviceID, toID, string(metaJSON), now, now); err != nil {
			r.logger.Debug("record route edge failed", "device_id", deviceID, "next_hop", rt.NextHop, "error", err)
		}
	}
	return nil
}

// RecordInterfaces is the Repository-facing, IP-keyed entry: resolve the
// device by the scan's ip (same identity rule as RecordNeighbors), then
// upsert the census. Unknown ip is a logged skip - the device row may not
// exist yet on a racing apply.
func (r *SQLiteRepository) RecordInterfaces(ctx context.Context, ip string, specs []scannerv2.InterfaceSpec) error {
	if len(specs) == 0 {
		return nil
	}
	deviceID, err := r.resolveDeviceID(ctx, ip)
	if err != nil || deviceID == 0 {
		r.logger.Debug("record interfaces: device not found", "ip", ip)
		return nil
	}
	return r.recordInterfaces(ctx, deviceID, specs)
}

// RecordRoutes is the IP-keyed route-edge materializer (#528).
func (r *SQLiteRepository) RecordRoutes(ctx context.Context, ip string, routes []scannerv2.RouteSpec) error {
	if len(routes) == 0 {
		return nil
	}
	deviceID, err := r.resolveDeviceID(ctx, ip)
	if err != nil || deviceID == 0 {
		r.logger.Debug("record routes: device not found", "ip", ip)
		return nil
	}
	return r.recordRoutes(ctx, deviceID, routes)
}

// cidrPrefixBits returns the prefix length of a CIDR string (-1 when
// unparseable). Longer = more specific.
func cidrPrefixBits(cidr string) int {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return -1
	}
	ones, _ := ipnet.Mask.Size()
	return ones
}

// EnrichDeviceByMAC updates vendor/model/type/hostname fields for a device
// identified by MAC address. Only non-empty fields are applied; existing values
// are preserved for empty-string keys. Unknown keys are merged into
// scan_attributes.extras. Returns nil when no device matches the MAC.
func (r *SQLiteRepository) EnrichDeviceByMAC(ctx context.Context, mac string, fields map[string]string) error {
	mac = NormalizeMAC(mac)
	if mac == "" || len(fields) == 0 {
		return nil
	}

	// Look up device by MAC; return nil if not found (enrich-existing-only).
	var deviceID int64
	var scanAttrsRaw string
	err := r.db.QueryRowContext(ctx,
		`SELECT id, COALESCE(scan_attributes, '{}') FROM devices WHERE mac_address = ? LIMIT 1`, mac).Scan(&deviceID, &scanAttrsRaw)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}

	// Parse known and unknown fields.
	vendor := fields["vendor"]
	model := fields["model"]
	name := fields["hostname"]
	if name == "" {
		name = fields["sys_name"]
	}

	// Remaining unknown keys go into scan_attributes.extras.
	unknown := make(map[string]string)
	// "known" lists Fields keys that map to typed scan_attributes columns (or are
	// otherwise handled) and must NOT leak into the free-form Extras panel. Keep
	// in sync with the ScanAttributes struct + the orchestrator's evidence fold.
	known := map[string]bool{
		"vendor": true, "model": true, "type": true, "hostname": true, "sys_name": true,
		"mac": true, "oui_prefix": true, "oui_vendor": true,
	}
	for k, v := range fields {
		if !known[k] && v != "" {
			unknown[k] = v
		}
	}

	// Merge unknown keys into existing scan_attributes.extras.
	var scanAttrsJSON string
	if len(unknown) > 0 {
		attrs, err := domain.UnmarshalScanAttributes(scanAttrsRaw)
		if err != nil {
			attrs = domain.ScanAttributes{}
		}
		if attrs.Extras == nil {
			attrs.Extras = make(map[string]string)
		}
		for k, v := range unknown {
			attrs.Extras[k] = v
		}
		out, err := domain.MarshalScanAttributes(attrs)
		if err != nil {
			return err
		}
		scanAttrsJSON = out
	} else {
		scanAttrsJSON = scanAttrsRaw // unchanged
	}

	now := scannerv2.DBTime(time.Now())
	_, err = r.db.ExecContext(ctx, `
		UPDATE devices SET
		    brand = CASE WHEN ? != '' THEN ? ELSE brand END,
		    model = CASE WHEN ? != '' THEN ? ELSE model END,
		    name = CASE WHEN ? != '' THEN ? ELSE name END,
		    scan_attributes = json_patch(scan_attributes, ?),
		    updated_at = ?
		WHERE id = ?`,
		vendor, vendor, model, model, name, name,
		scanAttrsJSON, now, deviceID)
	return err
}

// resolveDeviceID finds the devices.id for an IP using the MAC-primary →
// (ip, network_id) identity rule. Returns 0 if the device doesn't exist yet.
func (r *SQLiteRepository) resolveDeviceID(ctx context.Context, ip string) (int64, error) {
	// Try by IP + this repo's network first (the common case, the device was
	// upserted by RecordDevice on this scan or a prior one). Live rows win
	// over archived ones at the same address (#737: with the partial slot
	// index an archived record and a live row can share an IP — attribution
	// goes to the live occupant, the archive entry is history).
	if r.networkID.Valid {
		var id int64
		err := r.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE ip_address = ? AND network_id = ?
			 ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`, ip, r.networkID.Int64).Scan(&id)
		if err == nil {
			return id, nil
		}
	}
	// Fall back to IP alone (legacy NULL-network or cross-network match).
	var id int64
	err := r.db.QueryRowContext(ctx,
		`SELECT id FROM devices WHERE ip_address = ?
		 ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`, ip).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// resolveDeviceUUID returns the stable device_uuid for an IP using the same
// identity rule as resolveDeviceID (network-scoped IP match, then global IP).
// Returns "" when no device matches, the caller writes "" into the satellite
// row and it is healed on the next scan. The empty-string sentinel is safe
// because devices.device_uuid is always populated (non-empty) once a row
// exists (device creation generates one; the schema default is only a
// pre-population placeholder).
//
// Results are memoized in r.uuidCache (IP → UUID). UUIDs are stable device
// identity, so the cache is correct across calls; a /24 scan with 50 alive
// hosts previously triggered ~200 DB round-trips here (one per Record* call per
// host). The cache collapses that to ~50 (one per unique IP). (#162)
func (r *SQLiteRepository) resolveDeviceUUID(ctx context.Context, ip string) (string, error) {
	// Fast path: cache hit (includes cached "" for known-absent IPs).
	r.uuidMu.Lock()
	if u, ok := r.uuidCache[ip]; ok {
		r.uuidMu.Unlock()
		return u, nil
	}
	r.uuidMu.Unlock()

	var q string
	var args []any
	if r.networkID.Valid {
		q = `SELECT device_uuid FROM devices WHERE ip_address = ? AND network_id = ? AND identity_merged_into IS NULL ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`
		args = []any{ip, r.networkID.Int64}
	} else {
		q = `SELECT device_uuid FROM devices WHERE ip_address = ? AND identity_merged_into IS NULL AND (network_id IS NULL OR network_id = (SELECT MIN(network_id) FROM devices WHERE ip_address = ? AND identity_merged_into IS NULL)) ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`
		args = []any{ip, ip}
	}
	var u string
	err := r.db.QueryRowContext(ctx, q, args...).Scan(&u)
	if err == sql.ErrNoRows || err != nil {
		// Fall back to any device with this IP (cross-network / NULL-network).
		if r.networkID.Valid {
			err = r.db.QueryRowContext(ctx,
				`SELECT device_uuid FROM devices WHERE ip_address = ? AND identity_merged_into IS NULL ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`, ip).Scan(&u)
		}
		if err != nil {
			// Do NOT cache the negative result (""), a device may be created
			// between scan passes (the heal scenario the tests verify), so a
			// stale "" would block the UUID from ever resolving. Only non-empty
			// results are cached (UUIDs are stable once assigned). (#162)
			return "", err
		}
	}
	r.uuidMu.Lock()
	r.uuidCache[ip] = u
	r.uuidMu.Unlock()
	return u, nil
}

// macIsHolderAlias reports whether mac is listed in the device's
// scan_attributes.mac_aliases — the recorded other NICs of a multi-homed
// host (written when a take-over/replacement force-changed the slot's MAC).
func (r *SQLiteRepository) macIsHolderAlias(ctx context.Context, deviceID int64, mac string) bool {
	var approved bool
	if err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM identity_mac_aliases WHERE mac_address=? AND device_id=? AND status='approved')`,
		normalizeScannerMAC(mac), deviceID).Scan(&approved); err == nil && approved {
		return true
	}
	var aliases string
	if err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(json_extract(scan_attributes, '$.mac_aliases'), '[]') FROM devices WHERE id = ?`,
		deviceID).Scan(&aliases); err != nil {
		return false
	}
	var list []string
	if err := json.Unmarshal([]byte(aliases), &list); err != nil {
		return false
	}
	for _, a := range list {
		if strings.EqualFold(a, mac) {
			return true
		}
	}
	return false
}

// recordHolderAlias appends mac to the device's scan_attributes.mac_aliases
// (dedup, case-insensitive) — called BEFORE a force MAC overwrite so the
// multi-homed host's other NIC stays resolvable to this row.
func (r *SQLiteRepository) recordHolderAlias(ctx context.Context, deviceID int64, mac string) {
	if mac == "" {
		return
	}
	var attrs string
	if err := r.db.QueryRowContext(ctx,
		`SELECT scan_attributes FROM devices WHERE id = ?`, deviceID).Scan(&attrs); err != nil || attrs == "" {
		attrs = "{}"
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(attrs), &m); err != nil {
		m = map[string]any{}
	}
	var list []string
	if raw, ok := m["mac_aliases"].([]any); ok {
		for _, v := range raw {
			if sv, ok := v.(string); ok {
				list = append(list, sv)
			}
		}
	}
	for _, existing := range list {
		if strings.EqualFold(existing, mac) {
			return // already recorded
		}
	}
	list = append(list, mac)
	m["mac_aliases"] = list
	blob, err := json.Marshal(m)
	if err != nil {
		return
	}
	_, _ = r.db.ExecContext(ctx,
		`UPDATE devices SET scan_attributes = ? WHERE id = ?`, string(blob), deviceID)
}

// placeholders builds a "?,?,…" list of n bind markers for IN clauses.
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	out := make([]byte, 0, 2*n)
	for i := 0; i < n; i++ {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, '?')
	}
	return string(out)
}
