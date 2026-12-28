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

	"mibee-steward/internal/cidrutil"

	"mibee-steward/internal/service/scannerv2"

	"github.com/google/uuid"
)

// SQLiteRepository implements scannerv2.Repository against a *sql.DB.
//
// persistRawEvidence gates writing to service_evidence (off by default to
// identityNetworkClause returns the SQL fragment + arg matching the
// resolveDeviceIdentity / ApplyDeviceIdentity network scoping: "network_id = ?"
// when the per-call network is valid, "network_id IS NULL" when not. Unlike
// RecordDevice (which uses the repository's own r.networkID field), the identity
// methods take a per-call networkID so a center ingesting many agents' networks
// resolves each against the agent's own network.
func identityNetworkClause(networkID sql.NullInt64) (string, []any) {
	if networkID.Valid {
		return "network_id = ?", []any{networkID.Int64}
	}
	return "network_id IS NULL", nil
}

func normalizeScannerMAC(raw string) string {
	if mac, err := net.ParseMAC(strings.TrimSpace(raw)); err == nil && len(mac) == 6 {
		return strings.ToLower(mac.String())
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func (r *SQLiteRepository) canonicalDeviceID(ctx context.Context, id int64) (int64, error) {
	var canonical int64
	if err := r.db.QueryRowContext(ctx, `SELECT COALESCE(identity_merged_into, id) FROM devices WHERE id=?`, id).Scan(&canonical); err != nil {
		return 0, err
	}
	return canonical, nil
}

// ResolveDeviceIdentity is the read-only half of the MAC-primary identity
// upsert. It is the single authoritative resolver for which devices row a scan
// should update (or whether a new row must be created), ported verbatim from the
// former runner.resolveDeviceIdentity. See Repository.ResolveDeviceIdentity for
// the contract; the IsNew field replaces the former sql.ErrNoRows sentinel so
// callers switch on a value, not an error.
//
// networkID is per-call (the agent's network on the center ingestion path, the
// instance's own network locally), it is NOT r.networkID, so one center
// repository can resolve identities across many networks.
func (r *SQLiteRepository) ResolveDeviceIdentity(ctx context.Context, mac, ip string, networkID sql.NullInt64) (scannerv2.IdentityResolution, error) {
	if mac == "" {
		// No MAC → identity is (ip, network_id), among LIVE rows only (#737):
		// an archived row's ip_address is historical — a new MAC-less occupant
		// at that address starts a fresh record instead of morphing the
		// archive entry. (The archived row keeps its identity and returns via
		// MAC-primary when its own device comes back.)
		var targetID int64
		var err error
		if networkID.Valid {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip, networkID.Int64).Scan(&targetID)
		} else {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip).Scan(&targetID)
		}
		if err == sql.ErrNoRows {
			// Network adoption for MAC-less observations: an agent that cannot
			// report a MAC must not mint a duplicate beside an asset the center
			// already knows at this IP. If the only live row at this address sits
			// in an UNATTRIBUTED network (no cidr, the legacy "default" pool),
			// adopt it and migrate it into the reporting network below. The
			// scoped vantage is the segment that actually observed the host.
			if networkID.Valid {
				if id, ok := r.findUnattributedDeviceAtIP(ctx, ip); ok &&
					r.networkContainsIP(ctx, networkID.Int64, ip) {
					return scannerv2.IdentityResolution{TargetID: id, Roamed: true}, nil
				}
			}
			return scannerv2.IdentityResolution{IsNew: true}, nil
		}
		if err != nil {
			return scannerv2.IdentityResolution{}, err
		}
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}

	// An approved identity alias is an explicit human trust decision and wins
	// over raw scanner observations. Canonicalize one hop so an alias that was
	// approved before a merge still resolves to the surviving asset. The resolved
	// target still goes through the normal roam/replacement checks below.
	normalizedMAC := normalizeScannerMAC(mac)
	mac = normalizedMAC
	var aliasTargetID int64
	var targetID int64
	var err error
	matchedByAlias := false
	aliasErr := r.db.QueryRowContext(ctx,
		`SELECT device_id FROM identity_mac_aliases WHERE mac_address=? AND status='approved'`, normalizedMAC).Scan(&aliasTargetID)
	if aliasErr == nil {
		targetID, err = r.canonicalDeviceID(ctx, aliasTargetID)
		if err != nil {
			return scannerv2.IdentityResolution{}, err
		}
		matchedByAlias = true
	} else if aliasErr != sql.ErrNoRows {
		return scannerv2.IdentityResolution{}, aliasErr
	}

	if !matchedByAlias {
		// MAC present → global identity lookup. ORDER BY matters when duplicate
		// rows share the MAC (the legacy churn the randomized-MAC guard now
		// prevents could leave several): prefer the live row, then the freshest,
		// so resolution is deterministic instead of rowid-order luck.
		err = r.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE mac_address = ?
			 ORDER BY (status='online') DESC, last_seen DESC LIMIT 1`, normalizedMAC).Scan(&targetID)
	}
	if err == sql.ErrNoRows {
		// A no-location report (empty IP, or an anchor placeholder from the
		// chassis synthesizer, #522) carries no slot identity: it can neither
		// match the (ip, network_id) fallback nor take over a holder. The MAC
		// is the whole identity — a miss means new.
		if scannerv2.CarriesNoLocation(ip) {
			return scannerv2.IdentityResolution{IsNew: true}, nil
		}
		// MAC not seen before. Fall back to (ip, network_id) with empty mac so a
		// device first seen MAC-less gets its mac filled on this scan. Archived
		// rows are excluded (#737): a specific new MAC must never adopt an
		// archive record — the unknown device stays what it was, the newcomer
		// starts its own row (the partial slot index allows the coexistence).
		if networkID.Valid {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id = ? AND mac_address = '' AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip, networkID.Int64).Scan(&targetID)
		} else {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id IS NULL AND mac_address = '' AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip).Scan(&targetID)
		}
		if err == sql.ErrNoRows {
			// Last gap (field-found 2026-09-29): the (ip, network) slot may be
			// held by a row with a DIFFERENT real mac — a swapped-in board
			// reporting a never-seen MAC at an occupied address. Concluding
			// IsNew here made the INSERT violate the unique index and the
			// report was dropped. The ip-holder is the authority for its slot
			// (replacement doctrine): take it over. Live holders only (#737):
			// an archived row must not be taken over — its record is history;
			// the newcomer's INSERT succeeds because the partial slot index
			// ignores archived rows.
			var holderID int64
			var holderMAC string
			var holdErr error
			if networkID.Valid {
				holdErr = r.db.QueryRowContext(ctx,
					`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
					ip, networkID.Int64).Scan(&holderID, &holderMAC)
			} else {
				holdErr = r.db.QueryRowContext(ctx,
					`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
					ip).Scan(&holderID, &holderMAC)
			}
			if holdErr == nil && holderMAC != "" {
				// #472 anti-flap: a multi-homed host (Ethernet + WiFi
				// alternating on ONE ip) lands here every report with the
				// other NIC's never-seen MAC. If the scanned MAC is already a
				// recorded alias of the holder, treat it as the SAME host:
				// plain update, no take-over force-write churn.
				if r.macIsHolderAlias(ctx, holderID, mac) {
					return scannerv2.IdentityResolution{TargetID: holderID}, nil
				}
				// Locally-administered MAC guard: a U/L-bit MAC (privacy
				// randomization OR locally-assigned) is not tied to an IEEE
				// vendor identity, so it cannot PROVE an asset swap — it must
				// not force-take-over a slot held by a globally-administered
				// (real vendor) device. Park the holder and create a fresh
				// row instead — e.g. a privacy-MAC client that grabbed an
				// idle IoT device's DHCP lease must not overwrite the IoT
				// row. A locally-administered or empty-mac holder may still
				// be taken over (vacuum rule).
				if IsLocallyAdministeredMAC(mac) && !IsLocallyAdministeredMAC(holderMAC) {
					return scannerv2.IdentityResolution{IsNew: true, ParkHolderID: holderID}, nil
				}
				return scannerv2.IdentityResolution{TargetID: holderID, TakeOver: true}, nil
			}
			return scannerv2.IdentityResolution{IsNew: true}, nil
		}
		if err != nil {
			return scannerv2.IdentityResolution{}, err
		}
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}
	if err != nil {
		return scannerv2.IdentityResolution{}, err
	}
	targetID, err = r.canonicalDeviceID(ctx, targetID)
	if err != nil {
		return scannerv2.IdentityResolution{}, err
	}

	// MAC matched a row. Check whether it sits on the scanned ip; if so, this is
	// the normal update path (no replacement). A no-location report (empty IP /
	// anchor placeholder, #522) is also a plain match: "no IP information" must
	// never read as "roamed away from the recorded IP" — that would blank the
	// row's address on every chassis re-sighting.
	var macRowIP string
	var macRowMAC string
	var macRowNet sql.NullInt64
	if qerr := r.db.QueryRowContext(ctx,
		`SELECT ip_address, mac_address, network_id FROM devices WHERE id = ?`, targetID).
		Scan(&macRowIP, &macRowMAC, &macRowNet); qerr != nil {
		// Failing to read the row's ip is unexpected; proceed with the plain match.
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}
	if macRowIP == ip || scannerv2.CarriesNoLocation(ip) {
		// Network adoption: the MAC-matched row still lives in an unattributed
		// network (no cidr, the legacy "default" pool) while a network-scoped
		// vantage sees it at the same address. Migrate the row into the
		// observing network instead of leaving the asset unassigned forever
		// (field-found 2026-12-13: a center-scanned "default" row and its
		// agent-reported lan-62 twin both showed up in the registry).
		if !scannerv2.CarriesNoLocation(ip) && networkID.Valid &&
			(!macRowNet.Valid || macRowNet.Int64 != networkID.Int64) &&
			!r.networkHasCIDR(ctx, macRowNet) &&
			r.networkContainsIP(ctx, networkID.Int64, ip) &&
			!r.slotHeldByDifferentMAC(ctx, networkID.Int64, ip, targetID, mac) {
			return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true}, nil
		}
		return scannerv2.IdentityResolution{TargetID: targetID}, nil // same ip (or no ip info): normal update.
	}

	// Multi-homed asset (#526): the report comes from a DIFFERENT network than
	// the row's home, and the row is still freshly present in some other
	// network (a dual-homed router reported by both agents). This is not a
	// roam: the row keeps its home identity, the caller upserts the foreign
	// presence. Only when every other presence went stale does the report
	// below proceed as a genuine relocation.
	if networkID.Valid && macRowNet.Valid && networkID.Int64 != macRowNet.Int64 &&
		r.HasFreshPresenceOutside(ctx, targetID, networkID.Int64, PresenceFreshWindow) {
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}

	// MAC matched a device on a DIFFERENT ip than the one being scanned. Check
	// whether the scanned ip is held by another device with its own different
	// mac: that signals a device replacement. Live holders only (#737) — an
	// archived record's IP is history, never a replacement conflict.
	var ipHolderID int64
	var ipHolderMAC string
	var ipLookErr error
	if networkID.Valid {
		ipLookErr = r.db.QueryRowContext(ctx,
			`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
			ip, networkID.Int64).Scan(&ipHolderID, &ipHolderMAC)
	} else {
		ipLookErr = r.db.QueryRowContext(ctx,
			`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
			ip).Scan(&ipHolderID, &ipHolderMAC)
	}
	if ipLookErr == sql.ErrNoRows {
		// Scanned ip is free → roaming: the MAC-matched device moved to a new IP.
		return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true}, nil
	}
	if ipLookErr != nil {
		// Lookup error → don't speculate; fall back to the plain MAC match.
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}
	// A MAC-less holder is a placeholder for the same addressed asset; a
	// holder with the SAME MAC is a duplicate identity (both rows describe the
	// scanned device). Neither is a genuine replacement: roam the MAC-matched
	// row onto the scanned IP and let the apply-time eviction remove the
	// placeholder/duplicate. The old plain-match here left the scanned slot
	// offline and made scan-alive hosts vanish from the online count
	// (field-found 2026-12-14: four alive lan-63 hosts never flipped online).
	if ipHolderMAC == "" || ipHolderMAC == mac {
		return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true}, nil
	}
	// #472 anti-flap (same rule as the take-over branch): when the scanned
	// MAC is a recorded alias of the ip-holder, the two rows are one
	// multi-homed host — plain update on the holder, no replacement churn.
	if r.macIsHolderAlias(ctx, ipHolderID, mac) {
		return scannerv2.IdentityResolution{TargetID: ipHolderID}, nil
	}
	// Locally-administered MAC guard (same doctrine as the take-over
	// branch): a U/L-bit MAC claiming a slot held by a globally-administered
	// device is not asset-swap evidence — park the holder and ROAM the
	// scanned device's own row onto the freed IP. The prior mac-matched row
	// is NOT superseded (it IS the scanned device), and the holder is NOT
	// force-overwritten (its identity survives for the real device's return).
	if IsLocallyAdministeredMAC(mac) && !IsLocallyAdministeredMAC(ipHolderMAC) {
		return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true, ParkHolderID: ipHolderID}, nil
	}
	// Device replacement: the ip-holder becomes the target, the MAC-matched row
	// (the prior asset now sitting on a stale ip) is superseded.
	return scannerv2.IdentityResolution{TargetID: ipHolderID, ReplacedID: targetID}, nil
}

// existingIdentityUpdate is the static UPDATE for an existing device (normal
// rescan). Ported verbatim from the former runner.buildExistingUpdate. Positional
// args are assembled in identityUpdateArgs. scan_attributes uses json_patch (not a
// blind overwrite) so a SHALLOW scan can't erase fields a DEEPER earlier scan
// collected: json_patch(old, new) keeps old's keys that new omits.
func existingIdentityUpdate() string {
	return `
		UPDATE devices SET
		    name = CASE WHEN (name = '' OR name = ip_address) THEN ? ELSE name END,
		    type = CASE WHEN (type = '' OR type = 'unknown' OR type = 'other') AND ? != '' THEN ? ELSE type END,
		    brand = CASE WHEN (brand = '' OR brand = 'unknown') AND ? != '' THEN ? ELSE brand END,
		    model = CASE WHEN (model = '' OR model = 'unknown') AND ? != '' THEN ? ELSE model END,
		    description = CASE WHEN (description = '' OR description = 'unknown') AND ? != '' THEN ? ELSE description END,
		    location = CASE WHEN (location = '' OR location = 'unknown') AND ? != '' THEN ? ELSE location END,
		    open_ports = CASE WHEN ? != '' THEN ? ELSE open_ports END,
		    detected_services = CASE WHEN ? != '' THEN ? ELSE detected_services END,
		    prometheus_url = CASE WHEN ? != '' THEN ? ELSE prometheus_url END,
		    node_exporter_url = CASE WHEN ? != '' THEN ? ELSE node_exporter_url END,
		    scan_attributes = json_patch(scan_attributes, ?),
		    last_scan_rtt_ms = ?,
		    last_scanned_at = ?,
		    updated_at = ?
		WHERE id = ?`
}

// replacementIdentityUpdate is the UPDATE for the device-REPLACEMENT case (a
// different physical device now occupies this ip). FORCE-OVERWRITES
// name/type/brand/description/location, the CASE "only fill empty/unknown"
// guards that protect a re-scan would be WRONG here. Ported verbatim from the
// former runner.buildReplacementUpdate. Shares the SAME positional arg order as
// existingIdentityUpdate, so it reuses identityUpdateArgs.
func replacementIdentityUpdate() string {
	return `
		UPDATE devices SET
		    name = ?,
		    type = CASE WHEN ? != '' THEN ? ELSE type END,
		    brand = CASE WHEN ? != '' THEN ? ELSE brand END,
		    model = CASE WHEN ? != '' THEN ? ELSE model END,
		    description = CASE WHEN ? != '' THEN ? ELSE description END,
		    location = CASE WHEN ? != '' THEN ? ELSE location END,
		    open_ports = CASE WHEN ? != '' THEN ? ELSE open_ports END,
		    detected_services = CASE WHEN ? != '' THEN ? ELSE detected_services END,
		    prometheus_url = CASE WHEN ? != '' THEN ? ELSE prometheus_url END,
		    node_exporter_url = CASE WHEN ? != '' THEN ? ELSE node_exporter_url END,
		    scan_attributes = json_patch(scan_attributes, ?),
		    last_scan_rtt_ms = ?,
		    last_scanned_at = ?,
		    updated_at = ?
		WHERE id = ?`
}

// forcedIdentityUpdate is the UPDATE for a proxied/shadow row: the stored
// identity may describe the proxy host (its rDNS name, OUI brand, attributes),
// so name/type/brand and the WHOLE scan_attributes snapshot are replaced from
// this report. Unlike the normal path it does not json_patch, because a merge
// would keep exactly the proxy-derived keys we are trying to erase. Shares the
// positional arg order of existing/replacementIdentityUpdate.
func forcedIdentityUpdate() string {
	return `
		UPDATE devices SET
		    name = CASE WHEN ? != '' THEN ? ELSE name END,
		    type = CASE WHEN ? != '' THEN ? ELSE type END,
		    brand = ?,
		    model = CASE WHEN ? != '' THEN ? ELSE model END,
		    description = CASE WHEN ? != '' THEN ? ELSE description END,
		    location = CASE WHEN ? != '' THEN ? ELSE location END,
		    open_ports = CASE WHEN ? != '' THEN ? ELSE open_ports END,
		    detected_services = CASE WHEN ? != '' THEN ? ELSE detected_services END,
		    prometheus_url = CASE WHEN ? != '' THEN ? ELSE prometheus_url END,
		    node_exporter_url = CASE WHEN ? != '' THEN ? ELSE node_exporter_url END,
		    scan_attributes = ?,
		    last_scan_rtt_ms = ?,
		    last_scanned_at = ?,
		    updated_at = ?
		WHERE id = ?`
}

// forcedIdentityUpdateArgs matches forcedIdentityUpdate: one brand placeholder
// (the value is written even when empty, to clear a proxy OUI brand) instead of
// the fill-when-empty pair the other variants use.
func forcedIdentityUpdateArgs(in scannerv2.IdentityWrite, now string) []any {
	return []any{
		in.Name, in.Name,
		in.Type, in.Type,
		in.Brand,
		in.Model, in.Model,
		in.Description, in.Description,
		in.Location, in.Location,
		in.OpenPortsJSON, in.OpenPortsJSON,
		in.DetectedServicesJSON, in.DetectedServicesJSON,
		in.PrometheusURL, in.PrometheusURL,
		in.NodeExporterURL, in.NodeExporterURL,
		in.ScanAttributesJSON,
		in.RTTMs, now, now, in.TargetID,
	}
}

// identityUpdateArgs builds the positional args matching both
// existingIdentityUpdate and replacementIdentityUpdate (they share the same
// placeholder layout for the columns they have in common). Values come from the
// IdentityWrite (the runner pre-computes name/JSON blobs/type before calling).
func identityUpdateArgs(in scannerv2.IdentityWrite, now string) []any {
	return []any{
		in.Name, in.Type, in.Type,
		in.Brand, in.Brand,
		in.Model, in.Model,
		in.Description, in.Description,
		in.Location, in.Location,
		// open_ports/detected_services take TWO placeholders each: the CASE
		// reads "" as "not observed" (passive report) and keeps the stored
		// value, anything else (including the explicit "[]") overwrites.
		in.OpenPortsJSON, in.OpenPortsJSON,
		in.DetectedServicesJSON, in.DetectedServicesJSON,
		in.PrometheusURL, in.PrometheusURL,
		in.NodeExporterURL, in.NodeExporterURL,
		in.ScanAttributesJSON,
		in.RTTMs, now, now, in.TargetID,
	}
}

// ApplyDeviceIdentity commits the identity upsert. Ported verbatim from the
// former runner.createDevice + the status/mac/roam/replacement UPDATE blocks of
// runner.applyDeviceBridge: creates a new row (in.IsNew) or updates the resolved
// row (normal rescan / replacement when ReplacedID != 0 / roam when Roamed),
// then stamps status/mac/last_seen and runs the roam eviction-retry. No
// transaction (mirrors the former log-and-continue semantics). See
// Repository.ApplyDeviceIdentity for the contract.
func (r *SQLiteRepository) ApplyDeviceIdentity(ctx context.Context, in scannerv2.IdentityWrite) (int64, error) {
	if !in.IsNew {
		canonical, err := r.canonicalDeviceID(ctx, in.TargetID)
		if err != nil {
			return 0, err
		}
		in.TargetID = canonical
	}
	// Randomized-MAC guard: park the slot holder (off its IP) before creating
	// or roaming onto its IP, or the unique (ip, network_id) index would
	// reject the write. Parking is destructive only to the holder's IP CLAIM
	// (the real device re-resolves via MAC-primary when it returns), never to
	// its identity/history. The parked value is a per-row sentinel
	// '#park:<id>' — NOT '' (field-found 2026-10-10: the index allows only one
	// empty-IP row per network, so a second park failed the constraint, its
	// create then failed too, and the pair retried every scan cycle, four
	// holders ≈340 WARNs/day). Sentinels are unique by construction and match
	// no IP-based lookup, same as '' did.
	if in.ParkHolderID != 0 {
		// A parked row has no address, so it cannot be online: flip the status
		// with the park, or the dashboard counts a device that is nowhere and
		// the heartbeat prober dials the '#park:<id>' sentinel forever
		// (field-seen "probe failed ... lookup #park:83" every 30s).
		if _, err := r.db.ExecContext(ctx,
			`UPDATE devices SET ip_address = '#park:' || id,
			   status = CASE WHEN status = 'online' THEN 'offline' ELSE status END,
			   offline_since = CASE WHEN status = 'online' THEN ? ELSE offline_since END,
			   updated_at = ?
			 WHERE id = ?`,
			scannerv2.DBTime(time.Now()), scannerv2.DBTime(time.Now()), in.ParkHolderID); err != nil {
			r.logger.Warn("device identity: park holder failed", "holder_id", in.ParkHolderID, "error", err)
		} else {
			r.logger.Warn("device identity: randomized MAC claimed a slot held by a real device — holder parked",
				"ip", in.IP, "scanned_mac", in.MAC, "holder_device_id", in.ParkHolderID,
				"action", "holder ip cleared, identity preserved; separate row for the randomized client")
		}
	}
	if in.IsNew {
		return r.createDeviceIdentity(ctx, in)
	}
	return r.updateDeviceIdentity(ctx, in)
}

// BackfillHostServiceUUIDs fills device_uuid on host_services rows whose
// owning device row did not exist when the service row was written (#612).
// RecordServices resolves the uuid at write time and relies on a later
// rewrite cycle to heal rows written before the device existed — a cycle
// agent-fed networks never run (their reports bypass RecordServices) and
// one-shot identify triggers never re-run either (observed on a fresh
// center DB: 67/67 rows with an empty device_uuid). The subquery prefers
// the most recently seen device per ip (duplicate ips across networks
// resolve to the live one); the EXISTS guard keeps rows without any device
// row empty. A slow background sweep calls this; idempotent.
func (r *SQLiteRepository) BackfillHostServiceUUIDs(ctx context.Context) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE host_services
		SET device_uuid = (
			SELECT d.device_uuid FROM devices d
			WHERE d.ip_address = host_services.ip
			ORDER BY d.last_seen DESC
			LIMIT 1
		)
		WHERE device_uuid = ''
		  AND EXISTS (SELECT 1 FROM devices d WHERE d.ip_address = host_services.ip)`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// networkHasCIDR reports whether a network row can own an IP: a non-empty
// cidr. A NULL/empty cidr is the un-attributed pool (the legacy "default"
// network, and freshly-created rows before an agent backfills geometry).
func (r *SQLiteRepository) networkHasCIDR(ctx context.Context, id sql.NullInt64) bool {
	if !id.Valid {
		return false
	}
	var cidr string
	if err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(cidr, '') FROM networks WHERE id = ?`, id.Int64).Scan(&cidr); err != nil {
		// Unknown geometry must never trigger a migration.
		return true
	}
	return strings.TrimSpace(cidr) != ""
}

// networkContainsIP reports whether the network's cidr contains ip. An empty
// or invalid cidr can never contain an address.
func (r *SQLiteRepository) networkContainsIP(ctx context.Context, id int64, ip string) bool {
	var cidr string
	if err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(cidr, '') FROM networks WHERE id = ?`, id).Scan(&cidr); err != nil {
		return false
	}
	parsed, err := cidrutil.ParseNetwork(cidr)
	if err != nil || parsed == nil {
		return false
	}
	return cidrutil.ContainsIP(parsed, ip)
}

// findUnattributedDeviceAtIP returns the freshest live device at ip whose
// network has no cidr. Used to adopt legacy unassigned rows instead of
// duplicating them when a MAC-less agent report arrives.
func (r *SQLiteRepository) findUnattributedDeviceAtIP(ctx context.Context, ip string) (int64, bool) {
	var id int64
	err := r.db.QueryRowContext(ctx, `
		SELECT d.id FROM devices d
		LEFT JOIN networks n ON n.id = d.network_id
		WHERE d.ip_address = ? AND d.archived_at IS NULL AND d.identity_merged_into IS NULL
		  AND (d.network_id IS NULL OR COALESCE(n.cidr, '') = '')
		ORDER BY d.last_seen DESC LIMIT 1`, ip).Scan(&id)
	return id, err == nil
}

// slotHeldByDifferentMAC reports whether (ip, network) is already held by a
// live row with a DIFFERENT non-empty MAC. Migrating into that slot would
// either violate the (ip, network) unique index or overwrite a real device, so
// callers keep the row in place instead. A MAC-less holder is a placeholder
// and does not block the migration (the roam retry evicts it).
func (r *SQLiteRepository) slotHeldByDifferentMAC(ctx context.Context, networkID int64, ip string, exceptID int64, mac string) bool {
	var holderMAC string
	err := r.db.QueryRowContext(ctx, `
		SELECT mac_address FROM devices
		WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ?
		LIMIT 1`, ip, networkID, exceptID).Scan(&holderMAC)
	if err != nil {
		return false
	}
	return holderMAC != "" && !strings.EqualFold(holderMAC, mac)
}

// createDeviceIdentity inserts a new device row. Ported verbatim from the former
// runner.createDevice; the values arrive pre-computed in the IdentityWrite.
func (r *SQLiteRepository) createDeviceIdentity(ctx context.Context, in scannerv2.IdentityWrite) (int64, error) {
	devType := in.Type
	if devType == "" {
		devType = "other"
	}
	now := scannerv2.DBTime(time.Now())
	// A passive first sighting carries no service observation (""): store the
	// canonical empty array so the UI's JSON parsers never see '' (#612). The
	// CASE-keep marker only exists on the UPDATE path; an INSERT has no
	// previous value to keep.
	openPorts := in.OpenPortsJSON
	if openPorts == "" {
		openPorts = "[]"
	}
	detectedServices := in.DetectedServicesJSON
	if detectedServices == "" {
		detectedServices = "[]"
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO devices (device_uuid, name, type, brand, model, ip_address, mac_address,
		                     status, scan_source, description, location,
		                     open_ports, detected_services, prometheus_url, node_exporter_url,
		                     scan_attributes, network_id, first_seen, last_seen,
		                     tags, last_scan_rtt_ms, last_scanned_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?,
		        'online', 'scanner_v2', ?, ?,
		        ?, ?, ?, ?,
		        ?, ?, ?, ?,
		        ?, ?, ?, ?, ?)`,
		uuid.NewString(), in.Name, devType, in.Brand, in.Model, in.IP, in.MAC,
		in.Description, in.Location,
		openPorts, detectedServices, in.PrometheusURL, in.NodeExporterURL,
		in.ScanAttributesJSON, in.NetworkID, now, now,
		in.TagsJSON, in.RTTMs, now, now, now)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// updateDeviceIdentity updates an existing resolved row: the identity-field
// UPDATE (existing vs replacement variant) followed by the status/mac/last_seen
// stamping and roam eviction-retry. Ported verbatim from the former
// runner.applyDeviceBridge existing-device branch.
func (r *SQLiteRepository) updateDeviceIdentity(ctx context.Context, in scannerv2.IdentityWrite) (int64, error) {
	// 1. Identity-field UPDATE. Both the normal rescan and a TakeOver use the
	// fill-when-empty variant: a takeover force-overwrites the MAC (below) but
	// keeps the slot's identity columns — RecordDevice may have landed fresher
	// values for this same slot moments earlier (the pinned
	// RecordDevice_OverlapsBridge net effect), and the structured identity
	// still refreshes via the scan_attributes json_patch in every variant.
	// Only a full device REPLACEMENT (a second, stale row exists) force-
	// overwrites the identity columns.
	updateSQL := existingIdentityUpdate()
	switch {
	case in.ReplacedID != 0:
		updateSQL = replacementIdentityUpdate()
	case in.ForceIdentity:
		updateSQL = forcedIdentityUpdate()
	}
	now := scannerv2.DBTime(time.Now())
	args := identityUpdateArgs(in, now)
	if in.ForceIdentity && in.ReplacedID == 0 {
		args = forcedIdentityUpdateArgs(in, now)
	}
	if _, uerr := r.db.ExecContext(ctx, updateSQL, args...); uerr != nil {
		r.logger.Warn("device identity: update device failed", "ip", in.IP, "mac", in.MAC, "error", uerr)
	}

	// 1b. Junk-brand heal. The fill-when-empty CASE above would keep a
	// web-server banner name (nginx/apache/…, field data written before the
	// fold-time junk guards existed, or by pre-2026-10-17 builds whose HTTP
	// fold still branded from the Server header) or a letter-less junk value
	// ("0,1,2") as the brand forever. A junk-class stored brand is replaced
	// by this scan's real brand — or by '' when the scan carries none (the
	// 宁空勿错 doctrine: an asset registry shows no vendor rather than a
	// wrong one). A curated non-junk brand still wins over any scan-derived
	// one (user edits are never clobbered), and fill-when-empty never
	// re-writes the cleared slot because the fold no longer produces
	// web-server brands at all.
	{
		deny := scannerv2.WebServerBrandNames()
		healSQL := `UPDATE devices SET brand = ?, updated_at = ?
			WHERE id = ?
			  AND lower(brand) != lower(?)
			  AND (lower(brand) IN (` + placeholders(len(deny)) + `)
			       OR brand NOT GLOB '*[a-zA-Z]*')`
		healArgs := make([]any, 0, len(deny)+5)
		healArgs = append(healArgs, in.Brand, now, in.TargetID, in.Brand)
		for _, name := range deny {
			healArgs = append(healArgs, name)
		}
		if _, err := r.db.ExecContext(ctx, healSQL, healArgs...); err != nil {
			r.logger.Warn("device identity: junk brand heal failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
		}
	}

	// 1c. Garbage-name heal. The fill-when-empty name CASE keeps a pre-gate
	// mojibake name (control runes / undecodable bytes from broken
	// NBNS/mDNS decoders or passive DNS-sighting names) as devices.name
	// forever. Overwrite exactly the implausible stored names — with this
	// scan's (already-gated) name, or with the IP when the scan carries
	// none — so the row self-heals without touching plausible names
	// (user edits included).
	//
	// The same mojibake usually also sits in scan_attributes.hostname, and
	// the merge-keep-old json_patch semantics ("a shallow scan can't erase
	// a deeper scan's fields") preserve it forever. The attr strip is
	// deliberately INDEPENDENT of the name check: a row whose name was
	// already healed (e.g. by an earlier build that lacked the strip) still
	// carries the garbage attr, so implausibility of the attr hostname alone
	// must trigger the strip; a plausible stored attribute (or none) is left
	// for the merge doctrine to keep.
	var storedName string
	var storedAttrs []byte
	if err := r.db.QueryRowContext(ctx,
		`SELECT name, scan_attributes FROM devices WHERE id = ?`, in.TargetID).
		Scan(&storedName, &storedAttrs); err == nil {
		if storedName != "" && storedName != in.IP && !scannerv2.PlausibleHostname(storedName) {
			healName := in.IP
			if scannerv2.PlausibleHostname(in.Name) && in.Name != "" {
				healName = in.Name
			}
			if _, err := r.db.ExecContext(ctx,
				`UPDATE devices SET name = ?, updated_at = ? WHERE id = ?`,
				healName, now, in.TargetID); err != nil {
				r.logger.Warn("device identity: garbage name heal failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
			}
		}
		var attrs map[string]any
		if json.Unmarshal(storedAttrs, &attrs) == nil {
			if h, ok := attrs["hostname"].(string); ok && !scannerv2.PlausibleHostname(h) {
				delete(attrs, "hostname")
				if cleaned, merr := json.Marshal(attrs); merr == nil {
					if _, err := r.db.ExecContext(ctx,
						`UPDATE devices SET scan_attributes = ?, updated_at = ? WHERE id = ?`,
						string(cleaned), now, in.TargetID); err != nil {
						r.logger.Warn("device identity: garbage attr hostname strip failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
					}
				}
			}
		}
	}

	// 2. Status/mac/last_seen stamping + roam relocation / replacement offline.
	if in.ReplacedID != 0 || in.TakeOver {
		// Replacement/takeover: force-overwrite mac on the ip-holder (it now
		// belongs to the scanned device). A replacement additionally marks the
		// prior mac-matched row offline; a takeover has no such row (the MAC
		// was never seen).
		// #472: before force-overwriting the slot's MAC, remember its CURRENT
		// mac as an alias — a multi-homed host's other NIC must resolve back
		// to this row on its next report instead of churning take-over/
		// replacement cycles.
		var prevMAC string
		_ = r.db.QueryRowContext(ctx,
			`SELECT mac_address FROM devices WHERE id = ?`, in.TargetID).Scan(&prevMAC)
		if prevMAC != "" && !strings.EqualFold(prevMAC, in.MAC) {
			r.recordHolderAlias(ctx, in.TargetID, prevMAC)
		}
		_, _ = r.db.ExecContext(ctx, `
			UPDATE devices SET status='online',
			    mac_address = ?,
			    last_seen = ?,
			    offline_since=NULL,
			    last_scanned_at = ?, updated_at = ? WHERE id=?`,
			in.MAC, now, now, now, in.TargetID)
		if in.ReplacedID != 0 {
			_, _ = r.db.ExecContext(ctx,
				`UPDATE devices SET status='offline',
				    offline_since = CASE WHEN status != 'offline' THEN ? ELSE offline_since END,
				    updated_at=? WHERE id=?`,
				now, now, in.ReplacedID)
			r.logger.Warn("device identity: device replaced (router/asset swap detected)",
				"ip", in.IP, "scanned_mac", in.MAC, "replaced_device_id", in.ReplacedID,
				"target_device_id", in.TargetID,
				"action", "ip-holder updated with new mac; prior mac-matched row marked offline")
		} else {
			r.logger.Warn("device identity: slot taken over by new mac (swapped-in board)",
				"ip", in.IP, "scanned_mac", in.MAC, "target_device_id", in.TargetID,
				"action", "ip-holder row force-updated with the new mac; identity columns kept (fill-when-empty)")
		}
	} else {
		// Normal re-scan. When the device ROAMED (same MAC, new free IP, DHCP
		// renewal), relocate ip_address to the scanned IP. A roam reported
		// under a VALID network also carries the network with the row (#526):
		// the asset moved segments, leaving network_id behind fed the
		// reconcile drift counter forever.
		ipClause := "ip_address = ip_address"
		netClause := ""
		if in.Roamed {
			ipClause = "ip_address = ?"
			if in.NetworkID.Valid {
				netClause = ", network_id = ?"
			}
		}
		_, err := r.db.ExecContext(ctx, `
			UPDATE devices SET status='online',
			    `+ipClause+netClause+`,
			    mac_address = CASE WHEN ? != '' AND mac_address = '' THEN ? ELSE mac_address END,
			    last_seen = ?,
			    offline_since=NULL,
			    last_scanned_at = ?, updated_at = ? WHERE id=?`,
			roamUpdateArgs(in.Roamed, netClause != "", in.NetworkID, in.IP, in.MAC, now, in.TargetID)...)

		if err != nil && in.Roamed {
			// The roam UPDATE can fail the (ip_address, network_id) unique constraint
			// when a mac='' placeholder occupies the target IP. Evict the placeholder
			// then retry (the real device with this MAC is taking over). The retry
			// also stamps the target network: a roam that crosses segments (or an
			// unattributed row adopted by a scoped vantage) must land in the
			// observing network, not stay behind in the legacy pool.
			r.logger.Warn("device identity: roam update failed, evicting ip-holder placeholder and retrying",
				"ip", in.IP, "device_id", in.TargetID, "error", err)
			retryNet := ""
			var retryNetArgs []any
			if netClause, netArg := identityNetworkClause(in.NetworkID); netClause != "" {
				// Evict a MAC-less placeholder OR a duplicate row carrying the SAME
				// MAC (the scanned identity); both are the scanned device's stale
				// twin, never a different real asset (a different real MAC takes the
				// replacement path before the roam).
				delArgs := append([]any{in.IP}, netArg...)
				delArgs = append(delArgs, in.MAC, in.TargetID)
				_, _ = r.db.ExecContext(ctx,
					`DELETE FROM devices WHERE ip_address = ? AND `+netClause+` AND (mac_address = '' OR mac_address = ?) AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ?`,
					delArgs...)
				retryNet = ", network_id = ?"
				retryNetArgs = netArg
			}
			args := append([]any{in.IP}, retryNetArgs...)
			args = append(args, in.MAC, in.MAC, now, now, now, in.TargetID)
			_, err = r.db.ExecContext(ctx, `
				UPDATE devices SET status='online', ip_address = ?`+retryNet+`,
				    mac_address = CASE WHEN ? != '' AND mac_address = '' THEN ? ELSE mac_address END,
				    last_seen = ?,
				    offline_since=NULL,
				    last_scanned_at = ?, updated_at = ? WHERE id=?`,
				args...)
			if err != nil {
				r.logger.Warn("device identity: roam retry failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
			}
		}
	}
	return in.TargetID, nil
}

// roamUpdateArgs builds the positional args for the normal-rescan status UPDATE
// (mirrors the former runner.argsForRoamUpdate). When roamed is true the SQL has
// an extra `ip_address = ?` clause (the scanned IP comes first); otherwise
// ip_address is left unchanged.
func roamUpdateArgs(roamed, migratesNet bool, networkID sql.NullInt64, ip, mac string, now string, existingID int64) []any {
	if roamed {
		args := []any{ip}
		if migratesNet {
			// order: ip_address=?, network_id=?, mac CASE ?/?, ...
			args = append(args, networkID.Int64)
		}
		// tail: mac CASE ?/?, last_seen=?, last_scanned_at=?, updated_at=?, id=?
		return append(args, mac, mac, now, now, now, existingID)
	}
	// order: mac CASE ?/?, last_seen=?, last_scanned_at=?, updated_at=?, id=?
	return []any{mac, mac, now, now, now, existingID}
}
