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
	"errors"
	"net"
	"strings"

	"mibee-steward/internal/service/scannerv2"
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
	switch {
	case aliasErr == nil:
		canonical, cerr := r.canonicalDeviceID(ctx, aliasTargetID)
		switch {
		case cerr == nil:
			targetID = canonical
			matchedByAlias = true
		case errors.Is(cerr, sql.ErrNoRows):
			// Dangling alias: its target row was deleted. A dead pointer used
			// to fail EVERY scan for this MAC forever (the report was dropped
			// before the normal lookup). Revoke the alias and fall through to
			// the global MAC lookup.
			_, _ = r.db.ExecContext(ctx,
				`DELETE FROM identity_mac_aliases WHERE mac_address=? AND status='approved'`, normalizedMAC)
			r.logger.Warn("device identity: dangling MAC alias revoked", "mac", normalizedMAC, "alias_target_id", aliasTargetID)
		default:
			return scannerv2.IdentityResolution{}, cerr
		}
	case aliasErr != sql.ErrNoRows:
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
	var macRowArchived bool
	if qerr := r.db.QueryRowContext(ctx,
		`SELECT ip_address, mac_address, network_id, archived_at IS NOT NULL FROM devices WHERE id = ?`, targetID).
		Scan(&macRowIP, &macRowMAC, &macRowNet, &macRowArchived); qerr != nil {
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
		adopt := !scannerv2.CarriesNoLocation(ip) && networkID.Valid &&
			(!macRowNet.Valid || macRowNet.Int64 != networkID.Int64) &&
			!r.networkHasCIDR(ctx, macRowNet) &&
			r.networkContainsIP(ctx, networkID.Int64, ip) &&
			!r.slotHeldByDifferentMAC(ctx, networkID.Int64, ip, targetID, mac)
		if macRowArchived && !scannerv2.CarriesNoLocation(ip) {
			// An archived record returning at its recorded address while a live
			// leftover (MAC-less placeholder / same-MAC duplicate) still holds
			// the slot: park the leftover so the online→restore clock is not
			// blocked by the IP-conflict guard forever (the C1 deadlock). A
			// different real-MAC holder follows the replacement doctrine.
			if rec, ok, rerr := r.archivedSlotRecovery(ctx, targetID, mac, ip, networkID); rerr == nil && ok {
				return rec, nil
			}
		}
		if adopt {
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
		res := scannerv2.IdentityResolution{TargetID: targetID, Roamed: true}
		if macRowArchived {
			// The partial slot index ignores archived rows, so the roam UPDATE
			// succeeds and the apply-time eviction never runs — the leftover
			// placeholder would block the restore guard forever. Park it here.
			res.ParkHolderID = ipHolderID
		}
		return res, nil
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

// liveSlotOccupant returns the live row holding (ip, network) other than
// exceptID; id 0 when the slot is free.
func (r *SQLiteRepository) liveSlotOccupant(ctx context.Context, ip string, networkID sql.NullInt64, exceptID int64) (int64, string, error) {
	var id int64
	var mac string
	var err error
	if networkID.Valid {
		err = r.db.QueryRowContext(ctx,
			`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ? LIMIT 1`,
			ip, networkID.Int64, exceptID).Scan(&id, &mac)
	} else {
		err = r.db.QueryRowContext(ctx,
			`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ? LIMIT 1`,
			ip, exceptID).Scan(&id, &mac)
	}
	if err == sql.ErrNoRows {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	return id, mac, nil
}

// archivedSlotRecovery resolves the "archived record returns to a slot a live
// row still occupies" deadlock: the scan just observed this MAC at this
// address, so the archived row is the authority for the slot.
//
//   - live holder is a MAC-less placeholder or a same-MAC duplicate: the
//     leftover is PARKED (IP claim cleared, identity preserved) so the
//     archived row's online→restore clock can complete instead of being
//     skipped by the IP-conflict guard forever;
//   - otherwise a different real device holds the slot: mirror the
//     replacement doctrine used when a MAC-matched row roams onto an occupied
//     IP — the ip-holder becomes the target (force-updated with the scanned
//     identity) and the superseded row is marked offline.
func (r *SQLiteRepository) archivedSlotRecovery(ctx context.Context, targetID int64, mac, ip string, networkID sql.NullInt64) (scannerv2.IdentityResolution, bool, error) {
	holderID, holderMAC, err := r.liveSlotOccupant(ctx, ip, networkID, targetID)
	if err != nil || holderID == 0 {
		return scannerv2.IdentityResolution{}, false, err
	}
	if holderMAC == "" || strings.EqualFold(holderMAC, mac) {
		return scannerv2.IdentityResolution{TargetID: targetID, ParkHolderID: holderID}, true, nil
	}
	if IsLocallyAdministeredMAC(mac) && !IsLocallyAdministeredMAC(holderMAC) {
		return scannerv2.IdentityResolution{TargetID: targetID, ParkHolderID: holderID}, true, nil
	}
	return scannerv2.IdentityResolution{TargetID: holderID, ReplacedID: targetID}, true, nil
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
