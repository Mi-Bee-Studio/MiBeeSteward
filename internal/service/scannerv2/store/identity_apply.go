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
