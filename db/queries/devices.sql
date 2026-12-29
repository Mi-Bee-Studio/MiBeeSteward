-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
--
-- This file is part of MiBee Steward, distributed under the GNU Affero General
-- Public License v3.0 or later. You may use, modify, and redistribute it under
-- those terms; see LICENSE for the full text. A commercial license is available
-- for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

-- name: CreateDevice :one
-- lifecycle_state/owner/asset_no are the asset-ledger columns (#669); the
-- caller always passes them (the service defaults lifecycle to in_use).
INSERT INTO devices (
    device_uuid, name, type, brand, model, location, purpose, description,
    status, ip_address, mac_address, serial_number,
    purchase_date, warranty_expiry, tags, user_attributes,
    lifecycle_state, owner, asset_no
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING id, device_uuid, name, type, brand, model, location, purpose, description, status, ip_address, mac_address, serial_number, purchase_date, warranty_expiry, tags, scan_source, prometheus_labels, last_scanned_at, last_scan_task_id, open_ports, detected_services, prometheus_url, node_exporter_url, last_scan_rtt_ms, scan_attributes, user_attributes, scan_vendor, scan_mac, scan_os, scan_hostname, network_id, ssh_credential_id, first_seen, last_seen, offline_since, archived_at, archive_pin, archive_offline_days_override, identity_merged_into, online_since, periodic, periodic_cycle_days, lifecycle_state, owner, asset_no, created_at, updated_at;

-- name: GetDevice :one
SELECT id, device_uuid, name, type, brand, model, location, purpose, description, status, ip_address, mac_address, serial_number, purchase_date, warranty_expiry, tags, scan_source, prometheus_labels, last_scanned_at, last_scan_task_id, open_ports, detected_services, prometheus_url, node_exporter_url, last_scan_rtt_ms, scan_attributes, user_attributes, scan_vendor, scan_mac, scan_os, scan_hostname, network_id, ssh_credential_id, first_seen, last_seen, offline_since, archived_at, archive_pin, archive_offline_days_override, identity_merged_into, online_since, periodic, periodic_cycle_days, lifecycle_state, owner, asset_no, created_at, updated_at
FROM devices
WHERE id = ?;

-- name: ListDevices :many
SELECT id, device_uuid, name, type, brand, model, location, purpose, description, status, ip_address, mac_address, serial_number, purchase_date, warranty_expiry, tags, scan_source, prometheus_labels, last_scanned_at, last_scan_task_id, open_ports, detected_services, prometheus_url, node_exporter_url, last_scan_rtt_ms, scan_attributes, user_attributes, scan_vendor, scan_mac, scan_os, scan_hostname, network_id, ssh_credential_id, first_seen, last_seen, offline_since, archived_at, archive_pin, archive_offline_days_override, identity_merged_into, online_since, periodic, periodic_cycle_days, lifecycle_state, owner, asset_no, created_at, updated_at
FROM devices
WHERE identity_merged_into IS NULL
  AND (? = '' OR status = ?)
  AND (? = '' OR type = ?)
ORDER BY id
LIMIT ? OFFSET ?;

-- name: ListTopologyDevices :many
-- Lightweight node projection for the topology graph: only the columns the
-- graph needs (id/name/ip/mac/type/status + inferred type/brand from scan_*).
-- stp_root is extracted from scan_attributes JSON (no generated column: the
-- schema stays untouched, #525) -- 1 when the bridge reported itself as the
-- STP root, NULL when it never spoke dot1dStp.
-- network_id <= 0 means "all networks".
SELECT id, name, ip_address, mac_address, type, status, scan_vendor, scan_mac, scan_os, scan_hostname, network_id,
       CAST(COALESCE(json_extract(scan_attributes, '$.stp.is_root'), 0) AS INTEGER) AS stp_root
FROM devices
WHERE (? <= 0 OR network_id = ?) AND identity_merged_into IS NULL
ORDER BY id;

-- name: UpdateDevice :one
-- Note: scan_attributes is engine-owned and NOT updated here.
-- user_attributes is updated via UpdateUserAttributes so the full-row update
-- can't race the user-edit path.
UPDATE devices
SET name = ?, type = ?, brand = ?, model = ?, location = ?, purpose = ?, description = ?,
    status = ?, ip_address = ?, mac_address = ?, serial_number = ?,
    purchase_date = ?, warranty_expiry = ?, tags = ?, network_id = ?,
    lifecycle_state = ?, owner = ?, asset_no = ?, updated_at = CURRENT_TIMESTAMP
WHERE id = ?
RETURNING id, device_uuid, name, type, brand, model, location, purpose, description, status, ip_address, mac_address, serial_number, purchase_date, warranty_expiry, tags, scan_source, prometheus_labels, last_scanned_at, last_scan_task_id, open_ports, detected_services, prometheus_url, node_exporter_url, last_scan_rtt_ms, scan_attributes, user_attributes, scan_vendor, scan_mac, scan_os, scan_hostname, network_id, ssh_credential_id, first_seen, last_seen, offline_since, archived_at, archive_pin, archive_offline_days_override, identity_merged_into, online_since, periodic, periodic_cycle_days, lifecycle_state, owner, asset_no, created_at, updated_at;

-- name: UpdateUserAttributes :exec
UPDATE devices SET user_attributes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: UpdateScanAttributes :exec
-- Engine-only: replaces the full scan_attributes document. Device bridge and
-- store/sqlite call this with the freshly-marshalled JSON after a scan run.
UPDATE devices SET scan_attributes = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?;

-- name: GetGatewayDeviceForNetwork :one
-- The network's primary router device for the gateway-profile ingest
-- (#753): the live router most likely to BE the gateway. Parked placeholders
-- (ip_address "#park:N") are identity slots, never gateways; an online row
-- outranks an offline one; and within that the conventional
-- "network address + 1" address wins over a mesh AP or a secondary router.
-- No row = no ingest target.
SELECT id, name, scan_attributes
FROM devices
WHERE network_id = ? AND type = 'router' AND archived_at IS NULL AND identity_merged_into IS NULL
  AND ip_address <> '' AND ip_address NOT LIKE '#park:%'
ORDER BY
  CASE WHEN status = 'online' THEN 0 ELSE 1 END,
  CASE WHEN ip_address LIKE '%.1' THEN 0 ELSE 1 END,
  id
LIMIT 1;

-- name: GetDeviceByMACAddress :one
-- Authoritative owner lookup by the devices column. The scan's pre-strip
-- enrich can stamp the scanned (proxy) MAC into another row's
-- scan_attributes.mac; the column is the identity the bridge actually uses,
-- so it must win over the JSON copy (field-seen .41/.51: the ip-holder's JSON
-- copy shadowed the real owner and the shadow row was force-retyped).
SELECT id, name, mac_address, ip_address, status,
       CAST(COALESCE(json_extract(scan_attributes, '$.hostname'), '') AS TEXT) AS hostname
FROM devices
WHERE mac_address = ? AND identity_merged_into IS NULL
ORDER BY id
LIMIT 1;

-- name: GetDeviceByMACOrAddress :one
-- Shared-MAC/proxy owner lookup for the scan batch guard: matches the devices
-- column as well as the scan_attributes JSON copy. Rows created before the
-- attribute fold (or healed rows whose attrs.mac was cleared) still carry the
-- identity in mac_address; matching only the JSON left the owner unanchored and
-- the row ping-ponged across the proxied addresses (field-seen .11/.128).
SELECT id, name, mac_address, ip_address, status,
       CAST(COALESCE(json_extract(scan_attributes, '$.hostname'), '') AS TEXT) AS hostname
FROM devices
WHERE (mac_address = ? OR json_extract(scan_attributes, '$.mac') = ?)
  AND identity_merged_into IS NULL
ORDER BY id
LIMIT 1;

-- name: ListGatewayProfileRows :many
-- Every device in a network that still carries scan_attributes.gateway. The
-- profile is network-scoped evidence, so only the gateway row may keep it:
-- AttachGatewayProfile clears the rest (a stale or previously mis-selected
-- target must not hold a second copy).
SELECT id, scan_attributes
FROM devices
WHERE network_id = ? AND identity_merged_into IS NULL
  AND scan_attributes LIKE '%"gateway"%';

-- name: ListNetworkDevicePresenceState :many
-- Lightweight presence projection for the agent-report anti-entropy heal: a
-- stable alive set skips the device bridge by design, but a row that is
-- missing, parked or offline behind an unchanged address list must still be
-- repaired. Only live (non-archived, non-merged) rows are candidates.
SELECT id, ip_address, mac_address, status, network_id, name,
       CAST(COALESCE(json_extract(scan_attributes, '$.hostname'), '') AS TEXT) AS hostname
FROM devices
WHERE network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL;

-- name: DeleteDevice :execrows
DELETE FROM devices AS d
WHERE d.id = ? AND d.identity_merged_into IS NULL
  AND NOT EXISTS (SELECT 1 FROM identity_merges WHERE target_device_id = d.id AND status = 'active');

-- name: CountByStatus :many
SELECT status, COUNT(*) AS count
FROM devices
WHERE identity_merged_into IS NULL
GROUP BY status;

-- name: CountDevicesByType :many
SELECT type, COUNT(*) AS count
FROM devices
WHERE identity_merged_into IS NULL
GROUP BY type;

-- name: CountByStatusForNetwork :many
-- Filters to a single network before grouping (multi-LAN dashboards).
-- Column1=0 disables the filter (matches all networks incl. NULL-network).
SELECT status, COUNT(*) AS count
FROM devices
WHERE (? = 0 OR network_id = ?) AND identity_merged_into IS NULL
GROUP BY status;

-- name: CountDevicesByTypeForNetwork :many
SELECT type, COUNT(*) AS count
FROM devices
WHERE (? = 0 OR network_id = ?) AND identity_merged_into IS NULL
GROUP BY type;


-- name: CountDevices :one
SELECT COUNT(*)
FROM devices
WHERE (? = '' OR status = ?)
  AND identity_merged_into IS NULL
  AND (? = '' OR type = ?);

-- name: UpdateDeviceScanInfo :exec
UPDATE devices
SET scan_source = ?, prometheus_labels = ?, last_scanned_at = ?, last_scan_task_id = ?, open_ports = ?, detected_services = ?, prometheus_url = ?, node_exporter_url = ?, last_scan_rtt_ms = ?, updated_at = CURRENT_TIMESTAMP
WHERE id = ?;

-- name: GetDeviceByIP :one
SELECT id, device_uuid, name, type, brand, model, location, purpose, description, status, ip_address, mac_address, serial_number, purchase_date, warranty_expiry, tags, scan_source, prometheus_labels, last_scanned_at, last_scan_task_id, open_ports, detected_services, prometheus_url, node_exporter_url, last_scan_rtt_ms, scan_attributes, user_attributes, scan_vendor, scan_mac, scan_os, scan_hostname, network_id, ssh_credential_id, first_seen, last_seen, offline_since, archived_at, archive_pin, archive_offline_days_override, identity_merged_into, online_since, periodic, periodic_cycle_days, lifecycle_state, owner, asset_no, created_at, updated_at
FROM devices
WHERE ip_address = ? AND identity_merged_into IS NULL
LIMIT 1;

-- name: GetDeviceByMAC :one
-- Looks up by normalized scan MAC. Uses json_extract so the query works on
-- both fresh installs (which have the scan_mac generated column) and upgraded
-- DBs (which have an expression index on json_extract instead). The expression
-- index idx_devices_scan_mac_expr covers this WHERE clause on either shape.
SELECT id, device_uuid, name, type, brand, model, location, purpose, description, status, ip_address, mac_address, serial_number, purchase_date, warranty_expiry, tags, scan_source, prometheus_labels, last_scanned_at, last_scan_task_id, open_ports, detected_services, prometheus_url, node_exporter_url, last_scan_rtt_ms, scan_attributes, user_attributes, scan_vendor, scan_mac, scan_os, scan_hostname, network_id, ssh_credential_id, first_seen, last_seen, offline_since, archived_at, archive_pin, archive_offline_days_override, identity_merged_into, online_since, periodic, periodic_cycle_days, lifecycle_state, owner, asset_no, created_at, updated_at
FROM devices
WHERE json_extract(scan_attributes, '$.mac') = ? AND identity_merged_into IS NULL
LIMIT 1;

-- name: UpdateDeviceStatus :exec
-- Updates the status column (and updated_at) AND maintains offline_since on
-- the online-offline flip: stamps CURRENT_TIMESTAMP when transitioning TO
-- 'offline', clears to NULL when transitioning TO 'online'. Used by paths that
-- set a single device's status. The CASE evaluates against the row's current
-- status, so a no-op write (status unchanged) leaves offline_since untouched.
-- offline_since is the authoritative "how long has this device had no heartbeat"
-- signal for the silent-device retention sweep (issue #117).
UPDATE devices
SET status = ?,
    offline_since = CASE
      WHEN ? = 'offline' AND status != 'offline' THEN CURRENT_TIMESTAMP
      WHEN ? = 'online' THEN NULL
      ELSE offline_since
    END,
    updated_at = CURRENT_TIMESTAMP
WHERE id = ?;

-- name: ListDevicesForProbeAutogen :many
-- Discover-then-probe autogen source (#606): devices carrying classified
-- service identities. detected_services is the JSON array BOTH write paths
-- populate (the agent-report bridge and the local/passive identify), unlike
-- host_services whose device_uuid backfill only heals on rewrite cycles that
-- agent-fed networks never run - it also carries the owning device_id
-- directly, so no identity join is needed.
SELECT id, type, ip_address, network_id, detected_services
FROM devices
WHERE detected_services != '[]' AND detected_services != '' AND identity_merged_into IS NULL
ORDER BY id;

-- name: ListNetworkDeviceServiceState :many
-- Fast-path service reconcile source (#612): the agent-report hash fast path
-- skips the device bridge entirely, so a device row whose service columns
-- were wiped (historically by a passive empty-field report) can never
-- re-land them. This reads just the columns the reconcile compares, per
-- network, so the steady-state cost of the check is one indexed SELECT.
SELECT ip_address, open_ports, detected_services
FROM devices
WHERE network_id = ? AND identity_merged_into IS NULL
ORDER BY ip_address;

-- name: SetDeviceExporterURL :exec
-- Export center: promote a scan-detected node_exporter endpoint to a
-- confirmed one (writes the same column the scanner cascade and
-- /sd?kind=node_exporter read).
UPDATE devices
SET node_exporter_url = ?, updated_at = CURRENT_TIMESTAMP
WHERE id = ?;
