-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
--
-- This file is part of MiBee Steward, distributed under the GNU Affero General
-- Public License v3.0 or later; see LICENSE for the full text. A commercial
-- license is available for use cases the AGPL does not accommodate; see
-- LICENSE-COMMERCIAL.md.

-- Asset-archive lifecycle engine (#663). Time comparisons deliberately happen
-- in GO, not in SQL: offline_since / online_since are written by several
-- engines with mixed TEXT serialization shapes (modernc time.Time vs
-- RFC3339Nano strings), so string ordering in SQL is unreliable. The engine
-- selects candidate rows and applies thresholds in Go, then writes by id.

-- name: InsertArchiveEvent :exec
INSERT INTO asset_archive_events (device_id, event, triggered_by, detail, occurred_at)
VALUES (?, ?, ?, ?, ?);

-- name: ArchiveDevice :execrows
UPDATE devices
SET archived_at = ?, online_since = NULL, updated_at = ?
WHERE id = ? AND archived_at IS NULL;

-- name: StampArchivedOnlineSince :execrows
UPDATE devices
SET online_since = ?, updated_at = ?
WHERE archived_at IS NOT NULL AND status = 'online' AND online_since IS NULL AND identity_merged_into IS NULL;

-- name: ListArchivedOnline :many
SELECT id, archive_pin, online_since, ip_address, network_id
FROM devices
WHERE archived_at IS NOT NULL AND status = 'online' AND online_since IS NOT NULL AND identity_merged_into IS NULL;

-- name: ListArchivedOnlineBroken :many
SELECT id, online_since
FROM devices
WHERE archived_at IS NOT NULL AND status = 'offline' AND online_since IS NOT NULL AND identity_merged_into IS NULL;

-- name: RestoreArchivedDevice :execrows
-- Restoring an OFFLINE row restarts its offline clock (offline_since = the
-- restore instant): the previous offline_since is often already past the
-- auto-archive threshold, and the very next engine tick would re-archive the
-- row right after the restore. A row that is online keeps offline_since NULL
-- (it has just been observed).
UPDATE devices
SET archived_at = NULL,
    online_since = NULL,
    offline_since = CASE WHEN status = 'offline' THEN ? ELSE NULL END,
    updated_at = ?
WHERE id = ? AND archived_at IS NOT NULL AND identity_merged_into IS NULL;

-- name: GetDeviceIdentityMergedInto :one
SELECT identity_merged_into FROM devices WHERE id = ?;

-- name: ClearOnlineSince :execrows
UPDATE devices SET online_since = NULL, updated_at = ? WHERE id = ?;

-- name: NormalizeArchivedOnline :execrows
-- Self-heal for an archived row stuck in status='online' while its recorded
-- slot is held by a live row: the restore guard skips it forever, and the
-- "online" state can only be a stale write (the device is not the one holding
-- the address). Normalize the archive record to offline so it stops claiming
-- presence and drops out of the restore candidate set.
UPDATE devices
SET status = 'offline', online_since = NULL, updated_at = ?
WHERE id = ? AND archived_at IS NOT NULL AND status = 'online';

-- name: SetDeviceArchivePin :execrows
UPDATE devices SET archive_pin = ?, updated_at = ? WHERE id = ?;

-- === Periodic-pattern learner (#664) ===

-- Candidate select gains the periodic flag so the exemption check needs no
-- second round-trip.
-- name: ListAutoArchiveCandidates :many
SELECT id, name, mac_address, ip_address, offline_since, periodic,
       COALESCE(archive_offline_days_override, 0) AS offline_days_override
FROM devices
WHERE archived_at IS NULL AND identity_merged_into IS NULL
  AND archive_pin != 'force_active'
  AND scan_source = 'scanner_v2'
  AND status = 'offline'
  AND offline_since IS NOT NULL;

-- Learning input: the device's lifecycle event series, oldest first. The
-- learner filters event/trigger values in Go (small per-device series).
-- name: ListDeviceArchiveEvents :many
SELECT id, event, triggered_by, occurred_at
FROM asset_archive_events
WHERE device_id = ?
ORDER BY occurred_at ASC, id ASC;

-- Archived devices are re-evaluated every tick: a recognized pattern both
-- flags the device periodic AND auto-restores it out of the archive. The
-- threshold override rides along: the exemption only applies below the
-- max_threshold_days cap, evaluated per device. ip_address/network_id let the
-- restore pass honor the same live-IP-occupant guard as the auto/manual
-- restore paths (a slot that was meanwhile claimed by a live row would
-- otherwise violate the partial unique index on every tick).
-- name: ListArchivedDeviceOverrides :many
SELECT id, COALESCE(archive_offline_days_override, 0) AS offline_days_override,
       ip_address, network_id
FROM devices WHERE archived_at IS NOT NULL AND identity_merged_into IS NULL;

-- Periodic devices are checked for pattern expiry (absent > 2x cycle).
-- name: ListPeriodicDeviceStates :many
SELECT id, status, periodic_cycle_days FROM devices WHERE periodic = 1 AND identity_merged_into IS NULL;

-- name: SetDevicePeriodic :execrows
UPDATE devices SET periodic = ?, periodic_cycle_days = ?, updated_at = ?
WHERE id = ?;

-- === Archive API surface (#666) ===

-- name: UpdateArchiveThresholdOverride :execrows
UPDATE devices SET archive_offline_days_override = ?, updated_at = ? WHERE id = ?;

-- Archive list view (#667): archived rows newest-first with the network
-- label and the fields the list/dossier UI badges on.
-- name: ListArchivedDevices :many
SELECT d.id, d.name, d.type, d.brand, d.model, d.ip_address, d.mac_address,
       d.status, d.archived_at, d.archive_pin, d.online_since, d.offline_since,
       d.periodic, d.periodic_cycle_days, d.scan_source,
       d.network_id, n.name AS network_name,
       d.created_at, d.updated_at
FROM devices d
LEFT JOIN networks n ON n.id = d.network_id
WHERE d.archived_at IS NOT NULL AND d.identity_merged_into IS NULL
ORDER BY d.archived_at DESC
LIMIT ? OFFSET ?;

-- name: CountArchivedDevices :one
SELECT COUNT(*) FROM devices WHERE archived_at IS NOT NULL AND identity_merged_into IS NULL;

-- Dossier material (#666): change_log rows for THIS device (the shared
-- ListChangeLog has no entity_id filter).
-- name: ListDeviceChangeEvents :many
SELECT id, change_type, before_data, after_data, detected_at
FROM change_log
WHERE entity_type = 'device' AND entity_id = ?
ORDER BY detected_at DESC
LIMIT ?;

-- name: FindLiveIPOccupant :one
-- The LIVE row currently holding this device's last recorded (ip, network)
-- slot (#737): restoring an archived record whose address was meanwhile
-- claimed by an active device would push both into the partial slot index.
-- COALESCE keeps the NULL-network case comparable; ids are positive.
SELECT id FROM devices
WHERE ip_address = ? AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ?
  AND COALESCE(network_id, -1) = COALESCE(?, -1)
LIMIT 1;
