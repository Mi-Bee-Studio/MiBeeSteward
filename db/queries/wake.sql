-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
--
-- This file is part of MiBee Steward, distributed under the GNU Affero General
-- Public License v3.0 or later. See LICENSE for the full text. A commercial
-- license is available for use cases the AGPL does not accommodate; see
-- LICENSE-COMMERCIAL.md.

-- name: GetWakeConfig :one
SELECT * FROM device_wake_configs WHERE device_id = ?;

-- name: UpsertWakeConfig :one
-- Persist the per-device overrides. The caller always supplies every field;
-- capability/evidence columns are owned by the wake service (TouchWakeCapability)
-- and are deliberately not writable through this query.
INSERT INTO device_wake_configs (device_id, enabled, mac_override, broadcast_override, port)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(device_id) DO UPDATE SET
    enabled = excluded.enabled,
    mac_override = excluded.mac_override,
    broadcast_override = excluded.broadcast_override,
    port = excluded.port,
    updated_at = CURRENT_TIMESTAMP
RETURNING *;

-- name: TouchWakeCapability :exec
-- Record wake evidence without clobbering a previously verified capability:
-- a later timeout/failure must not downgrade `verified` to `failed` (the NIC
-- proved it could wake; the latest attempt may have failed for other reasons).
-- verified_at is only ever stamped by a successful verified transition.
INSERT INTO device_wake_configs (device_id, wake_capability, verified_at, last_wake_result, last_wake_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(device_id) DO UPDATE SET
    wake_capability = CASE
        WHEN device_wake_configs.wake_capability = 'verified' THEN 'verified'
        WHEN excluded.wake_capability != '' THEN excluded.wake_capability
        ELSE device_wake_configs.wake_capability
    END,
    verified_at = COALESCE(excluded.verified_at, device_wake_configs.verified_at),
    last_wake_result = CASE
        WHEN excluded.last_wake_result != '' THEN excluded.last_wake_result
        ELSE device_wake_configs.last_wake_result
    END,
    last_wake_at = COALESCE(excluded.last_wake_at, device_wake_configs.last_wake_at),
    updated_at = CURRENT_TIMESTAMP;

-- name: CreateWakeAttempt :one
INSERT INTO wake_attempts (
    device_id, requested_by, source, schedule_id, sender_kind, sender_id,
    mac, ip, broadcast, port, status, error, agent_command_id
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: SetWakeAttemptAgentCommand :exec
UPDATE wake_attempts SET agent_command_id = ? WHERE id = ?;

-- name: MarkWakeAttemptSent :exec
UPDATE wake_attempts
SET status = 'sent', broadcast = ?, error = '', sent_at = ?, completed_at = NULL
WHERE id = ?;

-- name: MarkWakeAttemptFailed :exec
UPDATE wake_attempts
SET status = 'failed', error = ?, completed_at = ?
WHERE id = ?;

-- name: MarkWakeAttemptOnline :exec
UPDATE wake_attempts
SET status = 'online', online_at = ?, completed_at = ?
WHERE id = ?;

-- name: MarkWakeAttemptTimeout :exec
UPDATE wake_attempts
SET status = 'timeout', error = ?, completed_at = ?
WHERE id = ?;

-- name: MarkWakeAttemptExpired :exec
UPDATE wake_attempts
SET status = 'expired', error = ?, completed_at = ?
WHERE id = ?;

-- name: GetWakeAttempt :one
SELECT * FROM wake_attempts WHERE id = ?;

-- name: GetWakeAttemptByAgentCommand :one
SELECT * FROM wake_attempts WHERE agent_command_id = ? LIMIT 1;

-- name: GetLatestWakeAttemptForDevice :one
SELECT * FROM wake_attempts
WHERE device_id = ?
ORDER BY id DESC
LIMIT 1;

-- name: ListWakeAttemptsByDevice :many
SELECT * FROM wake_attempts
WHERE device_id = ?
ORDER BY id DESC
LIMIT ? OFFSET ?;

-- name: CountWakeAttemptsByDevice :one
SELECT COUNT(*) FROM wake_attempts WHERE device_id = ?;

-- name: ListOpenWakeAttempts :many
-- Verifier work queue: queued (agent TTL) and sent (online-transition wait).
SELECT * FROM wake_attempts
WHERE status IN ('queued', 'sent')
ORDER BY id
LIMIT ?;

-- name: DeleteOldWakeAttempts :execrows
DELETE FROM wake_attempts
WHERE status NOT IN ('queued', 'sent') AND created_at < ?;

-- name: CreateWakeSchedule :one
INSERT INTO wake_schedules (device_id, name, cron_expr, timezone, enabled, next_run_at, created_by)
VALUES (?, ?, ?, ?, ?, ?, ?)
RETURNING *;

-- name: UpdateWakeSchedule :one
UPDATE wake_schedules
SET name = ?, cron_expr = ?, timezone = ?, enabled = ?, next_run_at = ?, updated_at = CURRENT_TIMESTAMP
WHERE id = ?
RETURNING *;

-- name: DeleteWakeSchedule :execrows
DELETE FROM wake_schedules WHERE id = ?;

-- name: GetWakeSchedule :one
SELECT * FROM wake_schedules WHERE id = ?;

-- name: ListWakeSchedules :many
-- Admin/UI list joined to the device for display. Scope filtering is applied
-- in the service (the network_id is part of the row).
SELECT s.id, s.device_id, s.name, s.cron_expr, s.timezone, s.enabled,
       s.next_run_at, s.last_run_at, s.last_attempt_id, s.last_status,
       s.created_by, s.created_at, s.updated_at,
       d.name AS device_name, d.ip_address AS device_ip,
       d.network_id AS network_id, d.status AS device_status
FROM wake_schedules s
JOIN devices d ON d.id = s.device_id
ORDER BY s.id DESC;

-- name: ListDueWakeSchedules :many
SELECT s.id, s.device_id, s.name, s.cron_expr, s.timezone, s.enabled,
       s.next_run_at, s.last_run_at, s.last_attempt_id, s.last_status,
       s.created_by, s.created_at, s.updated_at,
       d.name AS device_name, d.ip_address AS device_ip,
       d.network_id AS network_id, d.status AS device_status
FROM wake_schedules s
JOIN devices d ON d.id = s.device_id
WHERE s.enabled = 1 AND s.next_run_at IS NOT NULL AND s.next_run_at <= ?
ORDER BY s.next_run_at ASC
LIMIT ?;

-- name: MarkWakeScheduleRun :exec
UPDATE wake_schedules
SET last_run_at = ?, next_run_at = ?, last_attempt_id = ?, last_status = ?,
    updated_at = CURRENT_TIMESTAMP
WHERE id = ?;

-- name: SetWakeScheduleLastAttempt :exec
-- A manual "run now" must also show up on the schedule card; keep its
-- last_attempt pointer/status in step without touching next_run_at.
UPDATE wake_schedules
SET last_attempt_id = ?, last_status = ?, updated_at = CURRENT_TIMESTAMP
WHERE id = ?;

-- name: UpdateWakeScheduleStatusByAttempt :exec
-- Keep the schedule card's last_status in step with the attempt's eventual
-- online/failed outcome (the run itself only knows queued/sent). No-op for
-- manual attempts, whose id never appears in last_attempt_id.
UPDATE wake_schedules
SET last_status = ?, updated_at = CURRENT_TIMESTAMP
WHERE last_attempt_id = ?;
