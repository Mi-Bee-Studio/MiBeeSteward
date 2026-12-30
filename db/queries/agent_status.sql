-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
--
-- This file is part of MiBee Steward, distributed under the GNU Affero General
-- Public License v3.0 or later. See LICENSE for the full text. A commercial
-- license is available for use cases the AGPL does not accommodate. See
-- LICENSE-COMMERCIAL.md.

-- name: UpsertAgentStatus :exec
-- Refresh the fleet snapshot on every authenticated agent report (#278).
-- clock_offset is passed precomputed by the handler (receive_time - scanned_at).
-- supported_modules (#604) is the agent-declared probe capability set;
-- '' = legacy agent that never reported capabilities. last_source_ip (#747)
-- is the report's source address (the mesh matrix's peer address); empty
-- source keeps the previous value (a proxy chain may hide it, don't clobber).
INSERT INTO agent_status (agent_id, version, go_version, hostname, uptime_seconds,
    clock_offset_seconds, scans_total, fingerprint_rev, supported_modules, supported_commands, last_source_ip, sntp_offset_ms,
    os, arch, install_mode, update_capable, update_reason, last_report_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(agent_id) DO UPDATE SET
    version = excluded.version,
    go_version = excluded.go_version,
    hostname = excluded.hostname,
    uptime_seconds = excluded.uptime_seconds,
    clock_offset_seconds = excluded.clock_offset_seconds,
    scans_total = excluded.scans_total,
    fingerprint_rev = excluded.fingerprint_rev,
    supported_modules = excluded.supported_modules,
    supported_commands = excluded.supported_commands,
    last_source_ip = CASE WHEN excluded.last_source_ip = ''
        THEN agent_status.last_source_ip ELSE excluded.last_source_ip END,
    sntp_offset_ms = excluded.sntp_offset_ms,
    os = excluded.os,
    arch = excluded.arch,
    install_mode = excluded.install_mode,
    update_capable = excluded.update_capable,
    update_reason = excluded.update_reason,
    last_report_at = excluded.last_report_at;

-- name: ListAgentStatus :many
-- All fleet snapshots oldest-report-first (the stalest agent draws the eye).
SELECT agent_id, version, go_version, hostname, uptime_seconds,
    clock_offset_seconds, scans_total, fingerprint_rev, supported_modules, supported_commands, last_source_ip, sntp_offset_ms,
    os, arch, install_mode, update_capable, update_reason, last_report_at
FROM agent_status
ORDER BY last_report_at ASC;

-- name: GetAgentStatus :one
-- Single-agent capability/liveness lookup for dispatch decisions (wake uses
-- it to refuse queues to an offline agent or one that never declared `wake`).
SELECT agent_id, version, go_version, hostname, uptime_seconds,
    clock_offset_seconds, scans_total, fingerprint_rev, supported_modules, supported_commands, last_source_ip, sntp_offset_ms,
    os, arch, install_mode, update_capable, update_reason, last_report_at
FROM agent_status
WHERE agent_id = ?;
