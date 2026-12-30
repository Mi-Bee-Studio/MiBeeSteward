-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
--
-- This file is part of MiBee Steward, distributed under the GNU Affero General
-- Public License v3.0 or later. You may use, modify, and redistribute it under
-- those terms; see LICENSE for the full text. A commercial license is available
-- for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

-- name: CreateAgentCommand :one
-- Center enqueues a command for an agent. status=pending until the agent polls.
INSERT INTO agent_commands (agent_id, command, payload)
VALUES (?, ?, ?)
RETURNING *;

-- name: ListPendingAgentCommands :many
-- Agent polls its pending commands (status=pending), oldest first. Wake
-- commands are excluded here: they ride a separate fast-lane poll (below) so
-- a long scan command cannot starve a time-sensitive wake request.
SELECT * FROM agent_commands
WHERE agent_id = ? AND status = 'pending' AND command != 'wake'
ORDER BY id
LIMIT ?;

-- name: ListPendingWakeCommands :many
-- Wake fast lane: only wake commands younger than the TTL. The TTL is
-- enforced here (center DB clock) instead of in the agent, so a reconnect
-- after an outage never fires a stale magic packet. 90 seconds is the
-- documented wake.command_ttl default; keep the literal in sync.
SELECT * FROM agent_commands
WHERE agent_id = ? AND command = 'wake' AND status = 'pending'
  AND created_at > datetime('now', '-90 seconds')
ORDER BY id
LIMIT ?;

-- name: DeleteStalePendingWakeCommands :execrows
-- Housekeeping: drop wake commands whose TTL elapsed before completion. This
-- covers both never-polled pending rows and acknowledged rows whose agent
-- crashed before sending; the verifier marks the attempt expired.
DELETE FROM agent_commands
WHERE command = 'wake' AND status IN ('pending', 'acknowledged')
  AND created_at <= datetime('now', '-90 seconds');

-- name: AckAgentCommand :exec
-- Agent marks a command acknowledged (picking it up for execution). Wake
-- commands additionally honor the TTL so a poll/ack race cannot resurrect an
-- expired packet.
UPDATE agent_commands SET status = 'acknowledged', acknowledged_at = CURRENT_TIMESTAMP
WHERE id = ? AND status = 'pending'
  AND (command != 'wake' OR created_at > datetime('now', '-90 seconds'));

-- name: CompleteAgentCommand :exec
-- Agent reports the result of a completed command. The dispatched plan payload
-- is blanked here: it is only meaningful while the command is queued, and
-- leaving it on terminal rows was the main agent_commands bloat source.
UPDATE agent_commands SET status = ?, result = ?, payload = '{}'
WHERE id = ?;

-- name: GetAgentCommand :one
-- Row fetch for completion-side consumers (the gateway-profile ingest
-- resolves the reporting agent from the command row, #753).
SELECT * FROM agent_commands WHERE id = ?;

-- name: ListAllAgentCommands :many
-- Admin view: all commands across all agents (for the management UI).
SELECT * FROM agent_commands
ORDER BY id DESC
LIMIT ? OFFSET ?;

-- name: CountAgentCommands :one
SELECT COUNT(*) FROM agent_commands;

-- name: ListInFlightAgentUpdateCommands :many
-- Reconciler/batch limiter view: update/rollback commands that have not yet
-- reached a terminal state. Used for the global batch concurrency cap and to
-- avoid stacking a second update onto the same agent.
SELECT id, agent_id, command, status, created_at, acknowledged_at
FROM agent_commands
WHERE command IN ('agent-update', 'agent-rollback')
  AND status IN ('pending', 'acknowledged')
ORDER BY id;

-- name: ListLatestAgentUpdateCommands :many
-- Latest update/rollback command per agent (any status), used by the
-- reconciler for its post-attempt cooldown so a failing/looping update does
-- not re-enqueue every tick.
SELECT id, agent_id, command, status, created_at
FROM agent_commands
WHERE id IN (
    SELECT MAX(id) FROM agent_commands
    WHERE command IN ('agent-update', 'agent-rollback')
    GROUP BY agent_id
);

-- name: DeleteAgentCommand :execrows
DELETE FROM agent_commands WHERE id = ?;

-- name: DeletePendingAgentCommandsByCommand :execrows
-- Coalescing guard: drop an agent's still-pending commands of one type. A
-- probe plan is a full snapshot, so a newer plan supersedes any still-queued
-- one instead of piling up behind it while the agent is offline.
DELETE FROM agent_commands
WHERE agent_id = ? AND command = ? AND status = 'pending';

-- name: GetPendingAgentCommandByPayload :one
-- Coalescing guard: find an identical still-pending command. A scheduler
-- tick re-dispatching the same scan while the agent is offline must not
-- enqueue a duplicate: the serial agent poller would grind through every
-- copy on reconnect (observed 650+ pending rows after a day-long outage).
SELECT * FROM agent_commands
WHERE agent_id = ? AND command = ? AND payload = ? AND status = 'pending'
ORDER BY id DESC
LIMIT 1;
