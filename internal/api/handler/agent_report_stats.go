// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler

import (
	"context"
	"log/slog"
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2/runner"
)

// AgentReportHandler receives discovery reports from remote agents
// (POST /api/v1/agents/report). It is the center-side counterpart to the
// agent's reporter: each report is authenticated by RequireAgentToken (which
// binds the request to an agent_id + network_id), and every reported host is
// fed through the runner's device bridge so identity rules (MAC-primary →
// (ip, network_id) fallback) and heartbeat seeding are identical to a local
// scan. This is what makes one center merge portraits from many networks.
//
// Anti-entropy: agents send an X-Network-State-Hash header (a digest of the
// alive set). When the hash matches the last one seen for this agent's
// network, the network is unchanged and the handler skips the expensive

// recordAgentScanResults writes per-host scan_results rows for a scan-origin
// report batch, linked to the network's pending dispatch-run (the same run
// backfillAgentRunStats closes with the batch's stats). The 扫描结果 page
// browses this table; without it, agent-only centers showed an empty page
// while scans ran every cycle. Rows carry the same field shape the local
// Runner's persistHost writes, built from the bridged HostReports. Reports
// that arrive with no pending run (agent self-scheduled scans) are skipped:
// there is no honest run/task linkage to attach them to.
func (h *AgentReportHandler) recordAgentScanResults(ctx context.Context, networkID int64, hosts []domain.ReportedHost) {
	if h.dbConn == nil || len(hosts) == 0 {
		return
	}
	var taskID, runID int64
	err := h.dbConn.QueryRowContext(ctx, `
		SELECT r.task_id, r.id FROM scan_task_runs r
		JOIN scan_tasks t ON t.id = r.task_id
		WHERE t.network_id = ? AND r.status = 'running'
		ORDER BY r.started_at LIMIT 1`, networkID).Scan(&taskID, &runID)
	if err != nil {
		return // no pending dispatch-run for this network
	}
	for _, host := range hosts {
		if !host.Alive || host.IP == "" {
			continue
		}
		rep := runner.ReportedHostToReport(host)
		ports, services, snmpData := runner.ReportJSONFields(rep)
		promURL, neURL, neData := runner.ReportPromFields(rep)
		if _, err := h.queries.CreateScanResult(ctx, db.CreateScanResultParams{
			TaskID:               taskID,
			RunID:                &runID,
			Ip:                   rep.IP,
			Alive:                1,
			RttMs:                rep.RTTMs,
			Ports:                ports,
			Services:             services,
			SnmpData:             snmpData,
			PrometheusDetected:   boolToInt(promURL != ""),
			PrometheusUrl:        promURL,
			NodeExporterDetected: boolToInt(neURL != ""),
			NodeExporterUrl:      neURL,
			NodeExporterData:     neData,
		}); err != nil {
			slog.Debug("agent report: scan_result insert failed", "ip", rep.IP, "error", err)
		}
	}
}

// boolToInt mirrors the runner's scan-result boolean encoding (INTEGER 0/1).
func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// backfillAgentRunStats completes the oldest still-"running" run row among
// this network's scan tasks with the report's real outcome (#390). Agent-task
// run rows are created at DISPATCH time (dispatchAgentScan) and used to be
// closed immediately as a ~6ms "completed" marker with zero hosts, the scan
// itself executes asynchronously on the agent, so run history showed hollow
// runs. Dispatch now leaves the row "running"; the first host-carrying report
// for the network closes it. Duration measures the END-TO-END latency (command
// poll + agent scan + report POST), the honest number for the pull model.
// Runs a report never closes are superseded by the next dispatch or failed by
// the scheduler's stale-run sweeper (>1h), so nothing sticks.
func (h *AgentReportHandler) backfillAgentRunStats(ctx context.Context, networkID int64, alive, added, updated int) {
	if h.dbConn == nil {
		return
	}
	var (
		runID     int64
		taskID    int64
		startedAt time.Time
	)
	err := h.dbConn.QueryRowContext(ctx, `
		SELECT r.id, r.task_id, r.started_at FROM scan_task_runs r
		JOIN scan_tasks t ON t.id = r.task_id
		WHERE t.network_id = ? AND r.status = 'running'
		ORDER BY r.started_at LIMIT 1`, networkID).Scan(&runID, &taskID, &startedAt)
	if err != nil {
		return // no pending run for this network: nothing to backfill
	}
	now := time.Now()
	if uerr := h.queries.UpdateScanTaskRun(ctx, db.UpdateScanTaskRunParams{
		Status:       "completed",
		TotalHosts:   int64(alive),
		AliveHosts:   int64(alive),
		NewHosts:     int64(added),
		UpdatedHosts: int64(updated),
		DurationMs:   now.Sub(startedAt).Milliseconds(),
		FinishedAt:   &now,
		ID:           runID,
	}); uerr != nil {
		slog.Warn("agent report: run stats backfill failed", "run_id", runID, "error", uerr)
	}
	// The task row carries its own last_run_status, written as "running" at
	// dispatch and previously never cleared for agent runs — the task list
	// showed "running" forever after the first agent scan. Only the LATEST run
	// may stamp the task: a late report for a superseded run must not overwrite
	// the newer dispatch's state.
	var newer int64
	if qerr := h.dbConn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scan_task_runs WHERE task_id = ? AND id > ?`, taskID, runID).Scan(&newer); qerr == nil && newer == 0 {
		status := "completed"
		if uerr := h.queries.UpdateScanTaskStatus(ctx, db.UpdateScanTaskStatusParams{
			LastRunAt:     &now,
			LastRunStatus: &status,
			ID:            taskID,
		}); uerr != nil {
			slog.Warn("agent report: task status backfill failed", "task_id", taskID, "error", uerr)
		}
	}
}
