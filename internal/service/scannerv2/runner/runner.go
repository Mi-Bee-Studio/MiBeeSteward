// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

// Package runner connects the v2 detection Engine to the scan-task/run/result
// persistence layer. It is the replacement for the v1 scanFunc closure: given a
// task config, it runs the engine, records the run + per-host results, and
// applies the device bridge (create/update devices + heartbeat configs).
//
// Unlike v1, the runner depends only on:
//   - the v2 Engine (detection)
//   - *db.Queries (sqlc-generated persistence, reused as-is)
//   - the heartbeat HeartbeatCreator interface (for new-device config seeding)
//
// It reuses the existing scan_tasks / scan_task_runs / scan_results
// tables so the result-browsing API surface is unchanged.
package runner

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"mibee-steward/internal/changedetect"
	"mibee-steward/internal/db"
	"mibee-steward/internal/metrics"
	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/engine"
)

// HeartbeatCreator creates heartbeat configs for newly-discovered devices and
// exposes the heartbeat service's device-level state reset + liveness sampling.
// Implemented by *service.HeartbeatService; defined here to break the import
// cycle (runner can't import service, which imports scannerv2).
type HeartbeatCreator interface {
	CreateConfigs(ctx context.Context, deviceID int64, configs []scannerv2.HeartbeatSpec) error
	// CreateDefaultConfig seeds a single ICMP heartbeat config for a device.
	// Used as a fallback when a host was discovered alive but no service could
	// be identified (no open ports, or ports the classifiers don't recognize);
	// so every discovered host gets at least liveness monitoring.
	CreateDefaultConfig(ctx context.Context, deviceID int64, target string) error
	// ResetFailures clears the device's in-memory failure counter. Called when a
	// scan confirms the host is alive and sets status=online, so a stale counter
	// from a prior flapping window can't immediately drag it back to offline.
	ResetFailures(deviceID int64)
	// SampleLiveness enqueues one device_liveness verdict sample for the change
	// engine's multi-period judgment. Called by scan/detect-lost/lease paths that
	// set devices.status OUTSIDE the heartbeat tick loop, the heartbeat path is
	// the primary sampler (every tick), but agent-managed networks are excluded
	// from center-side probing, so the lease sweeper is their only liveness
	// signal and must sample directly. Drops are tolerated.
	SampleLiveness(deviceID int64, status, source string)
}

// Runner executes scan tasks via the v2 engine and persists outcomes.
type Runner struct {
	engine    *engine.Engine   // nil-safe: when nil, Runner is a no-op (used if engine init failed)
	queries   *db.Queries      // sqlc queries for run/result/task rows
	dbConn    DB               // raw connection for the device-bridge upserts (sqlc has no per-IP device lookup). DB accepts the dbopen.BusyRetry wrapper so scan writes get SQLITE_BUSY retry + metrics (#267).
	heartbeat HeartbeatCreator // may be nil (heartbeat config creation skipped)
	logger    *slog.Logger
	// networkID tags discovered devices with their origin network
	// (devices.network_id). 0 = unresolved/legacy (NULL). See store.NetworkID.
	networkID sql.NullInt64
	// reportSink, when set, receives the alive HostReports from each scan so an
	// agent can forward them to its center. nil on the center/standalone path
	// (no upstream reporting), the hook is a no-op there.
	reportSink ReportSink
	// changeRecorder, when set, receives device_added/device_changed events from
	// applyDeviceBridge (and device_lost from detectLost). nil on the agent
	// (change detection is a center concern). See internal/changedetect.
	changeRecorder changedetect.ChangeRecorder
	// repo is the scannerv2.Repository used by applyDeviceBridge for device
	// identity resolution + upsert (ResolveDeviceIdentity / ApplyDeviceIdentity).
	// Injected via SetRepo (mirrors SetChangeRecorder). May be NoopRepository in
	// tests that don't exercise identity. dbConn remains for the non-identity
	// raw-SQL paths (detect_lost, lease sweeper, topology, subnets).
	repo scannerv2.Repository
	// lostThreshold is the number of consecutive scans a device must be absent
	// from the alive set before being declared "lost" by DetectLost. Default 2
	// (single missed scans must not flap a device offline). Configurable via
	// scanner.lost_threshold; SetLostThreshold applies the config value. See
	// detect_lost.go. int64 to match scan_snapshots.miss_count's sqlc type.
	lostThreshold int64
}

// ReportSink consumes a batch of alive HostReports at the end of a scan. The
// agent wires a reporter implementation that POSTs them upstream; the center
// leaves it nil. Errors are the sink's concern (it retries/buffers); the runner
// never blocks on reporting.
type ReportSink func(ctx context.Context, taskID int64, reports []scannerv2.HostReport)

// SetReportSink wires the agent's upstream-reporting sink. nil clears it
// (center/standalone mode). Must be called before Run; not safe to swap
// concurrently with a running scan.
func (rn *Runner) SetReportSink(s ReportSink) { rn.reportSink = s }

// ForwardToSink ships a batch of alive reports to the configured upstream
// sink (the federated-peer reporter on a federating center; nil locally).
// The sync scan path calls it after its apply loop - Run() does the same for
// task scans at step 3b; without this, a center driven by sync scans would
// never mirror anything to its peer.
func (rn *Runner) ForwardToSink(taskID int64, alive []scannerv2.HostReport) {
	if rn.reportSink == nil || len(alive) == 0 {
		return
	}
	rn.reportSink(context.Background(), taskID, alive)
}

// SetChangeRecorder wires the center's change-detection recorder (writes
// change_log + pushes Watcher subscribers). nil clears it (agent mode, where
// change detection is deferred to the center). Must be called before Run.
func (rn *Runner) SetChangeRecorder(r changedetect.ChangeRecorder) { rn.changeRecorder = r }

// SetRepo wires the scannerv2.Repository used by applyDeviceBridge for device
// identity resolution + upsert (the single authoritative identity writer). Must
// be called before any scan/ApplyReport; not safe to swap concurrently with a
// running scan. Tests construct the runner with New(nil, ...) and MUST call
// SetRepo before exercising applyDeviceBridge (the engine is nil there, so the
// repo can't be inferred from it).
func (rn *Runner) SetRepo(r scannerv2.Repository) { rn.repo = r }

// DB is the database surface the runner needs beyond *db.Queries: the
// DBTX methods (raw device-bridge SQL) plus explicit transactions
// (ARP-topology edge derivation). Both *sql.DB and the dbopen.BusyRetry
// write wrapper (#267) satisfy it.
type DB interface {
	ExecContext(ctx context.Context, query string, args ...interface{}) (sql.Result, error)
	PrepareContext(ctx context.Context, query string) (*sql.Stmt, error)
	QueryContext(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...interface{}) *sql.Row
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

// New constructs a Runner. engine may be nil (the runner will log and no-op on
// each Run), letting the scheduler stay alive even if the engine failed to init.
// networkID is the networks.id this runner tags discovered devices with (0/NULL
// for the legacy single-instance path).
func New(engine *engine.Engine, queries *db.Queries, dbConn DB, heartbeat HeartbeatCreator, networkID int64, logger *slog.Logger) *Runner {
	if logger == nil {
		logger = slog.Default()
	}
	var nid sql.NullInt64
	if networkID > 0 {
		nid = sql.NullInt64{Int64: networkID, Valid: true}
	}
	return &Runner{
		engine:        engine,
		queries:       queries,
		dbConn:        dbConn,
		heartbeat:     heartbeat,
		networkID:     nid,
		logger:        logger,
		lostThreshold: 2, // default; override via SetLostThreshold from scanner.lost_threshold
	}
}

// SetLostThreshold configures the consecutive-absence count before DetectLost
// declares a device lost (scanner.lost_threshold config key, default 2). Values
// <= 0 are ignored (the default of 2 is retained). Must be called before Run;
// not safe to swap concurrently with a running scan.
func (rn *Runner) SetLostThreshold(n int) {
	if n > 0 {
		rn.lostThreshold = int64(n)
	}
}

// LostThreshold returns the configured consecutive-absence count for DetectLost.
// Exposed for diagnostics + tests.
func (rn *Runner) LostThreshold() int64 {
	if rn.lostThreshold > 0 {
		return rn.lostThreshold
	}
	return 2
}

// PersistManualDevice runs a single HostReport (synthesized for a manually-
// added device) through the device bridge, creating/updating the devices row
// and seeding heartbeat configs for new devices. Used by the AddDevices API.
// Returns (isNew, error).
func (rn *Runner) PersistManualDevice(ctx context.Context, rep scannerv2.HostReport) (bool, error) {
	isNew, _ := rn.applyDeviceBridge(ctx, rep, rn.networkID, "")
	return isNew, nil
}

// ApplyReport runs a single HostReport through the device bridge using an
// explicit networkID, returning (isNew, wasUpdated, error). This is the
// center's ingestion entry point: one center runner merges reports from many
// agents, each scoped to the agent's own network (resolved from its token and
// passed here per-call), so the device-bridge identity logic (MAC-primary →
// (ip, network_id) fallback) partitions correctly per agent. agentID carries
// through to change_log provenance (empty for the local-scan path).
//
// batchAliases optionally lists the OTHER ips the same MAC reports at within
// the SAME agent report — the ingest handler's multi-homed pre-pass. It lets
// the bridge tell "the device moved" apart from "the device holds two live
// ips" (dual-NIC / dual DHCP lease) and stop the row ping-ponging between
// them. Local-scan callers pass nothing.
func (rn *Runner) ApplyReport(ctx context.Context, rep scannerv2.HostReport, networkID sql.NullInt64, agentID string, batchAliases ...string) (bool, bool, error) {
	isNew, updated := rn.applyDeviceBridge(ctx, rep, networkID, agentID, batchAliases...)
	// L2 adjacency: agent reports rebuild "neighbor"-kind evidence from the
	// wire neighbors array (ReportedHostToReport); the local-scan path records
	// them inside the orchestrator apply, but agent reports land HERE, so
	// without this call the wire neighbors would vanish after the bridge.
	// After the bridge the device row exists, which RecordNeighbors needs to
	// resolve ip → device_id. Upserts on conflict, so the local-scan callers
	// re-recording the same edges are harmless.
	if rn.repo != nil {
		if neighbors := scannerv2.ExtractNeighbors(rep.Evidence); len(neighbors) > 0 {
			if err := rn.repo.RecordNeighbors(ctx, rep.IP, agentID, neighbors); err != nil {
				rn.logger.Debug("agent report: record neighbors failed", "ip", rep.IP, "error", err)
			}
		}
		// Interface census (#529) + route-table edges (#528) ride the agent
		// report's evidence exactly like the local-scan path.
		if faces := scannerv2.ExtractInterfaces(rep.Evidence); len(faces) > 0 {
			if err := rn.repo.RecordInterfaces(ctx, rep.IP, faces); err != nil {
				rn.logger.Debug("agent report: record interfaces failed", "ip", rep.IP, "error", err)
			}
		}
		if routes := scannerv2.ExtractRoutes(rep.Evidence); len(routes) > 0 {
			if err := rn.repo.RecordRoutes(ctx, rep.IP, routes); err != nil {
				rn.logger.Debug("agent report: record routes failed", "ip", rep.IP, "error", err)
			}
		}
	}
	return isNew, updated, nil
}

// NetworkID returns the runner's own network identity (the instance's network
// on the local-scan path). Exposed so callers building a HostReport for the
// local scan path can pass it back through ApplyReport if needed.
func (rn *Runner) NetworkID() sql.NullInt64 { return rn.networkID }

// networkIDForTargets resolves the network a scan's targets live in, for
// tasks that predate per-task network binding: every networks.cidr row that
// CONTAINS the first parseable target (a CIDR target matches its own /24-style
// row, a bare IP matches the row that holds it). First hit wins; an ambiguous
// or unresolvable target set returns invalid (the caller keeps the singleton).
func (rn *Runner) networkIDForTargets(ctx context.Context, targets string) sql.NullInt64 {
	first := ""
	for _, tok := range strings.Split(targets, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			first = t
			break
		}
	}
	if first == "" {
		return sql.NullInt64{}
	}
	var tgt *net.IPNet
	if _, parsed, err := net.ParseCIDR(first); err == nil {
		tgt = parsed
	} else if ip := net.ParseIP(first); ip != nil {
		tgt = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
	}
	if tgt == nil {
		return sql.NullInt64{}
	}
	rows, err := rn.dbConn.QueryContext(ctx, `SELECT id, cidr FROM networks WHERE cidr IS NOT NULL AND cidr != ''`)
	if err != nil {
		return sql.NullInt64{}
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var cidr string
		if err := rows.Scan(&id, &cidr); err != nil {
			continue
		}
		_, parsed, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		// A CIDR target matches the identical network row; a bare IP matches
		// the row containing it.
		if tgt.String() == parsed.String() || parsed.Contains(tgt.IP) {
			return sql.NullInt64{Int64: id, Valid: true}
		}
	}
	return sql.NullInt64{}
}

// Run executes one scan task: creates a run record, runs the engine over
// targets, persists per-host results, applies the device bridge, and finalizes
// the run + task status. It never returns an error that would crash the
// scheduler, failures are recorded on the run row and logged.
//
// timeout is the per-host pipeline timeout; concurrentHosts caps parallelism.
// credentialID optionally binds the scan to an SNMP credential (issue #135);
// 0 = use the engine's global default community.
func (rn *Runner) Run(ctx context.Context, taskID int64, targets string, timeout time.Duration, concurrentHosts int, persistRawEvidence bool, credentialID int64) {
	if rn.engine == nil {
		// Engine failed to init at startup. Record a failed run so the operator
		// can see (via the UI / runs API) that the task fired but couldn't run,
		// rather than the trigger appearing to succeed silently.
		rn.logger.Error("scan runner: engine not initialized, marking run failed", "task_id", taskID)
		start := time.Now()
		run, err := rn.queries.CreateScanTaskRun(ctx, db.CreateScanTaskRunParams{
			TaskID:    taskID,
			StartedAt: &start,
		})
		if err != nil {
			rn.logger.Error("scan runner: create run (nil-engine) failed", "task_id", taskID, "error", err)
			return
		}
		rn.failRun(ctx, run.ID, taskID, 0, "scan engine not initialized")
		return
	}
	start := time.Now()

	// 0. Resolve the task's TCP port whitelist (#275): pipeline_config.
	// port_scan.ports was validated + stored but never enforced, the engine
	// always scanned its global list. Read the task row and thread the spec
	// through the per-scan ProbeHint (no shared-engine mutation, safe under
	// concurrent scans). A missing/disabled port_scan stage keeps the global
	// list. The same row read resolves THIS RUN's network: scan tasks carry
	// their own network_id (a center may scan several networks with one
	// config-less singleton identity), and every network-scoped finalize step
	// below must follow the TASK's network, not the wiring-time singleton —
	// on a multi-network center the singleton resolved from config
	// network.name (empty → "default") matched no scanned device, so ARP
	// injection, edge derivation and lost detection all ran against a
	// network that holds nothing (zero-edge graph, field-found on the
	// soft-router rig 2026-10-16).
	runNet := rn.networkID
	// list ("" spec).
	portSpec := ""
	// A task whose pipeline runs neither port_scan nor service_detect observes
	// no services at all: the bridge must preserve the stored service columns
	// instead of overwriting them with an empty set.
	servicesObserved := true
	if task, err := rn.queries.GetScanTask(ctx, taskID); err == nil {
		var pipeline struct {
			PortScan struct {
				Enabled bool   `json:"enabled"`
				Ports   string `json:"ports"`
			} `json:"port_scan"`
			ServiceDetect struct {
				Enabled bool `json:"enabled"`
			} `json:"service_detect"`
		}
		if json.Unmarshal([]byte(task.PipelineConfig), &pipeline) == nil {
			if pipeline.PortScan.Enabled && pipeline.PortScan.Ports != "" {
				portSpec = pipeline.PortScan.Ports
			}
			servicesObserved = pipeline.PortScan.Enabled || pipeline.ServiceDetect.Enabled
		}
		if task.NetworkID != nil && *task.NetworkID > 0 {
			runNet = sql.NullInt64{Int64: *task.NetworkID, Valid: true}
		} else if byTarget := rn.networkIDForTargets(ctx, task.Targets); byTarget.Valid {
			// Tasks created before per-task network binding carried only a
			// target CIDR (the 2026-10 rig transplants); the network row with
			// that CIDR is the only sane scoping for the finalize chain.
			runNet = byTarget
		}
	}

	// 1. Create the run row (status=running).
	run, err := rn.queries.CreateScanTaskRun(ctx, db.CreateScanTaskRunParams{
		TaskID:    taskID,
		StartedAt: &start,
	})
	if err != nil {
		rn.logger.Error("scan runner: create run failed", "task_id", taskID, "error", err)
		return
	}
	runID := run.ID

	// 1b. Mark the TASK as running the moment the run row exists (#710,
	// found by the release-readiness walkthrough): last_run_status was only
	// written at finalize, so during a minutes-long scan the task list said
	// "never run" and the one-click flow's auto-continue (which keys on
	// last_run_status === 'running') never attached its polling/toast chain.
	started := start
	if err := rn.queries.UpdateScanTaskStatus(ctx, db.UpdateScanTaskStatusParams{
		LastRunAt:     &started,
		LastRunStatus: strPtr("running"),
		ID:            taskID,
	}); err != nil {
		rn.logger.Debug("scan runner: mark task running failed", "task_id", taskID, "run_id", runID, "error", err)
	} else {
		// Observability twin of the trigger-accepted line: the gap to the
		// finalize write is the honest task-running window.
		rn.logger.Debug("scan runner: task marked running", "task_id", taskID, "run_id", runID)
	}

	// 2. Execute the engine. The engine's per-host timeout + concurrency are
	//    applied via a transient reconfiguration; we just pass targets through.
	rn.engine.Orchestrator.SetTimeouts(timeout, concurrentHosts)
	// The engine runs in a goroutine so the task's timeout is enforced even if a
	// probe ignores its own deadline (field-seen: a run stuck >300s held the
	// singleton limiter and silently dropped every later trigger). A timed-out
	// run is finalized on a FRESH context so the failure write itself is not
	// cancelled by the expired scan context.
	type scanOutcome struct {
		reports []scannerv2.HostReport
		err     error
	}
	outCh := make(chan scanOutcome, 1)
	go func() {
		reps, serr := rn.engine.ScanTargetsWithPorts(ctx, targets, portSpec, false, credentialID)
		outCh <- scanOutcome{reports: reps, err: serr}
	}()
	var reports []scannerv2.HostReport
	select {
	case out := <-outCh:
		reports, err = out.reports, out.err
	case <-ctx.Done():
		rn.failRun(context.Background(), runID, taskID, time.Since(start),
			fmt.Sprintf("scan timed out: %v", ctx.Err()))
		return
	}
	duration := time.Since(start)

	if err != nil {
		rn.failRun(context.Background(), runID, taskID, duration, fmt.Sprintf("scan failed: %v", err))
		return
	}

	// Proxy-ARP identity guard (same rule as the agent report path): a MAC
	// repeated across many hosts in one local scan is the router's proxy ARP,
	// not a device identity. Strip it before the bridge, or one row would be
	// roamed onto every IP and the online set churns (field-found 2026-12-14
	// on the dual-arm soft router: one locally-administered MAC answered for
	// 15+ lan-62 addresses, producing a roam-failure storm).
	// Shared-MAC aliasing first: one owner MAC answering several live addresses
	// (proxy ARP from a VM host / subnet router). Keep the identity at the
	// owner's address; the rest become their own IP-identified rows. Running
	// before the >4 guard matters: the owner address must keep its MAC even
	// when the proxy answers many addresses.
	if !servicesObserved {
		for i := range reports {
			reports[i].NoServiceData = true
		}
	}
	if n := rn.stripSharedMACs(ctx, reports); n > 0 {
		rn.logger.Warn("scan runner: stripped owner MAC from proxied addresses", "hosts", n)
	}
	if n := stripProxyMACs(reports); n > 0 {
		rn.logger.Warn("scan runner: stripped proxy-arp MACs from batch", "hosts", n)
	}

	// 3. Persist per-host results + apply the device bridge, tallying stats.
	totalHosts := len(reports)
	aliveHosts := 0
	newHosts := 0
	updatedHosts := 0
	for _, rep := range reports {
		if !rep.Alive {
			continue
		}
		aliveHosts++
		isNew, upd := rn.persistHost(ctx, taskID, runID, rep, persistRawEvidence, runNet)
		if isNew {
			newHosts++
		}
		if upd {
			updatedHosts++
		}
	}

	// 3b. Forward alive reports to the agent's upstream sink (no-op on the
	//     center, where reportSink is nil). Run on a fresh context so a
	//     request/server shutdown mid-scan doesn't abort the report flush.
	if rn.reportSink != nil && aliveHosts > 0 {
		alive := make([]scannerv2.HostReport, 0, aliveHosts)
		for _, rep := range reports {
			if rep.Alive {
				alive = append(alive, rep)
			}
		}
		rn.reportSink(context.Background(), taskID, alive)
	}

	// 3c. Device-lost detection: compare this scan's alive set against the
	//     network's known-online devices. Devices absent for >= lostThreshold
	//     consecutive scans are declared lost + marked offline. Runs on a fresh
	//     context so a server shutdown mid-finalize doesn't skip it.
	rn.DetectLost(context.Background(), runNet, taskID, reports, "")

	// 3c.5 Local anchor (#522): fill the center's own interface MACs into its
	//     device rows. Self-scan can never learn them (local ARP takes the
	//     loopback shortcut), and the MAC-keyed neighbor sources resolve their
	//     local end against exactly these rows. Runs every scan so a row
	//     created by this scan is anchored by it too.
	rn.anchorLocalInterfaces(context.Background(), runNet)

	// 3d. ARP-derived topology edges: walk the local kernel's ARP cache once
	//     and write device→gateway edges (protocol="ARP") to device_neighbors.
	//     This is the ONLY topology source when no device speaks SNMP, it
	//     makes the L2 graph useful on home/SOHO networks. Runs on a fresh
	//     context so a shutdown mid-finalize doesn't skip it.
	rn.injectARPTopology(context.Background(), runNet, reports)

	// 3e. Topology materialization: derive device↔device edges (topology_edges)
	//     from the raw device_neighbors rows, and record the scanned subnet(s).
	//     These populate the topology tables that the graph view reads (the
	//     device_neighbors table alone can't express fully-resolved links or
	//     subnet anchors). Runs after ARP injection so the gateway is known.
	rn.DeriveTopologyEdges(context.Background(), runNet)
	rn.recordSubnets(context.Background(), runNet)
	rn.recordVLANs(context.Background(), runNet, reports)

	// Post-scan type reconciliation: the identity writer can force a proxy
	// host's heuristic type (e.g. "server" from an SSH banner) over the
	// protocol verdict the row already carries (camera / embedded). The stored
	// scan_attributes.inferred_type + source are the authoritative protocol
	// evidence; make devices.type agree with them before the run finalizes.
	rn.reconcileProtocolTypes(ctx)

	// 4. Finalize the run.
	finish := time.Now()
	if err := rn.queries.UpdateScanTaskRun(ctx, db.UpdateScanTaskRunParams{
		Status:       "completed",
		TotalHosts:   int64(totalHosts),
		AliveHosts:   int64(aliveHosts),
		NewHosts:     int64(newHosts),
		UpdatedHosts: int64(updatedHosts),
		DurationMs:   duration.Milliseconds(),
		ErrorMessage: "",
		FinishedAt:   &finish,
		ID:           runID,
	}); err != nil {
		rn.logger.Error("scan runner: finalize run failed", "run_id", runID, "error", err)
	}
	// Run outcome metrics (#238): runs counter + duration histogram + the
	// alive-host tally. Mirrors the run row above.
	metrics.MibeeScannerRunsTotal.WithLabelValues("completed").Inc()
	metrics.MibeeScannerDurationSeconds.Observe(duration.Seconds())
	metrics.MibeeScannerHostsDiscovered.Add(float64(aliveHosts))
	// 5. Update task last-run status , logging failures so a
	// stale last_run_status (task UI stuck on "running") is observable.
	if err := rn.queries.UpdateScanTaskStatus(ctx, db.UpdateScanTaskStatusParams{
		LastRunAt:     &finish,
		LastRunStatus: strPtr("completed"),
		ID:            taskID,
	}); err != nil {
		rn.logger.Debug("scan runner: finalize task status update failed", "task_id", taskID, "run_id", runID, "error", err)
	}
}

// failRun marks a run failed and updates the task's last-run status.
func (rn *Runner) failRun(ctx context.Context, runID, taskID int64, duration time.Duration, msg string) {
	rn.logger.Error("scan runner: run failed", "run_id", runID, "task_id", taskID, "error", msg)
	metrics.MibeeScannerRunsTotal.WithLabelValues("failed").Inc()
	metrics.MibeeScannerDurationSeconds.Observe(duration.Seconds())
	finish := time.Now()
	// Failures are logged so the run/task status reflects reality.
	if err := rn.queries.UpdateScanTaskRun(ctx, db.UpdateScanTaskRunParams{
		Status:       "failed",
		DurationMs:   duration.Milliseconds(),
		ErrorMessage: msg,
		FinishedAt:   &finish,
		ID:           runID,
	}); err != nil {
		rn.logger.Debug("scan runner: failRun run-status update failed", "run_id", runID, "task_id", taskID, "error", err)
	}
	if err := rn.queries.UpdateScanTaskStatus(ctx, db.UpdateScanTaskStatusParams{
		LastRunAt:     &finish,
		LastRunStatus: strPtr("failed"),
		ID:            taskID,
	}); err != nil {
		rn.logger.Debug("scan runner: failRun task-status update failed", "task_id", taskID, "run_id", runID, "error", err)
	}
}

// persistHost writes the per-host scan_result, then upserts the device and (for
// new devices) seeds heartbeat configs. Returns (isNew, wasUpdated).
func (rn *Runner) persistHost(ctx context.Context, taskID, runID int64, rep scannerv2.HostReport, _ bool, runNet sql.NullInt64) (bool, bool) {
	// Write the scan_results row.
	ports, services, snmpData := ReportJSONFields(rep)
	promURL, neURL, neData := ReportPromFields(rep)
	if _, err := rn.queries.CreateScanResult(ctx, db.CreateScanResultParams{
		TaskID:               taskID,
		RunID:                &runID,
		Ip:                   rep.IP,
		Alive:                boolToInt(rep.Alive),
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
		rn.logger.Warn("scan runner: insert scan_result failed", "ip", rep.IP, "error", err)
	}

	// Device bridge (network-scoped to the TASK's network, see Run step 0).
	return rn.applyDeviceBridge(ctx, rep, runNet, "")
}

// ReportJSONFields serializes a HostReport's ports/services/snmp into the JSON
// strings the scan_results table expects.
func ReportJSONFields(rep scannerv2.HostReport) (string, string, string) {
	ports := "[]"
	if len(rep.Evidence) > 0 {
		portList := uniqueOpenPorts(rep.Evidence)
		if b, err := json.Marshal(portList); err == nil {
			ports = string(b)
		}
	}
	services := "{}"
	if len(rep.Services) > 0 {
		m := make(map[string]any, len(rep.Services))
		for _, s := range rep.Services {
			m[fmt.Sprintf("%s/%d", s.Service, s.Port)] = map[string]any{
				"confidence": s.Confidence,
				"metadata":   s.Metadata,
			}
		}
		if b, err := json.Marshal(m); err == nil {
			services = string(b)
		}
	}
	snmp := "{}"
	for _, e := range rep.Evidence {
		if e.Kind == "snmp" && e.RawData != nil {
			if b, err := json.Marshal(e.RawData); err == nil {
				snmp = string(b)
			}
			break
		}
	}
	return ports, services, snmp
}

// ReportPromFields extracts prometheus/node_exporter URLs + NE data from the
// report's collected data / device fields.
func ReportPromFields(rep scannerv2.HostReport) (promURL, neURL, neData string) {
	if rep.Device.Fields != nil {
		promURL = rep.Device.Fields["prometheus_url"]
		neURL = rep.Device.Fields["node_exporter_url"]
	}
	if neURL != "" && rep.Device.Fields != nil {
		// Minimal NE data record for the column.
		m := map[string]string{
			"metrics_url": neURL,
		}
		for _, k := range []string{"kernel_version", "os_type", "memory_total_bytes", "cpu_count"} {
			if v := rep.Device.Fields[k]; v != "" {
				m[k] = v
			}
		}
		if b, err := json.Marshal(m); err == nil {
			neData = string(b)
		}
	}
	return
}

// uniqueOpenPorts returns the sorted, deduped list of open ports from evidence.
func uniqueOpenPorts(evs []scannerv2.Evidence) []int {
	seen := map[int]bool{}
	var out []int
	for _, e := range evs {
		if e.Kind == "port_open" && e.Port > 0 && !seen[e.Port] {
			seen[e.Port] = true
			out = append(out, e.Port)
		}
	}
	// simple insertion sort (small N)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func strPtr(s string) *string { return &s }

// reconcileProtocolTypes aligns devices.type with the protocol-grade verdict
// stored in scan_attributes. Only rows whose stored inferred type/source say
// "protocol" are touched; a PC with a camera SERVICE but a pc verdict stays pc.
func (rn *Runner) reconcileProtocolTypes(ctx context.Context) {
	if rn.dbConn == nil {
		return
	}
	now := scannerv2.DBTime(time.Now())
	res, err := rn.dbConn.ExecContext(ctx, `
		UPDATE devices SET type = 'camera', updated_at = ?
		WHERE type IN ('', 'unknown', 'other', 'pc', 'server')
		  AND archived_at IS NULL AND identity_merged_into IS NULL
		  -- MAC-less rows are proxied shadows; a MAC-bearing host classified as
		  -- camera from a relayed service must keep its own type (the proxy host).
		  AND mac_address = ''
		  AND json_extract(scan_attributes, '$.inferred_type') = 'camera'
		  AND COALESCE(json_extract(scan_attributes, '$.inferred_type_source'), '') = 'protocol'`, now)
	if err != nil {
		rn.logger.Warn("scan runner: camera type reconcile failed", "error", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		rn.logger.Info("scan runner: reconciled camera device types", "rows", n)
	}
	res, err = rn.dbConn.ExecContext(ctx, `
		UPDATE devices SET type = 'embedded', updated_at = ?
		WHERE type IN ('', 'unknown', 'other', 'pc', 'server')
		  AND archived_at IS NULL AND identity_merged_into IS NULL
		  AND mac_address = ''
		  AND json_extract(scan_attributes, '$.inferred_type') = 'embedded'
		  AND COALESCE(json_extract(scan_attributes, '$.inferred_type_source'), '') = 'protocol'`, now)
	if err != nil {
		rn.logger.Warn("scan runner: embedded type reconcile failed", "error", err)
	} else if n, _ := res.RowsAffected(); n > 0 {
		rn.logger.Info("scan runner: reconciled embedded device types", "rows", n)
	}
}
