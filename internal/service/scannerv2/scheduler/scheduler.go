// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

// Package scheduler wraps go-co-op/gocron to run scan tasks on cron schedules.
// It is the v2 replacement for the legacy scanner.ScanScheduler.
//
// Design (preserved from v1, which was sound):
//   - The DB (scan_tasks rows) is the source of truth; gocron state is ephemeral
//     and re-hydrated on Start().
//   - Each task runs in singleton-reschedule mode (overlapping runs of the same
//     task are dropped, not queued) so a slow /24 can't pile up.
//   - Each run gets a context.Background()-derived, per-task cancelable context
//     so scans outlive any request and can be cancelled via CancelTask.
//   - Stale "running" runs older than 1h are marked failed on startup.
//
// The scheduler delegates actual scanning to a ScanFunc, which the routes layer
// binds to runner.Runner.Run. This keeps scheduler free of engine/runner imports.
package scheduler

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/go-co-op/gocron/v2"

	"mibee-steward/internal/db"
	"mibee-steward/internal/metrics"
)

// ScanFunc executes one scan task. It is invoked by the scheduler on each cron
// tick; implementations handle run/result persistence and the device bridge.
// timeout/concurrentHosts carry the task's tuning. credentialID optionally
// binds a scan to an SNMP credential (issue #135); 0 = use the engine's global
// default community. networkID is the task's resolved network (nil = task not
// scoped to any network): the routes-layer binding uses it to decide whether
// the task belongs to an agent-managed network and should be dispatched as an
// agent command instead of a local scan (agent networks have no local scanner
// path, the agent IS the scanner there).
type ScanFunc func(ctx context.Context, taskID int64, targets string, timeout time.Duration, concurrentHosts int, credentialID int64, networkID *int64)

// ErrScanAlreadyRunning is returned when a manual trigger arrives while the
// task's job is still executing. The API maps it to 409; without it gocron's
// singleton mode silently reschedules/drops the trigger.
var ErrScanAlreadyRunning = errors.New("a scan is already running for this task")

// Scheduler manages cron-driven scan tasks.
type Scheduler struct {
	scheduler          gocron.Scheduler
	queries            *db.Queries
	dbConn             *sql.DB
	scanFunc           ScanFunc
	logger             *slog.Logger
	mu                 sync.Mutex
	jobMap             map[int64]gocron.Job
	cancelFuncs        map[int64]context.CancelFunc
	started            bool
	stopCh             chan struct{} // closed by Stop to terminate the stale-run sweeper
	staleSweepInterval time.Duration
	bootAt             time.Time // process start: runs older than this cannot be ours
}

// New constructs a Scheduler. scanFunc is invoked per cron tick.
func New(queries *db.Queries, dbConn *sql.DB, scanFn ScanFunc, logger *slog.Logger) (*Scheduler, error) {
	s, err := gocron.NewScheduler(gocron.WithStopTimeout(30 * time.Second))
	if err != nil {
		return nil, fmt.Errorf("create gocron scheduler: %w", err)
	}
	if logger == nil {
		logger = slog.Default()
	}
	if scanFn == nil {
		scanFn = func(context.Context, int64, string, time.Duration, int, int64, *int64) {} // no-op safe default
	}
	return &Scheduler{
		scheduler:          s,
		queries:            queries,
		dbConn:             dbConn,
		scanFunc:           scanFn,
		logger:             logger,
		jobMap:             make(map[int64]gocron.Job),
		cancelFuncs:        make(map[int64]context.CancelFunc),
		stopCh:             make(chan struct{}),
		staleSweepInterval: 10 * time.Minute,
		bootAt:             time.Now(),
	}, nil
}

// Start re-hydrates jobs from enabled scan_tasks and begins cron firing.
func (s *Scheduler) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	// DB I/O (stale-run cleanup + task listing) is done OUTSIDE s.mu. Holding
	// the lock across these blocked AddJob/RemoveJob/TriggerNow/CancelTask for
	// the duration of a SQLite BUSY / WAL stall, even though Start runs once at
	// boot. The registration of jobs below is the only part that needs the lock
	// (it mutates jobMap + the gocron scheduler). (#163)
	s.cleanupStaleRuns(ctx)

	tasks, err := s.queries.ListEnabledScanTasks(ctx)
	if err != nil {
		s.logger.Error("scheduler: list enabled tasks failed", "error", err)
	} else {
		s.mu.Lock()
		for _, t := range tasks {
			if err := s.registerJob(t.ID, t.CronExpr, t.Targets); err != nil {
				s.logger.Error("scheduler: register job failed", "task_id", t.ID, "error", err)
			}
		}
		s.scheduler.Start()
		s.logger.Info("scheduler started", "jobs", len(s.jobMap))
		s.mu.Unlock()
	}

	// If listing failed we still need to start gocron (empty) so Stop() works.
	if err != nil {
		s.mu.Lock()
		s.scheduler.Start()
		s.mu.Unlock()
	}

	// Seed the task-count gauges (#238). A failed refresh just
	// leaves the gauges absent until the next task CRUD triggers one.
	if err := metrics.RefreshScannerTaskGauges(ctx, s.queries); err != nil {
		s.logger.Debug("scheduler: refresh task gauges failed", "error", err)
	}

	// Periodic stale-run sweeper. Without this, a run that hangs (e.g. a probe
	// stuck on an unresponsive host) stays status='running' forever, and because
	// jobs run in singleton-reschedule mode, every subsequent cron tick / manual
	// trigger for that task is silently dropped. Sweeping every 10min marks
	// >1h-old 'running' rows as failed so the task can fire again.
	go s.staleRunLoop()
}

// Stop shuts down the scheduler, waiting up to 30s for in-flight jobs.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	s.started = false
	s.mu.Unlock()
	// Signal the stale-run sweeper to exit before shutting down gocron.
	select {
	case <-s.stopCh:
		// already closed (e.g. double Stop)
	default:
		close(s.stopCh)
	}
	if err := s.scheduler.Shutdown(); err != nil {
		s.logger.Error("scheduler shutdown error", "error", err)
	}
}

// AddJob registers or replaces the cron job for a task.
func (s *Scheduler) AddJob(taskID int64, cronExpr, targets string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeJobLocked(taskID)
	return s.registerJob(taskID, cronExpr, targets)
}

// RemoveJob removes the cron job for a task (no-op if absent).
func (s *Scheduler) RemoveJob(taskID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeJobLocked(taskID)
}

// UpdateJob is an alias for AddJob (replace on config change).
func (s *Scheduler) UpdateJob(taskID int64, cronExpr, targets string) error {
	return s.AddJob(taskID, cronExpr, targets)
}

// TriggerNow fires the task's job asynchronously (fire-and-forget).
func (s *Scheduler) TriggerNow(taskID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, running := s.cancelFuncs[taskID]; running {
		return ErrScanAlreadyRunning
	}
	j, ok := s.jobMap[taskID]
	if !ok {
		return fmt.Errorf("no job registered for task %d", taskID)
	}
	if err := j.RunNow(); err != nil {
		return err
	}
	// #695 observability: the gap between this line and executeScan's
	// "scan job started" log IS the scheduler pickup latency on the ops
	// timeline (gocron enqueue → executor → singleton runner). Healthy
	// pickups are subsecond; minutes-long gaps mean executor starvation
	// (loaded box), not a lost trigger.
	s.logger.Info("scan trigger accepted", "task_id", taskID)
	return nil
}

// CancelTask cancels an in-flight run for the task. Returns an error if no run
// is currently active.
func (s *Scheduler) CancelTask(taskID int64) error {
	s.mu.Lock()
	cancel, ok := s.cancelFuncs[taskID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("no running scan for task %d", taskID)
	}
	cancel()
	return nil
}

// JobCount returns the number of registered jobs (for diagnostics).
func (s *Scheduler) JobCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.jobMap)
}

// registerJob creates the gocron job. Caller must hold s.mu.
func (s *Scheduler) registerJob(taskID int64, cronExpr, targets string) error {
	j, err := s.scheduler.NewJob(
		gocron.CronJob(cronExpr, false),
		gocron.NewTask(s.executeScan, taskID, targets),
		gocron.WithTags(fmt.Sprintf("scan-task-%d", taskID)),
		gocron.WithSingletonMode(gocron.LimitModeReschedule),
	)
	if err != nil {
		return fmt.Errorf("register cron job task %d: %w", taskID, err)
	}
	s.jobMap[taskID] = j
	return nil
}

// removeJobLocked removes the job; caller holds s.mu.
func (s *Scheduler) removeJobLocked(taskID int64) {
	if j, ok := s.jobMap[taskID]; ok {
		_ = s.scheduler.RemoveJob(j.ID())
		delete(s.jobMap, taskID)
	}
}

// executeScan is the per-job runtime invoked by gocron. It loads the task's
// timeout/concurrency, then calls scanFunc under a cancelable context.
//
// The cancelFunc is registered in s.cancelFuncs AFTER GetScanTask succeeds, not
// before. Registering it earlier created a race where CancelTask could fire
// during GetScanTask (cancelling the load, so scanFunc never ran and the test's
// in-flight check saw a registered cancel that was already tearing down). With
// the load out of the un-cancelable prefix, a cancel that arrives during the
// load is a no-op (the task hadn't started yet), and one that arrives after is
// honored by scanFunc.
func (s *Scheduler) executeScan(taskID int64, targets string) {
	// Load the task with a short bounded context; the scan itself gets the
	// task's timeout below. A hung load must not pin the job forever.
	loadCtx, loadCancel := context.WithTimeout(context.Background(), 10*time.Second)
	task, err := s.queries.GetScanTask(loadCtx, taskID)
	loadCancel()
	if err != nil {
		s.logger.Error("scheduler: load task failed", "task_id", taskID, "error", err)
		return
	}
	timeout := time.Duration(task.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 300 * time.Second
	}
	// The scan context carries the task's timeout. Without this the run row
	// could stay 'running' indefinitely when a probe ignores its own deadline,
	// and the singleton limiter silently dropped every later trigger
	// (field-seen 2026-12-14: 21:40 runs stuck past 300s).
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	s.mu.Lock()
	s.cancelFuncs[taskID] = cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.cancelFuncs, taskID)
		s.mu.Unlock()
		if r := recover(); r != nil {
			s.logger.Error("scheduler: scan panic recovered", "task_id", taskID, "panic", r)
		}
	}()

	concurrent := int(task.ConcurrentHosts)
	if concurrent <= 0 {
		concurrent = 50
	}
	// credential_id (issue #135): NULL/0 → engine global default community;
	// non-zero → resolve + thread an SNMPCredential into every SNMP probe.
	// GetScanTask returns *int64 (nullable); dereference safely.
	var credentialID int64
	if task.CredentialID != nil {
		credentialID = *task.CredentialID
	}

	start := time.Now()
	s.logger.Info("scan job started", "task_id", taskID, "targets", targets)
	s.scanFunc(ctx, taskID, targets, timeout, concurrent, credentialID, task.NetworkID)
	s.logger.Info("scan job completed", "task_id", taskID, "duration", time.Since(start))
}

// cleanupStaleRuns fails run rows that this process cannot still be executing:
// a run that started before the scheduler booted (a restart mid-scan) is
// marked "interrupted by restart" IMMEDIATELY instead of holding the task's
// singleton limiter for an hour; a run older than an hour is treated as a
// hung/stale run regardless. The comparison is done in Go because started_at
// carries a UTC offset ("...+08:00") while SQLite's datetime('now') is UTC
// without one — a string compare in SQL silently never matched in non-UTC
// timezones (the previous -1 hour sweep was effectively dead at +08:00).
func (s *Scheduler) cleanupStaleRuns(ctx context.Context) {
	if s.dbConn == nil {
		return
	}
	rows, err := s.dbConn.QueryContext(ctx,
		`SELECT id, started_at FROM scan_task_runs WHERE status='running'`)
	if err != nil {
		s.logger.Warn("scheduler: stale-run select failed", "error", err)
		return
	}
	type runningRun struct {
		id      int64
		started string
	}
	runs := make([]runningRun, 0, 4)
	for rows.Next() {
		var r runningRun
		if err := rows.Scan(&r.id, &r.started); err != nil {
			rows.Close()
			s.logger.Warn("scheduler: stale-run scan failed", "error", err)
			return
		}
		runs = append(runs, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		s.logger.Warn("scheduler: stale-run rows failed", "error", err)
		return
	}

	now := time.Now()
	hungBefore := now.Add(-time.Hour)
	interruptBefore := s.bootAt.Add(-2 * time.Minute)
	interrupted, stale := 0, 0
	for _, r := range runs {
		started, ok := parseScanRunTime(r.started)
		if !ok {
			continue
		}
		reason := ""
		switch {
		case !s.bootAt.IsZero() && started.Before(interruptBefore):
			reason = "interrupted by restart"
		case started.Before(hungBefore):
			reason = "stale run cleaned up on startup"
		default:
			continue
		}
		if _, uerr := s.dbConn.ExecContext(ctx,
			`UPDATE scan_task_runs SET status='failed', finished_at=?, error_message=?
			 WHERE id=? AND status='running'`,
			now.UTC(), reason, r.id); uerr != nil {
			s.logger.Warn("scheduler: stale-run update failed", "run_id", r.id, "error", uerr)
			continue
		}
		if reason == "interrupted by restart" {
			interrupted++
		} else {
			stale++
		}
	}
	if interrupted > 0 {
		s.logger.Info("scheduler: marked runs interrupted by restart", "count", interrupted)
	}
	if stale > 0 {
		s.logger.Info("scheduler: cleaned up stale runs", "count", stale)
	}
}

// parseScanRunTime accepts the shapes the run writer/driver produce: RFC3339
// with an offset (modernc time.Time binding) and SQLite's own UTC layout.
func parseScanRunTime(v string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// staleRunLoop periodically re-runs cleanupStaleRuns while the scheduler is
// active. This recovers tasks whose latest run is stuck 'running' (which would
// otherwise hold the singleton-reschedule limiter forever and silently drop all
// subsequent triggers). Started by Start, stopped by close(s.stopCh).
func (s *Scheduler) staleRunLoop() {
	ticker := time.NewTicker(s.staleSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			// Use a background ctx, the run-loop outlives any request and the
			// scheduler survives request cancellation.
			s.cleanupStaleRuns(context.Background())
		}
	}
}
