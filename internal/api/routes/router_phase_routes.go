// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"log/slog"
	"time"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/agentnetworks"
	"mibee-steward/internal/service/agentwatch"
	"mibee-steward/internal/service/archive"
	"mibee-steward/internal/service/diagnostics"
	identitysvc "mibee-steward/internal/service/identity"
	"mibee-steward/internal/service/notification"
	scannerv2cleanup "mibee-steward/internal/service/scannerv2/cleanup"
	scannerv2configbackup "mibee-steward/internal/service/scannerv2/configbackup"
	"mibee-steward/internal/service/scannerv2/sshcred"
)

func (w *routerWiring) phaseHandlersAndRoutes() {
	w.credentialHandler = handler.NewCredentialHandler(w.dbConn, w.credCipher, w.credResolver)
	registerSNMPCredentialRoutes(w.r, w.credentialHandler)

	// SSH credentials for the device config-backup probe (#137). Same gate
	// (CapCredManage, admin-only) + same shared master_key cipher as SNMP.
	w.sshCredentialHandler = handler.NewSSHCredentialHandler(w.dbConn, w.credCipher)
	registerSSHCredentialRoutes(w.r, w.sshCredentialHandler)

	// --- Agent token management (distributed phase) ---
	// CRUD for discovery-agent bearer tokens, gated by CapAgentManage
	// (admin-only capability). The ingestion endpoint (/agents/report below)
	// authenticates via RequireAgentToken against this table; this block is the
	// management surface.
	w.agentNetworkStore = agentnetworks.NewStore(w.dbConn)
	if err := agentnetworks.EnsureSchema(context.Background(), w.dbConn); err != nil {
		slog.Warn("multi-network agent grants unavailable; continuing single-network", "error", err)
		w.agentNetworkStore = nil
	}
	middleware.SetAgentNetworkStore(w.agentNetworkStore)
	w.agentAdminHandler = handler.NewAgentAdminHandler(w.scanQueries, service.NewAgentTokenService(w.scanQueries))
	w.agentAdminHandler.SetNetworkStore(w.agentNetworkStore)
	registerAgentTokenRoutes(w.r, w.agentAdminHandler, handler.NewAgentNetworksHandler(w.agentNetworkStore))

	// --- Agent ingestion (distributed phase) ---
	// The report endpoint is the center-side counterpart to an agent's reporter:
	// remote agents POST their scan results here. Auth is the machine-to-machine
	// RequireAgentToken path (NOT the admin/user JWT above), the agent's token
	// binds the request to an agent_id + network_id, and every reported device is
	// tagged with that network so multi-LAN data coexists without collision.
	// Routed on the top-level mux (separate from /agents/tokens) so the two auth
	// regimes don't interfere. agentCmdSvc is constructed above (before the
	// scheduler) so the ScanFunc dispatcher can share the same instance.
	w.agentReportHandler = handler.NewAgentReportHandler(w.scanRunner, w.scanQueries, w.dbConn, w.agentCmdSvc)
	w.agentReportHandler.SetNetworkStore(w.agentNetworkStore)
	w.agentCommandHandler = handler.NewAgentCommandHandler(w.scanQueries, w.agentCmdSvc, w.auditRepo)
	if w.wakeSvc != nil {
		w.agentCommandHandler.SetWakeObserver(w.wakeSvc)
	}
	w.agentUpdateHandler = handler.NewAgentUpdateHandler(w.agentUpdateSvc, w.auditRepo)
	w.agentCommandHandler.SetUpdateService(w.agentUpdateSvc)
	// fpManagedDir resolved above (engine construction) per the shared
	// fingerprint_path > managed > embedded precedence.
	w.agentFingerprintsHandler = handler.NewAgentFingerprintsHandler(w.cfg.Scanner.FingerprintPath, w.fpManagedDir, slog.Default())
	// Agent-side egress/path reporting (#718/#719): same agent-token regime,
	// probe_ext.db side store (probeExtSvc built above in the probe block).
	w.agentEgressReportHandler = handler.NewAgentEgressReportHandler(w.probeExtSvc)
	w.agentPathReportHandler = handler.NewAgentPathReportHandler(w.probeExtSvc)
	registerAgentRoutes(w.r, w.agentReportHandler, w.agentProbeReportHandler, w.agentEgressReportHandler, w.agentPathReportHandler, w.agentCommandHandler, w.agentFingerprintsHandler, w.agentUpdateHandler)
	registerAgentUpdateRoutes(w.r, w.agentUpdateHandler)
	w.fingerprintAdminHandler = handler.NewFingerprintAdminHandler(w.v2Engine, w.cfg.Scanner.FingerprintPath, w.fpManagedDir, w.cfg.Scanner.FingerprintUpstreamURL, w.scanQueries, w.auditRepo)
	registerFingerprintAdminRoutes(w.r, w.fingerprintAdminHandler)

	registerIterationRoutes(w.r, w.dbConn, w.scopeResolver, func() string {
		if w.v2Engine == nil {
			return ""
		}
		rev, _ := w.v2Engine.CorpusFacts()
		return rev
	}, w.agentUpdateSvc)

	registerAgentCommandAdminRoutes(w.r, w.agentCommandHandler)

	// --- Wake-on-LAN action surface (manual + scheduled) ---
	// Registered after the agent command service because the agent sender
	// closes over it; the route group itself is independent of scan routes.
	if w.wakeSvc != nil {
		registerWakeRoutes(w.r, w.scopeResolver, w.dbConn, handler.NewWakeHandler(w.wakeSvc))
	}

	// --- Change history query (Phase 3) ---
	// GET /api/v1/changes returns the device_added/changed/lost event stream
	// written by the change-detection engine. Auth-gated (any logged-in user);
	// filterable by network_id / change_type / entity_type. This is the
	// queryable view on top of change_log; the in-process Watcher (changeWatcher
	// above) is the foundation for a future /watch SSE push endpoint.
	w.changeLogHandler = handler.NewChangeLogHandler(w.scanQueries, w.dbConn)
	w.changeWatchHandler = handler.NewChangeWatchHandler(w.changeWatcher, slog.Default())
	registerChangeRoutes(w.r, w.scopeResolver, w.changeLogHandler, w.changeWatchHandler)

	registerDiscoveryRoutes(w.r, w.discSvcForStatus)

	// --- Scanner background services (v2) ---
	// Retention sweeper prunes all high-volume detail tables (heartbeat_results,
	// scan_results, scan_task_runs, audit_logs, notification_log,
	// service_evidence) on a single ticker, each with its own retention window.
	// Defaults & scanner.retention_days back-compat are applied in
	// config.normalizeRetention, so cfg.Retention is fully populated here.
	w.cleanupSvc = scannerv2cleanup.New(w.scanQueries, w.hbStore.Queries(), w.hbStore.DB(), w.dbConn, w.probeExtStore.Conn(), w.cfg.Retention)
	w.cleanupSvc.Start(context.Background())

	// Asset-archive lifecycle engine (#663): offline devices are archived
	// (row + history preserved) instead of physically deleted; continuous
	// online past the restore threshold returns an asset to the live library.
	// The settings-center overlay (archive.engine) is re-read each tick, so
	// runtime threshold edits apply without a restart.
	w.archiveSvc = archive.New(w.scanQueries, w.cfg.Archive, slog.Default())
	if w.settingsSvc != nil {
		w.archiveSvc.SetSettingsSource(w.settingsSvc)
	}
	w.archiveSvc.Start(context.Background())

	// Archive API surface (#666): list + dossier + manual actions.
	w.archiveHandler = handler.NewArchiveHandler(w.archiveSvc)
	registerArchiveRoutes(w.r, w.scopeResolver, w.archiveHandler)
	registerArchiveActionRoutes(w.r, w.scopeResolver, w.dbConn, w.archiveHandler)

	// Config-backup sweep (#137): fetches running-configs over SSH for devices
	// with a bound SSH credential. Opt-in (scanner.config_backup.enabled), needs
	// security.master_key + bound creds to do anything useful.

	if w.cfg.Scanner.ConfigBackup.Enabled {
		sshResolver := sshcred.New(w.dbConn, w.credCipher)
		w.configBackupSvc = scannerv2configbackup.New(
			w.dbConn, w.scanQueries, sshResolver, w.changeRecorder, scannerv2configbackup.FetchConfig,
			time.Duration(w.cfg.Scanner.ConfigBackup.Interval)*time.Second,
			time.Duration(w.cfg.Scanner.ConfigBackup.Timeout)*time.Second,
			slog.Default(),
		)
		w.configBackupSvc.Start(context.Background())
		slog.Info("config-backup sweep started",
			"interval_s", w.cfg.Scanner.ConfigBackup.Interval, "timeout_s", w.cfg.Scanner.ConfigBackup.Timeout)
	}

	if w.scanScheduler != nil {
		w.scanScheduler.Start(context.Background())
	}

	// Probe engine (拨测): interval scheduler for external targets. Re-reads
	// enabled targets every tick, so no notify wiring from the CRUD service.
	w.probeEngine.Start(context.Background())
	registerAuditLogRoutes(w.r, w.auditHandler, w.exportHandler)

	// Device system routes
	w.deviceSystemRepo = service.NewDeviceSystemRepository(w.dbConn)
	w.deviceSystemSvc = service.NewDeviceSystemService(w.deviceSystemRepo)
	w.deviceSystemHandler = handler.NewDeviceSystemHandler(w.deviceSystemSvc)
	registerDeviceSystemRoutes(w.r, w.scopeResolver, w.dbConn, w.deviceSystemHandler)

	registerDeviceNeighborRoutes(w.r, w.scopeResolver, w.dbConn, w.neighborHandler)
	registerDeviceSpeaksRoutes(w.r, w.scopeResolver, w.dbConn, w.speaksHandler)
	registerDeviceSightingsRoutes(w.r, w.scopeResolver, w.dbConn, w.sightingsHandler)
	registerDeviceInterfacesRoutes(w.r, w.scopeResolver, w.dbConn, w.interfacesHandler)

	// Per-device network-anomaly diagnosis (#761): read-only verdict over the
	// persisted sightings/snapshot/change facts. Classification lives in the
	// diagnostics service; any logged-in user may read.
	w.diagnosisHandler = handler.NewDeviceDiagnosisHandler(diagnostics.NewService(w.dbConn))
	registerDeviceDiagnosisRoutes(w.r, w.scopeResolver, w.dbConn, w.diagnosisHandler)

	// Identity review (#781): batch candidate detection + per-device evidence
	// projection. Read-only; no automatic merge/split writes.
	w.identityHandler = handler.NewIdentityHandler(identitysvc.NewService(w.dbConn))
	registerIdentityRoutes(w.r, w.scopeResolver, w.identityHandler)
	registerDeviceIdentityRoutes(w.r, w.scopeResolver, w.dbConn, w.identityHandler)

	registerDeviceCertificateRoutes(w.r, w.scopeResolver, w.dbConn, w.tlsCertHandler)

	registerDeviceConfigRoutes(w.r, w.scopeResolver, w.dbConn, w.deviceConfigHandler)

	registerTopologyRoutes(w.r, w.scopeResolver, w.topologyHandler)

	registerSubnetRoutes(w.r, w.scopeResolver, w.subnetHandler)

	// Document routes
	w.uploadPath = w.cfg.Storage.UploadPath
	if w.uploadPath == "" {
		w.uploadPath = "./data/uploads"
	}
	w.maxFileSize = w.cfg.Storage.MaxFileSize
	if w.maxFileSize <= 0 {
		w.maxFileSize = 10485760
	}
	w.uploadSvc = service.NewUploadService(w.uploadPath, w.maxFileSize)
	w.docSvc = service.NewDocumentService(w.dbConn, w.uploadSvc)
	w.docHandler = handler.NewDocumentHandler(w.docSvc, w.uploadPath, w.auditRepo)
	registerDocumentRoutes(w.r, w.docHandler)

	// Heartbeat routes
}

func (w *routerWiring) phasePublicAndStartup() {
	go w.heartbeatSvc.Start(context.Background())
	w.heartbeatHandler = handler.NewHeartbeatHandler(w.heartbeatSvc)

	registerDeviceHeartbeatRoutes(w.r, w.scopeResolver, w.dbConn, w.exportHandler, w.heartbeatHandler)
	// Fingerprint coverage report + rule-draft generation (#282). Read-only
	// analytics over scan_attributes + collected evidence; the draft POST is
	// a pure computation (returns YAML text, persists nothing).
	w.fingerprintSvc = service.NewFingerprintReportService(db.New(w.dbConn), w.dbConn)
	w.fingerprintHandler = handler.NewFingerprintHandler(w.fingerprintSvc)
	registerFingerprintRoutes(w.r, w.scopeResolver, w.fingerprintHandler, w.copilotHandler)

	// Dashboard routes
	w.dashSvc = service.NewDashboardService(w.dbConn, w.cfg)
	w.dashHandler = handler.NewDashboardHandler(w.dashSvc)
	registerDashboardRoutes(w.r, w.scopeResolver, w.dashHandler)

	// Remote TSDB (Prometheus/VictoriaMetrics) metrics source: the
	// Web-managed settings-center entry + the per-device node_exporter chart
	// proxy. Resolution: settings overlay (Web) > yaml dashboard.prometheus_url
	// (legacy). Secrets seal under the shared master_key cipher; nil cipher
	// (no master key) stores them plainly marked, auth still works.
	w.metricsSourceSvc = service.NewMetricsSourceService(w.settingsSvc, w.credCipher, w.cfg.Dashboard)
	w.metricsSourceHandler = handler.NewMetricsSourceHandler(w.metricsSourceSvc, w.dbConn)
	registerMetricsSourceRoutes(w.r, w.metricsSourceHandler)
	registerDeviceMetricsRoutes(w.r, w.scopeResolver, w.dbConn, w.metricsSourceHandler)

	// Export & integration center: the management surface around the public
	// /sd discovery endpoint (overview/candidates/confirm) plus one-shot
	// config exports (SSH/Zabbix/NetBox). Capability-gated like the settings
	// center; the public /sd route itself stays below (unauthenticated).
	w.exportCenterHandler = handler.NewExportCenterHandler(w.dbConn, w.dbConn)
	registerExportCenterRoutes(w.r, w.exportCenterHandler, w.scopeResolver)

	// Agent update background loops: upstream manifest refresh (if configured)
	// and desired-version convergence. Cancelled + awaited before DB close.
	w.agentUpdateCtx, w.agentUpdateCancel = context.WithCancel(context.Background())
	if w.agentUpdateManager != nil {
		w.agentUpdateWG.Add(1)
		go func() {
			defer w.agentUpdateWG.Done()
			w.agentUpdateManager.RefreshLoop(w.agentUpdateCtx, 6*time.Hour)
		}()
	}
	if w.agentUpdateSvc != nil {
		w.agentUpdateWG.Add(1)
		go func() {
			defer w.agentUpdateWG.Done()
			w.agentUpdateSvc.RunLoop(w.agentUpdateCtx, 30*time.Second)
		}()
	}

	// Device-Document linking routes
	w.linkHandler = handler.NewLinkHandler(w.dbConn, w.auditRepo)
	registerDeviceDocumentRoutes(w.r, w.scopeResolver, w.dbConn, w.linkHandler)

	// Notification service, dispatcher, and handler
	w.notificationSvc = service.NewNotificationService(db.New(w.notifyDB))
	w.notificationDispatcher = notification.NewDispatcher(db.New(w.notifyDB), nil).
		WithRetryWindow(time.Duration(w.cfg.Notify.RetryWindowMinutes) * time.Minute)
	w.notificationDispatcher.Start(context.Background())
	w.notificationHandler = handler.NewNotificationHandler(w.notificationSvc, w.notificationDispatcher, w.auditRepo)

	// Notification rule engine (#139): subscribes to changedetect.Watcher and
	// dispatches matching rules via notificationDispatcher. Shares the same
	// changeWatcher singleton as the /changes/watch SSE handler (independent
	// subscriber channels). Started here; stopped in the shutdown cleanup below.
	w.ruleEngine = notification.NewRuleEngine(w.scanQueries, w.changeWatcher, w.notificationDispatcher, slog.Default())
	w.ruleEngine.Start(context.Background())

	// Agent liveness watcher: declares agent_offline/agent_recovered from
	// fleet last_report_at staleness through the same changeRecorder the rule
	// engine subscribes to (a dead agent = a blind network segment).
	w.agentWatcher = agentwatch.NewSweeper(db.New(w.dbConn), w.changeRecorder, slog.Default()).
		WithOfflineThreshold(w.cfg.AgentFleet.OfflineThresholdMinutes)
	w.agentWatcher.Start(context.Background())

	registerNotificationRoutes(w.r, w.notificationHandler)

	// Prometheus metrics + HTTP service discovery are PUBLIC: Prometheus
	// scrapes these endpoints without credentials, and they leak no secrets
	// (metrics are aggregate counters; SD exposes only device IPs/labels
	// that the scanner already published). Keep them out of RequireAuth/Admin.
	// prometheus.metrics_path (#239): previously defined in config but the
	// mount was hard-coded, silently ignoring the setting. Fall back to the
	// default for empty/malformed values (must be an absolute path).
	w.metricsPath = w.cfg.Prometheus.MetricsPath
	if w.metricsPath == "" || w.metricsPath[0] != '/' {
		w.metricsPath = "/metrics"
	}
	w.r.Handle(w.metricsPath, handler.MetricsHandler())
	w.sdHandler = handler.NewSDHandler(w.dbConn, w.deviceSystemRepo)
	w.r.Get("/sd", w.sdHandler.ServeHTTP)
	// Root-level /health alias (#571): external monitors, container probes and
	// load balancers conventionally probe /health. Without this route the SPA
	// catch-all below answered 200 + index HTML, so an API-down-but-SPA-up
	// process still looked healthy to anything probing the conventional path.
	// Serves the same JSON as /api/v1/health.
	w.r.Get("/health", handler.HealthHandler(w.dbConn))

	// Device gauges refresh on a 60s ticker (#333): they are Reset+Set
	// snapshots of DB state and seeding only at process start froze them at the
	// process-start snapshot, SQL-side cleanups and post-start discoveries
	// both drifted the counts until restart. Cancelled in the cleanup
	// closure below (before db.Close()).
	w.deviceMetricsCtx, w.deviceMetricsCancel = context.WithCancel(context.Background())
	go handler.StartDeviceMetricsRefresher(w.deviceMetricsCtx, w.dbConn, 60*time.Second)
	// SPA handler, serves embedded frontend
	// Existing gateway evidence must sit on the gateway row even when the
	// probe itself is off: startup repairs placement left by older selection.
	go runGatewayProfileReconcile(w.scanQueries, w.agentCmdSvc, slog.Default())
	// Refresh agent-fed gateway profiles on startup too (the settings
	// subscriber only fires on change).
	go runStartupAgentGatewayProbes(w.settingsSvc, w.scanQueries, w.agentCmdSvc, slog.Default())

	// Gateway profiles for center-managed networks: the agent command channel
	// cannot probe a network with no agent, but the center is a collector too.
	go runCenterGatewayProbes(w.cfg, w.settingsSvc, w.scanQueries, w.agentCmdSvc, slog.Default())

	w.spaHandler = handler.NewSPAHandler()
	w.r.Mount("/", w.spaHandler)

}
