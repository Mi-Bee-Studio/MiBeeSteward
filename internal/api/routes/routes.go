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
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/changedetect"
	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/dbopen"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/agentnetworks"
	"mibee-steward/internal/service/agentwatch"
	"mibee-steward/internal/service/archive"
	"mibee-steward/internal/service/copilot"
	"mibee-steward/internal/service/demoseed"
	"mibee-steward/internal/service/diagnostics"
	"mibee-steward/internal/service/discovery"
	"mibee-steward/internal/service/flows"
	identitysvc "mibee-steward/internal/service/identity"
	"mibee-steward/internal/service/listenwatch"
	"mibee-steward/internal/service/notification"
	scannerv2peer "mibee-steward/internal/service/peer"
	"mibee-steward/internal/service/probeext"
	probetarget "mibee-steward/internal/service/probetarget"
	scannerv2 "mibee-steward/internal/service/scannerv2"
	scannerv2cleanup "mibee-steward/internal/service/scannerv2/cleanup"
	scannerv2configbackup "mibee-steward/internal/service/scannerv2/configbackup"
	scannerv2discovery "mibee-steward/internal/service/scannerv2/discovery"
	scannerv2ebpf "mibee-steward/internal/service/scannerv2/ebpf"
	scannerv2engine "mibee-steward/internal/service/scannerv2/engine"
	scannerv2probe "mibee-steward/internal/service/scannerv2/probe"
	scannerv2reconcile "mibee-steward/internal/service/scannerv2/reconcile"
	scannerv2runner "mibee-steward/internal/service/scannerv2/runner"
	scannerv2scheduler "mibee-steward/internal/service/scannerv2/scheduler"
	"mibee-steward/internal/service/scannerv2/sshcred"
	scannerv2store "mibee-steward/internal/service/scannerv2/store"
	scannerv2task "mibee-steward/internal/service/scannerv2/taskservice"
	"mibee-steward/internal/service/snmptrap"
	"mibee-steward/internal/service/tags"
	"mibee-steward/internal/service/workerutil"
	"mibee-steward/internal/version"
	"mibee-steward/internal/wake"
)

// NewRouter creates and returns the main HTTP router with all routes registered.
// It requires the database connection and configuration to set up auth and user routes.

func NewRouter(dbConn *sql.DB, cfg *config.Config) (http.Handler, *service.HeartbeatService, func()) {
	r := chi.NewMux()

	// Initialize JWT auth
	middleware.SetJWTAuth(cfg.Auth.JWTSecret)
	// Initialize token blacklist for JWT revocation. Entries expire lazily
	// on read, no cleanup goroutine to leak per NewRouter call.
	tokenBlacklist := service.NewTokenBlacklist()
	middleware.SetTokenBlacklist(tokenBlacklist)

	// Parse token expiry, default to 24h
	expiry := 24 * time.Hour
	if cfg.Auth.TokenExpiry != "" {
		if d, err := time.ParseDuration(cfg.Auth.TokenExpiry); err == nil {
			expiry = d
		}
	}

	// Settings-center overlay (system_settings): runtime-editable settings
	// resolved overlay > YAML > defaults by the services that consume them.
	// A load failure degrades to config-only (writes 503) rather than taking
	// the whole center down.
	settingsSvc, err := service.NewSettingsService(dbConn)
	if err != nil {
		slog.Warn("settings overlay unavailable; continuing with config-only settings", "error", err)
		settingsSvc = nil
	}

	// User service and handler
	userSvc := service.NewUserService(dbConn, cfg.Auth.JWTSecret, expiry, cfg.Auth.PasswordPolicy)

	// Session-epoch source (#357): the Authenticator rejects tokens whose `tv`
	// claim lags the user's current token_version (bumped on password change).
	middleware.SetTokenVersionSource(userSvc.TokenVersion)
	userSvc.SetLockoutPolicy(cfg.Auth.Lockout)
	if settingsSvc != nil {
		userSvc.SetSettingsSource(settingsSvc)
	}
	// Audit logging
	// SQLITE_BUSY governance (#267): each hot write path gets its own
	// dbopen.BusyRetry wrapper, bounded retry with backoff plus the
	// mibee_sqlite_busy_total{path} counter. Paths that share dbConn below
	// construct their queries from these wrapped handles.
	scannerDB := dbopen.WrapBusyRetry(dbConn, "scanner")
	auditDB := dbopen.WrapBusyRetry(dbConn, "audit")
	probeDB := dbopen.WrapBusyRetry(dbConn, "probe")
	notifyDB := dbopen.WrapBusyRetry(dbConn, "notification")

	// Subnet hygiene: drop observed-subnet rows that cannot describe a segment
	// of their network (host routes, foreign interfaces from multi-homed
	// agents). Ingest filters new rows; this heals databases written before
	// the filter existed. Idempotent.
	if n := PruneInvalidSubnets(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("subnet hygiene: pruned invalid observed subnets", "rows", n)
	}
	// Device hygiene: migrate legacy un-attributed (no-cidr "default" pool)
	// devices into the network whose cidr contains their address, archiving the
	// MAC-less agent twin that occupies the slot. Runtime adoption handles live
	// reports; this heals rows that are offline at upgrade time.
	if moved, merged := ReconcileUnattributedDevices(context.Background(), dbConn, slog.Default()); moved > 0 {
		slog.Info("device hygiene: migrated unattributed devices", "moved", moved, "placeholders_merged", merged)
	}
	if n := EnsureICMPHeartbeats(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("device hygiene: added missing ICMP heartbeat configs", "rows", n)
	}
	if n := HealProtocolDeviceTypes(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("device hygiene: promoted protocol-evidenced device types", "rows", n)
	}
	if n := HealStaleMACIdentity(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("device hygiene: healed stale MAC-derived identity", "rows", n)
	}
	if n := DemoteParkedDevices(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("device hygiene: demoted parked devices to offline", "rows", n)
	}
	if n := PruneSupersededParkedDevices(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("device hygiene: archived superseded parked devices", "rows", n)
	}
	if n := PruneHistoricalJunk(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("device hygiene: archived historical scan artifacts", "rows", n)
	}
	if n := PruneStaleAgentStatus(context.Background(), dbConn, slog.Default()); n > 0 {
		slog.Info("fleet hygiene: pruned stale agent status rows", "rows", n)
	}

	auditRepo := service.NewAuditRepository(auditDB)

	userHandler := handler.NewUserHandler(userSvc, cfg, auditRepo, tokenBlacklist)

	// TOTP service and handler
	totpSvc := service.NewTOTPService(dbConn, auditRepo)
	userSvc.SetTOTPService(totpSvc)
	totpHandler := handler.NewTOTPHandler(totpSvc, userSvc, cfg, auditRepo)

	// Audit service and handler
	auditSvc := service.NewAuditService(dbConn)
	auditHandler := handler.NewAuditHandler(auditSvc)

	// Batch service and handler
	batchSvc := service.NewBatchService(dbConn, auditRepo)
	batchHandler := handler.NewBatchHandler(batchSvc)

	// NOTE: export handler is constructed after the heartbeat store opens below,
	// so heartbeat-results export can read from the dedicated store. See comment there.
	// Rate limiters
	loginRate := cfg.RateLimit.LoginPerMinute
	if loginRate <= 0 {
		loginRate = 10
	}
	globalRate := cfg.RateLimit.GlobalPerMinute
	if globalRate <= 0 {
		globalRate = 100
	}
	loginLimiter := middleware.NewRateLimiter(loginRate/60.0, int(loginRate))
	globalLimiter := middleware.NewRateLimiter(globalRate/60.0, int(globalRate))
	scanRate := cfg.RateLimit.ScanPerMinute
	if scanRate <= 0 {
		scanRate = 10
	}
	scanLimiter := middleware.NewScanRateLimiter(int(scanRate))

	// Middleware chain: RequestID → RealIP → Logging → Metrics → Recoverer → SecurityHeaders
	r.Use(chimw.RequestID)
	// RealIP is trusted-proxy-aware: X-Forwarded-For is honored ONLY when the
	// TCP peer is in server.trusted_proxies (default empty = trust no proxy,
	// use the TCP peer as the client, safe for direct exposure). Deploy behind
	// nginx and set trusted_proxies to the proxy's source range (#133).
	r.Use(middleware.RealIP(middleware.ParseCIDRs(cfg.Server.TrustedProxies)))
	r.Use(middleware.Logging)
	r.Use(middleware.Metrics)
	r.Use(chimw.Recoverer)
	r.Use(middleware.CORS(cfg.CORS.AllowedOrigins))
	r.Use(middleware.SecurityHeaders(cfg.Server.FrameAncestors))
	r.Use(middleware.CSRF)
	r.Use(globalLimiter.Middleware)

	// API routes (public: health, login, metrics, sd, demo status)
	r.Get("/api/v1/health", handler.HealthHandler(dbConn))

	// Demo mode (#285): on an EMPTY database the first boot seeds the
	// fictional inventory (RFC 5737 TEST-NET ranges only, never a real
	// network) and an activity ticker keeps the dashboard moving. /demo/status
	// is public so the SPA can show the banner pre-login; wiping is admin.
	// Local (not package-global) so a second NewRouter can't overwrite and
	// orphan the first instance's activity goroutine.
	var demoActivity *demoseed.Activity
	if cfg.Server.DemoMode {
		if demoseed.IsDemoEmpty(dbConn) {
			if err := demoseed.Seed(context.Background(), dbConn, slog.Default()); err != nil {
				slog.Warn("demo seed failed", "error", err)
			}
		} else {
			slog.Info("demo mode active; database not empty, skipping seed")
		}
		demoActivity = demoseed.StartActivity(dbConn, slog.Default())
		r.Get("/api/v1/demo/status", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"demo": true}`))
		})
		r.With(middleware.RequireCapability(domain.CapDeviceWrite)).Post("/api/v1/demo/wipe", func(w http.ResponseWriter, req *http.Request) {
			if err := demoseed.Wipe(req.Context(), dbConn); err != nil {
				handler.Error(w, http.StatusInternalServerError, "failed to wipe demo data")
				return
			}
			handler.Success(w, map[string]string{"message": "demo data wiped; scan a real subnet to populate the inventory"})
		})
		slog.Info("demo mode enabled: fictional inventory seeded, activity ticker running")
	}

	registerAuthRoutes(r, loginLimiter, userHandler, totpHandler)

	// fnOS desktop entry (see UserHandler.GatewayLaunch): the NAS gateway
	// forwards /app/mibee-steward here. Registered before the SPA catch-all;
	// on the TCP listener there is no gateway identity, so it just redirects
	// to /login.
	r.Get("/app/mibee-steward", userHandler.GatewayLaunch)
	r.Get("/app/mibee-steward/*", userHandler.GatewayLaunch)

	// Object-level network scope resolver (#138 Phase 2). Resolves a user's
	// granted network set (closed mode) or Global (admin / open mode). Consumed
	// by NetworkScope (injects scope into context), the device query paths, and
	// the network-grant management handler (Phase 3, for cache invalidation).
	scopeResolver := scoperesolver.New(dbConn, domain.ScopeMode(cfg.RBAC.ScopeDefault))
	// Network-grant management handler (#138 Phase 3): admin assigns/removes a
	// user's network scope. CapUserManage = admin-only. The handler invalidates
	// the scope resolver cache per affected user so changes apply immediately.
	networkGrantHandler := handler.NewNetworkGrantHandler(dbConn, scopeResolver)

	registerUserRoutes(r, userHandler, batchHandler, networkGrantHandler)

	// Settings center: runtime-editable configuration overlay (auth password
	// policy + login lockout today; engine knobs subscribe later). Writes are
	// admin-only (CapUserManage) and land in system_settings, effective on
	// the next validation/login, no restart. /system is read-only instance
	// info for every signed-in role.
	settingsHandler := handler.NewSettingsHandler(settingsSvc, userSvc, cfg, auditRepo)
	copilotSvc := copilot.NewService(dbConn, cfg.Copilot, settingsSvc)
	copilotHandler := handler.NewCopilotHandler(copilotSvc, settingsSvc, auditRepo)
	registerSettingsRoutes(r, settingsHandler, copilotHandler)
	registerCopilotRoutes(r, scopeResolver, dbConn, copilotHandler)
	// Heartbeat service + its dedicated time-series store. heartbeat_results
	// lives in a separate SQLite file (data/heartbeat.db) so its high write
	// volume (~270k rows/day) doesn't contend with the main DB's CRUD writers.
	heartbeatDBPath := heartbeatDBPathFor(cfg)
	hbStore, err := service.OpenHeartbeatStore(heartbeatDBPath)
	if err != nil {
		slog.Error("failed to open heartbeat store", "path", heartbeatDBPath, "error", err)
		os.Exit(1)
	}
	heartbeatSvc := service.NewHeartbeatService(dbConn, hbStore, cfg)

	// Export handler, bound to the main DB for devices/audit, and to the
	// dedicated heartbeat store for heartbeat_results (which lives in
	// heartbeat.db after the time-series split; the main DB's copy is stale).
	exportHandler := handler.NewExportHandler(service.NewExportService(db.New(dbConn), hbStore.Queries(), dbConn))

	// Device routes
	deviceRepo := service.NewDeviceRepository(dbConn)
	deviceSvc := service.NewDeviceService(deviceRepo, heartbeatSvc)
	deviceHandler := handler.NewDeviceHandler(deviceSvc)
	registerDeviceRoutes(r, exportHandler, deviceHandler, batchHandler, scopeResolver, dbConn)

	// Tag dictionary (#665): seed the built-ins idempotently, then register
	// the dictionary + per-device assignment surface. Device rows get their
	// dictionary_tags enrichment through the same service.
	tagSvc := tags.New(db.New(dbConn))
	if err := tagSvc.SeedBuiltins(context.Background()); err != nil {
		slog.Warn("tag seed failed (continuing)", "error", err)
	}
	deviceHandler.SetTagFiller(tagSvc)
	tagHandler := handler.NewTagHandler(tagSvc)
	registerTagRoutes(r, tagHandler)
	registerDeviceTagRoutes(r, scopeResolver, dbConn, tagHandler)
	// Scanner routes (v2 engine)
	scanQueries := db.New(dbConn)
	// Wire the DB querier for agent-token verification (RequireAgentToken). Done
	// here so the ingestion routes (registered below) can authenticate agents.
	middleware.SetAgentQueries(scanQueries)

	// Network registry, feeds the device-list + change-history network filters
	// and the Networks admin page. Read (List) is any logged-in user; create/
	// update/delete require CapNetworkManage (admin-only capability).
	networkSvc := service.NewNetworkService(scanQueries, dbConn)
	networkHandler := handler.NewNetworkHandler(scanQueries, networkSvc)
	registerNetworkRoutes(r, networkHandler)

	// L2 topology, neighbors per device (detail page) + the whole-network
	// topology graph (nodes + edges). Read-only; any logged-in user.
	neighborHandler := handler.NewNeighborHandler(scanQueries)
	speaksHandler := handler.NewDeviceSpeaksHandler(scanQueries)
	sightingsHandler := handler.NewDeviceSightingsHandler(scanQueries)
	interfacesHandler := handler.NewDeviceInterfacesHandler(scanQueries)
	topologyHandler := handler.NewTopologyHandler(scanQueries)
	// Observed subnets (CIDR/gateway/VLAN linkage written by scan finalize).
	// Read-only; any logged-in user. Same *db.Queries as the neighbors
	// handler (#503).
	subnetHandler := handler.NewSubnetHandler(scanQueries)
	// TLS certificates per device (detail page TLS sub-panel + Modal). Read-only;
	// any logged-in user. Same *db.Queries as the neighbors handler.
	tlsCertHandler := handler.NewTLSCertHandler(scanQueries)
	// Versioned running-config history per device (detail page "Config History"
	// tab, #137). Read-only; any logged-in user. The write path is the background
	// configbackup.Service; this handler only reads device_configs.
	deviceConfigHandler := handler.NewDeviceConfigHandler(scanQueries)

	// Resolve this instance's network identity (networks.id) so discovered
	// devices can be tagged with their origin. Done here (not in migrations)
	// because the value comes from config `network.name`.
	networkID := resolveNetworkID(dbConn, cfg)

	// Construct the v2 engine: probes/classifiers/handlers + persistence + eBPF observer.
	// Port spec: prefer the configured default_ports (config.yaml
	// scanner.pipeline_defaults.default_ports) and fall back to the v2 default
	// set if unset. The default set covers web/admin + cameras + prometheus +
	// databases + mail + remote-access so the common inventory cases are caught
	// out of the box.
	scannerPortSpec := cfg.Scanner.PipelineDefaults.DefaultPorts
	if scannerPortSpec == "" {
		scannerPortSpec = config.DefaultScanPortSpec
	}
	// Fingerprint corpus management: the managed dir is where web-uploaded
	// corpora live (scanner.fingerprint_managed_dir, derived from the
	// database directory when unset). Load precedence everywhere (engine
	// startup, distribution endpoint, admin view): fingerprint_path >
	// managed > embedded. Computed here so the engine gets it too — without
	// it a restart would silently drop the web-managed corpus.
	fpManagedDir := cfg.Scanner.FingerprintManagedDir
	if fpManagedDir == "" {
		fpManagedDir = filepath.Join(filepath.Dir(cfg.Database.SQLite.Path), "fingerprints")
	}

	// SNMPv3 credential resolver (issue #135). Build the AES-GCM cipher from
	// security.master_key, then a resolver that decrypts credential rows on
	// demand. When the master key is unset/invalid, credResolver is nil and the
	// engine falls back to the v1/v2c community path (existing deployments keep
	// working). The handler layer also gets these for the credential CRUD API.
	credCipher, credResolver := buildCredentialCipher(dbConn, cfg)

	// Passive-discovery seed evidence (#377): the discovery service (created
	// below, the engine is also its identify target, hence the late binding)
	// caches overheard hostnames/mDNS/SSDP announcements; every scan pulls
	// them as seed evidence ahead of classification, so the fingerprint rules
	// see the passive channel even when active queries go unanswered.
	var discSvcRef *scannerv2discovery.Service
	seedFromPassive := func(ip string) []scannerv2.Evidence {
		if discSvcRef == nil {
			return nil
		}
		return discSvcRef.EvidenceFor(ip)
	}

	v2Engine, engineErr := scannerv2engine.NewEngine(dbConn, scannerv2engine.Config{
		PortSpec:              scannerPortSpec,
		MaxConcurrentHosts:    cfg.Scanner.MaxConcurrentHosts,
		AllowReservedTargets:  cfg.Scanner.AllowReservedTargets,
		MaxConcurrentScans:    cfg.Scanner.MaxConcurrentScans,
		PerHostTimeout:        time.Duration(cfg.Scanner.DefaultTimeout) * time.Second,
		PerProbeTimeout:       time.Duration(cfg.Scanner.PerProbeTimeout) * time.Second,
		PersistRawEvidence:    cfg.Scanner.PersistRawEvidence,
		SeedEvidence:          seedFromPassive,
		OUIPath:               cfg.Scanner.OUIPath,
		FingerprintPath:       cfg.Scanner.FingerprintPath,
		FingerprintManagedDir: fpManagedDir,
		SNMPCommunity:         cfg.Scanner.SNMPCommunity,
		CredResolver:          credResolver,
		RouterARP: scannerv2probe.RouterARPConfig{
			Routers:   cfg.Scanner.RouterARP.Routers,
			Community: routerCommunity(cfg.Scanner),
			Timeout:   time.Duration(routerTimeout(cfg.Scanner)) * time.Second,
		},
		RDNS: scannerv2probe.RDNSConfig{
			DNSServers: cfg.Scanner.RDNS.DNSServers,
			Timeout:    time.Duration(rdnsTimeout(cfg.Scanner)) * time.Second,
		},
		MDNS: scannerv2probe.MDNSConfig{
			UnicastQueries: cfg.Scanner.MDNS.UnicastQueries,
		},
		HeartbeatInterval: cfg.Heartbeat.DefaultInterval,
		HeartbeatTimeout:  cfg.Heartbeat.Timeout,
		NetworkID:         networkID,
		EBPF: scannerv2ebpf.Config{
			Enabled:    cfg.Scanner.EBPF.Enabled,
			Interfaces: cfg.Scanner.EBPF.Interfaces,
			Flows: scannerv2ebpf.FlowExporterConfig{
				ExportIntervalSec: cfg.Scanner.EBPF.Flows.ExportIntervalSec,
				MapEntries:        cfg.Scanner.EBPF.Flows.MapEntries,
			},
		},
	}, slog.Default())
	if engineErr != nil {
		slog.Error("failed to init scannerv2 engine", "error", engineErr)
	}

	// Runner: connects the engine to run/result persistence + the device bridge.
	scanRunner := scannerv2runner.New(v2Engine, scanQueries, scannerDB, heartbeatSvc, networkID, slog.Default())
	scanRunner.SetRepo(v2Engine.Repository)                // device-identity upsert (ResolveDeviceIdentity / ApplyDeviceIdentity)
	scanRunner.SetLostThreshold(cfg.Scanner.LostThreshold) // scanner.lost_threshold (default 2; <=0 keeps default)
	// Local anchor (#522), startup pass: fill the center's own interface MACs
	// into its device rows so MAC-keyed neighbor sources (LLDP/CDP frames,
	// hostapd edges) find their local anchor immediately after an upgrade,
	// without waiting for the first scan. The per-scan finalize repeats it.
	scanRunner.AnchorLocalInterfaces(context.Background())

	// Change detection (Phase 3): the center records device_added/changed/lost
	// events to change_log + pushes in-process Watcher subscribers. The agent
	// does NOT set this (change detection is a center concern; agents only
	// forward raw HostReports). The watcher is the foundation for a future
	// /watch SSE endpoint (Step 4 exposes a query API on top of change_log).
	changeWatcher := changedetect.NewWatcher(slog.Default())
	// Cooldown dedup: a device_changed/device_recovered for the same device
	// within 15 minutes is suppressed (the devices row already reflects the
	// current state; change_log records transitions, not every observation).
	// device_added/device_lost are never throttled. See changedetect.DBRecorder.
	changeRecorder := changedetect.NewDBRecorder(scanQueries, changeWatcher, 15*time.Minute, slog.Default())
	scanRunner.SetChangeRecorder(changeRecorder)

	// Lease sweeper: background expiration of agent-managed devices whose
	// snapshots have gone stale (the agent stopped reporting them). This
	// replaces the per-report DetectLost that used to run on every agent POST
	// (O(whole network) each time). Center-only; scope is agent networks
	// (networks.agent_id non-empty), the center's own network keeps using
	// the local-scan DetectLost path + heartbeat. Stopped in the cleanup
	// closure below before db.Close().
	// The lease TTL must cover the scan cadence, not the agent's 30s status
	// heartbeat: a scan-origin report is the only batch that refreshes leases,
	// and the default cadence is 10m. A 5m TTL marked every agent-managed
	// device offline between scans (field-found 2026-12-14: lan-62 oscillated
	// 27 online → 0 → 47 every cycle, and the network-center looked broken).
	// 20m tolerates two missed scans; an explicit
	// scanner.agent_lease_ttl still wins.
	leaseTTL := parseDurationOrDefault(cfg.Scanner.AgentLeaseTTL, 20*time.Minute)
	leaseSweepInterval := parseDurationOrDefault(cfg.Scanner.LeaseSweepInterval, 60*time.Second)
	leaseSweepCtx, leaseSweepCancel := context.WithCancel(context.Background())
	leaseSweeper := scannerv2runner.NewLeaseSweeper(scanRunner, leaseSweepInterval, leaseTTL, slog.Default())
	leaseSweeper.Start(leaseSweepCtx)

	// Network-attribution reconciliation (issue #19 Layer 3): a slow background
	// audit that detects devices whose IP has drifted outside their stamped
	// network's CIDR. This is the bottom-line defense, it catches drift the
	// Layer 1 (dispatch) + Layer 2 (ingestion) boundary checks miss (e.g. a
	// network without a cidr, or a future code path that bypasses them).
	// Detect-and-report only; correction stays a human decision (Layer 4).
	// Center-only; stopped in the cleanup closure below before db.Close().
	reconcileInterval := parseDurationOrDefault(cfg.Scanner.ReconcileInterval, time.Hour)
	reconcileCtx, reconcileCancel := context.WithCancel(context.Background())
	reconciler := scannerv2reconcile.New(dbConn, reconcileInterval, prometheus.DefaultRegisterer, slog.Default())
	reconciler.Start(reconcileCtx)

	// host_services uuid backfill (#612): RecordServices resolves device_uuid
	// at write time, but rows written before their device row existed are
	// never revisited — agent-fed networks bypass RecordServices entirely and
	// one-shot identify triggers never re-run, so the rows sit at '' forever
	// (observed 67/67 on a rebuilt center DB). One pass at startup (heals the
	// previous instance's leftovers) plus an hourly tick; the sweep is a
	// single idempotent UPDATE that no-ops when nothing matches. Center-only;
	// stopped in the cleanup closure below before db.Close().
	hsBackfillCtx, hsBackfillCancel := context.WithCancel(context.Background())
	go func(repo scannerv2.Repository) {
		run := func() {
			n, err := repo.BackfillHostServiceUUIDs(hsBackfillCtx)
			switch {
			case err != nil:
				slog.Default().Debug("host_services uuid backfill failed", "error", err)
			case n > 0:
				slog.Default().Info("host_services uuid backfill healed rows", "rows", n)
			}
		}
		run()
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-hsBackfillCtx.Done():
				return
			case <-t.C:
				run()
			}
		}
	}(v2Engine.Repository)

	// Passive discovery service: a long-running, near-zero-traffic watcher that
	// spots newly-appeared hosts between scheduled scans by diffing router/local
	// ARP tables and passively listening for mDNS/SSDP. New hosts are fed through
	// the SAME device bridge as scans (so they get device_added events + heartbeat
	// seeding). Sources are enabled per config; the coordinator is always
	// constructed so the config surface is stable, but its goroutine + sources
	// only start when scanner.discovery.enabled is true. Stopped in the cleanup
	// closure below before db.Close().
	// Federated-peer reporter (#379): mirrors this center's own network to a
	// peer center over the agent-report channel (the peer's ingestion, lease
	// sweeper and change detection run the same pipeline as for Rust agents).
	// The scan sink and the discovery Forward hook below share it; STOPPED in
	// the shutdown closure before db.Close(). Deliberately no command channel
	// - a peer never dispatches into the other segment.
	var peerReporter *scannerv2peer.Reporter
	if cfg.Peer.Enabled && cfg.Peer.CenterURL != "" && cfg.Peer.AuthToken != "" {
		peerCIDR := cfg.Peer.NetworkCIDR
		if peerCIDR == "" {
			peerCIDR = cfg.Network.CIDR
		}
		peerAgentID := cfg.Peer.AgentID
		if peerAgentID == "" {
			if host, err := os.Hostname(); err == nil && host != "" {
				peerAgentID = "peer-" + host
			} else {
				peerAgentID = "peer-center"
			}
		}
		flush := time.Duration(cfg.Peer.FlushInterval) * time.Second
		peerReporter = scannerv2peer.NewReporter(cfg.Peer.CenterURL, cfg.Peer.AuthToken,
			peerAgentID, peerCIDR, flush, 256, slog.Default())
		peerReporter.SetVersion(version.Version)
		scanRunner.SetReportSink(peerReporter.Report)
		slog.Info("federated peer reporter armed",
			"peer", cfg.Peer.CenterURL, "agent_id", peerAgentID, "cidr", peerCIDR)
	}
	discSvc := scannerv2discovery.New(
		scannerv2discovery.Config{
			Interval:        time.Duration(cfg.Scanner.Discovery.Interval) * time.Second,
			TriggerIdentify: cfg.Scanner.Discovery.TriggerIdentify,
		},
		scannerv2discovery.SinkAdapter{
			Runner:   scanRunner,
			Networks: scannerv2discovery.NewNetworkResolver(dbConn), // #386: attribute sightings to the network whose CIDR contains them
			// Passive discoveries mirror to the peer too (#379); nil keeps
			// them local (the pre-federation behavior).
			Forward: peerForwardHook(peerReporter),
		},
		scannerv2discovery.IdentifierAdapter(v2Engine),
		dbConn, networkID, prometheus.DefaultRegisterer, slog.Default(),
	)
	// Late-bind the seed-evidence closure (#377): the engine was constructed
	// before the discovery service exists (the service needs the engine as its
	// identify target), so the closure captured a placeholder pointer.
	discSvcRef = discSvc
	var discCancel context.CancelFunc
	// frameSrcWG joins the raw-frame listeners (lldp_frame/cdp_frame, only
	// real in WITH_LLDP/WITH_CDP builds) at shutdown: the cleanup cancels
	// their ctx and waits here, so no listener outlives the coordinator stop.
	var frameSrcWG sync.WaitGroup
	// discSvcForStatus carries the discovery service to the status endpoint.
	// nil when the service was never started (discovery disabled), the handler
	// then reports enabled=false. Declared here so the route registration below
	// (outside the if-block) can reference it.
	var discSvcForStatus *scannerv2discovery.Service
	if cfg.Scanner.Discovery.Enabled {
		discSvcForStatus = discSvc
		discCtx, cancel := context.WithCancel(context.Background())
		discCancel = cancel
		discSvc.Start(discCtx)
		interval := time.Duration(cfg.Scanner.Discovery.Interval) * time.Second
		if interval <= 0 {
			interval = 60 * time.Second
		}
		var activeSources []string
		// router_arp exists for the case where the center is NOT on the gateway
		// - it walks a router's SNMP ARP table from across the subnet to recover
		// cross-subnet MACs the center can't see at L2. When the center runs ON
		// the gateway (form C, deploy/openwrt/) the router's OWN sources cover the
		// same hosts authoritatively (and more, dhcp_leases, conntrack, hostapd),
		// so router_arp is redundant and just adds SNMP traffic to the router. The
		// same applies to a router-resident agent (form B) reporting into this
		// center for that network: the agent's own arp_cache/dhcp_leases are
		// upstream and router_arp is duplicative. Warn when both are on so the
		// operator knows to disable router_arp; we don't force-disable because the
		// operator may have a reason (e.g. transitional overlap during migration).
		if cfg.Scanner.Discovery.RouterARP.Enabled && routerResidentSourcesOn(cfg.Scanner.Discovery) {
			slog.Warn("discovery: router_arp is enabled alongside router-resident sources " +
				"(arp_cache/dhcp_leases/conntrack): router_arp is redundant when the center " +
				"(or an agent) runs on the gateway. Disable scanner.discovery.router_arp " +
				"to avoid the redundant SNMP walk.")
		}
		// router_arp: the widest-coverage source for a NON-router-resident center.
		// One SNMP Walk per router per interval; no-op when no routers configured.
		if cfg.Scanner.Discovery.RouterARP.Enabled {
			routerARPSrc := scannerv2discovery.NewRouterARPSource(
				cfg.Scanner.RouterARP.Routers,
				routerCommunity(cfg.Scanner),
				time.Duration(routerTimeout(cfg.Scanner))*time.Second,
				interval, discSvc, slog.Default(),
			)
			routerARPSrc.Start(discCtx)
			activeSources = append(activeSources, "router_arp")
		}
		// arp_cache: free byproduct of normal operation (reads /proc/net/arp).
		if cfg.Scanner.Discovery.ARPCache.Enabled {
			arpCacheSrc := scannerv2discovery.NewARPCacheSource(cfg.Network.CIDR, interval, discSvc, slog.Default())
			arpCacheSrc.Start(discCtx)
			activeSources = append(activeSources, "arp_cache")
		}
		// multicast: passive mDNS/SSDP listener (zero outbound traffic).
		if cfg.Scanner.Discovery.Multicast.Enabled {
			mcastSrc := scannerv2discovery.NewMulticastSource(discSvc, slog.Default())
			mcastSrc.Start(discCtx)
			activeSources = append(activeSources, "multicast")
		}
		// dhcp_leases: Tier-1 router signal, the DHCP authority's hostname↔MAC↔IP
		// map. No-op on a host that isn't the LAN's DHCP server (file absent).
		if cfg.Scanner.Discovery.DHCPLeases.Enabled {
			dhcpSrc := scannerv2discovery.NewDHCPLeasesSource(interval, "", discSvc, slog.Default())
			dhcpSrc.Start(discCtx)
			activeSources = append(activeSources, "dhcp_leases")
		}
		// conntrack: Tier-1 router signal, the NAT choke point's "who is talking
		// RIGHT NOW" view. Filters to the center's own LAN CIDR.
		if cfg.Scanner.Discovery.Conntrack.Enabled {
			conntrackSrc := scannerv2discovery.NewConntrackSource(cfg.Network.CIDR, interval, discSvc, slog.Default())
			conntrackSrc.Start(discCtx)
			activeSources = append(activeSources, "conntrack")
		}
		// Neighbor-edge persistence for MAC-keyed sources (#501/#505): one
		// repository handle dedicated to the sinks. Options{} is deliberate —
		// the MAC-keyed resolver scopes by the resolved device's own network,
		// not the engine's scan network.
		neighborRepo := scannerv2store.NewSQLiteRepository(dbConn, scannerv2store.Options{}, slog.Default())
		// hostapd: Tier-1 router/AP signal, WiFi STA associations (signal dBm,
		// connect time, SSID). hostapd ctrl socket first, iw station dump fallback.
		// The neighbor sink (#505) persists AP→STA edges each sweep via the
		// MAC-keyed repository path (same short-transaction contract as the
		// LLDP/CDP frame sinks, #501): protocol "WiFi", local port = the AP's
		// wlan interface. Signal/SSID telemetry keeps flowing through the
		// MAC-only enrich path into scan_attributes.wifi.
		if cfg.Scanner.Discovery.Hostapd.Enabled {
			hostapdSrc := scannerv2discovery.NewHostapdSource(cfg.Scanner.Discovery.Hostapd.Interfaces, interval, discSvc, slog.Default())
			hostapdSrc.SetWifiNeighborSink(func(apMAC, iface string, staMACs []string) {
				if apMAC == "" || len(staMACs) == 0 {
					return
				}
				specs := make([]scannerv2.NeighborSpec, 0, len(staMACs))
				for _, mac := range staMACs {
					specs = append(specs, scannerv2.NeighborSpec{
						NeighborMAC: mac,
						Protocol:    "WiFi",
						LocalPort:   iface,
					})
				}
				if err := neighborRepo.RecordNeighborsByMAC(discCtx, apMAC, specs); err != nil {
					slog.Default().Warn("hostapd: persist wifi edges failed", "error", err)
				}
			})
			hostapdSrc.Start(discCtx)
			activeSources = append(activeSources, "hostapd")
		}
		// dns_log: Tier-1 router signal, tails the dnsmasq query log for passive
		// DNS fingerprinting (devices that block inbound probes still do DNS).
		if cfg.Scanner.Discovery.DNSLog.Enabled {
			dnsLogSrc := scannerv2discovery.NewDNSLogSource(interval, cfg.Scanner.Discovery.DNSLog.Path, discSvc, slog.Default())
			dnsLogSrc.Start(discCtx)
			activeSources = append(activeSources, "dns_log")
		}
		// arp_scan: active ARP who-has sweep of the whole network CIDR. The only
		// source that covers the entire broadcast domain with NO router access
		// (every host must answer ARP, even firewalled ones). Needs the
		// WITH_ARPSCAN build tag + CAP_NET_RAW; NewARPScanSource returns nil in the
		// default build or when raw sockets are unavailable (no CAP_NET_RAW), so the
		// nil guard skips it silently in those cases.
		if cfg.Scanner.Discovery.ARPScan.Enabled {
			if arpScanSrc := scannerv2discovery.NewARPScanSource(
				cfg.Network.CIDR, interval, cfg.Scanner.ARPScan.Interface,
				discSvc, slog.Default(),
			); arpScanSrc != nil {
				arpScanSrc.Start(discCtx)
				activeSources = append(activeSources, "arp_scan")
			}
		}
		// Frame-listener sinks share the neighborRepo declared above.
		persistFrameNeighbors := func(source, localMAC string, specs []scannerv2.NeighborSpec) {
			if err := neighborRepo.RecordNeighborsByMAC(discCtx, localMAC, specs); err != nil {
				slog.Default().Warn(source+" frame: persist neighbors failed", "error", err)
			}
		}
		lldpSink := func(localMAC string, edges []scannerv2discovery.LLDPEdge) {
			specs := make([]scannerv2.NeighborSpec, 0, len(edges))
			for _, e := range edges {
				specs = append(specs, scannerv2.NeighborSpec{
					NeighborMAC: e.NeighborMAC, Protocol: e.Protocol,
					LocalPort: e.LocalPort, RemotePort: e.RemotePort,
				})
			}
			persistFrameNeighbors("lldp", localMAC, specs)
		}
		cdpSink := func(localMAC string, edges []scannerv2discovery.CDPEdge) {
			specs := make([]scannerv2.NeighborSpec, 0, len(edges))
			for _, e := range edges {
				specs = append(specs, scannerv2.NeighborSpec{
					NeighborMAC: e.NeighborMAC, Protocol: e.Protocol,
					LocalPort: e.LocalPort, RemotePort: e.RemotePort,
				})
			}
			persistFrameNeighbors("cdp", localMAC, specs)
		}
		// lldp_frame: passive LLDPDU frame listener (ethertype 0x88cc). Only
		// available in WITH_LLDP builds (needs CAP_NET_RAW); NewLLDPFrameSource
		// returns nil in the default build, so this is a no-op there. Captured
		// adjacencies persist through the neighbor sink (#501): the listener
		// knows only the surveyed interface's MAC, so the local end resolves
		// via RecordNeighborsByMAC and rows land in device_neighbors with the
		// same (device_id, neighbor_mac, protocol) merge semantics as scanned
		// and agent-reported neighbors. The sink runs on the per-interface
		// listener goroutine — it only writes device_neighbors in short
		// transactions on the busy-retry handle, never device rows, so it
		// cannot corrupt the coordinator's serialized upserts. Edges
		// materialize into topology_edges on the next scan of the network
		// (deriveTopologyEdges), not per frame.
		// Start BLOCKS until ctx cancel, it must run on its own goroutine
		// (called synchronously it would hang NewRouter in a WITH_LLDP build)
		// and joins the cleanup via frameSrcWG.
		if lldpSrc := scannerv2discovery.NewLLDPFrameSource(
			cfg.Scanner.Discovery.LLDPInterfaces, discSvc, lldpSink, slog.Default(),
		); lldpSrc != nil {
			frameSrcWG.Add(1)
			go func() {
				defer frameSrcWG.Done()
				lldpSrc.Start(discCtx)
			}()
			activeSources = append(activeSources, "lldp_frame")
		}
		// cdp_frame: passive CDP frame listener (ethertype 0x2000). Only
		// available in WITH_CDP builds (needs CAP_NET_RAW); NewCDPFrameSource
		// returns nil in the default build, so this is a no-op there. Uses the
		// same interface list and persistence semantics as LLDP (#501); the
		// CDP TLV extras (Device ID / Platform / Software Version) stay on the
		// host-event/evidence side, RecordNeighborsByMAC persists the spec
		// subset (MAC/protocol/ports) exactly like the agent-reported merge.
		if cdpSrc := scannerv2discovery.NewCDPFrameSource(
			cfg.Scanner.Discovery.LLDPInterfaces, discSvc, cdpSink, slog.Default(),
		); cdpSrc != nil {
			frameSrcWG.Add(1)
			go func() {
				defer frameSrcWG.Done()
				cdpSrc.Start(discCtx)
			}()
			activeSources = append(activeSources, "cdp_frame")
		}

		discSvc.SetSources(activeSources)
		slog.Info("scannerv2 passive discovery ready",
			"interval", interval.String(),
			"sources", activeSources,
			"trigger_identify", cfg.Scanner.Discovery.TriggerIdentify)
	}

	// ARP/ND passive presence (#497): the eBPF observer's wire-level sightings
	// enter through the SAME discovery funnel as the other sources (dedup,
	// known-host gate, optional identify) — a presence fact, not scan evidence.
	// ND sightings carry no IPv4; they ride the MAC-keyed channel (#522): an
	// unknown MAC anchors a device row, a known one is deduped away.
	// Peer reporter lifecycle (#379): one context, stopped in the shutdown
	// closure before db.Close().
	var peerCancel context.CancelFunc
	if peerReporter != nil {
		peerCtx, pcancel := context.WithCancel(context.Background())
		peerCancel = pcancel
		peerReporter.Start(peerCtx)
	}

	scannerv2ebpf.SetHostSighting(func(ip, mac string) {
		if mac == "" {
			return
		}
		if ip == "" {
			discSvc.Emit(scannerv2discovery.NewHostEvent{IP: "", MAC: mac, Source: "passive:ebpf:nd"})
			return
		}
		discSvc.Emit(scannerv2discovery.NewHostEvent{
			IP: ip, MAC: mac, Source: "passive:ebpf:arp",
		})
	})

	// Flow telemetry (#500): drained flow batches fold into device-level
	// speaks-with aggregates (raw per-port flows never persist) and emit a
	// change_log event the first time two MANAGED devices talk. The sink
	// hands each batch to a worker so the exporter goroutine never waits on
	// DB writes.
	flowSvc := flows.NewService(scannerDB, scanQueries, changeWatcher, slog.Default())
	scannerv2ebpf.SetFlowSink(func(batch []scannerv2ebpf.FlowSample) {
		b := batch
		go flowSvc.Ingest(context.Background(), b)
	})

	// SNMP trap receiver (#509): devices speaking unprompted — linkDown/linkUp,
	// coldStart, authenticationFailure — land as snmp_trap evidence on the
	// source device. Default off (extra listening socket, firewall surface);
	// a bind failure logs once and never blocks the server.
	var trapReceiver *snmptrap.Receiver
	if cfg.SNMPTrap.Enabled {
		trapReceiver = snmptrap.New(snmptrap.Config{
			Enabled:   true,
			Bind:      cfg.SNMPTrap.Bind,
			Community: cfg.SNMPTrap.Community,
		}, v2Engine.Repository, slog.Default())
		// coldStart is an onboarding report and linkUp a liveness signal for
		// the discovery funnel; linkDown stays evidence-only (the host may
		// legitimately be unreachable for identify right then).
		trapReceiver.OnSighting = func(ip, trap string) {
			if trap == "coldStart" || trap == "linkUp" {
				discSvc.Emit(scannerv2discovery.NewHostEvent{IP: ip, Source: "snmp_trap"})
			}
		}
		if err := trapReceiver.Start(); err != nil {
			slog.Error("snmp trap receiver failed to start (continuing without it)", "error", err)
			trapReceiver = nil
		}
	}

	// Listen-table diff (#500): newly opened LISTEN sockets on THIS host are
	// asset-anomaly events (change_log → notification rules). Default off;
	// a missing /proc (non-Linux) degrades to one warn line.
	var listenWatchCancel context.CancelFunc
	if cfg.ListenWatch.Enabled {
		lwCtx, cancel := context.WithCancel(context.Background())
		listenWatchCancel = cancel
		listenWatcher := listenwatch.NewWatcher(listenwatch.Config{
			Enabled:     true,
			IntervalSec: cfg.ListenWatch.IntervalSeconds,
			DeviceIP:    cfg.ListenWatch.DeviceIP,
		}, scanQueries, changeWatcher, slog.Default())
		go listenWatcher.Run(lwCtx)
	}

	// Ecosystem service discovery (#729, Scout docs/02 §8): announce this
	// instance on the LAN so the Scout app's one-shot scan classifies it
	// (type=steward). Default on — the app shows nothing it cannot find, so
	// announcing IS the visibility. Three surfaces under one switch: the
	// public well-known identity endpoint, the mDNS advertisement, and the
	// UDP discovery responder. Announcing surfaces fail soft (log once,
	// continue) like the SNMP trap receiver; a failed surface only costs its
	// own discovery path, never boot.
	var discoveryMDNS *discovery.Registrar
	var discoveryUDP *discovery.Responder
	if cfg.Announce.Enabled {
		// Same default as main.go's dbPath fallback: an empty
		// database.sqlite.path means ./data, and the instance-id file must
		// land there — not in the process CWD.
		dbPath := cfg.Database.SQLite.Path
		if dbPath == "" {
			dbPath = "./data/mibee.db"
		}
		ident := discovery.LoadIdentity(filepath.Dir(dbPath), cfg.Announce.Name, slog.Default())
		r.Get("/.well-known/mibee-service", handler.WellKnownHandler(ident, version.Version))
		if cfg.Announce.MDNS {
			discoveryMDNS = discovery.NewRegistrar(ident.ID, ident.Name, cfg.Server.Port, cfg.Announce.TLS)
			if err := discoveryMDNS.Start(); err != nil {
				slog.Error("discovery: mdns advertise failed to start (continuing without it)", "error", err)
				discoveryMDNS = nil
			} else {
				slog.Info("discovery: mdns advertising", "type", discovery.ServiceType,
					"instance", ident.Name, "api_port", cfg.Server.Port)
			}
		}
		if cfg.Announce.UDP {
			udpPort := cfg.Announce.UDPPort
			if udpPort <= 0 {
				udpPort = discovery.DefaultUDPPort
			}
			discoveryUDP = discovery.NewResponder(ident.ID, ident.Name, cfg.Server.Port, cfg.Announce.TLS, udpPort)
			if err := discoveryUDP.Start(); err != nil {
				slog.Error("discovery: udp responder failed to start (continuing without it)",
					"error", err, "port", udpPort)
				discoveryUDP = nil
			} else {
				slog.Info("discovery: udp responder listening",
					"port", discoveryUDP.Port(), "probe", discovery.DiscoveryProbeV1)
			}
		}
	}

	// Agent command service: constructed BEFORE the scheduler so the ScanFunc
	// binding below can close over it (agent-network tasks dispatch through it
	// instead of running a local scan).
	agentCmdSvc := service.NewAgentCommandService(scanQueries, cfg.AgentFleet.RemoteOpsEnabled, cfg.Scanner.AllowReservedTargets)

	// Wake-on-LAN: additive tables are installed by the service constructor
	// (existing databases keep their SchemaVersion; fresh ones get the same
	// DDL from db/schema.sql). The verifier + cron scheduler run even when the
	// feature switch is off, but every Request short-circuits with 403.
	wakeSvc, wakeErr := wake.NewService(context.Background(), dbConn, cfg.Wake, agentCmdSvc,
		wakeAuditAdapter{repo: auditRepo}, slog.Default())
	if wakeErr != nil {
		slog.Error("wake: init failed; feature unavailable", "error", wakeErr)
		wakeSvc = nil
	} else {
		wakeSvc.Start(context.Background())
		if cfg.Wake.Enabled {
			slog.Info("wake: feature enabled",
				"port", cfg.Wake.DefaultPort, "cooldown_s", cfg.Wake.CooldownSeconds,
				"verify_timeout_s", cfg.Wake.VerifyTimeoutSeconds,
				"remote_enabled", cfg.Wake.Remote.Enabled)
		}
	}

	// Scheduler: cron-driven scan tasks. The ScanFunc binding is the
	// local-vs-agent dispatcher: a task whose resolved network is
	// agent-managed (networks.agent_id set) has no local scanner path, the
	// agent IS the scanner there, so the tick enqueues a scan command for
	// that agent; everything else runs the local pipeline via the runner.
	scanScheduler, schedErr := scannerv2scheduler.New(scanQueries, dbConn,
		func(ctx context.Context, taskID int64, targets string, timeout time.Duration, concurrentHosts int, credentialID int64, networkID *int64) {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("scan_func_panic", "task_id", taskID, "panic", r)
				}
			}()
			if agentID := agentForNetwork(dbConn, networkID); agentID != "" {
				dispatchAgentScan(ctx, dbConn, scanQueries, agentCmdSvc, taskID, targets, timeout, agentID, credentialID)
				return
			}
			scanRunner.Run(ctx, taskID, targets, timeout, concurrentHosts, cfg.Scanner.PersistRawEvidence, credentialID)
		}, slog.Default())
	if schedErr != nil {
		slog.Error("failed to create scan scheduler", "error", schedErr)
		scanScheduler = nil
	}

	scanTaskService := scannerv2task.New(scanQueries, dbConn, scanScheduler, cfg.Scanner.AllowReservedTargets)
	scannerHandler := handler.NewScannerHandler(v2Engine, scanRunner)
	scannerTaskHandler := handler.NewScannerTaskHandler(scanTaskService)
	scannerResultHandler := handler.NewScannerResultHandler(scanQueries, dbConn, service.NewScannerResultService(scanQueries))
	registerScannerRoutes(r, scopeResolver, scanLimiter, scannerHandler, scannerTaskHandler, scannerResultHandler)

	// --- Synthetic probing (拨测): user-configured external targets ---
	// blackbox_exporter-style modules (http/tls/tcp/icmp) against explicit
	// endpoints; the tls leg reuses the scanner's CollectCertChain. Reads →
	// probe:read (viewer+); CRUD + trigger → probe:manage (operator+). NOT
	// network-scoped: #138's object-level scope guards the internal inventory,
	// while probing aims at arbitrary external endpoints by design.
	// The probe_ext.db side store (heartbeat.db pattern - additive DDL, no
	// SchemaVersion bump) opens BEFORE the engine so the same handle serves as
	// the per-stage timing sink (#717) and the egress/path/episode store
	// (#716/#718/#719/#720).
	probeExtStore, err := probeext.OpenStore(probeExtDBPathFor(cfg))
	if err != nil {
		slog.Error("failed to open probe_ext store", "error", err)
		os.Exit(1)
	}
	probeEngine := probetarget.NewEngine(db.New(probeDB), slog.Default(), prometheus.DefaultRegisterer, cfg.Probe.MaxConcurrency, changeRecorder).
		WithNotifyFailThreshold(cfg.Probe.NotifyFailThreshold).
		WithPhasesSink(probeExtStore)
	probeTargetSvc := probetarget.New(db.New(probeDB), probeEngine)
	// Vantage probe dispatcher (#277): ships agent plans over the command
	// channel whenever a plan content changes (fingerprint-gated, steady
	// state is zero traffic). Same 10s cadence as the engine tick. Also owns
	// the egress echo plans and the trace block riding probe plans (#718/#719).
	probeDispatcher := probetarget.NewAgentDispatcher(db.New(probeDB), agentCmdSvc, slog.Default(), cfg.Probe)
	// Stop channel for the dispatch ticker below, without it the goroutine
	// ran forever (one leak per NewRouter call; tests call NewRouter a lot).
	probeDispatchCtx, probeDispatchCancel := context.WithCancel(context.Background())
	go workerutil.Periodic(probeDispatchCtx, 10*time.Second, 8*time.Second, "probe-dispatch", func(ctx context.Context) error {
		probeDispatcher.DispatchTick(ctx)
		return nil
	})
	agentProbeReportHandler := handler.NewAgentProbeReportHandler(probeTargetSvc)
	probeTargetHandler := handler.NewProbeTargetHandler(probeTargetSvc, scanQueries)
	// Egress-quality matrix (#608): seed the system targets from the effective
	// config (settings overlay ?? YAML, default-on for an absent key) at
	// startup (idempotent), then keep the verdict gauges fresh on a ticker.
	// A seed failure must not block boot - the panel degrades to no-data.
	probeQualitySvc := probetarget.NewQualityService(db.New(probeDB), cfg.Probe.Quality, slog.Default())
	if settingsSvc != nil {
		probeQualitySvc = probeQualitySvc.SetSettingsSource(settingsSvc)
	}
	// Pre-aggregated history (#probe-quality/history): roll raw probe_results
	// into probe_ext.db's quality_hourly once it covers the window, so the
	// 7/30-day trend is a small range read instead of a multi-second GROUP BY
	// over the highest-volume main-DB series.
	probeQualitySvc = probeQualitySvc.SetRollup(probeDB, probeExtStore.Conn())
	if err := probeQualitySvc.Seed(context.Background()); err != nil {
		slog.Warn("probe quality: seed failed, matrix inactive this boot", "error", err)
	}
	probeQualitySvc.StartRollup(context.Background())
	probeQualityStop := make(chan struct{})
	go probeQualitySvc.StartMetricsLoop(context.Background(), prometheus.DefaultRegisterer, probeQualityStop)
	probeQualityHandler := handler.NewProbeQualityHandler(probeQualitySvc)
	// Egress/path extension (#716/#718/#719): the probe_ext service on the
	// store opened above the engine (center-side egress rounds + path tracer).
	// Recording only.
	probeExtSvc := probeext.NewService(cfg.Probe, probeExtStore, db.New(probeDB), slog.Default())
	probeExtSvc.SetCenterNetworkName(cfg.Network.Name)
	if settingsSvc != nil {
		probeExtSvc.SetSettings(settingsSvc)
	}
	probeExtSvc.Start(context.Background())
	// Quality degradation episodes (#720): relative-baseline detection with
	// cross-confirmation, attribution, impact-only alerting. Shares the
	// probe_ext store + the change recorder the probe engine uses.
	episodeSvc := probeext.NewEpisodeService(probeExtStore, db.New(probeDB), probeDB, cfg.Probe.Quality.Episodes, changeRecorder, slog.Default())
	if cfg.Probe.Quality.Episodes.DetectorEnabled(cfg.Probe.Quality.EffectiveEnabled()) {
		episodeSvc.Start(context.Background())
	}
	probeExtHandler := handler.NewProbeExtHandler(probeExtSvc, episodeSvc)
	// Discover-then-probe autogen (#606): default OFF, periodic reconcile of
	// discovered services into device-bound targets. Same stop pattern. The
	// overlay (设置 → 拨测) merges into every sweep, so the switch flips
	// without a restart.
	probeAutogenSvc := probetarget.NewAutogenService(db.New(probeDB), cfg.Probe.Autogen, slog.Default())
	if settingsSvc != nil {
		probeAutogenSvc = probeAutogenSvc.SetSettingsSource(settingsSvc)
	}
	probeAutogenStop := make(chan struct{})
	go probeAutogenSvc.StartSweepLoop(context.Background(), probeAutogenStop)
	probeAutogenHandler := handler.NewAutogenHandler(probeAutogenSvc)
	registerProbeTargetRoutes(r, probeTargetHandler, probeQualityHandler, probeExtHandler, probeAutogenHandler)
	// Settings-center subscribers: a 设置 → 拨测 flip takes effect immediately
	// (reseed the matrix / run one autogen sweep), not on the next tick.
	if settingsSvc != nil {
		settingsSvc.SetSubscriber(service.SettingProbeQuality, func(json.RawMessage) {
			if err := probeQualitySvc.Seed(context.Background()); err != nil {
				slog.Warn("probe quality: reseed after settings change failed", "error", err)
			}
		})
		settingsSvc.SetSubscriber(service.SettingProbeEgress, func(raw json.RawMessage) {
			var p config.ProbeEgressPolicy
			if err := json.Unmarshal(raw, &p); err != nil {
				slog.Warn("probe egress: settings decode failed", "error", err)
				return
			}
			probeExtSvc.ApplyEgressPolicy(p)
		})
		settingsSvc.SetSubscriber(service.SettingProbeAutogen, func(json.RawMessage) {
			created, enabled, disabled, err := probeAutogenSvc.Sweep(context.Background())
			if err != nil {
				slog.Warn("probe autogen: sweep after settings change failed", "error", err)
				return
			}
			if created+enabled+disabled > 0 {
				slog.Info("probe autogen: sweep after settings change", "created", created, "enabled", enabled, "disabled", disabled)
			}
		})
		// #750/#753: a server-list change (or the opt-in flip) re-dispatches
		// the gateway profile: one gateway_probe command per registered
		// agent carrying the EFFECTIVE enabled list (public + user nodes).
		// The completion ingest lands evidence in scan_attributes.gateway.
		settingsSvc.SetSubscriber(service.SettingProbeNat, func(raw json.RawMessage) {
			var natCfg config.ProbeNATConfig
			if err := json.Unmarshal(raw, &natCfg); err != nil {
				slog.Warn("probe nat: settings change decode failed", "error", err)
				return
			}
			if !natCfg.EffectiveEnabled() {
				slog.Info("probe nat: disabled, no dispatch", "servers", len(natCfg.Servers))
				return
			}
			servers := make([]string, 0, len(natCfg.Servers))
			for _, srv := range natCfg.Servers {
				if srv.Enabled {
					servers = append(servers, srv.Endpoint)
				}
			}
			nets, err := scanQueries.ListNetworks(context.Background())
			if err != nil {
				slog.Warn("probe nat: network list failed", "error", err)
				return
			}
			agents := make([]string, 0, len(nets))
			for _, n := range nets {
				if n.AgentID != nil && strings.TrimSpace(*n.AgentID) != "" {
					agents = append(agents, strings.TrimSpace(*n.AgentID))
				}
			}
			sent, derr := agentCmdSvc.DispatchGatewayProbe(context.Background(), agents, servers, natCfg.BurstTimeoutMS)
			if derr != nil {
				slog.Warn("probe nat: dispatch failed", "error", derr)
				return
			}
			slog.Info("probe nat: gateway probe dispatched", "agents", sent, "servers", len(servers))
			// Center-managed networks (agent_id empty) cannot receive the agent
			// command, but the center is a collector too: run the same STUN
			// mapping test locally and attach the profile to their gateway.
			go runCenterGatewayProbes(cfg, settingsSvc, scanQueries, agentCmdSvc, slog.Default())
		})
	}

	// --- SNMP credential management (issue #135, SNMPv3) ---
	// CRUD for SNMP credentials (v1/v2c community strings + v3 USM auth/priv).
	// Passphrases are AES-GCM-encrypted at rest (security.master_key); the
	// list/get responses never include the secrets (masked projection). Gated by
	// CapCredManage, an admin-only capability (credentials are sensitive even
	// when masked), preserving the prior admin-only semantics.
	credentialHandler := handler.NewCredentialHandler(dbConn, credCipher, credResolver)
	registerSNMPCredentialRoutes(r, credentialHandler)

	// SSH credentials for the device config-backup probe (#137). Same gate
	// (CapCredManage, admin-only) + same shared master_key cipher as SNMP.
	sshCredentialHandler := handler.NewSSHCredentialHandler(dbConn, credCipher)
	registerSSHCredentialRoutes(r, sshCredentialHandler)

	// --- Agent token management (distributed phase) ---
	// CRUD for discovery-agent bearer tokens, gated by CapAgentManage
	// (admin-only capability). The ingestion endpoint (/agents/report below)
	// authenticates via RequireAgentToken against this table; this block is the
	// management surface.
	agentNetworkStore := agentnetworks.NewStore(dbConn)
	if err := agentnetworks.EnsureSchema(context.Background(), dbConn); err != nil {
		slog.Warn("multi-network agent grants unavailable; continuing single-network", "error", err)
		agentNetworkStore = nil
	}
	middleware.SetAgentNetworkStore(agentNetworkStore)
	agentAdminHandler := handler.NewAgentAdminHandler(scanQueries, service.NewAgentTokenService(scanQueries))
	agentAdminHandler.SetNetworkStore(agentNetworkStore)
	registerAgentTokenRoutes(r, agentAdminHandler, handler.NewAgentNetworksHandler(agentNetworkStore))

	// --- Agent ingestion (distributed phase) ---
	// The report endpoint is the center-side counterpart to an agent's reporter:
	// remote agents POST their scan results here. Auth is the machine-to-machine
	// RequireAgentToken path (NOT the admin/user JWT above), the agent's token
	// binds the request to an agent_id + network_id, and every reported device is
	// tagged with that network so multi-LAN data coexists without collision.
	// Routed on the top-level mux (separate from /agents/tokens) so the two auth
	// regimes don't interfere. agentCmdSvc is constructed above (before the
	// scheduler) so the ScanFunc dispatcher can share the same instance.
	agentReportHandler := handler.NewAgentReportHandler(scanRunner, scanQueries, dbConn, agentCmdSvc)
	agentReportHandler.SetNetworkStore(agentNetworkStore)
	agentCommandHandler := handler.NewAgentCommandHandler(scanQueries, agentCmdSvc, auditRepo)
	if wakeSvc != nil {
		agentCommandHandler.SetWakeObserver(wakeSvc)
	}
	// fpManagedDir resolved above (engine construction) per the shared
	// fingerprint_path > managed > embedded precedence.
	agentFingerprintsHandler := handler.NewAgentFingerprintsHandler(cfg.Scanner.FingerprintPath, fpManagedDir, slog.Default())
	// Agent-side egress/path reporting (#718/#719): same agent-token regime,
	// probe_ext.db side store (probeExtSvc built above in the probe block).
	agentEgressReportHandler := handler.NewAgentEgressReportHandler(probeExtSvc)
	agentPathReportHandler := handler.NewAgentPathReportHandler(probeExtSvc)
	registerAgentRoutes(r, agentReportHandler, agentProbeReportHandler, agentEgressReportHandler, agentPathReportHandler, agentCommandHandler, agentFingerprintsHandler)
	fingerprintAdminHandler := handler.NewFingerprintAdminHandler(v2Engine, cfg.Scanner.FingerprintPath, fpManagedDir, cfg.Scanner.FingerprintUpstreamURL, scanQueries, auditRepo)
	registerFingerprintAdminRoutes(r, fingerprintAdminHandler)

	registerIterationRoutes(r, dbConn, scopeResolver, func() string {
		if v2Engine == nil {
			return ""
		}
		rev, _ := v2Engine.CorpusFacts()
		return rev
	})

	registerAgentCommandAdminRoutes(r, agentCommandHandler)

	// --- Wake-on-LAN action surface (manual + scheduled) ---
	// Registered after the agent command service because the agent sender
	// closes over it; the route group itself is independent of scan routes.
	if wakeSvc != nil {
		registerWakeRoutes(r, scopeResolver, dbConn, handler.NewWakeHandler(wakeSvc))
	}

	// --- Change history query (Phase 3) ---
	// GET /api/v1/changes returns the device_added/changed/lost event stream
	// written by the change-detection engine. Auth-gated (any logged-in user);
	// filterable by network_id / change_type / entity_type. This is the
	// queryable view on top of change_log; the in-process Watcher (changeWatcher
	// above) is the foundation for a future /watch SSE push endpoint.
	changeLogHandler := handler.NewChangeLogHandler(scanQueries, dbConn)
	changeWatchHandler := handler.NewChangeWatchHandler(changeWatcher, slog.Default())
	registerChangeRoutes(r, scopeResolver, changeLogHandler, changeWatchHandler)

	registerDiscoveryRoutes(r, discSvcForStatus)

	// --- Scanner background services (v2) ---
	// Retention sweeper prunes all high-volume detail tables (heartbeat_results,
	// scan_results, scan_task_runs, audit_logs, notification_log,
	// service_evidence) on a single ticker, each with its own retention window.
	// Defaults & scanner.retention_days back-compat are applied in
	// config.normalizeRetention, so cfg.Retention is fully populated here.
	cleanupSvc := scannerv2cleanup.New(scanQueries, hbStore.Queries(), hbStore.DB(), dbConn, probeExtStore.Conn(), cfg.Retention)
	cleanupSvc.Start(context.Background())

	// Asset-archive lifecycle engine (#663): offline devices are archived
	// (row + history preserved) instead of physically deleted; continuous
	// online past the restore threshold returns an asset to the live library.
	// The settings-center overlay (archive.engine) is re-read each tick, so
	// runtime threshold edits apply without a restart.
	archiveSvc := archive.New(scanQueries, cfg.Archive, slog.Default())
	if settingsSvc != nil {
		archiveSvc.SetSettingsSource(settingsSvc)
	}
	archiveSvc.Start(context.Background())

	// Archive API surface (#666): list + dossier + manual actions.
	archiveHandler := handler.NewArchiveHandler(archiveSvc)
	registerArchiveRoutes(r, scopeResolver, archiveHandler)
	registerArchiveActionRoutes(r, scopeResolver, dbConn, archiveHandler)

	// Config-backup sweep (#137): fetches running-configs over SSH for devices
	// with a bound SSH credential. Opt-in (scanner.config_backup.enabled), needs
	// security.master_key + bound creds to do anything useful.
	var configBackupSvc *scannerv2configbackup.Service
	if cfg.Scanner.ConfigBackup.Enabled {
		sshResolver := sshcred.New(dbConn, credCipher)
		configBackupSvc = scannerv2configbackup.New(
			dbConn, scanQueries, sshResolver, changeRecorder, scannerv2configbackup.FetchConfig,
			time.Duration(cfg.Scanner.ConfigBackup.Interval)*time.Second,
			time.Duration(cfg.Scanner.ConfigBackup.Timeout)*time.Second,
			slog.Default(),
		)
		configBackupSvc.Start(context.Background())
		slog.Info("config-backup sweep started",
			"interval_s", cfg.Scanner.ConfigBackup.Interval, "timeout_s", cfg.Scanner.ConfigBackup.Timeout)
	}

	if scanScheduler != nil {
		scanScheduler.Start(context.Background())
	}

	// Probe engine (拨测): interval scheduler for external targets. Re-reads
	// enabled targets every tick, so no notify wiring from the CRUD service.
	probeEngine.Start(context.Background())
	registerAuditLogRoutes(r, auditHandler, exportHandler)

	// Device system routes
	deviceSystemRepo := service.NewDeviceSystemRepository(dbConn)
	deviceSystemSvc := service.NewDeviceSystemService(deviceSystemRepo)
	deviceSystemHandler := handler.NewDeviceSystemHandler(deviceSystemSvc)
	registerDeviceSystemRoutes(r, scopeResolver, dbConn, deviceSystemHandler)

	registerDeviceNeighborRoutes(r, scopeResolver, dbConn, neighborHandler)
	registerDeviceSpeaksRoutes(r, scopeResolver, dbConn, speaksHandler)
	registerDeviceSightingsRoutes(r, scopeResolver, dbConn, sightingsHandler)
	registerDeviceInterfacesRoutes(r, scopeResolver, dbConn, interfacesHandler)

	// Per-device network-anomaly diagnosis (#761): read-only verdict over the
	// persisted sightings/snapshot/change facts. Classification lives in the
	// diagnostics service; any logged-in user may read.
	diagnosisHandler := handler.NewDeviceDiagnosisHandler(diagnostics.NewService(dbConn))
	registerDeviceDiagnosisRoutes(r, scopeResolver, dbConn, diagnosisHandler)

	// Identity review (#781): batch candidate detection + per-device evidence
	// projection. Read-only; no automatic merge/split writes.
	identityHandler := handler.NewIdentityHandler(identitysvc.NewService(dbConn))
	registerIdentityRoutes(r, scopeResolver, identityHandler)
	registerDeviceIdentityRoutes(r, scopeResolver, dbConn, identityHandler)

	registerDeviceCertificateRoutes(r, scopeResolver, dbConn, tlsCertHandler)

	registerDeviceConfigRoutes(r, scopeResolver, dbConn, deviceConfigHandler)

	registerTopologyRoutes(r, scopeResolver, topologyHandler)

	registerSubnetRoutes(r, scopeResolver, subnetHandler)

	// Document routes
	uploadPath := cfg.Storage.UploadPath
	if uploadPath == "" {
		uploadPath = "./data/uploads"
	}
	maxFileSize := cfg.Storage.MaxFileSize
	if maxFileSize <= 0 {
		maxFileSize = 10485760
	}
	uploadSvc := service.NewUploadService(uploadPath, maxFileSize)
	docSvc := service.NewDocumentService(dbConn, uploadSvc)
	docHandler := handler.NewDocumentHandler(docSvc, uploadPath, auditRepo)
	registerDocumentRoutes(r, docHandler)

	// Heartbeat routes
	go heartbeatSvc.Start(context.Background())
	heartbeatHandler := handler.NewHeartbeatHandler(heartbeatSvc)

	registerDeviceHeartbeatRoutes(r, scopeResolver, dbConn, exportHandler, heartbeatHandler)
	// Fingerprint coverage report + rule-draft generation (#282). Read-only
	// analytics over scan_attributes + collected evidence; the draft POST is
	// a pure computation (returns YAML text, persists nothing).
	fingerprintSvc := service.NewFingerprintReportService(db.New(dbConn), dbConn)
	fingerprintHandler := handler.NewFingerprintHandler(fingerprintSvc)
	registerFingerprintRoutes(r, scopeResolver, fingerprintHandler, copilotHandler)

	// Dashboard routes
	dashSvc := service.NewDashboardService(dbConn, cfg)
	dashHandler := handler.NewDashboardHandler(dashSvc)
	registerDashboardRoutes(r, scopeResolver, dashHandler)

	// Remote TSDB (Prometheus/VictoriaMetrics) metrics source: the
	// Web-managed settings-center entry + the per-device node_exporter chart
	// proxy. Resolution: settings overlay (Web) > yaml dashboard.prometheus_url
	// (legacy). Secrets seal under the shared master_key cipher; nil cipher
	// (no master key) stores them plainly marked, auth still works.
	metricsSourceSvc := service.NewMetricsSourceService(settingsSvc, credCipher, cfg.Dashboard)
	metricsSourceHandler := handler.NewMetricsSourceHandler(metricsSourceSvc, dbConn)
	registerMetricsSourceRoutes(r, metricsSourceHandler)
	registerDeviceMetricsRoutes(r, scopeResolver, dbConn, metricsSourceHandler)

	// Device-Document linking routes
	linkHandler := handler.NewLinkHandler(dbConn, auditRepo)
	registerDeviceDocumentRoutes(r, scopeResolver, dbConn, linkHandler)

	// Notification service, dispatcher, and handler
	notificationSvc := service.NewNotificationService(db.New(notifyDB))
	notificationDispatcher := notification.NewDispatcher(db.New(notifyDB), nil).
		WithRetryWindow(time.Duration(cfg.Notify.RetryWindowMinutes) * time.Minute)
	notificationDispatcher.Start(context.Background())
	notificationHandler := handler.NewNotificationHandler(notificationSvc, notificationDispatcher, auditRepo)

	// Notification rule engine (#139): subscribes to changedetect.Watcher and
	// dispatches matching rules via notificationDispatcher. Shares the same
	// changeWatcher singleton as the /changes/watch SSE handler (independent
	// subscriber channels). Started here; stopped in the shutdown cleanup below.
	ruleEngine := notification.NewRuleEngine(scanQueries, changeWatcher, notificationDispatcher, slog.Default())
	ruleEngine.Start(context.Background())

	// Agent liveness watcher: declares agent_offline/agent_recovered from
	// fleet last_report_at staleness through the same changeRecorder the rule
	// engine subscribes to (a dead agent = a blind network segment).
	agentWatcher := agentwatch.NewSweeper(db.New(dbConn), changeRecorder, slog.Default()).
		WithOfflineThreshold(cfg.AgentFleet.OfflineThresholdMinutes)
	agentWatcher.Start(context.Background())

	registerNotificationRoutes(r, notificationHandler)

	// Prometheus metrics + HTTP service discovery are PUBLIC: Prometheus
	// scrapes these endpoints without credentials, and they leak no secrets
	// (metrics are aggregate counters; SD exposes only device IPs/labels
	// that the scanner already published). Keep them out of RequireAuth/Admin.
	// prometheus.metrics_path (#239): previously defined in config but the
	// mount was hard-coded, silently ignoring the setting. Fall back to the
	// default for empty/malformed values (must be an absolute path).
	metricsPath := cfg.Prometheus.MetricsPath
	if metricsPath == "" || metricsPath[0] != '/' {
		metricsPath = "/metrics"
	}
	r.Handle(metricsPath, handler.MetricsHandler())
	sdHandler := handler.NewSDHandler(dbConn, deviceSystemRepo)
	r.Get("/sd", sdHandler.ServeHTTP)
	// Root-level /health alias (#571): external monitors, container probes and
	// load balancers conventionally probe /health. Without this route the SPA
	// catch-all below answered 200 + index HTML, so an API-down-but-SPA-up
	// process still looked healthy to anything probing the conventional path.
	// Serves the same JSON as /api/v1/health.
	r.Get("/health", handler.HealthHandler(dbConn))

	// Device gauges refresh on a 60s ticker (#333): they are Reset+Set
	// snapshots of DB state and seeding only at process start froze them at the
	// process-start snapshot, SQL-side cleanups and post-start discoveries
	// both drifted the counts until restart. Cancelled in the cleanup
	// closure below (before db.Close()).
	deviceMetricsCtx, deviceMetricsCancel := context.WithCancel(context.Background())
	go handler.StartDeviceMetricsRefresher(deviceMetricsCtx, dbConn, 60*time.Second)
	// SPA handler, serves embedded frontend
	// Existing gateway evidence must sit on the gateway row even when the
	// probe itself is off: startup repairs placement left by older selection.
	go runGatewayProfileReconcile(scanQueries, agentCmdSvc, slog.Default())
	// Refresh agent-fed gateway profiles on startup too (the settings
	// subscriber only fires on change).
	go runStartupAgentGatewayProbes(settingsSvc, scanQueries, agentCmdSvc, slog.Default())

	// Gateway profiles for center-managed networks: the agent command channel
	// cannot probe a network with no agent, but the center is a collector too.
	go runCenterGatewayProbes(cfg, settingsSvc, scanQueries, agentCmdSvc, slog.Default())

	spaHandler := handler.NewSPAHandler()
	r.Mount("/", spaHandler)

	return r, heartbeatSvc, func() {
		// Stop the bounded vantage probe dispatch loop (context cancel is
		// idempotent, unlike closing a channel twice).
		probeDispatchCancel()
		// Same guarded stop for the quality metrics loop (#608): its Analyze
		// reads probe_results and must not race the DB close.
		select {
		case <-probeQualityStop:
			// already stopped
		default:
			close(probeQualityStop)
		}
		// And the autogen sweep (#606): same read/write surface.
		select {
		case <-probeAutogenStop:
			// already stopped
		default:
			close(probeAutogenStop)
		}
		// Stop the device-metrics refresher BEFORE the DB close, its tick
		// runs aggregate COUNTs against dbConn (#333).
		deviceMetricsCancel()
		if demoActivity != nil {
			demoActivity.Stop()
		}
		if scanScheduler != nil {
			scanScheduler.Stop()
		}
		// Stop the probe engine (拨测) BEFORE the DB close，an in-flight probe
		// writes probe_results / probe_tls_certs and must not race db.Close().
		// Stop() cancels the tick loop and waits for the in-flight tick.
		probeEngine.Stop()
		// Stop the lease sweeper BEFORE the DB close, its sweepOnce runs
		// UPDATE devices + recordDeviceLost (change_log INSERT) and must not
		// race db.Close(). Cancel unblocks an in-flight sweep's ctx-aware DB
		// calls, then Stop() waits for the goroutine to fully exit. (#163)
		leaseSweepCancel()
		leaseSweeper.Stop()
		// Stop the reconciliation job BEFORE the DB close, its scan reads
		// devices/networks and must not race db.Close().
		reconcileCancel()
		reconciler.Stop()
		// Stop the host_services uuid backfill ticker BEFORE the DB close
		// (#612); same race shape as the reconciler above.
		hsBackfillCancel()
		// Stop the passive discovery sources + coordinator BEFORE the DB close;
		// the coordinator's known-host pre-check and the sources' walks hold
		// open DB/SNMP handles that must not race db.Close().
		if peerCancel != nil {
			peerCancel()
		}
		if peerReporter != nil {
			peerReporter.Stop()
		}
		if discCancel != nil {
			discCancel()
		}
		if trapReceiver != nil {
			trapReceiver.Stop()
		}
		// Discovery announcers (#729): DB-independent sockets, but stopped
		// with everything else so the process exits quiet.
		if discoveryMDNS != nil {
			discoveryMDNS.Stop()
		}
		if discoveryUDP != nil {
			discoveryUDP.Stop()
		}
		discSvc.Stop()
		// Wait for the raw-frame listeners to exit (bounded ~1s: their socket
		// reads carry a 1s deadline and re-check ctx each pass) before the
		// later stops, nothing may Emit into a torn-down coordinator.
		frameSrcWG.Wait()
		cleanupSvc.Stop()
		if configBackupSvc != nil {
			configBackupSvc.Stop()
		}
		if listenWatchCancel != nil {
			listenWatchCancel()
		}
		// Stop the rule engine BEFORE the dispatcher, it holds a Watcher
		// subscriber and calls dispatcher.Dispatch; stopping it first prevents
		// in-flight dispatch attempts against a stopped dispatcher.
		ruleEngine.Stop()
		// Agent liveness watcher: same ordering rationale (it feeds the
		// recorder → rule engine chain).
		agentWatcher.Stop()
		// Wake verifier/scheduler: stops its tickers before the DB close.
		if wakeSvc != nil {
			wakeSvc.Stop()
		}
		// Stop the notification dispatcher's worker goroutines too. Without
		// this, the 3 workers (and their *db.Queries handle) outlive graceful
		// shutdown and race against db.Close() in main.go.
		notificationDispatcher.Stop()
		// Stop the rate-limiter cleanup goroutines (process-lifetime, but
		// close cleanly instead of leaking). (#163)
		loginLimiter.Stop()
		globalLimiter.Stop()
		scanLimiter.Stop()
		// Close the probe_ext side database last: every consumer above (probe
		// engine phase sink, episode detector, quality history rollup, the
		// retention sweeper) has stopped by now. Without this the handle
		// outlives shutdown — harmless at process exit, but it keeps the file
		// locked for tests and in-process restarts on Windows.
		if probeExtStore != nil {
			_ = probeExtStore.Close()
		}
	}
}

// peerForwardHook adapts the (optional) peer reporter to the discovery
// SinkAdapter.Forward signature; nil reporter keeps passive sightings local.
func peerForwardHook(r *scannerv2peer.Reporter) func(ctx context.Context, rep scannerv2.HostReport) {
	if r == nil {
		return nil
	}
	return r.ReportPassive
}
