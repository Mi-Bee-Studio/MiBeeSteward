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
	"os"
	"time"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/db"
	"mibee-steward/internal/dbopen"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/copilot"
	"mibee-steward/internal/service/tags"
)

func (w *routerWiring) phaseCoreAuth() {
	w.r = chi.NewMux()

	// Initialize JWT auth
	middleware.SetJWTAuth(w.cfg.Auth.JWTSecret)
	// Initialize token blacklist for JWT revocation. Entries expire lazily
	// on read, no cleanup goroutine to leak per NewRouter call.
	w.tokenBlacklist = service.NewTokenBlacklist()
	middleware.SetTokenBlacklist(w.tokenBlacklist)

	// Parse token expiry, default to 24h
	w.expiry = 24 * time.Hour
	if w.cfg.Auth.TokenExpiry != "" {
		if d, err := time.ParseDuration(w.cfg.Auth.TokenExpiry); err == nil {
			w.expiry = d
		}
	}

	// Settings-center overlay (system_settings): runtime-editable settings
	// resolved overlay > YAML > defaults by the services that consume them.
	// A load failure degrades to config-only (writes 503) rather than taking
	// the whole center down.
	w.settingsSvc, w.err = service.NewSettingsService(w.dbConn)
	if w.err != nil {
		slog.Warn("settings overlay unavailable; continuing with config-only settings", "error", w.err)
		w.settingsSvc = nil
	}

	// User service and handler
	w.userSvc = service.NewUserService(w.dbConn, w.cfg.Auth.JWTSecret, w.expiry, w.cfg.Auth.PasswordPolicy)

	// Session-epoch source (#357): the Authenticator rejects tokens whose `tv`
	// claim lags the user's current token_version (bumped on password change).
	middleware.SetTokenVersionSource(w.userSvc.TokenVersion)
	w.userSvc.SetLockoutPolicy(w.cfg.Auth.Lockout)
	if w.settingsSvc != nil {
		w.userSvc.SetSettingsSource(w.settingsSvc)
	}
	// Audit logging
	// SQLITE_BUSY governance (#267): each hot write path gets its own
	// dbopen.BusyRetry wrapper, bounded retry with backoff plus the
	// mibee_sqlite_busy_total{path} counter. Paths that share dbConn below
	// construct their queries from these wrapped handles.
	w.scannerDB = dbopen.WrapBusyRetry(w.dbConn, "scanner")
	w.auditDB = dbopen.WrapBusyRetry(w.dbConn, "audit")
	w.probeDB = dbopen.WrapBusyRetry(w.dbConn, "probe")
	w.notifyDB = dbopen.WrapBusyRetry(w.dbConn, "notification")

	runStartupHygiene(context.Background(), w.dbConn, slog.Default())

	w.auditRepo = service.NewAuditRepository(w.auditDB)

	w.userHandler = handler.NewUserHandler(w.userSvc, w.cfg, w.auditRepo, w.tokenBlacklist)

	// TOTP service and handler
	w.totpSvc = service.NewTOTPService(w.dbConn, w.auditRepo)
	w.userSvc.SetTOTPService(w.totpSvc)
	w.totpHandler = handler.NewTOTPHandler(w.totpSvc, w.userSvc, w.cfg, w.auditRepo)

	// Audit service and handler
	w.auditSvc = service.NewAuditService(w.dbConn)
	w.auditHandler = handler.NewAuditHandler(w.auditSvc)

	// Batch service and handler
	w.batchSvc = service.NewBatchService(w.dbConn, w.auditRepo)
	w.batchHandler = handler.NewBatchHandler(w.batchSvc)

	// NOTE: export handler is constructed after the heartbeat store opens below,
	// so heartbeat-results export can read from the dedicated store. See comment there.
	w.limits = newRateLimiters(w.cfg)
	w.loginLimiter, w.globalLimiter, w.scanLimiter = w.limits.login, w.limits.global, w.limits.scan

	installCoreMiddleware(w.r, w.cfg, w.globalLimiter)

	// API routes (public: health, login, metrics, sd, demo status)
	w.r.Get("/api/v1/health", handler.HealthHandler(w.dbConn))

	w.demoActivity = registerDemoRoutes(w.r, w.cfg, w.dbConn, slog.Default())

	registerAuthRoutes(w.r, w.loginLimiter, w.userHandler, w.totpHandler)

	// fnOS desktop entry (see UserHandler.GatewayLaunch): the NAS gateway
	// forwards /app/mibee-steward here. Registered before the SPA catch-all;
	// on the TCP listener there is no gateway identity, so it just redirects
	// to /login.
	w.r.Get("/app/mibee-steward", w.userHandler.GatewayLaunch)
	w.r.Get("/app/mibee-steward/*", w.userHandler.GatewayLaunch)

	// Object-level network scope resolver (#138 Phase 2). Resolves a user's
	// granted network set (closed mode) or Global (admin / open mode). Consumed
	// by NetworkScope (injects scope into context), the device query paths, and
	// the network-grant management handler (Phase 3, for cache invalidation).
	w.scopeResolver = scoperesolver.New(w.dbConn, domain.ScopeMode(w.cfg.RBAC.ScopeDefault))
	// Network-grant management handler (#138 Phase 3): admin assigns/removes a
	// user's network scope. CapUserManage = admin-only. The handler invalidates
	// the scope resolver cache per affected user so changes apply immediately.
	w.networkGrantHandler = handler.NewNetworkGrantHandler(w.dbConn, w.scopeResolver)

	registerUserRoutes(w.r, w.userHandler, w.batchHandler, w.networkGrantHandler)

	// Settings center: runtime-editable configuration overlay (auth password
	// policy + login lockout today; engine knobs subscribe later). Writes are
	// admin-only (CapUserManage) and land in system_settings, effective on
	// the next validation/login, no restart. /system is read-only instance
	// info for every signed-in role.
	w.settingsHandler = handler.NewSettingsHandler(w.settingsSvc, w.userSvc, w.cfg, w.auditRepo)
	w.copilotSvc = copilot.NewService(w.dbConn, w.cfg.Copilot, w.settingsSvc)
	w.copilotHandler = handler.NewCopilotHandler(w.copilotSvc, w.settingsSvc, w.auditRepo)
	registerSettingsRoutes(w.r, w.settingsHandler, w.copilotHandler)
	registerCopilotRoutes(w.r, w.scopeResolver, w.dbConn, w.copilotHandler)
	// Heartbeat service + its dedicated time-series store. heartbeat_results
	// lives in a separate SQLite file (data/heartbeat.db) so its high write
	// volume (~270k rows/day) doesn't contend with the main DB's CRUD writers.
}

func (w *routerWiring) phaseHeartbeatDevices() {
	w.heartbeatDBPath = heartbeatDBPathFor(w.cfg)
	w.hbStore, w.err = service.OpenHeartbeatStore(w.heartbeatDBPath)
	if w.err != nil {
		slog.Error("failed to open heartbeat store", "path", w.heartbeatDBPath, "error", w.err)
		os.Exit(1)
	}
	w.heartbeatSvc = service.NewHeartbeatService(w.dbConn, w.hbStore, w.cfg)

	// Export handler, bound to the main DB for devices/audit, and to the
	// dedicated heartbeat store for heartbeat_results (which lives in
	// heartbeat.db after the time-series split; the main DB's copy is stale).
	w.exportHandler = handler.NewExportHandler(service.NewExportService(db.New(w.dbConn), w.hbStore.Queries(), w.dbConn))

	// Device routes
	w.deviceRepo = service.NewDeviceRepository(w.dbConn)
	w.deviceSvc = service.NewDeviceService(w.deviceRepo, w.heartbeatSvc)
	w.deviceHandler = handler.NewDeviceHandler(w.deviceSvc)
	registerDeviceRoutes(w.r, w.exportHandler, w.deviceHandler, w.batchHandler, w.scopeResolver, w.dbConn)

	// Tag dictionary (#665): seed the built-ins idempotently, then register
	// the dictionary + per-device assignment surface. Device rows get their
	// dictionary_tags enrichment through the same service.
	w.tagSvc = tags.New(db.New(w.dbConn))
	if err := w.tagSvc.SeedBuiltins(context.Background()); err != nil {
		slog.Warn("tag seed failed (continuing)", "error", err)
	}
	w.deviceHandler.SetTagFiller(w.tagSvc)
	w.tagHandler = handler.NewTagHandler(w.tagSvc)
	registerTagRoutes(w.r, w.tagHandler)
	registerDeviceTagRoutes(w.r, w.scopeResolver, w.dbConn, w.tagHandler)
	// Scanner routes (v2 engine)
	w.scanQueries = db.New(w.dbConn)
	// Wire the DB querier for agent-token verification (RequireAgentToken). Done
	// here so the ingestion routes (registered below) can authenticate agents.
	middleware.SetAgentQueries(w.scanQueries)

	// Network registry, feeds the device-list + change-history network filters
	// and the Networks admin page. Read (List) is any logged-in user; create/
	// update/delete require CapNetworkManage (admin-only capability).
	w.networkSvc = service.NewNetworkService(w.scanQueries, w.dbConn)
	w.networkHandler = handler.NewNetworkHandler(w.scanQueries, w.networkSvc)
	registerNetworkRoutes(w.r, w.networkHandler)

	// L2 topology, neighbors per device (detail page) + the whole-network
	// topology graph (nodes + edges). Read-only; any logged-in user.
	w.neighborHandler = handler.NewNeighborHandler(w.scanQueries)
	w.speaksHandler = handler.NewDeviceSpeaksHandler(w.scanQueries)
	w.sightingsHandler = handler.NewDeviceSightingsHandler(w.scanQueries)
	w.interfacesHandler = handler.NewDeviceInterfacesHandler(w.scanQueries)
	w.topologyHandler = handler.NewTopologyHandler(w.scanQueries)
	// Observed subnets (CIDR/gateway/VLAN linkage written by scan finalize).
	// Read-only; any logged-in user. Same *db.Queries as the neighbors
	// handler (#503).
	w.subnetHandler = handler.NewSubnetHandler(w.scanQueries)
	// TLS certificates per device (detail page TLS sub-panel + Modal). Read-only;
	// any logged-in user. Same *db.Queries as the neighbors handler.
	w.tlsCertHandler = handler.NewTLSCertHandler(w.scanQueries)
	// Versioned running-config history per device (detail page "Config History"
	// tab, #137). Read-only; any logged-in user. The write path is the background
	// configbackup.Service; this handler only reads device_configs.
	w.deviceConfigHandler = handler.NewDeviceConfigHandler(w.scanQueries)

	// Resolve this instance's network identity (networks.id) so discovered
	// devices can be tagged with their origin. Done here (not in migrations)
	// because the value comes from config `network.name`.
}
