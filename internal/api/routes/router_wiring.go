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
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/agentupdate"
	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/changedetect"
	"mibee-steward/internal/config"
	crypto "mibee-steward/internal/crypto"
	"mibee-steward/internal/db"
	"mibee-steward/internal/dbopen"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/agentnetworks"
	"mibee-steward/internal/service/agentwatch"
	"mibee-steward/internal/service/archive"
	"mibee-steward/internal/service/copilot"
	demoseed "mibee-steward/internal/service/demoseed"
	"mibee-steward/internal/service/discovery"
	"mibee-steward/internal/service/flows"
	"mibee-steward/internal/service/notification"
	scannerv2peer "mibee-steward/internal/service/peer"
	"mibee-steward/internal/service/probeext"
	probetarget "mibee-steward/internal/service/probetarget"
	scannerv2 "mibee-steward/internal/service/scannerv2"
	scannerv2cleanup "mibee-steward/internal/service/scannerv2/cleanup"
	scannerv2configbackup "mibee-steward/internal/service/scannerv2/configbackup"
	credresolver "mibee-steward/internal/service/scannerv2/credresolver"
	scannerv2discovery "mibee-steward/internal/service/scannerv2/discovery"
	scannerv2engine "mibee-steward/internal/service/scannerv2/engine"
	scannerv2reconcile "mibee-steward/internal/service/scannerv2/reconcile"
	scannerv2runner "mibee-steward/internal/service/scannerv2/runner"
	scannerv2scheduler "mibee-steward/internal/service/scannerv2/scheduler"
	scannerv2task "mibee-steward/internal/service/scannerv2/taskservice"
	"mibee-steward/internal/service/snmptrap"
	"mibee-steward/internal/service/tags"
	"mibee-steward/internal/wake"
)

// routerWiring holds the services, handlers and lifecycle handles assembled
// during NewRouter. Splitting the boot sequence into phases keeps each phase
// independently readable while preserving the exact initialization order.
type routerWiring struct {
	dbConn                   *sql.DB
	cfg                      *config.Config
	r                        *chi.Mux
	tokenBlacklist           *service.TokenBlacklist
	expiry                   time.Duration
	settingsSvc              *service.SettingsService
	err                      error
	userSvc                  *service.UserService
	scannerDB                *dbopen.BusyRetry
	auditDB                  *dbopen.BusyRetry
	probeDB                  *dbopen.BusyRetry
	notifyDB                 *dbopen.BusyRetry
	auditRepo                *service.AuditRepository
	userHandler              *handler.UserHandler
	totpSvc                  *service.TOTPService
	totpHandler              *handler.TOTPHandler
	auditSvc                 *service.AuditService
	auditHandler             *handler.AuditHandler
	batchSvc                 *service.BatchService
	batchHandler             *handler.BatchHandler
	limits                   rateLimiters
	loginLimiter             *middleware.RateLimiter
	globalLimiter            *middleware.RateLimiter
	scanLimiter              *middleware.ScanRateLimiter
	demoActivity             *demoseed.Activity
	scopeResolver            *scoperesolver.Resolver
	networkGrantHandler      *handler.NetworkGrantHandler
	settingsHandler          *handler.SettingsHandler
	copilotSvc               *copilot.Service
	copilotHandler           *handler.CopilotHandler
	heartbeatDBPath          string
	hbStore                  *service.HeartbeatStore
	heartbeatSvc             *service.HeartbeatService
	exportHandler            *handler.ExportHandler
	deviceRepo               *service.DeviceRepository
	deviceSvc                *service.DeviceService
	deviceHandler            *handler.DeviceHandler
	tagSvc                   *tags.Service
	tagHandler               *handler.TagHandler
	scanQueries              *db.Queries
	networkSvc               *service.NetworkService
	networkHandler           *handler.NetworkHandler
	neighborHandler          *handler.NeighborHandler
	speaksHandler            *handler.DeviceSpeaksHandler
	sightingsHandler         *handler.DeviceSightingsHandler
	interfacesHandler        *handler.DeviceInterfacesHandler
	topologyHandler          *handler.TopologyHandler
	subnetHandler            *handler.SubnetHandler
	tlsCertHandler           *handler.TLSCertHandler
	deviceConfigHandler      *handler.DeviceConfigHandler
	networkID                int64
	scannerPortSpec          string
	fpManagedDir             string
	credCipher               *crypto.Cipher
	credResolver             *credresolver.Resolver
	discSvcRef               *scannerv2discovery.Service
	seedFromPassive          func(ip string) []scannerv2.Evidence
	v2Engine                 *scannerv2engine.Engine
	engineErr                error
	scanRunner               *scannerv2runner.Runner
	changeWatcher            *changedetect.Watcher
	changeRecorder           *changedetect.DBRecorder
	leaseTTL                 time.Duration
	leaseSweepInterval       time.Duration
	leaseSweepCtx            context.Context
	leaseSweepCancel         context.CancelFunc
	leaseSweeper             *scannerv2runner.LeaseSweeper
	reconcileInterval        time.Duration
	reconcileCtx             context.Context
	reconcileCancel          context.CancelFunc
	reconciler               *scannerv2reconcile.Service
	hsBackfillCtx            context.Context
	hsBackfillCancel         context.CancelFunc
	peerReporter             *scannerv2peer.Reporter
	discSvc                  *scannerv2discovery.Service
	discCancel               context.CancelFunc
	frameSrcWG               sync.WaitGroup
	discSvcForStatus         *scannerv2discovery.Service
	peerCancel               context.CancelFunc
	flowSvc                  *flows.Service
	trapReceiver             *snmptrap.Receiver
	listenWatchCancel        context.CancelFunc
	discoveryMDNS            *discovery.Registrar
	discoveryUDP             *discovery.Responder
	agentCmdSvc              *service.AgentCommandService
	agentUpdateSvc           *service.AgentUpdateService
	agentUpdateHandler       *handler.AgentUpdateHandler
	agentUpdateManager       *agentupdate.Manager
	agentUpdateCtx           context.Context
	agentUpdateCancel        context.CancelFunc
	agentUpdateWG            sync.WaitGroup
	wakeSvc                  *wake.Service
	wakeErr                  error
	scanScheduler            *scannerv2scheduler.Scheduler
	schedErr                 error
	scanTaskService          *scannerv2task.Service
	scannerHandler           *handler.ScannerHandler
	scannerTaskHandler       *handler.ScannerTaskHandler
	scannerResultHandler     *handler.ScannerResultHandler
	probeExtStore            *probeext.Store
	probeEngine              *probetarget.Engine
	probeTargetSvc           *probetarget.Service
	probeDispatcher          *probetarget.AgentDispatcher
	probeDispatchCtx         context.Context
	probeDispatchCancel      context.CancelFunc
	agentProbeReportHandler  *handler.AgentProbeReportHandler
	probeTargetHandler       *handler.ProbeTargetHandler
	probeQualitySvc          *probetarget.QualityService
	probeQualityStop         chan struct{}
	probeQualityHandler      *handler.ProbeQualityHandler
	probeExtSvc              *probeext.Service
	episodeSvc               *probeext.EpisodeService
	probeExtHandler          *handler.ProbeExtHandler
	probeAutogenSvc          *probetarget.AutogenService
	probeAutogenStop         chan struct{}
	probeAutogenHandler      *handler.AutogenHandler
	credentialHandler        *handler.CredentialHandler
	sshCredentialHandler     *handler.SSHCredentialHandler
	agentNetworkStore        *agentnetworks.Store
	agentAdminHandler        *handler.AgentAdminHandler
	agentReportHandler       *handler.AgentReportHandler
	agentCommandHandler      *handler.AgentCommandHandler
	agentFingerprintsHandler *handler.AgentFingerprintsHandler
	agentEgressReportHandler *handler.AgentEgressReportHandler
	agentPathReportHandler   *handler.AgentPathReportHandler
	fingerprintAdminHandler  *handler.FingerprintAdminHandler
	changeLogHandler         *handler.ChangeLogHandler
	changeWatchHandler       *handler.ChangeWatchHandler
	cleanupSvc               *scannerv2cleanup.Service
	archiveSvc               *archive.Service
	archiveHandler           *handler.ArchiveHandler
	configBackupSvc          *scannerv2configbackup.Service
	deviceSystemRepo         *service.DeviceSystemRepository
	deviceSystemSvc          *service.DeviceSystemService
	deviceSystemHandler      *handler.DeviceSystemHandler
	diagnosisHandler         *handler.DeviceDiagnosisHandler
	identityHandler          *handler.IdentityHandler
	uploadPath               string
	maxFileSize              int64
	uploadSvc                *service.UploadService
	docSvc                   *service.DocumentService
	docHandler               *handler.DocumentHandler
	heartbeatHandler         *handler.HeartbeatHandler
	fingerprintSvc           *service.FingerprintReportService
	fingerprintHandler       *handler.FingerprintHandler
	dashSvc                  *service.DashboardService
	dashHandler              *handler.DashboardHandler
	metricsSourceSvc         *service.MetricsSourceService
	metricsSourceHandler     *handler.MetricsSourceHandler
	exportCenterHandler      *handler.ExportCenterHandler
	linkHandler              *handler.LinkHandler
	notificationSvc          *service.NotificationService
	notificationDispatcher   *notification.Dispatcher
	notificationHandler      *handler.NotificationHandler
	ruleEngine               *notification.RuleEngine
	agentWatcher             *agentwatch.Sweeper
	metricsPath              string
	sdHandler                *handler.SDHandler
	deviceMetricsCtx         context.Context
	deviceMetricsCancel      context.CancelFunc
	spaHandler               http.Handler
}
