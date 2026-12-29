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

	"mibee-steward/internal/config"
	"mibee-steward/internal/service"
	scannerv2peer "mibee-steward/internal/service/peer"
	scannerv2 "mibee-steward/internal/service/scannerv2"
)

// NewRouter creates and returns the main HTTP router with all routes registered.
// It requires the database connection and configuration to set up auth and user routes.
func NewRouter(dbConn *sql.DB, cfg *config.Config) (http.Handler, *service.HeartbeatService, func()) {
	w := &routerWiring{dbConn: dbConn, cfg: cfg}
	w.phaseCoreAuth()
	w.phaseHeartbeatDevices()
	w.phaseScannerEngine()
	w.phaseDiscoveryAndScheduler()
	w.phaseProbeWiring()
	w.phaseHandlersAndRoutes()
	w.phasePublicAndStartup()
	return w.r, w.heartbeatSvc, w.cleanup()
}

// peerForwardHook adapts the (optional) peer reporter to the discovery
// SinkAdapter.Forward signature; nil reporter keeps passive sightings local.
func peerForwardHook(r *scannerv2peer.Reporter) func(ctx context.Context, rep scannerv2.HostReport) {
	if r == nil {
		return nil
	}
	return r.ReportPassive
}
