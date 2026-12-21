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
	"database/sql"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/domain"
)

// registerMetricsSourceRoutes registers /api/v1/metrics-source (the
// Web-managed remote Prometheus/VictoriaMetrics settings). Reads ride
// CapDashboardRead (the dashboards' data-source capability — the device
// metrics charts are a read surface); writes + connection test ride
// CapDashboardManage. No new capability: the role matrix stays untouched.
func registerMetricsSourceRoutes(r chi.Router, metricsSourceHandler *handler.MetricsSourceHandler) {
	r.Route("/api/v1/metrics-source", func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDashboardRead))
			r.Get("/", metricsSourceHandler.Get)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDashboardManage))
			r.Put("/", metricsSourceHandler.Update)
			r.Post("/test", metricsSourceHandler.Test)
		})
	})
}

// registerDeviceMetricsRoutes registers /api/v1/devices/{id}/metrics — the
// per-device node_exporter metric charts proxy. Device-scoped like the
// other detail-page subresources (NetworkScope + ValidateDeviceScope), read
// capability = CapDeviceRead.
func registerDeviceMetricsRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, metricsSourceHandler *handler.MetricsSourceHandler) {
	r.Route("/api/v1/devices/{id}/metrics", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", metricsSourceHandler.DeviceMetrics)
	})
}
