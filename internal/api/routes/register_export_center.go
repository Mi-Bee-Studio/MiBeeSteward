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
	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/domain"
)

// registerExportCenterRoutes registers /api/v1/exports/* — the export &
// integration center. Read surface (overview + candidates + the artifact
// catalog) rides CapDashboardRead like the settings center's GET endpoints;
// the confirm write and every artifact download (SSH/Zabbix/NetBox inventory
// exports + the full ecosystem registry) require CapDashboardManage. No new
// capability: the role matrix stays untouched.
//
// Object-level scope (#138): the whole subtree runs behind NetworkScope so
// every handler resolves the caller's granted networks — a closed-mode viewer
// exports only their scope's inventory, and confirming an out-of-scope device
// 404s like an unregistered one.
func registerExportCenterRoutes(r chi.Router, exportCenterHandler *handler.ExportCenterHandler, scopeResolver *scoperesolver.Resolver) {
	r.Route("/api/v1/exports", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDashboardRead))
			r.Get("/overview", exportCenterHandler.GetOverview)
			r.Get("/candidates", exportCenterHandler.ListCandidates)
			r.Get("/formats", exportCenterHandler.ListFormats)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDashboardManage))
			r.Post("/exporters/confirm", exportCenterHandler.ConfirmExporter)
			r.Get("/ssh-config", exportCenterHandler.ExportSSHConfig)
			r.Get("/zabbix", exportCenterHandler.ExportZabbix)
			r.Get("/netbox", exportCenterHandler.ExportNetBox)
			r.Get("/artifacts/{id}", exportCenterHandler.ExportArtifact)
		})
	})
}
