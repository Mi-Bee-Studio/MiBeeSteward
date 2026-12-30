// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package routes

import (
	"database/sql"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
)

// registerIterationRoutes groups the cross-cutting read surfaces added in the
// UX/consistency iteration: global scope-safe search (Ctrl+K) and the advisory
// fleet compatibility check. Keeping them out of the 75KB router assembly
// keeps capability/scope wiring reviewable in one place.
func registerIterationRoutes(r chi.Router, dbConn *sql.DB, scopeResolver *scoperesolver.Resolver, fpRev func() string, updateSvc *service.AgentUpdateService) {
	searchHandler := handler.NewSearchHandler(dbConn)
	r.With(
		middleware.RequireCapability(domain.CapDeviceRead),
		middleware.NetworkScope(scopeResolver),
	).Get("/api/v1/search", searchHandler.Search)

	// Batch certificate expiry summary (one read instead of ~100 per-target
	// requests that tripped the global rate limiter on the probes page).
	r.With(middleware.RequireCapability(domain.CapProbeRead)).Get(
		"/api/v1/probe-targets/certificates/summary",
		handler.NewCertExpirySummaryHandler(dbConn).Summary)

	compatHandler := handler.NewCompatibilityHandler(dbConn, fpRev)
	if updateSvc != nil {
		compatHandler.SetPolicyProvider(func() (string, string) {
			p := updateSvc.EffectivePolicy()
			desired := p.DesiredVersion
			if m := updateSvc.Manifest(); m != nil && m.Version != "" {
				desired = m.Version
			}
			return p.MinAgentVersion, desired
		})
	}
	r.With(middleware.RequireCapability(domain.CapAgentManage)).Get("/api/v1/fleet/compatibility", compatHandler.Compatibility)
}
