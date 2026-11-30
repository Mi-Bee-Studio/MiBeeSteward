// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"database/sql"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
	"mibee-steward/internal/wake"
)

// wakeAuditAdapter bridges the wake package's narrow AuditLogger interface to
// the project's AuditRepository. Keeping the adapter here (rather than having
// wake import service) avoids a dependency cycle and keeps the action package
// testable with a nil logger.
type wakeAuditAdapter struct {
	repo *service.AuditRepository
}

func (a wakeAuditAdapter) Log(ctx context.Context, e wake.AuditEntry) {
	if a.repo == nil {
		return
	}
	a.repo.Log(ctx, service.AuditLog{
		UserID:       e.UserID,
		Action:       e.Action,
		ResourceType: e.ResourceType,
		ResourceID:   e.ResourceID,
		IPAddress:    e.IPAddress,
		UserAgent:    e.UserAgent,
		Details:      e.Details,
	})
}

// registerWakeRoutes wires the Wake-on-LAN action surface. Wake is an ACTION,
// not a device-field edit: the remote-network write fence deliberately does
// NOT apply here, so an operator can wake a device in an agent-managed network.
// Object scope still applies (the user must see the device's network).
func registerWakeRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, wakeHandler *handler.WakeHandler) {
	r.Route("/api/v1/devices/{id}/wake", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDeviceRead))
			r.Get("/", wakeHandler.Status)
			r.Get("/attempts", wakeHandler.Attempts)
		})
		r.With(middleware.RequireCapability(domain.CapDeviceWake)).Post("/", wakeHandler.Wake)
		r.With(middleware.RequireCapability(domain.CapDeviceWrite)).Put("/config", wakeHandler.UpdateConfig)
	})

	r.Route("/api/v1/wake-schedules", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.RequireCapability(domain.CapDeviceWake))
		r.Get("/", wakeHandler.ListSchedules)
		r.Post("/", wakeHandler.CreateSchedule)
		r.Put("/{id}", wakeHandler.UpdateSchedule)
		r.Delete("/{id}", wakeHandler.DeleteSchedule)
		r.Post("/{id}/trigger", wakeHandler.TriggerSchedule)
	})
}
