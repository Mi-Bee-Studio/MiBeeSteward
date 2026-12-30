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
	"mibee-steward/internal/domain"
)

// registerAgentTokenRoutes registers /api/v1/agents/tokens.
func registerAgentTokenRoutes(r chi.Router, agentAdminHandler *handler.AgentAdminHandler, networksHandler *handler.AgentNetworksHandler) {
	r.Route("/api/v1/agents/tokens", func(r chi.Router) {
		r.Use(middleware.RequireCapability(domain.CapAgentManage))
		r.Post("/", agentAdminHandler.Create)
		r.Get("/", agentAdminHandler.List)
		r.Post("/{id}/revoke", agentAdminHandler.Revoke)
		r.Delete("/{id}", agentAdminHandler.Delete)
		// Multi-network grants (E3): one agent token may collect for several
		// networks; CIDR attribution routes each reported host to its network.
		r.Get("/{id}/networks", networksHandler.Get)
		r.Put("/{id}/networks", networksHandler.Put)
	})
}

// registerAgentRoutes registers the agent report and
// command-channel endpoints under /api/v1/agents.
func registerAgentRoutes(r chi.Router, agentReportHandler *handler.AgentReportHandler, agentProbeReportHandler *handler.AgentProbeReportHandler, agentEgressReportHandler *handler.AgentEgressReportHandler, agentPathReportHandler *handler.AgentPathReportHandler, agentCommandHandler *handler.AgentCommandHandler, agentFingerprintsHandler *handler.AgentFingerprintsHandler, agentUpdateHandler *handler.AgentUpdateHandler) {
	r.Route("/api/v1/agents", func(r chi.Router) {
		r.Use(middleware.RequireAgentToken)
		r.Post("/report", agentReportHandler.Report)
		r.Post("/probe-report", agentProbeReportHandler.Report)
		// Egress/path extension (#718/#719): agent-side collector and tracer
		// report batches. Recording only - no notifications from this path.
		r.Post("/egress-report", agentEgressReportHandler.Report)
		r.Post("/path-report", agentPathReportHandler.Report)
		// Agent command channel (Phase 5c): the agent polls pending commands
		// (GET /commands), acknowledges (POST /commands/{id}/ack), executes, and
		// reports the result (POST /commands/{id}/complete). Pull model.
		r.Get("/commands", agentCommandHandler.Poll)
		r.Post("/commands/{id}/ack", agentCommandHandler.Ack)
		r.Post("/commands/{id}/complete", agentCommandHandler.Complete)
		// Fingerprint distribution channel: agents poll with their last-applied
		// revision and pull a tar.gz corpus when the center's moved — corpus
		// updates without touching any agent binary (fpsync format).
		r.Get("/fingerprints", agentFingerprintsHandler.Get)
		// Signed agent binary distribution: the agent downloads the artifact
		// the center's signed manifest names for its os/arch.
		r.Get("/update/artifacts/{os}/{arch}", agentUpdateHandler.Artifact)
	})
}

// registerAgentUpdateRoutes registers the admin-side agent update policy and
// per-agent manual upgrade/rollback endpoints.
func registerAgentUpdateRoutes(r chi.Router, agentUpdateHandler *handler.AgentUpdateHandler) {
	r.With(middleware.RequireCapability(domain.CapAgentManage)).Get("/api/v1/agents/update/policy", agentUpdateHandler.GetPolicy)
	r.With(middleware.RequireCapability(domain.CapAgentManage)).Put("/api/v1/agents/update/policy", agentUpdateHandler.PutPolicy)
	r.With(middleware.RequireCapability(domain.CapAgentManage)).Post("/api/v1/agents/{agentId}/update", agentUpdateHandler.Upgrade)
	r.With(middleware.RequireCapability(domain.CapAgentManage)).Post("/api/v1/agents/{agentId}/rollback", agentUpdateHandler.Rollback)
}

// registerAgentCommandAdminRoutes registers the admin-side agent
// command enqueue and fleet status endpoints.
func registerAgentCommandAdminRoutes(r chi.Router, agentCommandHandler *handler.AgentCommandHandler) {
	// Admin-side command management: enqueue a command for an agent (POST) +
	// view all commands (GET). Separate route group (CapAgentManage, not agent
	// token).
	r.Route("/api/v1/agents/{agentId}/commands", func(r chi.Router) {
		r.Use(middleware.RequireCapability(domain.CapAgentManage))
		r.Post("/", agentCommandHandler.Create)
	})
	r.With(middleware.RequireCapability(domain.CapAgentManage)).Get("/api/v1/agents/commands/all", agentCommandHandler.ListAll)
	// Fleet-observability table (#278): version / uptime / clock offset /
	// last-report per agent. CapAgentManage (the agents capability, viewer
	// roles already see device-derived data elsewhere; this is admin-plane
	// fleet telemetry).
	r.With(middleware.RequireCapability(domain.CapAgentManage)).Get("/api/v1/agents/status", agentCommandHandler.FleetStatus)
}
