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
	"net/http"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scoperesolver"
	"mibee-steward/internal/domain"
)

// registerDeviceRoutes registers /api/v1/devices list, stats,
// detail, and write endpoints.
func registerDeviceRoutes(r chi.Router, exportHandler *handler.ExportHandler, deviceHandler *handler.DeviceHandler, batchHandler *handler.BatchHandler, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB) {
	r.Route("/api/v1/devices", func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDeviceRead))
			r.Use(middleware.NetworkScope(scopeResolver))
			r.Get("/export", exportHandler.ExportDevices)
			r.Get("/", deviceHandler.List)
			r.Get("/stats", deviceHandler.GetStats)
			r.With(middleware.ValidateDeviceScope(dbConn)).Get("/{id}", deviceHandler.Get)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDeviceWrite))
			r.Use(middleware.NetworkScope(scopeResolver))
			r.Post("/", deviceHandler.Create)
			// Network-origin read-only fence (#379): mirrored devices (agent
			// or peer network) reject hand edits with 403.
			fence := []func(http.Handler) http.Handler{
				middleware.ValidateDeviceScope(dbConn),
				middleware.RejectRemoteNetworkWrite(dbConn),
			}
			r.With(fence...).Put("/{id}", deviceHandler.Update)
			r.With(fence...).Delete("/{id}", deviceHandler.Delete)
			r.Post("/batch-delete", batchHandler.BatchDeleteDevices)
			r.Post("/batch-update-status", batchHandler.BatchUpdateDeviceStatus)
			r.Post("/batch-update-network", batchHandler.BatchUpdateDeviceNetwork)
		})
	})
}

// registerDeviceSystemRoutes registers
// /api/v1/devices/{id}/systems.
func registerDeviceSystemRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, deviceSystemHandler *handler.DeviceSystemHandler) {
	r.Route("/api/v1/devices/{id}/systems", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDeviceRead))
			r.Get("/", deviceSystemHandler.ListByDevice)
			r.Get("/{systemId}", deviceSystemHandler.Get)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDeviceWrite))
			r.Use(middleware.RejectRemoteNetworkWrite(dbConn))
			r.Post("/", deviceSystemHandler.Create)
			r.Put("/{systemId}", deviceSystemHandler.Update)
			r.Delete("/{systemId}", deviceSystemHandler.Delete)
		})
	})
}

// registerDeviceNeighborRoutes registers the per-device L2
// neighbor listing.
func registerDeviceNeighborRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, neighborHandler *handler.NeighborHandler) {
	// Device L2 neighbors (Bridge-MIB / LLDP / CDP / ARP), read-only. Feeds
	// the detail-page Neighbors panel.
	r.Route("/api/v1/devices/{id}/neighbors", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", neighborHandler.ListByDevice)
	})
}

// registerDeviceInterfacesRoutes registers the per-device interface census
// (#529): the IF-MIB port list with per-port addresses.
func registerDeviceInterfacesRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, interfacesHandler *handler.DeviceInterfacesHandler) {
	// Device interface census, read-only. Feeds the detail-page Interfaces
	// panel.
	r.Route("/api/v1/devices/{id}/interfaces", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", interfacesHandler.ListByDevice)
	})
}

// registerDeviceSightingsRoutes registers the per-device address-observation
// history (#527/#529): where the device was seen, via which vantage.
func registerDeviceSightingsRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, sightingsHandler *handler.DeviceSightingsHandler) {
	// Device sighting history, read-only. Feeds the detail-page Sightings
	// panel; ?vantage= filters to one reporting agent ("" = center-local).
	r.Route("/api/v1/devices/{id}/sightings", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", sightingsHandler.ListByDevice)
	})
}

// registerIdentityRoutes registers identity review, durable governance history,
// and explicit human merge/alias actions. Body-carried device ids are authorized
// by the service; route middleware cannot see them.
func registerIdentityRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, identityHandler *handler.IdentityHandler) {
	r.Route("/api/v1/identity", func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDeviceRead))
			r.Use(middleware.NetworkScope(scopeResolver))
			r.Get("/candidates", identityHandler.ListCandidates)
			r.Get("/merges", identityHandler.ListMerges)
			r.Get("/aliases", identityHandler.ListAliases)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDeviceWrite))
			r.Use(middleware.NetworkScope(scopeResolver))
			r.Post("/merges", identityHandler.CreateMerge)
			r.Post("/merges/{id}/undo", identityHandler.UndoMerge)
			r.Post("/aliases", identityHandler.ApproveAlias)
			r.Post("/aliases/{id}/revoke", identityHandler.RevokeAlias)
		})
	})
}

// registerDeviceIdentityRoutes registers the per-device identity projection.
func registerDeviceIdentityRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, identityHandler *handler.IdentityHandler) {
	r.Route("/api/v1/devices/{id}/identity", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", identityHandler.GetDeviceIdentity)
		r.Get("/timeline", identityHandler.GetTimeline)
	})
}

// registerCopilotRoutes registers the operator status and explicit, read-only
// AI explanation request. No route invokes a provider automatically.
func registerCopilotRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, copilotHandler *handler.CopilotHandler) {
	r.Route("/api/v1/copilot", func(r chi.Router) {
		r.Use(middleware.RequireCapability(domain.CapCopilotUse))
		r.Get("/status", copilotHandler.Status)
	})
	r.Route("/api/v1/devices/{id}/diagnosis/explanations", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapCopilotUse))
		r.Post("/", copilotHandler.ExplainDiagnosis)
	})
}

// registerDeviceDiagnosisRoutes registers the per-device network-anomaly
// verdict (#761): address timeline with liveness facts + classified
// findings with an evidence chain. Read-only.
func registerDeviceDiagnosisRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, diagnosisHandler *handler.DeviceDiagnosisHandler) {
	r.Route("/api/v1/devices/{id}/diagnosis", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", diagnosisHandler.Get)
	})
}

// registerDeviceSpeaksRoutes registers the per-device speaks-with traffic
// profile (#500).
func registerDeviceSpeaksRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, speaksHandler *handler.DeviceSpeaksHandler) {
	// Device traffic peers (passive flow aggregates), read-only. Feeds the
	// detail-page Traffic Profile panel.
	r.Route("/api/v1/devices/{id}/speaks", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", speaksHandler.ListByDevice)
	})
}

// registerDeviceCertificateRoutes registers the per-device TLS
// certificate listing.
func registerDeviceCertificateRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, tlsCertHandler *handler.TLSCertHandler) {
	// Device TLS certificates (https/ldaps/imaps/etc), read-only. Feeds the
	// detail-page TLS Certificates sub-panel and the per-port certificate Modal
	// (full chain + PEM).
	r.Route("/api/v1/devices/{id}/certificates", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/", tlsCertHandler.ListByDevice)
	})
}

// registerDeviceConfigRoutes registers the per-device
// running-config history.
func registerDeviceConfigRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, deviceConfigHandler *handler.DeviceConfigHandler) {
	// Device running-config history (#137, Oxidized/RANCID-style), read-only.
	// The list omits config_text; the detail + diff views load it on demand.
	// Registered before /{configId} so the static /diff segment wins over the
	// param (chi prefers literal over wildcard).
	r.Route("/api/v1/devices/{id}/configs", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapConfigRead))
		r.Get("/", deviceConfigHandler.List)
		r.Get("/diff", deviceConfigHandler.Diff)
		r.Get("/{configId}", deviceConfigHandler.Get)
	})
}

// registerDocumentRoutes registers /api/v1/documents.
func registerDocumentRoutes(r chi.Router, docHandler *handler.DocumentHandler) {
	r.Route("/api/v1/documents", func(r chi.Router) {
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDocumentRead))
			r.Get("/", docHandler.List)
			r.Get("/{id}", docHandler.Get)
			r.Get("/{id}/download", docHandler.Download)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDocumentWrite))
			r.Post("/", docHandler.CreateURL)
			r.Post("/upload", docHandler.UploadFile)
			r.Put("/{id}", docHandler.Update)
			r.Delete("/{id}", docHandler.Delete)
			// Undo for the delete-undo toast: restore is a write on the doc.
			r.Post("/{id}/restore", docHandler.Restore)
		})
	})
}

// registerDeviceHeartbeatRoutes registers the heartbeat config,
// results, history, and stats endpoints.
func registerDeviceHeartbeatRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, exportHandler *handler.ExportHandler, heartbeatHandler *handler.HeartbeatHandler) {
	// Device heartbeat configs
	r.Route("/api/v1/devices/{id}/heartbeat-configs", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapHeartbeatRead))
			r.Get("/", heartbeatHandler.ListConfigs)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapHeartbeatManage))
			r.Use(middleware.RejectRemoteNetworkWrite(dbConn))
			r.Post("/", heartbeatHandler.CreateConfig)
		})
	})

	// Heartbeat config CRUD
	r.Route("/api/v1/heartbeat-configs", func(r chi.Router) {
		r.Use(middleware.RequireCapability(domain.CapHeartbeatManage))
		r.Use(middleware.RejectRemoteNetworkWriteFor(middleware.FenceTargetHeartbeatConfig, dbConn))
		r.Put("/{id}", heartbeatHandler.UpdateConfig)
		r.Delete("/{id}", heartbeatHandler.DeleteConfig)
	})

	// Heartbeat results
	r.Route("/api/v1/devices/{id}/heartbeat-results", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapHeartbeatRead))
		r.Get("/export", exportHandler.ExportHeartbeatResults)
		r.Get("/", heartbeatHandler.ListResults)
	})

	// Heartbeat history and stats
	r.Group(func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Use(middleware.RequireCapability(domain.CapHeartbeatRead))
		r.Get("/api/v1/devices/{id}/heartbeat-history", heartbeatHandler.ListHistory)
		r.Get("/api/v1/devices/{id}/heartbeat-stats", heartbeatHandler.GetStats)
	})
}

// registerFingerprintRoutes registers the fingerprint coverage
// report and rule-draft endpoints.
func registerFingerprintRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, fingerprintHandler *handler.FingerprintHandler, copilotHandler *handler.CopilotHandler) {
	r.Group(func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.RequireCapability(domain.CapDeviceRead))
		r.Get("/api/v1/fingerprints/coverage", fingerprintHandler.Coverage)
		r.Post("/api/v1/devices/{uuid}/fingerprint-draft", fingerprintHandler.RuleDraft)
	})
	// AI copilot draft (#788 second capability): same scope chain, but gated
	// by the copilot capability and its own default-off master switch.
	if copilotHandler != nil {
		r.Group(func(r chi.Router) {
			r.Use(middleware.NetworkScope(scopeResolver))
			r.Use(middleware.RequireCapability(domain.CapCopilotUse))
			r.Post("/api/v1/devices/{uuid}/fingerprint-drafts/ai", copilotHandler.DraftFingerprint)
		})
	}
}

// registerDeviceDocumentRoutes registers the device-document
// link endpoints.
func registerDeviceDocumentRoutes(r chi.Router, scopeResolver *scoperesolver.Resolver, dbConn *sql.DB, linkHandler *handler.LinkHandler) {
	r.Route("/api/v1/devices/{id}/documents", func(r chi.Router) {
		r.Use(middleware.NetworkScope(scopeResolver))
		r.Use(middleware.ValidateDeviceScope(dbConn))
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDocumentRead))
			r.Get("/", linkHandler.GetDeviceDocuments)
		})
		r.Group(func(r chi.Router) {
			r.Use(middleware.RequireCapability(domain.CapDocumentWrite))
			// {id} is the device (#379 fence); {docId} is unrelated.
			r.Use(middleware.RejectRemoteNetworkWrite(dbConn))
			r.Post("/", linkHandler.LinkDocument)
			r.Delete("/{docId}", linkHandler.UnlinkDocument)
		})
	})
	r.Route("/api/v1/documents/{id}/devices", func(r chi.Router) {
		r.Use(middleware.RequireCapability(domain.CapDocumentRead))
		r.Get("/", linkHandler.GetDocumentDevices)
	})
}
