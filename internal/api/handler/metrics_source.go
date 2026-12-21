// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
)

// MetricsSourceHandler serves the remote TSDB (Prometheus/VictoriaMetrics)
// settings surface: the settings-center CRUD + connection test, and
// the per-device node_exporter metric charts proxy.
type MetricsSourceHandler struct {
	svc     *service.MetricsSourceService
	queries *db.Queries
}

// NewMetricsSourceHandler creates the handler.
func NewMetricsSourceHandler(svc *service.MetricsSourceService, dbtx db.DBTX) *MetricsSourceHandler {
	return &MetricsSourceHandler{svc: svc, queries: db.New(dbtx)}
}

// metricsSourceSettingsResponse is the masked projection returned by GET/PUT:
// the secret never round-trips to the client, only has_secret does.
type metricsSourceSettingsResponse struct {
	Enabled   bool   `json:"enabled"`
	Kind      string `json:"kind"`
	URL       string `json:"url"`
	AuthType  string `json:"auth_type"`
	Username  string `json:"username"`
	HasSecret bool   `json:"has_secret"`
	ManagedBy string `json:"managed_by"` // overlay | yaml | ""
}

type metricsSourceResponse struct {
	Settings metricsSourceSettingsResponse   `json:"settings"`
	Test     service.MetricsSourceTestStatus `json:"test"`
}

// Get handles GET /api/v1/metrics-source.
func (h *MetricsSourceHandler) Get(w http.ResponseWriter, _ *http.Request) {
	JSON(w, http.StatusOK, h.buildResponse(context.Background()))
}

// Update handles PUT /api/v1/metrics-source: validates + persists, then runs
// a connection test inline (its outcome persists either way) so the UI can
// immediately show link state.
func (h *MetricsSourceHandler) Update(w http.ResponseWriter, r *http.Request) {
	var req service.MetricsSourceSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if err := h.svc.Save(r.Context(), req); err != nil {
		var bp *service.BadMetricsParamError
		if errors.As(err, &bp) {
			Error(w, http.StatusBadRequest, bp.Msg)
			return
		}
		slog.Error("metrics source settings save failed", "error", err)
		Error(w, http.StatusInternalServerError, "failed to save metrics source settings")
		return
	}
	// Best-effort inline test: a failed test must not fail the save.
	_, _ = h.svc.TestConnection(r.Context())
	JSON(w, http.StatusOK, h.buildResponse(r.Context()))
}

// Test handles POST /api/v1/metrics-source/test. A failed test is a RESULT
// (HTTP 200, ok:false + message), not a transport error — the UI renders it.
func (h *MetricsSourceHandler) Test(w http.ResponseWriter, r *http.Request) {
	status, err := h.svc.TestConnection(r.Context())
	if err != nil && status.Message == "" {
		slog.Error("metrics source connection test failed", "error", err)
		Error(w, http.StatusInternalServerError, "failed to test metrics source")
		return
	}
	JSON(w, http.StatusOK, map[string]any{"test": status})
}

// DeviceMetrics handles GET /api/v1/devices/{id}/metrics?panel=&range=.
// Structured empty states (source disabled / device without exporter) come
// back as HTTP 200 with a status field, so the UI renders a hint instead of
// an error banner.
func (h *MetricsSourceHandler) DeviceMetrics(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		Error(w, http.StatusBadRequest, "invalid device id")
		return
	}
	device, err := h.queries.GetDevice(r.Context(), id)
	if err != nil {
		Error(w, http.StatusNotFound, "device not found")
		return
	}
	panel := r.URL.Query().Get("panel")
	if panel == "" {
		panel = service.MetricsPanelCPU
	}
	rangeKey := r.URL.Query().Get("range")
	if rangeKey == "" {
		rangeKey = "1h"
	}

	result, err := h.svc.DeviceMetrics(r.Context(), device.NodeExporterUrl, device.IpAddress, panel, rangeKey)
	if err != nil {
		var bp *service.BadMetricsParamError
		if errors.As(err, &bp) {
			Error(w, http.StatusBadRequest, bp.Msg)
			return
		}
		Error(w, http.StatusBadGateway, err.Error())
		return
	}
	JSON(w, http.StatusOK, result)
}

// buildResponse assembles the masked settings + last test outcome.
func (h *MetricsSourceHandler) buildResponse(_ context.Context) metricsSourceResponse {
	ms, source := h.svc.Resolve()
	return metricsSourceResponse{
		Settings: metricsSourceSettingsResponse{
			Enabled:   ms.Enabled,
			Kind:      ms.Kind,
			URL:       ms.URL,
			AuthType:  ms.AuthType,
			Username:  ms.Username,
			HasSecret: ms.Secret != "",
			ManagedBy: source,
		},
		Test: h.svc.LastTest(),
	}
}
