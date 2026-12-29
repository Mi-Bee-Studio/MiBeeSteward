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
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
)

// ExportHandler handles data export endpoints.
type ExportHandler struct {
	svc *service.ExportService
}

// NewExportHandler creates a new ExportHandler.
func NewExportHandler(svc *service.ExportService) *ExportHandler {
	return &ExportHandler{svc: svc}
}

// ExportDevices handles GET /api/v1/devices/export?format=csv — the query
// mirrors the device LIST endpoint (#current-filters export): whatever
// status/type/search/lifecycle/network/tag/created-range/sort the page is
// showing is what the export contains. Object-level network scope applies on
// top (a closed-mode caller exports only their granted networks).
func (h *ExportHandler) ExportDevices(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		Error(w, http.StatusBadRequest, "unsupported export format, use csv or json")
		return
	}

	filter, err := parseDeviceFilterQuery(r)
	if err != nil {
		Error(w, http.StatusBadRequest, err.Error())
		return
	}

	contentType, filename := exportHeaders(format, "devices")

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", filename)

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	if err := h.svc.Devices(r.Context(), format, w, filter); err != nil {
		Error(w, http.StatusInternalServerError, "export failed")
	}
}

// parseDeviceFilterQuery maps the device-list query params onto a
// domain.DeviceFilter — the same contract DeviceHandler.List uses, minus
// pagination (the export streams everything matching the filter). Archived
// defaults to "all" (the export is the whole inventory, matching the
// historical behavior; archived=only narrows the stream to the archive).
func parseDeviceFilterQuery(r *http.Request) (domain.DeviceFilter, error) {
	q := r.URL.Query()
	filter := domain.DeviceFilter{
		Status:   q.Get("status"),
		Type:     q.Get("type"),
		Search:   q.Get("search"),
		SortBy:   q.Get("sort"),
		Order:    q.Get("order"),
		Archived: "all",
	}
	if v := q.Get("archived"); v != "" {
		filter.Archived = v
	}
	if v := q.Get("created_from"); v != "" {
		if t, ok := parseFlexibleTime(v); ok {
			filter.CreatedAtFrom = &t
		}
	}
	if v := q.Get("created_to"); v != "" {
		if t, ok := parseFlexibleTime(v); ok {
			filter.CreatedAtTo = &t
		}
	}
	if v := q.Get("network_id"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			filter.NetworkID = &id
		} else {
			return filter, nil //nolint:nilerr // malformed ids degrade to "no filter", same as the list
		}
	}
	if v := q.Get("tag_id"); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			filter.TagID = &id
		}
	}
	if v := q.Get("lifecycle_state"); domain.ValidLifecycleState(v) {
		filter.LifecycleState = v
	}
	// Object-level network scope (#138 Phase 2), same as the list endpoint.
	if scope := domain.ScopeFromContext(r.Context()); !scope.IsGlobal() {
		filter.ScopeRestricted = true
		filter.ScopeNetworkIDs = scope.NetworkIDs
	}
	return filter, nil
}

// ExportHeartbeatResults handles GET /api/v1/devices/{id}/heartbeat-results/export?format=csv
func (h *ExportHandler) ExportHeartbeatResults(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || id <= 0 {
		Error(w, http.StatusBadRequest, "invalid device ID")
		return
	}

	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		Error(w, http.StatusBadRequest, "unsupported export format, use csv or json")
		return
	}

	contentType, filename := exportHeaders(format, "heartbeat-results")

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", filename)

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	if err := h.svc.HeartbeatResults(r.Context(), id, format, w); err != nil {
		Error(w, http.StatusInternalServerError, "export failed")
	}
}

// ExportAuditLogs handles GET /api/v1/audit-logs/export?format=csv — the query
// mirrors the audit LIST endpoint (user_id/action/resource_type/date range/
// search), so the export contains exactly what the page is showing.
func (h *ExportHandler) ExportAuditLogs(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		Error(w, http.StatusBadRequest, "unsupported export format, use csv or json")
		return
	}

	filter, err := parseAuditFilterQuery(r)
	if err != nil {
		Error(w, http.StatusBadRequest, err.Error())
		return
	}

	contentType, filename := exportHeaders(format, "audit-logs")

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", filename)

	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	if err := h.svc.AuditLogs(r.Context(), format, w, filter); err != nil {
		Error(w, http.StatusInternalServerError, "export failed")
	}
}

// parseAuditFilterQuery maps the audit-list query onto domain.AuditLogFilter
// (no pagination: the export streams everything matching the filter).
func parseAuditFilterQuery(r *http.Request) (domain.AuditLogFilter, error) {
	return parseAuditQuery(r.URL.Query())
}

// exportHeaders returns Content-Type and Content-Disposition for the given format.
func exportHeaders(format, baseName string) (contentType, contentDisposition string) {
	if format == "json" {
		return "application/json; charset=utf-8",
			`attachment; filename="` + baseName + `.json"`
	}
	return "text/csv; charset=utf-8",
		`attachment; filename="` + baseName + `.csv"`
}
