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
	"net/url"
	"strconv"
	"time"

	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
)

// AuditHandler handles HTTP requests for audit log endpoints.
type AuditHandler struct {
	svc *service.AuditService
}

// NewAuditHandler creates a new AuditHandler.
func NewAuditHandler(svc *service.AuditService) *AuditHandler {
	return &AuditHandler{svc: svc}
}

// List handles GET /api/v1/audit-logs
func (h *AuditHandler) List(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := ParsePagination(w, r, 50, 500)
	if !ok {
		return
	}

	filter, err := parseAuditQuery(r.URL.Query())
	if err != nil {
		Error(w, http.StatusBadRequest, err.Error())
		return
	}
	filter.Limit = int32(limit)
	filter.Offset = int32(offset)

	resp, err := h.svc.List(r.Context(), filter)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list audit logs")
		return
	}

	SuccessList(w, "audit_logs", resp.AuditLogs, int64(resp.Total), limit, offset)
}

// parseAuditQuery maps the audit filter params (shared by the list endpoint
// and the export) onto domain.AuditLogFilter. Malformed user_id/date values
// degrade to "no filter" (the historical lenient behavior) instead of 400-ing
// a whole page because of one typo'd param.
func parseAuditQuery(q url.Values) (domain.AuditLogFilter, error) {
	var filter domain.AuditLogFilter

	if uid := q.Get("user_id"); uid != "" {
		if parsed, err := strconv.ParseInt(uid, 10, 64); err == nil {
			filter.UserID = &parsed
		}
	}
	if a := q.Get("action"); a != "" {
		filter.Action = &a
	}
	if rt := q.Get("resource_type"); rt != "" {
		filter.ResourceType = &rt
	}
	if df := q.Get("date_from"); df != "" {
		if t, ok := parseAuditTime(df, false); ok {
			filter.DateFrom = &t
		}
	}
	if dt := q.Get("date_to"); dt != "" {
		if t, ok := parseAuditTime(dt, true); ok {
			filter.DateTo = &t
		}
	}
	filter.Search = q.Get("search")
	return filter, nil
}

// parseAuditTime accepts a full RFC3339 timestamp or a bare calendar date
// (YYYY-MM-DD, the page's date inputs' granularity). A bare "from" date reads
// as start-of-day local; a bare "to" date as end-of-day, so the inclusive
// range covers the whole selected day.
func parseAuditTime(s string, endOfDay bool) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		if endOfDay {
			return t.Add(24*time.Hour - time.Second), true
		}
		return t, true
	}
	return time.Time{}, false
}

// Facets handles GET /api/v1/audit-logs/facets, returns the distinct action
// and resource_type values currently in the table, for the audit page filter
// dropdowns (so the dropdowns always match what the backend actually emits).
func (h *AuditHandler) Facets(w http.ResponseWriter, r *http.Request) {
	resp, err := h.svc.Facets(r.Context())
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to load audit facets")
		return
	}
	Success(w, resp)
}
