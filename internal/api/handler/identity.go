// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/domain"
	identitysvc "mibee-steward/internal/service/identity"
)

// IdentityHandler serves identity review, explicit governance, and causal timelines.
type IdentityHandler struct {
	svc *identitysvc.Service
}

func NewIdentityHandler(svc *identitysvc.Service) *IdentityHandler {
	return &IdentityHandler{svc: svc}
}

// ListCandidates handles GET /api/v1/identity/candidates. DeviceIDs lets the
// inventory page request badges for one page in a single batch call.
func (h *IdentityHandler) ListCandidates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset, ok := ParsePagination(w, r, 50, 500)
	if !ok {
		return
	}
	filter := identitysvc.CandidateFilter{
		Limit:         int(limit),
		Offset:        int(offset),
		MinConfidence: domain.IdentityConfidence(q.Get("min_confidence")),
	}
	if raw := q.Get("network_id"); raw != "" {
		id, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || id <= 0 {
			Error(w, http.StatusBadRequest, "invalid network_id")
			return
		}
		filter.NetworkID = &id
	}
	if raw := strings.TrimSpace(q.Get("device_ids")); raw != "" {
		parts := strings.Split(raw, ",")
		if len(parts) > 200 {
			Error(w, http.StatusBadRequest, "device_ids accepts at most 200 ids")
			return
		}
		for _, part := range parts {
			id, parseErr := strconv.ParseInt(strings.TrimSpace(part), 10, 64)
			if parseErr != nil || id <= 0 {
				Error(w, http.StatusBadRequest, "invalid device_ids")
				return
			}
			filter.DeviceIDs = append(filter.DeviceIDs, id)
		}
	}
	out, err := h.svc.Candidates(r.Context(), domain.ScopeFromContext(r.Context()), filter)
	if err != nil {
		if errors.Is(err, identitysvc.ErrInvalidFilter) {
			Error(w, http.StatusBadRequest, err.Error())
			return
		}
		Error(w, http.StatusInternalServerError, "failed to compute identity candidates")
		return
	}
	Success(w, out)
}

// GetDeviceIdentity handles GET /api/v1/devices/{id}/identity.
func (h *IdentityHandler) GetDeviceIdentity(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		Error(w, http.StatusBadRequest, "invalid device id")
		return
	}
	out, err := h.svc.DeviceIdentity(r.Context(), id, domain.ScopeFromContext(r.Context()))
	if err != nil {
		if errors.Is(err, identitysvc.ErrDeviceNotFound) {
			Error(w, http.StatusNotFound, "device not found")
			return
		}
		Error(w, http.StatusInternalServerError, "failed to compute device identity")
		return
	}
	Success(w, out)
}

// ListMerges handles GET /api/v1/identity/merges.
func (h *IdentityHandler) ListMerges(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := ParsePagination(w, r, 50, 200)
	if !ok {
		return
	}
	out, err := h.svc.ListMerges(r.Context(), domain.ScopeFromContext(r.Context()), r.URL.Query().Get("status"), int(limit), int(offset))
	if err != nil {
		writeIdentityError(w, err)
		return
	}
	Success(w, out)
}

// CreateMerge handles POST /api/v1/identity/merges.
func (h *IdentityHandler) CreateMerge(w http.ResponseWriter, r *http.Request) {
	var req identitysvc.MergeInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	actorID, ok := identityActor(w, r)
	if !ok {
		return
	}
	out, err := h.svc.Merge(r.Context(), domain.ScopeFromContext(r.Context()), actorID, req)
	if err != nil {
		writeIdentityError(w, err)
		return
	}
	Success(w, out)
}

// UndoMerge handles POST /api/v1/identity/merges/{id}/undo.
func (h *IdentityHandler) UndoMerge(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIdentityID(w, r)
	if !ok {
		return
	}
	var req identitysvc.UndoInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	actorID, ok := identityActor(w, r)
	if !ok {
		return
	}
	out, err := h.svc.UndoMerge(r.Context(), domain.ScopeFromContext(r.Context()), actorID, id, req)
	if err != nil {
		writeIdentityError(w, err)
		return
	}
	Success(w, out)
}

// ListAliases handles GET /api/v1/identity/aliases.
func (h *IdentityHandler) ListAliases(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := ParsePagination(w, r, 50, 200)
	if !ok {
		return
	}
	out, err := h.svc.ListAliases(r.Context(), domain.ScopeFromContext(r.Context()), r.URL.Query().Get("status"), int(limit), int(offset))
	if err != nil {
		writeIdentityError(w, err)
		return
	}
	Success(w, out)
}

// ApproveAlias handles POST /api/v1/identity/aliases.
func (h *IdentityHandler) ApproveAlias(w http.ResponseWriter, r *http.Request) {
	var req identitysvc.AliasInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	actorID, ok := identityActor(w, r)
	if !ok {
		return
	}
	out, err := h.svc.ApproveAlias(r.Context(), domain.ScopeFromContext(r.Context()), actorID, req)
	if err != nil {
		writeIdentityError(w, err)
		return
	}
	Success(w, out)
}

// RevokeAlias handles POST /api/v1/identity/aliases/{id}/revoke.
func (h *IdentityHandler) RevokeAlias(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIdentityID(w, r)
	if !ok {
		return
	}
	var req identitysvc.AliasRevokeInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	actorID, ok := identityActor(w, r)
	if !ok {
		return
	}
	out, err := h.svc.RevokeAlias(r.Context(), domain.ScopeFromContext(r.Context()), actorID, id, req)
	if err != nil {
		writeIdentityError(w, err)
		return
	}
	Success(w, out)
}

// GetTimeline handles GET /api/v1/devices/{id}/identity/timeline.
func (h *IdentityHandler) GetTimeline(w http.ResponseWriter, r *http.Request) {
	id, ok := parseIdentityID(w, r)
	if !ok {
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed <= 0 || parsed > 500 {
			Error(w, http.StatusBadRequest, "limit must be 1-500")
			return
		}
		limit = parsed
	}
	out, err := h.svc.Timeline(r.Context(), domain.ScopeFromContext(r.Context()), id, limit)
	if err != nil {
		writeIdentityError(w, err)
		return
	}
	Success(w, out)
}

func identityActor(w http.ResponseWriter, r *http.Request) (int64, bool) {
	userID, _, ok := middleware.GetUserFromContext(r)
	if !ok || userID <= 0 {
		Error(w, http.StatusUnauthorized, "authentication required")
		return 0, false
	}
	return userID, true
}

func parseIdentityID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		Error(w, http.StatusBadRequest, "invalid identity id")
		return 0, false
	}
	return id, true
}

func writeIdentityError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, identitysvc.ErrInvalidIdentityOperation):
		Error(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, identitysvc.ErrIdentityForbidden):
		Error(w, http.StatusForbidden, "identity operation is outside scope or origin")
	case errors.Is(err, identitysvc.ErrIdentityConflict), errors.Is(err, identitysvc.ErrIdentityIPConflict):
		Error(w, http.StatusConflict, err.Error())
	case errors.Is(err, identitysvc.ErrDeviceNotFound):
		Error(w, http.StatusNotFound, "device not found")
	default:
		Error(w, http.StatusInternalServerError, "identity operation failed")
	}
}
