// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/wake"
)

// WakeHandler serves the Wake-on-LAN action surface:
//   - GET  /devices/{id}/wake            status + effective config
//   - POST /devices/{id}/wake            manual wake
//   - GET  /devices/{id}/wake/attempts   attempt history
//   - PUT  /devices/{id}/wake/config     per-device overrides
//   - GET/POST /wake-schedules           cron wake rules
//   - PUT/DELETE /wake-schedules/{id}    edit/remove
//   - POST /wake-schedules/{id}/trigger  run now
type WakeHandler struct {
	svc *wake.Service
}

// NewWakeHandler constructs the handler.
func NewWakeHandler(svc *wake.Service) *WakeHandler {
	return &WakeHandler{svc: svc}
}

// Status handles GET /api/v1/devices/{id}/wake.
func (h *WakeHandler) Status(w http.ResponseWriter, r *http.Request) {
	id, ok := wakeDeviceID(w, r)
	if !ok {
		return
	}
	out, err := h.svc.Status(r.Context(), id)
	if err != nil {
		writeWakeError(w, err)
		return
	}
	Success(w, out)
}

// Wake handles POST /api/v1/devices/{id}/wake.
func (h *WakeHandler) Wake(w http.ResponseWriter, r *http.Request) {
	id, ok := wakeDeviceID(w, r)
	if !ok {
		return
	}
	var req struct {
		Force  bool   `json:"force"`
		Sender string `json:"sender"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	actor := wakeActor(r)
	attempt, err := h.svc.Request(r.Context(), id, domain.WakeRequest{
		Force:     req.Force,
		Sender:    req.Sender,
		Source:    domain.WakeSourceManual,
		UserID:    actor.UserID,
		IPAddress: actor.IPAddress,
		UserAgent: actor.UserAgent,
	})
	if err != nil {
		writeWakeError(w, err)
		return
	}
	JSON(w, http.StatusAccepted, attempt)
}

// Attempts handles GET /api/v1/devices/{id}/wake/attempts.
func (h *WakeHandler) Attempts(w http.ResponseWriter, r *http.Request) {
	id, ok := wakeDeviceID(w, r)
	if !ok {
		return
	}
	limit, offset, ok := ParsePagination(w, r, 20, 100)
	if !ok {
		return
	}
	items, total, err := h.svc.ListAttempts(r.Context(), id, int(limit), int(offset))
	if err != nil {
		writeWakeError(w, err)
		return
	}
	SuccessList(w, "attempts", items, int64(total), limit, offset)
}

// UpdateConfig handles PUT /api/v1/devices/{id}/wake/config.
func (h *WakeHandler) UpdateConfig(w http.ResponseWriter, r *http.Request) {
	id, ok := wakeDeviceID(w, r)
	if !ok {
		return
	}
	var in domain.WakeConfigInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	out, err := h.svc.UpdateConfig(r.Context(), id, in, wakeActor(r))
	if err != nil {
		writeWakeError(w, err)
		return
	}
	Success(w, out)
}

// ListSchedules handles GET /api/v1/wake-schedules.
func (h *WakeHandler) ListSchedules(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListSchedules(r.Context(), domain.ScopeFromContext(r.Context()))
	if err != nil {
		writeWakeError(w, err)
		return
	}
	Success(w, map[string]interface{}{"schedules": items, "total": len(items)})
}

// CreateSchedule handles POST /api/v1/wake-schedules.
func (h *WakeHandler) CreateSchedule(w http.ResponseWriter, r *http.Request) {
	var in domain.WakeScheduleInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if in.DeviceID <= 0 {
		Error(w, http.StatusBadRequest, "device_id is required")
		return
	}
	out, err := h.svc.CreateSchedule(r.Context(), in, wakeActor(r))
	if err != nil {
		writeWakeError(w, err)
		return
	}
	Created(w, out)
}

// UpdateSchedule handles PUT /api/v1/wake-schedules/{id}.
func (h *WakeHandler) UpdateSchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := wakeScheduleID(w, r)
	if !ok {
		return
	}
	var in domain.WakeScheduleInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	out, err := h.svc.UpdateSchedule(r.Context(), id, in, wakeActor(r))
	if err != nil {
		writeWakeError(w, err)
		return
	}
	Success(w, out)
}

// DeleteSchedule handles DELETE /api/v1/wake-schedules/{id}.
func (h *WakeHandler) DeleteSchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := wakeScheduleID(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteSchedule(r.Context(), id, wakeActor(r)); err != nil {
		writeWakeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// TriggerSchedule handles POST /api/v1/wake-schedules/{id}/trigger.
func (h *WakeHandler) TriggerSchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := wakeScheduleID(w, r)
	if !ok {
		return
	}
	attempt, err := h.svc.TriggerSchedule(r.Context(), id, wakeActor(r))
	if err != nil {
		writeWakeError(w, err)
		return
	}
	JSON(w, http.StatusAccepted, attempt)
}

func wakeDeviceID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		Error(w, http.StatusBadRequest, "invalid device id")
		return 0, false
	}
	return id, true
}

func wakeScheduleID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		Error(w, http.StatusBadRequest, "invalid schedule id")
		return 0, false
	}
	return id, true
}

func wakeActor(r *http.Request) wake.Actor {
	var uid *int64
	if id, _, ok := middleware.GetUserFromContext(r); ok {
		uid = &id
	}
	return wake.Actor{UserID: uid, IPAddress: r.RemoteAddr, UserAgent: r.UserAgent()}
}

func writeWakeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, wake.ErrWakeDisabled),
		errors.Is(err, wake.ErrDeviceWakeOff),
		errors.Is(err, wake.ErrRemoteNotEnabled),
		errors.Is(err, wake.ErrDeviceOutOfScope):
		Error(w, http.StatusForbidden, err.Error())
	case errors.Is(err, wake.ErrDeviceNotFound),
		errors.Is(err, wake.ErrScheduleNotFound),
		errors.Is(err, wake.ErrAttemptNotFound),
		errors.Is(err, wake.ErrScheduleDevice):
		Error(w, http.StatusNotFound, err.Error())
	case errors.Is(err, wake.ErrDeviceOnline):
		Error(w, http.StatusConflict, err.Error())
	case errors.Is(err, wake.ErrCooldown):
		Error(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, wake.ErrAgentOffline),
		errors.Is(err, wake.ErrAgentUnsupported),
		errors.Is(err, wake.ErrNoSender):
		Error(w, http.StatusConflict, err.Error())
	case errors.Is(err, wake.ErrRemoteNotImplemented):
		Error(w, http.StatusNotImplemented, err.Error())
	case errors.Is(err, wake.ErrSendFailed):
		Error(w, http.StatusBadGateway, err.Error())
	case errors.Is(err, wake.ErrMACRequired),
		errors.Is(err, wake.ErrMACInvalid),
		errors.Is(err, wake.ErrIPRequired),
		errors.Is(err, wake.ErrIPInvalid),
		errors.Is(err, wake.ErrPortInvalid),
		errors.Is(err, wake.ErrBroadcastInvalid),
		errors.Is(err, wake.ErrNoMAC),
		errors.Is(err, wake.ErrNoIP),
		errors.Is(err, wake.ErrInvalidCron),
		errors.Is(err, wake.ErrInvalidTimezone):
		Error(w, http.StatusBadRequest, err.Error())
	default:
		Error(w, http.StatusInternalServerError, "wake request failed")
	}
}
