// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package handler

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/config"
	"mibee-steward/internal/service"
)

// AgentUpdateHandler serves signed agent artifact downloads (agent token) and
// the admin policy / manual upgrade / rollback endpoints.
type AgentUpdateHandler struct {
	svc       *service.AgentUpdateService
	auditRepo *service.AuditRepository
}

// NewAgentUpdateHandler constructs the handler. auditRepo may be nil.
func NewAgentUpdateHandler(svc *service.AgentUpdateService, auditRepo *service.AuditRepository) *AgentUpdateHandler {
	return &AgentUpdateHandler{svc: svc, auditRepo: auditRepo}
}

// Artifact handles GET /api/v1/agents/update/artifacts/{os}/{arch}. Streams the
// compressed agent binary referenced by the active signed manifest; verified
// agent-token middleware gates access.
func (h *AgentUpdateHandler) Artifact(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		Error(w, http.StatusServiceUnavailable, "agent update service unavailable")
		return
	}
	osName := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "os")))
	arch := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "arch")))
	if osName == "" || arch == "" {
		Error(w, http.StatusBadRequest, "os and arch are required")
		return
	}
	artifact, rc, err := h.svc.OpenArtifact(osName, arch)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrAgentArtifactNotFound):
			Error(w, http.StatusNotFound, "agent update artifact not found")
		case errors.Is(err, service.ErrAgentManifestUnavailable):
			Error(w, http.StatusServiceUnavailable, "signed agent manifest unavailable")
		default:
			Error(w, http.StatusServiceUnavailable, "agent update artifact unavailable")
		}
		return
	}
	defer rc.Close()
	contentType := "application/octet-stream"
	switch strings.ToLower(artifact.Compression) {
	case "gzip":
		contentType = "application/gzip"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(artifact.Size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", artifact.Filename))
	w.Header().Set("X-Agent-SHA256", artifact.SHA256)
	if artifact.Compression != "" {
		w.Header().Set("X-Agent-Compression", artifact.Compression)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

// GetPolicy handles GET /api/v1/agents/update/policy: effective policy,
// manifest availability and reconciler state.
func (h *AgentUpdateHandler) GetPolicy(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		Error(w, http.StatusServiceUnavailable, "agent update service unavailable")
		return
	}
	Success(w, h.svc.Overview())
}

// PutPolicy handles PUT /api/v1/agents/update/policy.
func (h *AgentUpdateHandler) PutPolicy(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		Error(w, http.StatusServiceUnavailable, "agent update service unavailable")
		return
	}
	var req config.AgentUpdatePolicy
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	saved, err := h.svc.SetPolicy(r.Context(), req)
	if err != nil {
		h.writeUpdateError(w, err)
		return
	}
	if h.auditRepo != nil {
		if userID, _, ok := middleware.GetUserFromContext(r); ok {
			h.auditRepo.Log(r.Context(), service.AuditLog{
				UserID:       &userID,
				Action:       "agent.update_policy",
				ResourceType: "agent_fleet",
				ResourceID:   "update_policy",
				IPAddress:    r.RemoteAddr,
				UserAgent:    r.UserAgent(),
				Details: fmt.Sprintf("desired=%s min=%s batch=%d auto=%t",
					saved.DesiredVersion, saved.MinAgentVersion, saved.BatchSize, saved.AutoConverge),
			})
		}
	}
	Success(w, h.svc.Overview())
}

// Upgrade handles POST /api/v1/agents/{agentId}/update.
func (h *AgentUpdateHandler) Upgrade(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		Error(w, http.StatusServiceUnavailable, "agent update service unavailable")
		return
	}
	agentID := chi.URLParam(r, "agentId")
	row, err := h.svc.Upgrade(r.Context(), agentID)
	if err != nil {
		h.writeUpdateError(w, err)
		return
	}
	h.auditOps(r, agentID, "agent-update", map[string]string{"command_id": strconv.FormatInt(row.ID, 10)})
	Created(w, row)
}

// Rollback handles POST /api/v1/agents/{agentId}/rollback.
func (h *AgentUpdateHandler) Rollback(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		Error(w, http.StatusServiceUnavailable, "agent update service unavailable")
		return
	}
	agentID := chi.URLParam(r, "agentId")
	row, err := h.svc.Rollback(r.Context(), agentID)
	if err != nil {
		h.writeUpdateError(w, err)
		return
	}
	h.auditOps(r, agentID, "agent-rollback", map[string]string{"command_id": strconv.FormatInt(row.ID, 10)})
	Created(w, row)
}

func (h *AgentUpdateHandler) auditOps(r *http.Request, agentID, command string, extra map[string]string) {
	if h.auditRepo == nil {
		return
	}
	userID, _, ok := middleware.GetUserFromContext(r)
	if !ok {
		return
	}
	details := "command=" + command
	for k, v := range extra {
		details += " " + k + "=" + v
	}
	h.auditRepo.Log(r.Context(), service.AuditLog{
		UserID:       &userID,
		Action:       "agent.ops_command",
		ResourceType: "agent",
		ResourceID:   agentID,
		IPAddress:    r.RemoteAddr,
		UserAgent:    r.UserAgent(),
		Details:      details,
	})
}

func (h *AgentUpdateHandler) writeUpdateError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, service.ErrAgentIDRequired),
		errors.Is(err, service.ErrUnknownCommand),
		errors.Is(err, service.ErrAgentUpdatePolicyInvalid):
		Error(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, service.ErrRemoteOpsDisabled):
		Error(w, http.StatusForbidden, err.Error())
	case errors.Is(err, service.ErrAgentNotFound):
		Error(w, http.StatusNotFound, err.Error())
	case errors.Is(err, service.ErrAgentCannotUpdate),
		errors.Is(err, service.ErrAgentUpdateInProgress),
		errors.Is(err, service.ErrAgentAlreadyCurrent):
		Error(w, http.StatusConflict, err.Error())
	case errors.Is(err, service.ErrAgentManifestUnavailable),
		errors.Is(err, service.ErrAgentUpdateSettingsUnavailable):
		Error(w, http.StatusServiceUnavailable, err.Error())
	default:
		Error(w, http.StatusInternalServerError, "agent update request failed")
	}
}
