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
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"mibee-steward/internal/service/agentnetworks"
)

// AgentNetworksHandler manages the declarative multi-network grants of one
// agent token (GET/PUT /api/v1/agents/tokens/{id}/networks). The primary
// network on agent_tokens remains the default for hosts outside all grants.
type AgentNetworksHandler struct {
	store *agentnetworks.Store
}

func NewAgentNetworksHandler(store *agentnetworks.Store) *AgentNetworksHandler {
	return &AgentNetworksHandler{store: store}
}

func parseAgentNetworkTokenID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := parseAgentID(w, r)
	if err != nil {
		return 0, false
	}
	return id, true
}

func (h *AgentNetworksHandler) Get(w http.ResponseWriter, r *http.Request) {
	tokenID, ok := parseAgentNetworkTokenID(w, r)
	if !ok {
		return
	}
	var exists int
	var err error
	exists, err = h.store.ExistsToken(r.Context(), tokenID)
	if err != nil || exists == 0 {
		Error(w, http.StatusNotFound, "agent token not found")
		return
	}
	grants, err := h.store.ListForToken(r.Context(), tokenID)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to load agent networks")
		return
	}
	ids := make([]int64, 0, len(grants))
	for _, g := range grants {
		ids = append(ids, g.NetworkID)
	}
	Success(w, map[string]any{"token_id": tokenID, "network_ids": ids, "total": len(ids)})
}

func (h *AgentNetworksHandler) Put(w http.ResponseWriter, r *http.Request) {
	tokenID, ok := parseAgentNetworkTokenID(w, r)
	if !ok {
		return
	}
	var req struct {
		NetworkIDs []int64 `json:"network_ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	err := h.store.SetForToken(r.Context(), tokenID, req.NetworkIDs)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		Error(w, http.StatusNotFound, "agent token not found")
		return
	case errors.Is(err, agentnetworks.ErrNetworkNotFound):
		Error(w, http.StatusBadRequest, err.Error())
		return
	case err != nil && strings.Contains(err.Error(), "positive integers"):
		Error(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		Error(w, http.StatusInternalServerError, "failed to save agent networks")
		return
	}
	h.Get(w, r)
}
