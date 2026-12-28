// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/service/agentnetworks"
	"mibee-steward/internal/testutil"
)

func TestAgentNetworksHandler(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer db.Close()
	require.NoError(t, agentnetworks.EnsureSchema(context.Background(), db))
	_, err = db.Exec(`INSERT INTO networks (id, name, cidr) VALUES (1, 'lan-62', '192.168.62.0/24'), (2, 'lan-63', '192.168.63.0/24')`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO agent_tokens (id, agent_id, token_hash, network_id) VALUES (7, 'agent-multi', 'h7', 1)`)
	require.NoError(t, err)

	h := handler.NewAgentNetworksHandler(agentnetworks.NewStore(db))
	r := chi.NewRouter()
	r.Get("/api/v1/agents/tokens/{id}/networks", h.Get)
	r.Put("/api/v1/agents/tokens/{id}/networks", h.Put)

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/agents/tokens/7/networks", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/agents/tokens/7/networks",
		strings.NewReader(`{"network_ids":[1,2]}`)))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		NetworkIDs []int64 `json:"network_ids"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, []int64{1, 2}, body.NetworkIDs)

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/agents/tokens/7/networks",
		strings.NewReader(`{"network_ids":[999]}`)))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/agents/tokens/999/networks", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestAgentNetworksHandler_Errors(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer db.Close()
	require.NoError(t, agentnetworks.EnsureSchema(context.Background(), db))
	_, err = db.Exec("INSERT INTO agent_tokens (id, agent_id, token_hash) VALUES (7, 'agent-multi', 'h7')")
	require.NoError(t, err)
	h := handler.NewAgentNetworksHandler(agentnetworks.NewStore(db))
	r := chi.NewRouter()
	r.Get("/api/v1/agents/tokens/{id}/networks", h.Get)
	r.Put("/api/v1/agents/tokens/{id}/networks", h.Put)

	for _, tc := range []struct {
		method, url, body string
		want              int
	}{
		{http.MethodGet, "/api/v1/agents/tokens/abc/networks", "", http.StatusBadRequest},
		{http.MethodPut, "/api/v1/agents/tokens/7/networks", "not-json", http.StatusBadRequest},
		{http.MethodPut, "/api/v1/agents/tokens/7/networks", `{"network_ids":[0]}`, http.StatusBadRequest},
		{http.MethodPut, "/api/v1/agents/tokens/999/networks", `{"network_ids":[]}`, http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		r.ServeHTTP(rec, req)
		require.Equal(t, tc.want, rec.Code, tc.url+" "+rec.Body.String())
	}
}
