// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	sqldb "mibee-steward/internal/db"
	"mibee-steward/internal/service/agentnetworks"
	scannerv2runner "mibee-steward/internal/service/scannerv2/runner"
	"mibee-steward/internal/service/scannerv2/store"
	"mibee-steward/internal/testutil"
)

// TestAgentReportMultiNetworkAttribution pins E3 end-to-end: one authenticated
// agent token granted two networks routes each reported host to its matching
// CIDR instead of dropping out-of-network hosts.
func TestAgentReportMultiNetworkAttribution(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer db.Close()
	ctx := context.Background()

	require.NoError(t, agentnetworks.EnsureSchema(ctx, db))
	queries := sqldb.New(db)
	middleware.SetAgentQueries(queries)
	middleware.SetAgentNetworkStore(agentnetworks.NewStore(db))
	defer middleware.SetAgentQueries(nil)
	defer middleware.SetAgentNetworkStore(nil)

	cidr1, cidr2 := "192.168.62.0/24", "192.168.63.0/24"
	n1, err := queries.CreateNetwork(ctx, sqldb.CreateNetworkParams{Name: "lan-62", Cidr: &cidr1})
	require.NoError(t, err)
	n2, err := queries.CreateNetwork(ctx, sqldb.CreateNetworkParams{Name: "lan-63", Cidr: &cidr2})
	require.NoError(t, err)

	plaintext, hash := middleware.GenerateAgentToken()
	tok, err := queries.CreateAgentToken(ctx, sqldb.CreateAgentTokenParams{
		AgentID: "agent-multi", TokenHash: hash, NetworkID: &n1.ID, Name: "multi",
	})
	require.NoError(t, err)
	require.NoError(t, agentnetworks.NewStore(db).SetForToken(ctx, tok.ID, []int64{n1.ID, n2.ID}))

	rn := scannerv2runner.New(nil, queries, db, nil, 0, nil)
	rn.SetRepo(store.NewSQLiteRepository(db, store.Options{}, nil))
	h := handler.NewAgentReportHandler(rn, queries, db, nil)
	h.SetNetworkStore(agentnetworks.NewStore(db))
	r := chi.NewMux()
	r.Route("/api/v1/agents", func(r chi.Router) {
		r.Use(middleware.RequireAgentToken)
		r.Post("/report", h.Report)
	})

	body, err := json.Marshal(map[string]any{
		"agent_id":     "agent-multi",
		"network_cidr": cidr1,
		"hosts": []map[string]any{
			{"ip": "192.168.62.10", "alive": true, "mac": "aa:bb:cc:dd:ee:01"},
			{"ip": "192.168.63.20", "alive": true, "mac": "aa:bb:cc:dd:ee:02"},
		},
	})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/agents/report", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+plaintext)
	r.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var byIP map[string]int64
	rows, err := db.QueryContext(ctx, `SELECT ip_address, network_id FROM devices`)
	require.NoError(t, err)
	defer rows.Close()
	byIP = map[string]int64{}
	for rows.Next() {
		var ip string
		var nid int64
		require.NoError(t, rows.Scan(&ip, &nid))
		byIP[ip] = nid
	}
	require.Equal(t, n1.ID, byIP["192.168.62.10"], "host in lan-62 must attribute to n1")
	require.Equal(t, n2.ID, byIP["192.168.63.20"], "host in lan-63 must attribute to n2")
}
