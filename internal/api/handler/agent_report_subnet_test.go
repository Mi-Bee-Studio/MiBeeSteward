// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.

package handler_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	sqldb "mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	scannerv2runner "mibee-steward/internal/service/scannerv2/runner"
	"mibee-steward/internal/service/scannerv2/store"
	"mibee-steward/internal/testutil"
)

// TestAgentReport_DropsForeignAndHostRouteSubnets pins the 2026-12-13 subnet
// pollution fix: an agent's meta.self_interfaces lists EVERY interface it owns
// (ZeroTier, PPPoE, the other arm's LAN). Filing those under the reporting
// network made the networks page show 10 observed subnets for 2 real segments.
// Only segments contained in the network's cidr survive; /32 host routes are
// never segments.
func TestAgentReport_DropsForeignAndHostRouteSubnets(t *testing.T) {
	dbConn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { dbConn.Close() })
	queries := sqldb.New(dbConn)
	middleware.SetAgentQueries(queries)
	t.Cleanup(func() { middleware.SetAgentQueries(nil) })

	net, err := queries.CreateNetwork(context.Background(), sqldb.CreateNetworkParams{Name: "lan-subnets"})
	require.NoError(t, err)
	_, err = dbConn.Exec(`UPDATE networks SET cidr = '192.168.88.0/24' WHERE id = ?`, net.ID)
	require.NoError(t, err)
	plaintext, hash := middleware.GenerateAgentToken()
	_, err = queries.CreateAgentToken(context.Background(), sqldb.CreateAgentTokenParams{
		AgentID: "agent-subnets", TokenHash: hash, NetworkID: &net.ID, Name: "subnet agent",
	})
	require.NoError(t, err)

	rn := scannerv2runner.New(nil, queries, dbConn, nil, 0, nil)
	rn.SetRepo(store.NewSQLiteRepository(dbConn, store.Options{}, nil))
	h := handler.NewAgentReportHandler(rn, queries, dbConn, nil)
	r := chi.NewMux()
	r.Use(chimw.RequestID)
	r.Use(chimw.Recoverer)
	r.Route("/api/v1/agents", func(r chi.Router) {
		r.Use(middleware.RequireAgentToken)
		r.Post("/report", h.Report)
	})
	srv := httptest.NewServer(r)
	t.Cleanup(func() { srv.Close() })

	postReport(t, srv, plaintext, domain.AgentReport{
		AgentID: "agent-subnets",
		Meta: &domain.AgentMeta{
			Version: "mibee-agent-rs/0.10.3-test",
			SelfInterfaces: []domain.AgentSelfInterface{
				{Name: "eth0", CIDR: "192.168.88.0/24", Primary: true},
				{Name: "wg0", CIDR: "10.99.0.0/24"},
				{Name: "ztabc", CIDR: "192.168.193.0/24"},
				{Name: "pppoe-wan", CIDR: "10.10.1.1/32"},
				{Name: "br-lan", CIDR: "192.168.62.0/24"},
			},
		},
		Hosts: []domain.ReportedHost{{IP: "192.168.88.5", Alive: true, MAC: "aa:bb:cc:dd:ee:99"}},
	})

	rows, err := dbConn.Query(`SELECT cidr FROM subnets WHERE network_id = ? ORDER BY cidr`, net.ID)
	require.NoError(t, err)
	defer rows.Close()
	var got []string
	for rows.Next() {
		var c string
		require.NoError(t, rows.Scan(&c))
		got = append(got, c)
	}
	require.Equal(t, []string{"192.168.88.0/24"}, got,
		"only the in-network segment is stored; foreign segments and /32 host routes are dropped")
}
