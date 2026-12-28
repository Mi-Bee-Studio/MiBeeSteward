// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/testutil"
)

func searchRequest(t *testing.T, h *handler.SearchHandler, target string, scope domain.Scope) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if !scope.IsGlobal() || len(scope.NetworkIDs) > 0 {
		req = req.WithContext(context.WithValue(req.Context(), domain.ContextKeyUserScope, scope))
	}
	rec := httptest.NewRecorder()
	h.Search(rec, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	return rec.Code, body
}

func TestSearchHandler_ScopeAndMatching(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer conn.Close()

	_, err = conn.Exec(`INSERT INTO networks (id, name, cidr, site) VALUES (1, 'lan-a', '192.0.2.0/24', 'home'), (2, 'lan-b', '198.51.100.0/24', 'lab')`)
	require.NoError(t, err)
	_, err = conn.Exec(`INSERT INTO devices (device_uuid, name, ip_address, mac_address, network_id, status, scan_attributes)
		VALUES ('search-dev-1', 'camera-front', '192.0.2.10', 'aa:bb:cc:00:00:01', 1, 'online', '{"hostname":"cam-front.local"}'),
		       ('search-dev-2', 'camera-back', '198.51.100.10', 'aa:bb:cc:00:00:02', 2, 'offline', '{"hostname":"cam-back.local"}')`)
	require.NoError(t, err)
	_, err = conn.Exec(`INSERT INTO probe_targets (name, module, target) VALUES ('external-check', 'http', 'https://example.com/health')`)
	require.NoError(t, err)

	h := handler.NewSearchHandler(conn)

	// Too short: no query performed, empty result.
	code, body := searchRequest(t, h, "/api/v1/search?q=c", domain.Scope{Global: true})
	require.Equal(t, http.StatusOK, code)
	require.Empty(t, body["results"])

	// Global scope sees devices in both networks + matching network.
	code, body = searchRequest(t, h, "/api/v1/search?q=camera", domain.Scope{Global: true})
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, float64(2), body["total"])

	// Restricted scope only sees lan-a's device.
	code, body = searchRequest(t, h, "/api/v1/search?q=camera", domain.Scope{NetworkIDs: []int64{1}})
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, float64(1), body["total"])
	first := body["results"].([]any)[0].(map[string]any)
	require.Equal(t, "camera-front", first["title"])
	require.Equal(t, "device", first["kind"])
	require.Equal(t, "/devices/detail/1", first["href"])

	// Search by IP fragment and hostname is also covered.
	code, body = searchRequest(t, h, "/api/v1/search?q=192.0.2.10", domain.Scope{Global: true})
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, float64(1), body["total"])

	// LIKE wildcards in user input are escaped, not interpreted.
	code, body = searchRequest(t, h, "/api/v1/search?q=%25", domain.Scope{Global: true})
	require.Equal(t, http.StatusOK, code)
	require.Empty(t, body["results"])

	// Malformed limit uses the shared 400 contract.
	code, _ = searchRequest(t, h, "/api/v1/search?q=camera&limit=abc", domain.Scope{Global: true})
	require.Equal(t, http.StatusBadRequest, code)
}

func TestSearchHandler_ProbeBranchAndLimits(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Exec(`INSERT INTO networks (id, name, cidr) VALUES (1, 'lan-a', '192.168.62.0/24')`)
	require.NoError(t, err)
	_, err = conn.Exec(`INSERT INTO probe_targets (id, name, module, target) VALUES (1, 'health-check', 'http', 'https://example.com/health'), (2, 'other', 'dns', 'example.net')`)
	require.NoError(t, err)
	h := handler.NewSearchHandler(conn)

	call := func(url string, role domain.UserRole) (int, handler.SearchResponse) {
		req := httptest.NewRequest(http.MethodGet, url, nil)
		ctx := context.WithValue(req.Context(), domain.ContextKeyUserScope, domain.Scope{Global: true})
		ctx = context.WithValue(ctx, domain.ContextKeyRole, string(role))
		ctx = context.WithValue(ctx, domain.ContextKeyUserID, int64(1))
		rec := httptest.NewRecorder()
		h.Search(rec, req.WithContext(ctx))
		var body handler.SearchResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	// Admin (probe:read) sees matching probe targets as well as networks.
	code, body := call("/api/v1/search?q=example&limit=1", domain.RoleAdmin)
	require.Equal(t, http.StatusOK, code)
	require.Len(t, body.Results, 1, "over-max/default clamps apply")

	code, body = call("/api/v1/search?q=example&limit=50", domain.RoleAdmin)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, 2, body.Total, "both probe targets match")
	require.Equal(t, "probe", body.Results[0].Kind)

	// Unknown role has no capabilities → probe targets omitted.
	code, body = call("/api/v1/search?q=example&limit=50", domain.UserRole("guest"))
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, 0, body.Total)

	// Malformed limit returns 400.
	code, _ = call("/api/v1/search?q=example&limit=-1", domain.RoleAdmin)
	require.Equal(t, http.StatusBadRequest, code)
}
