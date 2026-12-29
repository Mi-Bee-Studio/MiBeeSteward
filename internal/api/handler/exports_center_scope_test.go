// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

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
	"mibee-steward/internal/domain"
)

// scopeCtx injects a restricted network scope into a request, as
// middleware.NetworkScope would.
func scopeCtx(r *http.Request, netIDs ...int64) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), domain.ContextKeyUserScope,
		domain.Scope{NetworkIDs: netIDs}))
}

// TestExportCenter_ScopeRestricted pins object-level isolation (#138) on the
// export center: with a scope limited to network 1, every surface — overview,
// candidates, confirm and every export/artifact — sees ONLY network-1 data.
// Out-of-scope confirm targets are 404 like unregistered ones.
func TestExportCenter_ScopeRestricted(t *testing.T) {
	d := setupExportCenterDB(t)
	_, err := d.Exec(`INSERT INTO networks (id, name, cidr) VALUES (1, 'lan-1', '10.0.1.0/24'), (2, 'lan-2', '10.0.2.0/24')`)
	require.NoError(t, err)
	seedExportDevice(t, d, "in-scope", "10.0.1.5", "online", "", int64(1))
	seedExportDevice(t, d, "out-scope", "10.0.2.5", "online", "", int64(2))
	// Scan tasks bound to each network; results carry node_exporter detections.
	_, err = d.Exec(`INSERT INTO scan_tasks (id, name, targets, network_id) VALUES (1, 't1', '10.0.1.0/24', 1), (2, 't2', '10.0.2.0/24', 2)`)
	require.NoError(t, err)
	_, err = d.Exec(`INSERT INTO scan_results (task_id, ip, alive, node_exporter_detected, node_exporter_url) VALUES
		(1, '10.0.1.5', 1, 1, ''), (1, '10.0.1.77', 1, 1, ''), (2, '10.0.2.5', 1, 1, '')`)
	require.NoError(t, err)

	h := handler.NewExportCenterHandler(d, d)

	// --- overview: only net-1 devices + networks + candidates ---
	w := httptest.NewRecorder()
	h.GetOverview(w, scopeCtx(httptest.NewRequest("GET", "/exports/overview", nil), 1))
	require.Equal(t, http.StatusOK, w.Code)
	var ov struct {
		SD struct {
			ConfirmedExporters int64 `json:"confirmed_exporters"`
			DetectedCandidates int64 `json:"detected_candidates"`
		} `json:"sd"`
		Devices struct {
			Total int64 `json:"total"`
		} `json:"devices"`
		Networks []struct {
			Name string `json:"name"`
		} `json:"networks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ov))
	require.EqualValues(t, 1, ov.Devices.Total, "restricted overview counts only in-scope devices")
	require.EqualValues(t, 2, ov.SD.DetectedCandidates, "candidates from out-of-scope scan tasks are hidden")
	require.Len(t, ov.Networks, 1)
	require.Equal(t, "lan-1", ov.Networks[0].Name)

	// --- candidates: only net-1 detections ---
	w = httptest.NewRecorder()
	h.ListCandidates(w, scopeCtx(httptest.NewRequest("GET", "/exports/candidates", nil), 1))
	require.Equal(t, http.StatusOK, w.Code)
	var cands struct {
		Candidates []struct {
			IP string `json:"ip"`
		} `json:"candidates"`
		Total int64 `json:"total"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &cands))
	require.EqualValues(t, 2, cands.Total)
	for _, c := range cands.Candidates {
		require.True(t, strings.HasPrefix(c.IP, "10.0.1."), "out-of-scope candidate %q leaked", c.IP)
	}

	// --- exports: only net-1 rows ---
	assertOnlyInScope := func(body, what string) {
		require.Contains(t, body, "10.0.1.5", what)
		require.NotContains(t, body, "10.0.2.5", what+" must not leak out-of-scope devices")
		require.NotContains(t, body, "10.0.2.0", what+" must not leak out-of-scope networks")
	}
	for _, tc := range []struct {
		name, path string
		call       func(w http.ResponseWriter, r *http.Request)
	}{
		{"ssh", "/exports/ssh-config", h.ExportSSHConfig},
		{"zabbix", "/exports/zabbix", h.ExportZabbix},
		{"netbox", "/exports/netbox", h.ExportNetBox},
	} {
		w := httptest.NewRecorder()
		tc.call(w, scopeCtx(httptest.NewRequest("GET", tc.path, nil), 1))
		require.Equalf(t, http.StatusOK, w.Code, tc.name)
		assertOnlyInScope(w.Body.String(), tc.name+" export")
	}

	// --- artifact registry: same isolation through the generic route ---
	req := httptest.NewRequest("GET", "/exports/artifacts/netbox", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "netbox")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	req = scopeCtx(req, 1)
	w = httptest.NewRecorder()
	h.ExportArtifact(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	assertOnlyInScope(w.Body.String(), "netbox artifact")

	// --- confirm: in-scope OK (normalized), out-of-scope 404 ---
	post := func(ip, url string, netIDs ...int64) *httptest.ResponseRecorder {
		body := `{"ip": "` + ip + `"`
		if url != "" {
			body += `, "url": "` + url + `"`
		}
		body += `}`
		r := httptest.NewRequest("POST", "/exports/exporters/confirm", strings.NewReader(body))
		r = scopeCtx(r, netIDs...)
		w := httptest.NewRecorder()
		h.ConfirmExporter(w, r)
		return w
	}
	require.Equal(t, http.StatusOK, post("10.0.1.5", "", 1).Code)
	w = post("10.0.1.5", "http://10.0.1.5:9200/custom", 1)
	require.Equal(t, http.StatusOK, w.Code)
	var got struct {
		Device struct {
			NodeExporterURL string `json:"node_exporter_url"`
		} `json:"device"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, "http://10.0.1.5:9200/custom", got.Device.NodeExporterURL,
		"an explicit path is kept verbatim; only missing defaults are filled in")

	require.Equal(t, http.StatusNotFound, post("10.0.2.5", "", 1).Code,
		"out-of-scope confirm must 404 like an unregistered device")
	// The out-of-scope device row is untouched.
	var url string
	require.NoError(t, d.QueryRow(`SELECT node_exporter_url FROM devices WHERE ip_address = '10.0.2.5'`).Scan(&url))
	require.Empty(t, url)

	// Global scope sees everything (admin path).
	w = httptest.NewRecorder()
	h.GetOverview(w, httptest.NewRequest("GET", "/exports/overview", nil))
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ov))
	require.EqualValues(t, 2, ov.Devices.Total)
}
