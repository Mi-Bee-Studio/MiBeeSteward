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
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/config"
	"mibee-steward/internal/service"
	"mibee-steward/internal/testutil"

	_ "modernc.org/sqlite"
)

func setupMetricsSourceHandler(t *testing.T, dash config.DashboardConfig) (*handler.MetricsSourceHandler, *service.MetricsSourceService, *sql.DB) {
	t.Helper()
	dbConn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { dbConn.Close() })
	settings, err := service.NewSettingsService(dbConn)
	require.NoError(t, err)
	svc := service.NewMetricsSourceService(settings, nil, dash)
	return handler.NewMetricsSourceHandler(svc, dbConn), svc, dbConn
}

func withURLParam(r *http.Request, name, value string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add(name, value)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func TestMetricsSourceHandler_GetUpdateTest(t *testing.T) {
	h, _, _ := setupMetricsSourceHandler(t, config.DashboardConfig{})

	// Initial GET: default off, nothing configured.
	w := httptest.NewRecorder()
	h.Get(w, httptest.NewRequest(http.MethodGet, "/api/v1/metrics-source", nil))
	require.Equal(t, http.StatusOK, w.Code)
	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	settings, ok := resp["settings"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, false, settings["enabled"])
	require.Equal(t, "", settings["managed_by"])
	require.Equal(t, false, settings["has_secret"])

	// PUT invalid JSON -> 400.
	w = httptest.NewRecorder()
	h.Update(w, httptest.NewRequest(http.MethodPut, "/api/v1/metrics-source", strings.NewReader("{")))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// PUT URL with embedded credentials -> 400.
	w = httptest.NewRecorder()
	h.Update(w, httptest.NewRequest(http.MethodPut, "/api/v1/metrics-source",
		strings.NewReader(`{"enabled":true,"kind":"prometheus","url":"http://user:pass@127.0.0.1:1","auth_type":"none"}`)))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// PUT invalid scheme -> 400.
	w = httptest.NewRecorder()
	h.Update(w, httptest.NewRequest(http.MethodPut, "/api/v1/metrics-source",
		strings.NewReader(`{"enabled":true,"kind":"prometheus","url":"ftp://127.0.0.1:1","auth_type":"none"}`)))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// PUT valid: persisted, inline connection test fails fast (unreachable port 1).
	w = httptest.NewRecorder()
	h.Update(w, httptest.NewRequest(http.MethodPut, "/api/v1/metrics-source",
		strings.NewReader(`{"enabled":true,"kind":"prometheus","url":"http://127.0.0.1:1","auth_type":"none"}`)))
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	settings = resp["settings"].(map[string]any)
	require.Equal(t, true, settings["enabled"])
	require.Equal(t, "overlay", settings["managed_by"])
	test := resp["test"].(map[string]any)
	require.Equal(t, false, test["ok"])

	// POST test: failure is a RESULT (HTTP 200 + ok:false + message).
	w = httptest.NewRecorder()
	h.Test(w, httptest.NewRequest(http.MethodPost, "/api/v1/metrics-source/test", nil))
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	test = resp["test"].(map[string]any)
	require.Equal(t, false, test["ok"])
	require.NotEmpty(t, test["message"])
}

func TestMetricsSourceHandler_DeviceMetrics(t *testing.T) {
	h, svc, dbConn := setupMetricsSourceHandler(t, config.DashboardConfig{})

	// Non-positive device id -> 400.
	w := httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/0/metrics", nil), "id", "0"))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Invalid device id -> 400.
	w = httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/abc/metrics", nil), "id", "abc"))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Unknown device -> 404.
	w = httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/99999/metrics", nil), "id", "99999"))
	require.Equal(t, http.StatusNotFound, w.Code)

	// Device with an IP but no exporter URL.
	res, err := dbConn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, status, node_exporter_url) VALUES (?, ?, ?, ?, ?, ?)`,
		"uuid-dev-1", "dev-1", "router", "10.0.0.5", "online", "")
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	idStr := strconv.FormatInt(id, 10)

	// Source disabled -> structured empty state, HTTP 200.
	w = httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+idStr+"/metrics?panel=cpu&range=1h", nil), "id", idStr))
	require.Equal(t, http.StatusOK, w.Code)
	var result map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, "source_disabled", result["status"])

	// Enable the source against an unreachable port: validation paths run first.
	require.NoError(t, svc.Save(context.Background(), service.MetricsSourceSettings{
		Enabled: true, Kind: service.MetricsSourceKindPrometheus, URL: "http://127.0.0.1:1", AuthType: service.MetricsSourceAuthNone,
	}))

	// Bad panel -> 400.
	w = httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+idStr+"/metrics?panel=bogus&range=1h", nil), "id", idStr))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Bad range -> 400.
	w = httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+idStr+"/metrics?panel=cpu&range=99y", nil), "id", idStr))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// Upstream unreachable -> 502.
	w = httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+idStr+"/metrics?panel=cpu&range=1h", nil), "id", idStr))
	require.Equal(t, http.StatusBadGateway, w.Code)

	// Device with neither exporter URL nor IP -> no_exporter, HTTP 200.
	res2, err := dbConn.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, status) VALUES (?, ?, ?, ?, ?)`,
		"uuid-dev-2", "dev-noexp", "router", "", "online")
	require.NoError(t, err)
	id2, err := res2.LastInsertId()
	require.NoError(t, err)
	id2Str := strconv.FormatInt(id2, 10)
	w = httptest.NewRecorder()
	h.DeviceMetrics(w, withURLParam(httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+id2Str+"/metrics?panel=cpu&range=1h", nil), "id", id2Str))
	require.Equal(t, http.StatusOK, w.Code)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
	require.Equal(t, "no_exporter", result["status"])
}
