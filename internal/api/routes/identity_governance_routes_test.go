// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package routes

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIdentityGovernanceRoutesRequireWriteAndAuthorizeEveryDevice(t *testing.T) {
	cfg := closedTestConfig()
	db := scopeTestDB(t, true)
	router, heartbeatSvc, shutdown := NewRouter(db, cfg)
	require.NotNil(t, router)
	t.Cleanup(func() { heartbeatSvc.Stop(); shutdown() })
	viewer := tokenForUser(t, cfg.Auth.JWTSecret, 1, "viewer")
	operator := tokenForUser(t, cfg.Auth.JWTSecret, 1, "operator")
	admin := tokenForUser(t, cfg.Auth.JWTSecret, 2, "admin")

	rec := authedIdentityJSON(t, router, viewer, http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":10,"target_device_id":11,"reason":"duplicate"}`)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())

	rec = authedIdentityJSON(t, router, operator, http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":10,"target_device_id":20,"reason":"cross scope"}`)
	require.Equal(t, http.StatusForbidden, rec.Code, "the service must authorize the body-carried target too")

	rec = authedIdentityJSON(t, router, admin, http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":10,"target_device_id":20,"reason":"same physical asset"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var merge struct {
		ID     int64  `json:"id"`
		Status string `json:"status"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &merge))
	require.Equal(t, "active", merge.Status)

	rec = authedIdentityJSON(t, router, admin, http.MethodPut, "/api/v1/devices/10", `{"name":"must not edit tombstone"}`)
	require.Equal(t, http.StatusConflict, rec.Code, "merged source rows are immutable outside identity undo")

	rec = authedGet(t, router, admin, "/api/v1/identity/merges?status=active")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"source_device_id":10`)
	rec = authedGet(t, router, admin, "/api/v1/identity/aliases?status=all")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = authedGet(t, router, admin, "/api/v1/devices/20/identity/timeline?limit=20")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"kind":"merge"`)
	require.Contains(t, rec.Body.String(), `"center_local_only":true`)

	rec = authedIdentityJSON(t, router, admin, http.MethodPost, "/api/v1/identity/merges/"+itoa(merge.ID)+"/undo", `{"reason":"distinct assets confirmed"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"status":"undone"`)

	rec = authedIdentityJSON(t, router, admin, http.MethodPost, "/api/v1/identity/aliases", `{"mac_address":"aa:bb:cc:dd:ee:99","device_id":20,"note":"second NIC"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var alias struct {
		ID int64 `json:"id"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &alias))
	rec = authedIdentityJSON(t, router, admin, http.MethodPost, "/api/v1/identity/aliases/"+itoa(alias.ID)+"/revoke", `{"reason":"NIC removed"}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"status":"revoked"`)
}

func TestIdentityGovernanceRoutesRejectInvalidInput(t *testing.T) {
	cfg := closedTestConfig()
	db := scopeTestDB(t, true)
	router, heartbeatSvc, shutdown := NewRouter(db, cfg)
	t.Cleanup(func() { heartbeatSvc.Stop(); shutdown() })
	admin := tokenForUser(t, cfg.Auth.JWTSecret, 2, "admin")

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":10,"target_device_id":10,"reason":"same"}`},
		{http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":10,"target_device_id":20,"reason":""}`},
		{http.MethodPost, "/api/v1/identity/aliases", `{"mac_address":"not-a-mac","device_id":20}`},
		{http.MethodGet, "/api/v1/devices/20/identity/timeline?limit=999", ""},
		{http.MethodGet, "/api/v1/identity/merges?status=bogus", ""},
		{http.MethodGet, "/api/v1/identity/aliases?status=bogus", ""},
	} {
		rec := authedIdentityJSON(t, router, admin, tc.method, tc.path, tc.body)
		require.Equal(t, http.StatusBadRequest, rec.Code, "%s %s: %s", tc.method, tc.path, rec.Body.String())
	}
}

func authedIdentityJSON(t *testing.T, router http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func itoa(value int64) string {
	return strconv.FormatInt(value, 10)
}
