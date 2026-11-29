// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package handler_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/domain"
	identitysvc "mibee-steward/internal/service/identity"
	"mibee-steward/internal/testutil"
)

func identityGovernanceRouter(h *handler.IdentityHandler) http.Handler {
	r := chi.NewRouter()
	r.Get("/api/v1/identity/merges", h.ListMerges)
	r.Post("/api/v1/identity/merges", h.CreateMerge)
	r.Post("/api/v1/identity/merges/{id}/undo", h.UndoMerge)
	r.Get("/api/v1/identity/aliases", h.ListAliases)
	r.Post("/api/v1/identity/aliases", h.ApproveAlias)
	r.Post("/api/v1/identity/aliases/{id}/revoke", h.RevokeAlias)
	r.Get("/api/v1/devices/{id}/identity/timeline", h.GetTimeline)
	return r
}

func identityGovernanceRequest(t *testing.T, router http.Handler, method, target, body string, actorID int64) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	if actorID > 0 {
		ctx := context.WithValue(req.Context(), domain.ContextKeyUserID, actorID)
		ctx = context.WithValue(ctx, domain.ContextKeyRole, "admin")
		req = req.WithContext(ctx)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestIdentityGovernanceHandlerValidationAndAuthentication(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	router := identityGovernanceRouter(handler.NewIdentityHandler(identitysvc.NewService(conn)))

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":1,"target_device_id":2,"reason":"duplicate"}`},
		{http.MethodPost, "/api/v1/identity/merges/1/undo", `{"reason":"distinct"}`},
		{http.MethodPost, "/api/v1/identity/aliases", `{"mac_address":"aa:bb:cc:dd:ee:02","device_id":1}`},
		{http.MethodPost, "/api/v1/identity/aliases/1/revoke", `{"reason":"retired"}`},
	} {
		t.Run(tc.method+" "+tc.path+" unauthenticated", func(t *testing.T) {
			rec := identityGovernanceRequest(t, router, tc.method, tc.path, tc.body, 0)
			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		})
		t.Run(tc.method+" "+tc.path+" malformed", func(t *testing.T) {
			rec := identityGovernanceRequest(t, router, tc.method, tc.path, `{"`, 1)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		})
	}

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/identity/merges/not-a-number/undo"},
		{http.MethodPost, "/api/v1/identity/aliases/0/revoke"},
		{http.MethodGet, "/api/v1/devices/not-a-number/identity/timeline"},
	} {
		rec := identityGovernanceRequest(t, router, tc.method, tc.path, `{}`, 1)
		require.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", tc.path, rec.Body.String())
	}

	for _, target := range []string{
		"/api/v1/identity/merges?limit=-1",
		"/api/v1/identity/aliases?offset=-1",
		"/api/v1/devices/1/identity/timeline?limit=0",
		"/api/v1/devices/1/identity/timeline?limit=501",
		"/api/v1/devices/1/identity/timeline?limit=nope",
	} {
		rec := identityGovernanceRequest(t, router, http.MethodGet, target, "", 1)
		require.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", target, rec.Body.String())
	}
}

func TestIdentityGovernanceHandlerDatabaseFailureMapping(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	router := identityGovernanceRouter(handler.NewIdentityHandler(identitysvc.NewService(conn)))

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/identity/merges", ""},
		{http.MethodGet, "/api/v1/identity/aliases", ""},
		{http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":1,"target_device_id":2,"reason":"duplicate"}`},
		{http.MethodPost, "/api/v1/identity/merges/1/undo", `{"reason":"distinct"}`},
		{http.MethodPost, "/api/v1/identity/aliases", `{"mac_address":"aa:bb:cc:dd:ee:02","device_id":1}`},
		{http.MethodPost, "/api/v1/identity/aliases/1/revoke", `{"reason":"retired"}`},
		{http.MethodGet, "/api/v1/devices/1/identity/timeline", ""},
	} {
		rec := identityGovernanceRequest(t, router, tc.method, tc.path, tc.body, 1)
		require.Equal(t, http.StatusInternalServerError, rec.Code, "%s %s: %s", tc.method, tc.path, rec.Body.String())
		require.Contains(t, rec.Body.String(), "identity operation failed")
	}

	rec := identityGovernanceRequest(t, router, http.MethodGet, "/api/v1/identity/merges?status=bogus", "", 1)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
}

func TestIdentityGovernanceHandlerNotFoundAndAliasConflict(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	res, err := conn.Exec(`INSERT INTO users (username, email, password_hash, role) VALUES ('identity-handler', 'identity-handler@example.test', 'x', 'admin')`)
	require.NoError(t, err)
	actorID, err := res.LastInsertId()
	require.NoError(t, err)
	res, err = conn.Exec(`INSERT INTO devices
		(device_uuid, name, type, brand, model, ip_address, mac_address, serial_number,
		 status, first_seen, last_seen, scan_attributes)
		VALUES ('identity-handler-device', 'identity-handler-device', 'server', 'Acme', 'X',
		 '192.0.2.10', 'aa:bb:cc:dd:ee:01', '', 'online',
		 '2026-11-28T08:00:00Z', '2026-11-28T08:00:00Z', '{}')`)
	require.NoError(t, err)
	deviceID, err := res.LastInsertId()
	require.NoError(t, err)
	router := identityGovernanceRouter(handler.NewIdentityHandler(identitysvc.NewService(conn)))

	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/identity/merges", `{"source_device_id":99999,"target_device_id":1,"reason":"missing"}`},
		{http.MethodPost, "/api/v1/identity/merges/99999/undo", `{"reason":"missing"}`},
		{http.MethodPost, "/api/v1/identity/aliases", `{"mac_address":"aa:bb:cc:dd:ee:02","device_id":99999}`},
		{http.MethodPost, "/api/v1/identity/aliases/99999/revoke", `{"reason":"missing"}`},
		{http.MethodGet, "/api/v1/devices/99999/identity/timeline", ""},
	} {
		rec := identityGovernanceRequest(t, router, tc.method, tc.path, tc.body, actorID)
		require.Equal(t, http.StatusNotFound, rec.Code, "%s %s: %s", tc.method, tc.path, rec.Body.String())
		require.Contains(t, rec.Body.String(), "device not found")
	}

	body := `{"mac_address":"aa:bb:cc:dd:ee:02","device_id":` + identityID(deviceID) + `}`
	rec := identityGovernanceRequest(t, router, http.MethodPost, "/api/v1/identity/aliases", body, actorID)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = identityGovernanceRequest(t, router, http.MethodPost, "/api/v1/identity/aliases", body, actorID)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
}
