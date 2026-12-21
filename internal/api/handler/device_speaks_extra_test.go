// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/db"
	"mibee-steward/internal/testutil"
)

func TestDeviceSpeaksListByDevice(t *testing.T) {
	h := &DeviceSpeaksHandler{}
	r := chi.NewRouter()
	r.Get("/api/v1/devices/{id}/speaks", h.ListByDevice)

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/devices/abc/speaks", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid id: code = %d, want 400", rec.Code)
	}

	conn, err := testutil.SetupTestDBFromSchema()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	h = &DeviceSpeaksHandler{queries: db.New(conn)}

	rec = httptest.NewRecorder()
	r = chi.NewRouter()
	r.Get("/api/v1/devices/{id}/speaks", h.ListByDevice)
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/devices/1/speaks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("empty profile: code = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	// A closed database turns the query into a 500, not a panic.
	conn.Close()
	rec = httptest.NewRecorder()
	r = chi.NewRouter()
	r.Get("/api/v1/devices/{id}/speaks", h.ListByDevice)
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/devices/1/speaks", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("query error: code = %d, want 500", rec.Code)
	}
}
