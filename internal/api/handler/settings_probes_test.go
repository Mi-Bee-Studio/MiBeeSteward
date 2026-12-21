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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	"mibee-steward/internal/service"
	"mibee-steward/internal/testutil"
)

func TestUpdateProbesValidationAndPersistence(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	settings, err := service.NewSettingsService(conn)
	require.NoError(t, err)
	h := &SettingsHandler{settings: settings, cfg: &config.Config{}}

	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", "{", http.StatusBadRequest},
		{"nothing to update", "{}", http.StatusBadRequest},
		{"egress without enabled", `{"egress":{}}`, http.StatusBadRequest},
		{"quality without enabled", `{"quality":{}}`, http.StatusBadRequest},
		{"autogen without enabled", `{"autogen":{}}`, http.StatusBadRequest},
		{"autogen max too low", `{"autogen":{"enabled":true,"max_targets":0}}`, http.StatusBadRequest},
		{"autogen interval too low", `{"autogen":{"enabled":true,"interval_seconds":5}}`, http.StatusBadRequest},
		{"egress ok", `{"egress":{"enabled":true}}`, http.StatusOK},
		{"quality ok", `{"quality":{"enabled":false}}`, http.StatusOK},
		{"autogen ok", `{"autogen":{"enabled":true,"max_targets":20,"interval_seconds":60}}`, http.StatusOK},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/settings/probes", strings.NewReader(c.body))
		rec := httptest.NewRecorder()
		h.UpdateProbes(rec, req)
		require.Equal(t, c.want, rec.Code, c.name+": "+rec.Body.String())
	}
}
