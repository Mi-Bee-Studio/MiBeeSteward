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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/testutil"
)

func TestCompatibilityHandler_Verdicts(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer conn.Close()

	_, err = conn.Exec(`PRAGMA user_version = 13`)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	_, err = conn.Exec(`INSERT INTO agent_status
		(agent_id, version, go_version, fingerprint_rev, sntp_offset_ms, last_report_at)
		VALUES ('fresh', '0.2.4', 'go1.27', 'rev-1', 0, ?),
		       ('skewed', '0.2.4', 'go1.27', 'rev-1', 9000, ?),
		       ('stale', '0.2.4', 'go1.27', 'rev-1', 0, ?),
		       ('drifted', '0.2.4', 'go1.27', 'rev-old', 0, ?)`,
		now.Format(time.RFC3339),
		now.Format(time.RFC3339),
		now.Add(-10*time.Minute).Format(time.RFC3339),
		now.Format(time.RFC3339))
	require.NoError(t, err)

	h := handler.NewCompatibilityHandler(conn, func() string { return "rev-1" })
	rec := httptest.NewRecorder()
	h.Compatibility(rec, httptest.NewRequest(http.MethodGet, "/api/v1/fleet/compatibility", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp handler.FleetCompatibilityResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, 13, resp.Center.SchemaVersion)
	require.Equal(t, "rev-1", resp.Center.FingerprintRev)
	require.Equal(t, 4, resp.Summary.Total)
	require.Equal(t, 1, resp.Summary.Healthy)
	require.Equal(t, 3, resp.Summary.Warnings)
	byID := map[string]handler.AgentCompatibility{}
	for _, a := range resp.Agents {
		byID[a.AgentID] = a
	}
	require.Equal(t, "healthy", byID["fresh"].Status)
	require.Contains(t, byID["skewed"].Reasons, "clock_skew")
	require.Contains(t, byID["stale"].Reasons, "stale_report")
	require.Contains(t, byID["drifted"].Reasons, "fingerprint_drift")
}

func TestCompatibilityHandler_ErrorPaths(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer conn.Close()
	h := handler.NewCompatibilityHandler(conn, nil)
	rec := httptest.NewRecorder()
	h.Compatibility(rec, httptest.NewRequest(http.MethodGet, "/api/v1/fleet/compatibility", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var body handler.FleetCompatibilityResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, 0, body.Summary.Total)
	require.Equal(t, 0, body.Summary.Healthy)
	require.Empty(t, body.Agents)

	// Closed DB → 500 on agent_status query.
	require.NoError(t, conn.Close())
	rec = httptest.NewRecorder()
	h.Compatibility(rec, httptest.NewRequest(http.MethodGet, "/api/v1/fleet/compatibility", nil))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}
