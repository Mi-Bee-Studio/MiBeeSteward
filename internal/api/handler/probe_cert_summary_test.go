// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/testutil"
)

func TestCertExpirySummaryHandler_OneRead(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Exec(`INSERT INTO probe_targets (id, name, module, target) VALUES (1, 'a', 'tls', 'a:443'), (2, 'b', 'http', 'https://b')`)
	require.NoError(t, err)
	_, err = conn.Exec(`INSERT INTO probe_tls_certs (target_id, port, cert_index, not_after, updated_at)
		VALUES (1, 443, 0, '2027-01-01T00:00:00Z', '2026-12-01T00:00:00Z'),
		       (1, 443, 1, '2028-01-01T00:00:00Z', '2026-12-01T00:00:00Z'),
		       (2, 443, 0, '2027-06-01T00:00:00Z', '2026-12-01T00:00:00Z')`)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	handler.NewCertExpirySummaryHandler(conn).Summary(rec, httptest.NewRequest(http.MethodGet, "/api/v1/probe-targets/certificates/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		Expiries map[string]string `json:"expiries"`
		Total    int               `json:"total"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, 2, body.Total)
	require.Equal(t, "2027-01-01T00:00:00Z", body.Expiries["1"])
	require.Equal(t, "2027-06-01T00:00:00Z", body.Expiries["2"])
}

func TestCertExpirySummaryHandler_EmptyAndClosedDB(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer conn.Close()
	h := handler.NewCertExpirySummaryHandler(conn)
	rec := httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/v1/probe-targets/certificates/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"total":0`)

	require.NoError(t, conn.Close())
	rec = httptest.NewRecorder()
	h.Summary(rec, httptest.NewRequest(http.MethodGet, "/api/v1/probe-targets/certificates/summary", nil))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}
