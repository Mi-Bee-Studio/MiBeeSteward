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
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/config"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/copilot"
	"mibee-steward/internal/testutil"
)

func copilotHandlerFixture(t *testing.T, providerURL string) (*handler.CopilotHandler, *service.SettingsService, *sql.DB, int64) {
	t.Helper()
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec(`INSERT INTO networks (name, cidr) VALUES ('lan', '192.0.2.0/24')`)
	require.NoError(t, err)
	var networkID int64
	require.NoError(t, db.QueryRow(`SELECT id FROM networks WHERE name='lan'`).Scan(&networkID))
	res, err := db.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, network_id, status, scan_attributes)
		VALUES ('copilot-handler-device', 'private-device-name', 'server', '192.0.2.10', 'aa:bb:cc:dd:ee:ff', ?, 'online', '{"hostname":"private-host"}')`, networkID)
	require.NoError(t, err)
	deviceID, err := res.LastInsertId()
	require.NoError(t, err)
	settings, err := service.NewSettingsService(db)
	require.NoError(t, err)
	cfg := config.CopilotConfig{
		Enabled:        true,
		Provider:       config.CopilotProviderConfig{Type: "openai_compatible", BaseURL: providerURL, Model: "test-model", APIKey: "never-return-this-key"},
		TimeoutSeconds: 2, MaxConcurrency: 1, MaxInputTokens: 2000, MaxInputBytes: 16384,
		MaxOutputTokens: 200, MaxRequestsPerDay: 10, MaxTokensPerDay: 10000,
	}
	config.NormalizeCopilot(&cfg)
	svc := copilot.NewService(db, cfg, settings)
	audit := service.NewAuditRepository(db)
	return handler.NewCopilotHandler(svc, settings, audit), settings, db, deviceID
}

func copilotRouter(h *handler.CopilotHandler) http.Handler {
	r := chi.NewRouter()
	r.Get("/settings/copilot", h.GetSettings)
	r.Put("/settings/copilot", h.UpdateSettings)
	r.Get("/copilot/status", h.Status)
	r.Post("/devices/{id}/diagnosis/explanations", h.ExplainDiagnosis)
	return r
}

func TestCopilotHandlerSettingsAreSecretFreeAndFlat(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer provider.Close()
	h, _, _, _ := copilotHandlerFixture(t, provider.URL)
	router := copilotRouter(h)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/settings/copilot", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotContains(t, rec.Body.String(), "never-return-this-key")
	require.NotContains(t, rec.Body.String(), `"api_key"`)
	require.Contains(t, rec.Body.String(), `"api_key_configured":true`)

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/settings/copilot", bytes.NewBufferString(`{"enabled":false,"api_key":"injected"}`))
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	policy := `{"enabled":false,"provider_type":"openai_compatible","provider_base_url":"http://127.0.0.1:11434/v1","provider_model":"local","timeout_seconds":30,"max_concurrency":2,"max_input_tokens":4000,"max_input_bytes":24576,"max_output_tokens":800,"max_requests_per_day":50,"max_tokens_per_day":50000}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPut, "/settings/copilot", bytes.NewBufferString(policy))
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"source":"overlay"`)
	require.Contains(t, rec.Body.String(), `"enabled":false`)
}

func TestCopilotHandlerExplainAndAudit(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		user := body["messages"].([]any)[1].(map[string]any)["content"].(string)
		require.NotContains(t, user, "private-device-name")
		require.NotContains(t, user, "private-host")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"No anomaly is proven.\",\"findings\":[],\"caveats\":[\"AI may be wrong.\"]}"}}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
	}))
	defer provider.Close()
	h, _, db, deviceID := copilotHandlerFixture(t, provider.URL)
	router := copilotRouter(h)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/devices/%d/diagnosis/explanations", deviceID), bytes.NewBufferString(`{"locale":"zh"}`))
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"ai_generated":true`)
	require.Contains(t, rec.Body.String(), `"model":"test-model"`)

	var details string
	require.NoError(t, db.QueryRow(`SELECT action || ':' || details FROM audit_logs WHERE action=?`, "copilot.diagnosis_explain").Scan(&details))
	require.Contains(t, details, "copilot.diagnosis_explain")
	require.NotContains(t, details, "never-return-this-key")
	require.NotContains(t, details, "private-device-name")
	require.NotContains(t, details, "No anomaly is proven")
}

func TestCopilotHandlerRejectsInvalidLocale(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer provider.Close()
	h, _, _, _ := copilotHandlerFixture(t, provider.URL)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/devices/1/diagnosis/explanations", bytes.NewBufferString(`{"locale":"xx"}`))
	copilotRouter(h).ServeHTTP(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
