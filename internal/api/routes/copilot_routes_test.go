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
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
)

func TestCopilotRoutesCapabilityScopeAndDisabledDefaults(t *testing.T) {
	db := scopeTestDB(t, true)
	router, heartbeatSvc, shutdown := NewRouter(db, newTestConfig())
	require.NotNil(t, router)
	t.Cleanup(func() { heartbeatSvc.Stop(); shutdown() })
	secret := newTestConfig().Auth.JWTSecret
	viewer := tokenForUser(t, secret, 1, "viewer")
	operator := tokenForUser(t, secret, 1, "operator")
	admin := tokenForUser(t, secret, 2, "admin")

	require.Equal(t, http.StatusUnauthorized, authedGet(t, router, "", "/api/v1/copilot/status").Code)
	require.Equal(t, http.StatusForbidden, authedGet(t, router, viewer, "/api/v1/copilot/status").Code)
	status := authedGet(t, router, operator, "/api/v1/copilot/status")
	require.Equal(t, http.StatusOK, status.Code)
	require.Contains(t, status.Body.String(), `"enabled":false`)
	require.Equal(t, http.StatusForbidden, authedGet(t, router, operator, "/api/v1/settings/copilot").Code)
	require.Equal(t, http.StatusOK, authedGet(t, router, admin, "/api/v1/settings/copilot").Code)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/10/diagnosis/explanations", bytes.NewBufferString(`{"locale":"en"}`))
	req.Header.Set("Authorization", "Bearer "+operator)
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code, "disabled Copilot rejects before any provider call")
	require.Contains(t, rec.Body.String(), "disabled")

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/devices/20/diagnosis/explanations", bytes.NewBufferString(`{"locale":"en"}`))
	req.Header.Set("Authorization", "Bearer "+operator)
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code, "network scope is enforced before the handler")
}

func TestCopilotExplainRouteUsesScopedDeterministicDiagnosis(t *testing.T) {
	db := scopeTestDB(t, true)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		user := body["messages"].([]any)[1].(map[string]any)["content"].(string)
		require.NotContains(t, user, "dev-in-net1")
		require.NotContains(t, user, "10.0.1.5")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"No anomaly is proven.\",\"findings\":[],\"caveats\":[]}"}}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`))
	}))
	defer provider.Close()
	cfg := closedTestConfig()
	cfg.Copilot = config.CopilotConfig{
		Enabled:        true,
		Provider:       config.CopilotProviderConfig{Type: "openai_compatible", BaseURL: provider.URL, Model: "test-model"},
		TimeoutSeconds: 2, MaxConcurrency: 1, MaxInputTokens: 2000, MaxInputBytes: 16384,
		MaxOutputTokens: 200, MaxRequestsPerDay: 10, MaxTokensPerDay: 10000,
	}
	config.NormalizeCopilot(&cfg.Copilot)
	router, heartbeatSvc, shutdown := NewRouter(db, cfg)
	require.NotNil(t, router)
	t.Cleanup(func() { heartbeatSvc.Stop(); shutdown() })
	operator := tokenForUser(t, cfg.Auth.JWTSecret, 1, "operator")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/10/diagnosis/explanations", bytes.NewBufferString(`{"locale":"zh"}`))
	req.Header.Set("Authorization", "Bearer "+operator)
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"ai_generated":true`)

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/api/v1/devices/20/diagnosis/explanations", bytes.NewBufferString(`{"locale":"zh"}`))
	req.Header.Set("Authorization", "Bearer "+operator)
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)
}
