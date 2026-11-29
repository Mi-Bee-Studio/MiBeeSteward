// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package copilot

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	settingsvc "mibee-steward/internal/service"
	"mibee-steward/internal/testutil"
)

func setupCopilot(t *testing.T, cfg config.CopilotConfig) (*Service, *sql.DB, *settingsvc.SettingsService, int64) {
	t.Helper()
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { db.Close() })
	_, err = db.Exec(`INSERT INTO networks (name, cidr) VALUES ('lan', '192.0.2.0/24')`)
	require.NoError(t, err)
	var networkID int64
	require.NoError(t, db.QueryRow(`SELECT id FROM networks WHERE name='lan'`).Scan(&networkID))
	res, err := db.Exec(`INSERT INTO devices (device_uuid, name, type, ip_address, mac_address, network_id, status, first_seen, last_seen, scan_attributes)
		VALUES ('copilot-device', 'raw-name', 'server', '192.0.2.10', 'aa:bb:cc:dd:ee:ff', ?, 'offline', '2026-11-28T08:00:00Z', '2026-11-28T08:00:00Z', '{"hostname":"copilot-host"}')`, networkID)
	require.NoError(t, err)
	deviceID, err := res.LastInsertId()
	require.NoError(t, err)
	for i := 1; i <= 3; i++ {
		_, err = db.Exec(`INSERT INTO device_sightings (device_id, ip_address, mac_address, network_id, vantage, source, first_seen, last_seen, see_count)
			VALUES (?, ?, 'aa:bb:cc:dd:ee:ff', ?, '', 'scan', '2026-11-28T08:00:00Z', '2026-11-28T08:00:00Z', 2)`, deviceID, fmt.Sprintf("192.0.2.%d", 10+i), networkID)
		require.NoError(t, err)
	}
	settings, err := settingsvc.NewSettingsService(db)
	require.NoError(t, err)
	config.NormalizeCopilot(&cfg)
	svc := NewService(db, cfg, settings)
	svc.now = func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) }
	return svc, db, settings, deviceID
}

func completionServer(t *testing.T, status int, body string, calls *atomic.Int64) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var request map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		user := request["messages"].([]any)[1].(map[string]any)["content"].(string)
		require.NotContains(t, user, "raw-name")
		require.NotContains(t, user, "192.0.2.10")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestDisabledCopilotMakesNoRequest(t *testing.T) {
	var calls atomic.Int64
	server := completionServer(t, http.StatusOK, `{}`, &calls)
	cfg := providerConfig(server.URL)
	cfg.Enabled = false
	svc, _, _, deviceID := setupCopilot(t, cfg)
	_, err := svc.ExplainDiagnosis(context.Background(), deviceID, "en")
	require.ErrorIs(t, err, ErrDisabled)
	require.Zero(t, calls.Load())
}

func TestCopilotExplanationSettlesDurableUsage(t *testing.T) {
	var calls atomic.Int64
	body := `{"choices":[{"message":{"content":"{\"summary\":\"Several observed addresses never answered a scan.\",\"findings\":[{\"finding_index\":0,\"explanation\":\"The sighting evidence is not backed by live scan responses.\",\"evidence_indices\":[0]}],\"caveats\":[\"AI may be inaccurate.\"]}"}}],"usage":{"prompt_tokens":20,"completion_tokens":5,"total_tokens":25}}`
	server := completionServer(t, http.StatusOK, body, &calls)
	svc, db, _, deviceID := setupCopilot(t, providerConfig(server.URL))
	result, err := svc.ExplainDiagnosis(context.Background(), deviceID, "zh")
	require.NoError(t, err)
	require.True(t, result.Explanation.AIGenerated)
	require.Equal(t, "openai_compatible", result.Explanation.Provider)
	require.Len(t, result.Explanation.Findings, 1)
	require.Equal(t, []int{0}, result.Explanation.Findings[0].EvidenceIndices)
	require.Equal(t, int64(1), calls.Load())
	requests, tokens, err := svc.Usage(context.Background(), "2026-11-29")
	require.NoError(t, err)
	require.Equal(t, 1, requests)
	require.GreaterOrEqual(t, tokens, 25)
	var reserved int
	require.NoError(t, db.QueryRow(`SELECT tokens_reserved FROM copilot_daily_usage WHERE day='2026-11-29'`).Scan(&reserved))
	require.Zero(t, reserved)
}

func TestCopilotQuotaAndDefiniteRejectionRelease(t *testing.T) {
	var calls atomic.Int64
	var succeed atomic.Bool
	errorBody := `{"error":"bad request"}`
	successBody := `{"choices":[{"message":{"content":"{\"summary\":\"No actionable anomaly is proven.\",\"findings\":[],\"caveats\":[]}"}}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if succeed.Load() {
			_, _ = w.Write([]byte(successBody))
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(errorBody))
	}))
	t.Cleanup(server.Close)
	cfg := providerConfig(server.URL)
	cfg.MaxRequestsPerDay = 1
	svc, _, _, deviceID := setupCopilot(t, cfg)
	_, err := svc.ExplainDiagnosis(context.Background(), deviceID, "en")
	require.Error(t, err)
	requests, _, err := svc.Usage(context.Background(), "2026-11-29")
	require.NoError(t, err)
	require.Zero(t, requests, "a definite 4xx rejection releases the reservation")

	succeed.Store(true)
	_, err = svc.ExplainDiagnosis(context.Background(), deviceID, "en")
	require.NoError(t, err)
	_, err = svc.ExplainDiagnosis(context.Background(), deviceID, "en")
	require.ErrorIs(t, err, ErrQuota)
	require.Equal(t, int64(2), calls.Load())
}

func TestCopilotMalformedOverlayFailsClosedAndPolicyReloads(t *testing.T) {
	cfg := providerConfig("http://127.0.0.1:11434/v1")
	svc, _, settings, deviceID := setupCopilot(t, cfg)
	require.NoError(t, settings.Set(context.Background(), settingsvc.SettingCopilot, "{bad"))
	svc.Reload()
	require.False(t, svc.Status().Enabled)
	_, err := svc.ExplainDiagnosis(context.Background(), deviceID, "en")
	require.ErrorIs(t, err, ErrDisabled)

	policy := config.CopilotPolicy{
		Enabled: false, ProviderType: "openai_compatible", ProviderBaseURL: "http://127.0.0.1:11434/v1", ProviderModel: "local",
		TimeoutSeconds: 30, MaxConcurrency: 2, MaxInputTokens: 4000, MaxInputBytes: 24576,
		MaxOutputTokens: 800, MaxRequestsPerDay: 50, MaxTokensPerDay: 50000,
	}
	require.NoError(t, settings.Set(context.Background(), settingsvc.SettingCopilot, policy))
	require.False(t, svc.Status().Enabled)
	require.Equal(t, "overlay", func() string { _, _, source := svc.Effective(); return source }())
}

func TestCopilotRejectsConcurrentSameDevice(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"summary\":\"ok\",\"findings\":[],\"caveats\":[]}"}}],"usage":{}}`))
	}))
	defer server.Close()
	svc, _, _, deviceID := setupCopilot(t, providerConfig(server.URL))
	done := make(chan error, 1)
	go func() { _, err := svc.ExplainDiagnosis(context.Background(), deviceID, "en"); done <- err }()
	<-started
	_, err := svc.ExplainDiagnosis(context.Background(), deviceID, "en")
	require.ErrorIs(t, err, ErrBusy)
	close(release)
	require.NoError(t, <-done)
}
