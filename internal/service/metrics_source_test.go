// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	"mibee-steward/internal/crypto"
	"mibee-steward/internal/testutil"
)

// newTestCipher builds a Cipher over a throwaway 32-byte master key.
func newTestCipher(t *testing.T) *crypto.Cipher {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := crypto.NewCipher(key)
	require.NoError(t, err)
	return c
}

// newMetricsSourceFixture builds a settings-backed service over a fresh DB.
func newMetricsSourceFixture(t *testing.T, cipher *crypto.Cipher, dashCfg config.DashboardConfig) (*MetricsSourceService, context.Context) {
	t.Helper()
	dbConn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { dbConn.Close() })
	settings, err := NewSettingsService(dbConn)
	require.NoError(t, err)
	return NewMetricsSourceService(settings, cipher, dashCfg), context.Background()
}

// TestMetricsSourceResolveChain pins the overlay > yaml precedence: the
// overlay governs entirely when present (enabled=false means explicitly OFF,
// not fall back); yaml applies only with no overlay row.
func TestMetricsSourceResolveChain(t *testing.T) {
	// Nothing anywhere.
	svc, ctx := newMetricsSourceFixture(t, nil, config.DashboardConfig{})
	ms, source := svc.Resolve()
	require.Equal(t, MetricsSourceFromNone, source)
	require.False(t, ms.Enabled)

	// YAML only.
	svcYaml, _ := newMetricsSourceFixture(t, nil, config.DashboardConfig{PrometheusURL: "http://vm:8428"})
	ms, source = svcYaml.Resolve()
	require.Equal(t, MetricsSourceFromYAML, source)
	require.True(t, ms.Enabled)
	require.Equal(t, "http://vm:8428", ms.URL)
	require.Equal(t, MetricsSourceKindPrometheus, ms.Kind)

	// Overlay overrides yaml — including explicit OFF.
	svcOverlay, _ := newMetricsSourceFixture(t, nil, config.DashboardConfig{PrometheusURL: "http://vm:8428"})
	require.NoError(t, svcOverlay.Save(ctx, MetricsSourceSettings{Enabled: false, Kind: MetricsSourceKindVictoriaMetrics, URL: "http://db:8428", AuthType: MetricsSourceAuthNone}))
	ms, source = svcOverlay.Resolve()
	require.Equal(t, MetricsSourceFromOverlay, source)
	require.False(t, ms.Enabled, "overlay disabled must NOT fall back to yaml")

	// Overlay enabled.
	require.NoError(t, svcOverlay.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindVictoriaMetrics, URL: "http://db:8428/", AuthType: MetricsSourceAuthNone}))
	ms, _ = svcOverlay.Resolve()
	require.True(t, ms.Enabled)
	require.Equal(t, "http://db:8428", ms.URL, "trailing slash trimmed")
}

// TestMetricsSourceSaveValidation covers the invalid-input rejections.
func TestMetricsSourceSaveValidation(t *testing.T) {
	svc, ctx := newMetricsSourceFixture(t, nil, config.DashboardConfig{})
	require.Error(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: "influxdb", URL: "http://x", AuthType: MetricsSourceAuthNone}))
	require.Error(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "http://x", AuthType: "kerberos"}))
	require.Error(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "", AuthType: MetricsSourceAuthNone}))
	require.Error(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "not-a-url", AuthType: MetricsSourceAuthNone}))
	require.Error(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "ftp://10.0.0.5:9100", AuthType: MetricsSourceAuthNone}))
	require.Error(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "http://", AuthType: MetricsSourceAuthNone}))
	require.Error(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "http://user:pass@10.0.0.5:9090", AuthType: MetricsSourceAuthNone}))
}

// TestMetricsSourceSecretRoundTrip verifies secrets seal at rest, resolve
// plaintext for outbound use, survive an update that omits them, and clear
// when auth_type=none.
func TestMetricsSourceSecretRoundTrip(t *testing.T) {
	cipher := newTestCipher(t)
	svc, ctx := newMetricsSourceFixture(t, cipher, config.DashboardConfig{})

	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{
		Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "http://p:9090",
		AuthType: MetricsSourceAuthBearer, Username: "", Secret: "tok-123",
	}))

	// Stored form is NOT the plaintext.
	var stored MetricsSourceSettings
	require.True(t, svc.settings.Get(SettingMetricsSource, &stored))
	require.NotEqual(t, "tok-123", stored.Secret)
	require.True(t, cipher != nil && stored.Secret != plainSecretPrefix+"tok-123")

	// Resolved form IS the plaintext.
	ms, _ := svc.Resolve()
	require.Equal(t, "tok-123", ms.Secret)

	// Update without a secret keeps the stored one.
	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{
		Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "http://p:9091",
		AuthType: MetricsSourceAuthBearer, Secret: "",
	}))
	ms, _ = svc.Resolve()
	require.Equal(t, "http://p:9091", ms.URL)
	require.Equal(t, "tok-123", ms.Secret, "omitted secret must be preserved")

	// auth_type=none clears it.
	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{
		Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "http://p:9091",
		AuthType: MetricsSourceAuthNone, Secret: "",
	}))
	ms, _ = svc.Resolve()
	require.Empty(t, ms.Secret)
}

// TestInstanceMatchExpr covers the exact-endpoint and any-port-on-IP matchers.
// Metacharacters become character classes ([.] / [0-9] / [[]) — the matcher
// must be backslash-free to parse on BOTH Prometheus and VictoriaMetrics'
// WITH-expansion layer (backtick raw strings are Prometheus-incompatible).
func TestInstanceMatchExpr(t *testing.T) {
	require.Equal(t, `^192[.]168[.]60[.]1:9100$`, instanceMatchExpr("http://192.168.60.1:9100/metrics", ""))
	require.Equal(t, `^10[.]0[.]0[.]5:9200$`, instanceMatchExpr("", "10.0.0.5:9200"))
	require.Equal(t, `^10[.]0[.]0[.]5(:[0-9]+)?$`, instanceMatchExpr("", "10.0.0.5"))
	require.Equal(t, `^[[]fd00::1[]](:[0-9]+)?$`, instanceMatchExpr("", "fd00::1"))
	require.Equal(t, `^[[]fd00::1[]]:9100$`, instanceMatchExpr("[fd00::1]:9100", ""))
	require.Equal(t, "", instanceMatchExpr("", ""))
}

// TestPanelQuery validates each panel's shape and unit.
func TestPanelQuery(t *testing.T) {
	expr, unit, err := panelQuery(MetricsPanelCPU, "^m$", "2m")
	require.NoError(t, err)
	require.Equal(t, "percent", unit)
	require.Contains(t, expr, `node_cpu_seconds_total{instance=~"^m$", mode="idle"}[2m]`)

	expr, unit, err = panelQuery(MetricsPanelMemory, "^m$", "2m")
	require.NoError(t, err)
	require.Equal(t, "percent", unit)
	require.Contains(t, expr, "node_memory_MemAvailable_bytes")
	require.Contains(t, expr, "node_memory_MemTotal_bytes")

	expr, unit, err = panelQuery(MetricsPanelDisk, "^m$", "5m")
	require.NoError(t, err)
	require.Equal(t, "bytes_per_second", unit)
	require.Contains(t, expr, "node_disk_read_bytes_total")
	require.Contains(t, expr, "node_disk_written_bytes_total")

	expr, unit, err = panelQuery(MetricsPanelNetwork, "^m$", "5m")
	require.NoError(t, err)
	require.Equal(t, "bytes_per_second", unit)
	require.Contains(t, expr, `device!="lo"`)

	_, _, err = panelQuery("gpu", "^m$", "2m")
	require.Error(t, err)
}

// TestParsePromRange converts a Prometheus-shaped range response and pins the
// multi-instance naming rule.
func TestParsePromRange(t *testing.T) {
	body := `{"status":"success","data":{"resultType":"matrix","result":[
		{"metric":{"__name__":"node_load1","instance":"10.0.0.5:9100"},"values":[[1794400000,"1.5"],[1794400060,"1.6"]]},
		{"metric":{"__name__":"node_disk_read_bytes_total","instance":"10.0.0.5:9100","device":"sda"},"values":[[1794400000,"100"]]}
	]}}`
	series, err := parsePromRange([]byte(body))
	require.NoError(t, err)
	require.Len(t, series, 2)
	require.Equal(t, "node_load1", series[0].Name, "single instance: bare metric name")
	require.Len(t, series[0].Points, 2)
	require.InDelta(t, 1.5, series[0].Points[0][1], 1e-9)

	multi := `{"status":"success","data":{"resultType":"matrix","result":[
		{"metric":{"__name__":"n","instance":"10.0.0.5:9100"},"values":[[1794400000,"1"]]},
		{"metric":{"__name__":"n","instance":"10.0.0.5:9200"},"values":[[1794400000,"2"]]}
	]}}`
	series, err = parsePromRange([]byte(multi))
	require.NoError(t, err)
	require.Len(t, series, 2)
	require.Contains(t, series[0].Name, "{10.0.0.5:", "multi-instance names must disambiguate")

	// VictoriaMetrics' `or` strips __name__ when the sides differ — the
	// device label keeps the legend readable (br-lan vs eth2 vs ...).
	or := `{"status":"success","data":{"resultType":"matrix","result":[
		{"metric":{"device":"br-lan","instance":"10.0.0.5:9100"},"values":[[1794400000,"100"]]},
		{"metric":{"device":"eth2","instance":"10.0.0.5:9100"},"values":[[1794400000,"200"]]}
	]}}`
	series, err = parsePromRange([]byte(or))
	require.NoError(t, err)
	require.Len(t, series, 2)
	require.Equal(t, "br-lan", series[0].Name)
	require.Equal(t, "eth2", series[1].Name)

	_, err = parsePromRange([]byte(`{"status":"error"}`))
	require.Error(t, err)
}

// TestMetricsSourceDeviceMetricsStatuses covers the structured empty states
// plus a real range query against a fake TSDB.
func TestMetricsSourceDeviceMetricsStatuses(t *testing.T) {
	// Source disabled → structured empty, nil error.
	svc, ctx := newMetricsSourceFixture(t, nil, config.DashboardConfig{})
	res, err := svc.DeviceMetrics(ctx, "", "10.0.0.5", MetricsPanelCPU, "1h")
	require.NoError(t, err)
	require.Equal(t, "source_disabled", res.Status)

	// Enabled but neither exporter URL nor IP → no_exporter.
	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: "http://p:9090", AuthType: MetricsSourceAuthNone}))
	res, err = svc.DeviceMetrics(ctx, "", "", MetricsPanelCPU, "1h")
	require.NoError(t, err)
	require.Equal(t, "no_exporter", res.Status)

	// Bad range → error.
	_, err = svc.DeviceMetrics(ctx, "10.0.0.5:9100", "", MetricsPanelCPU, "30d")
	require.Error(t, err)
	// Bad panel → error.
	_, err = svc.DeviceMetrics(ctx, "10.0.0.5:9100", "", "gpu", "1h")
	require.Error(t, err)
}

// TestMetricsSourceDeviceMetricsLive runs a full range query against a fake
// Prometheus/VM and verifies the query that goes out + series coming back.
func TestMetricsSourceDeviceMetricsLive(t *testing.T) {
	var lastQuery string
	tsdb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastQuery = r.URL.Query().Get("query")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"matrix","result":[
			{"metric":{"__name__":"node_load1","instance":"192.168.60.1:9100"},"values":[[1794400000,"1.2"]]}
		]}}`))
	}))
	defer tsdb.Close()

	svc, ctx := newMetricsSourceFixture(t, nil, config.DashboardConfig{})
	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindVictoriaMetrics, URL: tsdb.URL, AuthType: MetricsSourceAuthNone}))

	res, err := svc.DeviceMetrics(ctx, "http://192.168.60.1:9100/metrics", "192.168.60.1", MetricsPanelCPU, "1h")
	require.NoError(t, err)
	require.Equal(t, "ok", res.Status)
	require.Equal(t, "percent", res.Unit)
	require.Len(t, res.Series, 1)
	require.Len(t, res.Series[0].Points, 1)
	require.InDelta(t, 1.2, res.Series[0].Points[0][1], 1e-9)
	require.Contains(t, lastQuery, `instance=~"^192[.]168[.]60[.]1:9100$"`, "query must pin the exact exporter endpoint (backslash-free)")
}

// TestMetricsSourceTestConnection drives TestConnection against fake servers:
// success persists the status (version from prometheus_build_info), failure
// records the message; both survive LastTest().
func TestMetricsSourceTestConnection(t *testing.T) {
	tsdb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.RawQuery, "prometheus_build_info") {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"prometheus_build_info","version":"3.2.1"},"value":[1794400000,"1"]}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer tsdb.Close()

	svc, ctx := newMetricsSourceFixture(t, nil, config.DashboardConfig{})

	// Not configured → error, no persist.
	_, err := svc.TestConnection(ctx)
	require.Error(t, err)

	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: tsdb.URL, AuthType: MetricsSourceAuthNone}))
	status, err := svc.TestConnection(ctx)
	require.NoError(t, err)
	require.True(t, status.OK)
	require.Equal(t, "3.2.1", status.Version)
	require.Equal(t, "connected", status.Message)
	require.GreaterOrEqual(t, status.LatencyMS, int64(0))
	require.True(t, svc.LastTest().OK, "test status must persist")

	// Downstream server: failure recorded, LastTest flips.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer bad.Close()
	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: bad.URL, AuthType: MetricsSourceAuthNone}))
	status, err = svc.TestConnection(ctx)
	require.NoError(t, err, "a failed test is a RESULT, not a handler error")
	require.False(t, status.OK)
	require.NotEmpty(t, status.Message)
	require.False(t, svc.LastTest().OK)
}

// TestMetricsSourceAuthHeaders verifies basic/bearer secrets ride outbound
// requests (and that a YAML-fallback source without auth works bare).
func TestMetricsSourceAuthHeaders(t *testing.T) {
	var gotAuth string
	tsdb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer tsdb.Close()

	cipher := newTestCipher(t)
	svc, ctx := newMetricsSourceFixture(t, cipher, config.DashboardConfig{})
	require.NoError(t, svc.Save(ctx, MetricsSourceSettings{Enabled: true, Kind: MetricsSourceKindPrometheus, URL: tsdb.URL, AuthType: MetricsSourceAuthBearer, Secret: "sekrit"}))
	_, err := svc.TestConnection(ctx)
	require.NoError(t, err)
	require.Equal(t, "Bearer sekrit", gotAuth)
}

// TestMetricsSourceYAMLCredentialsStripped verifies a legacy YAML URL with
// embedded basic-auth userinfo moves the credentials into the auth fields and
// keeps them out of the resolved URL and error messages.
func TestMetricsSourceYAMLCredentialsStripped(t *testing.T) {
	svc, ctx := newMetricsSourceFixture(t, nil, config.DashboardConfig{PrometheusURL: "http://secretuser:secretpass@127.0.0.1:1"})
	ms, source := svc.Resolve()
	require.Equal(t, MetricsSourceFromYAML, source)
	require.Equal(t, "http://127.0.0.1:1", ms.URL)
	require.Equal(t, MetricsSourceAuthBasic, ms.AuthType)
	require.Equal(t, "secretuser", ms.Username)
	require.Equal(t, "secretpass", ms.Secret)

	status, err := svc.TestConnection(ctx)
	require.NoError(t, err)
	require.False(t, status.OK)
	require.NotContains(t, status.Message, "secretpass")
	require.NotContains(t, status.Message, "secretuser")
}

// TestMetricsSourceResponseSizeLimit verifies an oversized TSDB response is
// rejected instead of being read unbounded into memory.
func TestMetricsSourceResponseSizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxMetricsResponseBytes+1)))
	}))
	t.Cleanup(srv.Close)

	svc, ctx := newMetricsSourceFixture(t, nil, config.DashboardConfig{PrometheusURL: srv.URL})
	status, err := svc.TestConnection(ctx)
	require.NoError(t, err)
	require.False(t, status.OK)
	require.Contains(t, status.Message, "too large")
}

// TestMetricsSourceResolveLegacyOverlayURLCredentials verifies a historical
// overlay row saved before URL validation (with embedded userinfo) is cleaned
// on read: the URL is stripped and credentials migrate to basic auth fields.
func TestMetricsSourceResolveLegacyOverlayURLCredentials(t *testing.T) {
	svc, _ := newMetricsSourceFixture(t, nil, config.DashboardConfig{})
	require.NoError(t, svc.settings.Set(context.Background(), SettingMetricsSource, MetricsSourceSettings{
		Enabled: true, Kind: MetricsSourceKindPrometheus,
		URL: "http://legacyuser:legacypass@127.0.0.1:1", AuthType: MetricsSourceAuthNone,
	}))

	ms, source := svc.Resolve()
	require.Equal(t, MetricsSourceFromOverlay, source)
	require.Equal(t, "http://127.0.0.1:1", ms.URL)
	require.Equal(t, MetricsSourceAuthBasic, ms.AuthType)
	require.Equal(t, "legacyuser", ms.Username)
	require.Equal(t, "legacypass", ms.Secret)
}
