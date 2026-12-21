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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"mibee-steward/internal/config"
	"mibee-steward/internal/crypto"
)

// BadMetricsParamError marks a caller-input problem (panel/range/validation)
// so the handler maps it to 400 rather than 502.
type BadMetricsParamError struct{ Msg string }

func (e *BadMetricsParamError) Error() string { return e.Msg }

func badParam(format string, a ...any) error {
	return &BadMetricsParamError{Msg: fmt.Sprintf(format, a...)}
}

// MetricsSource kind and auth enums (validated, stored in the overlay).
const (
	MetricsSourceKindPrometheus      = "prometheus"
	MetricsSourceKindVictoriaMetrics = "victoriametrics"

	MetricsSourceAuthNone   = "none"
	MetricsSourceAuthBasic  = "basic"
	MetricsSourceAuthBearer = "bearer"
)

// Device-metrics panel ids and the supported lookback ranges.
const (
	MetricsPanelCPU     = "cpu"
	MetricsPanelMemory  = "memory"
	MetricsPanelDisk    = "disk"
	MetricsPanelNetwork = "network"
)

// MetricsSourceSettings is the JSON blob persisted under SettingMetricsSource.
// Secret is stored ENCRYPTED (crypto.Cipher over security.master_key) when a
// master key is configured; without one it falls back to a plainly-marked
// "plain:" value — the same posture as ssh_credentials without a master key,
// documented in configs/config.example.yaml and docs/*/api.md.
type MetricsSourceSettings struct {
	Enabled  bool   `json:"enabled"`
	Kind     string `json:"kind"`      // prometheus | victoriametrics
	URL      string `json:"url"`       // e.g. http://192.168.60.1:8428
	AuthType string `json:"auth_type"` // none | basic | bearer
	Username string `json:"username"`
	Secret   string `json:"secret"` // bearer token / basic password, sealed at rest
}

// MetricsSourceTestStatus is the persisted outcome of the latest
// TestConnection (SettingMetricsSourceTest).
type MetricsSourceTestStatus struct {
	OK        bool   `json:"ok"`
	At        string `json:"at"` // RFC3339
	LatencyMS int64  `json:"latency_ms"`
	Version   string `json:"version"` // best-effort server version
	Message   string `json:"message"` // error detail when !OK
}

// MetricsSourceSource labels where the effective settings came from, surfaced
// in the API so the settings UI can show "web-managed" vs "from config file".
const (
	MetricsSourceFromOverlay = "overlay"
	MetricsSourceFromYAML    = "yaml"
	MetricsSourceFromNone    = ""
)

// Device-metrics panels in display order.
var MetricsPanels = []string{MetricsPanelCPU, MetricsPanelMemory, MetricsPanelDisk, MetricsPanelNetwork}

// MetricsRanges maps the API's range keys to lookback durations.
var MetricsRanges = map[string]time.Duration{
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

// rangeStep picks the query step so every range lands around 60-360 points.
func rangeStep(d time.Duration) time.Duration {
	switch {
	case d <= time.Hour:
		return time.Minute
	case d <= 6*time.Hour:
		return 5 * time.Minute
	case d <= 24*time.Hour:
		return 15 * time.Minute
	default:
		return time.Hour
	}
}

// plainSecretPrefix marks an unencrypted stored secret (no master key case);
// kept distinct from base64 ciphertext so the unseal path never guesses.
const plainSecretPrefix = "plain:"

var urlUserInfoRe = regexp.MustCompile(`(https?://)[^/@\s]+@`)

// MetricsSourceService resolves and uses the remote TSDB (Prometheus or
// VictoriaMetrics) that device-metrics views chart against.
//
// Resolution: the settings-center overlay (SettingMetricsSource, Web-managed)
// governs entirely when present — enabled=false there means explicitly OFF,
// not "fall back". With no overlay row, the YAML dashboard.prometheus_url
// legacy fallback applies (existing deployments keep working unchanged).
// The remote is queried read-time only: no samples are stored locally.
type MetricsSourceService struct {
	settings *SettingsService // nil-able: YAML-only deployments
	cipher   *crypto.Cipher   // nil when security.master_key is unset
	yamlURL  string
	client   *http.Client
}

// NewMetricsSourceService wires the service. cipher may be nil (no master
// key): secrets then store plainly marked, outbound auth still works.
func NewMetricsSourceService(settings *SettingsService, cipher *crypto.Cipher, dashCfg config.DashboardConfig) *MetricsSourceService {
	return &MetricsSourceService{
		settings: settings,
		cipher:   cipher,
		yamlURL:  dashCfg.PrometheusURL,
		client:   &http.Client{Timeout: 10 * time.Second},
	}
}

// Resolve returns the effective data source and where it came from. When
// source == MetricsSourceFromNone nothing is configured anywhere.
func (s *MetricsSourceService) Resolve() (MetricsSourceSettings, string) {
	if s.settings != nil {
		var ms MetricsSourceSettings
		if s.settings.Get(SettingMetricsSource, &ms) {
			ms.Secret = s.unsealSecret(ms.Secret)
			stripURLCredentials(&ms)
			return ms, MetricsSourceFromOverlay
		}
	}
	if raw := strings.TrimSpace(s.yamlURL); raw != "" {
		ms := MetricsSourceSettings{
			Enabled:  true,
			Kind:     MetricsSourceKindPrometheus,
			URL:      raw,
			AuthType: MetricsSourceAuthNone,
		}
		stripURLCredentials(&ms)
		return ms, MetricsSourceFromYAML
	}
	return MetricsSourceSettings{}, MetricsSourceFromNone
}

// stripURLCredentials removes basic-auth userinfo from ms.URL and, when the
// structured auth fields are still empty, migrates it into Username/Secret so
// legacy rows (overlay or YAML) keep working without exposing credentials in
// GET responses or persisted error messages.
func stripURLCredentials(ms *MetricsSourceSettings) {
	u, err := url.Parse(ms.URL)
	if err != nil || u.User == nil {
		return
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	u.User = nil
	ms.URL = u.String()
	if user == "" {
		return
	}
	if ms.AuthType == "" || ms.AuthType == MetricsSourceAuthNone {
		ms.AuthType = MetricsSourceAuthBasic
	}
	if ms.Username == "" {
		ms.Username = user
	}
	if ms.Secret == "" {
		ms.Secret = pass
	}
}

// Save validates and persists the overlay settings. An empty Secret keeps the
// previously stored one (the UI echoes secrets masked, never round-trips
// them). Setting auth_type=none clears any stored secret.
func (s *MetricsSourceService) Save(ctx context.Context, ms MetricsSourceSettings) error {
	if ms.Kind != MetricsSourceKindPrometheus && ms.Kind != MetricsSourceKindVictoriaMetrics {
		return badParam("kind must be prometheus or victoriametrics")
	}
	if ms.AuthType != MetricsSourceAuthNone && ms.AuthType != MetricsSourceAuthBasic && ms.AuthType != MetricsSourceAuthBearer {
		return badParam("auth_type must be none, basic or bearer")
	}
	ms.URL = strings.TrimRight(strings.TrimSpace(ms.URL), "/")
	if ms.Enabled && ms.URL == "" {
		return badParam("url is required when enabled")
	}
	if ms.URL != "" {
		u, err := url.Parse(ms.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return badParam("url must be an absolute http(s) URL")
		}
		if u.User != nil {
			return badParam("url must not contain credentials; use auth_type, username and secret")
		}
	}
	switch {
	case ms.AuthType == MetricsSourceAuthNone:
		ms.Secret = ""
	case strings.TrimSpace(ms.Secret) == "":
		// Preserve the stored secret when the caller didn't send a new one.
		if s.settings != nil {
			var old MetricsSourceSettings
			if s.settings.Get(SettingMetricsSource, &old) {
				ms.Secret = old.Secret
			}
		}
	default:
		ms.Secret = s.sealSecret(strings.TrimSpace(ms.Secret))
	}
	if s.settings == nil {
		return fmt.Errorf("settings overlay unavailable (cannot persist)")
	}
	return s.settings.Set(ctx, SettingMetricsSource, ms)
}

// TestConnection probes the effective data source with an instant `up` query
// (both Prometheus and VictoriaMetrics answer it; success only proves API
// reachability, not that any target is being scraped) and a best-effort
// version lookup. The outcome persists under SettingMetricsSourceTest.
func (s *MetricsSourceService) TestConnection(ctx context.Context) (MetricsSourceTestStatus, error) {
	ms, source := s.Resolve()
	if source == MetricsSourceFromNone || !ms.Enabled {
		return MetricsSourceTestStatus{OK: false, Message: "metrics source not configured"}, fmt.Errorf("metrics source not configured")
	}

	status := MetricsSourceTestStatus{At: time.Now().UTC().Format(time.RFC3339)}
	start := time.Now()
	body, err := s.queryInstant(ctx, ms, "up")
	status.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		status.Message = err.Error()
	} else {
		var resp struct {
			Status string `json:"status"`
		}
		if jerr := json.Unmarshal(body, &resp); jerr != nil || resp.Status != "success" {
			status.Message = fmt.Sprintf("unexpected response: %.200s", string(body))
		} else {
			status.OK = true
			status.Version = s.probeVersion(ctx, ms)
			status.Message = "connected"
		}
	}

	if s.settings != nil {
		_ = s.settings.Set(ctx, SettingMetricsSourceTest, status)
	}
	return status, nil
}

// LastTest returns the persisted latest test outcome (zero value when never
// run — the UI shows "not tested yet").
func (s *MetricsSourceService) LastTest() MetricsSourceTestStatus {
	var st MetricsSourceTestStatus
	if s.settings != nil {
		s.settings.Get(SettingMetricsSourceTest, &st)
	}
	return st
}

// probeVersion best-effort fetches a version label from either server flavor;
// any failure yields "" (the version line simply stays blank in the UI).
func (s *MetricsSourceService) probeVersion(ctx context.Context, ms MetricsSourceSettings) string {
	for _, q := range []string{"prometheus_build_info", "vm_app_version"} {
		body, err := s.queryInstant(ctx, ms, q)
		if err != nil {
			continue
		}
		var resp struct {
			Data struct {
				Result []struct {
					Metric map[string]string `json:"metric"`
				} `json:"result"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &resp) != nil || len(resp.Data.Result) == 0 {
			continue
		}
		if v := resp.Data.Result[0].Metric["version"]; v != "" {
			return v
		}
	}
	return ""
}

// MetricsSeries is one named time series: epoch-seconds/value points.
type MetricsSeries struct {
	Name   string       `json:"name"`
	Points [][2]float64 `json:"points"`
}

// DeviceMetricsResult is the normalized /devices/{id}/metrics payload.
type DeviceMetricsResult struct {
	Panel  string          `json:"panel"`
	Unit   string          `json:"unit"`
	Range  string          `json:"range"`
	Step   int64           `json:"step_seconds"`
	Status string          `json:"status"` // ok | source_disabled | no_exporter
	Series []MetricsSeries `json:"series"`
}

// EmptyDeviceMetrics builds the structured empty state (HTTP 200; the UI
// renders the matching hint from Status).
func EmptyDeviceMetrics(panel, rangeKey, status string) DeviceMetricsResult {
	return DeviceMetricsResult{Panel: panel, Range: rangeKey, Status: status, Series: []MetricsSeries{}}
}

// DeviceMetrics charts one panel for a device by querying the effective data
// source read-time (no local storage). instanceMatch narrows to the device's
// exporter endpoint (host:port when known, else any-port-on-IP).
func (s *MetricsSourceService) DeviceMetrics(ctx context.Context, nodeExporterURL, ip, panel, rangeKey string) (DeviceMetricsResult, error) {
	ms, source := s.Resolve()
	if source == MetricsSourceFromNone || !ms.Enabled {
		return EmptyDeviceMetrics(panel, rangeKey, "source_disabled"), nil
	}

	match := instanceMatchExpr(nodeExporterURL, ip)
	if match == "" {
		return EmptyDeviceMetrics(panel, rangeKey, "no_exporter"), nil
	}

	dur, ok := MetricsRanges[rangeKey]
	if !ok {
		return DeviceMetricsResult{}, badParam("range must be one of 1h, 6h, 24h, 7d")
	}
	step := rangeStep(dur)
	expr, unit, err := panelQuery(panel, match, rateWindow(step))
	if err != nil {
		return DeviceMetricsResult{}, err
	}

	end := time.Now()
	start := end.Add(-dur)
	body, err := s.queryRange(ctx, ms, expr, start, end, step)
	if err != nil {
		return DeviceMetricsResult{}, err
	}

	series, perr := parsePromRange(body)
	if perr != nil {
		return DeviceMetricsResult{}, perr
	}
	return DeviceMetricsResult{
		Panel:  panel,
		Unit:   unit,
		Range:  rangeKey,
		Step:   int64(step.Seconds()),
		Status: "ok",
		Series: series,
	}, nil
}

// rateWindow scales the rate() lookback to ~2 steps so slow-sampling series
// still yield points (a 7d/1h range rates over 2h).
func rateWindow(step time.Duration) string {
	w := 2 * step
	if w < 2*time.Minute {
		w = 2 * time.Minute
	}
	return formatDuration(w)
}

// formatDuration renders a duration in PromQL syntax (90s, 30m, 2h, 1d).
func formatDuration(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0 && d >= 24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	case d%time.Hour == 0 && d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d%time.Minute == 0 && d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}

// instanceMatchExpr builds the PromQL instance matcher for a device: the
// exact exporter endpoint when known, else any-port-on-IP (vmagent/Prometheus
// render IPv6 instances bracketed).
//
// Regex-special LITERAL characters are mapped to character classes ([.] not
// \., [0-9] not \d) so the matcher contains NO backslashes at all: backtick
// raw strings are Prometheus-incompatible, and double-quoted backslash
// escapes break on VictoriaMetrics' WITH-expansion parse layer (observed on
// v1.153: both \. and \\. inside "..." 400 there). Anchors ^ and $ are kept
// verbatim — they are the matcher's semantics, never host-literal bytes.
func instanceMatchExpr(nodeExporterURL, ip string) string {
	if addr, _, _ := NormalizeExporterAddress(nodeExporterURL, ""); addr != "" {
		return "^" + regexSafeLiteral(addr) + "$"
	}
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return ""
	}
	host := trimmed
	// IPv6 carries ≥2 colons; a bare host:port has exactly one and must NOT
	// be bracketed (Prometheus renders v6 instances bracketed).
	if strings.Count(host, ":") > 1 && !strings.Contains(host, "[") {
		host = "[" + host + "]"
	}
	// Already host:port → exact; bare host/IP → allow any port (the scanner
	// may have found the exporter on a non-default port).
	if isHostPort(host) {
		return "^" + regexSafeLiteral(host) + "$"
	}
	return "^" + regexSafeLiteral(host) + "(:[0-9]+)?$"
}

// regexSafeLiteral maps regex metacharacters that can appear in a host:port
// literal to character-class equivalents (backslash-free). ^ and $ pass
// through: callers add them as anchors, and host literals never contain them.
func regexSafeLiteral(s string) string {
	r := strings.NewReplacer(
		`.`, `[.]`,
		`[`, `[[]`,
		`]`, `[]]`,
		`\`, `\\`,
		`*`, `[*]`,
		`+`, `[+]`,
		`?`, `[?]`,
		`(`, `[(]`,
		`)`, `[)]`,
		`|`, `[|]`,
		`{`, `[{]`,
		`}`, `[}]`,
	)
	return r.Replace(s)
}

// isHostPort reports whether s ends in a numeric :port segment.
func isHostPort(s string) bool {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return false
	}
	port := s[i+1:]
	if port == "" {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// promqlStringLiteral renders s as a PromQL/MetricsQL double-quoted string
// literal: backslashes and quotes escaped, so the engine's regexp receives
// the matcher verbatim. MetricsQL rejects raw \. / \d sequences inside string
// literals (only \\ and \" are legal escapes) — a QuoteMeta matcher MUST be
// re-escaped like this or the query 400s at the data source.
func promqlStringLiteral(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// panelQuery maps a panel id to its PromQL expression + display unit. The
// matcher goes through promqlStringLiteral: bare interpolation would emit
// invalid MetricsQL escapes.
func panelQuery(panel, match, window string) (expr, unit string, err error) {
	m := promqlStringLiteral(match)
	switch panel {
	case MetricsPanelCPU:
		return fmt.Sprintf(`100 * (1 - avg(rate(node_cpu_seconds_total{instance=~%s, mode="idle"}[%s])))`, m, window), "percent", nil
	case MetricsPanelMemory:
		return fmt.Sprintf(`100 * (1 - node_memory_MemAvailable_bytes{instance=~%s} / node_memory_MemTotal_bytes{instance=~%s})`, m, m), "percent", nil
	case MetricsPanelDisk:
		return fmt.Sprintf(`rate(node_disk_read_bytes_total{instance=~%s}[%s]) or rate(node_disk_written_bytes_total{instance=~%s}[%s])`, m, window, m, window), "bytes_per_second", nil
	case MetricsPanelNetwork:
		return fmt.Sprintf(`rate(node_network_receive_bytes_total{instance=~%s, device!="lo"}[%s]) or rate(node_network_transmit_bytes_total{instance=~%s, device!="lo"}[%s])`, m, window, m, window), "bytes_per_second", nil
	default:
		return "", "", badParam("panel must be one of cpu, memory, disk, network")
	}
}

// parsePromRange converts a Prometheus/VictoriaMetrics range-query response
// into normalized series. Series are named by __name__; when several
// instances match (any-port-on-IP fallback), the instance disambiguates.
func parsePromRange(body []byte) ([]MetricsSeries, error) {
	var resp struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Values [][]any           `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("metrics response parse: %w", err)
	}
	if resp.Status != "success" {
		return nil, fmt.Errorf("metrics query failed: %.200s", string(body))
	}

	// Disambiguate names only when more than one instance is in play.
	instances := map[string]bool{}
	for _, r := range resp.Data.Result {
		instances[r.Metric["instance"]] = true
	}
	multi := len(instances) > 1

	out := make([]MetricsSeries, 0, len(resp.Data.Result))
	for _, r := range resp.Data.Result {
		// Aggregations drop __name__ (avg → anonymous), and VictoriaMetrics'
		// `or` set-union strips it when the two sides differ — fall back to
		// the identifying label so disk/network legends stay readable.
		name := r.Metric["__name__"]
		if name == "" {
			if dev := r.Metric["device"]; dev != "" {
				name = dev
			} else if inst := r.Metric["instance"]; inst != "" {
				name = inst
			} else {
				name = "value"
			}
		}
		if multi && r.Metric["instance"] != "" {
			name = name + "{" + r.Metric["instance"] + "}"
		}
		pts := make([][2]float64, 0, len(r.Values))
		for _, v := range r.Values {
			if len(v) != 2 {
				continue
			}
			ts, _ := v[0].(float64)
			var val float64
			switch raw := v[1].(type) {
			case string:
				val, _ = strconv.ParseFloat(raw, 64)
			case float64:
				val = raw
			}
			pts = append(pts, [2]float64{ts, val})
		}
		out = append(out, MetricsSeries{Name: name, Points: pts})
	}
	return out, nil
}

// queryInstant performs an instant PromQL query against the data source.
func (s *MetricsSourceService) queryInstant(ctx context.Context, ms MetricsSourceSettings, expr string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/api/v1/query?query=%s", strings.TrimRight(ms.URL, "/"), url.QueryEscape(expr))
	return s.doRequest(ctx, ms, reqURL)
}

// queryRange performs a range PromQL query against the data source.
func (s *MetricsSourceService) queryRange(ctx context.Context, ms MetricsSourceSettings, expr string, start, end time.Time, step time.Duration) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/api/v1/query_range?query=%s&start=%d&end=%d&step=%d",
		strings.TrimRight(ms.URL, "/"), url.QueryEscape(expr), start.Unix(), end.Unix(), int64(step.Seconds()))
	return s.doRequest(ctx, ms, reqURL)
}

// doRequest executes the outbound query with the configured auth.
// maxMetricsResponseBytes bounds a TSDB response body so a misconfigured or
// hostile remote cannot exhaust center memory.
const maxMetricsResponseBytes = 8 << 20

// redactURLCredentials strips basic-auth userinfo embedded in any http(s) URL
// found in an error string before it is persisted or returned to a client.
func redactURLCredentials(s string) string {
	return urlUserInfoRe.ReplaceAllString(s, "$1")
}

func (s *MetricsSourceService) doRequest(ctx context.Context, ms MetricsSourceSettings, reqURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %s", redactURLCredentials(err.Error()))
	}
	switch ms.AuthType {
	case MetricsSourceAuthBasic:
		req.SetBasicAuth(ms.Username, ms.Secret)
	case MetricsSourceAuthBearer:
		req.Header.Set("Authorization", "Bearer "+ms.Secret)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("data source unreachable: %s", redactURLCredentials(err.Error()))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetricsResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(body) > maxMetricsResponseBytes {
		return nil, fmt.Errorf("data source response too large (limit %d bytes)", maxMetricsResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("data source returned %d: %.200s", resp.StatusCode, string(body))
	}
	return body, nil
}

// sealSecret stores a secret: AES-GCM sealed when a master key is configured,
// otherwise a plainly-marked literal (documented fallback).
func (s *MetricsSourceService) sealSecret(plain string) string {
	if plain == "" {
		return ""
	}
	if s.cipher != nil {
		if enc, err := s.cipher.Encrypt(plain); err == nil {
			return enc
		}
	}
	return plainSecretPrefix + plain
}

// unsealSecret reverses sealSecret; stored "" stays "".
func (s *MetricsSourceService) unsealSecret(stored string) string {
	if stored == "" {
		return ""
	}
	if strings.HasPrefix(stored, plainSecretPrefix) {
		return strings.TrimPrefix(stored, plainSecretPrefix)
	}
	if s.cipher != nil {
		if plain, err := s.cipher.Decrypt(stored); err == nil {
			return plain
		}
	}
	// Undecryptable (e.g. master key rotated): treat as unset rather than
	// sending garbage upstream.
	return ""
}
