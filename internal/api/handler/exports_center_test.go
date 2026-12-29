// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/testutil"

	_ "modernc.org/sqlite"
)

func setupExportCenterDB(t *testing.T) *sql.DB {
	t.Helper()
	d, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { d.Close() })
	return d
}

// closedDB is the dead-DB fixture (closed in-memory sqlite): every query
// errors, driving the 500 paths.
func closedDB(t *testing.T) *sql.DB {
	t.Helper()
	d, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	require.NoError(t, d.Close())
	return d
}

func seedExportDevice(t *testing.T, d *sql.DB, name, ip, status, detectedServices string, networkID any) int64 {
	t.Helper()
	_, err := d.Exec(
		`INSERT INTO devices (device_uuid, name, type, brand, ip_address, status, detected_services, network_id, node_exporter_url)
		VALUES (?, ?, 'server', 'TestBrand', ?, ?, ?, ?, '')`,
		"exp-"+ip, name, ip, status, detectedServices, networkID,
	)
	require.NoError(t, err)
	var id int64
	err = d.QueryRow("SELECT last_insert_rowid()").Scan(&id)
	require.NoError(t, err)
	return id
}

func seedExportScanResult(t *testing.T, d *sql.DB, ip string, nodeExporterDetected int64, nodeExporterURL string) {
	t.Helper()
	_, err := d.Exec(
		`INSERT INTO scan_results (task_id, ip, alive, node_exporter_detected, node_exporter_url)
		VALUES (1, ?, 1, ?, ?)`,
		ip, nodeExporterDetected, nodeExporterURL,
	)
	require.NoError(t, err)
}

// ---- SSH config ----

func TestSSHConfigExport_Basic(t *testing.T) {
	d := setupExportCenterDB(t)
	seedExportDevice(t, d, "NAS Box", "10.0.1.10", "online",
		`[{"port":2222,"name":"ssh","protocol":"tcp"}]`, nil)
	seedExportDevice(t, d, "", "10.0.1.11", "online", `[]`, nil)

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.ExportSSHConfig(w, httptest.NewRequest("GET", "/exports/ssh-config", nil))

	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Header().Get("Content-Type"), "text/plain")
	out := w.Body.String()
	require.Contains(t, out, "Host NAS-Box\n")
	require.Contains(t, out, "    HostName 10.0.1.10\n")
	require.Contains(t, out, "    Port 2222\n")
	require.Contains(t, out, "    HostName 10.0.1.11\n")
	require.NotContains(t, out, "    Port 22\n", "port 22 is the default, must be omitted")
	require.Contains(t, out, "# User lines come from linked SSH credentials")
}

func TestSSHConfigExport_SSHOnlyAndUser(t *testing.T) {
	d := setupExportCenterDB(t)
	seedExportDevice(t, d, "with-ssh", "10.0.2.10", "online",
		`[{"port":22,"name":"ssh","protocol":"tcp"}]`, nil)
	seedExportDevice(t, d, "no-ssh", "10.0.2.11", "online", `[]`, nil)

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.ExportSSHConfig(w, httptest.NewRequest("GET", "/exports/ssh-config?ssh_only=1&user=mickey", nil))

	out := w.Body.String()
	require.Contains(t, out, "HostName 10.0.2.10")
	require.Contains(t, out, "    User mickey\n")
	require.NotContains(t, out, "10.0.2.11", "ssh_only must exclude non-SSH devices")
}

// Linked SSH credential username wins over the ?user= fallback; disabled or
// username-less credentials contribute nothing.
func TestSSHConfigExport_CredentialUser(t *testing.T) {
	d := setupExportCenterDB(t)
	id1 := seedExportDevice(t, d, "cred-dev", "10.0.2.20", "online", `[]`, nil)
	seedExportDevice(t, d, "plain-dev", "10.0.2.21", "online", `[]`, nil)
	// One enabled credential with a username, bound to cred-dev; one disabled.
	_, err := d.Exec(
		`INSERT INTO ssh_credentials (name, auth_method, username, enabled)
		VALUES ('cred-a', 'password', 'admin', 1), ('cred-b', 'password', 'ghost', 0)`)
	require.NoError(t, err)
	_, err = d.Exec(`UPDATE devices SET ssh_credential_id = 1 WHERE id = ?`, id1)
	require.NoError(t, err)

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.ExportSSHConfig(w, httptest.NewRequest("GET", "/exports/ssh-config?user=fallback", nil))

	out := w.Body.String()
	require.Contains(t, out, "    User admin\n", "linked credential username must win")
	require.Contains(t, out, "    User fallback\n", "unlinked device falls back to ?user=")
	require.NotContains(t, out, "    User ghost\n", "disabled credentials contribute nothing")
}

// ---- Zabbix ----

func TestZabbixExport_Structure(t *testing.T) {
	d := setupExportCenterDB(t)
	seedExportDevice(t, d, "r1", "10.0.3.1", "online", "", nil)
	seedExportDevice(t, d, "r2", "10.0.3.2", "offline", "", nil)

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.ExportZabbix(w, httptest.NewRequest("GET", "/exports/zabbix", nil))

	require.Equal(t, http.StatusOK, w.Code)
	var payload struct {
		ZabbixExport struct {
			Version string `json:"version"`
			Groups  []struct {
				Name string `json:"name"`
			} `json:"groups"`
			Hosts []struct {
				Host   string `json:"host"`
				Name   string `json:"name"`
				Status string `json:"status"`
				Groups []struct {
					Name string `json:"name"`
				} `json:"groups"`
				Interfaces []map[string]any `json:"interfaces"`
				Tags       []struct {
					Tag   string `json:"tag"`
					Value string `json:"value"`
				} `json:"tags"`
			} `json:"hosts"`
		} `json:"zabbix_export"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &payload))
	zx := payload.ZabbixExport
	require.Equal(t, "6.0", zx.Version)
	require.Len(t, zx.Groups, 1, "unassigned devices collapse into one group")
	require.Equal(t, "Steward/unassigned", zx.Groups[0].Name)
	require.Len(t, zx.Hosts, 2)
	require.Equal(t, "1", zx.Hosts[0].Status, "6.0 export uses the numeric-string DISABLED enum")
	for _, host := range zx.Hosts {
		require.Equal(t, "1", host.Status, "default export must be DISABLED to avoid unavailable alerts")
		require.Len(t, host.Interfaces, 1)
		require.Equal(t, "10050", host.Interfaces[0]["port"])
	}
	require.Equal(t, "steward-10-0-3-1", zx.Hosts[0].Host)
	require.Equal(t, "r1", zx.Hosts[0].Name)
}

func TestZabbixExport_Monitored(t *testing.T) {
	d := setupExportCenterDB(t)
	seedExportDevice(t, d, "r1", "10.0.3.1", "online", "", nil)

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.ExportZabbix(w, httptest.NewRequest("GET", "/exports/zabbix?monitored=1", nil))

	var payload map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &payload))
	zx := payload["zabbix_export"].(map[string]any)
	hosts := zx["hosts"].([]any)
	require.Len(t, hosts, 1)
	require.Equal(t, "0", hosts[0].(map[string]any)["status"], "monitored=1 must flip to ENABLED (6.0 numeric string)")
}

// ---- NetBox ----

func TestNetBoxExport_CSV(t *testing.T) {
	d := setupExportCenterDB(t)
	seedExportDevice(t, d, "host-a", "10.0.4.10", "online", "", nil)

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.ExportNetBox(w, httptest.NewRequest("GET", "/exports/netbox?format=csv", nil))

	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Header().Get("Content-Type"), "text/csv")
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	require.Contains(t, lines[0], "address,dns_name,status,description,tags")
	require.Contains(t, w.Body.String(), "10.0.4.10/32", "no network cidr → /32")
	require.Contains(t, w.Body.String(), "host-a")
}

func TestNetBoxExport_JSON(t *testing.T) {
	d := setupExportCenterDB(t)
	seedExportDevice(t, d, "host-b", "10.0.4.20", "online", "", nil)

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.ExportNetBox(w, httptest.NewRequest("GET", "/exports/netbox?format=json", nil))

	var rows []map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rows))
	require.Len(t, rows, 1)
	require.Equal(t, "10.0.4.20/32", rows[0]["address"])
	require.Equal(t, "active", rows[0]["status"])
}

// ---- overview + candidates + confirm ----

func TestExportCenterOverview(t *testing.T) {
	d := setupExportCenterDB(t)
	seedExportDevice(t, d, "a", "10.0.5.10", "online", "", nil)
	seedExportDevice(t, d, "b", "10.0.5.11", "offline", "", nil)
	// b already has a confirmed exporter.
	_, err := d.Exec(`UPDATE devices SET node_exporter_url = 'http://10.0.5.11:9100' WHERE ip_address = '10.0.5.11'`)
	require.NoError(t, err)
	seedExportScanResult(t, d, "10.0.5.10", 1, "")
	seedExportScanResult(t, d, "10.0.5.12", 1, "") // unregistered IP → candidate

	h := handler.NewExportCenterHandler(d, d)
	w := httptest.NewRecorder()
	h.GetOverview(w, httptest.NewRequest("GET", "/exports/overview", nil))

	require.Equal(t, http.StatusOK, w.Code)
	var ov struct {
		SD struct {
			Endpoint           string `json:"endpoint"`
			ConfirmedExporters int64  `json:"confirmed_exporters"`
			DetectedCandidates int64  `json:"detected_candidates"`
		} `json:"sd"`
		Devices struct {
			Total  int64 `json:"total"`
			Online int64 `json:"online"`
		} `json:"devices"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ov))
	require.Equal(t, "/sd?kind=node_exporter", ov.SD.Endpoint)
	require.EqualValues(t, 1, ov.SD.ConfirmedExporters)
	require.EqualValues(t, 2, ov.SD.DetectedCandidates)
	require.EqualValues(t, 2, ov.Devices.Total)
	require.EqualValues(t, 1, ov.Devices.Online)
}

func TestExportCenterCandidatesAndConfirm(t *testing.T) {
	d := setupExportCenterDB(t)
	deviceID := seedExportDevice(t, d, "c1", "10.0.6.10", "online", "", nil)
	seedExportScanResult(t, d, "10.0.6.10", 1, "")
	seedExportScanResult(t, d, "10.0.6.99", 1, "")

	h := handler.NewExportCenterHandler(d, d)

	// Candidates: registered-unconfirmed + unregistered.
	w := httptest.NewRecorder()
	h.ListCandidates(w, httptest.NewRequest("GET", "/exports/candidates", nil))
	require.Equal(t, http.StatusOK, w.Code)
	var res struct {
		Candidates []struct {
			IP       string `json:"ip"`
			URL      string `json:"url"`
			DeviceID *int64 `json:"device_id"`
		} `json:"candidates"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
	require.Len(t, res.Candidates, 2)
	byIP := map[string]int{}
	for i, c := range res.Candidates {
		byIP[c.IP] = i
	}
	require.EqualValues(t, *res.Candidates[byIP["10.0.6.10"]].DeviceID, deviceID)
	require.Equal(t, "http://10.0.6.10:9100", res.Candidates[byIP["10.0.6.10"]].URL, "empty scan URL falls back to default port")

	// Confirm writes the URL.
	body := `{"ip": "10.0.6.10"}`
	w = httptest.NewRecorder()
	h.ConfirmExporter(w, httptest.NewRequest("POST", "/exports/exporters/confirm", strings.NewReader(body)))
	require.Equal(t, http.StatusOK, w.Code)
	var got struct {
		Device struct {
			NodeExporterURL string `json:"node_exporter_url"`
		} `json:"device"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	require.Equal(t, "http://10.0.6.10:9100/metrics", got.Device.NodeExporterURL, "the confirmed URL is persisted normalized")

	var stored string
	require.NoError(t, d.QueryRow(`SELECT node_exporter_url FROM devices WHERE id = ?`, deviceID).Scan(&stored))
	require.Equal(t, "http://10.0.6.10:9100/metrics", stored, "raw client strings never reach the scrape column")

	// After confirmation the candidate list drops the confirmed row.
	w = httptest.NewRecorder()
	h.ListCandidates(w, httptest.NewRequest("GET", "/exports/candidates", nil))
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
	require.Len(t, res.Candidates, 1)
	require.Equal(t, "10.0.6.99", res.Candidates[0].IP)

	// Unregistered IP → 404 with hint.
	w = httptest.NewRecorder()
	h.ConfirmExporter(w, httptest.NewRequest("POST", "/exports/exporters/confirm", strings.NewReader(`{"ip": "10.0.6.99"}`)))
	require.Equal(t, http.StatusNotFound, w.Code)

	// Missing ip → 400.
	w = httptest.NewRecorder()
	h.ConfirmExporter(w, httptest.NewRequest("POST", "/exports/exporters/confirm", strings.NewReader(`{}`)))
	require.Equal(t, http.StatusBadRequest, w.Code)
}

// ---- pure helpers ----
// (unit-tested in exports_center_helpers_test.go, package handler)

// Filters, network grouping, error paths and tiny helpers — the branches the
// happy-path tests above don't reach.
func TestExportCenterFiltersNetworksAndErrors(t *testing.T) {
	d := setupExportCenterDB(t)
	_, err := d.Exec(`INSERT INTO networks (name, cidr, site) VALUES ('lan-a', '10.0.9.0/24', 'site-a'), ('lan-b', NULL, NULL)`)
	require.NoError(t, err)
	inNet := seedExportDevice(t, d, "in-net", "10.0.9.10", "online", "", int64(1))
	seedExportDevice(t, d, "other-net", "10.0.9.20", "online", "", int64(2))
	seedExportDevice(t, d, "offline-dev", "10.0.9.30", "offline", "", nil)

	h := handler.NewExportCenterHandler(d, d)

	// Overview counts per network and carries cidr/site through.
	w := httptest.NewRecorder()
	h.GetOverview(w, httptest.NewRequest("GET", "/exports/overview", nil))
	var ov struct {
		Networks []struct {
			Name        string `json:"name"`
			CIDR        string `json:"cidr"`
			Site        string `json:"site"`
			DeviceCount int64  `json:"device_count"`
		} `json:"networks"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &ov))
	require.Len(t, ov.Networks, 2)
	byName := map[string]int{}
	for i, n := range ov.Networks {
		byName[n.Name] = i
	}
	require.Equal(t, "10.0.9.0/24", ov.Networks[byName["lan-a"]].CIDR)
	require.Equal(t, "site-a", ov.Networks[byName["lan-a"]].Site)
	require.EqualValues(t, 1, ov.Networks[byName["lan-a"]].DeviceCount)
	require.EqualValues(t, 1, ov.Networks[byName["lan-b"]].DeviceCount)

	// network_id + status filters narrow the export.
	w = httptest.NewRecorder()
	h.ExportSSHConfig(w, httptest.NewRequest("GET", fmt.Sprintf("/exports/ssh-config?network_id=%d&status=online", 1), nil))
	out := w.Body.String()
	require.Contains(t, out, "HostName 10.0.9.10")
	require.NotContains(t, out, "10.0.9.20")
	require.NotContains(t, out, "10.0.9.30")

	// Confirm with an unusable URL → 400.
	w = httptest.NewRecorder()
	h.ConfirmExporter(w, httptest.NewRequest("POST", "/exports/exporters/confirm",
		strings.NewReader(fmt.Sprintf(`{"ip": "10.0.9.10", "url": %s}`, "\"ht tp://bad\""))))
	require.Equal(t, http.StatusBadRequest, w.Code)

	// The confirmed device id from seeding is untouched by the failed confirm.
	var url string
	require.NoError(t, d.QueryRow(`SELECT node_exporter_url FROM devices WHERE id = ?`, inNet).Scan(&url))
	require.Empty(t, url)
}

func TestExportCenter_DeadDB(t *testing.T) {
	h := handler.NewExportCenterHandler(closedDB(t), closedDB(t))
	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
		call   func(w http.ResponseWriter, r *http.Request)
	}{
		{"overview", "GET", "/exports/overview", "", h.GetOverview},
		{"candidates", "GET", "/exports/candidates", "", h.ListCandidates},
		{"ssh", "GET", "/exports/ssh-config", "", h.ExportSSHConfig},
		{"zabbix", "GET", "/exports/zabbix", "", h.ExportZabbix},
		{"netbox", "GET", "/exports/netbox", "", h.ExportNetBox},
		{"confirm", "POST", "/exports/exporters/confirm", `{"ip": "10.0.0.1"}`, h.ConfirmExporter},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			var r *http.Request
			if tc.body != "" {
				r = httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			} else {
				r = httptest.NewRequest(tc.method, tc.path, nil)
			}
			tc.call(w, r)
			require.Equal(t, http.StatusInternalServerError, w.Code, tc.name)
		})
	}
	// Nil dbConn (tests) skips credential enrichment without panicking.
	hNil := handler.NewExportCenterHandler(closedDB(t), nil)
	w := httptest.NewRecorder()
	hNil.ExportSSHConfig(w, httptest.NewRequest("GET", "/exports/ssh-config", nil))
	require.Equal(t, http.StatusInternalServerError, w.Code)
}

// TestExportArtifact_DeadDBAndUnknownID: the registry route 404s unknown ids
// before touching the DB, and a dead DB surfaces as 500 for a known id.
func TestExportArtifact_DeadDBAndUnknownID(t *testing.T) {
	dead := handler.NewExportCenterHandler(closedDB(t), closedDB(t))

	req := httptest.NewRequest("GET", "/exports/artifacts/zabbix", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "zabbix")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	dead.ExportArtifact(w, req)
	require.Equal(t, http.StatusInternalServerError, w.Code)

	// Unknown id → 404 without a DB round-trip.
	req2 := httptest.NewRequest("GET", "/exports/artifacts/nope", nil)
	rctx2 := chi.NewRouteContext()
	rctx2.URLParams.Add("id", "nope")
	req2 = req2.WithContext(context.WithValue(req2.Context(), chi.RouteCtxKey, rctx2))
	w2 := httptest.NewRecorder()
	dead.ExportArtifact(w2, req2)
	require.Equal(t, http.StatusNotFound, w2.Code)
}
