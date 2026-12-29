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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"mibee-steward/internal/api/handler"
)

// seedArtifactWorld builds a small inventory: two networks, three devices
// (one IPv6, one with a confirmed exporter, one unnamed), plus a scan-detected
// exporter on an unregistered IP and one topology edge.
func seedArtifactWorld(t *testing.T) *handler.ExportCenterHandler {
	t.Helper()
	d := setupExportCenterDB(t)
	_, err := d.Exec(`INSERT INTO networks (id, name, cidr, site) VALUES
		(1, 'lan-1', '10.9.0.0/24', 'hq'), (2, 'lan-6', NULL, NULL)`)
	require.NoError(t, err)
	id1 := seedExportDevice(t, d, "NAS", "10.9.0.10", "online", `[{"port":2222,"name":"ssh","protocol":"TCP"}]`, int64(1))
	id2 := seedExportDevice(t, d, "边缘路由", "2001:db8::1", "offline", "", int64(2))
	seedExportDevice(t, d, "", "10.9.0.30", "online", "", nil)
	_, err = d.Exec(`UPDATE devices SET node_exporter_url = 'http://10.9.0.10:9100', brand='Q', model='NAS-1', serial_number='SN-1', owner='ops' WHERE id = ?`, id1)
	require.NoError(t, err)
	_, err = d.Exec(`UPDATE devices SET node_exporter_url = 'http://[2001:db8::1]:9100' WHERE id = ?`, id2)
	require.NoError(t, err)
	_, err = d.Exec(`INSERT INTO scan_results (task_id, ip, alive, node_exporter_detected, node_exporter_url) VALUES (1, '10.9.0.99', 1, 1, '')`)
	require.NoError(t, err)
	_, err = d.Exec(`INSERT INTO topology_edges (from_device_id, to_device_id, edge_type) VALUES (?, ?, 'l2')`, id1, id2)
	require.NoError(t, err)
	return handler.NewExportCenterHandler(d, d)
}

// artifactGet renders one artifact through the registry route (chi route
// context injects the {id} param, mirroring the real router).
func artifactGet(t *testing.T, h *handler.ExportCenterHandler, id, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "/exports/artifacts/"+id, nil)
	if query != "" {
		req.URL.RawQuery = query
	}
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	h.ExportArtifact(w, req)
	return w
}

// TestListFormats pins the catalog: every ecosystem from the integration
// review is registered, each entry carries metadata + at least one format,
// and no generator internals leak into the JSON.
func TestListFormats(t *testing.T) {
	h := seedArtifactWorld(t)
	w := httptest.NewRecorder()
	h.ListFormats(w, httptest.NewRequest("GET", "/exports/formats", nil))
	require.Equal(t, http.StatusOK, w.Code)

	var res struct {
		Artifacts []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Category    string `json:"category"`
			Description string `json:"description"`
			Formats     []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"formats"`
		} `json:"artifacts"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
	require.GreaterOrEqual(t, len(res.Artifacts), 20)

	ids := map[string]bool{}
	for _, a := range res.Artifacts {
		ids[a.ID] = true
		require.NotEmpty(t, a.Name, a.ID)
		require.NotEmpty(t, a.Category, a.ID)
		require.NotEmpty(t, a.Description, a.ID)
		require.NotEmpty(t, a.Formats, a.ID)
		for _, f := range a.Formats {
			require.NotEmpty(t, f.ID, a.ID)
		}
	}
	for _, want := range []string{
		"prometheus-http-sd", "prometheus-file-sd", "netdata-targets", "alerting-rules",
		"zabbix", "librenms", "checkmk", "uptime-kuma",
		"netbox", "nautobot", "phpipam", "teemip",
		"snipe-it", "glpi", "inventory",
		"ansible-inventory", "ssh-config", "oxidized", "rancid",
		"mermaid-topology", "drawio-topology",
		"generic-json", "consul", "eureka",
	} {
		require.Truef(t, ids[want], "artifact %q missing from the registry", want)
	}
}

// TestArtifacts_AllRender: every artifact renders with its default format and
// every declared extra format — no generator panics or 500s on a normal world.
func TestArtifacts_AllRender(t *testing.T) {
	h := seedArtifactWorld(t)
	w := httptest.NewRecorder()
	h.ListFormats(w, httptest.NewRequest("GET", "/exports/formats", nil))
	var res struct {
		Artifacts []struct {
			ID      string `json:"id"`
			Formats []struct {
				ID string `json:"id"`
			} `json:"formats"`
		} `json:"artifacts"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))

	checked := 0
	for _, a := range res.Artifacts {
		for _, f := range a.Formats {
			rw := artifactGet(t, h, a.ID, "format="+f.ID)
			require.Equalf(t, http.StatusOK, rw.Code, "%s/%s: %s", a.ID, f.ID, rw.Body.String())
			require.NotEmptyf(t, rw.Body.String(), "%s/%s rendered empty", a.ID, f.ID)
			checked++
		}
	}
	require.Greater(t, checked, 25)
}

func TestArtifacts_PrometheusSD(t *testing.T) {
	h := seedArtifactWorld(t)

	// http_sd JSON: confirmed device targets carry scrape hints; scanner rows too.
	w := artifactGet(t, h, "prometheus-http-sd", "")
	require.Equal(t, http.StatusOK, w.Code)
	var targets []struct {
		Targets []string          `json:"targets"`
		Labels  map[string]string `json:"labels"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &targets))
	byAddr := map[string]map[string]string{}
	for _, tg := range targets {
		require.Len(t, tg.Targets, 1)
		byAddr[tg.Targets[0]] = tg.Labels
	}
	require.Contains(t, byAddr, "10.9.0.10:9100")
	require.Equal(t, "/metrics", byAddr["10.9.0.10:9100"]["__metrics_path__"])
	require.Equal(t, "NAS", byAddr["10.9.0.10:9100"]["device_name"])
	require.Contains(t, byAddr, "10.9.0.99:9100", "scan-detected exporter joins the SD list")
	require.Contains(t, byAddr, "[2001:db8::1]:9100", "IPv6 exporter stays bracketed")

	// file_sd YAML parses into the same shape.
	w = artifactGet(t, h, "prometheus-file-sd", "")
	var fileSD []struct {
		Targets []string          `yaml:"targets"`
		Labels  map[string]string `yaml:"labels"`
	}
	require.NoError(t, yaml.Unmarshal(w.Body.Bytes(), &fileSD))
	addrs := map[string]bool{}
	for _, tg := range fileSD {
		for _, a := range tg.Targets {
			addrs[a] = true
		}
	}
	require.True(t, addrs["10.9.0.10:9100"])
	require.True(t, addrs["10.9.0.99:9100"])
}

func TestArtifacts_AnsibleInventory(t *testing.T) {
	h := seedArtifactWorld(t)

	w := artifactGet(t, h, "ansible-inventory", "")
	var inv struct {
		All struct {
			Children map[string]struct {
				Hosts map[string]struct {
					AnsibleHost string `yaml:"ansible_host"`
				} `yaml:"hosts"`
			} `yaml:"children"`
		} `yaml:"all"`
	}
	require.NoError(t, yaml.Unmarshal(w.Body.Bytes(), &inv))
	require.Contains(t, inv.All.Children, "lan-1")
	require.Contains(t, inv.All.Children, "lan-6")
	require.Contains(t, inv.All.Children["lan-1"].Hosts, "NAS")
	require.Equal(t, "10.9.0.10", inv.All.Children["lan-1"].Hosts["NAS"].AnsibleHost)

	// A CJK display name sanitizes to empty → the IP slug becomes the alias.
	w = artifactGet(t, h, "ansible-inventory", "format=ini")
	ini := w.Body.String()
	require.Contains(t, ini, "[lan-1]")
	require.Contains(t, ini, "NAS ansible_host=10.9.0.10")
	require.Contains(t, ini, "[lan-6]")
	require.Contains(t, ini, "2001-db8--1 ansible_host=2001:db8::1")
}

func TestArtifacts_ZabbixVersions(t *testing.T) {
	h := seedArtifactWorld(t)

	// 6.0 (default): root `groups`, numeric-string enums.
	w := artifactGet(t, h, "zabbix", "")
	var v6 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &v6))
	zx6 := v6["zabbix_export"].(map[string]any)
	require.Equal(t, "6.0", zx6["version"])
	require.Contains(t, zx6, "groups")
	require.NotContains(t, zx6, "host_groups")
	host6 := zx6["hosts"].([]any)[0].(map[string]any)
	require.Equal(t, "1", host6["status"], "6.0 DISABLED is the numeric string")

	// 7.0: root `host_groups`, named enums, monitored_by.
	w = artifactGet(t, h, "zabbix", "version=7.0")
	var v7 map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &v7))
	zx7 := v7["zabbix_export"].(map[string]any)
	require.Equal(t, "7.0", zx7["version"])
	require.Contains(t, zx7, "host_groups")
	host7 := zx7["hosts"].([]any)[0].(map[string]any)
	require.Equal(t, "DISABLED", host7["status"])
	require.Equal(t, "MANUAL", host7["inventory_mode"])
	require.Equal(t, "SERVER", host7["monitored_by"])
	iface7 := host7["interfaces"].([]any)[0].(map[string]any)
	require.Equal(t, "AGENT", iface7["type"])

	// Unknown versions are a 400, never a silently wrong schema.
	require.Equal(t, http.StatusBadRequest, artifactGet(t, h, "zabbix", "version=5.5").Code)
}

func TestArtifacts_IPAM(t *testing.T) {
	h := seedArtifactWorld(t)

	// NetBox CSV: /32 fallback for unassigned IPv4, /128 for IPv6.
	w := artifactGet(t, h, "netbox", "")
	require.Contains(t, w.Body.String(), "address,dns_name,status,description,tags")
	require.Contains(t, w.Body.String(), "10.9.0.30/32")
	require.Contains(t, w.Body.String(), "2001:db8::1/128", "IPv6 must not inherit an IPv4 mask")

	// The owning network's CIDR wins when present.
	w = artifactGet(t, h, "netbox", "network_id=1")
	require.Contains(t, w.Body.String(), "10.9.0.10/24")

	w = artifactGet(t, h, "netbox", "format=json")
	var nb []map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &nb))
	require.NotEmpty(t, nb)
	require.Equal(t, "10.9.0.10/24", nb[0]["address"])

	// Nautobot / phpIPAM / TeemIP headers.
	require.Contains(t, artifactGet(t, h, "nautobot", "").Body.String(), "address,status,dns_name,description,tags")
	require.Contains(t, artifactGet(t, h, "nautobot", "").Body.String(), "2001:db8::1/128")
	require.Contains(t, artifactGet(t, h, "phpipam", "").Body.String(), "section,ip_addr,hostname")
	require.Contains(t, artifactGet(t, h, "phpipam", "").Body.String(), "lan-1")
	require.Contains(t, artifactGet(t, h, "teemip", "").Body.String(), "ip_address,hostname,status")
}

func TestArtifacts_ITAM(t *testing.T) {
	h := seedArtifactWorld(t)

	w := artifactGet(t, h, "snipe-it", "")
	require.Contains(t, w.Body.String(), "item_name,company,category,model_no,serial,status,asset_tag")
	require.Contains(t, w.Body.String(), "STEW-", "asset_tag falls back to a steward id")

	require.Contains(t, artifactGet(t, h, "glpi", "").Body.String(), "name,serial,manufacturer,model")
	w = artifactGet(t, h, "glpi", "format=json")
	var glpi []map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &glpi))
	require.NotEmpty(t, glpi)

	w = artifactGet(t, h, "inventory", "")
	require.Contains(t, w.Body.String(), "network_name,network_cidr,site")
	require.Contains(t, w.Body.String(), "lan-1")
	require.Contains(t, w.Body.String(), "hq")
	w = artifactGet(t, h, "inventory", "format=json")
	var inv []map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &inv))
	require.Len(t, inv, 3)
}

func TestArtifacts_Monitoring(t *testing.T) {
	h := seedArtifactWorld(t)

	// Checkmk hosts CSV.
	w := artifactGet(t, h, "checkmk", "")
	require.Contains(t, w.Body.String(), "hostname,ipaddress,alias,folder")
	require.Contains(t, w.Body.String(), "10-9-0-10,10.9.0.10,NAS,lan-1")

	// LibreNMS add_device JSON + CSV.
	w = artifactGet(t, h, "librenms", "format=json")
	require.Contains(t, w.Body.String(), `"hostname": "10.9.0.10"`)
	require.Contains(t, artifactGet(t, h, "librenms", "").Body.String(), "hostname,display,status,location,notes")

	// Uptime Kuma: one ping monitor per device + one http monitor per confirmed exporter.
	w = artifactGet(t, h, "uptime-kuma", "")
	var kuma struct {
		Version     string `json:"version"`
		MonitorList []struct {
			Name     string `json:"name"`
			Type     string `json:"type"`
			Hostname string `json:"hostname"`
			URL      string `json:"url"`
		} `json:"monitorList"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &kuma))
	require.Equal(t, "1", kuma.Version)
	var sawPing, sawHTTP bool
	for _, mon := range kuma.MonitorList {
		if mon.Type == "ping" && mon.Hostname == "10.9.0.10" {
			sawPing = true
		}
		if mon.Type == "http" && mon.URL == "http://10.9.0.10:9100/metrics" {
			sawHTTP = true
		}
	}
	require.True(t, sawPing)
	require.True(t, sawHTTP, "confirmed exporter becomes an http monitor")
}

func TestArtifacts_ConfigBackup(t *testing.T) {
	h := seedArtifactWorld(t)

	// Oxidized router.db (colon-separated) — no secrets ever exported.
	w := artifactGet(t, h, "oxidized", "")
	require.Contains(t, w.Body.String(), "10-9-0-10:10.9.0.10:")
	require.Contains(t, w.Body.String(), "lan-1")
	require.NotContains(t, w.Body.String(), "password=", "router.db carries empty credential columns")

	// RANCID router.db (semicolon-separated).
	w = artifactGet(t, h, "rancid", "")
	require.Contains(t, w.Body.String(), "10.9.0.10;q;up;")

	// SSH config through the registry honors the ssh-only + user params.
	w = artifactGet(t, h, "ssh-config", "ssh_only=1&user=ops")
	require.Contains(t, w.Body.String(), "Host NAS")
	require.Contains(t, w.Body.String(), "Port 2222")
	require.NotContains(t, w.Body.String(), "10.9.0.30", "ssh_only excludes non-SSH devices")
}

func TestArtifacts_Topology(t *testing.T) {
	h := seedArtifactWorld(t)

	w := artifactGet(t, h, "mermaid-topology", "")
	mmd := w.Body.String()
	require.Contains(t, mmd, "graph LR")
	require.Contains(t, mmd, "subgraph ")
	require.Contains(t, mmd, "10.9.0.10")
	require.Contains(t, mmd, "---|l2|", "discovered edges render as Mermaid links")

	w = artifactGet(t, h, "drawio-topology", "")
	dx := w.Body.String()
	require.Contains(t, dx, "<mxfile")
	require.Contains(t, dx, "mxGraphModel")
	require.Contains(t, dx, `edge="1"`, "topology edges render as draw.io edges")
}

func TestArtifacts_Automation(t *testing.T) {
	h := seedArtifactWorld(t)

	// Generic JSON / NDJSON.
	w := artifactGet(t, h, "generic-json", "")
	var rows []map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rows))
	require.Len(t, rows, 3)
	require.Equal(t, "lan-1", rows[0]["network"])
	w = artifactGet(t, h, "generic-json", "format=ndjson")
	lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
	require.Len(t, lines, 3)
	var one map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &one))

	// Consul service definitions.
	w = artifactGet(t, h, "consul", "")
	var defs []struct {
		Service struct {
			Name    string   `json:"name"`
			Address string   `json:"address"`
			Port    int      `json:"port"`
			Tags    []string `json:"tags"`
		} `json:"service"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &defs))
	require.NotEmpty(t, defs)
	require.Equal(t, "steward-10-9-0-10", defs[0].Service.Name)
	require.Equal(t, "10.9.0.10", defs[0].Service.Address)
	require.Equal(t, 9100, defs[0].Service.Port)
	require.Contains(t, defs[0].Service.Tags, "lan-1")

	// Eureka instance register bodies (NDJSON).
	w = artifactGet(t, h, "eureka", "")
	require.Contains(t, w.Body.String(), `"STEWARD"`)
	var inst struct {
		Instance struct {
			IPAddr string `json:"ipAddr"`
			Status string `json:"status"`
		} `json:"instance"`
	}
	require.NoError(t, json.Unmarshal([]byte(strings.Split(strings.TrimSpace(w.Body.String()), "\n")[0]), &inst))
	require.Equal(t, "10.9.0.10", inst.Instance.IPAddr)
	require.Equal(t, "ONLINE", inst.Instance.Status)

	// Alerting rules parse as a Prometheus rule group.
	w = artifactGet(t, h, "alerting-rules", "")
	var rules struct {
		Groups []struct {
			Name  string `yaml:"name"`
			Rules []struct {
				Alert string `yaml:"alert"`
				Expr  string `yaml:"expr"`
			} `yaml:"rules"`
		} `yaml:"groups"`
	}
	require.NoError(t, yaml.Unmarshal(w.Body.Bytes(), &rules))
	require.NotEmpty(t, rules.Groups)
	require.Equal(t, "StewardTargetDown", rules.Groups[0].Rules[0].Alert)
	require.Contains(t, rules.Groups[0].Rules[0].Expr, `up{job="steward"}`)
}

func TestArtifacts_Netdata(t *testing.T) {
	h := seedArtifactWorld(t)
	w := artifactGet(t, h, "netdata-targets", "")
	require.Contains(t, w.Body.String(), "19999")
	w = artifactGet(t, h, "netdata-targets", "format=txt")
	require.Contains(t, w.Body.String(), "[2001:db8::1]:19999")
}

func TestArtifacts_BadRequests(t *testing.T) {
	h := seedArtifactWorld(t)
	require.Equal(t, http.StatusBadRequest, artifactGet(t, h, "netbox", "format=xml").Code,
		"unknown format for a known artifact is a 400")
}
