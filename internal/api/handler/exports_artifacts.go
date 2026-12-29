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
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"gopkg.in/yaml.v3"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
)

// This file implements the export artifact registry: one inventory snapshot
// (scoped + filtered) rendered into every third-party format named in the
// integration review — Prometheus/vmagent SD, Ansible, NetBox, Snipe-IT,
// Zabbix, LibreNMS, GLPI, Checkmk, Nautobot, n8n/webhook JSON, Mermaid/draw.io
// topology, phpIPAM, TeemIP, Oxidized/RANCID, alerting rules, Uptime Kuma,
// Netdata and Consul/Eureka service registries.
//
// Product boundary: these are EXPORTS (import files / API payloads), never
// built-in integrations — Steward doesn't poll NetBox or run alerting. Every
// generator is a pure function of the snapshot, which keeps them unit-testable
// and lets the same snapshot serve many formats per request.

// exportSnapshot is the per-request inventory snapshot: one scoped query set,
// many artifact renderings. Devices carry the full row; networks resolve the
// human names/CIDRs; edges back the topology exports.
type exportSnapshot struct {
	Devices     []db.Device
	ScanResults []db.ScanResult
	NetName     map[int64]string
	NetCidr     map[int64]string
	NetSite     map[int64]string
	Edges       []exportEdge
	CredUsers   map[int64]string
	Now         time.Time
}

// exportEdge is one topology_edges row (both endpoints are expected to be in
// the snapshot's device set — buildSnapshot filters).
type exportEdge struct {
	From int64
	To   int64
	Type string
}

// buildSnapshot loads the snapshot for the given scope + filter. Errors come
// only from the DB (network names degrade to empty maps).
func (h *ExportCenterHandler) buildSnapshot(ctx context.Context, scope domain.Scope, f exportFilter) (*exportSnapshot, error) {
	devices, err := h.listDevices(ctx, scope, f)
	if err != nil {
		return nil, err
	}
	results, err := h.listScanResults(ctx, scope)
	if err != nil {
		return nil, err
	}
	snap := &exportSnapshot{
		Devices:     devices,
		ScanResults: results,
		NetName:     map[int64]string{},
		NetCidr:     map[int64]string{},
		NetSite:     map[int64]string{},
		CredUsers:   h.sshCredentialUsernames(ctx),
		Now:         time.Now().UTC(),
	}
	if nets, err := h.listNetworks(ctx, scope); err == nil {
		for _, n := range nets {
			snap.NetName[n.ID] = n.Name
			if n.Cidr != nil {
				snap.NetCidr[n.ID] = *n.Cidr
			}
			if n.Site != nil {
				snap.NetSite[n.ID] = *n.Site
			}
		}
	}
	snap.Edges = h.topologyEdges(ctx, snap.deviceIDs())
	return snap, nil
}

func (s *exportSnapshot) deviceIDs() map[int64]bool {
	ids := make(map[int64]bool, len(s.Devices))
	for _, d := range s.Devices {
		ids[d.ID] = true
	}
	return ids
}

// withIP returns the IP-bearing devices (the IP-centric exports skip manual
// IP-less assets rather than emitting empty address rows).
func (s *exportSnapshot) withIP() []db.Device {
	out := make([]db.Device, 0, len(s.Devices))
	for _, d := range s.Devices {
		if d.IpAddress != "" {
			out = append(out, d)
		}
	}
	return out
}

// topologyEdges loads the L2/L3 edges and keeps only those with BOTH endpoints
// in the snapshot's device set (topology_edges has no network column; the
// device-set intersection is the scope boundary).
func (h *ExportCenterHandler) topologyEdges(ctx context.Context, deviceIDs map[int64]bool) []exportEdge {
	if h.dbConn == nil {
		return nil
	}
	rows, err := h.dbConn.QueryContext(ctx, `SELECT from_device_id, to_device_id, edge_type FROM topology_edges`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	edges := []exportEdge{}
	for rows.Next() {
		var e exportEdge
		if err := rows.Scan(&e.From, &e.To, &e.Type); err != nil {
			continue
		}
		if deviceIDs[e.From] && deviceIDs[e.To] {
			edges = append(edges, e)
		}
	}
	return edges
}

// ---- shared renderers (used by the legacy routes AND the registry) ----

// sshConfigContent renders the ssh_config body for the snapshot. Kept as a
// pure function so the artifact registry and the legacy route share one text.
func sshConfigContent(snap *exportSnapshot, sshOnly bool, defaultUser string) string {
	var body strings.Builder
	used := map[string]bool{}
	count := 0
	for _, d := range snap.withIP() {
		sshPort := sshPortOf(d.DetectedServices)
		if sshOnly && sshPort == 0 {
			continue
		}
		alias := sshAlias(displayName(d), d.IpAddress, used)
		body.WriteString("Host " + alias + "\n")
		body.WriteString("    HostName " + d.IpAddress + "\n")
		if sshPort != 0 && sshPort != 22 {
			body.WriteString("    Port " + strconv.Itoa(sshPort) + "\n")
		}
		if user := sshUserFor(d, snap.CredUsers, defaultUser); user != "" {
			body.WriteString("    User " + user + "\n")
		}
		body.WriteString("    # " + describeDevice(d, snap.NetName) + "\n")
		body.WriteString("\n")
		count++
	}

	var b strings.Builder
	b.WriteString("# Generated by MiBee Steward export center — " + snap.Now.Format(time.RFC3339) + "\n")
	b.WriteString("# Hosts: " + strconv.Itoa(count) + " devices\n")
	b.WriteString("# User lines come from linked SSH credentials (username only); secrets never leave Steward.\n\n")
	if count == 0 {
		b.WriteString("# (no devices matched the current filters)\n")
	}
	b.WriteString(body.String())
	return b.String()
}

// netboxIPRow is one row of the NetBox/Nautobot IP-address import.
type netboxIPRow struct {
	Address     string   `json:"address"`
	DNSName     string   `json:"dns_name,omitempty"`
	Status      string   `json:"status"`
	Description string   `json:"description"`
	Tags        []string `json:"tags,omitempty"`
}

// netboxIPRows renders the IP-address import rows (address gets the owning
// network's prefix length; description capped at NetBox's 200-char limit).
func netboxIPRows(snap *exportSnapshot) []netboxIPRow {
	rows := make([]netboxIPRow, 0, len(snap.Devices))
	for _, d := range snap.withIP() {
		rows = append(rows, netboxIPRow{
			Address:     netboxAddress(d.IpAddress, netCidrFor(d.NetworkID, snap.NetCidr)),
			DNSName:     netboxDNSName(displayName(d)),
			Status:      "active",
			Description: truncate(netboxDescribe(d, snap.NetName), 200),
			Tags:        []string{"steward"},
		})
	}
	return rows
}

// zabbixHost is one host inside zabbix_export. Fields vary per Zabbix version
// (6.x uses numeric-string enums + a root `groups` key; 7.0 uses named enums +
// `host_groups`), so the payload is built as plain maps by zabbixPayload.
type zabbixHost = map[string]any

// zabbixPayload renders the zabbix_export document for the requested version
// ("6.0" | "7.0"). Hosts import DISABLED by default so importing never wakes
// polling against agents that don't exist yet; monitored=true flips to
// ENABLED. One host group per network (unassigned collapse into
// "Steward/unassigned"), one agent interface per host.
func zabbixPayload(snap *exportSnapshot, version string, monitored bool) map[string]any {
	v7 := version == "7.0"

	rootKey := "groups"
	if v7 {
		rootKey = "host_groups"
	}

	groupsSeen := map[string]bool{}
	var groups []map[string]string
	hosts := make([]zabbixHost, 0, len(snap.Devices))
	used := map[string]bool{}

	status := "1"
	if v7 {
		status = "DISABLED"
	}
	if monitored {
		if v7 {
			status = "ENABLED"
		} else {
			status = "0"
		}
	}

	for _, d := range snap.withIP() {
		group := "Steward/" + orDefault(netNameFor(d.NetworkID, snap.NetName), "unassigned")
		if !groupsSeen[group] {
			groupsSeen[group] = true
			groups = append(groups, map[string]string{"name": group})
		}

		host := zabbixHost{
			"host": zabbixTechnicalName(d.IpAddress, used),
			"name": displayName(d),
			// 6.0: status as numeric string ("0" enabled / "1" disabled);
			// 7.0: named enum (ENABLED / DISABLED).
			"status": status,
			"groups": []any{map[string]string{"name": group}},
			"interfaces": []any{map[string]any{
				"default": 1,
				// 6.0: interface type 1 = agent; 7.0: named enum "AGENT".
				"type": func() any {
					if v7 {
						return "AGENT"
					}
					return 1
				}(),
				"useip": 1,
				"ip":    d.IpAddress,
				"dns":   "",
				"port":  "10050",
			}},
			"tags": []any{
				map[string]string{"tag": "steward", "value": ""},
				map[string]string{"tag": "network", "value": orDefault(netNameFor(d.NetworkID, snap.NetName), "unassigned")},
			},
		}
		if v7 {
			// 7.0 renames inventory_mode's numeric to the named enum and adds
			// monitored_by (SERVER = polled by the server, not a proxy).
			host["inventory_mode"] = "MANUAL"
			host["monitored_by"] = "SERVER"
		} else {
			host["inventory_mode"] = "0" // MANUAL in 6.x numeric form
		}
		if d.Type != "" && d.Type != "unknown" {
			host["tags"] = append(host["tags"].([]any), map[string]string{"tag": "device_type", "value": d.Type})
		}
		hosts = append(hosts, host)
	}

	root := map[string]any{
		"version": version,
		"date":    snap.Now.Format(time.RFC3339),
		"hosts":   hosts,
	}
	root[rootKey] = groups
	return map[string]any{"zabbix_export": root}
}

// ---- registry ----

// artifactFormat describes one output format of an artifact.
type artifactFormat struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ContentType string `json:"-"`
	Extension   string `json:"-"`
}

// artifactDef is one registry entry. Generate is a pure snapshot renderer.
type artifactDef struct {
	ID          string                                                                  `json:"id"`
	Name        string                                                                  `json:"name"`
	Category    string                                                                  `json:"category"`
	Description string                                                                  `json:"description"`
	Formats     []artifactFormat                                                        `json:"formats"`
	Generate    func(snap *exportSnapshot, format string, q url.Values) ([]byte, error) `json:"-"`
}

// format helpers for the registry tables.
func fCSV(name string) artifactFormat {
	return artifactFormat{ID: "csv", Name: name, ContentType: "text/csv; charset=utf-8", Extension: "csv"}
}
func fJSON(name string) artifactFormat {
	return artifactFormat{ID: "json", Name: name, ContentType: "application/json", Extension: "json"}
}
func fYAML(name string) artifactFormat {
	return artifactFormat{ID: "yaml", Name: name, ContentType: "application/yaml", Extension: "yaml"}
}
func fText(id, name, ext, ctype string) artifactFormat {
	return artifactFormat{ID: id, Name: name, ContentType: ctype, Extension: ext}
}

// exportArtifacts is the registry, in UI display order (grouped by category).
var exportArtifacts = []*artifactDef{
	{
		ID: "prometheus-http-sd", Name: "Prometheus / vmagent HTTP SD", Category: "ci",
		Description: "Live service-discovery target list (http_sd JSON). Point http_sd_configs at GET /api/v1/exports/artifacts/prometheus-http-sd or the public /sd endpoint; targets carry __scheme__/__metrics_path__ so no relabel rules are needed.",
		Formats:     []artifactFormat{fJSON("http_sd JSON")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			return json.MarshalIndent(nodeExporterSDTargets(snap), "", "  ")
		},
	},
	{
		ID: "prometheus-file-sd", Name: "Prometheus file_sd", Category: "ci",
		Description: "The same targets as a file_sd YAML file — for air-gapped Prometheus/vmagent setups that poll a checked-in file instead of the HTTP endpoint.",
		Formats:     []artifactFormat{fYAML("file_sd YAML")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			return yaml.Marshal(nodeExporterSDTargets(snap))
		},
	},
	{
		ID: "netdata-targets", Name: "Netdata targets", Category: "ci",
		Description: "Scrape targets for the Netdata built-in Prometheus endpoint (default port 19999, metrics path /metrics) — as a file_sd YAML or a plain address list.",
		Formats:     []artifactFormat{fYAML("file_sd YAML"), fText("txt", "address list (host:port per line)", "txt", "text/plain; charset=utf-8")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			targets := portTargets(snap, "19999")
			if format == "txt" {
				var b strings.Builder
				for _, t := range targets {
					b.WriteString(strings.Join(t.Targets, ",") + "\n")
				}
				return []byte(b.String()), nil
			}
			return yaml.Marshal(targets)
		},
	},
	{
		ID: "alerting-rules", Name: "Alerting rules (Prometheus/Alertmanager)", Category: "ci",
		Description: "A ready-to-include Prometheus rule group for host liveness on the steward scrape job (fires into Alertmanager). Steward generates the file — it does not run the alerting stack.",
		Formats:     []artifactFormat{fYAML("rules YAML")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			rules := map[string]any{
				"groups": []any{map[string]any{
					"name": "steward",
					"rules": []any{map[string]any{
						"alert": "StewardTargetDown",
						"expr":  `up{job="steward"} == 0`,
						"for":   "5m",
						"labels": map[string]string{
							"severity": "warning",
							"source":   "steward",
						},
						"annotations": map[string]string{
							"summary":     "{{ $labels.instance }} is down",
							"description": "Scrape target {{ $labels.instance }} (network {{ with $labels.network }}{{ . }}{{ else }}unknown{{ end }}) has been unreachable for 5 minutes. Exported by MiBee Steward " + snap.Now.Format("2006-01-02") + ".",
						},
					}},
				}},
			}
			return yaml.Marshal(rules)
		},
	},

	{
		ID: "zabbix", Name: "Zabbix hosts", Category: "monitoring",
		Description: "Zabbix data-collection host import JSON (6.x or 7.0 schema via ?version=; hosts import DISABLED by default, ?monitored=1 to flip). Import via Data collection → Hosts → Import.",
		Formats:     []artifactFormat{fJSON("zabbix_export JSON")},
		Generate: func(snap *exportSnapshot, _ string, q url.Values) ([]byte, error) {
			version := "6.0"
			switch q.Get("version") {
			case "7.0", "7", "7.x":
				version = "7.0"
			}
			return json.MarshalIndent(zabbixPayload(snap, version, q.Get("monitored") == "1"), "", "  ")
		},
	},
	{
		ID: "librenms", Name: "LibreNMS devices", Category: "monitoring",
		Description: "Device list for LibreNMS: CSV for spreadsheet import, JSON array of add_device API payloads (POST /api/v0/devices with a LibreNMS API token).",
		Formats:     []artifactFormat{fCSV("CSV"), fJSON("add_device JSON")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			if format == "json" {
				rows := []map[string]any{}
				for _, d := range snap.withIP() {
					rows = append(rows, map[string]any{
						"hostname": d.IpAddress,
						"display":  displayName(d),
					})
				}
				return json.MarshalIndent(rows, "", "  ")
			}
			return csvBytes([]string{"hostname", "display", "status", "location", "notes"}, snap.withIP(), func(d db.Device) []string {
				return []string{d.IpAddress, displayName(d), d.Status, d.Location, netboxDescribe(d, snap.NetName)}
			})
		},
	},
	{
		ID: "checkmk", Name: "Checkmk hosts", Category: "monitoring",
		Description: "Host CSV for Checkmk's Setup → Hosts → Import (map the columns interactively; hostname + ipaddress are the essentials).",
		Formats:     []artifactFormat{fCSV("CSV")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			return csvBytes([]string{"hostname", "ipaddress", "alias", "folder"}, snap.withIP(), func(d db.Device) []string {
				alias := displayName(d)
				if alias == d.IpAddress {
					alias = ""
				}
				folder := orDefault(netNameFor(d.NetworkID, snap.NetName), "ungrouped")
				return []string{ipSlug(d.IpAddress), d.IpAddress, alias, folder}
			})
		},
	},
	{
		ID: "uptime-kuma", Name: "Uptime Kuma monitors", Category: "monitoring",
		Description: "Uptime Kuma backup-format JSON (monitorList) with one ping monitor per device and one HTTP monitor per confirmed exporter — import via Settings → Backup (verify against your Kuma version's export schema).",
		Formats:     []artifactFormat{fJSON("backup JSON")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			kumaMonitor := func(id int, name, typ, host string) map[string]any {
				return map[string]any{
					"id":                   id,
					"name":                 name,
					"type":                 typ,
					"hostname":             host,
					"interval":             60,
					"retryInterval":        60,
					"resendInterval":       0,
					"maxretries":           2,
					"notificationIDList":   []any{},
					"ignoreTls":            false,
					"upsideDownMode":       false,
					"maxredirects":         10,
					"accepted_statuscodes": []string{"200-299"},
				}
			}
			monitors := []map[string]any{}
			id := 1
			for _, d := range snap.withIP() {
				monitors = append(monitors, kumaMonitor(id, displayName(d), "ping", d.IpAddress))
				id++
				if addr, scheme, path := normalizeExporter(d.NodeExporterUrl); addr != "" {
					mon := kumaMonitor(id, displayName(d)+" exporter", "http", "")
					mon["url"] = scheme + "://" + addr + path
					mon["method"] = "GET"
					mon["ignoreTls"] = scheme == "https"
					monitors = append(monitors, mon)
					id++
				}
			}
			return json.MarshalIndent(map[string]any{
				"version":          "1",
				"notificationList": []any{},
				"monitorList":      monitors,
			}, "", "  ")
		},
	},

	{
		ID: "netbox", Name: "NetBox IP addresses", Category: "ipam",
		Description: "NetBox IP-address bulk import (prefix length from the owning network CIDR, /32 / /128 fallback). CSV targets the UI importer; JSON emits pynetbox-ready POST bodies.",
		Formats:     []artifactFormat{fCSV("CSV (UI import)"), fJSON("JSON (API)")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			rows := netboxIPRows(snap)
			if format == "json" {
				return json.MarshalIndent(rows, "", "  ")
			}
			return csvFromRows([]string{"address", "dns_name", "status", "description", "tags"}, rows,
				func(r netboxIPRow) []string {
					return []string{r.Address, r.DNSName, r.Status, r.Description, strings.Join(r.Tags, ",")}
				})
		},
	},
	{
		ID: "nautobot", Name: "Nautobot IP addresses", Category: "ipam",
		Description: "Nautobot bulk-import CSV / REST JSON for /api/ipam/ip-addresses/ (same address+prefix convention as NetBox).",
		Formats:     []artifactFormat{fCSV("CSV"), fJSON("JSON (API)")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			type row struct {
				Address     string   `json:"address"`
				Status      string   `json:"status"`
				DNSName     string   `json:"dns_name,omitempty"`
				Description string   `json:"description"`
				Tags        []string `json:"tags,omitempty"`
			}
			rows := []row{}
			for _, d := range snap.withIP() {
				rows = append(rows, row{
					Address:     netboxAddress(d.IpAddress, netCidrFor(d.NetworkID, snap.NetCidr)),
					Status:      "Active",
					DNSName:     netboxDNSName(displayName(d)),
					Description: truncate(netboxDescribe(d, snap.NetName), 200),
					Tags:        []string{"steward"},
				})
			}
			if format == "json" {
				return json.MarshalIndent(rows, "", "  ")
			}
			return csvFromRows([]string{"address", "status", "dns_name", "description", "tags"}, rows,
				func(r row) []string {
					return []string{r.Address, r.Status, r.DNSName, r.Description, strings.Join(r.Tags, ",")}
				})
		},
	},
	{
		ID: "phpipam", Name: "phpIPAM addresses", Category: "ipam",
		Description: "phpIPAM IP-address import CSV (section, ip_addr, hostname, …); map the columns in Administration → Import → IP addresses.",
		Formats:     []artifactFormat{fCSV("CSV")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			return csvBytes([]string{"section", "ip_addr", "hostname", "description", "owner", "mac_address", "state"}, snap.withIP(), func(d db.Device) []string {
				return []string{
					orDefault(netNameFor(d.NetworkID, snap.NetName), "unassigned"),
					d.IpAddress,
					orDefault(netboxDNSName(displayName(d)), ""),
					truncate(netboxDescribe(d, snap.NetName), 200),
					d.Owner,
					d.MacAddress,
					"Active",
				}
			})
		},
	},
	{
		ID: "teemip", Name: "TeemIP addresses", Category: "ipam",
		Description: "TeemIP (iTop) CSV import of IP addresses; the importer maps columns interactively, so headers are semantic hints.",
		Formats:     []artifactFormat{fCSV("CSV")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			return csvBytes([]string{"ip_address", "hostname", "status", "description", "mac_address"}, snap.withIP(), func(d db.Device) []string {
				return []string{d.IpAddress, orDefault(netboxDNSName(displayName(d)), ""), d.Status, truncate(netboxDescribe(d, snap.NetName), 200), d.MacAddress}
			})
		},
	},

	{
		ID: "snipe-it", Name: "Snipe-IT assets", Category: "itam",
		Description: "Snipe-IT asset-import CSV (the importer maps columns interactively); one row per device with serial + asset metadata.",
		Formats:     []artifactFormat{fCSV("CSV")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			return csvBytes([]string{"item_name", "company", "category", "model_no", "serial", "status", "asset_tag", "purchase_date", "notes"}, snap.Devices, func(d db.Device) []string {
				return []string{
					displayName(d),
					orDefault(netSiteFor(d, snap), ""),
					orDefault(d.Type, "other"),
					d.Model,
					d.SerialNumber,
					d.Status,
					orDefault(d.AssetNo, fmt.Sprintf("STEW-%d", d.ID)),
					d.PurchaseDate,
					truncate(netboxDescribe(d, snap.NetName), 200),
				}
			})
		},
	},
	{
		ID: "glpi", Name: "GLPI computers", Category: "itam",
		Description: "GLPI CSV import of computers (Assets → Computers → Import from file; map columns interactively).",
		Formats:     []artifactFormat{fCSV("CSV"), fJSON("JSON")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			if format == "json" {
				rows := []map[string]any{}
				for _, d := range snap.Devices {
					rows = append(rows, map[string]any{
						"name":         displayName(d),
						"serial":       d.SerialNumber,
						"manufacturer": d.Brand,
						"model":        d.Model,
						"comment":      truncate(netboxDescribe(d, snap.NetName), 200),
						"ip_address":   d.IpAddress,
						"mac_address":  d.MacAddress,
					})
				}
				return json.MarshalIndent(rows, "", "  ")
			}
			return csvBytes([]string{"name", "serial", "manufacturer", "model", "comment", "ip_address", "mac_address"}, snap.Devices, func(d db.Device) []string {
				return []string{displayName(d), d.SerialNumber, d.Brand, d.Model, truncate(netboxDescribe(d, snap.NetName), 200), d.IpAddress, d.MacAddress}
			})
		},
	},
	{
		ID: "inventory", Name: "Inventory (CSV/JSON)", Category: "itam",
		Description: "The full device inventory with network context — the generic import file for anything with a CSV/JSON importer.",
		Formats:     []artifactFormat{fCSV("CSV"), fJSON("JSON")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			headers := []string{"id", "name", "type", "status", "ip_address", "mac_address", "brand", "model", "serial_number", "location", "purpose", "description", "lifecycle_state", "owner", "asset_no", "network_name", "network_cidr", "site", "first_seen", "last_seen", "created_at", "updated_at"}
			render := func(d db.Device) []string {
				return []string{
					strconv.FormatInt(d.ID, 10), displayName(d), d.Type, d.Status, d.IpAddress, d.MacAddress,
					d.Brand, d.Model, d.SerialNumber, d.Location, d.Purpose, d.Description,
					d.LifecycleState, d.Owner, d.AssetNo,
					netNameFor(d.NetworkID, snap.NetName), netCidrFor(d.NetworkID, snap.NetCidr), netSiteFor(d, snap),
					rfcTime(d.FirstSeen), rfcTime(d.LastSeen), rfcTime(&d.CreatedAt), rfcTime(&d.UpdatedAt),
				}
			}
			if format == "json" {
				rows := []map[string]any{}
				for _, d := range snap.Devices {
					m := map[string]any{}
					for i, h := range headers {
						m[h] = render(d)[i]
					}
					rows = append(rows, m)
				}
				return json.MarshalIndent(rows, "", "  ")
			}
			return csvBytes(headers, snap.Devices, render)
		},
	},

	{
		ID: "ansible-inventory", Name: "Ansible inventory", Category: "automation",
		Description: "Ansible inventory of the whole network: YAML (children per network with ansible_host vars) or INI. Generated from the current filters; hosts get stable aliases.",
		Formats:     []artifactFormat{fYAML("YAML inventory"), fText("ini", "INI inventory", "ini", "text/plain; charset=utf-8")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			type hostVars struct {
				AnsibleHost string `yaml:"ansible_host" json:"ansible_host"`
				StewardID   int64  `yaml:"steward_id" json:"steward_id"`
				DeviceType  string `yaml:"device_type,omitempty" json:"device_type,omitempty"`
				Network     string `yaml:"network,omitempty" json:"network,omitempty"`
				Site        string `yaml:"site,omitempty" json:"site,omitempty"`
			}
			used := map[string]bool{}
			children := map[string]map[string]hostVars{}
			for _, d := range snap.withIP() {
				group := orDefault(netNameFor(d.NetworkID, snap.NetName), "ungrouped")
				if children[group] == nil {
					children[group] = map[string]hostVars{}
				}
				children[group][sshAlias(displayName(d), d.IpAddress, used)] = hostVars{
					AnsibleHost: d.IpAddress,
					StewardID:   d.ID,
					DeviceType:  d.Type,
					Network:     group,
					Site:        netSiteFor(d, snap),
				}
			}
			if format == "ini" {
				var b strings.Builder
				b.WriteString("# Generated by MiBee Steward " + snap.Now.Format(time.RFC3339) + "\n")
				groups := make([]string, 0, len(children))
				for g := range children {
					groups = append(groups, g)
				}
				sort.Strings(groups)
				for _, g := range groups {
					b.WriteString("[" + g + "]\n")
					hosts := make([]string, 0, len(children[g]))
					for h := range children[g] {
						hosts = append(hosts, h)
					}
					sort.Strings(hosts)
					for _, h := range hosts {
						b.WriteString(h + " ansible_host=" + children[g][h].AnsibleHost + "\n")
					}
					b.WriteString("\n")
				}
				return []byte(b.String()), nil
			}
			// Ansible's shape is children.<group>.hosts.<alias>; the internal
			// map is group → hosts, so wrap once per group.
			wrapped := map[string]any{}
			for g, hosts := range children {
				wrapped[g] = map[string]any{"hosts": hosts}
			}
			return yaml.Marshal(map[string]any{
				"all": map[string]any{"children": wrapped},
			})
		},
	},
	{
		ID: "ssh-config", Name: "SSH config", Category: "config-backup",
		Description: "One Host block per device (HostName/Port from the inventory, User from linked SSH credentials — usernames only, never secrets).",
		Formats:     []artifactFormat{fText("conf", "ssh_config", "conf", "text/plain; charset=utf-8")},
		Generate: func(snap *exportSnapshot, _ string, q url.Values) ([]byte, error) {
			return []byte(sshConfigContent(snap, q.Get("ssh_only") == "1", q.Get("user"))), nil
		},
	},
	{
		ID: "oxidized", Name: "Oxidized router.db", Category: "config-backup",
		Description: "Oxidized CSV source (router.db) — hostname,ip plus the columns Oxidized's default csv scheme expects; wire input/model/vars in your Oxidized config.",
		Formats:     []artifactFormat{fText("routerdb", "router.db (colon-separated)", "db", "text/plain; charset=utf-8")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			var b strings.Builder
			b.WriteString("# Oxidized router.db — hostname,ip,user,password,enable_password,enable_ssh,enable_sudo,model,group (no secrets are exported)\n")
			for _, d := range snap.withIP() {
				model := orDefault(strings.ToLower(orDefault(d.Brand, "generic")), "generic")
				group := orDefault(netNameFor(d.NetworkID, snap.NetName), "ungrouped")
				b.WriteString(strings.Join([]string{ipSlug(d.IpAddress), d.IpAddress, sshUserFor(d, snap.CredUsers, ""), "", "", "true", "false", model, group}, ":") + "\n")
			}
			return []byte(b.String()), nil
		},
	},
	{
		ID: "rancid", Name: "RANCID router.db", Category: "config-backup",
		Description: "RANCID router.db (semicolon-separated: hostname;type;status;state) for the classic config-backup collector.",
		Formats:     []artifactFormat{fText("routerdb", "router.db (semicolon-separated)", "db", "text/plain; charset=utf-8")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			var b strings.Builder
			b.WriteString("# RANCID router.db — hostname;type;status;state\n")
			for _, d := range snap.withIP() {
				kind := strings.ToLower(orDefault(d.Brand, "generic"))
				switch domain.DeviceType(d.Type) {
				case domain.TypeRouter, domain.TypeSwitch, domain.TypeFirewall:
					kind = strings.ToLower(orDefault(d.Brand, string(domain.DeviceType(d.Type))))
				}
				b.WriteString(d.IpAddress + ";" + kind + ";up;\n")
			}
			return []byte(b.String()), nil
		},
	},

	{
		ID: "mermaid-topology", Name: "Mermaid topology", Category: "topology",
		Description: "Graph LR Mermaid source of networks (subgraphs), devices and discovered topology edges — paste into any Mermaid renderer or docs page.",
		Formats:     []artifactFormat{fText("mmd", "Mermaid source", "mmd", "text/plain; charset=utf-8")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			var b strings.Builder
			b.WriteString("graph LR\n")
			byNet := map[int64][]db.Device{}
			var unassigned []db.Device
			for _, d := range snap.withIP() {
				if d.NetworkID != nil {
					byNet[*d.NetworkID] = append(byNet[*d.NetworkID], d)
				} else {
					unassigned = append(unassigned, d)
				}
			}
			netKeys := map[int64]string{}
			for _, n := range sortedNetKeys(byNet) {
				name := orDefault(snap.NetName[n], "net-"+strconv.FormatInt(n, 10))
				key := "net" + strconv.FormatInt(n, 10)
				netKeys[n] = key
				b.WriteString("  subgraph " + key + "[\"" + mermaidLabel(name) + "\"]\n")
				for _, d := range byNet[n] {
					b.WriteString("    n" + strconv.FormatInt(d.ID, 10) + "[\"" + mermaidLabel(displayName(d)+" · "+d.IpAddress) + "\"]\n")
				}
				b.WriteString("  end\n")
			}
			if len(unassigned) > 0 {
				b.WriteString("  subgraph unassigned[\"unassigned\"]\n")
				for _, d := range unassigned {
					b.WriteString("    n" + strconv.FormatInt(d.ID, 10) + "[\"" + mermaidLabel(displayName(d)+" · "+d.IpAddress) + "\"]\n")
				}
				b.WriteString("  end\n")
			}
			for _, e := range snap.Edges {
				b.WriteString("  n" + strconv.FormatInt(e.From, 10) + " ---|" + mermaidLabel(e.Type) + "| n" + strconv.FormatInt(e.To, 10) + "\n")
			}
			return []byte(b.String()), nil
		},
	},
	{
		ID: "drawio-topology", Name: "draw.io topology", Category: "topology",
		Description: "draw.io (diagrams.net) XML with one node per device (grouped per network column) and one edge per discovered topology link.",
		Formats:     []artifactFormat{fText("xml", "draw.io XML", "drawio", "application/xml")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			var cells strings.Builder
			id := 2
			colX := 0
			byNet := map[int64][]db.Device{}
			var unassigned []db.Device
			for _, d := range snap.withIP() {
				if d.NetworkID != nil {
					byNet[*d.NetworkID] = append(byNet[*d.NetworkID], d)
				} else {
					unassigned = append(unassigned, d)
				}
			}
			emit := func(title string, devs []db.Device) {
				var y int
				for _, d := range devs {
					label := xmlEscape(displayName(d) + "\n" + d.IpAddress)
					cells.WriteString(fmt.Sprintf(`<mxCell id="n%d" value="%s" style="rounded=1;whiteSpace=wrap;html=1;" vertex="1" parent="1"><mxGeometry x="%d" y="%d" width="160" height="48" as="geometry"/></mxCell>`, d.ID, label, colX, y))
					y += 80
				}
				colX += 260
				_ = title
			}
			for _, n := range sortedNetKeys(byNet) {
				emit(orDefault(snap.NetName[n], "net"), byNet[n])
			}
			emit("unassigned", unassigned)
			for _, e := range snap.Edges {
				cells.WriteString(fmt.Sprintf(`<mxCell id="e%d" style="edgeStyle=orthogonalEdgeStyle;html=1;" edge="1" parent="1" source="n%d" target="n%d"><mxGeometry relative="1" as="geometry"/></mxCell>`, id, e.From, e.To))
				id++
			}
			xml := `<mxfile host="mibee-steward"><diagram id="steward-topology" name="Steward topology"><mxGraphModel dx="800" dy="600" grid="1" gridSize="10" page="1"><root><mxCell id="0"/><mxCell id="1" parent="0"/>` + cells.String() + `</root></mxGraphModel></diagram></mxfile>`
			return []byte(xml), nil
		},
	},

	{
		ID: "generic-json", Name: "Generic JSON / n8n webhook", Category: "automation",
		Description: "Full inventory as plain JSON (or NDJSON, one device per line) — the feed for n8n HTTP Request nodes, webhooks and any script. Point an authenticated GET at this artifact; see docs/zh/integrations.md for the n8n recipe.",
		Formats:     []artifactFormat{fJSON("JSON array"), fText("ndjson", "NDJSON (one object per line)", "ndjson", "application/x-ndjson")},
		Generate: func(snap *exportSnapshot, format string, _ url.Values) ([]byte, error) {
			rows := genericRows(snap)
			if format == "ndjson" {
				var b strings.Builder
				enc := json.NewEncoder(&b)
				for _, r := range rows {
					if err := enc.Encode(r); err != nil {
						return nil, err
					}
				}
				return []byte(b.String()), nil
			}
			return json.MarshalIndent(rows, "", "  ")
		},
	},
	{
		ID: "consul", Name: "Consul service definitions", Category: "automation",
		Description: "One Consul service definition per device (config-dir JSON shape: {\"service\": {...}}) for catalog registration of scrape targets.",
		Formats:     []artifactFormat{fJSON("service definitions JSON")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			type svc struct {
				Service map[string]any `json:"service"`
			}
			used := map[string]bool{}
			out := []svc{}
			for _, d := range snap.withIP() {
				addr, _, _ := normalizeExporter(d.NodeExporterUrl)
				port := 9100
				if addr != "" {
					if _, p, ok := strings.Cut(addr, ":"); ok {
						if v, err := strconv.Atoi(p); err == nil {
							port = v
						}
					}
				}
				name := "steward-" + ipSlug(d.IpAddress)
				if used[name] {
					name += "-" + strconv.Itoa(len(used)+1)
				}
				used[name] = true
				out = append(out, svc{Service: map[string]any{
					"name":    name,
					"address": d.IpAddress,
					"port":    port,
					"tags":    []string{"steward", orDefault(netNameFor(d.NetworkID, snap.NetName), "unassigned")},
					"meta": map[string]string{
						"device_type": d.Type,
						"status":      d.Status,
					},
				}})
			}
			return json.MarshalIndent(out, "", "  ")
		},
	},
	{
		ID: "eureka", Name: "Eureka instances", Category: "automation",
		Description: "Eureka register payloads (one {\"instance\": {...}} document per device, NDJSON) matching the documented POST /eureka/apps/{app} body.",
		Formats:     []artifactFormat{fText("ndjson", "NDJSON (one register body per line)", "ndjson", "application/x-ndjson")},
		Generate: func(snap *exportSnapshot, _ string, _ url.Values) ([]byte, error) {
			var b strings.Builder
			enc := json.NewEncoder(&b)
			used := map[string]bool{}
			for _, d := range snap.withIP() {
				host := ipSlug(d.IpAddress)
				if used[host] {
					host += "-" + strconv.Itoa(len(used)+1)
				}
				used[host] = true
				doc := map[string]any{"instance": map[string]any{
					"hostName":   host,
					"app":        "STEWARD",
					"ipAddr":     d.IpAddress,
					"vipAddress": host,
					"status":     strings.ToUpper(orDefault(d.Status, "UNKNOWN")),
					"port":       map[string]any{"$": 9100, "@enabled": "true"},
					"dataCenterInfo": map[string]any{
						"@class": "com.netflix.appinfo.InstanceInfo$DefaultDataCenterInfo",
						"name":   "MyOwn",
					},
					"metadata": map[string]string{
						"device_type": d.Type,
						"network":     orDefault(netNameFor(d.NetworkID, snap.NetName), "unassigned"),
					},
				}}
				if err := enc.Encode(doc); err != nil {
					return nil, err
				}
			}
			return []byte(b.String()), nil
		},
	},
}

// artifactByID indexes the registry.
func artifactByID(id string) *artifactDef {
	for _, a := range exportArtifacts {
		if a.ID == id {
			return a
		}
	}
	return nil
}

// artifactInfos is the JSON-safe projection (no Generate funcs).
type artifactInfo struct {
	ID          string           `json:"id"`
	Name        string           `json:"name"`
	Category    string           `json:"category"`
	Description string           `json:"description"`
	Formats     []artifactFormat `json:"formats"`
}

func artifactInfos() []artifactInfo {
	out := make([]artifactInfo, 0, len(exportArtifacts))
	for _, a := range exportArtifacts {
		out = append(out, artifactInfo{
			ID: a.ID, Name: a.Name, Category: a.Category,
			Description: a.Description, Formats: a.Formats,
		})
	}
	return out
}

// ListFormats handles GET /api/v1/exports/formats — the artifact catalog the
// UI renders (read-capable; the downloads themselves are manage-gated).
func (h *ExportCenterHandler) ListFormats(w http.ResponseWriter, r *http.Request) {
	JSON(w, http.StatusOK, map[string]any{"artifacts": artifactInfos()})
}

// ExportArtifact handles GET /api/v1/exports/artifacts/{id}?format=… — one
// registry artifact rendered from the scoped snapshot.
func (h *ExportCenterHandler) ExportArtifact(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	art := artifactByID(id)
	if art == nil {
		Error(w, http.StatusNotFound, "unknown export artifact: "+id)
		return
	}
	snap, _, ok := h.snapshotFor(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	format := q.Get("format")
	var fmtDef *artifactFormat
	for i := range art.Formats {
		if art.Formats[i].ID == format {
			fmtDef = &art.Formats[i]
			break
		}
	}
	if fmtDef == nil {
		if format != "" {
			Error(w, http.StatusBadRequest, "unsupported format "+format+" for artifact "+id)
			return
		}
		fmtDef = &art.Formats[0]
	}
	data, err := art.Generate(snap, fmtDef.ID, q)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to generate "+id)
		return
	}
	w.Header().Set("Content-Type", fmtDef.ContentType)
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=%q", art.ID+"."+fmtDef.Extension))
	_, _ = w.Write(data)
}

// ---- snapshot render helpers ----

// normalizeExporter wraps service.NormalizeExporterAddress for the snapshot
// renderers (empty → zero strings).
func normalizeExporter(raw string) (addr, scheme, path string) {
	return service.NormalizeExporterAddress(raw, "")
}

// netSiteFor resolves the owning network's site label.
func netSiteFor(d db.Device, snap *exportSnapshot) string {
	if d.NetworkID == nil {
		return ""
	}
	return snap.NetSite[*d.NetworkID]
}

// rfcTime renders a *time.Time (nil → "").
func rfcTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// portTargets builds SDTarget-like entries for every device on a fixed port
// (the Netdata Prometheus endpoint).
func portTargets(snap *exportSnapshot, port string) []sdTargetFile {
	out := make([]sdTargetFile, 0, len(snap.Devices))
	for _, d := range snap.withIP() {
		host := d.IpAddress
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		labels := map[string]string{
			"device_name":      displayName(d),
			"device_type":      d.Type,
			"network":          orDefault(netNameFor(d.NetworkID, snap.NetName), "unassigned"),
			"__metrics_path__": "/metrics",
		}
		out = append(out, sdTargetFile{Targets: []string{host + ":" + port}, Labels: labels})
	}
	return out
}

// sdTargetFile is the YAML-friendly SD target (yaml.v3 lowercases fields, so
// the tags give both JSON and YAML the prometheus shapes).
type sdTargetFile struct {
	Targets []string          `json:"targets" yaml:"targets"`
	Labels  map[string]string `json:"labels" yaml:"labels"`
}

// nodeExporterSDTargets renders the confirmed + scan-detected node_exporter
// endpoints as scrapeable SD targets (mirrors /sd?kind=node_exporter).
func nodeExporterSDTargets(snap *exportSnapshot) []sdTargetFile {
	targets := []sdTargetFile{}
	seen := map[string]bool{}
	add := func(addr, scheme, path string, labels map[string]string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		labels["__scheme__"] = scheme
		labels["__metrics_path__"] = path
		targets = append(targets, sdTargetFile{Targets: []string{addr}, Labels: labels})
	}
	for _, d := range snap.Devices {
		if d.NodeExporterUrl == "" {
			continue
		}
		addr, scheme, path := normalizeExporter(d.NodeExporterUrl)
		add(addr, scheme, path, map[string]string{
			"device_name": displayName(d),
			"device_type": d.Type,
			"network":     orDefault(netNameFor(d.NetworkID, snap.NetName), "unassigned"),
			"source":      "device",
		})
	}
	for _, res := range snap.ScanResults {
		if res.NodeExporterDetected != 1 {
			continue
		}
		addr, scheme, path := normalizeExporter(res.NodeExporterUrl)
		if addr == "" {
			addr, scheme, path = normalizeExporter(res.Ip + ":" + "9100")
		}
		add(addr, scheme, path, map[string]string{"source": "scanner"})
	}
	return targets
}

// genericRows flattens the snapshot into plain maps (generic-json / webhooks).
func genericRows(snap *exportSnapshot) []map[string]any {
	rows := make([]map[string]any, 0, len(snap.Devices))
	for _, d := range snap.Devices {
		rows = append(rows, map[string]any{
			"id":                d.ID,
			"name":              displayName(d),
			"type":              d.Type,
			"status":            d.Status,
			"ip_address":        d.IpAddress,
			"mac_address":       d.MacAddress,
			"brand":             d.Brand,
			"model":             d.Model,
			"serial_number":     d.SerialNumber,
			"location":          d.Location,
			"lifecycle_state":   d.LifecycleState,
			"owner":             d.Owner,
			"asset_no":          d.AssetNo,
			"network":           orDefault(netNameFor(d.NetworkID, snap.NetName), ""),
			"network_cidr":      netCidrFor(d.NetworkID, snap.NetCidr),
			"site":              netSiteFor(d, snap),
			"node_exporter_url": d.NodeExporterUrl,
			"first_seen":        rfcTime(d.FirstSeen),
			"last_seen":         rfcTime(d.LastSeen),
			"created_at":        rfcTime(&d.CreatedAt),
			"updated_at":        rfcTime(&d.UpdatedAt),
		})
	}
	return rows
}

// csvBytes renders CSV with a UTF-8 BOM (Excel-friendly) from a row renderer.
func csvBytes(headers []string, devices []db.Device, render func(db.Device) []string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	cw := csv.NewWriter(&buf)
	if err := cw.Write(headers); err != nil {
		return nil, err
	}
	for _, d := range devices {
		if err := cw.Write(render(d)); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

// csvFromRows renders CSV with a UTF-8 BOM from prebuilt typed rows.
func csvFromRows[T any](headers []string, rows []T, render func(T) []string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF")
	cw := csv.NewWriter(&buf)
	if err := cw.Write(headers); err != nil {
		return nil, err
	}
	for _, r := range rows {
		if err := cw.Write(render(r)); err != nil {
			return nil, err
		}
	}
	cw.Flush()
	return buf.Bytes(), cw.Error()
}

// mermaidLabel escapes a Mermaid node/edge label (quotes and line breaks).
func mermaidLabel(s string) string {
	s = strings.ReplaceAll(s, "\"", "'")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// xmlEscape escapes draw.io cell text.
func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;", "\n", "&#10;")
	return r.Replace(s)
}

// sortedNetKeys returns network ids in a deterministic order.
func sortedNetKeys(byNet map[int64][]db.Device) []int64 {
	keys := make([]int64, 0, len(byNet))
	for k := range byNet {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
