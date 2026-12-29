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
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
)

// ExportCenterHandler serves the export & integration center: the management
// surface around the public Prometheus SD endpoint (see sd.go) plus one-shot
// config exports (SSH, Zabbix, NetBox) built from the device inventory.
//
// Reads (overview/candidates + the three export formats) expose the same
// inventory the devices list already shows; writes (confirm) touch exactly one
// device column, so the whole surface rides the existing dashboard
// read/manage capabilities — no new role-matrix entry.
type ExportCenterHandler struct {
	queries *db.Queries
	// dbConn backs the SSH-credential username lookup (raw SQL like the
	// config-backup sweep — ssh_credentials has no sqlc queries yet). Usernames
	// are not secret (the API response exposes them); secrets never leave the
	// store. May be nil (tests), which just skips the User enrichment.
	dbConn *sql.DB
}

// NewExportCenterHandler creates the handler.
func NewExportCenterHandler(dbtx db.DBTX, dbConn *sql.DB) *ExportCenterHandler {
	return &ExportCenterHandler{queries: db.New(dbtx), dbConn: dbConn}
}

// sshCredentialUsernames returns id → username for enabled credentials with a
// username (never secrets). Errors are swallowed by the caller: the export is
// still correct, just without User lines.
func (h *ExportCenterHandler) sshCredentialUsernames(ctx context.Context) map[int64]string {
	users := map[int64]string{}
	if h.dbConn == nil {
		return users
	}
	rows, err := h.dbConn.QueryContext(ctx, `SELECT id, username FROM ssh_credentials WHERE enabled = 1 AND username != ''`)
	if err != nil {
		return users
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var username string
		if err := rows.Scan(&id, &username); err == nil {
			users[id] = username
		}
	}
	return users
}

// exporterCandidate is a scan-detected node_exporter endpoint that no
// registered device row confirms yet (devices.node_exporter_url empty;
// confirmed rows are excluded from the list entirely).
type exporterCandidate struct {
	IP          string `json:"ip"`
	URL         string `json:"url"`
	DetectedAt  string `json:"detected_at"`
	TaskID      int64  `json:"task_id"`
	DeviceID    *int64 `json:"device_id,omitempty"`
	DeviceName  string `json:"device_name,omitempty"`
	NetworkName string `json:"network_name,omitempty"`
}

// exportCenterOverview is the 可看 payload: SD health counts + inventory split
// by network, so the UI can render badge numbers without re-fetching /sd.
type exportCenterOverview struct {
	SD struct {
		Endpoint           string `json:"endpoint"`
		ConfirmedExporters int64  `json:"confirmed_exporters"`
		DetectedCandidates int64  `json:"detected_candidates"`
	} `json:"sd"`
	Devices struct {
		Total  int64 `json:"total"`
		Online int64 `json:"online"`
	} `json:"devices"`
	Networks []exportCenterNetwork `json:"networks"`
}

type exportCenterNetwork struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	CIDR        string `json:"cidr,omitempty"`
	Site        string `json:"site,omitempty"`
	DeviceCount int64  `json:"device_count"`
}

// GetOverview handles GET /api/v1/exports/overview.
func (h *ExportCenterHandler) GetOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devices, err := h.listDevices(ctx, "", 0)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	confirmed, detected := h.exporterCounts(ctx, devices)

	ov := exportCenterOverview{}
	ov.SD.Endpoint = "/sd?kind=node_exporter"
	ov.SD.ConfirmedExporters = confirmed
	ov.SD.DetectedCandidates = detected
	ov.Devices.Total = int64(len(devices))
	for _, d := range devices {
		if d.Status == "online" {
			ov.Devices.Online++
		}
	}

	nets, err := h.queries.ListNetworks(ctx)
	if err == nil {
		byNet := map[int64]int64{}
		for _, d := range devices {
			if d.NetworkID != nil {
				byNet[*d.NetworkID]++
			}
		}
		for _, n := range nets {
			cn := exportCenterNetwork{ID: n.ID, Name: n.Name, DeviceCount: byNet[n.ID]}
			if n.Cidr != nil {
				cn.CIDR = *n.Cidr
			}
			if n.Site != nil {
				cn.Site = *n.Site
			}
			ov.Networks = append(ov.Networks, cn)
		}
	}
	JSON(w, http.StatusOK, ov)
}

// ListCandidates handles GET /api/v1/exports/candidates — scan-detected
// node_exporter endpoints (latest result per IP), annotated with the registered
// device on that IP so the UI can offer one-click confirmation (Post
// ConfirmExporter) for registered rows and show unregistered ones as hints.
func (h *ExportCenterHandler) ListCandidates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devices, err := h.listDevices(ctx, "", 0)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	netName := h.networkNames(ctx)

	byIP := map[string]db.Device{}
	for _, d := range devices {
		if d.IpAddress != "" {
			if _, ok := byIP[d.IpAddress]; !ok {
				byIP[d.IpAddress] = d
			}
		}
	}

	results, err := h.listScanResults(ctx)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list scan results")
		return
	}
	latest := map[string]db.ScanResult{}
	for _, res := range results {
		if res.NodeExporterDetected != 1 {
			continue
		}
		if cur, ok := latest[res.Ip]; !ok || res.ScannedAt.After(cur.ScannedAt) {
			latest[res.Ip] = res
		}
	}

	ips := make([]string, 0, len(latest))
	for ip := range latest {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	out := make([]exporterCandidate, 0, len(latest))
	for _, ip := range ips {
		res := latest[ip]
		// Confirmed rows (registered device with a URL) leave the list — same
		// semantics as the overview's detected_candidates badge.
		if d, ok := byIP[ip]; ok && d.NodeExporterUrl != "" {
			continue
		}
		c := exporterCandidate{
			IP:         ip,
			URL:        res.NodeExporterUrl,
			DetectedAt: res.ScannedAt.UTC().Format(time.RFC3339),
			TaskID:     res.TaskID,
		}
		if c.URL == "" {
			c.URL = "http://" + ip + ":" + service.DefaultExporterPort
		}
		if d, ok := byIP[ip]; ok {
			c.DeviceID = &d.ID
			c.DeviceName = d.Name
			if d.NetworkID != nil {
				c.NetworkName = netName[*d.NetworkID]
			}
		}
		out = append(out, c)
	}
	JSON(w, http.StatusOK, map[string]any{"candidates": out})
}

// confirmExporterRequest is the Post ConfirmExporter body. URL is optional —
// empty falls back to http://<ip>:9100 (normalized).
type confirmExporterRequest struct {
	IP  string `json:"ip"`
	URL string `json:"url"`
}

// ConfirmExporter handles POST /api/v1/exports/exporters/confirm — promotes a
// detected endpoint to a confirmed one by writing devices.node_exporter_url
// (the same column the scanner cascade and /sd?kind=node_exporter read).
// Requires the device to be registered; unregistered IPs are rejected with a
// hint (auto-creating inventory from a probe result is a user decision).
func (h *ExportCenterHandler) ConfirmExporter(w http.ResponseWriter, r *http.Request) {
	var req confirmExporterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	req.IP = strings.TrimSpace(req.IP)
	if req.IP == "" {
		Error(w, http.StatusBadRequest, "ip is required")
		return
	}
	ctx := r.Context()
	device, err := h.queries.GetDeviceByIP(ctx, req.IP)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			Error(w, http.StatusNotFound, "no registered device on this IP — create it first (POST /api/v1/devices)")
			return
		}
		Error(w, http.StatusInternalServerError, "failed to look up device")
		return
	}
	url := strings.TrimSpace(req.URL)
	if url == "" {
		url = "http://" + req.IP + ":" + service.DefaultExporterPort
	}
	addr, _, _ := service.NormalizeExporterAddress(url, "")
	if addr == "" {
		Error(w, http.StatusBadRequest, "invalid exporter url")
		return
	}
	if err := h.queries.SetDeviceExporterURL(ctx, db.SetDeviceExporterURLParams{NodeExporterUrl: url, ID: device.ID}); err != nil {
		Error(w, http.StatusInternalServerError, "failed to confirm exporter")
		return
	}
	JSON(w, http.StatusOK, map[string]any{
		"device": map[string]any{
			"id":                device.ID,
			"name":              device.Name,
			"ip_address":        device.IpAddress,
			"node_exporter_url": url,
		},
	})
}

// ExportSSHConfig handles GET /api/v1/exports/ssh-config — one Host block per
// selected device. HostName/Port come from the inventory; User prefers the
// device's linked SSH credential (username only — secrets never leave the
// store) and falls back to the ?user= query param; IdentityFile stays
// operator-owned.
func (h *ExportCenterHandler) ExportSSHConfig(w http.ResponseWriter, r *http.Request) {
	devices, ok := h.devicesForExport(w, r)
	if !ok {
		return
	}
	netName := h.networkNames(r.Context())
	credUsers := h.sshCredentialUsernames(r.Context())
	defaultUser := strings.TrimSpace(r.URL.Query().Get("user"))
	sshOnly := r.URL.Query().Get("ssh_only") == "1"

	var body strings.Builder
	used := map[string]bool{}
	count := 0
	for _, d := range devices {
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
		if user := sshUserFor(d, credUsers, defaultUser); user != "" {
			body.WriteString("    User " + user + "\n")
		}
		body.WriteString("    # " + describeDevice(d, netName) + "\n")
		body.WriteString("\n")
		count++
	}

	var b strings.Builder
	b.WriteString("# Generated by MiBee Steward export center — " + time.Now().UTC().Format(time.RFC3339) + "\n")
	b.WriteString("# Hosts: " + strconv.Itoa(count) + " of " + strconv.Itoa(len(devices)) + " devices\n")
	b.WriteString("# User lines come from linked SSH credentials (username only); secrets never leave Steward.\n\n")
	if count == 0 {
		b.WriteString("# (no devices matched the current filters)\n")
	}
	b.WriteString(body.String())

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ssh-config"`)
	_, _ = w.Write([]byte(b.String()))
}

// zabbixExportTarget is one host in the zabbix_export JSON (6.x import format).
// Status defaults to DISABLED (1) so importing never wakes polling against
// agents that do not exist yet; ?monitored=1 flips to ENABLED (0).
type zabbixExportTarget struct {
	Host          string              `json:"host"`
	Name          string              `json:"name"`
	Status        int                 `json:"status"`
	Groups        []map[string]string `json:"groups"`
	Interfaces    []map[string]any    `json:"interfaces"`
	InventoryMode int                 `json:"inventory_mode"`
	Tags          []map[string]string `json:"tags,omitempty"`
}

// ExportZabbix handles GET /api/v1/exports/zabbix — Zabbix 6.x/7.x
// Data-collection import JSON (host groups per network + hosts with one agent
// interface each). Import via UI: Data collection → Hosts → Import, tick
// "Create new"/"Update existing".
func (h *ExportCenterHandler) ExportZabbix(w http.ResponseWriter, r *http.Request) {
	devices, ok := h.devicesForExport(w, r)
	if !ok {
		return
	}
	netName := h.networkNames(r.Context())
	monitored := r.URL.Query().Get("monitored") == "1"

	groupsSeen := map[string]bool{}
	var groups []map[string]string
	hosts := make([]zabbixExportTarget, 0, len(devices))
	used := map[string]bool{}
	for _, d := range devices {
		group := "Steward/" + orDefault(netNameFor(d.NetworkID, netName), "unassigned")
		if !groupsSeen[group] {
			groupsSeen[group] = true
			groups = append(groups, map[string]string{"name": group})
		}
		status := 1
		if monitored {
			status = 0
		}
		host := zabbixExportTarget{
			Host:          zabbixTechnicalName(d.IpAddress, used),
			Name:          displayName(d),
			Status:        status,
			Groups:        []map[string]string{{"name": group}},
			InventoryMode: 0, // MANUAL
			Tags: []map[string]string{
				{"tag": "steward", "value": ""},
				{"tag": "network", "value": orDefault(netNameFor(d.NetworkID, netName), "unassigned")},
			},
		}
		if d.Type != "" && d.Type != "unknown" {
			host.Tags = append(host.Tags, map[string]string{"tag": "device_type", "value": d.Type})
		}
		host.Interfaces = []map[string]any{{
			"default": 1,
			"type":    1, // ZABBIX agent
			"useip":   1,
			"ip":      d.IpAddress,
			"dns":     "",
			"port":    "10050",
		}}
		hosts = append(hosts, host)
	}

	payload := map[string]any{
		"zabbix_export": map[string]any{
			"version": "6.0",
			"date":    time.Now().UTC().Format(time.RFC3339),
			"groups":  groups,
			"hosts":   hosts,
		},
	}
	w.Header().Set("Content-Type", "application/json")
	_, disposition := exportHeaders("json", "zabbix-hosts")
	w.Header().Set("Content-Disposition", disposition)
	_ = json.NewEncoder(w).Encode(payload)
}

// ExportNetBox handles GET /api/v1/exports/netbox — NetBox IP-address bulk
// import. format=csv (default) targets the UI bulk-import (Data → IP
// Addresses → Import); format=json emits pynetbox-ready POST bodies for
// /api/ipam/ip-addresses/. The prefix length is required by NetBox and is
// taken from the owning network's CIDR (/32 when unassigned).
func (h *ExportCenterHandler) ExportNetBox(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		Error(w, http.StatusBadRequest, "unsupported export format, use csv or json")
		return
	}
	devices, ok := h.devicesForExport(w, r)
	if !ok {
		return
	}
	netName := h.networkNames(r.Context())
	netCidr := h.networkCidrs(r.Context())

	type nbRow struct {
		Address     string   `json:"address"`
		DNSName     string   `json:"dns_name,omitempty"`
		Status      string   `json:"status"`
		Description string   `json:"description"`
		Tags        []string `json:"tags,omitempty"`
	}
	rows := make([]nbRow, 0, len(devices))
	for _, d := range devices {
		rows = append(rows, nbRow{
			Address:     netboxAddress(d.IpAddress, netCidrFor(d.NetworkID, netCidr)),
			DNSName:     netboxDNSName(displayName(d)),
			Status:      "active",
			Description: truncate(netboxDescribe(d, netName), 200),
			Tags:        []string{"steward"},
		})
	}

	if format == "json" {
		w.Header().Set("Content-Type", "application/json")
		_, disposition := exportHeaders("json", "netbox-ip-addresses")
		w.Header().Set("Content-Disposition", disposition)
		_ = json.NewEncoder(w).Encode(rows)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	_, disposition := exportHeaders("csv", "netbox-ip-addresses")
	w.Header().Set("Content-Disposition", disposition)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"address", "dns_name", "status", "description", "tags"})
	for _, row := range rows {
		_ = cw.Write([]string{row.Address, row.DNSName, row.Status, row.Description, strings.Join(row.Tags, ",")})
	}
	cw.Flush()
}

// ---- shared helpers ----

// devicesForExport resolves the common filter set (status/network_id) and
// loads the selected devices; writes the error itself when loading fails.
func (h *ExportCenterHandler) devicesForExport(w http.ResponseWriter, r *http.Request) ([]db.Device, bool) {
	devices, err := h.listDevices(r.Context(), r.URL.Query().Get("status"), parseOptionalID(r.URL.Query().Get("network_id")))
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list devices")
		return nil, false
	}
	return devices, true
}

// listDevices loads the inventory (10k cap, same as the SD endpoint) with the
// optional status filter pushed to SQL and the network filter applied in Go.
func (h *ExportCenterHandler) listDevices(ctx context.Context, status string, networkID int64) ([]db.Device, error) {
	if status != "online" && status != "offline" {
		status = ""
	}
	devices, err := h.queries.ListDevices(ctx, db.ListDevicesParams{
		Column1: "",
		Status:  status,
		Column3: "",
		Type:    "",
		Limit:   10000,
		Offset:  0,
	})
	if err != nil {
		return nil, err
	}
	if networkID > 0 {
		filtered := devices[:0]
		for _, d := range devices {
			if d.NetworkID != nil && *d.NetworkID == networkID {
				filtered = append(filtered, d)
			}
		}
		devices = filtered
	}
	return devices, nil
}

// listScanResults wraps the alive-sentinel trick sd.go uses (Column5=-1
// disables the alive clause so zero-value Alive doesn't restrict to dead).
func (h *ExportCenterHandler) listScanResults(ctx context.Context) ([]db.ScanResult, error) {
	return h.queries.ListScanResults(ctx, db.ListScanResultsParams{
		Column1: 0,
		TaskID:  0,
		Column3: "",
		Ip:      "",
		Column5: -1,
		Alive:   0,
		Limit:   10000,
		Offset:  0,
	})
}

// exporterCounts returns (confirmed, detected-candidates) for the overview
// badges: confirmed = registered devices with an exporter URL; candidates =
// scan-detected IPs whose device row carries no URL yet.
func (h *ExportCenterHandler) exporterCounts(ctx context.Context, devices []db.Device) (confirmed, detected int64) {
	byIP := map[string]db.Device{}
	for _, d := range devices {
		if d.IpAddress == "" {
			continue
		}
		if _, ok := byIP[d.IpAddress]; !ok {
			byIP[d.IpAddress] = d
		}
		if d.NodeExporterUrl != "" {
			confirmed++
		}
	}
	results, err := h.listScanResults(ctx)
	if err != nil {
		return confirmed, 0
	}
	seen := map[string]bool{}
	for _, res := range results {
		if res.NodeExporterDetected != 1 || seen[res.Ip] {
			continue
		}
		seen[res.Ip] = true
		if d, ok := byIP[res.Ip]; !ok || d.NodeExporterUrl == "" {
			detected++
		}
	}
	return confirmed, detected
}

func (h *ExportCenterHandler) networkNames(ctx context.Context) map[int64]string {
	names := map[int64]string{}
	if nets, err := h.queries.ListNetworks(ctx); err == nil {
		for _, n := range nets {
			names[n.ID] = n.Name
		}
	}
	return names
}

func (h *ExportCenterHandler) networkCidrs(ctx context.Context) map[int64]string {
	cidrs := map[int64]string{}
	if nets, err := h.queries.ListNetworks(ctx); err == nil {
		for _, n := range nets {
			if n.Cidr != nil {
				cidrs[n.ID] = *n.Cidr
			}
		}
	}
	return cidrs
}

// ---- pure formatting helpers (unit-tested) ----

// displayName prefers the user-curated name, then the scan-resolved hostname,
// then the IP.
func displayName(d db.Device) string {
	if d.Name != "" {
		return d.Name
	}
	if d.ScanHostname != nil && *d.ScanHostname != "" {
		return *d.ScanHostname
	}
	return d.IpAddress
}

func describeDevice(d db.Device, netName map[int64]string) string {
	parts := []string{}
	if d.Brand != "" || d.Model != "" {
		parts = append(parts, strings.TrimSpace(d.Brand+" "+d.Model))
	}
	if d.Type != "" {
		parts = append(parts, d.Type)
	}
	parts = append(parts, d.Status)
	if name := netNameFor(d.NetworkID, netName); name != "" {
		parts = append(parts, "network: "+name)
	}
	return strings.Join(parts, " · ")
}

func netNameFor(networkID *int64, netName map[int64]string) string {
	if networkID == nil {
		return ""
	}
	return netName[*networkID]
}

func netCidrFor(networkID *int64, netCidr map[int64]string) string {
	if networkID == nil {
		return ""
	}
	return netCidr[*networkID]
}

// sshUserFor resolves the User line source for one device: the linked SSH
// credential's username wins, the ?user= query param is the fallback.
func sshUserFor(d db.Device, credUsers map[int64]string, fallback string) string {
	if d.SshCredentialID != nil {
		if u := credUsers[*d.SshCredentialID]; u != "" {
			return u
		}
	}
	return fallback
}

// sshPortOf parses the detected_services JSON string and returns the TCP port
// of the first ssh-named service (0 when SSH was not detected).
func sshPortOf(servicesJSON string) int {
	if servicesJSON == "" {
		return 0
	}
	var svcs []struct {
		Port     int    `json:"port"`
		Name     string `json:"name"`
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal([]byte(servicesJSON), &svcs); err != nil {
		return 0
	}
	for _, s := range svcs {
		if s.Protocol == "tcp" && (strings.EqualFold(s.Name, "ssh") || strings.Contains(strings.ToLower(s.Name), "ssh")) {
			return s.Port
		}
	}
	return 0
}

var sshAliasUnsafe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// sshAlias builds a collision-free Host alias from the display name, falling
// back to the dashed IP when the name is missing or already taken.
func sshAlias(name, ip string, used map[string]bool) string {
	alias := sshAliasUnsafe.ReplaceAllString(strings.TrimSpace(name), "-")
	alias = strings.Trim(alias, "-.")
	if alias == "" || used[alias] {
		alias = strings.ReplaceAll(ip, ".", "-")
		if used[alias] {
			alias += "-" + strconv.Itoa(len(used)+1)
		}
	}
	used[alias] = true
	return alias
}

// zabbixTechnicalName builds the unique host technical name: the dashed IP is
// always unique per inventory, so it doubles as the collision fallback.
func zabbixTechnicalName(ip string, used map[string]bool) string {
	name := "steward-" + strings.ReplaceAll(ip, ".", "-")
	if used[name] {
		name += "-" + strconv.Itoa(len(used)+1)
	}
	used[name] = true
	return name
}

// netboxAddress appends the owning network's prefix length (NetBox requires
// one); unassigned devices fall back to /32.
func netboxAddress(ip, cidr string) string {
	if i := strings.Index(cidr, "/"); i > 0 {
		return ip + cidr[i:]
	}
	return ip + "/32"
}

// netboxDNSName maps the display name into NetBox's dns_name only when it is
// actually name-shaped: a bare IP is not a DNS name, so unnamed devices
// (whose display name falls back to the address) get an empty field instead.
func netboxDNSName(name string) string {
	if net.ParseIP(name) != nil {
		return ""
	}
	return name
}

func netboxDescribe(d db.Device, netName map[int64]string) string {
	parts := []string{displayName(d)}
	if d.Brand != "" || d.Model != "" {
		parts = append(parts, strings.TrimSpace(d.Brand+" "+d.Model))
	}
	if d.Type != "" && d.Type != "unknown" {
		parts = append(parts, d.Type)
	}
	parts = append(parts, "status:"+d.Status)
	if name := netNameFor(d.NetworkID, netName); name != "" {
		parts = append(parts, "network:"+name)
	}
	parts = append(parts, "via mibee-steward")
	return strings.Join(parts, " · ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// parseOptionalID parses an optional positive integer query param (0 when
// absent or malformed).
func parseOptionalID(s string) int64 {
	if s == "" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}
