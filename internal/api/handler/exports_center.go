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

	"mibee-steward/internal/authz/scopeql"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
)

// ExportCenterHandler serves the export & integration center: the management
// surface around the public Prometheus SD endpoint (see sd.go) plus the
// one-shot config exports and the artifact registry (see exports_artifacts.go)
// built from the device inventory.
//
// Reads (overview/candidates/formats) expose the same inventory the devices
// list already shows; writes (confirm) touch exactly one device column. Every
// surface is additionally network-scoped (#138): the routes run behind
// middleware.NetworkScope and every query here ANDs the caller's scope
// predicate, so a closed-mode viewer exports only their granted networks'
// inventory. The whole surface rides the existing dashboard read/manage
// capabilities — no new role-matrix entry.
type ExportCenterHandler struct {
	queries *db.Queries
	// devices is the filtered-list repository (dynamic filters + scope clause).
	devices *service.DeviceRepository
	// dbConn backs the SSH-credential username lookup (raw SQL like the
	// config-backup sweep — ssh_credentials has no sqlc queries yet). Usernames
	// are not secret (the API response exposes them); secrets never leave the
	// store. May be nil (tests), which just skips the User enrichment.
	dbConn *sql.DB
}

// NewExportCenterHandler creates the handler.
func NewExportCenterHandler(dbtx db.DBTX, dbConn *sql.DB) *ExportCenterHandler {
	return &ExportCenterHandler{
		queries: db.New(dbtx),
		devices: service.NewDeviceRepository(dbtx),
		dbConn:  dbConn,
	}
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

// exportFilter is the shared query surface for the export-center exports:
// status/network/search (the inventory filter) plus per-artifact options.
type exportFilter struct {
	status    string
	networkID int64
	search    string
	// zabbix options
	version   string // "6.0" | "7.0"
	monitored bool
	// ssh options
	sshOnly bool
	sshUser string
}

// parseExportFilter reads the shared filter params from a query. The zabbix
// version param is validated here so a bad value is a 400, never a silently
// wrong schema.
func parseExportFilter(q map[string]string) (exportFilter, error) {
	f := exportFilter{
		status:    q["status"],
		search:    q["search"],
		networkID: parseOptionalID(q["network_id"]),
	}
	if f.status != "online" && f.status != "offline" {
		f.status = ""
	}
	switch q["version"] {
	case "", "6.0", "6", "6.x":
		f.version = "6.0"
	case "7.0", "7", "7.x":
		f.version = "7.0"
	default:
		return f, errors.New("unsupported zabbix version, use 6.0 or 7.0")
	}
	f.monitored = q["monitored"] == "1"
	f.sshOnly = q["ssh_only"] == "1"
	f.sshUser = q["user"]
	return f, nil
}

// filterFromRequest parses the shared filter from r's query (map indirection
// keeps parseExportFilter unit-testable).
func filterFromRequest(r *http.Request) (exportFilter, error) {
	q := r.URL.Query()
	return parseExportFilter(map[string]string{
		"status":     q.Get("status"),
		"network_id": q.Get("network_id"),
		"search":     q.Get("search"),
		"version":    q.Get("version"),
		"monitored":  q.Get("monitored"),
		"ssh_only":   q.Get("ssh_only"),
		"user":       q.Get("user"),
	})
}

// toDeviceFilter maps the export filter onto the DeviceFilter the repository
// understands. Archived="all": the export center serves the whole inventory
// (the devices page default view only shows the active library; exporting
// exactly "what the page shows" is that page's own /devices/export with its
// filters).
func (f exportFilter) toDeviceFilter(scope domain.Scope, limit int64) domain.DeviceFilter {
	df := domain.DeviceFilter{
		Status:   f.status,
		Search:   f.search,
		SortBy:   "id",
		Order:    "asc",
		Archived: "all",
		Limit:    limit,
		Offset:   0,
	}
	if f.networkID > 0 {
		id := f.networkID
		df.NetworkID = &id
	}
	if !scope.IsGlobal() {
		df.ScopeRestricted = true
		df.ScopeNetworkIDs = scope.NetworkIDs
	}
	return df
}

// GetOverview handles GET /api/v1/exports/overview.
func (h *ExportCenterHandler) GetOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scope := domain.ScopeFromContext(ctx)
	devices, err := h.listDevices(ctx, scope, exportFilter{})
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

	nets, err := h.listNetworks(ctx, scope)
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
// Optional ?search= narrows by IP/name/network, ?limit=&offset= page the
// result (default 200 — the list is usually short); the response carries the
// unfiltered total so the UI can paginate.
func (h *ExportCenterHandler) ListCandidates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	scope := domain.ScopeFromContext(ctx)
	q := r.URL.Query()
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	limit := int64(200)
	if v, err := strconv.ParseInt(q.Get("limit"), 10, 64); err == nil && v > 0 && v <= 1000 {
		limit = v
	}
	offset := int64(0)
	if v, err := strconv.ParseInt(q.Get("offset"), 10, 64); err == nil && v > 0 {
		offset = v
	}

	devices, err := h.listDevices(ctx, scope, exportFilter{})
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	netName := h.scopedNetworkNames(ctx, scope)

	byIP := map[string]db.Device{}
	for _, d := range devices {
		if d.IpAddress != "" {
			if _, ok := byIP[d.IpAddress]; !ok {
				byIP[d.IpAddress] = d
			}
		}
	}

	results, err := h.listScanResults(ctx, scope)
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

	all := make([]exporterCandidate, 0, len(latest))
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
		d, hasDevice := byIP[ip]
		if hasDevice {
			c.DeviceID = &d.ID
			c.DeviceName = d.Name
			if d.NetworkID != nil {
				c.NetworkName = netName[*d.NetworkID]
			}
		}
		if search != "" &&
			!strings.Contains(strings.ToLower(ip), search) &&
			!strings.Contains(strings.ToLower(c.DeviceName), search) &&
			!strings.Contains(strings.ToLower(c.NetworkName), search) {
			continue
		}
		all = append(all, c)
	}

	total := int64(len(all))
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	JSON(w, http.StatusOK, map[string]any{"candidates": all[offset:end], "total": total})
}

// confirmExporterRequest is the Post ConfirmExporter body. URL is optional —
// empty falls back to http://<ip>:9100 (normalized). A candidate URL (from the
// detected scan result) is accepted and persisted normalized.
type confirmExporterRequest struct {
	IP  string `json:"ip"`
	URL string `json:"url"`
}

// ConfirmExporter handles POST /api/v1/exports/exporters/confirm — promotes a
// detected endpoint to a confirmed one by writing devices.node_exporter_url
// (the same column the scanner cascade and /sd?kind=node_exporter read).
// Requires the device to be registered; unregistered IPs are rejected with a
// hint (auto-creating inventory from a probe result is a user decision).
// Out-of-scope devices (closed mode) are 404 like unregistered ones, and the
// URL is persisted NORMALIZED (scheme://host:port/metrics), never the raw
// client string — the stored column is the scrape source of truth.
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
	scope := domain.ScopeFromContext(ctx)
	device, err := h.queries.GetDeviceByIP(ctx, req.IP)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			Error(w, http.StatusNotFound, "no registered device on this IP — create it first (POST /api/v1/devices)")
			return
		}
		Error(w, http.StatusInternalServerError, "failed to look up device")
		return
	}
	// Object-level scope (#138): out-of-scope devices are indistinguishable
	// from absent ones.
	if !scope.IsGlobal() && (device.NetworkID == nil || !scope.AllowsNetwork(*device.NetworkID)) {
		Error(w, http.StatusNotFound, "no registered device on this IP — create it first (POST /api/v1/devices)")
		return
	}
	addr, scheme, path := service.NormalizeExporterAddress(strings.TrimSpace(req.URL), "")
	if addr == "" && strings.TrimSpace(req.URL) == "" {
		// No URL supplied: fall back to the device's own address.
		addr, scheme, path = service.NormalizeExporterAddress("", device.IpAddress)
	}
	if addr == "" {
		Error(w, http.StatusBadRequest, "invalid exporter url")
		return
	}
	normalized := scheme + "://" + addr + path
	if err := h.queries.SetDeviceExporterURL(ctx, db.SetDeviceExporterURLParams{NodeExporterUrl: normalized, ID: device.ID}); err != nil {
		Error(w, http.StatusInternalServerError, "failed to confirm exporter")
		return
	}
	JSON(w, http.StatusOK, map[string]any{
		"device": map[string]any{
			"id":                device.ID,
			"name":              device.Name,
			"ip_address":        device.IpAddress,
			"node_exporter_url": normalized,
		},
	})
}

// ---- shared snapshot plumbing (legacy routes + artifact registry) ----

// snapshotFor resolves the shared filter + scope, loads the inventory snapshot
// (devices, networks, scan results, topology edges) and writes the error
// itself on failure. ok=false means the caller must stop.
func (h *ExportCenterHandler) snapshotFor(w http.ResponseWriter, r *http.Request) (*exportSnapshot, exportFilter, bool) {
	f, err := filterFromRequest(r)
	if err != nil {
		Error(w, http.StatusBadRequest, err.Error())
		return nil, f, false
	}
	snap, err := h.buildSnapshot(r.Context(), domain.ScopeFromContext(r.Context()), f)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to build export snapshot")
		return nil, f, false
	}
	return snap, f, true
}

// ExportSSHConfig handles GET /api/v1/exports/ssh-config — one Host block per
// selected device. HostName/Port come from the inventory; User prefers the
// device's linked SSH credential (username only — secrets never leave the
// store) and falls back to the ?user= query param; IdentityFile stays
// operator-owned.
func (h *ExportCenterHandler) ExportSSHConfig(w http.ResponseWriter, r *http.Request) {
	snap, f, ok := h.snapshotFor(w, r)
	if !ok {
		return
	}
	body := sshConfigContent(snap, f.sshOnly, f.sshUser)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ssh-config"`)
	_, _ = w.Write([]byte(body))
}

// ExportZabbix handles GET /api/v1/exports/zabbix — Zabbix 6.x/7.x
// Data-collection import JSON (host groups per network + hosts with one agent
// interface each), version-selected via ?version=6.0|7.0 (6.0 default).
// Import via UI: Data collection → Hosts → Import, tick "Create new"/"Update
// existing".
func (h *ExportCenterHandler) ExportZabbix(w http.ResponseWriter, r *http.Request) {
	snap, f, ok := h.snapshotFor(w, r)
	if !ok {
		return
	}
	payload := zabbixPayload(snap, f.version, f.monitored)
	w.Header().Set("Content-Type", "application/json")
	_, disposition := exportHeaders("json", "zabbix-hosts")
	w.Header().Set("Content-Disposition", disposition)
	_ = json.NewEncoder(w).Encode(payload)
}

// ExportNetBox handles GET /api/v1/exports/netbox — NetBox IP-address bulk
// import. format=csv (default) targets the UI bulk-import (Data → IP
// Addresses → Import); format=json emits pynetbox-ready POST bodies for
// /api/ipam/ip-addresses/. The prefix length is required by NetBox and is
// taken from the owning network's CIDR (/32 IPv4, /128 IPv6 when unassigned).
func (h *ExportCenterHandler) ExportNetBox(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		Error(w, http.StatusBadRequest, "unsupported export format, use csv or json")
		return
	}
	snap, _, ok := h.snapshotFor(w, r)
	if !ok {
		return
	}
	rows := netboxIPRows(snap)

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

// ---- scoped data access ----

// listDevices loads the inventory snapshot with the shared filter + network
// scope pushed into the filtered-list query (the device page's own query, so
// exports always match what a scoped caller can see).
func (h *ExportCenterHandler) listDevices(ctx context.Context, scope domain.Scope, f exportFilter) ([]db.Device, error) {
	rows, err := h.devices.ListFiltered(ctx, f.toDeviceFilter(scope, 10000))
	if err != nil {
		return nil, err
	}
	out := make([]db.Device, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Device)
	}
	return out, nil
}

// listNetworks returns the networks visible to the scope.
func (h *ExportCenterHandler) listNetworks(ctx context.Context, scope domain.Scope) ([]db.Network, error) {
	nets, err := h.queries.ListNetworks(ctx)
	if err != nil {
		return nil, err
	}
	if scope.IsGlobal() {
		return nets, nil
	}
	out := make([]db.Network, 0, len(nets))
	for _, n := range nets {
		if scope.AllowsNetwork(n.ID) {
			out = append(out, n)
		}
	}
	return out, nil
}

// listScanResults loads scan results (10k cap) with the scope applied through
// scan_tasks.network_id — scan results have no network of their own (#138 2c).
func (h *ExportCenterHandler) listScanResults(ctx context.Context, scope domain.Scope) ([]db.ScanResult, error) {
	if scope.IsGlobal() {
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
	if h.dbConn == nil {
		return nil, errors.New("scope-restricted scan results require a raw connection")
	}
	pred, args := scopeql.NetworkPredicate(scope, "t")
	args = append(args, 10000, 0)
	rows, err := h.dbConn.QueryContext(ctx,
		`SELECT r.id, r.task_id, r.run_id, r.ip, r.alive, r.rtt_ms, r.ports, r.services, r.snmp_data,
			r.prometheus_detected, r.prometheus_url, r.node_exporter_detected, r.node_exporter_url, r.node_exporter_data, r.scanned_at
		FROM scan_results r JOIN scan_tasks t ON r.task_id = t.id
		WHERE `+pred+` ORDER BY r.id LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []db.ScanResult{}
	for rows.Next() {
		var i db.ScanResult
		if err := rows.Scan(
			&i.ID, &i.TaskID, &i.RunID, &i.Ip, &i.Alive, &i.RttMs, &i.Ports, &i.Services,
			&i.SnmpData, &i.PrometheusDetected, &i.PrometheusUrl, &i.NodeExporterDetected,
			&i.NodeExporterUrl, &i.NodeExporterData, &i.ScannedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// scopedNetworkNames is networkNames restricted to the scope.
func (h *ExportCenterHandler) scopedNetworkNames(ctx context.Context, scope domain.Scope) map[int64]string {
	names := map[int64]string{}
	if nets, err := h.listNetworks(ctx, scope); err == nil {
		for _, n := range nets {
			names[n.ID] = n.Name
		}
	}
	return names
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
	results, err := h.listScanResults(ctx, domain.ScopeFromContext(ctx))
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
// of the first ssh-named service (0 when SSH was not detected). The protocol
// match is case-insensitive: scanner payloads carry both "tcp" and "TCP".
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
		if strings.EqualFold(s.Protocol, "tcp") && (strings.EqualFold(s.Name, "ssh") || strings.Contains(strings.ToLower(s.Name), "ssh")) {
			return s.Port
		}
	}
	return 0
}

var sshAliasUnsafe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

// ipSlug renders an IP as an identifier-safe slug: dots and colons become
// dashes, so IPv4 AND IPv6 addresses (whose colons are illegal in SSH host
// aliases and awkward in Zabbix technical names) collapse to one stable form.
func ipSlug(ip string) string {
	return strings.NewReplacer(".", "-", ":", "-").Replace(strings.TrimSpace(ip))
}

// sshAlias builds a collision-free Host alias from the display name, falling
// back to the IP slug when the name is missing, emptied by sanitization, or
// already taken.
func sshAlias(name, ip string, used map[string]bool) string {
	alias := sshAliasUnsafe.ReplaceAllString(strings.TrimSpace(name), "-")
	alias = strings.Trim(alias, "-.")
	if alias == "" || used[alias] {
		alias = ipSlug(ip)
		if used[alias] {
			alias += "-" + strconv.Itoa(len(used)+1)
		}
	}
	used[alias] = true
	return alias
}

// zabbixTechnicalName builds the unique host technical name: the IP slug is
// always unique per inventory, so it doubles as the collision fallback.
func zabbixTechnicalName(ip string, used map[string]bool) string {
	name := "steward-" + ipSlug(ip)
	if used[name] {
		name += "-" + strconv.Itoa(len(used)+1)
	}
	used[name] = true
	return name
}

// netboxAddress appends the owning network's prefix length (NetBox requires
// one); unassigned devices fall back to /32 for IPv4 and /128 for IPv6 — a
// bare IPv6 host must not inherit an IPv4 mask.
func netboxAddress(ip, cidr string) string {
	fallback := "/32"
	if strings.Contains(ip, ":") {
		fallback = "/128"
	}
	if i := strings.Index(cidr, "/"); i > 0 {
		return ip + cidr[i:]
	}
	return ip + fallback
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

// truncate cuts s to at most n RUNES (never bytes): a multibyte CJK name must
// not be split mid-rune into invalid UTF-8, which used to corrupt CSV cells.
// The ellipsis counts as one rune, so the result is always ≤ n runes.
func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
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
