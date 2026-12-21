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
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
)

// SDTarget represents a single Prometheus HTTP Service Discovery target.
type SDTarget struct {
	Targets []string          `json:"targets"`
	Labels  map[string]string `json:"labels"`
}

// SDKindNodeExporter is the /sd?kind= value restricting output to scrapeable
// node_exporter targets (see buildNodeExporterTargets). Any other value
// (including empty) keeps the historical mixed output unchanged.
const SDKindNodeExporter = "node_exporter"

// SDHandler serves Prometheus HTTP Service Discovery endpoints.
type SDHandler struct {
	queries    *db.Queries
	systemRepo *service.DeviceSystemRepository
}

// NewSDHandler creates a new SDHandler.
func NewSDHandler(dbtx db.DBTX, systemRepo *service.DeviceSystemRepository) *SDHandler {
	return &SDHandler{queries: db.New(dbtx), systemRepo: systemRepo}
}

// ServeHTTP handles GET /sd, returns Prometheus HTTP SD JSON.
// kind=node_exporter restricts output to confirmed node_exporter endpoints
// (devices.node_exporter_url ∪ scan_results.node_exporter_detected) rendered
// as directly-scrapeable targets (host:port + __scheme__/__metrics_path__
// labels, honored by Prometheus and vmagent without relabel rules). Any other
// kind — or none — returns the historical mixed output unchanged.
func (h *SDHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	statusFilter := r.URL.Query().Get("status")
	kind := r.URL.Query().Get("kind")

	// Load the network registry once so each target can carry a `network`/`site`
	// label. In a multi-LAN center these labels let Prometheus scrape configs
	// route/relabel per network; without them two LANs' targets are
	// indistinguishable (and the scanner-target dedup below would collapse them).
	nets, _ := h.queries.ListNetworks(ctx)
	netName := map[int64]string{}
	netSite := map[int64]string{}
	for _, n := range nets {
		netName[n.ID] = n.Name
		if n.Site != nil {
			netSite[n.ID] = *n.Site
		}
	}

	// List all devices (no filter on type, large limit to get all).
	devices, err := h.queries.ListDevices(ctx, db.ListDevicesParams{
		Column1: "",
		Status:  statusFilter,
		Column3: "",
		Type:    "",
		Limit:   10000,
		Offset:  0,
	})
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list devices")
		return
	}

	// Node-exporter kind: dedicated scrapeable-target path, then stop — none of
	// the heartbeat/system/prometheus-detected sources below apply.
	if kind == SDKindNodeExporter {
		targets := h.buildNodeExporterTargets(ctx, devices, netName, netSite)
		writeSDResponse(w, targets)
		return
	}

	targets := make([]SDTarget, 0)

	for _, d := range devices {
		// Only include devices with heartbeat configs.
		configs, err := h.queries.ListHeartbeatConfigsByDevice(ctx, d.ID)
		if err != nil || len(configs) == 0 {
			continue
		}

		// Build one SD target per heartbeat config for this device.
		for _, cfg := range configs {
			// Build target address: use device IP + target port/path from config.
			// For HTTP/TCP methods, the target field typically contains the full address.
			// For ICMP/SNMP, we use the IP directly.
			addr := buildSDAddress(d.IpAddress, cfg.Target, cfg.Method)
			if addr == "" {
				continue
			}

			t := SDTarget{
				Targets: []string{addr},
				Labels: map[string]string{
					"device_name": d.Name,
					"device_type": d.Type,
					"location":    d.Location,
				},
			}
			applyNetworkLabels(t.Labels, netName, netSite, d.NetworkID)
			targets = append(targets, t)
		}
	}

	// Also include device systems with metrics enabled
	if h.systemRepo != nil {
		systemRows, err := h.systemRepo.ListForSD(ctx)
		if err != nil {
			slog.Warn("failed to list device systems for SD", "error", err)
		} else {
			for _, sys := range systemRows {
				if sys.MetricsUrl == "" {
					continue
				}
				t := SDTarget{
					Targets: []string{sys.MetricsUrl},
					Labels: map[string]string{
						"device_name": sys.DeviceName,
						"system_name": sys.Name,
						"category":    sys.Category,
						"device_type": sys.DeviceType,
						"location":    sys.DeviceLocation,
					},
				}
				targets = append(targets, t)
			}
		}
	}
	// Include scanner-discovered devices with prometheus_detected=1.
	scannerTargets := BuildScannerTargets(ctx, h.queries)
	targets = append(targets, scannerTargets...)

	writeSDResponse(w, targets)
}

// writeSDResponse encodes the SD target list as the HTTP SD JSON body.
func writeSDResponse(w http.ResponseWriter, targets []SDTarget) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(targets); err != nil {
		Error(w, http.StatusInternalServerError, "failed to encode response")
	}
}

// applyNetworkLabels stamps the network/site labels onto a target from the
// preloaded network registry (no-op when the device has no network binding).
func applyNetworkLabels(labels map[string]string, netName, netSite map[int64]string, networkID *int64) {
	if networkID == nil {
		return
	}
	if name := netName[*networkID]; name != "" {
		labels["network"] = name
	}
	if site := netSite[*networkID]; site != "" {
		labels["site"] = site
	}
}

// buildNodeExporterTargets renders the kind=node_exporter view: one SD target
// per unique scrapeable node_exporter endpoint, from registered devices
// (devices.node_exporter_url — only devices the scanner CONFIRMED carry an
// exporter) plus scan results (node_exporter_detected=1). Registered rows win
// the dedup: their labels are owner-curated (name/type/location), scanner-only
// rows are enriched from the already-loaded device list (no per-row lookup).
//
// The dedup key is the scrapeable host:port address (the identity Prometheus
// uses for one target): two entries on the same address with different
// scheme/path cannot coexist as distinct scrape targets, so the registered
// device row intentionally wins.
//
// Each target carries __scheme__ + __metrics_path__ so a Prometheus/vmagent
// http_sd_config needs NO relabel rules:
//
//	http_sd_configs:
//	  - url: http://steward:8080/sd?kind=node_exporter
func (h *SDHandler) buildNodeExporterTargets(ctx context.Context, devices []db.Device, netName, netSite map[int64]string) []SDTarget {
	targets := make([]SDTarget, 0)
	seen := make(map[string]bool)

	// Registered devices first (stable id order, richer labels).
	for _, d := range devices {
		if d.NodeExporterUrl == "" {
			continue
		}
		addr, scheme, path := service.NormalizeExporterAddress(d.NodeExporterUrl, "")
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		labels := map[string]string{
			"device_name":      d.Name,
			"device_type":      d.Type,
			"location":         d.Location,
			"source":           "device",
			"__scheme__":       scheme,
			"__metrics_path__": path,
		}
		applyNetworkLabels(labels, netName, netSite, d.NetworkID)
		targets = append(targets, SDTarget{Targets: []string{addr}, Labels: labels})
	}

	// Scanner-discovered exporters not already covered by a registered device.
	// Column5=-1 disables the alive filter (sentinel: ? < 0 ⇒ no clause), the
	// same trick BuildScannerTargets uses.
	results, err := h.queries.ListScanResults(ctx, db.ListScanResultsParams{
		Column1: 0,
		TaskID:  0,
		Column3: "",
		Ip:      "",
		Column5: -1,
		Alive:   0,
		Limit:   10000,
		Offset:  0,
	})
	if err != nil {
		slog.Warn("failed to list scan results for node_exporter SD", "error", err)
		return targets
	}

	// Index registered devices by IP once instead of calling GetDeviceByIP per
	// scan result (N+1). The loaded list is already status-filtered; that only
	// affects enrichment, never whether a scanner row is emitted.
	byIP := make(map[string]db.Device, len(devices))
	for _, d := range devices {
		if d.IpAddress == "" {
			continue
		}
		if _, ok := byIP[d.IpAddress]; !ok {
			byIP[d.IpAddress] = d
		}
	}

	for _, r := range results {
		if r.NodeExporterDetected != 1 {
			continue
		}
		// Detected but URL never stored → fall back to the exporter default port.
		addr, scheme, path := service.NormalizeExporterAddress(r.NodeExporterUrl, r.Ip+":"+service.DefaultExporterPort)
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		labels := map[string]string{
			"source":            "scanner",
			"__scheme__":        scheme,
			"__metrics_path__":  path,
			"has_node_exporter": "true",
		}
		// Best-effort enrichment from a registered device on the same IP.
		if device, ok := byIP[r.Ip]; ok {
			if device.Name != "" {
				labels["device_name"] = device.Name
			}
			if device.Type != "" {
				labels["device_type"] = device.Type
			}
			applyNetworkLabels(labels, netName, netSite, device.NetworkID)
		}
		targets = append(targets, SDTarget{Targets: []string{addr}, Labels: labels})
	}
	return targets
}

// buildSDAddress constructs the target address for Prometheus SD.
func buildSDAddress(ip, target, method string) string {
	// If target already looks like host:port, use it directly.
	if target != "" && (method == "http" || method == "tcp") {
		return target
	}
	// For ICMP/SNMP or empty target, fall back to the device IP.
	if ip != "" {
		return ip
	}
	return target
}

// MergeLabels combines three label layers with priority: perDevice > dynamic > static.
func MergeLabels(static, dynamic, perDevice map[string]string) map[string]string {
	result := make(map[string]string)
	for k, v := range static {
		result[k] = v
	}
	for k, v := range dynamic {
		result[k] = v
	}
	for k, v := range perDevice {
		result[k] = v
	}
	return result
}

// ParseJSONLabels parses a JSON string into a map[string]string.
// Returns nil (not an error) for empty or invalid JSON.
func ParseJSONLabels(s string) map[string]string {
	if s == "" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return nil
	}
	return m
}

// ExtractDiscoveredServices parses the services JSON string and returns
// a comma-separated list of service names (e.g., "ssh,http,prometheus").
func ExtractDiscoveredServices(servicesJSON string) string {
	if servicesJSON == "" {
		return ""
	}
	var infos []struct {
		Service string `json:"service"`
	}
	if err := json.Unmarshal([]byte(servicesJSON), &infos); err != nil {
		return ""
	}
	var names []string
	for _, info := range infos {
		if info.Service != "" {
			names = append(names, info.Service)
		}
	}
	return strings.Join(names, ",")
}

// BuildScannerTargets queries scan_results for prometheus_detected=1 devices
// and builds SDTargets with 3-layer merged labels.
func BuildScannerTargets(ctx context.Context, queries *db.Queries) []SDTarget {
	// Get all scan results, filter prometheus_detected=1 in Go
	// (no dedicated sqlc query for this filter). Column5=-1 disables the alive
	// filter (sentinel: ? < 0 ⇒ no clause), without it the zero-value Alive
	// field would silently restrict to dead hosts only.
	results, err := queries.ListScanResults(ctx, db.ListScanResultsParams{
		Column1: 0, // no task filter
		TaskID:  0,
		Column3: "", // no IP filter
		Ip:      "",
		Column5: -1, // no alive filter
		Alive:   0,
		Limit:   10000,
		Offset:  0,
	})
	if err != nil {
		slog.Warn("failed to list scan results for SD", "error", err)
		return nil
	}

	// Deduplicate by IP, keeping latest result per IP.
	seen := make(map[string]db.ScanResult)
	for _, r := range results {
		if r.PrometheusDetected != 1 {
			continue
		}
		if _, exists := seen[r.Ip]; !exists {
			seen[r.Ip] = r
		}
	}

	targets := make([]SDTarget, 0, len(seen))
	for ip, result := range seen {
		// Determine target address from prometheus_url or fall back to IP.
		addr := result.PrometheusUrl
		if addr == "" {
			// Try to extract port from ports JSON.
			addr = ip
		}

		// Layer 1: static labels from scan_task global_labels.
		var staticLabels map[string]string
		taskName := ""
		task, taskErr := queries.GetScanTask(ctx, result.TaskID)
		if taskErr != nil {
			slog.Warn("failed to get scan task for SD labels", "task_id", result.TaskID, "error", taskErr)
		} else {
			staticLabels = ParseJSONLabels(task.GlobalLabels)
			taskName = task.Name
		}

		// Layer 2: dynamic labels from scan data.
		dynamicLabels := map[string]string{
			"scan_task_name": taskName,
			"source":         "scanner",
		}
		if result.NodeExporterDetected == 1 {
			dynamicLabels["has_node_exporter"] = "true"
		}
		if svcs := ExtractDiscoveredServices(result.Services); svcs != "" {
			dynamicLabels["discovered_services"] = svcs
		}

		// Layer 3: per-device override labels from devices.prometheus_labels.
		// Device-not-found is OK, the scanner may have discovered unregistered devices.
		var perDeviceLabels map[string]string
		if device, devErr := queries.GetDeviceByIP(ctx, ip); devErr == nil {
			perDeviceLabels = ParseJSONLabels(device.PrometheusLabels)
			// Enrich dynamic with device_type if available.
			if device.Type != "" {
				dynamicLabels["device_type"] = device.Type
			}
			if device.Name != "" {
				dynamicLabels["device_name"] = device.Name
			}
			// Network/site labels for multi-LAN centers (the device's own
			// network_id resolves which LAN saw it). Fetched here because
			// scan_results has no network_id column yet.
			if device.NetworkID != nil {
				if net, nErr := queries.GetNetwork(ctx, *device.NetworkID); nErr == nil {
					if net.Name != "" {
						dynamicLabels["network"] = net.Name
					}
					if net.Site != nil && *net.Site != "" {
						dynamicLabels["site"] = *net.Site
					}
				}
			}
		}

		labels := MergeLabels(staticLabels, dynamicLabels, perDeviceLabels)

		targets = append(targets, SDTarget{
			Targets: []string{addr},
			Labels:  labels,
		})
	}
	return targets
}
