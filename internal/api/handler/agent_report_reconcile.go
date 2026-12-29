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
	"log/slog"
	"net"
	"strings"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2/runner"
	"mibee-steward/internal/service/scannerv2/store"
)

// AgentReportHandler receives discovery reports from remote agents
// (POST /api/v1/agents/report). It is the center-side counterpart to the
// agent's reporter: each report is authenticated by RequireAgentToken (which
// binds the request to an agent_id + network_id), and every reported host is
// fed through the runner's device bridge so identity rules (MAC-primary →
// (ip, network_id) fallback) and heartbeat seeding are identical to a local
// scan. This is what makes one center merge portraits from many networks.
//
// Anti-entropy: agents send an X-Network-State-Hash header (a digest of the
// alive set). When the hash matches the last one seen for this agent's
// network, the network is unchanged and the handler skips the expensive

// reconcileWipedServices is the stable-path heal for wiped service columns
// (#612). It re-bridges exactly the report hosts that carry service data
// while their device row's open_ports/detected_services are empty — rows the
// skipped bridge would otherwise never restore (the state hash that gated the
// fast path says "nothing changed", and it didn't: the wipe happened center-
// side, out-of-band). Returns the number of hosts healed; failures degrade
// to a debug log, the reconcile must never fail the report.
func sharedMACStripIPs(rows []db.ListNetworkDevicePresenceStateRow, hosts []domain.ReportedHost) map[string]bool {
	hostByIP := make(map[string]string, len(hosts))
	ipsByMAC := make(map[string]map[string]bool, len(hosts))
	for _, host := range hosts {
		if host.IP == "" {
			continue
		}
		if h := strings.TrimSpace(host.Hostname); h != "" {
			hostByIP[host.IP] = h
		}
		m := store.NormalizeMAC(host.MAC)
		if m == "" {
			continue
		}
		if ipsByMAC[m] == nil {
			ipsByMAC[m] = map[string]bool{}
		}
		ipsByMAC[m][host.IP] = true
	}
	rowsByMAC := make(map[string][]db.ListNetworkDevicePresenceStateRow, len(rows))
	for _, row := range rows {
		m := store.NormalizeMAC(row.MacAddress)
		if m == "" {
			continue
		}
		rowsByMAC[m] = append(rowsByMAC[m], row)
	}
	strip := make(map[string]bool)
	for m, ips := range ipsByMAC {
		rowsForMAC := rowsByMAC[m]
		if len(rowsForMAC) == 0 {
			continue // unknown MAC: let the bridge create/roam normally
		}
		owner := chooseMACOwner(rowsForMAC, ips)
		primary := ""
		if ips[owner.IpAddress] {
			primary = owner.IpAddress
		} else {
			// The owner sits elsewhere: keep the reported address that carries
			// the same device identity (a roam), if one does. Everything else
			// with this MAC is a proxied occupant.
			for ip := range ips {
				if hostMatchesRow(hostByIP[ip], owner) {
					primary = ip
					break
				}
			}
		}
		if primary == "" {
			for ip := range ips {
				strip[ip] = true
			}
			continue
		}
		for ip := range ips {
			if ip != primary {
				strip[ip] = true
			}
		}
	}
	return strip
}

// chooseMACOwner prefers an online row inside the batch, then any batch row,
// then an online real-address row, then any real-address row, and finally a
// parked identity placeholder (whose device is waiting to be re-seen).
func chooseMACOwner(rows []db.ListNetworkDevicePresenceStateRow, ips map[string]bool) db.ListNetworkDevicePresenceStateRow {
	best := rows[0]
	bestScore := -1
	for _, row := range rows {
		score := 1
		switch {
		case ips[row.IpAddress] && row.Status == "online":
			score = 5
		case ips[row.IpAddress]:
			score = 4
		case row.Status == "online" && row.IpAddress != "" && !strings.HasPrefix(row.IpAddress, "#park:"):
			score = 3
		case row.IpAddress != "" && !strings.HasPrefix(row.IpAddress, "#park:"):
			score = 2
		}
		if score > bestScore {
			best = row
			bestScore = score
		}
	}
	return best
}

// hostMatchesRow reports whether the reported hostname belongs to the owner
// row. An owner with no recorded hostname cannot contradict a roam, so it
// matches; an IP-shaped row name is not an identity and is ignored.
func hostMatchesRow(reported string, owner db.ListNetworkDevicePresenceStateRow) bool {
	identity := strings.TrimSpace(owner.Hostname)
	if identity == "" {
		if n := strings.TrimSpace(owner.Name); n != "" && net.ParseIP(n) == nil {
			identity = n
		}
	}
	if identity == "" {
		return true
	}
	if strings.TrimSpace(reported) == "" {
		return false
	}
	return sameHostName(reported, identity)
}

// sameHostName matches equal names or a short label against its FQDN
// ("nanopim3" vs "nanopim3.tail1a481.ts.net").
func sameHostName(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".")
}

// reconcileStaleRows heals the anti-entropy fast path's blind spot: when the
// alive IP set is unchanged the handler skips the bridge, so a row that is
// missing, parked or offline behind that stable set would stay wrong forever
// (field-found 2026-12-14: three lan-62 devices alive in every scan but absent
// from the inventory). It bridges only the hosts whose center row is not a
// live online row at that address.
func (h *AgentReportHandler) reconcileStaleRows(ctx context.Context, networkID int64, nid sql.NullInt64, agentID string, hosts []domain.ReportedHost, passive bool) int {
	rows, err := h.queries.ListNetworkDevicePresenceState(ctx, &networkID)
	if err != nil {
		slog.Debug("agent report: stale-row reconcile read failed", "network_id", networkID, "error", err)
		return 0
	}
	byIP := make(map[string]db.ListNetworkDevicePresenceStateRow, len(rows))
	for _, row := range rows {
		if row.IpAddress == "" || strings.HasPrefix(row.IpAddress, "#park:") {
			continue
		}
		byIP[row.IpAddress] = row
	}
	strip := sharedMACStripIPs(rows, hosts)
	macIPs := make(map[string]map[string]bool, len(hosts))
	for _, host := range hosts {
		if m := store.NormalizeMAC(host.MAC); m != "" && host.IP != "" {
			if macIPs[m] == nil {
				macIPs[m] = map[string]bool{}
			}
			macIPs[m][host.IP] = true
		}
	}
	healed := 0
	for _, host := range hosts {
		row, ok := byIP[host.IP]
		if ok && row.Status == "online" && !strip[host.IP] {
			continue
		}
		trimmed := host
		if strip[host.IP] {
			trimmed.MAC = ""
		}
		var aliases []string
		if m := store.NormalizeMAC(trimmed.MAC); m != "" {
			for ip := range macIPs[m] {
				if ip != trimmed.IP {
					aliases = append(aliases, ip)
				}
			}
		}
		hr := runner.ReportedHostToReport(trimmed)
		// A passive batch asserts liveness/identity only; never let a heal
		// wipe the service columns with empty probe fields (#612).
		hr.Passive = passive
		hr.Proxied = strip[host.IP]
		if _, _, aerr := h.runner.ApplyReport(ctx, hr, nid, agentID, aliases...); aerr != nil {
			slog.Debug("agent report: stale-row reconcile apply failed",
				"ip", host.IP, "error", aerr)
			continue
		}
		healed++
	}
	if healed > 0 {
		slog.Info("agent report: stable-path row reconcile healed gaps",
			"network_id", networkID, "healed", healed)
	}
	return healed
}
func (h *AgentReportHandler) reconcileWipedServices(ctx context.Context, networkID int64, nid sql.NullInt64, agentID string, hosts []domain.ReportedHost, passive bool) int {
	carriers := make([]domain.ReportedHost, 0, len(hosts))
	for _, host := range hosts {
		carries := len(host.Services) > 0 ||
			(host.OpenPorts != "" && host.OpenPorts != "[]") ||
			(host.DetectedServices != "" && host.DetectedServices != "[]")
		if carries {
			carriers = append(carriers, host)
		}
	}
	if len(carriers) == 0 {
		return 0
	}
	rows, err := h.queries.ListNetworkDeviceServiceState(ctx, &networkID)
	if err != nil {
		slog.Debug("agent report: service-state reconcile read failed",
			"network_id", networkID, "error", err)
		return 0
	}
	wiped := make(map[string]bool, len(rows))
	for _, row := range rows {
		portsEmpty := row.OpenPorts == "" || row.OpenPorts == "[]"
		servicesEmpty := row.DetectedServices == "" || row.DetectedServices == "[]"
		wiped[row.IpAddress] = portsEmpty && servicesEmpty
	}
	reconciled := 0
	for _, host := range carriers {
		if !wiped[host.IP] {
			continue // no device row, or the row already carries services
		}
		hr := runner.ReportedHostToReport(host)
		// A scan batch writes services authoritatively; a passive batch must
		// not clear them (same doctrine as the main loop).
		hr.Passive = passive
		if _, _, err := h.runner.ApplyReport(ctx, hr, nid, agentID); err != nil {
			slog.Debug("agent report: service-state reconcile apply failed",
				"ip", host.IP, "error", err)
			continue
		}
		reconciled++
	}
	if reconciled > 0 {
		slog.Info("agent report: stable-path service reconcile healed wiped rows",
			"network_id", networkID, "reconciled", reconciled)
	}
	return reconciled
}
