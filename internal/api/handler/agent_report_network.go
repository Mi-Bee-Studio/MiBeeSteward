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
	"errors"
	"log/slog"
	"net"

	"mibee-steward/internal/cidrutil"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/runner"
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

// resolveNetworkCIDR returns the parsed IPNet for the given network, cached.
// Returns (nil, true) when the network has no usable CIDR (degrade-open, the
// boundary check is skipped for that network). Returns (nil, false) only on a
// hard lookup failure (logged; treated as skip too, never fatal).
//
// This is the authoritative center-side enforcement of the boundary invariant
// (issue #19 Layer 2): a host whose IP falls outside its reporting agent's
// network CIDR cannot be attributed to that network, regardless of what the
// agent sends. It is the backstop for Layer 1 (which gates at command dispatch)
// - even if a command slips through (or an agent scans on its own scheduler),
// out-of-network hosts are dropped here before they reach the device bridge.
func (h *AgentReportHandler) resolveNetworkCIDR(ctx context.Context, networkID int64) *net.IPNet {
	h.cidrMu.RLock()
	if cached, ok := h.cidrCache[networkID]; ok {
		h.cidrMu.RUnlock()
		return cached // nil is a valid cached value ("no CIDR")
	}
	h.cidrMu.RUnlock()

	var ipNet *net.IPNet
	netRow, err := h.queries.GetNetwork(ctx, networkID)
	if err != nil {
		slog.Warn("agent report: cannot load network for boundary check; skipping",
			"network_id", networkID, "error", err)
		// Don't cache the failure, a transient DB error shouldn't permanently
		// disable the check. nil-but-not-cached: next report retries.
		return nil
	}
	cidr := ""
	if netRow.Cidr != nil {
		cidr = *netRow.Cidr
	}
	parsed, perr := cidrutil.ParseNetwork(cidr)
	switch {
	case errors.Is(perr, cidrutil.ErrEmptyCIDR):
		// No CIDR configured, cache nil so we don't re-query every 30s. The
		// cidr-enforcement prerequisite (issue #19 前置工作) is what fills this.
		slog.Warn("agent report: network has no cidr; boundary check disabled",
			"network_id", networkID, "network_name", netRow.Name)
	case perr != nil:
		slog.Warn("agent report: network has invalid cidr; boundary check disabled",
			"network_id", networkID, "cidr", cidr, "error", perr)
	default:
		ipNet = parsed
	}

	h.cidrMu.Lock()
	h.cidrCache[networkID] = ipNet
	h.cidrMu.Unlock()
	return ipNet
}

// invalidateNetworkCIDR clears the cached CIDR for a network (e.g. after an
// admin edits the network's cidr). Not wired yet, reserved for the network
// update handler to call when cidr-enforcement lands.
func (h *AgentReportHandler) invalidateNetworkCIDR(networkID int64) {
	h.cidrMu.Lock()
	delete(h.cidrCache, networkID)
	h.cidrMu.Unlock()
}

// maybeBackfillNetworkCIDR fills networks.cidr for networkID when the row lacks
// one, using the agent-reported cidr as the source of truth (issue #19 前置工作).
// It validates the cidr before writing (a bogus value would silently break the
// boundary checks) and re-runs converge: a non-empty existing cidr wins (the admin
// or a prior report set it; don't overwrite). The cidr cache is invalidated so
// the next report re-resolves with the fresh value.
func (h *AgentReportHandler) maybeBackfillNetworkCIDR(ctx context.Context, networkID int64, reported string) {
	// Validate first, a malformed cidr in config would otherwise poison the row.
	if _, err := cidrutil.ParseNetwork(reported); err != nil {
		slog.Warn("agent report: agent-reported cidr is invalid; not backfilling",
			"network_id", networkID, "cidr", reported, "error", err)
		return
	}
	netRow, err := h.queries.GetNetwork(ctx, networkID)
	if err != nil {
		return // transient DB error; next report retries
	}
	if netRow.Cidr != nil && *netRow.Cidr != "" {
		// Already populated. If it differs, log, operator may want to know the
		// agent disagrees with the configured network geometry, but we don't
		// auto-clobber (the admin-set value is authoritative).
		if *netRow.Cidr != reported {
			slog.Warn("agent report: agent-reported cidr differs from configured; keeping configured",
				"network_id", networkID, "configured", *netRow.Cidr, "reported", reported)
		}
		return
	}
	// Raw UPDATE: networks' update path is hand-written (sqlc truncates multi-
	// bind UPDATEs, see db/queries/networks.sql UpdateNetworkRaw note). We only
	// touch cidr + updated_at, leaving the other columns untouched. The
	// `cidr IS NULL OR cidr = ''` guard makes this safe against a concurrent
	// report that already filled it.
	if _, err := h.dbConn.ExecContext(ctx,
		`UPDATE networks SET cidr = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND (cidr IS NULL OR cidr = '')`,
		reported, networkID); err != nil {
		slog.Warn("agent report: backfill networks.cidr failed", "network_id", networkID, "error", err)
		return
	}
	h.invalidateNetworkCIDR(networkID)
	slog.Info("agent report: backfilled networks.cidr from agent config",
		"network_id", networkID, "network_name", netRow.Name, "cidr", reported)
}

// subnetBelongsToNetwork reports whether a self-reported interface subnet is a
// real segment of the network it is being filed under. Agent meta carries every
// interface the host owns (ZeroTier 192.168.193.0/24, PPPoE 10.10.1.1/32, the
// other arm's LAN), and storing those under the reporting network polluted the
// observed-subnets view (field-found 2026-12-13: 10 subnet rows for 2 networks).
// Host routes are addresses, not segments, and are always dropped.
func (h *AgentReportHandler) subnetBelongsToNetwork(ctx context.Context, networkID int64, cidr string) bool {
	parsed, err := cidrutil.ParseNetwork(cidr)
	if err != nil || parsed == nil || parsed.IP == nil {
		return false
	}
	if ones, bits := parsed.Mask.Size(); ones >= bits {
		return false // /32 or /128: a host route, not a segment
	}
	boundary := h.resolveNetworkCIDR(ctx, networkID)
	if boundary == nil {
		return true // no configured geometry: accept any real segment
	}
	return boundary.Contains(parsed.IP)
}

// filterInNetwork returns the subset of hosts that are (a) alive with a non-empty
// IP and (b) inside the network's CIDR. The second return is the count of hosts
// dropped solely by the CIDR check (dead/empty-IP hosts are neither in the
// result nor counted as out-of-network, the caller accounts for them as plain
// skips). A network with no usable CIDR degrades open: every alive host passes.
//
// This is the single place the boundary check is applied, used by both the
// device-bridge path and the stable-hash fast path so they can't drift.
func (h *AgentReportHandler) filterInNetwork(ctx context.Context, networkID int64, hosts []domain.ReportedHost) ([]domain.ReportedHost, int) {
	boundary := h.resolveNetworkCIDR(ctx, networkID)
	out := make([]domain.ReportedHost, 0, len(hosts))
	outOfNetwork := 0
	for _, host := range hosts {
		if !host.Alive || host.IP == "" {
			continue
		}
		if boundary != nil && !cidrutil.ContainsIP(boundary, host.IP) {
			outOfNetwork++
			continue
		}
		out = append(out, host)
	}
	return out, outOfNetwork
}

// hostReportsForLease converts ReportedHosts to the HostReport slice
// RecordAliveSnapshots expects. Only the IP/Alive/MAC fields matter for lease
// refresh (the snapshot upsert keys on (network_id, ip)), so the lightweight
// conversion in ReportedHostToReport is sufficient.
func hostReportsForLease(hosts []domain.ReportedHost) []scannerv2.HostReport {
	out := make([]scannerv2.HostReport, 0, len(hosts))
	for _, host := range hosts {
		if !host.Alive || host.IP == "" {
			continue
		}
		out = append(out, runner.ReportedHostToReport(host))
	}
	return out
}
