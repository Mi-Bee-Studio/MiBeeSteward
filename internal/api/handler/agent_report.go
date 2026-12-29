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
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/metrics"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/agentnetworks"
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
// per-host device bridge, it only refreshes leases (RecordAliveSnapshots) so
// the lease sweeper's staleness clock keeps ticking. Lost detection for agent
// networks is handled by the background LeaseSweeper, NOT per-report (the old
// DetectLost call was O(whole network) on every POST).
type AgentReportHandler struct {
	runner  *runner.Runner
	queries *db.Queries // for resolving the agent network's CIDR (boundary check)
	dbConn  *sql.DB     // raw conn for the networks.cidr backfill (sqlc has no single-col UPDATE)
	// fleetSvc records the per-agent status snapshot (#278). May be nil in
	// tests, status recording degrades to a debug log.
	fleetSvc *service.AgentCommandService

	hashMu     sync.Mutex
	lastHash   map[int64]string    // network_id → most-recent state hash
	lastHashAt map[int64]time.Time // network_id → when that hash was first seen

	// cidrCache memoizes the parsed CIDR per network_id so the per-host boundary
	// check doesn't re-query + re-parse on every report (agents report ~30s).
	// A nil entry means "this network has no usable CIDR, skip the check"
	// (degrade-open; see Layer 2 note + issue #19 前置工作). Guards the whole
	// map; reads are cheap (one map lookup), writes rare (network config change).
	cidrMu    sync.RWMutex
	cidrCache map[int64]*net.IPNet

	// networks optionally routes multi-network agent hosts to their granted
	// network by CIDR (E3). Nil = legacy single-network mode.
	networks *agentnetworks.Store
}

// SetNetworkStore enables multi-network CIDR attribution on report ingestion.
func (h *AgentReportHandler) SetNetworkStore(s *agentnetworks.Store) {
	h.networks = s
}

// NewAgentReportHandler constructs the handler. runner is the center's scan
// runner (reused as-is, applyDeviceBridge takes the agent's network per-call);
// queries is used to resolve the agent's network CIDR for the per-host boundary
// check (issue #19 Layer 2); dbConn is for the networks.cidr backfill (the
// single-column UPDATE has no sqlc-generated equivalent).
func NewAgentReportHandler(rn *runner.Runner, queries *db.Queries, dbConn *sql.DB, fleetSvc *service.AgentCommandService) *AgentReportHandler {
	return &AgentReportHandler{
		runner:     rn,
		queries:    queries,
		dbConn:     dbConn,
		fleetSvc:   fleetSvc,
		lastHash:   make(map[int64]string),
		lastHashAt: make(map[int64]time.Time),
		cidrCache:  make(map[int64]*net.IPNet),
	}
}

// reportAck is the response to a successful report submission.
type reportAck struct {
	Accepted     int  `json:"accepted"` // added + updated (hosts the center acted on)
	Added        int  `json:"added"`
	Updated      int  `json:"updated"`
	Skipped      int  `json:"skipped"`        // dead hosts, missing IP, or apply errors
	OutOfNetwork int  `json:"out_of_network"` // hosts dropped by the CIDR boundary check (issue #19)
	Stable       bool `json:"stable"`         // true = state hash matched, device bridge skipped
	Reconciled   int  `json:"reconciled"`     // stable-path service heals (#612), 0 otherwise
}

// Report handles POST /api/v1/agents/report.
//
// Auth: RequireAgentToken runs before this handler and injects agent_id +
// network_id into the request context. The agent's network_id (from its token)
// is the authoritative origin for every device in the report, NOT a field in
// the JSON body, so a misconfigured or hostile agent can't stamp devices onto
// another network.
func (h *AgentReportHandler) Report(w http.ResponseWriter, r *http.Request) {
	if h.runner == nil {
		Error(w, http.StatusInternalServerError, "scan runner not initialized")
		return
	}
	var rep domain.AgentReport
	if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
		Error(w, http.StatusBadRequest, "invalid report body")
		return
	}

	// The agent's network comes from its token (RequireAgentToken), not the body.
	agentID, networkID, ok := middleware.GetAgentFromContext(r)
	if !ok || networkID == nil {
		// A token without a bound network can't be attributed, reject rather
		// than silently tagging devices with NULL (which would collide with the
		// legacy single-instance pool).
		Error(w, http.StatusForbidden, "agent token has no bound network")
		return
	}

	// Liveness signal for the AgentReportStale alert (#279): stamped on every
	// authenticated report, including empty and anti-entropy fast-path ones.
	metrics.MibeeAgentLastReportTimestamp.WithLabelValues(agentID).SetToCurrentTime()

	// Fleet status snapshot (#278): version/uptime/hostname from the report's
	// meta block, clock offset from ScannedAt vs receive time (includes
	// transit; a CONSISTENT offset across reports is the skew signal). Runs
	// before the empty-report early return so status-only heartbeats land too.
	if h.fleetSvc != nil {
		offset := time.Since(rep.ScannedAt).Seconds()
		const saneRange = 86400 // ±1d clamp: a retried batch's stale ScannedAt must not poison the value
		if offset > saneRange || offset < -saneRange {
			offset = 0
		}
		// #747: the report's source address as the center saw it — the peer
		// address the mesh-matrix autogen dials. X-Forwarded-For is NOT
		// trusted here (trusted_proxies defaults to empty = trust no proxy);
		// the direct peer is the truth this deployment sees.
		sourceIP := strings.TrimSpace(strings.SplitN(r.RemoteAddr, ":", 2)[0])
		if err := h.fleetSvc.UpsertAgentStatus(r.Context(), agentID, rep.Meta, offset, sourceIP); err != nil {
			slog.Debug("agent report: fleet status upsert failed", "agent_id", agentID, "error", err)
		}
	}

	// HostNet sample (#746): the agent's local-network facts land in the
	// vantage_hostnet series so quality attribution can answer whether THIS
	// vantage's own network degraded. Before the empty-report early return —
	// heartbeats carry it too. Best-effort: a failed insert never fails the
	// report (attribution data, not inventory).
	if rep.Meta != nil && rep.Meta.Hostnet != nil {
		hn := rep.Meta.Hostnet
		ifaceJSON, jerr := json.Marshal(hn.IfaceStats)
		if jerr == nil {
			if ierr := h.queries.InsertVantageHostnet(r.Context(), db.InsertVantageHostnetParams{
				Vantage:      domain.ProbeVantageAgentPrefix + agentID,
				CheckedAt:    hn.CheckedAt,
				IfaceStats:   string(ifaceJSON),
				DefaultRoute: hn.DefaultRoute,
				DnsMs:        hn.DNSMs,
				Note:         hn.Note,
			}); ierr != nil {
				slog.Debug("agent report: hostnet insert failed", "agent_id", agentID, "error", ierr)
			}
		}
	}

	// Prerequisite backfill (issue #19 前置工作): if the agent ships its
	// configured CIDR AND the bound network's row lacks one, adopt it. Agent
	// networks are created via the admin API without a cidr today, so without
	// this the Layer 1/2 boundary checks would degrade-open forever for them.
	// Once filled, invalidate the cidr cache so the next resolveNetworkCIDR
	// picks it up. The token still authoritatively binds network_id, this only
	// supplies the cidr geometry the agent knows best (its own LAN).
	// #686: when the configured claim is absent, fall back to the agent's
	// DETECTED primary self-interface (meta.self_interfaces) — where the host
	// actually sits beats an empty config claim.
	reportedCIDR := rep.NetworkCIDR
	if reportedCIDR == "" && rep.Meta != nil {
		for _, si := range rep.Meta.SelfInterfaces {
			if si.Primary && si.CIDR != "" {
				reportedCIDR = si.CIDR
				break
			}
		}
	}
	if reportedCIDR != "" {
		h.maybeBackfillNetworkCIDR(r.Context(), *networkID, reportedCIDR)
	}

	// 观测网段 (#503/#737): the runner's recordSubnets only runs for LOCAL
	// scans (its gateway source is the center's own /proc/net/route), so
	// agent-fed networks never populated the networks page's observed-subnets
	// section. The agent reports its DETECTED on-link subnets
	// (meta.self_interfaces, #686) — record them here, keyed
	// (network_id, cidr), refreshed on every report. The gateway column stays
	// empty (the agent's route-table gateway is not on the wire yet).
	if rep.Meta != nil {
		now := time.Now().UTC()
		for _, si := range rep.Meta.SelfInterfaces {
			if si.CIDR == "" || strings.HasPrefix(si.CIDR, "127.") {
				continue
			}
			if !h.subnetBelongsToNetwork(r.Context(), *networkID, si.CIDR) {
				continue
			}
			if _, err := h.queries.GetSubnetByCIDR(r.Context(), db.GetSubnetByCIDRParams{
				NetworkID: *networkID, Cidr: si.CIDR,
			}); err == nil {
				_, _ = h.queries.UpdateSubnetLastSeen(r.Context(), db.UpdateSubnetLastSeenParams{
					LastSeen: &now, NetworkID: *networkID, Cidr: si.CIDR,
				})
			} else {
				_ = h.queries.UpsertSubnet(r.Context(), db.UpsertSubnetParams{
					NetworkID: *networkID, Cidr: si.CIDR,
					Metadata: "{}", FirstSeen: &now, LastSeen: &now,
				})
			}
		}
	}

	// Multi-network agent grants (E3): when this token is authorized for more
	// than one network, route each reported host to the most specific granted
	// CIDR and run the existing single-network ingestion per resolved network.
	// Hosts outside every grant stay on the token's primary network.
	if h.networks != nil {
		if tokenID, err := h.networks.TokenIDForAgent(r.Context(), agentID); err == nil {
			if grants, err := h.networks.ListForToken(r.Context(), tokenID); err == nil && len(grants) > 0 {
				ips := make([]string, len(rep.Hosts))
				for i, host := range rep.Hosts {
					ips[i] = host.IP
				}
				groups := agentnetworks.PartitionHosts(grants, *networkID, ips)
				if len(groups) > 1 {
					var total reportAck
					for _, groupNetID := range agentnetworks.SortedKeys(groups) {
						nidCopy := groupNetID
						rr := r.WithContext(context.WithValue(r.Context(), domain.ContextKeyAgentNetworkID, nidCopy))
						// A state hash belongs to one network's alive set; never
						// apply it across grouped networks.
						rr.Header = r.Header.Clone()
						rr.Header.Del("X-Network-State-Hash")
						repCopy := rep
						repCopy.Hosts = make([]domain.ReportedHost, 0, len(groups[groupNetID]))
						for _, idx := range groups[groupNetID] {
							repCopy.Hosts = append(repCopy.Hosts, rep.Hosts[idx])
						}
						part := h.processNetworkReport(rr, repCopy, agentID, &nidCopy)
						total.Accepted += part.Accepted
						total.Added += part.Added
						total.Updated += part.Updated
						total.Skipped += part.Skipped
						total.OutOfNetwork += part.OutOfNetwork
						total.Reconciled += part.Reconciled
						total.Stable = total.Stable && part.Stable
					}
					Success(w, total)
					return
				}
			}
		}
	}

	Success(w, h.processNetworkReport(r, rep, agentID, networkID))
}

// processNetworkReport ingests one network's slice of an agent report using
// the established single-network pipeline. Returns the ack so a multi-network
// report can aggregate all groups into one JSON response.
func (h *AgentReportHandler) processNetworkReport(r *http.Request, rep domain.AgentReport, agentID string, networkID *int64) reportAck {
	nid := sql.NullInt64{Int64: *networkID, Valid: true}
	if len(rep.Hosts) == 0 {
		// An empty report is valid (an agent may have found nothing alive); ack it.
		return reportAck{Accepted: 0}
	}

	// Anti-entropy: when the agent's state hash matches the last one we saw for
	// this network, the alive set is unchanged. Skip the per-host device bridge
	// entirely and only refresh leases (cheap, indexed upserts) so the lease
	// sweeper's staleness clock keeps ticking. This is the steady-state fast
	// path: most scan cycles on a stable network change nothing.
	stateHash := r.Header.Get("X-Network-State-Hash")
	// Only a scan batch closes the pending dispatch-run with its statistics
	// (#390). A passive batch (agent's discovery sources between scans) bridges
	// hosts + refreshes leases but must leave the run open: a trickle arriving
	// mid-scan would otherwise complete it with partial numbers.
	fromScan := rep.Origin != "passive"
	if stateHash != "" {
		h.hashMu.Lock()
		prev := h.lastHash[*networkID]
		h.hashMu.Unlock()
		if prev == stateHash {
			// Even on the fast path we apply the boundary check to the lease
			// set: a stable network that happens to contain out-of-network hosts
			// (shouldn't happen post-Layer-1/2, but defensively) must not keep
			// refreshing those foreign leases. resolveNetworkCIDR is cached, so
			// this is one map lookup + per-host Contains, negligible vs. the
			// lease upserts we're already doing.
			hostsForLease, oon := h.filterInNetwork(r.Context(), *networkID, rep.Hosts)
			if oon > 0 {
				slog.Warn("agent report: stable network, dropped out-of-network hosts",
					"agent_id", rep.AgentID, "network_id", *networkID, "out_of_network", oon)
			}
			h.runner.RecordAliveSnapshots(r.Context(), nid, 0, hostReportsForLease(hostsForLease))
			// Service reconcile (#612): the fast path skips the bridge by
			// design, so a device row whose service columns were wiped
			// (historically by a passive empty-field report clearing
			// detected_services network-wide) can NEVER re-land them — the
			// next scan batch hashes the same as the one before the wipe and
			// is skipped forever. Heal here: when a report host carries
			// service data but the center row's columns are empty, run the
			// bridge for exactly those hosts. Steady state costs one indexed
			// SELECT per report; the bridge only runs for actual mismatches,
			// and once healed the row stops matching.
			reconciled := h.reconcileWipedServices(r.Context(), *networkID, nid, agentID, hostsForLease, rep.Origin == "passive")
			// Row-presence/status heal: the hash only covers the alive IP set, so
			// a missing, parked or offline row behind an unchanged set would stay
			// wrong forever. Bridge only those hosts.
			healed := h.reconcileStaleRows(r.Context(), *networkID, nid, agentID, hostsForLease, rep.Origin == "passive")
			// Close the pending dispatch-run with real numbers (#390): the
			// stable path adds/updates nothing by design (bridge skipped), but
			// the reported host count IS the run's alive set.
			if fromScan {
				h.backfillAgentRunStats(r.Context(), *networkID, len(hostsForLease), 0, 0)
			}
			slog.Debug("agent report: stable network, skipped device bridge",
				"agent_id", rep.AgentID, "network_id", *networkID, "hosts", len(rep.Hosts),
				"reconciled", reconciled, "healed", healed)
			return reportAck{Accepted: 0, Stable: true, OutOfNetwork: oon, Reconciled: reconciled}
		}
	}

	added, updated, skipped := 0, 0, 0
	// Count dead / empty-IP hosts as skipped (they're filtered out of the alive
	// set by filterInNetwork's alive+IP guard before the boundary check).
	for _, host := range rep.Hosts {
		if !host.Alive || host.IP == "" {
			skipped++
		}
	}
	// Boundary check (issue #19 Layer 2): see filterInNetwork. Resolve once,
	// then partition. inNetwork feeds BOTH the device bridge (ApplyReport) and
	// the lease refresh, a dropped out-of-network host must not keep its lease
	// fresh, or it would masquerade as alive in the wrong network (the exact
	// issue-#19 failure).
	inNetwork, outOfNetwork := h.filterInNetwork(r.Context(), *networkID, rep.Hosts)
	skipped += outOfNetwork
	if outOfNetwork > 0 {
		slog.Warn("agent report: dropped out-of-network hosts",
			"agent_id", rep.AgentID, "network_id", *networkID, "out_of_network", outOfNetwork)
	}
	// Multi-homed pre-pass (field-found 2026-10-06): one MAC may report at
	// several ips in the SAME batch (dual-NIC bonding, stale + current DHCP
	// leases). Index the batch by MAC so each host can tell the bridge which
	// OTHER ips its MAC currently holds; without it the bridge saw every twin
	// as a "roam" and the row ping-ponged between the ips at scan cadence.
	macIPs := make(map[string]map[string]bool, len(inNetwork))
	for _, host := range inNetwork {
		if m := store.NormalizeMAC(host.MAC); m != "" && host.IP != "" {
			if macIPs[m] == nil {
				macIPs[m] = map[string]bool{}
			}
			macIPs[m][host.IP] = true
		}
	}
	// Owner-anchored shared-MAC aliasing (same rule as the local scan runner):
	// a MAC reported at several addresses keeps its identity at the address
	// where a live row already owns it; the rest are proxied occupants and get
	// identified by address. Running this BEFORE the >4 guard matters: the
	// owner address must keep the MAC even when the proxy answers many hosts.
	proxiedIPs := make(map[string]bool)
	if rows, rerr := h.queries.ListNetworkDevicePresenceState(r.Context(), networkID); rerr == nil {
		if strip := sharedMACStripIPs(rows, inNetwork); len(strip) > 0 {
			proxiedIPs = strip
			stripped := 0
			for i := range inNetwork {
				if strip[inNetwork[i].IP] {
					inNetwork[i].MAC = ""
					stripped++
				}
			}
			// Rebuild the MAC index from what survived, so the >4 guard below
			// evaluates the proxied owner separately from its aliases.
			macIPs = make(map[string]map[string]bool, len(inNetwork))
			for _, host := range inNetwork {
				if m := store.NormalizeMAC(host.MAC); m != "" && host.IP != "" {
					if macIPs[m] == nil {
						macIPs[m] = map[string]bool{}
					}
					macIPs[m][host.IP] = true
				}
			}
			if stripped > 0 {
				slog.Warn("agent report: stripped owner MAC from proxied addresses",
					"agent_id", rep.AgentID, "network_id", *networkID, "hosts", stripped)
			}
		}
	}

	// Proxy-ARP / broken-ARP identity guard: a MAC that answers for MANY
	// distinct addresses in one batch is not a device identity. Routers with
	// proxy ARP (or an agent reading the wrong interface's neighbour table)
	// replay one locally-administered MAC for every scanned host; treating it
	// as MAC-primary identity parked the real holders and churned rows across
	// IPs (field-found 2026-12-14: f2:b4:…:33 / 2a:6c:…:cd answered for 10+
	// hosts on lan-62, leaving 13 ping-alive devices offline). Strip such MACs
	// before the bridge: identity falls back to (ip, network), which is stable.
	const maxIPsPerMAC = 4
	badMAC := make(map[string]bool)
	for m, ips := range macIPs {
		if len(ips) > maxIPsPerMAC {
			badMAC[m] = true
		}
	}
	if len(badMAC) > 0 {
		stripped := 0
		for i := range inNetwork {
			if m := store.NormalizeMAC(inNetwork[i].MAC); m != "" && badMAC[m] {
				inNetwork[i].MAC = ""
				stripped++
			}
		}
		slog.Warn("agent report: stripped proxy-arp MACs from batch",
			"agent_id", rep.AgentID, "network_id", *networkID,
			"macs", len(badMAC), "hosts", stripped)
	}
	for _, host := range inNetwork {
		hr := runner.ReportedHostToReport(host)
		// Passive batches assert liveness/identity only: the bridge must not
		// touch the service columns (#612). An agent's discovery sweep
		// re-reports its whole LAN with every probe field empty after a
		// restart; without the flag that one batch cleared the scanned-in
		// services of the entire network (observed 33/33 → 0/33 on lan-63).
		hr.Passive = rep.Origin == "passive"
		// A proxied address must replace the row's identity, not merge into the
		// proxy host's stale name/brand/attributes.
		hr.Proxied = proxiedIPs[host.IP]
		var aliases []string
		if m := store.NormalizeMAC(host.MAC); m != "" {
			for ip := range macIPs[m] {
				if ip != host.IP {
					aliases = append(aliases, ip)
				}
			}
		}
		isNew, wasUpdated, err := h.runner.ApplyReport(r.Context(), hr, nid, agentID, aliases...)
		if err != nil {
			slog.Warn("agent report: apply failed", "agent_id", rep.AgentID, "ip", host.IP, "error", err)
			skipped++
			continue
		}
		if isNew {
			added++
		} else if wasUpdated {
			updated++
		}
	}
	// Refresh leases ONLY for the in-network alive set (resets miss_count,
	// stamps last_seen_at). Lost detection for agent networks is NO LONGER done
	// per-report (the old DetectLost call was O(whole network) each time), the
	// background LeaseSweeper expires stale agent devices on its own slow ticker.
	h.runner.RecordAliveSnapshots(r.Context(), nid, 0, hostReportsForLease(inNetwork))

	// Materialize topology edges for agent networks: the local Runner finalize
	// that normally does this (DeriveTopologyEdges) never runs for agent-scanned
	// networks, so wire neighbors applied above would sit in device_neighbors
	// forever without a topology_edges row (the graph rendered agent networks
	// edge-less even with LLDP/ARP adjacency flowing). Same contract as the
	// finalize step: cheap, idempotent, failure never fails the report.
	h.runner.DeriveTopologyEdges(r.Context(), nid)

	// Per-host scan_results for the pending dispatch-run (fromScan batches
	// only): the 扫描结果 page browses this table, and without these rows it
	// showed "暂无扫描结果" on agent-only centers while scans ran every cycle.
	if fromScan {
		h.recordAgentScanResults(r.Context(), *networkID, inNetwork)
	}

	// Cache the hash so the next report can short-circuit if nothing changed.
	if stateHash != "" {
		h.hashMu.Lock()
		h.lastHash[*networkID] = stateHash
		if h.lastHashAt[*networkID].IsZero() {
			h.lastHashAt[*networkID] = time.Now().UTC()
		}
		h.hashMu.Unlock()
	}

	slog.Info("agent report received",
		"agent_id", rep.AgentID, "network_id", *networkID,
		"hosts", len(rep.Hosts), "added", added, "updated", updated, "skipped", skipped,
		"out_of_network", outOfNetwork)

	// Close the pending dispatch-run with the real outcome (#390).
	if fromScan {
		h.backfillAgentRunStats(r.Context(), *networkID, len(inNetwork), added, updated)
	}

	return reportAck{
		Accepted: added + updated, Added: added, Updated: updated, Skipped: skipped,
		OutOfNetwork: outOfNetwork,
	}
}
