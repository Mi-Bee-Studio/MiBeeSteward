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
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/cidrutil"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/metrics"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/agentnetworks"
	"mibee-steward/internal/service/scannerv2"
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

// recordAgentScanResults writes per-host scan_results rows for a scan-origin
// report batch, linked to the network's pending dispatch-run (the same run
// backfillAgentRunStats closes with the batch's stats). The 扫描结果 page
// browses this table; without it, agent-only centers showed an empty page
// while scans ran every cycle. Rows carry the same field shape the local
// Runner's persistHost writes, built from the bridged HostReports. Reports
// that arrive with no pending run (agent self-scheduled scans) are skipped:
// there is no honest run/task linkage to attach them to.
func (h *AgentReportHandler) recordAgentScanResults(ctx context.Context, networkID int64, hosts []domain.ReportedHost) {
	if h.dbConn == nil || len(hosts) == 0 {
		return
	}
	var taskID, runID int64
	err := h.dbConn.QueryRowContext(ctx, `
		SELECT r.task_id, r.id FROM scan_task_runs r
		JOIN scan_tasks t ON t.id = r.task_id
		WHERE t.network_id = ? AND r.status = 'running'
		ORDER BY r.started_at LIMIT 1`, networkID).Scan(&taskID, &runID)
	if err != nil {
		return // no pending dispatch-run for this network
	}
	for _, host := range hosts {
		if !host.Alive || host.IP == "" {
			continue
		}
		rep := runner.ReportedHostToReport(host)
		ports, services, snmpData := runner.ReportJSONFields(rep)
		promURL, neURL, neData := runner.ReportPromFields(rep)
		if _, err := h.queries.CreateScanResult(ctx, db.CreateScanResultParams{
			TaskID:               taskID,
			RunID:                &runID,
			Ip:                   rep.IP,
			Alive:                1,
			RttMs:                rep.RTTMs,
			Ports:                ports,
			Services:             services,
			SnmpData:             snmpData,
			PrometheusDetected:   boolToInt(promURL != ""),
			PrometheusUrl:        promURL,
			NodeExporterDetected: boolToInt(neURL != ""),
			NodeExporterUrl:      neURL,
			NodeExporterData:     neData,
		}); err != nil {
			slog.Debug("agent report: scan_result insert failed", "ip", rep.IP, "error", err)
		}
	}
}

// boolToInt mirrors the runner's scan-result boolean encoding (INTEGER 0/1).
func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// backfillAgentRunStats completes the oldest still-"running" run row among
// this network's scan tasks with the report's real outcome (#390). Agent-task
// run rows are created at DISPATCH time (dispatchAgentScan) and used to be
// closed immediately as a ~6ms "completed" marker with zero hosts, the scan
// itself executes asynchronously on the agent, so run history showed hollow
// runs. Dispatch now leaves the row "running"; the first host-carrying report
// for the network closes it. Duration measures the END-TO-END latency (command
// poll + agent scan + report POST), the honest number for the pull model.
// Runs a report never closes are superseded by the next dispatch or failed by
// the scheduler's stale-run sweeper (>1h), so nothing sticks.
func (h *AgentReportHandler) backfillAgentRunStats(ctx context.Context, networkID int64, alive, added, updated int) {
	if h.dbConn == nil {
		return
	}
	var (
		runID     int64
		taskID    int64
		startedAt time.Time
	)
	err := h.dbConn.QueryRowContext(ctx, `
		SELECT r.id, r.task_id, r.started_at FROM scan_task_runs r
		JOIN scan_tasks t ON t.id = r.task_id
		WHERE t.network_id = ? AND r.status = 'running'
		ORDER BY r.started_at LIMIT 1`, networkID).Scan(&runID, &taskID, &startedAt)
	if err != nil {
		return // no pending run for this network: nothing to backfill
	}
	now := time.Now()
	if uerr := h.queries.UpdateScanTaskRun(ctx, db.UpdateScanTaskRunParams{
		Status:       "completed",
		TotalHosts:   int64(alive),
		AliveHosts:   int64(alive),
		NewHosts:     int64(added),
		UpdatedHosts: int64(updated),
		DurationMs:   now.Sub(startedAt).Milliseconds(),
		FinishedAt:   &now,
		ID:           runID,
	}); uerr != nil {
		slog.Warn("agent report: run stats backfill failed", "run_id", runID, "error", uerr)
	}
	// The task row carries its own last_run_status, written as "running" at
	// dispatch and previously never cleared for agent runs — the task list
	// showed "running" forever after the first agent scan. Only the LATEST run
	// may stamp the task: a late report for a superseded run must not overwrite
	// the newer dispatch's state.
	var newer int64
	if qerr := h.dbConn.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM scan_task_runs WHERE task_id = ? AND id > ?`, taskID, runID).Scan(&newer); qerr == nil && newer == 0 {
		status := "completed"
		if uerr := h.queries.UpdateScanTaskStatus(ctx, db.UpdateScanTaskStatusParams{
			LastRunAt:     &now,
			LastRunStatus: &status,
			ID:            taskID,
		}); uerr != nil {
			slog.Warn("agent report: task status backfill failed", "task_id", taskID, "error", uerr)
		}
	}
}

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
