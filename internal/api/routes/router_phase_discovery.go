// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"mibee-steward/internal/agentupdate"
	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/discovery"
	"mibee-steward/internal/service/flows"
	"mibee-steward/internal/service/listenwatch"
	scannerv2peer "mibee-steward/internal/service/peer"
	scannerv2 "mibee-steward/internal/service/scannerv2"
	scannerv2discovery "mibee-steward/internal/service/scannerv2/discovery"
	scannerv2ebpf "mibee-steward/internal/service/scannerv2/ebpf"
	scannerv2scheduler "mibee-steward/internal/service/scannerv2/scheduler"
	scannerv2store "mibee-steward/internal/service/scannerv2/store"
	scannerv2task "mibee-steward/internal/service/scannerv2/taskservice"
	"mibee-steward/internal/service/snmptrap"
	"mibee-steward/internal/version"
	"mibee-steward/internal/wake"
)

func (w *routerWiring) phaseDiscoveryAndScheduler() {

	if w.cfg.Peer.Enabled && w.cfg.Peer.CenterURL != "" && w.cfg.Peer.AuthToken != "" {
		peerCIDR := w.cfg.Peer.NetworkCIDR
		if peerCIDR == "" {
			peerCIDR = w.cfg.Network.CIDR
		}
		peerAgentID := w.cfg.Peer.AgentID
		if peerAgentID == "" {
			if host, err := os.Hostname(); err == nil && host != "" {
				peerAgentID = "peer-" + host
			} else {
				peerAgentID = "peer-center"
			}
		}
		flush := time.Duration(w.cfg.Peer.FlushInterval) * time.Second
		w.peerReporter = scannerv2peer.NewReporter(w.cfg.Peer.CenterURL, w.cfg.Peer.AuthToken,
			peerAgentID, peerCIDR, flush, 256, slog.Default())
		w.peerReporter.SetVersion(version.Version)
		w.scanRunner.SetReportSink(w.peerReporter.Report)
		slog.Info("federated peer reporter armed",
			"peer", w.cfg.Peer.CenterURL, "agent_id", peerAgentID, "cidr", peerCIDR)
	}
	w.discSvc = scannerv2discovery.New(
		scannerv2discovery.Config{
			Interval:        time.Duration(w.cfg.Scanner.Discovery.Interval) * time.Second,
			TriggerIdentify: w.cfg.Scanner.Discovery.TriggerIdentify,
			SeedTTL:         time.Duration(w.cfg.Scanner.Discovery.SeedTTLSeconds) * time.Second,
		},
		scannerv2discovery.SinkAdapter{
			Runner:   w.scanRunner,
			Networks: scannerv2discovery.NewNetworkResolver(w.dbConn), // #386: attribute sightings to the network whose CIDR contains them
			// Passive discoveries mirror to the peer too (#379); nil keeps
			// them local (the pre-federation behavior).
			Forward: peerForwardHook(w.peerReporter),
		},
		scannerv2discovery.IdentifierAdapter(w.v2Engine),
		w.dbConn, w.networkID, prometheus.DefaultRegisterer, slog.Default(),
	)
	// Late-bind the seed-evidence closure (#377): the engine was constructed
	// before the discovery service exists (the service needs the engine as its
	// identify target), so the closure captured a placeholder pointer.
	w.discSvcRef = w.discSvc

	// frameSrcWG joins the raw-frame listeners (lldp_frame/cdp_frame, only
	// real in WITH_LLDP/WITH_CDP builds) at shutdown: the cleanup cancels
	// their ctx and waits here, so no listener outlives the coordinator stop.

	// discSvcForStatus carries the discovery service to the status endpoint.
	// nil when the service was never started (discovery disabled), the handler
	// then reports enabled=false. Declared here so the route registration below
	// (outside the if-block) can reference it.

	if w.cfg.Scanner.Discovery.Enabled {
		w.discSvcForStatus = w.discSvc
		discCtx, cancel := context.WithCancel(context.Background())
		w.discCancel = cancel
		w.discSvc.Start(discCtx)
		interval := time.Duration(w.cfg.Scanner.Discovery.Interval) * time.Second
		if interval <= 0 {
			interval = 60 * time.Second
		}
		var activeSources []string
		// router_arp exists for the case where the center is NOT on the gateway
		// - it walks a router's SNMP ARP table from across the subnet to recover
		// cross-subnet MACs the center can't see at L2. When the center runs ON
		// the gateway (form C, deploy/openwrt/) the router's OWN sources cover the
		// same hosts authoritatively (and more, dhcp_leases, conntrack, hostapd),
		// so router_arp is redundant and just adds SNMP traffic to the router. The
		// same applies to a router-resident agent (form B) reporting into this
		// center for that network: the agent's own arp_cache/dhcp_leases are
		// upstream and router_arp is duplicative. Warn when both are on so the
		// operator knows to disable router_arp; we don't force-disable because the
		// operator may have a reason (e.g. transitional overlap during migration).
		if w.cfg.Scanner.Discovery.RouterARP.Enabled && routerResidentSourcesOn(w.cfg.Scanner.Discovery) {
			slog.Warn("discovery: router_arp is enabled alongside router-resident sources " +
				"(arp_cache/dhcp_leases/conntrack): router_arp is redundant when the center " +
				"(or an agent) runs on the gateway. Disable scanner.discovery.router_arp " +
				"to avoid the redundant SNMP walk.")
		}
		// router_arp: the widest-coverage source for a NON-router-resident center.
		// One SNMP Walk per router per interval; no-op when no routers configured.
		if w.cfg.Scanner.Discovery.RouterARP.Enabled {
			routerARPSrc := scannerv2discovery.NewRouterARPSource(
				w.cfg.Scanner.RouterARP.Routers,
				routerCommunity(w.cfg.Scanner),
				time.Duration(routerTimeout(w.cfg.Scanner))*time.Second,
				interval, w.discSvc, slog.Default(),
			)
			routerARPSrc.Start(discCtx)
			activeSources = append(activeSources, "router_arp")
		}
		// arp_cache: free byproduct of normal operation (reads /proc/net/arp).
		if w.cfg.Scanner.Discovery.ARPCache.Enabled {
			arpCacheSrc := scannerv2discovery.NewARPCacheSource(w.cfg.Network.CIDR, interval, w.discSvc, slog.Default())
			arpCacheSrc.Start(discCtx)
			activeSources = append(activeSources, "arp_cache")
		}
		// multicast: passive mDNS/SSDP listener (zero outbound traffic).
		if w.cfg.Scanner.Discovery.Multicast.Enabled {
			mcastSrc := scannerv2discovery.NewMulticastSource(w.discSvc, slog.Default())
			mcastSrc.Start(discCtx)
			activeSources = append(activeSources, "multicast")
		}
		// dhcp_leases: Tier-1 router signal, the DHCP authority's hostname↔MAC↔IP
		// map. No-op on a host that isn't the LAN's DHCP server (file absent).
		if w.cfg.Scanner.Discovery.DHCPLeases.Enabled {
			dhcpSrc := scannerv2discovery.NewDHCPLeasesSource(interval, "", w.discSvc, slog.Default())
			dhcpSrc.Start(discCtx)
			activeSources = append(activeSources, "dhcp_leases")
		}
		// conntrack: Tier-1 router signal, the NAT choke point's "who is talking
		// RIGHT NOW" view. Filters to the center's own LAN CIDR.
		if w.cfg.Scanner.Discovery.Conntrack.Enabled {
			conntrackSrc := scannerv2discovery.NewConntrackSource(w.cfg.Network.CIDR, interval, w.discSvc, slog.Default())
			conntrackSrc.Start(discCtx)
			activeSources = append(activeSources, "conntrack")
		}
		// Neighbor-edge persistence for MAC-keyed sources (#501/#505): one
		// repository handle dedicated to the sinks. Options{} is deliberate —
		// the MAC-keyed resolver scopes by the resolved device's own network,
		// not the engine's scan network.
		neighborRepo := scannerv2store.NewSQLiteRepository(w.dbConn, scannerv2store.Options{}, slog.Default())
		// hostapd: Tier-1 router/AP signal, WiFi STA associations (signal dBm,
		// connect time, SSID). hostapd ctrl socket first, iw station dump fallback.
		// The neighbor sink (#505) persists AP→STA edges each sweep via the
		// MAC-keyed repository path (same short-transaction contract as the
		// LLDP/CDP frame sinks, #501): protocol "WiFi", local port = the AP's
		// wlan interface. Signal/SSID telemetry keeps flowing through the
		// MAC-only enrich path into scan_attributes.wifi.
		if w.cfg.Scanner.Discovery.Hostapd.Enabled {
			hostapdSrc := scannerv2discovery.NewHostapdSource(w.cfg.Scanner.Discovery.Hostapd.Interfaces, interval, w.discSvc, slog.Default())
			hostapdSrc.SetWifiNeighborSink(func(apMAC, iface string, staMACs []string) {
				if apMAC == "" || len(staMACs) == 0 {
					return
				}
				specs := make([]scannerv2.NeighborSpec, 0, len(staMACs))
				for _, mac := range staMACs {
					specs = append(specs, scannerv2.NeighborSpec{
						NeighborMAC: mac,
						Protocol:    "WiFi",
						LocalPort:   iface,
					})
				}
				if err := neighborRepo.RecordNeighborsByMAC(discCtx, apMAC, specs); err != nil {
					slog.Default().Warn("hostapd: persist wifi edges failed", "error", err)
				}
			})
			hostapdSrc.Start(discCtx)
			activeSources = append(activeSources, "hostapd")
		}
		// dns_log: Tier-1 router signal, tails the dnsmasq query log for passive
		// DNS fingerprinting (devices that block inbound probes still do DNS).
		if w.cfg.Scanner.Discovery.DNSLog.Enabled {
			dnsLogSrc := scannerv2discovery.NewDNSLogSource(interval, w.cfg.Scanner.Discovery.DNSLog.Path, w.discSvc, slog.Default())
			dnsLogSrc.Start(discCtx)
			activeSources = append(activeSources, "dns_log")
		}
		// arp_scan: active ARP who-has sweep of the whole network CIDR. The only
		// source that covers the entire broadcast domain with NO router access
		// (every host must answer ARP, even firewalled ones). Needs the
		// WITH_ARPSCAN build tag + CAP_NET_RAW; NewARPScanSource returns nil in the
		// default build or when raw sockets are unavailable (no CAP_NET_RAW), so the
		// nil guard skips it silently in those cases.
		if w.cfg.Scanner.Discovery.ARPScan.Enabled {
			if arpScanSrc := scannerv2discovery.NewARPScanSource(
				w.cfg.Network.CIDR, interval, w.cfg.Scanner.ARPScan.Interface,
				w.discSvc, slog.Default(),
			); arpScanSrc != nil {
				arpScanSrc.Start(discCtx)
				activeSources = append(activeSources, "arp_scan")
			}
		}
		// Frame-listener sinks share the neighborRepo declared above.
		persistFrameNeighbors := func(source, localMAC string, specs []scannerv2.NeighborSpec) {
			if err := neighborRepo.RecordNeighborsByMAC(discCtx, localMAC, specs); err != nil {
				slog.Default().Warn(source+" frame: persist neighbors failed", "error", err)
			}
		}
		lldpSink := func(localMAC string, edges []scannerv2discovery.LLDPEdge) {
			specs := make([]scannerv2.NeighborSpec, 0, len(edges))
			for _, e := range edges {
				specs = append(specs, scannerv2.NeighborSpec{
					NeighborMAC: e.NeighborMAC, Protocol: e.Protocol,
					LocalPort: e.LocalPort, RemotePort: e.RemotePort,
				})
			}
			persistFrameNeighbors("lldp", localMAC, specs)
		}
		cdpSink := func(localMAC string, edges []scannerv2discovery.CDPEdge) {
			specs := make([]scannerv2.NeighborSpec, 0, len(edges))
			for _, e := range edges {
				specs = append(specs, scannerv2.NeighborSpec{
					NeighborMAC: e.NeighborMAC, Protocol: e.Protocol,
					LocalPort: e.LocalPort, RemotePort: e.RemotePort,
				})
			}
			persistFrameNeighbors("cdp", localMAC, specs)
		}
		// lldp_frame: passive LLDPDU frame listener (ethertype 0x88cc). Only
		// available in WITH_LLDP builds (needs CAP_NET_RAW); NewLLDPFrameSource
		// returns nil in the default build, so this is a no-op there. Captured
		// adjacencies persist through the neighbor sink (#501): the listener
		// knows only the surveyed interface's MAC, so the local end resolves
		// via RecordNeighborsByMAC and rows land in device_neighbors with the
		// same (device_id, neighbor_mac, protocol) merge semantics as scanned
		// and agent-reported neighbors. The sink runs on the per-interface
		// listener goroutine — it only writes device_neighbors in short
		// transactions on the busy-retry handle, never device rows, so it
		// cannot corrupt the coordinator's serialized upserts. Edges
		// materialize into topology_edges on the next scan of the network
		// (deriveTopologyEdges), not per frame.
		// Start BLOCKS until ctx cancel, it must run on its own goroutine
		// (called synchronously it would hang NewRouter in a WITH_LLDP build)
		// and joins the cleanup via frameSrcWG.
		if lldpSrc := scannerv2discovery.NewLLDPFrameSource(
			w.cfg.Scanner.Discovery.LLDPInterfaces, w.discSvc, lldpSink, slog.Default(),
		); lldpSrc != nil {
			w.frameSrcWG.Add(1)
			go func() {
				defer w.frameSrcWG.Done()
				lldpSrc.Start(discCtx)
			}()
			activeSources = append(activeSources, "lldp_frame")
		}
		// cdp_frame: passive CDP frame listener (ethertype 0x2000). Only
		// available in WITH_CDP builds (needs CAP_NET_RAW); NewCDPFrameSource
		// returns nil in the default build, so this is a no-op there. Uses the
		// same interface list and persistence semantics as LLDP (#501); the
		// CDP TLV extras (Device ID / Platform / Software Version) stay on the
		// host-event/evidence side, RecordNeighborsByMAC persists the spec
		// subset (MAC/protocol/ports) exactly like the agent-reported merge.
		if cdpSrc := scannerv2discovery.NewCDPFrameSource(
			w.cfg.Scanner.Discovery.LLDPInterfaces, w.discSvc, cdpSink, slog.Default(),
		); cdpSrc != nil {
			w.frameSrcWG.Add(1)
			go func() {
				defer w.frameSrcWG.Done()
				cdpSrc.Start(discCtx)
			}()
			activeSources = append(activeSources, "cdp_frame")
		}

		w.discSvc.SetSources(activeSources)
		slog.Info("scannerv2 passive discovery ready",
			"interval", interval.String(),
			"sources", activeSources,
			"trigger_identify", w.cfg.Scanner.Discovery.TriggerIdentify)
	}

	// ARP/ND passive presence (#497): the eBPF observer's wire-level sightings
	// enter through the SAME discovery funnel as the other sources (dedup,
	// known-host gate, optional identify) — a presence fact, not scan evidence.
	// ND sightings carry no IPv4; they ride the MAC-keyed channel (#522): an
	// unknown MAC anchors a device row, a known one is deduped away.
	// Peer reporter lifecycle (#379): one context, stopped in the shutdown
	// closure before db.Close().

	if w.peerReporter != nil {
		peerCtx, pcancel := context.WithCancel(context.Background())
		w.peerCancel = pcancel
		w.peerReporter.Start(peerCtx)
	}

	scannerv2ebpf.SetHostSighting(func(ip, mac string) {
		if mac == "" {
			return
		}
		if ip == "" {
			w.discSvc.Emit(scannerv2discovery.NewHostEvent{IP: "", MAC: mac, Source: "passive:ebpf:nd"})
			return
		}
		w.discSvc.Emit(scannerv2discovery.NewHostEvent{
			IP: ip, MAC: mac, Source: "passive:ebpf:arp",
		})
	})

	// Flow telemetry (#500): drained flow batches fold into device-level
	// speaks-with aggregates (raw per-port flows never persist) and emit a
	// change_log event the first time two MANAGED devices talk. The sink
	// hands each batch to a worker so the exporter goroutine never waits on
	// DB writes.
	w.flowSvc = flows.NewService(w.scannerDB, w.scanQueries, w.changeWatcher, slog.Default())
	scannerv2ebpf.SetFlowSink(func(batch []scannerv2ebpf.FlowSample) {
		b := batch
		go w.flowSvc.Ingest(context.Background(), b)
	})

	// SNMP trap receiver (#509): devices speaking unprompted — linkDown/linkUp,
	// coldStart, authenticationFailure — land as snmp_trap evidence on the
	// source device. Default off (extra listening socket, firewall surface);
	// a bind failure logs once and never blocks the server.

	if w.cfg.SNMPTrap.Enabled {
		w.trapReceiver = snmptrap.New(snmptrap.Config{
			Enabled:   true,
			Bind:      w.cfg.SNMPTrap.Bind,
			Community: w.cfg.SNMPTrap.Community,
		}, w.v2Engine.Repository, slog.Default())
		// coldStart is an onboarding report and linkUp a liveness signal for
		// the discovery funnel; linkDown stays evidence-only (the host may
		// legitimately be unreachable for identify right then).
		w.trapReceiver.OnSighting = func(ip, trap string) {
			if trap == "coldStart" || trap == "linkUp" {
				w.discSvc.Emit(scannerv2discovery.NewHostEvent{IP: ip, Source: "snmp_trap"})
			}
		}
		if err := w.trapReceiver.Start(); err != nil {
			slog.Error("snmp trap receiver failed to start (continuing without it)", "error", err)
			w.trapReceiver = nil
		}
	}

	// Listen-table diff (#500): newly opened LISTEN sockets on THIS host are
	// asset-anomaly events (change_log → notification rules). Default off;
	// a missing /proc (non-Linux) degrades to one warn line.

	if w.cfg.ListenWatch.Enabled {
		lwCtx, cancel := context.WithCancel(context.Background())
		w.listenWatchCancel = cancel
		listenWatcher := listenwatch.NewWatcher(listenwatch.Config{
			Enabled:     true,
			IntervalSec: w.cfg.ListenWatch.IntervalSeconds,
			DeviceIP:    w.cfg.ListenWatch.DeviceIP,
		}, w.scanQueries, w.changeWatcher, slog.Default())
		go listenWatcher.Run(lwCtx)
	}

	// Ecosystem service discovery (#729, Scout docs/02 §8): announce this
	// instance on the LAN so the Scout app's one-shot scan classifies it
	// (type=steward). Default on — the app shows nothing it cannot find, so
	// announcing IS the visibility. Three surfaces under one switch: the
	// public well-known identity endpoint, the mDNS advertisement, and the
	// UDP discovery responder. Announcing surfaces fail soft (log once,
	// continue) like the SNMP trap receiver; a failed surface only costs its
	// own discovery path, never boot.

	if w.cfg.Announce.Enabled {
		// Same default as main.go's dbPath fallback: an empty
		// database.sqlite.path means ./data, and the instance-id file must
		// land there — not in the process CWD.
		dbPath := w.cfg.Database.SQLite.Path
		if dbPath == "" {
			dbPath = "./data/mibee.db"
		}
		ident := discovery.LoadIdentity(filepath.Dir(dbPath), w.cfg.Announce.Name, slog.Default())
		w.r.Get("/.well-known/mibee-service", handler.WellKnownHandler(ident, version.Version))
		if w.cfg.Announce.MDNS {
			w.discoveryMDNS = discovery.NewRegistrar(ident.ID, ident.Name, w.cfg.Server.Port, w.cfg.Announce.TLS)
			if err := w.discoveryMDNS.Start(); err != nil {
				slog.Error("discovery: mdns advertise failed to start (continuing without it)", "error", err)
				w.discoveryMDNS = nil
			} else {
				slog.Info("discovery: mdns advertising", "type", discovery.ServiceType,
					"instance", ident.Name, "api_port", w.cfg.Server.Port)
			}
		}
		if w.cfg.Announce.UDP {
			udpPort := w.cfg.Announce.UDPPort
			if udpPort <= 0 {
				udpPort = discovery.DefaultUDPPort
			}
			w.discoveryUDP = discovery.NewResponder(ident.ID, ident.Name, w.cfg.Server.Port, w.cfg.Announce.TLS, udpPort)
			if err := w.discoveryUDP.Start(); err != nil {
				slog.Error("discovery: udp responder failed to start (continuing without it)",
					"error", err, "port", udpPort)
				w.discoveryUDP = nil
			} else {
				slog.Info("discovery: udp responder listening",
					"port", w.discoveryUDP.Port(), "probe", discovery.DiscoveryProbeV1)
			}
		}
	}

	// Agent command service: constructed BEFORE the scheduler so the ScanFunc
	// binding below can close over it (agent-network tasks dispatch through it
	// instead of running a local scan).
	w.agentCmdSvc = service.NewAgentCommandService(w.scanQueries, w.cfg.AgentFleet.RemoteOpsEnabled, w.cfg.Scanner.AllowReservedTargets)

	// Agent version management: additive agent_status metadata columns, signed
	// manifest manager and update policy/reconciler service. The command
	// service resolves the runtime minimum agent version through the update
	// service so policy updates take effect without a restart.
	if err := agentupdate.EnsureSchema(context.Background(), w.dbConn); err != nil {
		slog.Warn("agent update schema unavailable; version metadata limited", "error", err)
	}
	cacheDir := strings.TrimSpace(w.cfg.AgentFleet.Update.CacheDir)
	if cacheDir == "" {
		if dbPath := strings.TrimSpace(w.cfg.Database.SQLite.Path); dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
			cacheDir = filepath.Join(filepath.Dir(dbPath), "agent-updates")
		}
	}
	updateMgr, updateErr := agentupdate.NewManager(agentupdate.Options{
		CacheDir:    cacheDir,
		ManifestURL: w.cfg.AgentFleet.Update.ManifestURL,
		PublicKeys:  w.cfg.AgentFleet.Update.ManifestPublicKeys,
	})
	if updateErr != nil {
		slog.Warn("agent update manifest manager unavailable; updates disabled", "error", updateErr)
		updateMgr = nil
	}
	w.agentUpdateManager = updateMgr
	w.agentUpdateSvc = service.NewAgentUpdateService(w.scanQueries, w.agentCmdSvc, w.agentUpdateManager, w.cfg, w.settingsSvc, slog.Default())
	w.agentCmdSvc.SetMinVersionSource(w.agentUpdateSvc.MinAgentVersion)

	// Wake-on-LAN: additive tables are installed by the service constructor
	// (existing databases keep their SchemaVersion; fresh ones get the same
	// DDL from db/schema.sql). The verifier + cron scheduler run even when the
	// feature switch is off, but every Request short-circuits with 403.
	w.wakeSvc, w.wakeErr = wake.NewService(context.Background(), w.dbConn, w.cfg.Wake, w.agentCmdSvc,
		wakeAuditAdapter{repo: w.auditRepo}, slog.Default())
	if w.wakeErr != nil {
		slog.Error("wake: init failed; feature unavailable", "error", w.wakeErr)
		w.wakeSvc = nil
	} else {
		w.wakeSvc.Start(context.Background())
		if w.cfg.Wake.Enabled {
			slog.Info("wake: feature enabled",
				"port", w.cfg.Wake.DefaultPort, "cooldown_s", w.cfg.Wake.CooldownSeconds,
				"verify_timeout_s", w.cfg.Wake.VerifyTimeoutSeconds,
				"remote_enabled", w.cfg.Wake.Remote.Enabled)
		}
	}

	// Scheduler: cron-driven scan tasks. The ScanFunc binding is the
	// local-vs-agent dispatcher: a task whose resolved network is
	// agent-managed (networks.agent_id set) has no local scanner path, the
	// agent IS the scanner there, so the tick enqueues a scan command for
	// that agent; everything else runs the local pipeline via the runner.
	w.scanScheduler, w.schedErr = scannerv2scheduler.New(w.scanQueries, w.dbConn,
		func(ctx context.Context, taskID int64, targets string, timeout time.Duration, concurrentHosts int, credentialID int64, networkID *int64) {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("scan_func_panic", "task_id", taskID, "panic", r)
				}
			}()
			if agentID := agentForNetwork(w.dbConn, networkID); agentID != "" {
				dispatchAgentScan(ctx, w.dbConn, w.scanQueries, w.agentCmdSvc, taskID, targets, timeout, agentID, credentialID)
				return
			}
			w.scanRunner.Run(ctx, taskID, targets, timeout, concurrentHosts, w.cfg.Scanner.PersistRawEvidence, credentialID)
		}, slog.Default())
	if w.schedErr != nil {
		slog.Error("failed to create scan scheduler", "error", w.schedErr)
		w.scanScheduler = nil
	}

	w.scanTaskService = scannerv2task.New(w.scanQueries, w.dbConn, w.scanScheduler, w.cfg.Scanner.AllowReservedTargets)
	w.scannerHandler = handler.NewScannerHandler(w.v2Engine, w.scanRunner)
	w.scannerTaskHandler = handler.NewScannerTaskHandler(w.scanTaskService)
	w.scannerResultHandler = handler.NewScannerResultHandler(w.scanQueries, w.dbConn, service.NewScannerResultService(w.scanQueries))
	registerScannerRoutes(w.r, w.scopeResolver, w.scanLimiter, w.scannerHandler, w.scannerTaskHandler, w.scannerResultHandler)

	// --- Synthetic probing (拨测): user-configured external targets ---
	// blackbox_exporter-style modules (http/tls/tcp/icmp) against explicit
	// endpoints; the tls leg reuses the scanner's CollectCertChain. Reads →
	// probe:read (viewer+); CRUD + trigger → probe:manage (operator+). NOT
	// network-scoped: #138's object-level scope guards the internal inventory,
	// while probing aims at arbitrary external endpoints by design.
	// The probe_ext.db side store (heartbeat.db pattern - additive DDL, no
	// SchemaVersion bump) opens BEFORE the engine so the same handle serves as
	// the per-stage timing sink (#717) and the egress/path/episode store
	// (#716/#718/#719/#720).
}
