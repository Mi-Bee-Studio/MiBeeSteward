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
	"path/filepath"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"mibee-steward/internal/changedetect"
	"mibee-steward/internal/config"
	scannerv2 "mibee-steward/internal/service/scannerv2"
	scannerv2ebpf "mibee-steward/internal/service/scannerv2/ebpf"
	scannerv2engine "mibee-steward/internal/service/scannerv2/engine"
	scannerv2probe "mibee-steward/internal/service/scannerv2/probe"
	scannerv2reconcile "mibee-steward/internal/service/scannerv2/reconcile"
	scannerv2runner "mibee-steward/internal/service/scannerv2/runner"
	"mibee-steward/internal/service/workerutil"
)

func (w *routerWiring) phaseScannerEngine() {
	w.networkID = resolveNetworkID(w.dbConn, w.cfg)

	// Construct the v2 engine: probes/classifiers/handlers + persistence + eBPF observer.
	// Port spec: prefer the configured default_ports (config.yaml
	// scanner.pipeline_defaults.default_ports) and fall back to the v2 default
	// set if unset. The default set covers web/admin + cameras + prometheus +
	// databases + mail + remote-access so the common inventory cases are caught
	// out of the box.
	w.scannerPortSpec = w.cfg.Scanner.PipelineDefaults.DefaultPorts
	if w.scannerPortSpec == "" {
		w.scannerPortSpec = config.DefaultScanPortSpec
	}
	// Fingerprint corpus management: the managed dir is where web-uploaded
	// corpora live (scanner.fingerprint_managed_dir, derived from the
	// database directory when unset). Load precedence everywhere (engine
	// startup, distribution endpoint, admin view): fingerprint_path >
	// managed > embedded. Computed here so the engine gets it too — without
	// it a restart would silently drop the web-managed corpus.
	w.fpManagedDir = w.cfg.Scanner.FingerprintManagedDir
	if w.fpManagedDir == "" {
		w.fpManagedDir = filepath.Join(filepath.Dir(w.cfg.Database.SQLite.Path), "fingerprints")
	}

	// SNMPv3 credential resolver (issue #135). Build the AES-GCM cipher from
	// security.master_key, then a resolver that decrypts credential rows on
	// demand. When the master key is unset/invalid, credResolver is nil and the
	// engine falls back to the v1/v2c community path (existing deployments keep
	// working). The handler layer also gets these for the credential CRUD API.
	w.credCipher, w.credResolver = buildCredentialCipher(w.dbConn, w.cfg)

	// Passive-discovery seed evidence (#377): the discovery service (created
	// below, the engine is also its identify target, hence the late binding)
	// caches overheard hostnames/mDNS/SSDP announcements; every scan pulls
	// them as seed evidence ahead of classification, so the fingerprint rules
	// see the passive channel even when active queries go unanswered.

	w.seedFromPassive = func(ip string) []scannerv2.Evidence {
		if w.discSvcRef == nil {
			return nil
		}
		return w.discSvcRef.EvidenceFor(ip)
	}

	w.v2Engine, w.engineErr = scannerv2engine.NewEngine(w.dbConn, scannerv2engine.Config{
		PortSpec:              w.scannerPortSpec,
		MaxConcurrentHosts:    w.cfg.Scanner.MaxConcurrentHosts,
		AllowReservedTargets:  w.cfg.Scanner.AllowReservedTargets,
		MaxConcurrentScans:    w.cfg.Scanner.MaxConcurrentScans,
		PerHostTimeout:        time.Duration(w.cfg.Scanner.DefaultTimeout) * time.Second,
		PerProbeTimeout:       time.Duration(w.cfg.Scanner.PerProbeTimeout) * time.Second,
		PersistRawEvidence:    w.cfg.Scanner.PersistRawEvidence,
		SeedEvidence:          w.seedFromPassive,
		SeedTTL:               time.Duration(w.cfg.Scanner.Discovery.SeedTTLSeconds) * time.Second,
		OUIPath:               w.cfg.Scanner.OUIPath,
		FingerprintPath:       w.cfg.Scanner.FingerprintPath,
		FingerprintManagedDir: w.fpManagedDir,
		SNMPCommunity:         w.cfg.Scanner.SNMPCommunity,
		CredResolver:          w.credResolver,
		RouterARP: scannerv2probe.RouterARPConfig{
			Routers:   w.cfg.Scanner.RouterARP.Routers,
			Community: routerCommunity(w.cfg.Scanner),
			Timeout:   time.Duration(routerTimeout(w.cfg.Scanner)) * time.Second,
		},
		RDNS: scannerv2probe.RDNSConfig{
			DNSServers: w.cfg.Scanner.RDNS.DNSServers,
			Timeout:    time.Duration(rdnsTimeout(w.cfg.Scanner)) * time.Second,
		},
		MDNS: scannerv2probe.MDNSConfig{
			UnicastQueries: w.cfg.Scanner.MDNS.UnicastQueries,
		},
		HeartbeatInterval: w.cfg.Heartbeat.DefaultInterval,
		HeartbeatTimeout:  w.cfg.Heartbeat.Timeout,
		NetworkID:         w.networkID,
		EBPF: scannerv2ebpf.Config{
			Enabled:    w.cfg.Scanner.EBPF.Enabled,
			Interfaces: w.cfg.Scanner.EBPF.Interfaces,
			Flows: scannerv2ebpf.FlowExporterConfig{
				ExportIntervalSec: w.cfg.Scanner.EBPF.Flows.ExportIntervalSec,
				MapEntries:        w.cfg.Scanner.EBPF.Flows.MapEntries,
			},
		},
	}, slog.Default())
	if w.engineErr != nil {
		slog.Error("failed to init scannerv2 engine", "error", w.engineErr)
	}

	// Runner: connects the engine to run/result persistence + the device bridge.
	w.scanRunner = scannerv2runner.New(w.v2Engine, w.scanQueries, w.scannerDB, w.heartbeatSvc, w.networkID, slog.Default())
	w.scanRunner.SetRepo(w.v2Engine.Repository)                // device-identity upsert (ResolveDeviceIdentity / ApplyDeviceIdentity)
	w.scanRunner.SetLostThreshold(w.cfg.Scanner.LostThreshold) // scanner.lost_threshold (default 2; <=0 keeps default)
	// Local anchor (#522), startup pass: fill the center's own interface MACs
	// into its device rows so MAC-keyed neighbor sources (LLDP/CDP frames,
	// hostapd edges) find their local anchor immediately after an upgrade,
	// without waiting for the first scan. The per-scan finalize repeats it.
	w.scanRunner.AnchorLocalInterfaces(context.Background())

	// Change detection (Phase 3): the center records device_added/changed/lost
	// events to change_log + pushes in-process Watcher subscribers. The agent
	// does NOT set this (change detection is a center concern; agents only
	// forward raw HostReports). The watcher is the foundation for a future
	// /watch SSE endpoint (Step 4 exposes a query API on top of change_log).
	w.changeWatcher = changedetect.NewWatcher(slog.Default())
	// Cooldown dedup: a device_changed/device_recovered for the same device
	// within 15 minutes is suppressed (the devices row already reflects the
	// current state; change_log records transitions, not every observation).
	// device_added/device_lost are never throttled. See changedetect.DBRecorder.
	w.changeRecorder = changedetect.NewDBRecorder(w.scanQueries, w.changeWatcher, 15*time.Minute, slog.Default())
	w.scanRunner.SetChangeRecorder(w.changeRecorder)

	// Lease sweeper: background expiration of agent-managed devices whose
	// snapshots have gone stale (the agent stopped reporting them). This
	// replaces the per-report DetectLost that used to run on every agent POST
	// (O(whole network) each time). Center-only; scope is agent networks
	// (networks.agent_id non-empty), the center's own network keeps using
	// the local-scan DetectLost path + heartbeat. Stopped in the cleanup
	// closure below before db.Close().
	// The lease TTL must cover the scan cadence, not the agent's 30s status
	// heartbeat: a scan-origin report is the only batch that refreshes leases,
	// and the default cadence is 10m. A 5m TTL marked every agent-managed
	// device offline between scans (field-found 2026-12-14: lan-62 oscillated
	// 27 online → 0 → 47 every cycle, and the network-center looked broken).
	// 20m tolerates two missed scans; an explicit
	// scanner.agent_lease_ttl still wins.
	w.leaseTTL = parseDurationOrDefault(w.cfg.Scanner.AgentLeaseTTL, 20*time.Minute)
	w.leaseSweepInterval = parseDurationOrDefault(w.cfg.Scanner.LeaseSweepInterval, 60*time.Second)
	w.leaseSweepCtx, w.leaseSweepCancel = context.WithCancel(context.Background())
	w.leaseSweeper = scannerv2runner.NewLeaseSweeper(w.scanRunner, w.leaseSweepInterval, w.leaseTTL, slog.Default())
	w.leaseSweeper.Start(w.leaseSweepCtx)

	// Network-attribution reconciliation (issue #19 Layer 3): a slow background
	// audit that detects devices whose IP has drifted outside their stamped
	// network's CIDR. This is the bottom-line defense, it catches drift the
	// Layer 1 (dispatch) + Layer 2 (ingestion) boundary checks miss (e.g. a
	// network without a cidr, or a future code path that bypasses them).
	// Detect-and-report only; correction stays a human decision (Layer 4).
	// Center-only; stopped in the cleanup closure below before db.Close().
	w.reconcileInterval = parseDurationOrDefault(w.cfg.Scanner.ReconcileInterval, time.Hour)
	w.reconcileCtx, w.reconcileCancel = context.WithCancel(context.Background())
	w.reconciler = scannerv2reconcile.New(w.dbConn, w.reconcileInterval, prometheus.DefaultRegisterer, slog.Default())
	w.reconciler.Start(w.reconcileCtx)

	// host_services uuid backfill (#612): RecordServices resolves device_uuid
	// at write time, but rows written before their device row existed are
	// never revisited — agent-fed networks bypass RecordServices entirely and
	// one-shot identify triggers never re-run, so the rows sit at '' forever
	// (observed 67/67 on a rebuilt center DB). One pass at startup (heals the
	// previous instance's leftovers) plus an hourly tick; the sweep is a
	// single idempotent UPDATE that no-ops when nothing matches. Center-only;
	// stopped in the cleanup closure below before db.Close().
	w.hsBackfillCtx, w.hsBackfillCancel = context.WithCancel(context.Background())
	go func(repo scannerv2.Repository) {
		run := func(ctx context.Context) {
			n, err := repo.BackfillHostServiceUUIDs(ctx)
			switch {
			case err != nil:
				slog.Default().Debug("host_services uuid backfill failed", "error", err)
			case n > 0:
				slog.Default().Info("host_services uuid backfill healed rows", "rows", n)
			}
		}
		run(w.hsBackfillCtx)
		workerutil.Periodic(w.hsBackfillCtx, time.Hour, 30*time.Minute, "host-services-uuid-backfill", func(cycle context.Context) error {
			n, err := repo.BackfillHostServiceUUIDs(cycle)
			if err != nil {
				slog.Default().Debug("host_services uuid backfill failed", "error", err)
			} else if n > 0 {
				slog.Default().Info("host_services uuid backfill healed rows", "rows", n)
			}
			return err
		})
	}(w.v2Engine.Repository)

	// Passive discovery service: a long-running, near-zero-traffic watcher that
	// spots newly-appeared hosts between scheduled scans by diffing router/local
	// ARP tables and passively listening for mDNS/SSDP. New hosts are fed through
	// the SAME device bridge as scans (so they get device_added events + heartbeat
	// seeding). Sources are enabled per config; the coordinator is always
	// constructed so the config surface is stable, but its goroutine + sources
	// only start when scanner.discovery.enabled is true. Stopped in the cleanup
	// closure below before db.Close().
	// Federated-peer reporter (#379): mirrors this center's own network to a
	// peer center over the agent-report channel (the peer's ingestion, lease
	// sweeper and change detection run the same pipeline as for Rust agents).
	// The scan sink and the discovery Forward hook below share it; STOPPED in
	// the shutdown closure before db.Close(). Deliberately no command channel
	// - a peer never dispatches into the other segment.
}
