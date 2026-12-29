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
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/probeext"
	probetarget "mibee-steward/internal/service/probetarget"
	"mibee-steward/internal/service/workerutil"
)

func (w *routerWiring) phaseProbeWiring() {
	w.probeExtStore, w.err = probeext.OpenStore(probeExtDBPathFor(w.cfg))
	if w.err != nil {
		slog.Error("failed to open probe_ext store", "error", w.err)
		os.Exit(1)
	}
	w.probeEngine = probetarget.NewEngine(db.New(w.probeDB), slog.Default(), prometheus.DefaultRegisterer, w.cfg.Probe.MaxConcurrency, w.changeRecorder).
		WithNotifyFailThreshold(w.cfg.Probe.NotifyFailThreshold).
		WithPhasesSink(w.probeExtStore)
	w.probeTargetSvc = probetarget.New(db.New(w.probeDB), w.probeEngine)
	// Vantage probe dispatcher (#277): ships agent plans over the command
	// channel whenever a plan content changes (fingerprint-gated, steady
	// state is zero traffic). Same 10s cadence as the engine tick. Also owns
	// the egress echo plans and the trace block riding probe plans (#718/#719).
	w.probeDispatcher = probetarget.NewAgentDispatcher(db.New(w.probeDB), w.agentCmdSvc, slog.Default(), w.cfg.Probe)
	// Stop channel for the dispatch ticker below, without it the goroutine
	// ran forever (one leak per NewRouter call; tests call NewRouter a lot).
	w.probeDispatchCtx, w.probeDispatchCancel = context.WithCancel(context.Background())
	go workerutil.Periodic(w.probeDispatchCtx, 10*time.Second, 8*time.Second, "probe-dispatch", func(ctx context.Context) error {
		w.probeDispatcher.DispatchTick(ctx)
		return nil
	})
	w.agentProbeReportHandler = handler.NewAgentProbeReportHandler(w.probeTargetSvc)
	w.probeTargetHandler = handler.NewProbeTargetHandler(w.probeTargetSvc, w.scanQueries)
	// Egress-quality matrix (#608): seed the system targets from the effective
	// config (settings overlay ?? YAML, default-on for an absent key) at
	// startup (idempotent), then keep the verdict gauges fresh on a ticker.
	// A seed failure must not block boot - the panel degrades to no-data.
	w.probeQualitySvc = probetarget.NewQualityService(db.New(w.probeDB), w.cfg.Probe.Quality, slog.Default())
	if w.settingsSvc != nil {
		w.probeQualitySvc = w.probeQualitySvc.SetSettingsSource(w.settingsSvc)
	}
	// Pre-aggregated history (#probe-quality/history): roll raw probe_results
	// into probe_ext.db's quality_hourly once it covers the window, so the
	// 7/30-day trend is a small range read instead of a multi-second GROUP BY
	// over the highest-volume main-DB series.
	w.probeQualitySvc = w.probeQualitySvc.SetRollup(w.probeDB, w.probeExtStore.Conn())
	if err := w.probeQualitySvc.Seed(context.Background()); err != nil {
		slog.Warn("probe quality: seed failed, matrix inactive this boot", "error", err)
	}
	w.probeQualitySvc.StartRollup(context.Background())
	w.probeQualityStop = make(chan struct{})
	go w.probeQualitySvc.StartMetricsLoop(context.Background(), prometheus.DefaultRegisterer, w.probeQualityStop)
	w.probeQualityHandler = handler.NewProbeQualityHandler(w.probeQualitySvc)
	// Egress/path extension (#716/#718/#719): the probe_ext service on the
	// store opened above the engine (center-side egress rounds + path tracer).
	// Recording only.
	w.probeExtSvc = probeext.NewService(w.cfg.Probe, w.probeExtStore, db.New(w.probeDB), slog.Default())
	w.probeExtSvc.SetCenterNetworkName(w.cfg.Network.Name)
	if w.settingsSvc != nil {
		w.probeExtSvc.SetSettings(w.settingsSvc)
	}
	w.probeExtSvc.Start(context.Background())
	// Quality degradation episodes (#720): relative-baseline detection with
	// cross-confirmation, attribution, impact-only alerting. Shares the
	// probe_ext store + the change recorder the probe engine uses.
	w.episodeSvc = probeext.NewEpisodeService(w.probeExtStore, db.New(w.probeDB), w.probeDB, w.cfg.Probe.Quality.Episodes, w.changeRecorder, slog.Default())
	if w.cfg.Probe.Quality.Episodes.DetectorEnabled(w.cfg.Probe.Quality.EffectiveEnabled()) {
		w.episodeSvc.Start(context.Background())
	}
	w.probeExtHandler = handler.NewProbeExtHandler(w.probeExtSvc, w.episodeSvc)
	// Discover-then-probe autogen (#606): default OFF, periodic reconcile of
	// discovered services into device-bound targets. Same stop pattern. The
	// overlay (设置 → 拨测) merges into every sweep, so the switch flips
	// without a restart.
	w.probeAutogenSvc = probetarget.NewAutogenService(db.New(w.probeDB), w.cfg.Probe.Autogen, slog.Default())
	if w.settingsSvc != nil {
		w.probeAutogenSvc = w.probeAutogenSvc.SetSettingsSource(w.settingsSvc)
	}
	w.probeAutogenStop = make(chan struct{})
	go w.probeAutogenSvc.StartSweepLoop(context.Background(), w.probeAutogenStop)
	w.probeAutogenHandler = handler.NewAutogenHandler(w.probeAutogenSvc)
	registerProbeTargetRoutes(w.r, w.probeTargetHandler, w.probeQualityHandler, w.probeExtHandler, w.probeAutogenHandler)
	// Settings-center subscribers: a 设置 → 拨测 flip takes effect immediately
	// (reseed the matrix / run one autogen sweep), not on the next tick.
	if w.settingsSvc != nil {
		w.settingsSvc.SetSubscriber(service.SettingProbeQuality, func(json.RawMessage) {
			if err := w.probeQualitySvc.Seed(context.Background()); err != nil {
				slog.Warn("probe quality: reseed after settings change failed", "error", err)
			}
		})
		w.settingsSvc.SetSubscriber(service.SettingProbeEgress, func(raw json.RawMessage) {
			var p config.ProbeEgressPolicy
			if err := json.Unmarshal(raw, &p); err != nil {
				slog.Warn("probe egress: settings decode failed", "error", err)
				return
			}
			w.probeExtSvc.ApplyEgressPolicy(p)
		})
		w.settingsSvc.SetSubscriber(service.SettingProbeAutogen, func(json.RawMessage) {
			created, enabled, disabled, err := w.probeAutogenSvc.Sweep(context.Background())
			if err != nil {
				slog.Warn("probe autogen: sweep after settings change failed", "error", err)
				return
			}
			if created+enabled+disabled > 0 {
				slog.Info("probe autogen: sweep after settings change", "created", created, "enabled", enabled, "disabled", disabled)
			}
		})
		// #750/#753: a server-list change (or the opt-in flip) re-dispatches
		// the gateway profile: one gateway_probe command per registered
		// agent carrying the EFFECTIVE enabled list (public + user nodes).
		// The completion ingest lands evidence in scan_attributes.gateway.
		w.settingsSvc.SetSubscriber(service.SettingProbeNat, func(raw json.RawMessage) {
			var natCfg config.ProbeNATConfig
			if err := json.Unmarshal(raw, &natCfg); err != nil {
				slog.Warn("probe nat: settings change decode failed", "error", err)
				return
			}
			if !natCfg.EffectiveEnabled() {
				slog.Info("probe nat: disabled, no dispatch", "servers", len(natCfg.Servers))
				return
			}
			servers := make([]string, 0, len(natCfg.Servers))
			for _, srv := range natCfg.Servers {
				if srv.Enabled {
					servers = append(servers, srv.Endpoint)
				}
			}
			nets, err := w.scanQueries.ListNetworks(context.Background())
			if err != nil {
				slog.Warn("probe nat: network list failed", "error", err)
				return
			}
			agents := make([]string, 0, len(nets))
			for _, n := range nets {
				if n.AgentID != nil && strings.TrimSpace(*n.AgentID) != "" {
					agents = append(agents, strings.TrimSpace(*n.AgentID))
				}
			}
			sent, derr := w.agentCmdSvc.DispatchGatewayProbe(context.Background(), agents, servers, natCfg.BurstTimeoutMS)
			if derr != nil {
				slog.Warn("probe nat: dispatch failed", "error", derr)
				return
			}
			slog.Info("probe nat: gateway probe dispatched", "agents", sent, "servers", len(servers))
			// Center-managed networks (agent_id empty) cannot receive the agent
			// command, but the center is a collector too: run the same STUN
			// mapping test locally and attach the profile to their gateway.
			go runCenterGatewayProbes(w.cfg, w.settingsSvc, w.scanQueries, w.agentCmdSvc, slog.Default())
		})
	}

	// --- SNMP credential management (issue #135, SNMPv3) ---
	// CRUD for SNMP credentials (v1/v2c community strings + v3 USM auth/priv).
	// Passphrases are AES-GCM-encrypted at rest (security.master_key); the
	// list/get responses never include the secrets (masked projection). Gated by
	// CapCredManage, an admin-only capability (credentials are sensitive even
	// when masked), preserving the prior admin-only semantics.
}
