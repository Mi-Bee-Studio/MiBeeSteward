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
	"net"
	"strings"
	"time"

	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/probe"
)

// runCenterGatewayProbes profiles the NAT mapping behavior of CENTER-MANAGED
// networks (agent_id empty). The agent command channel can only probe networks
// that have an agent; a center that scans a LAN itself is also a collector and
// must be able to answer the same question. It keeps two local UDP sockets on
// the network interface and asks every configured STUN server, so the
// EIM/EDM verdict lands on the network's gateway device exactly like an
// agent-reported profile. Best-effort: a failed probe logs and never blocks
// startup or the settings change that triggered it.
func runCenterGatewayProbes(cfg *config.Config, settingsSvc *service.SettingsService, queries *db.Queries, cmdSvc *service.AgentCommandService, logger *slog.Logger) {
	if queries == nil || cmdSvc == nil || cfg == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	// probe.nat lives in the settings overlay, not in YAML (config.Probe has
	// no NAT field): the overlay is the only source, absent = disabled.
	natCfg := config.ProbeNATConfig{}
	if settingsSvc != nil {
		var stored config.ProbeNATConfig
		if settingsSvc.Get(service.SettingProbeNat, &stored) {
			natCfg = stored
		}
	}
	config.NormalizeProbeNAT(&natCfg)
	if !natCfg.EffectiveEnabled() {
		return
	}
	servers := make([]string, 0, len(natCfg.Servers))
	for _, s := range natCfg.Servers {
		if s.Enabled {
			servers = append(servers, s.Endpoint)
		}
	}
	if len(servers) < 2 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nets, err := queries.ListNetworks(ctx)
	if err != nil {
		logger.Warn("center gateway probe: network list failed", "error", err)
		return
	}
	for _, n := range nets {
		if n.AgentID != nil && strings.TrimSpace(*n.AgentID) != "" {
			continue // an agent owns this network's gateway probe
		}
		cidr := ""
		if n.Cidr != nil {
			cidr = *n.Cidr
		}
		if cidr == "" {
			continue
		}
		src := localIPInCIDR(cidr)
		if src == "" {
			logger.Debug("center gateway probe: no local interface in network", "network", n.Name, "cidr", cidr)
			continue
		}
		res := probe.ProbeNATMapping(src, servers, 2*time.Second)
		if res.Mapping == "" && res.PublicIP == "" {
			logger.Info("center gateway probe: no evidence", "network", n.Name, "source_ip", src,
				"servers_seen", res.ServersSeen, "note", res.Note)
			continue
		}
		if aerr := cmdSvc.AttachGatewayProfile(ctx, n.ID, service.GatewayProfileInput{
			CheckedAt:       time.Now().UTC().Format(time.RFC3339),
			NATMapping:      res.Mapping,
			PublicIP:        res.PublicIP,
			StunServersSeen: res.ServersSeen,
			Note:            res.Note,
		}); aerr != nil {
			logger.Warn("center gateway probe: attach failed", "network", n.Name, "error", aerr)
			continue
		}
		logger.Info("center gateway probe: profile recorded", "network", n.Name, "source_ip", src,
			"nat_mapping", res.Mapping, "public_ip", res.PublicIP, "servers_seen", res.ServersSeen)
	}
}

// localIPInCIDR returns the center's own IPv4 address inside cidr (the source
// the mapping test must bind to), or "" when the center is not on that segment.
func localIPInCIDR(cidr string) string {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet == nil {
		return ""
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() {
			continue
		}
		if ipnet.Contains(ipn.IP) {
			return ipn.IP.String()
		}
	}
	return ""
}

// runStartupAgentGatewayProbes dispatches one gateway_probe to every agent on
// startup when probe.nat is enabled. The settings subscriber only fires on a
// change, so a long-running center kept yesterday's gateway profile until an
// operator touched the settings (field-seen: 63.60 lan-62 checked_at stuck at
// the previous day). Best-effort and async.
func runStartupAgentGatewayProbes(settingsSvc *service.SettingsService, queries *db.Queries, cmdSvc *service.AgentCommandService, logger *slog.Logger) {
	if queries == nil || cmdSvc == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	var natCfg config.ProbeNATConfig
	if settingsSvc == nil || !settingsSvc.Get(service.SettingProbeNat, &natCfg) {
		return
	}
	config.NormalizeProbeNAT(&natCfg)
	if !natCfg.EffectiveEnabled() {
		return
	}
	servers := make([]string, 0, len(natCfg.Servers))
	for _, srv := range natCfg.Servers {
		if srv.Enabled {
			servers = append(servers, srv.Endpoint)
		}
	}
	if len(servers) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	nets, err := queries.ListNetworks(ctx)
	if err != nil {
		logger.Warn("startup gateway probe: network list failed", "error", err)
		return
	}
	agents := make([]string, 0, len(nets))
	for _, n := range nets {
		if n.AgentID != nil && strings.TrimSpace(*n.AgentID) != "" {
			agents = append(agents, strings.TrimSpace(*n.AgentID))
		}
	}
	if len(agents) == 0 {
		return
	}
	sent, derr := cmdSvc.DispatchGatewayProbe(ctx, agents, servers, natCfg.BurstTimeoutMS)
	if derr != nil {
		logger.Warn("startup gateway probe: dispatch failed", "error", derr)
		return
	}
	logger.Info("startup gateway probe: dispatched", "agents", sent, "servers", len(servers))
}
