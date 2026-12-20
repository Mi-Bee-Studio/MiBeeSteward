// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

// Gateway probe plumbing (#752/#753): the center enqueues a `gateway_probe`
// command (STUN list from the probe.nat overlay, PUBLIC + user nodes only)
// and, on completion, lands the agent's evidence into the network's router
// device scan_attributes.gateway. Best-effort end to end: a failed probe or
// a missing router row logs and moves on — profile data, not inventory.
//
// Command-channel separation of concerns: no secret ever rides the payload
// (the STUN list is endpoints only), matching the probe.plan contract.

// DispatchGatewayProbe enqueues one gateway_probe command per agent in the
// list. Called from the probe.nat settings subscriber and at startup when
// the switch is on.
func (s *AgentCommandService) DispatchGatewayProbe(ctx context.Context, agents []string, servers []string, timeoutMS int) (int, error) {
	if len(servers) == 0 {
		return 0, nil
	}
	payload, err := json.Marshal(map[string]any{
		"servers":    servers,
		"timeout_ms": timeoutMS,
	})
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, agentID := range agents {
		if _, err := s.queries.CreateAgentCommand(ctx, db.CreateAgentCommandParams{
			AgentID: agentID,
			Command: "gateway_probe",
			Payload: string(payload),
		}); err != nil {
			slog.Warn("gateway probe: enqueue failed", "agent_id", agentID, "error", err)
			continue
		}
		sent++
	}
	return sent, nil
}

// gatewayReportPayload mirrors the agent-rs gateway.GatewayReport wire shape
// (snake_case, identical fields).
type gatewayReportPayload struct {
	CheckedAt       string `json:"checked_at"`
	UpnpAvailable   bool   `json:"upnp_available"`
	UpnpServer      string `json:"upnp_server"`
	WanIP           string `json:"wan_ip"`
	PortMappingOK   bool   `json:"port_mapping_ok"`
	NATMapping      string `json:"nat_mapping"`
	PublicIP        string `json:"public_ip"`
	StunServersSeen int    `json:"stun_servers_seen"`
	HolePunchViable bool   `json:"hole_punch_viable"`
	Note            string `json:"note"`
}

// IngestGatewayProbe consumes one gateway_probe completion: the command row
// identifies the reporting agent, the agent's network's primary router
// device receives the profile under scan_attributes.gateway. Read-modify-
// write preserves every other engine-owned attribute section.
func (s *AgentCommandService) IngestGatewayProbe(ctx context.Context, commandID int64, status, result string) error {
	if status != "done" || result == "" {
		return nil
	}
	cmd, err := s.queries.GetAgentCommand(ctx, commandID)
	if err != nil {
		return nil // row raced a cleanup; nothing to attribute
	}
	if cmd.Command != "gateway_probe" {
		return nil
	}
	var report gatewayReportPayload
	if err := json.Unmarshal([]byte(result), &report); err != nil {
		slog.Warn("gateway probe: result decode failed", "command_id", commandID, "error", err)
		return nil
	}
	if report.NATMapping == "" && !report.UpnpAvailable && report.WanIP == "" {
		return nil // nothing to record
	}

	net, err := s.queries.GetNetworkByAgentID(ctx, &cmd.AgentID)
	if err != nil || net.ID == 0 {
		slog.Debug("gateway probe: no network for agent", "agent_id", cmd.AgentID)
		return nil
	}
	if aerr := s.AttachGatewayProfile(ctx, net.ID, GatewayProfileInput{
		CheckedAt:       report.CheckedAt,
		UpnpAvailable:   report.UpnpAvailable,
		UpnpServer:      report.UpnpServer,
		WanIP:           report.WanIP,
		PortMappingOK:   report.PortMappingOK,
		NATMapping:      report.NATMapping,
		PublicIP:        report.PublicIP,
		StunServersSeen: report.StunServersSeen,
		HolePunchViable: report.HolePunchViable,
		Note:            report.Note,
	}); aerr != nil {
		slog.Debug("gateway probe: attach failed", "network_id", net.ID, "error", aerr)
		return nil
	}
	slog.Info("gateway probe: profile recorded", "agent_id", cmd.AgentID, "network_id", net.ID,
		"nat_mapping", report.NATMapping, "upnp", report.UpnpAvailable)
	return nil
}

// GatewayProfileInput is the profile payload shared by the agent command
// ingest and the center's own (agent-less) gateway probe.
type GatewayProfileInput struct {
	CheckedAt       string
	UpnpAvailable   bool
	UpnpServer      string
	WanIP           string
	PortMappingOK   bool
	NATMapping      string
	PublicIP        string
	StunServersSeen int
	HolePunchViable bool
	Note            string
}

// AttachGatewayProfile writes one gateway profile onto the network's gateway
// device under scan_attributes.gateway, preserving every other attribute
// section. Used by the agent command ingest and by the center-local probe, so
// a center-managed network gets the same NAT verdict as an agent-fed one.
func (s *AgentCommandService) AttachGatewayProfile(ctx context.Context, networkID int64, in GatewayProfileInput) error {
	gw, err := s.queries.GetGatewayDeviceForNetwork(ctx, &networkID)
	if err != nil {
		return fmt.Errorf("no gateway device in network %d: %w", networkID, err)
	}
	var attrs domain.ScanAttributes
	if gw.ScanAttributes != "" {
		attrs, _ = domain.UnmarshalScanAttributes(gw.ScanAttributes)
	}
	checked := in.CheckedAt
	if checked == "" {
		checked = time.Now().UTC().Format(time.RFC3339)
	}
	attrs.Gateway = &domain.GatewayProfile{
		CheckedAt:       checked,
		UpnpAvailable:   in.UpnpAvailable,
		UpnpServer:      in.UpnpServer,
		WanIP:           in.WanIP,
		PortMappingOK:   in.PortMappingOK,
		NATMapping:      in.NATMapping,
		PublicIP:        in.PublicIP,
		StunServersSeen: in.StunServersSeen,
		HolePunchViable: in.HolePunchViable,
		Note:            in.Note,
	}
	marshaled, err := domain.MarshalScanAttributes(attrs)
	if err != nil {
		return fmt.Errorf("marshal gateway profile: %w", err)
	}
	if err := s.queries.UpdateScanAttributes(ctx, db.UpdateScanAttributesParams{
		ScanAttributes: marshaled,
		ID:             gw.ID,
	}); err != nil {
		return fmt.Errorf("write gateway profile: %w", err)
	}
	// One profile per network: clear the section from any other row. A stale
	// copy left by an earlier mis-selected target (a parked placeholder or a
	// mesh AP) would otherwise sit next to the fresh verdict as a second,
	// contradictory one.
	if err := s.clearStrayGatewayProfiles(ctx, networkID, gw.ID); err != nil {
		slog.Warn("gateway probe: stray profile cleanup failed", "network_id", networkID, "error", err)
	}
	return nil
}

// ReconcileGatewayProfiles moves a network's gateway evidence onto the row
// that actually owns it (the network's gateway device) and clears duplicates.
// It deliberately never invents a profile: a network with no evidence keeps
// showing "not observed" rather than a guessed NAT type. Startup runs this to
// repair rows written while gateway selection ignored parked placeholders and
// secondary routers.
func (s *AgentCommandService) ReconcileGatewayProfiles(ctx context.Context, networkID int64) error {
	gw, err := s.queries.GetGatewayDeviceForNetwork(ctx, &networkID)
	if err != nil {
		return nil // no gateway row: there is nothing that may own the profile
	}
	rows, err := s.queries.ListGatewayProfileRows(ctx, &networkID)
	if err != nil {
		return fmt.Errorf("list gateway profiles: %w", err)
	}
	onGateway := false
	for _, row := range rows {
		if row.ID == gw.ID {
			onGateway = true
		}
	}
	if onGateway {
		return s.clearStrayGatewayProfiles(ctx, networkID, gw.ID)
	}
	// No profile on the gateway row yet: move the freshest stray one over.
	// AttachGatewayProfile writes it and clears every remaining copy.
	var freshest *domain.GatewayProfile
	var freshestAt time.Time
	for _, row := range rows {
		attrs, uerr := domain.UnmarshalScanAttributes(row.ScanAttributes)
		if uerr != nil || attrs.Gateway == nil {
			continue
		}
		at, perr := time.Parse(time.RFC3339, attrs.Gateway.CheckedAt)
		if perr != nil {
			at = time.Time{}
		}
		if freshest == nil || at.After(freshestAt) {
			freshest = attrs.Gateway
			freshestAt = at
		}
	}
	if freshest == nil {
		return nil
	}
	return s.AttachGatewayProfile(ctx, networkID, GatewayProfileInput{
		CheckedAt:       freshest.CheckedAt,
		UpnpAvailable:   freshest.UpnpAvailable,
		UpnpServer:      freshest.UpnpServer,
		WanIP:           freshest.WanIP,
		PortMappingOK:   freshest.PortMappingOK,
		NATMapping:      freshest.NATMapping,
		PublicIP:        freshest.PublicIP,
		StunServersSeen: freshest.StunServersSeen,
		HolePunchViable: freshest.HolePunchViable,
		Note:            freshest.Note,
	})
}

// clearStrayGatewayProfiles removes scan_attributes.gateway from every row of
// the network except keepID, preserving all other attribute sections.
func (s *AgentCommandService) clearStrayGatewayProfiles(ctx context.Context, networkID, keepID int64) error {
	rows, err := s.queries.ListGatewayProfileRows(ctx, &networkID)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.ID == keepID || strings.TrimSpace(row.ScanAttributes) == "" {
			continue
		}
		attrs, uerr := domain.UnmarshalScanAttributes(row.ScanAttributes)
		if uerr != nil || attrs.Gateway == nil {
			continue
		}
		attrs.Gateway = nil
		marshaled, merr := domain.MarshalScanAttributes(attrs)
		if merr != nil {
			return merr
		}
		if uerr := s.queries.UpdateScanAttributes(ctx, db.UpdateScanAttributesParams{
			ScanAttributes: marshaled,
			ID:             row.ID,
		}); uerr != nil {
			return uerr
		}
	}
	return nil
}
