// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package runner

import (
	"strconv"
	"time"

	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/liveness"
	"mibee-steward/internal/service/scannerv2/store"
)

// ReportedHostToReport reconstructs a scannerv2.HostReport from a
// domain.ReportedHost (the wire payload an agent POSTs). The center feeds this
// through applyDeviceBridge, the same path the local scan uses, so identity
// rules (MAC-primary → (ip, network_id) fallback) and heartbeat seeding are
// identical for local and remote discovery.
//
// The Device.Fields map is populated with the keys the device bridge reads
// (inferred_type, inferred_brand, mac, hostnames, prometheus/node_exporter
// URLs, open_ports/detected_services JSON). The MAC is normalized to the
// canonical colon-lowercase form (matching store.NormalizeMAC) so the bridge's
// MAC-primary lookup matches mac_address. A MAC is also emitted as a "mac"
// evidence piece so reportMAC()'s fallback path finds it too.
func ReportedHostToReport(h domain.ReportedHost) scannerv2.HostReport {
	mac := store.NormalizeMAC(h.MAC)
	// The wire conversion is the center-side gate for every agent-reported
	// name: an agent older than the fold/passive gates can still emit
	// mojibake (broken NBNS/mDNS decoders, mojibake DHCP/DNS-sighting names),
	// and devices.name (deviceDisplayName) reads node_hostname BEFORE any
	// later backstop runs — implausible names are dropped here so neither
	// the display name nor scan_attributes can inherit them.
	wireHostname := ""
	if scannerv2.PlausibleHostname(h.Hostname) {
		wireHostname = h.Hostname
	}
	wireSysName := ""
	if h.SNMP != nil && scannerv2.PlausibleHostname(h.SNMP.SysName) {
		wireSysName = h.SNMP.SysName
	}
	fields := map[string]string{
		"inferred_type":        h.InferredType,
		"inferred_type_source": h.InferredTypeSource,
		"inferred_model":       h.InferredModel,
		"inferred_description": h.InferredDescription,
		"inferred_location":    h.InferredLocation,
		"node_hostname":        wireHostname,
		"mac":                  mac,
		"open_ports":           h.OpenPorts,
		"detected_services":    h.DetectedServices,
		"prometheus_url":       h.PrometheusURL,
		"node_exporter_url":    h.NodeExporterURL,
	}
	if wireSysName != "" {
		fields["sys_name"] = wireSysName
	}
	// Same doctrine for the wire brand (decision 2026-10-17): a junk-class
	// value (denylisted web-server name, letter-less junk) is dropped at the
	// border, so an agent older than the fold-side retirement (or any future
	// regression) cannot (re-)brand rows with software names — combined with
	// the store heal this clears legacy rows no matter which agent version
	// reports them.
	fields["inferred_brand"] = ""
	if !scannerv2.IsJunkBrand(h.InferredBrand) {
		fields["inferred_brand"] = h.InferredBrand
	}

	// The agent wire payload has no top-level OS field: hostToReported drops
	// Fields["os_type"] and the banner OS survives only inside a service's
	// Metadata (e.g. ssh "OpenSSH_for_Windows_9.5" → os_type "Windows").
	// Recover it here so os_rules device typing and scan_attributes.os survive
	// the agent round trip, mirroring SSHHandler.EnrichDevice's
	// preserveExisting semantics (first service that has one wins).
	for _, s := range h.Services {
		if os := s.Metadata["os_type"]; os != "" {
			if fields["os_type"] == "" {
				fields["os_type"] = os
			}
			break
		}
	}

	// Rebuild Services + Heartbeats (the bridge seeds heartbeat configs from
	// these; empty Heartbeats → ICMP fallback).
	services := make([]scannerv2.ServiceIdentity, 0, len(h.Services))
	for _, s := range h.Services {
		services = append(services, scannerv2.ServiceIdentity{
			Service:  s.Service,
			Port:     s.Port,
			Protocol: s.Protocol,
			Metadata: s.Metadata,
		})
	}
	heartbeats := make([]scannerv2.HeartbeatSpec, 0, len(h.Heartbeats))
	for _, hb := range h.Heartbeats {
		heartbeats = append(heartbeats, scannerv2.HeartbeatSpec{
			Method:          hb.Method,
			Target:          hb.Target,
			IntervalSeconds: hb.IntervalSeconds,
			TimeoutSeconds:  hb.TimeoutSeconds,
			SNMPCommunity:   hb.SNMPCommunity,
			SNMPOID:         hb.SNMPOID,
		})
	}

	// Emit a MAC evidence piece so reportMAC's evidence fallback resolves the
	// MAC even if a future wire shape drops the Fields["mac"] entry. Already
	// normalized above so the lookup matches mac_address.
	var evidence []scannerv2.Evidence
	if mac != "" {
		evidence = append(evidence, scannerv2.Evidence{
			Source: "active:arp",
			Kind:   "mac",
			IP:     h.IP,
			RawData: map[string]string{
				"mac": mac,
			},
		})
	}

	// Rebuild "neighbor"-kind evidence from the wire neighbors array so the
	// apply path's extractNeighbors → RecordNeighbors (and the neighbor
	// identity inference) runs identically for agent-reported hosts and local
	// scans. Rows without a MAC or protocol are dropped — extractNeighbors
	// would skip them anyway, and an empty protocol cannot be attributed.
	// Interface census (#529) + route table (#528): rebuild the wire arrays
	// as "interface"/"route" evidence so the apply path's extractors land
	// them exactly like a local scan's probe output.
	for _, ifc := range h.Interfaces {
		if ifc.IfIndex <= 0 {
			continue
		}
		evidence = append(evidence, scannerv2.Evidence{
			Source:     "agent:if_mib",
			Kind:       "interface",
			IP:         h.IP,
			Protocol:   "snmp",
			Confidence: 0.9,
			RawData: map[string]string{
				"if_index":   strconv.Itoa(ifc.IfIndex),
				"if_name":    ifc.IfName,
				"if_descr":   ifc.IfDescr,
				"mac":        ifc.MAC,
				"ip":         ifc.IP,
				"speed_mbps": strconv.FormatInt(ifc.SpeedMbps, 10),
			},
		})
	}
	for _, rt := range h.Routes {
		if rt.DestCIDR == "" || rt.NextHop == "" {
			continue
		}
		evidence = append(evidence, scannerv2.Evidence{
			Source:     "agent:route_mib",
			Kind:       "route",
			IP:         h.IP,
			Protocol:   "snmp",
			Confidence: 0.9,
			RawData: map[string]string{
				"dest":     rt.DestCIDR,
				"next_hop": rt.NextHop,
				"if_index": strconv.Itoa(rt.IfIndex),
				"proto":    rt.Proto,
			},
		})
	}
	for _, n := range h.Neighbors {
		nmac := store.NormalizeMAC(n.NeighborMAC)
		if nmac == "" || n.Protocol == "" {
			continue
		}
		raw := map[string]string{
			"neighbor_mac": nmac,
			"protocol":     n.Protocol,
		}
		for k, v := range map[string]string{
			"local_port":  n.LocalPort,
			"remote_port": n.RemotePort,
			"vlan_tag":    n.VLANTag,
			"sys_name":    n.SysName,
			"sys_desc":    n.SysDesc,
		} {
			if v != "" {
				raw[k] = v
			}
		}
		source := n.Source
		if source == "" {
			source = "agent"
		}
		evidence = append(evidence, scannerv2.Evidence{
			Source:  source,
			Kind:    "neighbor",
			IP:      h.IP,
			RawData: raw,
		})
	}

	// Liveness explainability from the wire: the agent's verdict travels into
	// the report so the row records what proved presence. Unknown basis values
	// are dropped (a buggy or newer agent cannot invent a basis the center
	// cannot explain); an agent too old to send any basis leaves the fields
	// empty, which the bridge reads as "legacy, unproven" rather than guessing.
	basis := liveness.ParseBasis(h.LivenessBasis)
	var bases []string
	for _, b := range h.LivenessBases {
		if pb := liveness.ParseBasis(b); pb != liveness.BasisNone {
			bases = append(bases, string(pb))
		}
	}
	var livenessAt time.Time
	if h.LivenessAt != "" {
		if ts, err := time.Parse(time.RFC3339, h.LivenessAt); err == nil {
			livenessAt = ts
		}
	}

	return scannerv2.HostReport{
		IP:            h.IP,
		Alive:         h.Alive,
		RTTMs:         h.RTTMs,
		Evidence:      evidence,
		Services:      services,
		Heartbeats:    heartbeats,
		LivenessBasis: string(basis),
		LivenessBases: bases,
		LivenessAt:    livenessAt,
		Device: scannerv2.DeviceRef{
			IP:     h.IP,
			Name:   wireHostname,
			Type:   h.InferredType,
			Brand:  h.InferredBrand,
			Fields: fields,
		},
	}
}
