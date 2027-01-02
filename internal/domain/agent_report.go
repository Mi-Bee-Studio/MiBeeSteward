// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package domain

import "time"

// AgentReport is the payload a discovery agent POSTs to the center's ingestion
// endpoint (POST /api/v1/agents/report). It carries one batch of scan results
// plus the agent's own identity metadata. The center authenticates the agent
// via its bearer token (which binds agent_id + network_id), so those fields
// here are advisory/cross-check rather than the source of truth.
//
// This is a flat, JSON-tagged projection of scannerv2.HostReport
// (whose nested structs DeviceRef/HostReport carry no JSON tags and aren't safe
// to ship over the wire as-is). The center reconstructs a HostReport from each
// ReportedHost via runner.ReportedHostToReport and feeds it through the same
// device bridge the local scan path uses.
type AgentReport struct {
	// AgentID is the agent's stable identifier (echoes agent_tokens.agent_id;
	// the center uses the token-bound value as authoritative).
	AgentID string `json:"agent_id"`
	// NetworkName is the human network name (e.g. "lan-62"). Advisory, the
	// center resolves network_id from the agent's token, not from this string.
	NetworkName string `json:"network_name,omitempty"`
	// NetworkCIDR is the agent's configured network CIDR (e.g. "192.168.2.0/24").
	// Advisory source of truth for the boundary check (issue #19): the center
	// backfills networks.cidr from this when its own row lacks one (agent
	// networks are created via the admin API without a cidr today), so the Layer
	// 1/2 CIDR gates can authoritatively enforce the subnet boundary. The token
	// still binds network_id; this field only supplies the cidr geometry.
	NetworkCIDR string `json:"network_cidr,omitempty"`
	// ScannedAt is when the agent ran this scan batch. The center also uses it
	// (minus its receive time) as the agent clock-skew approximation (#278).
	ScannedAt time.Time `json:"scanned_at"`
	// Meta is the fleet-observability block (#278): build/runtime identity and
	// process health, refreshed by the center into agent_status on every
	// report. Nil on agents older than this field (center keeps the last known
	// values).
	Meta *AgentMeta `json:"meta,omitempty"`
	// Hosts is the set of alive hosts discovered in this batch. Dead hosts are
	// omitted (the agent reports presence, not absence, change-detection lives
	// at the center).
	Hosts []ReportedHost `json:"hosts"`
	// Origin distinguishes how the batch was produced: "" / "scan" for the
	// output of a scan run, "passive" for hosts picked up by the agent's
	// passive discovery sources between scans. The center bridges hosts and
	// refreshes leases for both, but only a scan batch closes the pending
	// dispatch-run with its statistics (a passive trickle arriving mid-scan
	// must not complete the run with partial numbers).
	Origin string `json:"origin,omitempty"`
}

// AgentMeta is the self-description every agent ships with its reports: what
// build it runs, on what host, for how long. It is the difference between
// "some agent stopped reporting" and "agent-62 v0.5.1 on brume2 has been up
// 6h and is 40s behind the center clock" (#278).
type AgentMeta struct {
	Version    string `json:"version,omitempty"`     // mibee-agent build version
	GoVersion  string `json:"go_version,omitempty"`  // runtime.Version()
	Hostname   string `json:"hostname,omitempty"`    // os.Hostname: where it runs
	UptimeSec  int64  `json:"uptime_sec,omitempty"`  // process uptime
	ScansTotal int64  `json:"scans_total,omitempty"` // cumulative report batches shipped
	// FingerprintRev is the content hash of the corpus the agent currently
	// runs (empty for old agents): powers the fleet corpus-adoption view.
	FingerprintRev string `json:"fingerprint_rev,omitempty"`
	// SupportedModules is the probe module set this agent binary can execute
	// (#604), e.g. ["icmp","http","tls","tcp","dns"]. Absent on pre-0.2.0
	// agents; the probe dispatcher then assumes the legacy set icmp/http/tls
	// (and shields them from tcp/dns plans).
	SupportedModules []string `json:"supported_modules,omitempty"`
	// SupportedCommands is the command-channel capability set this agent
	// binary can execute (e.g. ["scan","probe","wake"]). Absent on older
	// agents; the wake dispatcher treats an absent/empty list as "no wake
	// support" instead of queueing a command the agent answers with
	// "unknown command".
	SupportedCommands []string `json:"supported_commands,omitempty"`
	// SelfInterfaces is the host's DETECTED IPv4 on-link subnets (#686) —
	// where the agent actually sits, as opposed to the report's NetworkCIDR
	// (the configured claim). Absent on older agents; the center uses the
	// primary entry to fill a blank networks.cidr, never to overwrite one.
	SelfInterfaces []AgentSelfInterface `json:"self_interfaces,omitempty"`
	// Hostnet is the agent's newest local-network sample (#746): interface
	// error counters, default-route fingerprint, DNS resolution timing —
	// the attribution side of "is it my network or the target". Nil on
	// sampling failure and on older agents.
	Hostnet *AgentHostnet `json:"hostnet,omitempty"`
	// ClockOffsetMs is the agent's SNTP offset vs the public NTP pool
	// (#749), local minus server, in milliseconds. 0 = unknown/skipped; the
	// report-time ScannedAt heuristic stays the coarse signal, this is the
	// calibrated confirmation.
	ClockOffsetMs float64 `json:"clock_offset_ms,omitempty"`
	// OS / Arch identify the platform for signed update artifact selection
	// (linux/amd64, linux/arm64...). Empty on legacy agents.
	OS   string `json:"os,omitempty"`
	Arch string `json:"arch,omitempty"`
	// InstallMode describes how the agent was installed: "package" (deb/rpm,
	// package-manager owned), "binary" (standalone writable binary) or
	// "unknown". Empty on legacy agents.
	InstallMode string `json:"install_mode,omitempty"`
	// UpdateCapable is true only when the agent can atomically replace its
	// own binary safely. False with UpdateReason explaining why (e.g. package
	// install: upgrade via apt/dnf), so the operator sees the refusal before
	// enqueueing an impossible update.
	UpdateCapable bool   `json:"update_capable,omitempty"`
	UpdateReason  string `json:"update_reason,omitempty"`
}

// AgentHostnet is one HostNet sample riding AgentMeta (#746). Counters are
// RAW (not deltas): the center computes deltas between consecutive samples,
// so an agent restart resetting counters reads as reset, not regression.
type AgentHostnet struct {
	CheckedAt string `json:"checked_at"` // RFC3339 UTC, sampler clock
	// iface → {rx_errors, tx_errors, rx_dropped, tx_dropped}
	IfaceStats map[string]map[string]uint64 `json:"iface_stats"`
	// Default-route fingerprint "iface|gateway-dotted" ('' = none); a
	// change between consecutive samples is a route event.
	DefaultRoute string  `json:"default_route,omitempty"`
	DNSMs        float64 `json:"dns_ms,omitempty"` // last resolution latency
	Note         string  `json:"note,omitempty"`   // sampler remarks
}

// AgentSelfInterface is one detected on-link subnet of the agent host
// (inside AgentMeta, #686; mirrors the Rust wire type byte-for-byte).
type AgentSelfInterface struct {
	Name    string `json:"name,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// ReportedHost is one alive host in an AgentReport. Fields mirror what the
// center's device bridge needs to upsert a device (MAC, inferred type/brand,
// services, ports, SNMP/prometheus enrichment, heartbeats).
type ReportedHost struct {
	IP    string `json:"ip"`
	Alive bool   `json:"alive"`
	// LivenessBasis is WHAT proved the host on the wire at the agent's scan
	// (the liveness contract: icmp|tcp|snmp|app|udp|arp|passive). Carried so the
	// center records an explainable "online" instead of a bare assertion; an
	// unknown value is dropped at ingest (a buggy agent cannot invent a basis).
	LivenessBasis string `json:"liveness_basis,omitempty"`
	// LivenessBases lists every proof that fired, strongest first.
	LivenessBases []string `json:"liveness_bases,omitempty"`
	// LivenessAt is the observation time of LivenessBasis (RFC3339).
	LivenessAt string `json:"liveness_at,omitempty"`
	// RTTMs is the round-trip time in milliseconds (0 if unmeasured).
	RTTMs int64 `json:"rtt_ms,omitempty"`
	// MAC is the canonical colon-separated lowercase MAC (the agent normalizes
	// via the same NormalizeMAC rule). Empty when ARP/SNMP didn't resolve one.
	MAC string `json:"mac,omitempty"`
	// InferredType / InferredBrand / InferredDescription / InferredLocation are
	// the handler/heuristic verdicts for the device (camera, router, …).
	InferredType        string `json:"inferred_type,omitempty"`
	InferredTypeSource  string `json:"inferred_type_source,omitempty"` // "protocol" (evidence-backed) | "heuristic" (hostname guess): carried so the center's UI confidence badge is accurate for agent-reported devices, not lost in the wire hop
	InferredBrand       string `json:"inferred_brand,omitempty"`
	InferredModel       string `json:"inferred_model,omitempty"`
	InferredDescription string `json:"inferred_description,omitempty"`
	InferredLocation    string `json:"inferred_location,omitempty"`
	// Hostname is the best hostname signal (rDNS / SNMP sysName / mDNS).
	Hostname string `json:"hostname,omitempty"`
	// OpenPorts is the JSON the device bridge stores verbatim in
	// devices.open_ports ([{"port":int,"service":string}]).
	OpenPorts string `json:"open_ports,omitempty"`
	// DetectedServices is the JSON stored verbatim in devices.detected_services.
	DetectedServices string `json:"detected_services,omitempty"`
	// PrometheusURL / NodeExporterURL are discovered scrape endpoints.
	PrometheusURL   string `json:"prometheus_url,omitempty"`
	NodeExporterURL string `json:"node_exporter_url,omitempty"`
	// Services is the classified service-identity set (the bridge seeds
	// heartbeat configs from this). Optional, agents that only do liveness
	// discovery may omit it.
	Services []ReportedService `json:"services,omitempty"`
	// Heartbeats is the generated heartbeat specs (method/target/interval). When
	// empty the bridge falls back to an ICMP config so every host still gets
	// liveness monitoring.
	Heartbeats []ReportedHeartbeat `json:"heartbeats,omitempty"`
	// SNMP holds the structured SNMP sys* fields the agent collected (sysDescr,
	// sysObjectID, sysName, …). Folded into scan_attributes by the bridge.
	SNMP *ReportedSNMP `json:"snmp,omitempty"`
	// Interfaces carries the device's own port census (#529): IF-MIB +
	// ipAddrTable rows the agent collected. The evidence slice never crosses
	// the wire, so this array is the only channel device_interfaces sees
	// from agent-side collection.
	Interfaces []ReportedInterface `json:"interfaces,omitempty"`
	// Routes carries the agent-collected routing table rows (#528);
	// next-hop-resolvable routes materialize route-table topology edges.
	Routes []ReportedRoute `json:"routes,omitempty"`
	// Neighbors carries the L2 adjacency edges the agent observed on the host
	// (LLDP / CDP / Bridge-MIB / Q-BRIDGE-MIB / STP probes). The full evidence
	// array does NOT cross the wire, so without this field those probes'
	// output dies inside the agent; the center rebuilds "neighbor"-kind
	// evidence from these rows and feeds the same device_neighbors pipeline
	// a local scan uses.
	Neighbors []ReportedNeighbor `json:"neighbors,omitempty"`
}

// ReportedNeighbor is one L2 adjacency edge observed on the reported host.
// Mirrors scannerv2.NeighborSpec (the device_neighbors row shape) plus the
// identity hints LLDP/CDP announce about the peer (sys_name/sys_desc), which
// the center's neighbor identity inference consumes.
// ReportedInterface is one row of the device's port census (#529) on the
// wire: if_index is the merge key on the center (device_interfaces upsert).
type ReportedInterface struct {
	IfIndex   int    `json:"if_index"`
	IfName    string `json:"if_name,omitempty"`
	IfDescr   string `json:"if_descr,omitempty"`
	MAC       string `json:"mac,omitempty"`
	IP        string `json:"ip,omitempty"`
	SpeedMbps int64  `json:"speed,omitempty"` // link speed in Mbps
}

// ReportedRoute is one collected routing-table row (#528) on the wire.
type ReportedRoute struct {
	DestCIDR string `json:"dest"`     // "172.16.0.0/12"
	NextHop  string `json:"next_hop"` // IPv4; the edge target
	IfIndex  int    `json:"if_index,omitempty"`
	Proto    string `json:"proto,omitempty"` // local|netmgmt|rip|ospf|bgp|...
}

type ReportedNeighbor struct {
	// NeighborMAC is the canonical colon-separated lowercase MAC of the peer
	// (the merge key against the devices table). Required; rows without one
	// are dropped on ingest.
	NeighborMAC string `json:"neighbor_mac"`
	// Protocol is the discovery protocol: "LLDP" | "CDP" | "Bridge-MIB" |
	// "Q-BRIDGE-MIB" | "STP". Required; rows without one are dropped on
	// ingest (they cannot be attributed).
	Protocol string `json:"protocol"`
	// LocalPort / RemotePort are port labels on the reporting host / the peer.
	LocalPort  string `json:"local_port,omitempty"`
	RemotePort string `json:"remote_port,omitempty"`
	// VLANTag is the 802.1Q tag as a decimal string (Q-BRIDGE carries it).
	VLANTag string `json:"vlan_tag,omitempty"`
	// SysName / SysDesc are the peer's self-announced identity (LLDP/CDP only).
	SysName string `json:"sys_name,omitempty"`
	SysDesc string `json:"sys_desc,omitempty"`
	// Source names the probe that saw the edge, e.g. "active:lldp_mib".
	Source string `json:"source,omitempty"`
}

// ReportedService mirrors scannerv2.ServiceIdentity (the subset the center
// reconstructs to seed heartbeat configs + render detected_services).
type ReportedService struct {
	Service  string            `json:"service"`
	Port     int               `json:"port,omitempty"`
	Protocol string            `json:"protocol,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ReportedHeartbeat mirrors scannerv2.HeartbeatSpec.
type ReportedHeartbeat struct {
	Method          string `json:"method"`
	Target          string `json:"target"`
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
	TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
	SNMPCommunity   string `json:"snmp_community,omitempty"`
	SNMPOID         string `json:"snmp_oid,omitempty"`
}

// ReportedSNMP holds the SNMP sys* fields. Mirrors domain.SNMPDiscovery.
type ReportedSNMP struct {
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysName     string `json:"sys_name,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysServices int    `json:"sys_services,omitempty"`
}
