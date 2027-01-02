// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package domain

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// ScanAttributes is the engine-written aggregation of everything a scan
// discovered about a device. It is serialized as JSON into the devices.
// scan_attributes column. The four generated columns
// (scan_vendor / scan_mac / scan_os / scan_hostname) are derived from the
// top-level Vendor / MAC / OS / Hostname fields via json_extract, so those
// field names and JSON keys are part of the query contract, rename with care.
//
// Ownership: ONLY the scanner engine (scannerv2 device bridge + store) writes
// this struct. User edits go to UserAttributes. The split keeps engine and
// user data from clobbering each other.
type ScanAttributes struct {
	// Identity / hardware
	Vendor   string `json:"vendor,omitempty"`   // OUI lookup or SNMP/HTTP-derived vendor
	MAC      string `json:"mac,omitempty"`      // normalized lowercase "aa:bb:cc:.."
	Hostname string `json:"hostname,omitempty"` // rDNS / mDNS / TLS CN / SNMP sysName
	// MacIsLocallyAdministered records that the observed MAC has the
	// locally-administered (U/L) bit set (IEEE 802 / RFC 7042): it was assigned
	// locally rather than drawn from an IEEE OUI/MA-S/MA-M block. This is a
	// neutral FACTUAL flag, the U/L bit alone CANNOT distinguish privacy
	// randomization (iOS/Android/Windows, unstable) from a locally fixed setting
	// (soft-router/hypervisor/manual, stable), so it is NOT a "randomized"
	// verdict and does NOT change device identity. Exposed for observability
	// only (e.g. a UI badge that the MAC is not IEEE-registered).
	MacIsLocallyAdministered bool `json:"mac_is_locally_administered,omitempty"`
	// MacIsMulticast records that the observed MAC has the multicast bit set. A
	// real device should never source frames from a multicast MAC, so this is a
	// data-hygiene flag (kept for observability, not used for identity).
	MacIsMulticast bool `json:"mac_is_multicast,omitempty"`
	// OUIPrefix is the IEEE assignment block that the MAC matched via the OUI
	// loader's longest-prefix lookup, 6 hex (MA-L /24), 7 hex (MA-M /28), or 9
	// hex (MA-S /36). Empty when no OUI table is loaded or the MAC is unknown /
	// locally administered. Records which block the vendor below came from.
	OUIPrefix string `json:"oui_prefix,omitempty"`
	// OUIVendor is the IEEE-registered organization name for the OUI prefix
	// above (the NIC silicon vendor). Distinct from Vendor (the device's
	// SELF-DECLARED brand via SNMP/HTTP/TLS), the two differ in OEM/rebrand/
	// virtualization cases (e.g. a rebranded camera: SNMP reports the brand,
	// OUI reports the contract manufacturer). Both are kept when present.
	OUIVendor string `json:"oui_vendor,omitempty"`

	// OS / firmware
	OS              string `json:"os,omitempty"`             // "Linux", "Windows", "iOS", …
	OSVersion       string `json:"os_version,omitempty"`     // parsed version string
	KernelVersion   string `json:"kernel_version,omitempty"` // node_exporter node_uname_info release
	FirmwareVersion string `json:"firmware_version,omitempty"`

	// Resources (node_exporter)
	CPUCount         int    `json:"cpu_count,omitempty"`
	CPUModel         string `json:"cpu_model,omitempty"`
	MemoryTotalBytes int64  `json:"memory_total_bytes,omitempty"`

	// Liveness / timing
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
	TTL           int    `json:"ttl,omitempty"`
	LastScanRttMs int64  `json:"last_scan_rtt_ms,omitempty"`
	ScanSource    string `json:"scan_source,omitempty"`
	LastScannedAt string `json:"last_scanned_at,omitempty"` // RFC3339; empty when never scanned

	// Liveness explainability (the liveness contract, internal/service/
	// scannerv2/liveness): WHAT proved the device was on the wire at its last
	// observation, so an "online" row is never a bare assertion. Basis is the
	// strongest proof: icmp | tcp | snmp | app | udp | arp | passive. Empty on
	// rows written before the contract existed.
	LivenessBasis string `json:"liveness_basis,omitempty"`
	// LivenessBases lists every proof that fired at the last observation,
	// strongest first.
	LivenessBases []string `json:"liveness_bases,omitempty"`
	// LivenessAt is the observation time of LivenessBasis (RFC3339). For a
	// passive-only sighting it is the announcement time, not the scan time.
	LivenessAt string `json:"liveness_at,omitempty"`
	// LivenessPassive marks a device proven present ONLY by a passive
	// observation (it answered no probe): on the wire, but unprobed.
	LivenessPassive bool `json:"liveness_passive,omitempty"`

	// Scanner classification summary
	InferredType        string `json:"inferred_type,omitempty"`
	InferredTypeSource  string `json:"inferred_type_source,omitempty"` // "protocol" (SNMP/RTSP/ONVIF/mDNS evidence: trustworthy) | "heuristic" (hostname/brand keyword guess: spoofable) | "" (legacy/unknown)
	InferredModel       string `json:"inferred_model,omitempty"`
	InferredDescription string `json:"inferred_description,omitempty"`

	// Discovery surfaces (kept struct-shaped where stable, free-form otherwise)
	SNMP *SNMPDiscovery `json:"snmp,omitempty"`
	STP  *STPDiscovery  `json:"stp,omitempty"`

	// ProxyServices marks a device whose service columns were observed through
	// a proxy ARP alias (one MAC answering for several IPs). The services may
	// belong to the device behind the proxy, not to this host row.
	ProxyServices bool `json:"proxy_services,omitempty"`

	// GatewayProfile is the router's capability half (#752/#753): UPnP IGD
	// facts + the NAT mapping-behavior verdict, written by the gateway_probe
	// command ingest (the agent-rs gateway.rs report lands here verbatim).
	// The server list is PUBLIC-only by design (product neutrality); a user
	// adds their own nodes through the settings center.
	Gateway          *GatewayProfile `json:"gateway,omitempty"`
	OpenPorts        []OpenPortEntry `json:"open_ports,omitempty"`
	DetectedServices []ServiceEntry  `json:"detected_services,omitempty"`
	Prometheus       *PrometheusInfo `json:"prometheus,omitempty"`

	// Free-form overflow for probe-specific output that doesn't fit a typed
	// field above (e.g. mDNS TXT records, SSDP location, TLS SAN list).
	// Keys are dotted namespaced by source ("mdns.model", "ssdp.server", …).
	Extras map[string]string `json:"extras,omitempty"`
}

// SNMPDiscovery holds the parsed result of an SNMP sysObject query.
type SNMPDiscovery struct {
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysName     string `json:"sys_name,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysServices int    `json:"sys_services,omitempty"`
}

// STPDiscovery records the Spanning-Tree facts from the BRIDGE-MIB dot1dStp
// walk (#525): the bridge's own ID, the network's root bridge, whether THIS
// bridge is the root, and each port's role. is_root is the collected fact
// that replaces the frontend's root-detection heuristics; the per-port roles
// explain hierarchy and blocked links (alternate/backup ports carry no
// forwarding traffic).
type STPDiscovery struct {
	BridgeMAC     string `json:"bridge_mac,omitempty"`      // dot1dBaseBridgeAddress
	RootBridgeMAC string `json:"root_bridge_mac,omitempty"` // MAC half of dot1dStpDesignatedRoot
	IsRoot        bool   `json:"is_root,omitempty"`         // own bridge == designated root
	Ports         string `json:"ports,omitempty"`           // "ifName=role,..." (role: root/designated/alternate/backup/disabled)
}

// GatewayProfile is one gateway_probe round's evidence (#752/#753). Every
// section is best-effort: a dead probe stays at its default and the note
// explains why. nat_mapping is a STABLE VALUE: eim (cone) | edm (symmetric)
// | unknown (fewer than two responsive STUN servers — never guessed).
type GatewayProfile struct {
	CheckedAt       string `json:"checked_at,omitempty"`
	UpnpAvailable   bool   `json:"upnp_available,omitempty"`
	UpnpServer      string `json:"upnp_server,omitempty"`
	WanIP           string `json:"wan_ip,omitempty"`
	PortMappingOK   bool   `json:"port_mapping_ok,omitempty"`
	NATMapping      string `json:"nat_mapping,omitempty"`
	PublicIP        string `json:"public_ip,omitempty"`
	StunServersSeen int    `json:"stun_servers_seen,omitempty"`
	HolePunchViable bool   `json:"hole_punch_viable,omitempty"`
	Note            string `json:"note,omitempty"`
}

// OpenPortEntry is one element of ScanAttributes.OpenPorts. Shape must match
// the legacy open_ports JSON column so the frontend parser can read either.
type OpenPortEntry struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// ServiceEntry mirrors the legacy detected_services element shape.
type ServiceEntry struct {
	Port     int    `json:"port"`
	Name     string `json:"name"`
	Protocol string `json:"protocol,omitempty"`
	Version  string `json:"version,omitempty"`
}

// PrometheusInfo aggregates prometheus_url / node_exporter_url + the legacy
// prometheus_labels map (used by the /sd service-discovery endpoint).
type PrometheusInfo struct {
	URL             string            `json:"url,omitempty"`
	NodeExporterURL string            `json:"node_exporter_url,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
}

// UserAttributes is the user-edited free-form key/value map. Stored as JSON
// in devices.user_attributes. The frontend renders it as an editable
// {key,value} panel (see web/src/lib/components/scanner/LabelEditor.svelte).
type UserAttributes map[string]string

// MarshalScanAttributes serializes a ScanAttributes into the JSON string the
// DB column holds. Empty struct → "{}" so the column never stores "null".
func MarshalScanAttributes(s ScanAttributes) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("marshal scan_attributes: %w", err)
	}
	return string(b), nil
}

// UnmarshalScanAttributes parses a scan_attributes JSON string. An empty or
// NULL column yields the zero value with no error.
func UnmarshalScanAttributes(raw string) (ScanAttributes, error) {
	var s ScanAttributes
	if raw == "" {
		return s, nil
	}
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return ScanAttributes{}, fmt.Errorf("unmarshal scan_attributes: %w", err)
	}
	return s, nil
}

// UnmarshalScanAttributesPtr is the sql.NullString variant for generated
// queries when a left join may produce NULL. Currently the scan_attributes
// column is NOT NULL DEFAULT '{}' so the plain string helper above suffices.
func UnmarshalScanAttributesPtr(v sql.NullString) (ScanAttributes, error) {
	if !v.Valid {
		return ScanAttributes{}, nil
	}
	return UnmarshalScanAttributes(v.String)
}

// MarshalUserAttributes serializes a UserAttributes map. nil/empty → "{}".
func MarshalUserAttributes(u UserAttributes) (string, error) {
	if len(u) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(u)
	if err != nil {
		return "", fmt.Errorf("marshal user_attributes: %w", err)
	}
	return string(b), nil
}

// UnmarshalUserAttributes parses a user_attributes JSON string into a map.
// Returns a non-nil (possibly empty) map.
func UnmarshalUserAttributes(raw string) (UserAttributes, error) {
	u := UserAttributes{}
	if raw == "" {
		return u, nil
	}
	if err := json.Unmarshal([]byte(raw), &u); err != nil {
		return UserAttributes{}, fmt.Errorf("unmarshal user_attributes: %w", err)
	}
	if u == nil {
		u = UserAttributes{}
	}
	return u, nil
}

// MergeUserAttributes applies a patch over base: patch's keys overwrite base
// (including empty-string values, which the caller can use to delete a key).
// Returns a new map; base and patch are not mutated.
func MergeUserAttributes(base UserAttributes, patch UserAttributes) UserAttributes {
	out := UserAttributes{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range patch {
		if v == "" {
			delete(out, k)
			continue
		}
		out[k] = v
	}
	return out
}

// ScanLastScannedTime parses the LastScannedAt RFC3339 string; returns the
// zero time when empty or unparseable. Convenience for callers that want a
// time.Time instead of a string.
func (s ScanAttributes) ScanLastScannedTime() time.Time {
	if s.LastScannedAt == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s.LastScannedAt)
	if err != nil {
		return time.Time{}
	}
	return t
}
