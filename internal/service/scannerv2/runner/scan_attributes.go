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
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/store"
)

// buildScanAttributes assembles the engine-written scan_attributes document
// from a HostReport. It pulls structured data from three sources:
//   - report.Device.Fields (kernel_version, os_type, cpu_count, memory_total_bytes,
//     prometheus/node_exporter URLs, inferred_type/brand, snmp sysDescr, etc.)
//     which the handler layer's EnrichDevice populated
//   - report.Evidence of kind "snmp" (parsed into the SNMP sub-struct)
//   - report.Services (re-shaped into OpenPorts + DetectedServices arrays)
//
// This is the single funnel through which the runner populates scan_attributes,
// replacing the previous "device bridge only read 4 inferred_* keys" behavior
// that silently dropped os/kernel/cpu/memory.
func buildScanAttributes(rep scannerv2.HostReport) domain.ScanAttributes {
	f := rep.Device.Fields
	attr := domain.ScanAttributes{
		Vendor:              f["inferred_brand"],
		InferredModel:       f["inferred_model"],
		OUIPrefix:           f["oui_prefix"],
		OUIVendor:           f["oui_vendor"],
		InferredType:        f["inferred_type"],
		InferredTypeSource:  f["inferred_type_source"],
		InferredDescription: f["inferred_description"],
		OS:                  f["os_type"],
		OSVersion:           f["os_version"],
		KernelVersion:       f["kernel_version"],
		FirmwareVersion:     f["firmware_version"],
		Hostname:            firstNonEmpty(f["node_hostname"], f["sys_name"]),
		ScanSource:          "scanner_v2",
		LastScanRttMs:       rep.RTTMs,
		ProxyServices:       f["proxy_services"] == "1",
		LivenessBasis:       rep.LivenessBasis,
		LivenessBases:       rep.LivenessBases,
	}
	// Liveness explainability: the report's verdict travels with the row. A
	// report without a basis (pre-contract path, or a passive sighting the
	// coordinator synthesized before stamping) is recorded as the passive basis
	// when it is flagged passive — the row must never claim more than was proven.
	if rep.LivenessBasis == "" && rep.Passive {
		attr.LivenessBasis = "passive"
		attr.LivenessBases = []string{"passive"}
	}
	attr.LivenessPassive = attr.LivenessBasis == "passive"
	if !rep.LivenessAt.IsZero() {
		attr.LivenessAt = rep.LivenessAt.UTC().Format(time.RFC3339)
	}

	// node_exporter-sourced numeric fields (previously discarded by the bridge).
	if v, err := strconv.ParseInt(f["memory_total_bytes"], 10, 64); err == nil && v > 0 {
		attr.MemoryTotalBytes = v
	}
	if v, err := strconv.Atoi(f["cpu_count"]); err == nil && v > 0 {
		attr.CPUCount = v
	}
	if v, err := strconv.ParseInt(f["uptime_seconds"], 10, 64); err == nil && v > 0 {
		attr.UptimeSeconds = v
	}
	if v, err := strconv.Atoi(f["ttl"]); err == nil && v > 0 {
		attr.TTL = v
	}

	if v := f["mac"]; v != "" {
		attr.MAC = v
	}

	// Prom fields.
	promURL := f["prometheus_url"]
	neURL := f["node_exporter_url"]
	if promURL != "" || neURL != "" {
		attr.Prometheus = &domain.PrometheusInfo{URL: promURL, NodeExporterURL: neURL}
	}

	// Host-level L2/L3 metadata from the ARP + rDNS probes. These emit
	// per-evidence RawData so we read them here directly (no handler round-trip
	// needed). Vendor preference: SNMP/SNMP-sysObject inferred brand
	// (attr.Vendor, set above from f["inferred_brand"]) wins over OUI, since
	// device vendors sometimes re-brand OUI blocks.
	for _, e := range rep.Evidence {
		if e.RawData == nil {
			continue
		}
		switch e.Kind {
		case "mac":
			if v := e.RawData["mac"]; v != "" && attr.MAC == "" {
				attr.MAC = v
			}
			// OUI vendor only fills attr.Vendor when nothing stronger already did
			// (inferred_brand from SNMP/HTTP Server header beats a generic OUI).
			if attr.Vendor == "" {
				if v := e.RawData["vendor"]; v != "" {
					attr.Vendor = v
				}
			}
			// OUI prefix + vendor are factual registry data (the NIC silicon
			// vendor + the matched IEEE block). Unconditional: a fresher evidence
			// piece with a newer OUI result should win over a stale earlier one.
			// Kept separate from attr.Vendor (the device's self-declared brand);
			// the two differ in OEM/rebrand/virtualization cases.
			if v := e.RawData["oui_prefix"]; v != "" {
				attr.OUIPrefix = v
			}
			if v := e.RawData["oui_vendor"]; v != "" {
				attr.OUIVendor = v
			}
			// The local interface name (e.g. eth0, br-lan) that the ARP entry was
			// learned on, the 6th column of /proc/net/arp, captured by the ARP
			// probe (probe/arp.go) and the post-scan MAC resolver. Pure debugging
			// signal: it tells you which NIC on the center/agent saw this device,
			// which helps trace "why wasn't X discovered" and hints at network
			// segmentation (br-lan vs eth1). Last-write-wins like the OUI fields;
			// a fresher evidence piece carries the current view.
			if v := e.RawData["device"]; v != "" {
				ensureExtras(&attr)["arp_interface"] = v
			}
		case "hostname":
			if v := e.RawData["hostname"]; v != "" && attr.Hostname == "" {
				attr.Hostname = v
			}
		}
	}

	// MAC bit flags (locally-administered / multicast). Computed once after both
	// MAC sources (Fields["mac"] and mac-kind evidence) have been folded in, so
	// they reflect the final attr.MAC. Both are neutral FACTUAL flags kept for
	// observability, neither changes device identity. The locally-administered
	// bit (U/L) cannot distinguish privacy randomization from a locally fixed
	// setting, so it is reported as-is, not as a "randomized" verdict. Both expect
	// a canonical MAC, IsLocallyAdministeredMAC/IsMulticastMAC return false on
	// non-canonical input, which also covers the empty case.
	if attr.MAC != "" {
		attr.MacIsLocallyAdministered = store.IsLocallyAdministeredMAC(attr.MAC)
		attr.MacIsMulticast = store.IsMulticastMAC(attr.MAC)
	}

	// SNMP evidence → structured sub-object. We pick the first snmp evidence
	// (the snmp probe emits exactly one per host).
	// STP facts (#525): the BRIDGE-MIB dot1dStp walk's device-level view
	// (own bridge MAC, root bridge MAC, is_root, per-port roles). The graph
	// reads is_root as the factual root detection.
	for _, e := range rep.Evidence {
		if e.Kind != "stp" || e.RawData == nil {
			continue
		}
		attr.STP = &domain.STPDiscovery{
			BridgeMAC:     e.RawData["bridge_mac"],
			RootBridgeMAC: e.RawData["root_bridge_mac"],
			IsRoot:        e.RawData["is_root"] == "true",
			Ports:         e.RawData["ports"],
		}
	}

	for _, e := range rep.Evidence {
		if e.Kind != "snmp" || e.RawData == nil {
			continue
		}
		attr.SNMP = &domain.SNMPDiscovery{
			SysDescr:    e.RawData["sys_descr"],
			SysObjectID: e.RawData["sys_object_id"],
			SysName:     e.RawData["sys_name"],
			SysLocation: e.RawData["sys_location"],
			SysContact:  e.RawData["sys_contact"],
		}
		if v, err := strconv.Atoi(e.RawData["sys_services"]); err == nil {
			attr.SNMP.SysServices = v
		}
		// sysUpTime-derived uptime (only fills when nothing stronger already did
		// - node_exporter's uptime would have come from f["uptime_seconds"]).
		if attr.UptimeSeconds == 0 {
			if v, err := strconv.ParseInt(e.RawData["uptime_seconds"], 10, 64); err == nil && v > 0 {
				attr.UptimeSeconds = v
			}
		}
		// Fall back to SNMP sysName for hostname if rDNS/mDNS didn't supply one.
		if attr.Hostname == "" && attr.SNMP.SysName != "" {
			attr.Hostname = attr.SNMP.SysName
		}
		break
	}

	// Services → OpenPorts + DetectedServices arrays.
	attr.OpenPorts, attr.DetectedServices = serviceArrays(rep)
	// NOTE: scan_attributes does NOT carry last_scanned_at. That
	// timestamp lives on the top-level devices.last_scanned_at column (the
	// runner stamps it in the UPDATE). Embedding it here would make the whole
	// scan_attributes string differ on every rescan, which poisons change-detect
	// diffing (changedetect.Diff compares scan_attributes as a string) and floods
	// change_log with bogus device_changed events. The frontend already falls
	// back to devices.last_scanned_at when scan_attributes.last_scanned_at is
	// absent (devices/+page.svelte).

	// UDP-discovery detail (mDNS/SSDP/NetBIOS) lands under Extras so the typed
	// struct doesn't have to model every TXT/SSDP field. NetBIOS workgroup is
	// promoted to a top-level field because it's a common inventory key.
	if wg := f["netbios_workgroup"]; wg != "" {
		ensureExtras(&attr)["netbios_workgroup"] = wg
	}
	// Multi-homed alias ips (set by applyDeviceBridge's roam-downgrade; absent
	// on normal reports so json_patch keeps the stored list untouched).
	if v := f["ip_aliases"]; v != "" {
		ensureExtras(&attr)["ip_aliases"] = v
	}
	for _, e := range rep.Evidence {
		if e.RawData == nil {
			continue
		}
		switch e.Kind {
		case "mdns":
			if v := e.RawData["services"]; v != "" {
				ensureExtras(&attr)["mdns_services"] = v
			}
			// Promote high-signal TXT records (model/serial) to Extras.
			for _, k := range []string{"txt.model", "txt.serial", "txt.vendor", "txt.manufacturer", "txt.md", "txt.ty"} {
				if v := e.RawData[k]; v != "" {
					key := k[len("txt."):]
					if ensureExtras(&attr)["mdns_"+key] == "" {
						ensureExtras(&attr)["mdns_"+key] = v
					}
				}
			}
		case "ssdp":
			if v := e.RawData["server"]; v != "" {
				ensureExtras(&attr)["ssdp_server"] = v
			}
			if v := e.RawData["location"]; v != "" {
				ensureExtras(&attr)["ssdp_location"] = v
			}
			if v := e.RawData["st"]; v != "" {
				ensureExtras(&attr)["ssdp_st"] = v
			}
		}
	}

	return attr
}

// ensureExtras lazily initializes attr.Extras and returns it for mutation.
func ensureExtras(attr *domain.ScanAttributes) map[string]string {
	if attr.Extras == nil {
		attr.Extras = map[string]string{}
	}
	return attr.Extras
}

// serviceArrays builds the OpenPorts and DetectedServices arrays from the
// report, deduped and sorted for stable output. The shapes match the legacy
// devices.open_ports / devices.detected_services JSON so the frontend parser
// can read either source.
func serviceArrays(rep scannerv2.HostReport) ([]domain.OpenPortEntry, []domain.ServiceEntry) {
	portSvc := map[int]string{}
	for _, s := range rep.Services {
		if s.Port > 0 && s.Service != "" {
			if _, ok := portSvc[s.Port]; !ok {
				portSvc[s.Port] = s.Service
			}
		}
	}

	// Open ports from evidence, deduped + sorted.
	openSet := map[int]bool{}
	for _, e := range rep.Evidence {
		if e.Kind == "port_open" && e.Port > 0 {
			openSet[e.Port] = true
		}
	}
	openPorts := make([]int, 0, len(openSet))
	for p := range openSet {
		openPorts = append(openPorts, p)
	}
	sort.Ints(openPorts)
	openEntries := make([]domain.OpenPortEntry, 0, len(openPorts))
	for _, p := range openPorts {
		openEntries = append(openEntries, domain.OpenPortEntry{Port: p, Service: portSvc[p]})
	}

	// Detected services: deduped by (port, name), then stable-sorted.
	// Multiple evidence sources (e.g. a banner HTTP probe + a richer HTTP probe
	// that also parsed a version) can emit the same (port, name) pair; without
	// dedup the array grew unbounded on every rescan (the test env showed port
	// 80 appearing 6× and 8080 appearing 5× for one host). When two entries
	// collide, the one carrying the richer Version string wins.
	type svcKey struct {
		port int
		name string
	}
	best := map[svcKey]domain.ServiceEntry{}
	for _, s := range rep.Services {
		var version string
		if s.Metadata != nil {
			version = s.Metadata["version"]
		}
		key := svcKey{port: s.Port, name: s.Service}
		entry := domain.ServiceEntry{
			Port:     s.Port,
			Name:     s.Service,
			Protocol: s.Protocol,
			Version:  version,
		}
		if existing, ok := best[key]; !ok || richerVersion(entry.Version, existing.Version) {
			best[key] = entry
		}
	}
	svcEntries := make([]domain.ServiceEntry, 0, len(best))
	for _, e := range best {
		svcEntries = append(svcEntries, e)
	}
	sort.Slice(svcEntries, func(i, j int) bool {
		if svcEntries[i].Port != svcEntries[j].Port {
			return svcEntries[i].Port < svcEntries[j].Port
		}
		return svcEntries[i].Name < svcEntries[j].Name
	})
	return openEntries, svcEntries
}

// richerVersion reports whether candidate is a more informative version string
// than current (non-empty beats empty; longer beats shorter when both non-empty).
func richerVersion(candidate, current string) bool {
	if candidate == "" {
		return false
	}
	if current == "" {
		return true
	}
	return len(candidate) > len(current)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// marshalScanAttributes is a thin wrapper that never returns an error to its
// callers (a marshal failure on a struct of strings/ints is a programming bug
// and the empty default "{}" is always a safe column value).
func marshalScanAttributes(attr domain.ScanAttributes) string {
	b, err := json.Marshal(attr)
	if err != nil {
		return "{}"
	}
	return string(b)
}
