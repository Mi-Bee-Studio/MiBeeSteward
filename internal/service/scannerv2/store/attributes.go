// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

// Package store provides the SQLite implementation of scannerv2.Repository.
//
// It uses raw database/sql (not sqlc) so the v2 persistence layer stays
// self-contained and queryable without the code-generation step. The v1
// sqlc-generated code (internal/db) remains untouched for the legacy engine.
//
// Tables (defined in db/schema.sql):
//   - service_evidence: raw probe evidence (sampled)
//   - host_services:    classified service identities per host
//   - devices:          enriched device fields (existing table, upserted)
//   - heartbeat_configs: generated heartbeat specs (existing table)
package store

import (
	"encoding/json"
	"strconv"
	"strings"

	"mibee-steward/internal/domain"

	"mibee-steward/internal/service/scannerv2"
)

// SQLiteRepository implements scannerv2.Repository against a *sql.DB.
//
// persistRawEvidence gates writing to service_evidence (off by default to
// NormalizeMAC canonicalizes a MAC address for storage and lookup: lowercased
// with colon separators (aa:bb:cc:dd:ee:ff). Empty/invalid input returns "".
// Shared by the store and runner so both upsert paths agree on the MAC key;
// without this, a MAC stored as "AA-BB..." would never match "aa:bb...".
func NormalizeMAC(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	// Accept colon/dash/space-separated and bare hex; normalize to colon form.
	hex := strings.NewReplacer(":", "", "-", "", " ", "", ".", "").Replace(s)
	if len(hex) != 12 {
		return ""
	}
	for _, c := range hex {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	var b strings.Builder
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hex[i : i+2])
	}
	return b.String()
}

// macBitSet reports whether the MAC's first-octet bit `mask` (0x02 for the
// locally-administered bit, 0x01 for the multicast bit) is set. The input must
// be in NormalizeMAC's canonical "aa:bb:cc:dd:ee:ff" form: bit 0 and bit 1 of
// the first octet both live in its second hex digit (mac[1]), so a single nibble
// parse is enough. Returns false for anything that isn't a canonical MAC.
func macBitSet(mac string, mask byte) bool {
	// A canonical MAC is exactly 17 chars ("aa:bb:cc:dd:ee:ff"); mac[1] is the
	// low nibble of the first octet, which encodes both the multicast (0x01) and
	// locally-administered (0x02) bits.
	if len(mac) < 17 {
		return false
	}
	d := mac[1]
	var n byte
	switch {
	case d >= '0' && d <= '9':
		n = d - '0'
	case d >= 'a' && d <= 'f':
		n = d - 'a' + 10
	default:
		return false
	}
	return n&mask != 0
}

// IsLocallyAdministeredMAC reports whether the MAC has the
// locally-administered (U/L) bit set (first octet bit 1, 0x02). This is a
// neutral factual statement about the IEEE 802 / RFC 7042 U/L bit: when set,
// the MAC was assigned locally rather than drawn from an IEEE OUI/MA-S/MA-M
// block. Note the bit CANNOT distinguish the two real-world causes, privacy
// randomization (iOS/Android/Windows; unstable across scans) vs. a locally
// fixed setting (soft-router/manual/hypervisor; stable), so callers must NOT
// treat this as a "randomized" verdict or a stability/identity decision. The
// input must be canonical (NormalizeMAC).
func IsLocallyAdministeredMAC(mac string) bool {
	return macBitSet(mac, 0x2)
}

// IsMulticastMAC reports whether the MAC has the multicast bit set (first octet
// bit 0, 0x01). A unicast device should never transmit from a multicast source
// MAC; flagging it is a data-hygiene signal, not an identity decision. The input
// must be canonical (NormalizeMAC).
func IsMulticastMAC(mac string) bool {
	return macBitSet(mac, 0x1)
}

// buildStoreScanAttributes builds the engine-written scan_attributes document
// from a DeviceRef. It constructs a domain.ScanAttributes struct (NOT a loose
// map) so the JSON shape round-trips cleanly through UnmarshalScanAttributes;
// stringified numbers in the previous map made the API layer's int64-typed
// struct fields fail to deserialize, producing empty scan_attributes in
// responses even when the DB held data.
//
// Because the store path only sees a DeviceRef (no Evidence/Services arrays),
// structured sub-objects are optional: OpenPorts/DetectedServices are parsed
// from the raw JSON the caller captured, and any field not yet promoted to a
// typed ScanAttributes field lands under Extras.
//
// NOTE: keep the field mapping in sync with runner.buildScanAttributes when
// adding fields.
func buildStoreScanAttributes(d scannerv2.DeviceRef, extra map[string]string, openPorts, detectedServices, promURL, neURL string) domain.ScanAttributes {
	// Vendor: DeviceRef.Brand is set by some handlers, but the orchestrator's
	// evidence fold (OUI/cert-derived vendor) lands in Fields["inferred_brand"].
	// Prefer the explicit Brand, then fall back to the inferred value.
	vendor := d.Brand
	if vendor == "" {
		vendor = extra["inferred_brand"]
	}
	attr := domain.ScanAttributes{
		ScanSource:          "scanner_v2",
		InferredType:        d.Type,
		Vendor:              vendor,
		OUIPrefix:           extra["oui_prefix"],
		OUIVendor:           extra["oui_vendor"],
		InferredDescription: extra["inferred_description"],
		OS:                  extra["os_type"],
		OSVersion:           extra["os_version"],
		KernelVersion:       extra["kernel_version"],
		FirmwareVersion:     extra["firmware_version"],
		Hostname:            firstPlausibleHostnameStore(extra["node_hostname"], extra["sys_name"]),
		MAC:                 extra["mac"],
	}
	// Numeric fields must be real numbers (not strings) so the typed struct
	// deserializes on read.
	if v, err := strconv.ParseInt(extra["memory_total_bytes"], 10, 64); err == nil && v > 0 {
		attr.MemoryTotalBytes = v
	}
	if v, err := strconv.Atoi(extra["cpu_count"]); err == nil && v > 0 {
		attr.CPUCount = v
	}
	if v, err := strconv.ParseInt(extra["uptime_seconds"], 10, 64); err == nil && v > 0 {
		attr.UptimeSeconds = v
	}

	// Pass through the JSON arrays the caller captured. They may already be
	// valid JSON ("[{...}]") or empty. Decode into the typed element slices.
	if openPorts != "" && openPorts != "[]" {
		var arr []domain.OpenPortEntry
		if json.Unmarshal([]byte(openPorts), &arr) == nil {
			attr.OpenPorts = arr
		}
	}
	if detectedServices != "" && detectedServices != "[]" {
		var arr []domain.ServiceEntry
		if json.Unmarshal([]byte(detectedServices), &arr) == nil {
			attr.DetectedServices = arr
		}
	}
	if promURL != "" || neURL != "" {
		attr.Prometheus = &domain.PrometheusInfo{URL: promURL, NodeExporterURL: neURL}
	}

	// Anything else the handler set that isn't a known key lands under extras,
	// preserving the previous "prometheus_labels JSON extension" intent but
	// moved to scan_attributes.extras so it's visibly scan data, not labels.
	known := map[string]bool{
		"inferred_type": true, "inferred_brand": true, "inferred_description": true,
		"os_type": true, "os_version": true, "kernel_version": true, "firmware_version": true,
		"node_hostname": true, "sys_name": true, "mac": true,
		"oui_prefix": true, "oui_vendor": true,
		"memory_total_bytes": true, "cpu_count": true, "uptime_seconds": true,
		"inferred_location": true,
	}
	extras := map[string]string{}
	for k, v := range extra {
		if !known[k] && v != "" {
			extras[k] = v
		}
	}
	if len(extras) > 0 {
		attr.Extras = extras
	}
	return attr
}

// firstPlausibleHostnameStore is the ingest-side hostname gate: the first
// value that passes scannerv2.PlausibleHostname wins, and garbage never
// reaches the device record no matter which path produced it (local fold,
// agent wire field, or sysName fallback). An agent older than the fold-side
// gates can still emit mojibake — this is the backstop that catches it.
func firstPlausibleHostnameStore(values ...string) string {
	for _, v := range values {
		if v != "" && scannerv2.PlausibleHostname(v) {
			return v
		}
	}
	return ""
}
