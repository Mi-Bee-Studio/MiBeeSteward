// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package scannerv2

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// AnchorIPPrefix marks a device row whose IP is a placeholder, not a location:
// rows synthesized from MAC-only sightings (LLDP/CDP chassis, NDP) until a
// scan or ARP sighting fills in a real address. Same doctrine as the store's
// '#park:' sentinels — unique by construction (the MAC is the identity), so
// the (ip_address, network_id) unique index tolerates several of them per
// network, and no IP-based lookup ever matches them.
const AnchorIPPrefix = "#anchor:"

// AnchorIP builds the placeholder IP for a MAC-only sighting's device row.
func AnchorIP(mac string) string { return AnchorIPPrefix + mac }

// CarriesNoLocation reports whether an IP string asserts nothing about where
// a device sits: empty, or an anchor placeholder. Identity resolution treats
// such reports as MAC-only — they must never drive the (ip, network_id)
// fallback, a slot take-over, or a roam decision.
func CarriesNoLocation(ip string) bool {
	return ip == "" || strings.HasPrefix(ip, AnchorIPPrefix)
}

// NetworkPresence is one (device, network) binding from the multi-homed
// identity layer (#526): the address the asset answers at inside that network
// and the vantage that last reported it.
type NetworkPresence struct {
	NetworkID int64
	IPAddress string
	Vantage   string
	FirstSeen time.Time
	LastSeen  time.Time
}

// InterfaceSpec is one row of the device's own interface census (#529),
// collected from IF-MIB (ifIndex/ifName/ifDescr/ifPhysAddress/ifSpeed) joined
// with ipAddrTable (the IPv4 answered on that port).
type InterfaceSpec struct {
	IfIndex int
	IfName  string
	IfDescr string
	MAC     string
	IP      string
	Speed   int64 // Mbps
}

// RouteSpec is one collected routing-table row (#528) from SNMP ipRouteTable.
type RouteSpec struct {
	DestCIDR string // "172.16.0.0/12"
	NextHop  string // IPv4; empty when not a unicast gateway route
	IfIndex  int
	Proto    string // local|netmgmt|icmp|egp|ggp|hello|rip|isIs|esIs|cisco|bia|ospf|bgp|...
}

// IPMACPair is one local interface binding the anchor step (#522) writes:
// the interface's IPv4 address and its MAC. The scan center knows these from
// the OS — the one identity fact ARP self-scan can never learn (loopback
// shortcut, no wire frame).
type IPMACPair struct {
	IP  string
	MAC string
}

// Repository is the ④ Persistence abstraction. The orchestrator and handlers
// depend only on this interface, never on sqlc types or *sql.DB. The concrete
// SQLite implementation lives in store/sqlite.go (Phase 1); tests use an
// in-memory fake.
//
// All methods are non-fatal from the orchestrator's perspective: persistence
// failures are logged but never abort a scan. This keeps a slow/locked SQLite
// from blocking the detection pipeline.
type Repository interface {
	// RecordEvidence persists raw evidence (subject to sampling, see config
	// scanner.persist_raw_evidence). Implementations may no-op when disabled.
	RecordEvidence(ctx context.Context, ev []Evidence) error

	// RecordServices persists the classified service identities for an IP.
	// Replacement is scoped (#256): rows on ports that were re-identified OR
	// positively confirmed closed (closedPorts, TCP RST evidence) are
	// replaced/removed; rows on ports with no signal this cycle (dial timeout,
	// degraded scan) are kept, so one bad cycle can't erase known services.
	RecordServices(ctx context.Context, ip string, services []ServiceIdentity, closedPorts []int) error

	// RecordDevice upserts the enriched device fields.
	RecordDevice(ctx context.Context, ip string, device DeviceRef) error

	// RecordHeartbeats persists heartbeat specs generated for the IP.
	// Implementations reconcile with existing configs (update vs insert).
	RecordHeartbeats(ctx context.Context, ip string, specs []HeartbeatSpec) error

	// RecordNeighbors persists L2 adjacency (LLDP/CDP/Bridge-MIB/ARP) for the
	// device at ip. Each NeighborSpec is one edge: the neighbor's MAC (the merge
	// key), the discovery protocol, and optional local/remote port labels.
	// Implementations upsert on (device_id, neighbor_mac, protocol), refreshing
	// last_seen without losing first_seen. agentID carries the reporting
	// vantage (#527): "" for center-local scans, the agent id for reports.
	RecordNeighbors(ctx context.Context, ip, agentID string, neighbors []NeighborSpec) error

	// RecordInterfaces upserts the interface census of the device at ip
	// (#529): one row per (device, ifIndex), refreshing
	// name/descr/mac/ip/speed on re-walk. Unknown ip is a logged skip.
	RecordInterfaces(ctx context.Context, ip string, specs []InterfaceSpec) error

	// RecordRoutes materializes route-table edges (#528) for the device at
	// ip: every route whose next hop resolves to a known device becomes a
	// topology edge (router -> next hop, via route-table) carrying the
	// destination subnet in metadata; unresolvable or self next hops are
	// skipped.
	RecordRoutes(ctx context.Context, ip string, routes []RouteSpec) error

	// RecordSighting upserts one address observation into the sightings
	// history (#527/#529): where a device was seen, via which vantage, from
	// which source. Same tuple refreshes last_seen/see_count, changed tuple
	// appends.
	RecordSighting(ctx context.Context, deviceID int64, ip, mac string, networkID sql.NullInt64, vantage, source string, at time.Time) error

	// UpsertNetworkPresence records the device's active presence in a network
	// (#526): the multi-homed identity layer. Same (device, network) refreshes
	// ip/vantage/last_seen.
	UpsertNetworkPresence(ctx context.Context, deviceID, networkID int64, ip, vantage string, at time.Time) error

	// RecordNeighborsByMAC is the MAC-keyed variant for sources that know the
	// surveyed interface's MAC but no IP (the LLDP/CDP frame listeners, #501).
	// Same upsert semantics as RecordNeighbors; an unknown local MAC is a
	// silent skip so a not-yet-inventoried listener host is not an error.
	RecordNeighborsByMAC(ctx context.Context, localMAC string, neighbors []NeighborSpec) error

	// AnchorLocalInterfaces fills the MAC into device rows matching the
	// center's own interface IPs (#522): self-scan can never learn these
	// (local ARP takes the loopback shortcut), and without the anchor every
	// MAC-keyed neighbor source silently drops its rows. Fill-empty-only,
	// scoped to the caller's network; returns how many rows were anchored.
	AnchorLocalInterfaces(ctx context.Context, networkID sql.NullInt64, pairs []IPMACPair) (int64, error)

	// EnrichDeviceByMAC updates vendor/model/type/hostname fields for a device
	// identified by MAC address. Only updates existing devices, no insert
	// (enrich-existing-only). Unknown keys go to scan_attributes JSON.
	// Returns nil if no device matches the MAC (not an error).
	EnrichDeviceByMAC(ctx context.Context, mac string, fields map[string]string) error

	// RecordTLSCerts persists the TLS certificate chain(s) collected for a
	// host:port during dispatch. Multiple ports produce one call with all rows;
	// within a (ip, port) pair the prior chain is replaced wholesale (delete +
	// insert in a tx) so stale certs don't linger when a server rotates.
	// Records carrying only an Error (handshake failed) are still persisted so
	// the UI can distinguish "we tried this port" from "port not scanned".
	// Like the other Record methods: persistence failures are
	// logged but never abort a scan.
	RecordTLSCerts(ctx context.Context, ip string, certs []TLSCertRecord) error

	// ResolveDeviceIdentity decides which devices row a scan should update, or
	// whether a new row must be created. It is the read-only half of the
	// MAC-primary identity upsert (the single authoritative writer for device
	// identity, runner.applyDeviceBridge). Identity is MAC-first across ALL
	// networks (a roaming device stays one asset), falling back to (ip,
	// network_id) when no MAC is known. It also detects two special cases the
	// caller must handle in ApplyDeviceIdentity:
	//   - Roamed: the MAC-matched device moved to a NEW free IP (DHCP renewal).
	//     The caller relocates the row's ip_address to the scanned IP.
	//   - ReplacedID: a different physical device now occupies the scanned IP
	//     (router/asset swap). The IP-holder becomes the update target and the
	//     prior MAC-matched row (ReplacedID) is superseded (marked offline).
	//
	// networkID is per-call: a center ingesting many agents' networks resolves
	// each against the agent's own network, not the center's. This method MUST
	// NOT mutate, the caller applies type stickiness between resolve and write
	// (see IdentityWrite), then calls ApplyDeviceIdentity to commit.
	ResolveDeviceIdentity(ctx context.Context, mac, ip string, networkID sql.NullInt64) (IdentityResolution, error)

	// ApplyDeviceIdentity commits the identity upsert for a resolved device: it
	// creates a new row (in.IsNew) or updates the resolved row (normal rescan,
	// device replacement when ReplacedID != 0, or IP roaming when Roamed). It
	// also stamps status=online, last_seen, offline_since=NULL, last_scanned_at,
	// and the mac/network, the liveness + freshness bookkeeping that belongs
	// with the identity write. Returns the device ID of the affected row.
	//
	// The caller (runner.applyDeviceBridge) computes the report-derived fields
	// (name, open_ports/services/scan_attributes JSON, tags, …) and the
	// stickiness-adjusted Type BEFORE calling this, so the implementation is a
	// thin SQL layer with no classification logic. in.TargetID MUST be the value
	// returned by ResolveDeviceIdentity (0 when IsNew).
	ApplyDeviceIdentity(ctx context.Context, in IdentityWrite) (deviceID int64, err error)

	// BackfillHostServiceUUIDs heals host_services rows written before their
	// device row existed (RecordServices resolves device_uuid at write time;
	// on agent-fed networks and one-shot identify triggers the device row is
	// created after the service rows, and no rewrite cycle ever revisits
	// them — #612). Idempotent single UPDATE; returns the number of rows
	// healed. Persistence failures are logged, never fatal to the caller.
	BackfillHostServiceUUIDs(ctx context.Context) (int64, error)
}

// IdentityResolution is the read-only result of ResolveDeviceIdentity. It tells
// the caller which existing row to update (TargetID) and which special handling
// applies (Roamed / ReplacedID), or that no row exists yet (IsNew).
type IdentityResolution struct {
	// TargetID is the devices.id to update. 0 when IsNew (no existing row).
	TargetID int64
	// ReplacedID is the id of a row superseded by a device replacement (a
	// different physical device took over the scanned IP). The implementation
	// marks it offline; 0 means no replacement.
	ReplacedID int64
	// Roamed is true when the MAC-matched device moved to a NEW free IP (DHCP
	// renewal/re-lease). The caller relocates ip_address to the scanned IP.
	Roamed bool
	// TakeOver is true when a NEVER-SEEN MAC reports at an IP whose
	// (ip, network) slot is held by a DIFFERENT-mac row: the ip-holder is the
	// authority for its slot (the same doctrine as the replacement path), so
	// the holder row is force-taken-over (mac + identity overwritten) instead
	// of creating a new row — which would violate the (ip, network_id) unique
	// index (field-found 2026-09-29: an agent report for a swapped-in board
	// was dropped with "UNIQUE constraint failed").
	TakeOver bool
	// IsNew is true when no existing row matches → the caller must create one.
	IsNew bool
	// ParkHolderID is the id of the (ip, network) slot holder that must be
	// PARKED (ip_address='') before the resolution's other action runs —
	// creating a new row or roaming the scanned device's row onto the IP.
	// Set when a LOCALLY-ADMINISTERED (randomized) MAC claims a slot held by
	// a globally-administered (real vendor) MAC: a randomized MAC is per-SSID
	// client state, it can never prove an asset swap, so it must not
	// force-overwrite the holder's identity. Parking preserves the holder's
	// row for when the real device reappears (MAC-primary resolution +
	// Roamed relocation). 0 = no parking.
	ParkHolderID int64
}

// IdentityWrite is the input to ApplyDeviceIdentity. It carries the identity
// resolution result (TargetID/IsNew/ReplacedID/Roamed/TakeOver) plus the
// pre-computed field values to persist. The runner derives the JSON blobs
// (OpenPortsJSON, ScanAttributesJSON, …) from the HostReport BEFORE calling
// ApplyDeviceIdentity, so the store stays a thin SQL layer.
type IdentityWrite struct {
	// Resolution (from ResolveDeviceIdentity).
	TargetID     int64 // 0 when IsNew
	IsNew        bool
	ReplacedID   int64 // device replacement (router/asset swap); 0 = none
	Roamed       bool
	TakeOver     bool  // new MAC force-taking an occupied (ip, network) slot; no row to offline
	ParkHolderID int64 // slot holder to park (ip='') before create/roam; randomized-MAC guard
	// ForceIdentity rewrites name/type/brand/scan_attributes from THIS report
	// instead of fill-when-empty + json_patch merge. Used for proxied rows,
	// whose stored identity may belong to the proxy host and can never heal
	// through the merge paths.
	ForceIdentity bool

	// Origin.
	IP        string
	MAC       string
	NetworkID sql.NullInt64

	// Identity + classification fields to persist.
	Name        string
	Type        string
	Brand       string
	Model       string
	Description string
	Location    string

	// Scan-derived JSON blobs (pre-computed by the runner).
	OpenPortsJSON        string
	DetectedServicesJSON string
	PrometheusURL        string
	NodeExporterURL      string
	ScanAttributesJSON   string
	TagsJSON             string
	RTTMs                int64
}

// NoopRepository is a Repository that does nothing. It is the default when no
// persistence is wired (e.g. unit tests, ad-hoc CLI scans).
type NoopRepository struct{}

func (NoopRepository) RecordEvidence(context.Context, []Evidence) error { return nil }
func (NoopRepository) RecordServices(context.Context, string, []ServiceIdentity, []int) error {
	return nil
}
func (NoopRepository) RecordDevice(context.Context, string, DeviceRef) error           { return nil }
func (NoopRepository) RecordHeartbeats(context.Context, string, []HeartbeatSpec) error { return nil }
func (NoopRepository) RecordNeighbors(context.Context, string, string, []NeighborSpec) error {
	return nil
}
func (NoopRepository) RecordNeighborsByMAC(context.Context, string, []NeighborSpec) error { return nil }

func (NoopRepository) AnchorLocalInterfaces(context.Context, sql.NullInt64, []IPMACPair) (int64, error) {
	return 0, nil
}

func (NoopRepository) RecordInterfaces(context.Context, string, []InterfaceSpec) error { return nil }

func (NoopRepository) RecordRoutes(context.Context, string, []RouteSpec) error { return nil }

func (NoopRepository) RecordSighting(context.Context, int64, string, string, sql.NullInt64, string, string, time.Time) error {
	return nil
}

func (NoopRepository) UpsertNetworkPresence(context.Context, int64, int64, string, string, time.Time) error {
	return nil
}
func (NoopRepository) EnrichDeviceByMAC(context.Context, string, map[string]string) error { return nil }
func (NoopRepository) RecordTLSCerts(context.Context, string, []TLSCertRecord) error      { return nil }

// ResolveDeviceIdentity reports "new device" for every call, a Noop repository
// holds no rows, so identity resolution always signals create.
func (NoopRepository) ResolveDeviceIdentity(context.Context, string, string, sql.NullInt64) (IdentityResolution, error) {
	return IdentityResolution{IsNew: true}, nil
}

// ApplyDeviceIdentity is a no-op; returns 0 (no row created) and nil.
func (NoopRepository) ApplyDeviceIdentity(context.Context, IdentityWrite) (int64, error) {
	return 0, nil
}

// BackfillHostServiceUUIDs is a no-op; heals nothing.
func (NoopRepository) BackfillHostServiceUUIDs(context.Context) (int64, error) {
	return 0, nil
}

// Compile-time check that NoopRepository satisfies Repository.
var _ Repository = NoopRepository{}
