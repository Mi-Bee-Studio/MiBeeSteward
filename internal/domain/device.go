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

// DeviceStatus represents the operational status of a device.
type DeviceStatus string

const (
	StatusOnline  DeviceStatus = "online"
	StatusOffline DeviceStatus = "offline"
	StatusUnknown DeviceStatus = "unknown"
)

// Lifecycle states of the asset ledger (#669). Mirrors the schema CHECK on
// devices.lifecycle_state; the empty string means "no filter / not set yet"
// in request/filter contexts, never a stored value (the column defaults to
// in_use).
const (
	LifecycleInUse  = "in_use"
	LifecycleSpare  = "spare"
	LifecycleRepair = "repair"
	LifecycleLent   = "lent"
	LifecycleRetire = "retired"
)

// ValidLifecycleState reports whether s is one of the five ledger states.
func ValidLifecycleState(s string) bool {
	switch s {
	case LifecycleInUse, LifecycleSpare, LifecycleRepair, LifecycleLent, LifecycleRetire:
		return true
	}
	return false
}

// DeviceType represents the category of a device.
//
// The set of valid types is defined ONCE here (via the TypeXxx constants +
// ValidDeviceTypes below) and is the single source of truth consumed by:
//   - ValidateDeviceType (scanner.go), derives its map from ValidDeviceTypes
//   - db/schema.sql's devices.type CHECK, must list the same values (verified
//     by TestDevicesTypeCHECK_InSyncWithDomain in device_test.go at runtime via
//     a SQLite probe; if you add a type here, also add it to the schema CHECK)
//
// To add a device type: add a TypeXxx constant + append it to ValidDeviceTypes
// + add the same string to db/schema.sql's devices.type CHECK. The test then
// guards against drift. (The deeper ergonomic fix, a device_types lookup table
// + FK so adding a type is one INSERT not a table rebuild, is tracked in #38
// and deferred until a concrete need; this single-source + sync-test is the
// low-risk improvement that removes the silent-drift risk today. The agent's
// mini-schema has NO CHECK on type, it's a permissive shadow;
// so only the center schema needs the type list.)
type DeviceType string

const (
	TypePC       DeviceType = "pc"
	TypeEmbedded DeviceType = "embedded"
	TypeIoT      DeviceType = "iot"
	TypeOther    DeviceType = "other"
	TypeServer   DeviceType = "server"
	TypeSwitch   DeviceType = "switch"
	TypeRouter   DeviceType = "router"
	TypeFirewall DeviceType = "firewall"
	TypeNAS      DeviceType = "nas"
	TypeCamera   DeviceType = "camera"
	TypePhone    DeviceType = "phone"
	TypePrinter  DeviceType = "printer"
)

// ValidDeviceTypes is the canonical list of allowed device types. The TypeXxx
// constants above are the single source of truth, this slice aggregates them
// so callers (ValidateDeviceType, future schema-sync tooling) iterate one place
// rather than maintaining a parallel map. Order is the declared const order
// (cosmetic; ValidateDeviceType treats it as a set).
//
// When you add a TypeXxx constant, append it here AND to db/schema.sql's
// devices.type CHECK (see the test that verifies the two stay in sync).
var ValidDeviceTypes = []DeviceType{
	TypePC, TypeEmbedded, TypeIoT, TypeOther, TypeServer, TypeSwitch,
	TypeRouter, TypeFirewall, TypeNAS, TypeCamera, TypePhone, TypePrinter,
}

// IsValidDeviceType reports whether t is one of ValidDeviceTypes. Used by
// ValidateDeviceType; kept unexported (ValidateDeviceType is the public API).
func IsValidDeviceType(t string) bool {
	for _, v := range ValidDeviceTypes {
		if string(v) == t {
			return true
		}
	}
	return false
}

// Request types

type CreateDeviceRequest struct {
	Name           string `json:"name"`
	Type           string `json:"type"`
	Brand          string `json:"brand"`
	Model          string `json:"model"`
	Location       string `json:"location"`
	Purpose        string `json:"purpose"`
	Description    string `json:"description"`
	IPAddress      string `json:"ip_address"`
	MACAddress     string `json:"mac_address"`
	SerialNumber   string `json:"serial_number"`
	PurchaseDate   string `json:"purchase_date"`
	WarrantyExpiry string `json:"warranty_expiry"`
	Tags           string `json:"tags"`
	// Asset-ledger fields (#669). A manual asset with neither IP nor MAC uses
	// asset_no as its human-facing identity (network_id is NULL for manual
	// rows, and SQLite unique indexes treat NULLs as distinct, so multiple
	// IP-less assets coexist).
	LifecycleState string         `json:"lifecycle_state"`
	Owner          string         `json:"owner"`
	AssetNo        string         `json:"asset_no"`
	UserAttributes UserAttributes `json:"user_attributes,omitempty"`
}

type UpdateDeviceRequest struct {
	Name           *string `json:"name,omitempty"`
	Type           *string `json:"type,omitempty"`
	Brand          *string `json:"brand,omitempty"`
	Model          *string `json:"model,omitempty"`
	Location       *string `json:"location,omitempty"`
	Purpose        *string `json:"purpose,omitempty"`
	Description    *string `json:"description,omitempty"`
	IPAddress      *string `json:"ip_address,omitempty"`
	MACAddress     *string `json:"mac_address,omitempty"`
	// NetworkID optionally moves the device to another logical network.
	// nil = leave unchanged; 0 = clear the assignment.
	NetworkID *int64 `json:"network_id,omitempty"`
	SerialNumber   *string `json:"serial_number,omitempty"`
	PurchaseDate   *string `json:"purchase_date,omitempty"`
	WarrantyExpiry *string `json:"warranty_expiry,omitempty"`
	Tags           *string `json:"tags,omitempty"`
	// Asset-ledger fields (#669): all optional; nil = leave unchanged.
	LifecycleState *string `json:"lifecycle_state,omitempty"`
	Owner          *string `json:"owner,omitempty"`
	AssetNo        *string `json:"asset_no,omitempty"`
	// UserAttributesPatch is merged into the existing user_attributes map.
	// Empty-string values delete keys. scan_attributes is engine-owned and
	// cannot be set through this request.
	UserAttributesPatch UserAttributes `json:"user_attributes,omitempty"`
}

type DeviceFilter struct {
	Status string `json:"status,omitempty"`
	Type   string `json:"type,omitempty"`
	Limit  int64  `json:"limit,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	// Search performs a substring match across name / ip_address / mac_address /
	// serial_number. Empty string disables search. Pushed to the backend so it
	// works across all pages (the previous client-side filter only searched the
	// current 20-row page, so anything beyond was unfindable).
	Search string `json:"search,omitempty"`
	// CreatedAtFrom/To filter by created_at (inclusive). The frontend already
	// sent created_from/created_to but the handler ignored them.
	CreatedAtFrom *time.Time `json:"created_from,omitempty"`
	CreatedAtTo   *time.Time `json:"created_to,omitempty"`
	// NetworkID filters by devices.network_id (the logical network an agent
	// discovered the device on). nil = all networks (no filter); non-nil =
	// devices on that network only. NULL-network (legacy/unresolved) devices
	// are excluded when this is set, they have no network to match.
	NetworkID *int64 `json:"network_id,omitempty"`
	// Archived selects the library/archive slice (#663): "" = asset library
	// only (archived rows excluded — the devices-page default); "only" =
	// archived rows only (the archive view); "all" = both.
	Archived string `json:"archived,omitempty"`
	// TagID filters to devices carrying this tag (dictionary id). nil = no
	// tag filter (#665).
	TagID *int64 `json:"tag_id,omitempty"`
	// LifecycleState filters by the asset-ledger lifecycle (#669): '' = all
	// states; one of in_use/spare/repair/lent/retired = exact match.
	LifecycleState string `json:"lifecycle_state,omitempty"`
	// SortBy is validated against a whitelist in the repository layer (never
	// interpolated raw into SQL). Order is "asc" or "desc" (default "asc").
	SortBy string `json:"sort_by,omitempty"`
	Order  string `json:"order,omitempty"`
	// ScopeRestricted/ScopeNetworkIDs carry the caller's resolved object-level
	// network scope (#138 Phase 2). ScopeRestricted is false (the zero value) for
	// an unrestricted caller (admin / open mode), no scope filtering, the safe
	// default. When true, the list/count queries AND in a
	// `network_id IN (ScopeNetworkIDs)` clause so a restricted user only sees
	// their granted networks. ScopeNetworkIDs may be empty when restricted
	// (closed mode + no grants → the query matches nothing).
	ScopeRestricted bool
	ScopeNetworkIDs []int64
}

// Response types

type DeviceResponse struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Type           string `json:"type"`
	Brand          string `json:"brand"`
	Model          string `json:"model"`
	Location       string `json:"location"`
	Purpose        string `json:"purpose"`
	Description    string `json:"description"`
	Status         string `json:"status"`
	IPAddress      string `json:"ip_address"`
	MACAddress     string `json:"mac_address"`
	SerialNumber   string `json:"serial_number"`
	PurchaseDate   string `json:"purchase_date"`
	WarrantyExpiry string `json:"warranty_expiry"`
	// Tags is the DEPRECATED free-form string (#665): superseded by the tag
	// dictionary; kept in the payload until the frontend edit modal's chip
	// migration ships everywhere, then it goes away with the next schema
	// crossing.
	Tags           string     `json:"tags"`
	DictionaryTags []TagBrief `json:"dictionary_tags,omitempty"`
	// Asset-archive lifecycle visibility (#663): ArchivedAt non-nil = the
	// device lives in the archive; ArchivePin is ''/force_archive/
	// force_active; Periodic marks a learned return cycle; the override is
	// the per-device archive threshold (nil = global).
	ArchivedAt                 *time.Time `json:"archived_at,omitempty"`
	ArchivePin                 string     `json:"archive_pin"`
	ArchiveOfflineDaysOverride *int64     `json:"archive_offline_days_override,omitempty"`
	OnlineSince                *time.Time `json:"online_since,omitempty"`
	Periodic                   bool       `json:"periodic"`
	PeriodicCycleDays          float64    `json:"periodic_cycle_days,omitempty"`
	// Asset-ledger fields (#669): lifecycle_state is in_use/spare/repair/
	// lent/retired (schema CHECK); owner is a free-text responsible person;
	// asset_no is the org's asset number — for a manual asset with neither IP
	// nor MAC it is the only identity.
	LifecycleState string    `json:"lifecycle_state"`
	Owner          string    `json:"owner"`
	AssetNo        string    `json:"asset_no"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	ScanSource     string    `json:"scan_source"`
	// NetworkID/NetworkName identify the logical network this device was
	// discovered on (distributed/multi-LAN). NetworkID is nil for legacy
	// unresolved devices; NetworkName is the human label from the networks table
	// (resolved by the repository via JOIN, empty when NetworkID is nil).
	NetworkID        *int64     `json:"network_id,omitempty"`
	NetworkName      string     `json:"network_name,omitempty"`
	PrometheusLabels string     `json:"prometheus_labels"`
	LastScannedAt    *time.Time `json:"last_scanned_at,omitempty"`
	LastScanTaskID   *int64     `json:"last_scan_task_id,omitempty"`
	// Liveness visibility. These let an operator judge whether the silent-device
	// retention is about to prune a device.
	//   - LastSeen: scan-derived "last observed online by a scan" (refreshed on
	//     each alive re-scan). Populated on BOTH list and detail rows (it's a
	//     column on devices).
	//   - LastOnlineAt: the authoritative "last confirmed alive" timestamp from
	//     the device_liveness verdict series (heartbeat/scan/lease). nil when the
	//     device was never seen online or the store is unavailable. Detail-only:
	//     the verdict series lives in a separate SQLite file (heartbeat.db) that
	//     cannot be JOINed into the list query, so it's filled by the service on
	//     Get, not List.
	//   - OfflineSince: when the device flipped to offline, the retention
	//     clock's start. offline_since + threshold = prune expiry. nil when online.
	//     Populated on BOTH list and detail rows (column on devices); the list uses
	//     it for the "offline for Nd/Nh" hover on the status dot.
	LastSeen         *time.Time `json:"last_seen,omitempty"`
	LastOnlineAt     *time.Time `json:"last_online_at,omitempty"`
	OfflineSince     *time.Time `json:"offline_since,omitempty"`
	OpenPorts        string     `json:"open_ports"`
	DetectedServices string     `json:"detected_services"`
	PrometheusURL    string     `json:"prometheus_url"`
	NodeExporterURL  string     `json:"node_exporter_url"`
	LastScanRttMs    int64      `json:"last_scan_rtt_ms"`
	// Dual JSON layer. ScanAttributes is the typed view of the engine-written
	// discovery document; UserAttributes is the free-form user map. The legacy
	// JSON-string fields above (open_ports, detected_services, prometheus_labels)
	// remain populated for backwards compatibility, frontend may read either.
	ScanAttributes ScanAttributes `json:"scan_attributes"`
	UserAttributes UserAttributes `json:"user_attributes"`
}

type DeviceListResponse struct {
	Devices []DeviceResponse `json:"devices"`
	Total   int              `json:"total"`
}

// TagBrief is the tag dictionary slice attached to device rows (#665). The
// list view fills it via one batched assignment query; the detail view via a
// single per-device query.
type TagBrief struct {
	ID      int64  `json:"id"`
	Key     string `json:"key"`
	Name    string `json:"name"`
	Color   string `json:"color"`
	Builtin bool   `json:"builtin"`
}

type DeviceStatsResponse struct {
	ByStatus map[string]int64 `json:"by_status"`
	ByType   map[string]int64 `json:"by_type"`
}

// DashboardOverviewResponse is the single aggregated payload behind the default
// dashboard. It replaces the old approach where the frontend pulled
// /devices?limit=200 and computed pie charts client-side (which both capped at
// 200 devices and skewed the distribution). Everything here is computed
// server-side over the full dataset.
type DashboardOverviewResponse struct {
	Devices   OverviewDevices  `json:"devices"`
	Scanning  OverviewScanning `json:"scanning"`
	Abnormal  []OverviewDevice `json:"abnormal"` // offline devices (top N), clickable targets for the UI
	Generated time.Time        `json:"generated"`
}

// OverviewDevices holds the device-population totals and distributions.
type OverviewDevices struct {
	Total      int64            `json:"total"`
	Online     int64            `json:"online"`
	Offline    int64            `json:"offline"`
	Unknown    int64            `json:"unknown"`
	OnlineRate float64          `json:"online_rate"` // 0..1, online/total (0 when total==0)
	ByType     map[string]int64 `json:"by_type"`     // full-population GROUP BY (not a 200-row sample)
	ByLocation map[string]int64 `json:"by_location"` // GROUP BY location (empty location bucketed as "unknown")
	// Asset-ledger calibers (#669), both over ACTIVE devices only
	// (archived_at IS NULL): by_lifecycle groups lifecycle_state (a device in
	// the archive is out of the working inventory, counting it here would
	// double-represent gone things); by_tag groups dictionary tag NAME with a
	// device counted once per carried tag (sum > total is expected).
	ByLifecycle map[string]int64 `json:"by_lifecycle"`
	ByTag       map[string]int64 `json:"by_tag"`
}

// OverviewScanning summarises recent scan activity so the dashboard reflects
// "discovery", the system's core job, rather than only device counts.
type OverviewScanning struct {
	TasksTotal    int64              `json:"tasks_total"`
	RunsTotal     int64              `json:"runs_total"`
	RecentTasks   []OverviewScanTask `json:"recent_tasks"` // last N tasks
	RecentRuns    []OverviewScanRun  `json:"recent_runs"`  // last N runs across all tasks
	RunsByStatus  map[string]int64   `json:"runs_by_status"`
	LastDiscovery *OverviewScanRun   `json:"last_discovery,omitempty"` // most recent completed run
}

// OverviewScanTask is a lightweight task projection for the dashboard (no
// pipeline config / cron details, those live on the scan-tasks page).
type OverviewScanTask struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Targets       string     `json:"targets"`
	Enabled       bool       `json:"enabled"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	LastRunStatus string     `json:"last_run_status,omitempty"`
}

// OverviewScanRun is a lightweight run projection: status + discovered-host
// counts, enough for an activity feed / "last discovery" card.
type OverviewScanRun struct {
	ID           int64      `json:"id"`
	TaskID       int64      `json:"task_id"`
	Status       string     `json:"status"`
	TotalHosts   int64      `json:"total_hosts"`
	AliveHosts   int64      `json:"alive_hosts"`
	NewHosts     int64      `json:"new_hosts"`
	DurationMs   int64      `json:"duration_ms"`
	ErrorMessage string     `json:"error_message,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
}

// OverviewDevice is a compact device projection for the abnormal-device list:
// enough to identify and link to it, without the full scan document.
type OverviewDevice struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	IPAddress     string     `json:"ip_address"`
	Type          string     `json:"type"`
	Status        string     `json:"status"`
	LastScannedAt *time.Time `json:"last_scanned_at,omitempty"`
}
