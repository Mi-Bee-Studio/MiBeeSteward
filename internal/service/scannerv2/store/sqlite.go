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
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"mibee-steward/internal/cidrutil"
	"mibee-steward/internal/domain"

	"mibee-steward/internal/db"
	"mibee-steward/internal/service/scannerv2"

	"github.com/google/uuid"
)

// SQLiteRepository implements scannerv2.Repository against a *sql.DB.
//
// persistRawEvidence gates writing to service_evidence (off by default to
// avoid storage bloat, see config scanner.persist_raw_evidence).
type SQLiteRepository struct {
	db                   *sql.DB
	logger               *slog.Logger
	persistRawEvidence   bool
	defaultHBInterval    int // seconds, 0 → leave config default
	defaultHBTimeout     int // seconds
	defaultSNMPCommunity string
	defaultSNMPOID       string
	// networkID tags every device this repository upserts with its origin
	// network (devices.network_id). 0 = unresolved/legacy (treated as NULL).
	// Two instances on different LANs thus keep their data partitioned even
	// when private IPs overlap. Resolved from config `network` at startup.
	networkID sql.NullInt64
	// uuidCache memoizes IP → device_uuid lookups within the repository's
	// lifetime. UUIDs are stable device identity (they never change once
	// assigned), so caching is correct; the set of IPs per network is bounded
	// (a /24 = 254 hosts), so the map does not grow unbounded. Without this
	// cache, a /24 scan with 50 alive hosts triggers ~200 DB round-trips just
	// to resolve UUIDs (RecordEvidence + RecordServices + RecordTLSCerts each
	// call resolveDeviceUUID per host). (#162)
	uuidCache map[string]string
	uuidMu    sync.Mutex
	queries   *db.Queries // sqlc handle for the #269-migrated writes (tx-scoped clones per tx)
}

// Options configures the SQLiteRepository.
type Options struct {
	// PersistRawEvidence enables writing raw evidence to service_evidence.
	PersistRawEvidence bool
	// DefaultHeartbeatInterval is the interval (s) used when a HeartbeatSpec
	// leaves IntervalSeconds at 0.
	DefaultHeartbeatInterval int
	// DefaultHeartbeatTimeout is the timeout (s) used when a HeartbeatSpec
	// leaves TimeoutSeconds at 0.
	DefaultHeartbeatTimeout int
	// DefaultSNMPCommunity is applied to SNMP heartbeats that don't set one.
	DefaultSNMPCommunity string
	// DefaultSNMPOID is applied to SNMP heartbeats that don't set one.
	DefaultSNMPOID string
	// NetworkID is the networks.id this repository tags discovered devices
	// with. 0 leaves devices.network_id NULL (single-instance / unresolved).
	NetworkID int64
}

// NewSQLiteRepository constructs the repository. db must already have the
// v2 tables (service_evidence, host_services), main.go applies schema.sql on
// startup, so this holds for the production path. For tests, ensure schema is
// applied to the in-memory DB.
func NewSQLiteRepository(dbConn *sql.DB, opts Options, logger *slog.Logger) *SQLiteRepository {
	if logger == nil {
		logger = slog.Default()
	}
	var nid sql.NullInt64
	if opts.NetworkID > 0 {
		nid = sql.NullInt64{Int64: opts.NetworkID, Valid: true}
	}
	return &SQLiteRepository{
		db:                   dbConn,
		queries:              db.New(dbConn),
		logger:               logger,
		persistRawEvidence:   opts.PersistRawEvidence,
		defaultHBInterval:    opts.DefaultHeartbeatInterval,
		defaultHBTimeout:     opts.DefaultHeartbeatTimeout,
		defaultSNMPCommunity: opts.DefaultSNMPCommunity,
		defaultSNMPOID:       opts.DefaultSNMPOID,
		networkID:            nid,
		uuidCache:            make(map[string]string),
	}
}

// Compile-time interface check.
var _ scannerv2.Repository = (*SQLiteRepository)(nil)

// RecordEvidence inserts raw evidence rows. Sampling: when persistRawEvidence
// is false, the method is a no-op. Batches inserts in a single tx.
//
// device_uuid is resolved opportunistically (the engine runs this BEFORE the runner
// persists the device row, so on first discovery the device may not exist yet;
// the row lands with device_uuid=” and is healed on the next scan / by the
// backfill migration). Steady-state scans (the common case) find the device.
func (r *SQLiteRepository) RecordEvidence(ctx context.Context, evs []scannerv2.Evidence) error {
	if !r.persistRawEvidence || len(evs) == 0 {
		return nil
	}
	// Resolve once per call: all rows in a batch share the same IP, so a single
	// lookup is enough. '' when unresolved (see method doc).
	var uuid string
	if len(evs) > 0 {
		uuid, _ = r.resolveDeviceUUID(ctx, evs[0].IP)
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// sqlc-generated insert (#269): tx-scoped Queries so the whole batch
	// commits atomically; the schema binding is now CI-guarded (sqlc-verify).
	txq := db.New(tx)
	for _, e := range evs {
		raw, err := json.Marshal(e.RawData)
		if err != nil {
			raw = []byte("{}")
		}
		ts := e.ObservedAt
		if ts.IsZero() {
			ts = time.Now()
		}
		if err := txq.InsertServiceEvidence(ctx, db.InsertServiceEvidenceParams{
			Ip: e.IP, DeviceUuid: uuid, Source: e.Source, Kind: e.Kind,
			Port: int64(e.Port), Protocol: e.Protocol, RawData: string(raw),
			Confidence: e.Confidence, Column9: scannerv2.DBTime(ts), // column 9 = observed_at (CAST-annotated: sqlc names positional cast params ColumnN)
		}); err != nil {
			r.logger.Debug("insert evidence row failed", "error", err)
		}
	}
	return tx.Commit()
}

// RecordServices replaces the host's service-identity set atomically.
//
// Keyed by device_uuid (resolved from IP) so the service list follows a device
// across a DHCP roam instead of stranding on the old IP. On first discovery the
// device row may not exist yet (the engine runs before the runner persists the
// device); the rows land with device_uuid=” and are healed on the next scan.
// The DELETE keeps an IP guard as an extra guard so a not-yet-uuid'd row
// set is still replaced rather than accumulated while the uuid is unresolved.
func (r *SQLiteRepository) RecordServices(ctx context.Context, ip string, services []scannerv2.ServiceIdentity, closedPorts []int) error {
	uuid, _ := r.resolveDeviceUUID(ctx, ip)

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// Scoped replace (#256): only rows whose port was re-identified this cycle
	// OR positively confirmed closed (TCP RST → closedPorts) are removed. The
	// previous blanket DELETE-by-IP let one degraded cycle (dial timeouts on a
	// busy gateway, a half-dead camera that accepts TCP but never answers)
	// erase every known service for the host. Rows on ports with no signal
	// (timeout = unknown, not closed) survive until a later cycle resolves
	// them. The DELETE still keys on IP alone within the port scope, that
	// keeps the uuid-resolution transition working (scan-1 rows with
	// device_uuid='' must be replaced by scan-2's resolved rows, regression
	// #129).
	portsInPlay := make([]int, 0, len(services)+len(closedPorts))
	hasPortZeroIdentity := false
	for _, s := range services {
		if s.Port > 0 {
			portsInPlay = append(portsInPlay, s.Port)
		} else if s.Port == 0 {
			// Portless identities (hostname-derived miot rows) live on port 0.
			// They must join the scoped DELETE too: excluded, a rescan either
			// no-ops (port-0-only report → empty IN-list → early return) or
			// re-inserts the same row and trips UNIQUE(ip, service, port)
			// (field-found 2026-10-03: one WARN per host per scan).
			hasPortZeroIdentity = true
		}
	}
	if hasPortZeroIdentity {
		portsInPlay = append(portsInPlay, 0)
	}
	portsInPlay = append(portsInPlay, closedPorts...)
	if len(portsInPlay) == 0 {
		// Nothing identified and nothing confirmed closed: keep the existing
		// rows rather than wipe on a no-signal cycle.
		return nil
	}
	placeholders := strings.Repeat("?,", len(portsInPlay))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, 0, len(portsInPlay)+1)
	args = append(args, ip)
	for _, p := range portsInPlay {
		args = append(args, p)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM host_services WHERE ip = ? AND port IN (`+placeholders+`)`, args...); err != nil {
		return err
	}
	if len(services) == 0 {
		return tx.Commit()
	}

	txq := db.New(tx)

	// Deduplicate by (service, port): when multiple identities share the same
	// key (e.g. builtin http-presence + Recog http_header.server both emit
	// http/80), merge their metadata and keep the highest confidence. Without
	// this, the UNIQUE(ip,service,port) constraint causes 50+ warnings per scan.
	type svcKey struct {
		service string
		port    int
	}
	merged := make(map[svcKey]scannerv2.ServiceIdentity)
	for _, s := range services {
		k := svcKey{s.Service, s.Port}
		if existing, ok := merged[k]; ok {
			// Merge metadata: existing values win (first-write), add new keys.
			if existing.Metadata == nil {
				existing.Metadata = map[string]string{}
			}
			for mk, mv := range s.Metadata {
				if _, has := existing.Metadata[mk]; !has {
					existing.Metadata[mk] = mv
				}
			}
			if s.Confidence > existing.Confidence {
				existing.Confidence = s.Confidence
			}
			merged[k] = existing
		} else {
			merged[k] = s
		}
	}

	now := scannerv2.DBTime(time.Now())
	for _, s := range merged {
		meta, err := json.Marshal(s.Metadata)
		if err != nil {
			meta = []byte("{}")
		}
		if err := txq.InsertHostService(ctx, db.InsertHostServiceParams{
			Ip: ip, DeviceUuid: uuid, Service: s.Service, Port: int64(s.Port),
			Protocol: s.Protocol, Confidence: s.Confidence, Metadata: string(meta), Column8: now, // column 8 = updated_at (CAST-annotated)
		}); err != nil {
			r.logger.Warn("insert host_service row failed", "ip", ip, "service", s.Service, "error", err)
		}
	}
	return tx.Commit()
}

// RecordTLSCerts persists the TLS certificate chains collected for an IP. The
// prior set of rows for each (ip, port) is replaced wholesale (delete + insert
// in a tx) so a server that rotated its cert doesn't show stale data. Rows for
// ports not present in this call are left untouched (a partial scan of a 20-port
// host shouldn't wipe the other 18 ports' certs).
//
// Records carrying an Error are still inserted (with the typed columns empty) so
// the UI can render "we tried this port and the handshake failed", this is the
// difference between "port scanned, no TLS" and "port not scanned at all".
func (r *SQLiteRepository) RecordTLSCerts(ctx context.Context, ip string, certs []scannerv2.TLSCertRecord) error {
	if len(certs) == 0 {
		return nil
	}
	uuid, _ := r.resolveDeviceUUID(ctx, ip)

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// Collect the distinct ports in this batch; delete prior rows for each.
	// Keyed by IP (not device_uuid): the cert chain belongs to whatever device
	// currently holds this IP, and across the uuid-resolution transition a
	// uuid-scoped DELETE would leave device_uuid='' rows from the first scan
	// behind, accumulating duplicates (the (ip,port) index is non-unique, so no
	// conflict, just stale rows). Mirrors the RecordServices fix (#129).
	ports := make(map[int]struct{}, len(certs))
	for _, c := range certs {
		ports[c.Port] = struct{}{}
	}
	txq := db.New(tx)
	for port := range ports {
		if err := txq.DeleteHostTLSCertsForIPPort(ctx, db.DeleteHostTLSCertsForIPPortParams{
			Ip: ip, Port: int64(port),
		}); err != nil {
			return err
		}
	}

	now := scannerv2.DBTime(time.Now())
	for _, c := range certs {
		if err := txq.InsertHostTLSCert(ctx, db.InsertHostTLSCertParams{
			Ip: ip, DeviceUuid: uuid, Port: int64(c.Port), CertIndex: int64(c.CertIndex),
			SubjectCn: c.SubjectCN, SubjectOrg: c.SubjectOrg, Subject: c.Subject,
			IssuerCn: c.IssuerCN, IssuerOrg: c.IssuerOrg, Issuer: c.Issuer,
			SanDns: c.SanDNS, SanIp: c.SanIP, SanEmail: c.SanEmail, Serial: c.Serial,
			Column15: c.NotBefore, Column16: c.NotAfter, // 15/16 = not_before/not_after (CAST-annotated)
			SigAlgorithm: c.SigAlgorithm, KeyAlgorithm: c.KeyAlgorithm, KeyBits: int64(c.KeyBits),
			IsCa: int64(boolToInt(c.IsCA)), SelfSigned: int64(boolToInt(c.SelfSigned)),
			FingerprintSha256: c.FingerprintSHA256, Pem: c.PEM,
			TlsVersion: c.TLSVersion, CipherSuite: c.CipherSuite, Trusted: int64(boolToInt(c.Trusted)),
			Error: c.Error, Column28: now, // 28 = updated_at (CAST-annotated)
		}); err != nil {
			r.logger.Warn("insert host_tls_certs row failed", "ip", ip, "port", c.Port, "error", err)
		}
	}
	return tx.Commit()
}

// boolToInt converts a bool to the integer encoding used by the schema's
// INTEGER columns (is_ca, self_signed, trusted). SQLite has no native bool.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RecordDevice enriches an EXISTING device row with fields discovered by the
// pipeline. It does NOT create device identities, set status, set
// the display name, or detect device replacement, all of those are the
// responsibility of the single authoritative writer, runner.applyDeviceBridge.
//
// Why a "enrichment-only" path exists alongside the runner: the
// orchestrator runs inside engine.ScanTargets (every caller: sync handler, the
// async runner, passive discovery). Persisting freshly-classified scan data
// here means it lands even on the paths that don't subsequently re-write the
// device. But because this never INSERTs, never writes name/status, and never
// does identity resolution that could conflict with the runner, it CANNOT
// produce the dual-write inconsistencies (unknown-status orphans, name
// clobbering, divergent scan_attributes shapes) that arose when it also owned
// device creation. The runner remains the sole authority for row lifecycle.
//
// If no existing row matches, this is a no-op (the runner will create the row).
func (r *SQLiteRepository) RecordDevice(ctx context.Context, ip string, d scannerv2.DeviceRef) error {
	// The devices table has many columns; v2 touches a known subset. Unknown
	// Fields keys are serialized into scan_attributes as a JSON extension to
	// avoid schema churn for experimental attributes. Stable keys map to
	// dedicated columns (and to top-level ScanAttributes fields below).
	extra := map[string]string{}
	openPorts := ""
	detectedServices := ""
	promURL := ""
	neURL := ""
	for k, v := range d.Fields {
		switch k {
		case "open_ports":
			openPorts = v
		case "detected_services":
			detectedServices = v
		case "prometheus_url":
			promURL = v
		case "node_exporter_url":
			neURL = v
		default:
			extra[k] = v
		}
	}
	// "Observed none" ("[]"/"{}") is not allowed to clear here: the bridge
	// runs immediately after with the authoritative result (and knows whether
	// the task observed services at all). The enrich pass only updates when it
	// actually has service data to contribute.
	if openPorts == "[]" {
		openPorts = ""
	}
	if detectedServices == "[]" || detectedServices == "{}" {
		detectedServices = ""
	}
	// scan_attributes built from the DeviceRef Fields. The runner's
	// device_bridge.go produces the authoritative full ScanAttributes (with
	// OpenPorts/DetectedServices/SNMP structured sub-objects) via json_patch;
	// this store path runs first as pre-enrichment.
	scanAttrs := buildStoreScanAttributes(d, extra, openPorts, detectedServices, promURL, neURL)
	scanAttrsJSON, _ := domain.MarshalScanAttributes(scanAttrs)

	// Resolve an EXISTING row to enrich. MAC-primary (global), else (ip,
	// network_id). No INSERT on miss, device creation is the runner's job.
	mac := NormalizeMAC(extra["mac"])
	brand := d.Brand
	model := d.Model
	// NOTE: type is NOT enriched here. For local scans DeviceRef.Type
	// is always empty (handlers mutate Fields, not the Type field), so writing it
	// would force-overwrite the runner's authoritative type (set by
	// applyDeviceBridge's evidence-stickiness merge) back to a default on every
	// scan, the double-writer conflict that caused the other↔router type flap.
	// The runner (applyDeviceBridge) is the sole authority for devices.type;
	// this store path is enrichment-only (see the package doc).

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	var existingID int64
	switch {
	case mac != "":
		err = tx.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE mac_address = ? LIMIT 1`, mac).Scan(&existingID)
		if err == sql.ErrNoRows {
			// No global MAC match → try (ip, network_id) so a device first seen
			// MAC-less (matched by IP) still gets enriched here. Live rows only
			// (#737): enriching an archive record is the MAC-match branch's job
			// (the return path), never an IP-slot fallback.
			if r.networkID.Valid {
				err = tx.QueryRowContext(ctx,
					`SELECT id FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
					ip, r.networkID.Int64).Scan(&existingID)
			} else {
				err = tx.QueryRowContext(ctx,
					`SELECT id FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
					ip).Scan(&existingID)
			}
		}
	default:
		if r.networkID.Valid {
			err = tx.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip, r.networkID.Int64).Scan(&existingID)
		} else {
			err = tx.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip).Scan(&existingID)
		}
	}

	// No existing row → nothing to enrich. The runner will create the device.
	if err == sql.ErrNoRows {
		return tx.Commit()
	}
	if err != nil {
		r.logger.Warn("lookup device for enrichment failed", "ip", ip, "mac", mac, "error", err)
		return tx.Commit()
	}

	// Enrich the matched row. Only v2-managed enrichment columns: brand/model
	// (force-overwrite when non-empty), mac (fill ONLY while the row's mac is
	// empty — an existing different MAC belongs to the identity machinery, and
	// enrich stamping a foreign report MAC over a placeholder created
	// same-MAC shadow rows in the field, 2026-10-01),
	// open_ports/detected_services/prometheus/node_exporter, scan_attributes,
	// freshness timestamps. NOTE: name, type, status, description, location,
	// tags, and device replacement are NOT handled here, the
	// runner owns them. In particular type MUST stay out: this store path runs
	// BEFORE applyDeviceBridge, and writing type here defeated the runner's
	// CASE-WHEN guard (the type-flap root cause).
	now := scannerv2.DBTime(time.Now())
	if _, err = tx.ExecContext(ctx, `
			UPDATE devices SET
			    brand = CASE WHEN ? != '' THEN ? ELSE brand END,
			    model = CASE WHEN ? != '' THEN ? ELSE model END,
			    mac_address = CASE WHEN ? != '' AND mac_address = '' THEN ? ELSE mac_address END,
			    open_ports = CASE WHEN ? != '' THEN ? ELSE open_ports END,
			    detected_services = CASE WHEN ? != '' THEN ? ELSE detected_services END,
			    prometheus_url = ?,
			    node_exporter_url = ?,
			    scan_attributes = json_patch(scan_attributes, ?),
			    last_seen = ?,
			    last_scanned_at = ?,
			    updated_at = ?
			WHERE id = ?`,
		brand, brand, model, model,
		mac, mac,
		openPorts, openPorts, detectedServices, detectedServices, promURL, neURL, string(scanAttrsJSON),
		now, now, now, existingID); err != nil {
		r.logger.Warn("enrich device failed", "ip", ip, "mac", mac, "error", err)
	}

	return tx.Commit()
}

// PresenceFreshWindow is how long a network-presence row stays "live" for
// the multi-homed decision (#526). Long enough to bridge the slowest sane
// scan cadence (6h scheduled scans x a few missed cycles), short enough that
// a genuine mover relocates within a day. The presence table itself carries
// the timestamps; this is only the freshness threshold.
const PresenceFreshWindow = 24 * time.Hour

// identityNetworkClause returns the SQL fragment + arg matching the
// resolveDeviceIdentity / ApplyDeviceIdentity network scoping: "network_id = ?"
// when the per-call network is valid, "network_id IS NULL" when not. Unlike
// RecordDevice (which uses the repository's own r.networkID field), the identity
// methods take a per-call networkID so a center ingesting many agents' networks
// resolves each against the agent's own network.
func identityNetworkClause(networkID sql.NullInt64) (string, []any) {
	if networkID.Valid {
		return "network_id = ?", []any{networkID.Int64}
	}
	return "network_id IS NULL", nil
}

func normalizeScannerMAC(raw string) string {
	if mac, err := net.ParseMAC(strings.TrimSpace(raw)); err == nil && len(mac) == 6 {
		return strings.ToLower(mac.String())
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func (r *SQLiteRepository) canonicalDeviceID(ctx context.Context, id int64) (int64, error) {
	var canonical int64
	if err := r.db.QueryRowContext(ctx, `SELECT COALESCE(identity_merged_into, id) FROM devices WHERE id=?`, id).Scan(&canonical); err != nil {
		return 0, err
	}
	return canonical, nil
}

// ResolveDeviceIdentity is the read-only half of the MAC-primary identity
// upsert. It is the single authoritative resolver for which devices row a scan
// should update (or whether a new row must be created), ported verbatim from the
// former runner.resolveDeviceIdentity. See Repository.ResolveDeviceIdentity for
// the contract; the IsNew field replaces the former sql.ErrNoRows sentinel so
// callers switch on a value, not an error.
//
// networkID is per-call (the agent's network on the center ingestion path, the
// instance's own network locally), it is NOT r.networkID, so one center
// repository can resolve identities across many networks.
func (r *SQLiteRepository) ResolveDeviceIdentity(ctx context.Context, mac, ip string, networkID sql.NullInt64) (scannerv2.IdentityResolution, error) {
	if mac == "" {
		// No MAC → identity is (ip, network_id), among LIVE rows only (#737):
		// an archived row's ip_address is historical — a new MAC-less occupant
		// at that address starts a fresh record instead of morphing the
		// archive entry. (The archived row keeps its identity and returns via
		// MAC-primary when its own device comes back.)
		var targetID int64
		var err error
		if networkID.Valid {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip, networkID.Int64).Scan(&targetID)
		} else {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip).Scan(&targetID)
		}
		if err == sql.ErrNoRows {
			// Network adoption for MAC-less observations: an agent that cannot
			// report a MAC must not mint a duplicate beside an asset the center
			// already knows at this IP. If the only live row at this address sits
			// in an UNATTRIBUTED network (no cidr, the legacy "default" pool),
			// adopt it and migrate it into the reporting network below. The
			// scoped vantage is the segment that actually observed the host.
			if networkID.Valid {
				if id, ok := r.findUnattributedDeviceAtIP(ctx, ip); ok &&
					r.networkContainsIP(ctx, networkID.Int64, ip) {
					return scannerv2.IdentityResolution{TargetID: id, Roamed: true}, nil
				}
			}
			return scannerv2.IdentityResolution{IsNew: true}, nil
		}
		if err != nil {
			return scannerv2.IdentityResolution{}, err
		}
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}

	// An approved identity alias is an explicit human trust decision and wins
	// over raw scanner observations. Canonicalize one hop so an alias that was
	// approved before a merge still resolves to the surviving asset. The resolved
	// target still goes through the normal roam/replacement checks below.
	normalizedMAC := normalizeScannerMAC(mac)
	mac = normalizedMAC
	var aliasTargetID int64
	var targetID int64
	var err error
	matchedByAlias := false
	aliasErr := r.db.QueryRowContext(ctx,
		`SELECT device_id FROM identity_mac_aliases WHERE mac_address=? AND status='approved'`, normalizedMAC).Scan(&aliasTargetID)
	if aliasErr == nil {
		targetID, err = r.canonicalDeviceID(ctx, aliasTargetID)
		if err != nil {
			return scannerv2.IdentityResolution{}, err
		}
		matchedByAlias = true
	} else if aliasErr != sql.ErrNoRows {
		return scannerv2.IdentityResolution{}, aliasErr
	}

	if !matchedByAlias {
		// MAC present → global identity lookup. ORDER BY matters when duplicate
		// rows share the MAC (the legacy churn the randomized-MAC guard now
		// prevents could leave several): prefer the live row, then the freshest,
		// so resolution is deterministic instead of rowid-order luck.
		err = r.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE mac_address = ?
			 ORDER BY (status='online') DESC, last_seen DESC LIMIT 1`, normalizedMAC).Scan(&targetID)
	}
	if err == sql.ErrNoRows {
		// A no-location report (empty IP, or an anchor placeholder from the
		// chassis synthesizer, #522) carries no slot identity: it can neither
		// match the (ip, network_id) fallback nor take over a holder. The MAC
		// is the whole identity — a miss means new.
		if scannerv2.CarriesNoLocation(ip) {
			return scannerv2.IdentityResolution{IsNew: true}, nil
		}
		// MAC not seen before. Fall back to (ip, network_id) with empty mac so a
		// device first seen MAC-less gets its mac filled on this scan. Archived
		// rows are excluded (#737): a specific new MAC must never adopt an
		// archive record — the unknown device stays what it was, the newcomer
		// starts its own row (the partial slot index allows the coexistence).
		if networkID.Valid {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id = ? AND mac_address = '' AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip, networkID.Int64).Scan(&targetID)
		} else {
			err = r.db.QueryRowContext(ctx,
				`SELECT id FROM devices WHERE ip_address = ? AND network_id IS NULL AND mac_address = '' AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
				ip).Scan(&targetID)
		}
		if err == sql.ErrNoRows {
			// Last gap (field-found 2026-09-29): the (ip, network) slot may be
			// held by a row with a DIFFERENT real mac — a swapped-in board
			// reporting a never-seen MAC at an occupied address. Concluding
			// IsNew here made the INSERT violate the unique index and the
			// report was dropped. The ip-holder is the authority for its slot
			// (replacement doctrine): take it over. Live holders only (#737):
			// an archived row must not be taken over — its record is history;
			// the newcomer's INSERT succeeds because the partial slot index
			// ignores archived rows.
			var holderID int64
			var holderMAC string
			var holdErr error
			if networkID.Valid {
				holdErr = r.db.QueryRowContext(ctx,
					`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
					ip, networkID.Int64).Scan(&holderID, &holderMAC)
			} else {
				holdErr = r.db.QueryRowContext(ctx,
					`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
					ip).Scan(&holderID, &holderMAC)
			}
			if holdErr == nil && holderMAC != "" {
				// #472 anti-flap: a multi-homed host (Ethernet + WiFi
				// alternating on ONE ip) lands here every report with the
				// other NIC's never-seen MAC. If the scanned MAC is already a
				// recorded alias of the holder, treat it as the SAME host:
				// plain update, no take-over force-write churn.
				if r.macIsHolderAlias(ctx, holderID, mac) {
					return scannerv2.IdentityResolution{TargetID: holderID}, nil
				}
				// Locally-administered MAC guard: a U/L-bit MAC (privacy
				// randomization OR locally-assigned) is not tied to an IEEE
				// vendor identity, so it cannot PROVE an asset swap — it must
				// not force-take-over a slot held by a globally-administered
				// (real vendor) device. Park the holder and create a fresh
				// row instead — e.g. a privacy-MAC client that grabbed an
				// idle IoT device's DHCP lease must not overwrite the IoT
				// row. A locally-administered or empty-mac holder may still
				// be taken over (vacuum rule).
				if IsLocallyAdministeredMAC(mac) && !IsLocallyAdministeredMAC(holderMAC) {
					return scannerv2.IdentityResolution{IsNew: true, ParkHolderID: holderID}, nil
				}
				return scannerv2.IdentityResolution{TargetID: holderID, TakeOver: true}, nil
			}
			return scannerv2.IdentityResolution{IsNew: true}, nil
		}
		if err != nil {
			return scannerv2.IdentityResolution{}, err
		}
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}
	if err != nil {
		return scannerv2.IdentityResolution{}, err
	}
	targetID, err = r.canonicalDeviceID(ctx, targetID)
	if err != nil {
		return scannerv2.IdentityResolution{}, err
	}

	// MAC matched a row. Check whether it sits on the scanned ip; if so, this is
	// the normal update path (no replacement). A no-location report (empty IP /
	// anchor placeholder, #522) is also a plain match: "no IP information" must
	// never read as "roamed away from the recorded IP" — that would blank the
	// row's address on every chassis re-sighting.
	var macRowIP string
	var macRowMAC string
	var macRowNet sql.NullInt64
	if qerr := r.db.QueryRowContext(ctx,
		`SELECT ip_address, mac_address, network_id FROM devices WHERE id = ?`, targetID).
		Scan(&macRowIP, &macRowMAC, &macRowNet); qerr != nil {
		// Failing to read the row's ip is unexpected; proceed with the plain match.
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}
	if macRowIP == ip || scannerv2.CarriesNoLocation(ip) {
		// Network adoption: the MAC-matched row still lives in an unattributed
		// network (no cidr, the legacy "default" pool) while a network-scoped
		// vantage sees it at the same address. Migrate the row into the
		// observing network instead of leaving the asset unassigned forever
		// (field-found 2026-12-13: a center-scanned "default" row and its
		// agent-reported lan-62 twin both showed up in the registry).
		if !scannerv2.CarriesNoLocation(ip) && networkID.Valid &&
			(!macRowNet.Valid || macRowNet.Int64 != networkID.Int64) &&
			!r.networkHasCIDR(ctx, macRowNet) &&
			r.networkContainsIP(ctx, networkID.Int64, ip) &&
			!r.slotHeldByDifferentMAC(ctx, networkID.Int64, ip, targetID, mac) {
			return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true}, nil
		}
		return scannerv2.IdentityResolution{TargetID: targetID}, nil // same ip (or no ip info): normal update.
	}

	// Multi-homed asset (#526): the report comes from a DIFFERENT network than
	// the row's home, and the row is still freshly present in some other
	// network (a dual-homed router reported by both agents). This is not a
	// roam: the row keeps its home identity, the caller upserts the foreign
	// presence. Only when every other presence went stale does the report
	// below proceed as a genuine relocation.
	if networkID.Valid && macRowNet.Valid && networkID.Int64 != macRowNet.Int64 &&
		r.HasFreshPresenceOutside(ctx, targetID, networkID.Int64, PresenceFreshWindow) {
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}

	// MAC matched a device on a DIFFERENT ip than the one being scanned. Check
	// whether the scanned ip is held by another device with its own different
	// mac: that signals a device replacement. Live holders only (#737) — an
	// archived record's IP is history, never a replacement conflict.
	var ipHolderID int64
	var ipHolderMAC string
	var ipLookErr error
	if networkID.Valid {
		ipLookErr = r.db.QueryRowContext(ctx,
			`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
			ip, networkID.Int64).Scan(&ipHolderID, &ipHolderMAC)
	} else {
		ipLookErr = r.db.QueryRowContext(ctx,
			`SELECT id, mac_address FROM devices WHERE ip_address = ? AND network_id IS NULL AND archived_at IS NULL AND identity_merged_into IS NULL LIMIT 1`,
			ip).Scan(&ipHolderID, &ipHolderMAC)
	}
	if ipLookErr == sql.ErrNoRows {
		// Scanned ip is free → roaming: the MAC-matched device moved to a new IP.
		return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true}, nil
	}
	if ipLookErr != nil {
		// Lookup error → don't speculate; fall back to the plain MAC match.
		return scannerv2.IdentityResolution{TargetID: targetID}, nil
	}
	// A MAC-less holder is a placeholder for the same addressed asset; a
	// holder with the SAME MAC is a duplicate identity (both rows describe the
	// scanned device). Neither is a genuine replacement: roam the MAC-matched
	// row onto the scanned IP and let the apply-time eviction remove the
	// placeholder/duplicate. The old plain-match here left the scanned slot
	// offline and made scan-alive hosts vanish from the online count
	// (field-found 2026-12-14: four alive lan-63 hosts never flipped online).
	if ipHolderMAC == "" || ipHolderMAC == mac {
		return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true}, nil
	}
	// #472 anti-flap (same rule as the take-over branch): when the scanned
	// MAC is a recorded alias of the ip-holder, the two rows are one
	// multi-homed host — plain update on the holder, no replacement churn.
	if r.macIsHolderAlias(ctx, ipHolderID, mac) {
		return scannerv2.IdentityResolution{TargetID: ipHolderID}, nil
	}
	// Locally-administered MAC guard (same doctrine as the take-over
	// branch): a U/L-bit MAC claiming a slot held by a globally-administered
	// device is not asset-swap evidence — park the holder and ROAM the
	// scanned device's own row onto the freed IP. The prior mac-matched row
	// is NOT superseded (it IS the scanned device), and the holder is NOT
	// force-overwritten (its identity survives for the real device's return).
	if IsLocallyAdministeredMAC(mac) && !IsLocallyAdministeredMAC(ipHolderMAC) {
		return scannerv2.IdentityResolution{TargetID: targetID, Roamed: true, ParkHolderID: ipHolderID}, nil
	}
	// Device replacement: the ip-holder becomes the target, the MAC-matched row
	// (the prior asset now sitting on a stale ip) is superseded.
	return scannerv2.IdentityResolution{TargetID: ipHolderID, ReplacedID: targetID}, nil
}

// existingIdentityUpdate is the static UPDATE for an existing device (normal
// rescan). Ported verbatim from the former runner.buildExistingUpdate. Positional
// args are assembled in identityUpdateArgs. scan_attributes uses json_patch (not a
// blind overwrite) so a SHALLOW scan can't erase fields a DEEPER earlier scan
// collected: json_patch(old, new) keeps old's keys that new omits.
func existingIdentityUpdate() string {
	return `
		UPDATE devices SET
		    name = CASE WHEN (name = '' OR name = ip_address) THEN ? ELSE name END,
		    type = CASE WHEN (type = '' OR type = 'unknown' OR type = 'other') AND ? != '' THEN ? ELSE type END,
		    brand = CASE WHEN (brand = '' OR brand = 'unknown') AND ? != '' THEN ? ELSE brand END,
		    model = CASE WHEN (model = '' OR model = 'unknown') AND ? != '' THEN ? ELSE model END,
		    description = CASE WHEN (description = '' OR description = 'unknown') AND ? != '' THEN ? ELSE description END,
		    location = CASE WHEN (location = '' OR location = 'unknown') AND ? != '' THEN ? ELSE location END,
		    open_ports = CASE WHEN ? != '' THEN ? ELSE open_ports END,
		    detected_services = CASE WHEN ? != '' THEN ? ELSE detected_services END,
		    prometheus_url = CASE WHEN ? != '' THEN ? ELSE prometheus_url END,
		    node_exporter_url = CASE WHEN ? != '' THEN ? ELSE node_exporter_url END,
		    scan_attributes = json_patch(scan_attributes, ?),
		    last_scan_rtt_ms = ?,
		    last_scanned_at = ?,
		    updated_at = ?
		WHERE id = ?`
}

// replacementIdentityUpdate is the UPDATE for the device-REPLACEMENT case (a
// different physical device now occupies this ip). FORCE-OVERWRITES
// name/type/brand/description/location, the CASE "only fill empty/unknown"
// guards that protect a re-scan would be WRONG here. Ported verbatim from the
// former runner.buildReplacementUpdate. Shares the SAME positional arg order as
// existingIdentityUpdate, so it reuses identityUpdateArgs.
func replacementIdentityUpdate() string {
	return `
		UPDATE devices SET
		    name = ?,
		    type = CASE WHEN ? != '' THEN ? ELSE type END,
		    brand = CASE WHEN ? != '' THEN ? ELSE brand END,
		    model = CASE WHEN ? != '' THEN ? ELSE model END,
		    description = CASE WHEN ? != '' THEN ? ELSE description END,
		    location = CASE WHEN ? != '' THEN ? ELSE location END,
		    open_ports = CASE WHEN ? != '' THEN ? ELSE open_ports END,
		    detected_services = CASE WHEN ? != '' THEN ? ELSE detected_services END,
		    prometheus_url = CASE WHEN ? != '' THEN ? ELSE prometheus_url END,
		    node_exporter_url = CASE WHEN ? != '' THEN ? ELSE node_exporter_url END,
		    scan_attributes = json_patch(scan_attributes, ?),
		    last_scan_rtt_ms = ?,
		    last_scanned_at = ?,
		    updated_at = ?
		WHERE id = ?`
}

// forcedIdentityUpdate is the UPDATE for a proxied/shadow row: the stored
// identity may describe the proxy host (its rDNS name, OUI brand, attributes),
// so name/type/brand and the WHOLE scan_attributes snapshot are replaced from
// this report. Unlike the normal path it does not json_patch, because a merge
// would keep exactly the proxy-derived keys we are trying to erase. Shares the
// positional arg order of existing/replacementIdentityUpdate.
func forcedIdentityUpdate() string {
	return `
		UPDATE devices SET
		    name = CASE WHEN ? != '' THEN ? ELSE name END,
		    type = CASE WHEN ? != '' THEN ? ELSE type END,
		    brand = ?,
		    model = CASE WHEN ? != '' THEN ? ELSE model END,
		    description = CASE WHEN ? != '' THEN ? ELSE description END,
		    location = CASE WHEN ? != '' THEN ? ELSE location END,
		    open_ports = CASE WHEN ? != '' THEN ? ELSE open_ports END,
		    detected_services = CASE WHEN ? != '' THEN ? ELSE detected_services END,
		    prometheus_url = CASE WHEN ? != '' THEN ? ELSE prometheus_url END,
		    node_exporter_url = CASE WHEN ? != '' THEN ? ELSE node_exporter_url END,
		    scan_attributes = ?,
		    last_scan_rtt_ms = ?,
		    last_scanned_at = ?,
		    updated_at = ?
		WHERE id = ?`
}

// forcedIdentityUpdateArgs matches forcedIdentityUpdate: one brand placeholder
// (the value is written even when empty, to clear a proxy OUI brand) instead of
// the fill-when-empty pair the other variants use.
func forcedIdentityUpdateArgs(in scannerv2.IdentityWrite, now string) []any {
	return []any{
		in.Name, in.Name,
		in.Type, in.Type,
		in.Brand,
		in.Model, in.Model,
		in.Description, in.Description,
		in.Location, in.Location,
		in.OpenPortsJSON, in.OpenPortsJSON,
		in.DetectedServicesJSON, in.DetectedServicesJSON,
		in.PrometheusURL, in.PrometheusURL,
		in.NodeExporterURL, in.NodeExporterURL,
		in.ScanAttributesJSON,
		in.RTTMs, now, now, in.TargetID,
	}
}

// identityUpdateArgs builds the positional args matching both
// existingIdentityUpdate and replacementIdentityUpdate (they share the same
// placeholder layout for the columns they have in common). Values come from the
// IdentityWrite (the runner pre-computes name/JSON blobs/type before calling).
func identityUpdateArgs(in scannerv2.IdentityWrite, now string) []any {
	return []any{
		in.Name, in.Type, in.Type,
		in.Brand, in.Brand,
		in.Model, in.Model,
		in.Description, in.Description,
		in.Location, in.Location,
		// open_ports/detected_services take TWO placeholders each: the CASE
		// reads "" as "not observed" (passive report) and keeps the stored
		// value, anything else (including the explicit "[]") overwrites.
		in.OpenPortsJSON, in.OpenPortsJSON,
		in.DetectedServicesJSON, in.DetectedServicesJSON,
		in.PrometheusURL, in.PrometheusURL,
		in.NodeExporterURL, in.NodeExporterURL,
		in.ScanAttributesJSON,
		in.RTTMs, now, now, in.TargetID,
	}
}

// ApplyDeviceIdentity commits the identity upsert. Ported verbatim from the
// former runner.createDevice + the status/mac/roam/replacement UPDATE blocks of
// runner.applyDeviceBridge: creates a new row (in.IsNew) or updates the resolved
// row (normal rescan / replacement when ReplacedID != 0 / roam when Roamed),
// then stamps status/mac/last_seen and runs the roam eviction-retry. No
// transaction (mirrors the former log-and-continue semantics). See
// Repository.ApplyDeviceIdentity for the contract.
func (r *SQLiteRepository) ApplyDeviceIdentity(ctx context.Context, in scannerv2.IdentityWrite) (int64, error) {
	if !in.IsNew {
		canonical, err := r.canonicalDeviceID(ctx, in.TargetID)
		if err != nil {
			return 0, err
		}
		in.TargetID = canonical
	}
	// Randomized-MAC guard: park the slot holder (off its IP) before creating
	// or roaming onto its IP, or the unique (ip, network_id) index would
	// reject the write. Parking is destructive only to the holder's IP CLAIM
	// (the real device re-resolves via MAC-primary when it returns), never to
	// its identity/history. The parked value is a per-row sentinel
	// '#park:<id>' — NOT '' (field-found 2026-10-10: the index allows only one
	// empty-IP row per network, so a second park failed the constraint, its
	// create then failed too, and the pair retried every scan cycle, four
	// holders ≈340 WARNs/day). Sentinels are unique by construction and match
	// no IP-based lookup, same as '' did.
	if in.ParkHolderID != 0 {
		// A parked row has no address, so it cannot be online: flip the status
		// with the park, or the dashboard counts a device that is nowhere and
		// the heartbeat prober dials the '#park:<id>' sentinel forever
		// (field-seen "probe failed ... lookup #park:83" every 30s).
		if _, err := r.db.ExecContext(ctx,
			`UPDATE devices SET ip_address = '#park:' || id,
			   status = CASE WHEN status = 'online' THEN 'offline' ELSE status END,
			   offline_since = CASE WHEN status = 'online' THEN ? ELSE offline_since END,
			   updated_at = ?
			 WHERE id = ?`,
			scannerv2.DBTime(time.Now()), scannerv2.DBTime(time.Now()), in.ParkHolderID); err != nil {
			r.logger.Warn("device identity: park holder failed", "holder_id", in.ParkHolderID, "error", err)
		} else {
			r.logger.Warn("device identity: randomized MAC claimed a slot held by a real device — holder parked",
				"ip", in.IP, "scanned_mac", in.MAC, "holder_device_id", in.ParkHolderID,
				"action", "holder ip cleared, identity preserved; separate row for the randomized client")
		}
	}
	if in.IsNew {
		return r.createDeviceIdentity(ctx, in)
	}
	return r.updateDeviceIdentity(ctx, in)
}

// BackfillHostServiceUUIDs fills device_uuid on host_services rows whose
// owning device row did not exist when the service row was written (#612).
// RecordServices resolves the uuid at write time and relies on a later
// rewrite cycle to heal rows written before the device existed — a cycle
// agent-fed networks never run (their reports bypass RecordServices) and
// one-shot identify triggers never re-run either (observed on a fresh
// center DB: 67/67 rows with an empty device_uuid). The subquery prefers
// the most recently seen device per ip (duplicate ips across networks
// resolve to the live one); the EXISTS guard keeps rows without any device
// row empty. A slow background sweep calls this; idempotent.
func (r *SQLiteRepository) BackfillHostServiceUUIDs(ctx context.Context) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE host_services
		SET device_uuid = (
			SELECT d.device_uuid FROM devices d
			WHERE d.ip_address = host_services.ip
			ORDER BY d.last_seen DESC
			LIMIT 1
		)
		WHERE device_uuid = ''
		  AND EXISTS (SELECT 1 FROM devices d WHERE d.ip_address = host_services.ip)`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// networkHasCIDR reports whether a network row can own an IP: a non-empty
// cidr. A NULL/empty cidr is the un-attributed pool (the legacy "default"
// network, and freshly-created rows before an agent backfills geometry).
func (r *SQLiteRepository) networkHasCIDR(ctx context.Context, id sql.NullInt64) bool {
	if !id.Valid {
		return false
	}
	var cidr string
	if err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(cidr, '') FROM networks WHERE id = ?`, id.Int64).Scan(&cidr); err != nil {
		// Unknown geometry must never trigger a migration.
		return true
	}
	return strings.TrimSpace(cidr) != ""
}

// networkContainsIP reports whether the network's cidr contains ip. An empty
// or invalid cidr can never contain an address.
func (r *SQLiteRepository) networkContainsIP(ctx context.Context, id int64, ip string) bool {
	var cidr string
	if err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(cidr, '') FROM networks WHERE id = ?`, id).Scan(&cidr); err != nil {
		return false
	}
	parsed, err := cidrutil.ParseNetwork(cidr)
	if err != nil || parsed == nil {
		return false
	}
	return cidrutil.ContainsIP(parsed, ip)
}

// findUnattributedDeviceAtIP returns the freshest live device at ip whose
// network has no cidr. Used to adopt legacy unassigned rows instead of
// duplicating them when a MAC-less agent report arrives.
func (r *SQLiteRepository) findUnattributedDeviceAtIP(ctx context.Context, ip string) (int64, bool) {
	var id int64
	err := r.db.QueryRowContext(ctx, `
		SELECT d.id FROM devices d
		LEFT JOIN networks n ON n.id = d.network_id
		WHERE d.ip_address = ? AND d.archived_at IS NULL AND d.identity_merged_into IS NULL
		  AND (d.network_id IS NULL OR COALESCE(n.cidr, '') = '')
		ORDER BY d.last_seen DESC LIMIT 1`, ip).Scan(&id)
	return id, err == nil
}

// slotHeldByDifferentMAC reports whether (ip, network) is already held by a
// live row with a DIFFERENT non-empty MAC. Migrating into that slot would
// either violate the (ip, network) unique index or overwrite a real device, so
// callers keep the row in place instead. A MAC-less holder is a placeholder
// and does not block the migration (the roam retry evicts it).
func (r *SQLiteRepository) slotHeldByDifferentMAC(ctx context.Context, networkID int64, ip string, exceptID int64, mac string) bool {
	var holderMAC string
	err := r.db.QueryRowContext(ctx, `
		SELECT mac_address FROM devices
		WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ?
		LIMIT 1`, ip, networkID, exceptID).Scan(&holderMAC)
	if err != nil {
		return false
	}
	return holderMAC != "" && !strings.EqualFold(holderMAC, mac)
}

// createDeviceIdentity inserts a new device row. Ported verbatim from the former
// runner.createDevice; the values arrive pre-computed in the IdentityWrite.
func (r *SQLiteRepository) createDeviceIdentity(ctx context.Context, in scannerv2.IdentityWrite) (int64, error) {
	devType := in.Type
	if devType == "" {
		devType = "other"
	}
	now := scannerv2.DBTime(time.Now())
	// A passive first sighting carries no service observation (""): store the
	// canonical empty array so the UI's JSON parsers never see '' (#612). The
	// CASE-keep marker only exists on the UPDATE path; an INSERT has no
	// previous value to keep.
	openPorts := in.OpenPortsJSON
	if openPorts == "" {
		openPorts = "[]"
	}
	detectedServices := in.DetectedServicesJSON
	if detectedServices == "" {
		detectedServices = "[]"
	}
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO devices (device_uuid, name, type, brand, model, ip_address, mac_address,
		                     status, scan_source, description, location,
		                     open_ports, detected_services, prometheus_url, node_exporter_url,
		                     scan_attributes, network_id, first_seen, last_seen,
		                     tags, last_scan_rtt_ms, last_scanned_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?,
		        'online', 'scanner_v2', ?, ?,
		        ?, ?, ?, ?,
		        ?, ?, ?, ?,
		        ?, ?, ?, ?, ?)`,
		uuid.NewString(), in.Name, devType, in.Brand, in.Model, in.IP, in.MAC,
		in.Description, in.Location,
		openPorts, detectedServices, in.PrometheusURL, in.NodeExporterURL,
		in.ScanAttributesJSON, in.NetworkID, now, now,
		in.TagsJSON, in.RTTMs, now, now, now)
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// updateDeviceIdentity updates an existing resolved row: the identity-field
// UPDATE (existing vs replacement variant) followed by the status/mac/last_seen
// stamping and roam eviction-retry. Ported verbatim from the former
// runner.applyDeviceBridge existing-device branch.
func (r *SQLiteRepository) updateDeviceIdentity(ctx context.Context, in scannerv2.IdentityWrite) (int64, error) {
	// 1. Identity-field UPDATE. Both the normal rescan and a TakeOver use the
	// fill-when-empty variant: a takeover force-overwrites the MAC (below) but
	// keeps the slot's identity columns — RecordDevice may have landed fresher
	// values for this same slot moments earlier (the pinned
	// RecordDevice_OverlapsBridge net effect), and the structured identity
	// still refreshes via the scan_attributes json_patch in every variant.
	// Only a full device REPLACEMENT (a second, stale row exists) force-
	// overwrites the identity columns.
	updateSQL := existingIdentityUpdate()
	switch {
	case in.ReplacedID != 0:
		updateSQL = replacementIdentityUpdate()
	case in.ForceIdentity:
		updateSQL = forcedIdentityUpdate()
	}
	now := scannerv2.DBTime(time.Now())
	args := identityUpdateArgs(in, now)
	if in.ForceIdentity && in.ReplacedID == 0 {
		args = forcedIdentityUpdateArgs(in, now)
	}
	if _, uerr := r.db.ExecContext(ctx, updateSQL, args...); uerr != nil {
		r.logger.Warn("device identity: update device failed", "ip", in.IP, "mac", in.MAC, "error", uerr)
	}

	// 1b. Junk-brand heal. The fill-when-empty CASE above would keep a
	// web-server banner name (nginx/apache/…, field data written before the
	// fold-time junk guards existed, or by pre-2026-10-17 builds whose HTTP
	// fold still branded from the Server header) or a letter-less junk value
	// ("0,1,2") as the brand forever. A junk-class stored brand is replaced
	// by this scan's real brand — or by '' when the scan carries none (the
	// 宁空勿错 doctrine: an asset registry shows no vendor rather than a
	// wrong one). A curated non-junk brand still wins over any scan-derived
	// one (user edits are never clobbered), and fill-when-empty never
	// re-writes the cleared slot because the fold no longer produces
	// web-server brands at all.
	{
		deny := scannerv2.WebServerBrandNames()
		healSQL := `UPDATE devices SET brand = ?, updated_at = ?
			WHERE id = ?
			  AND lower(brand) != lower(?)
			  AND (lower(brand) IN (` + placeholders(len(deny)) + `)
			       OR brand NOT GLOB '*[a-zA-Z]*')`
		healArgs := make([]any, 0, len(deny)+5)
		healArgs = append(healArgs, in.Brand, now, in.TargetID, in.Brand)
		for _, name := range deny {
			healArgs = append(healArgs, name)
		}
		if _, err := r.db.ExecContext(ctx, healSQL, healArgs...); err != nil {
			r.logger.Warn("device identity: junk brand heal failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
		}
	}

	// 1c. Garbage-name heal. The fill-when-empty name CASE keeps a pre-gate
	// mojibake name (control runes / undecodable bytes from broken
	// NBNS/mDNS decoders or passive DNS-sighting names) as devices.name
	// forever. Overwrite exactly the implausible stored names — with this
	// scan's (already-gated) name, or with the IP when the scan carries
	// none — so the row self-heals without touching plausible names
	// (user edits included).
	//
	// The same mojibake usually also sits in scan_attributes.hostname, and
	// the merge-keep-old json_patch semantics ("a shallow scan can't erase
	// a deeper scan's fields") preserve it forever. The attr strip is
	// deliberately INDEPENDENT of the name check: a row whose name was
	// already healed (e.g. by an earlier build that lacked the strip) still
	// carries the garbage attr, so implausibility of the attr hostname alone
	// must trigger the strip; a plausible stored attribute (or none) is left
	// for the merge doctrine to keep.
	var storedName string
	var storedAttrs []byte
	if err := r.db.QueryRowContext(ctx,
		`SELECT name, scan_attributes FROM devices WHERE id = ?`, in.TargetID).
		Scan(&storedName, &storedAttrs); err == nil {
		if storedName != "" && storedName != in.IP && !scannerv2.PlausibleHostname(storedName) {
			healName := in.IP
			if scannerv2.PlausibleHostname(in.Name) && in.Name != "" {
				healName = in.Name
			}
			if _, err := r.db.ExecContext(ctx,
				`UPDATE devices SET name = ?, updated_at = ? WHERE id = ?`,
				healName, now, in.TargetID); err != nil {
				r.logger.Warn("device identity: garbage name heal failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
			}
		}
		var attrs map[string]any
		if json.Unmarshal(storedAttrs, &attrs) == nil {
			if h, ok := attrs["hostname"].(string); ok && !scannerv2.PlausibleHostname(h) {
				delete(attrs, "hostname")
				if cleaned, merr := json.Marshal(attrs); merr == nil {
					if _, err := r.db.ExecContext(ctx,
						`UPDATE devices SET scan_attributes = ?, updated_at = ? WHERE id = ?`,
						string(cleaned), now, in.TargetID); err != nil {
						r.logger.Warn("device identity: garbage attr hostname strip failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
					}
				}
			}
		}
	}

	// 2. Status/mac/last_seen stamping + roam relocation / replacement offline.
	if in.ReplacedID != 0 || in.TakeOver {
		// Replacement/takeover: force-overwrite mac on the ip-holder (it now
		// belongs to the scanned device). A replacement additionally marks the
		// prior mac-matched row offline; a takeover has no such row (the MAC
		// was never seen).
		// #472: before force-overwriting the slot's MAC, remember its CURRENT
		// mac as an alias — a multi-homed host's other NIC must resolve back
		// to this row on its next report instead of churning take-over/
		// replacement cycles.
		var prevMAC string
		_ = r.db.QueryRowContext(ctx,
			`SELECT mac_address FROM devices WHERE id = ?`, in.TargetID).Scan(&prevMAC)
		if prevMAC != "" && !strings.EqualFold(prevMAC, in.MAC) {
			r.recordHolderAlias(ctx, in.TargetID, prevMAC)
		}
		_, _ = r.db.ExecContext(ctx, `
			UPDATE devices SET status='online',
			    mac_address = ?,
			    last_seen = ?,
			    offline_since=NULL,
			    last_scanned_at = ?, updated_at = ? WHERE id=?`,
			in.MAC, now, now, now, in.TargetID)
		if in.ReplacedID != 0 {
			_, _ = r.db.ExecContext(ctx,
				`UPDATE devices SET status='offline',
				    offline_since = CASE WHEN status != 'offline' THEN ? ELSE offline_since END,
				    updated_at=? WHERE id=?`,
				now, now, in.ReplacedID)
			r.logger.Warn("device identity: device replaced (router/asset swap detected)",
				"ip", in.IP, "scanned_mac", in.MAC, "replaced_device_id", in.ReplacedID,
				"target_device_id", in.TargetID,
				"action", "ip-holder updated with new mac; prior mac-matched row marked offline")
		} else {
			r.logger.Warn("device identity: slot taken over by new mac (swapped-in board)",
				"ip", in.IP, "scanned_mac", in.MAC, "target_device_id", in.TargetID,
				"action", "ip-holder row force-updated with the new mac; identity columns kept (fill-when-empty)")
		}
	} else {
		// Normal re-scan. When the device ROAMED (same MAC, new free IP, DHCP
		// renewal), relocate ip_address to the scanned IP. A roam reported
		// under a VALID network also carries the network with the row (#526):
		// the asset moved segments, leaving network_id behind fed the
		// reconcile drift counter forever.
		ipClause := "ip_address = ip_address"
		netClause := ""
		if in.Roamed {
			ipClause = "ip_address = ?"
			if in.NetworkID.Valid {
				netClause = ", network_id = ?"
			}
		}
		_, err := r.db.ExecContext(ctx, `
			UPDATE devices SET status='online',
			    `+ipClause+netClause+`,
			    mac_address = CASE WHEN ? != '' AND mac_address = '' THEN ? ELSE mac_address END,
			    last_seen = ?,
			    offline_since=NULL,
			    last_scanned_at = ?, updated_at = ? WHERE id=?`,
			roamUpdateArgs(in.Roamed, netClause != "", in.NetworkID, in.IP, in.MAC, now, in.TargetID)...)

		if err != nil && in.Roamed {
			// The roam UPDATE can fail the (ip_address, network_id) unique constraint
			// when a mac='' placeholder occupies the target IP. Evict the placeholder
			// then retry (the real device with this MAC is taking over). The retry
			// also stamps the target network: a roam that crosses segments (or an
			// unattributed row adopted by a scoped vantage) must land in the
			// observing network, not stay behind in the legacy pool.
			r.logger.Warn("device identity: roam update failed, evicting ip-holder placeholder and retrying",
				"ip", in.IP, "device_id", in.TargetID, "error", err)
			retryNet := ""
			var retryNetArgs []any
			if netClause, netArg := identityNetworkClause(in.NetworkID); netClause != "" {
				// Evict a MAC-less placeholder OR a duplicate row carrying the SAME
				// MAC (the scanned identity); both are the scanned device's stale
				// twin, never a different real asset (a different real MAC takes the
				// replacement path before the roam).
				delArgs := append([]any{in.IP}, netArg...)
				delArgs = append(delArgs, in.MAC, in.TargetID)
				_, _ = r.db.ExecContext(ctx,
					`DELETE FROM devices WHERE ip_address = ? AND `+netClause+` AND (mac_address = '' OR mac_address = ?) AND archived_at IS NULL AND identity_merged_into IS NULL AND id != ?`,
					delArgs...)
				retryNet = ", network_id = ?"
				retryNetArgs = netArg
			}
			args := append([]any{in.IP}, retryNetArgs...)
			args = append(args, in.MAC, in.MAC, now, now, now, in.TargetID)
			_, err = r.db.ExecContext(ctx, `
				UPDATE devices SET status='online', ip_address = ?`+retryNet+`,
				    mac_address = CASE WHEN ? != '' AND mac_address = '' THEN ? ELSE mac_address END,
				    last_seen = ?,
				    offline_since=NULL,
				    last_scanned_at = ?, updated_at = ? WHERE id=?`,
				args...)
			if err != nil {
				r.logger.Warn("device identity: roam retry failed", "ip", in.IP, "device_id", in.TargetID, "error", err)
			}
		}
	}
	return in.TargetID, nil
}

// roamUpdateArgs builds the positional args for the normal-rescan status UPDATE
// (mirrors the former runner.argsForRoamUpdate). When roamed is true the SQL has
// an extra `ip_address = ?` clause (the scanned IP comes first); otherwise
// ip_address is left unchanged.
func roamUpdateArgs(roamed, migratesNet bool, networkID sql.NullInt64, ip, mac string, now string, existingID int64) []any {
	if roamed {
		args := []any{ip}
		if migratesNet {
			// order: ip_address=?, network_id=?, mac CASE ?/?, ...
			args = append(args, networkID.Int64)
		}
		// tail: mac CASE ?/?, last_seen=?, last_scanned_at=?, updated_at=?, id=?
		return append(args, mac, mac, now, now, now, existingID)
	}
	// order: mac CASE ?/?, last_seen=?, last_scanned_at=?, updated_at=?, id=?
	return []any{mac, mac, now, now, now, existingID}
}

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

// RecordHeartbeats reconciles generated heartbeat specs with existing
// heartbeat_configs for the device matched by IP. New methods are inserted;
// existing same-method configs are updated. The legacy schema keys configs by
// device_id (not IP), so we resolve device_id first.
func (r *SQLiteRepository) RecordHeartbeats(ctx context.Context, ip string, specs []scannerv2.HeartbeatSpec) error {
	if len(specs) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// Resolve device_id for the IP. If no device, skip (device creation is
	// RecordDevice's job; if it didn't run/persist yet, heartbeats are
	// retried on the next scan). Live rows win over archived ones (#737: an
	// archived record and a live row can share an address; a heartbeat
	// belongs to the live occupant — unless the archived row IS the only
	// occupant, in which case it is the returning device and its status flip
	// starts the restore clock).
	var deviceID int64
	if err := tx.QueryRowContext(ctx,
		`SELECT id FROM devices WHERE ip_address = ?
		 ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`, ip).Scan(&deviceID); err != nil {
		if err == sql.ErrNoRows {
			r.logger.Debug("record heartbeats: no device for ip", "ip", ip)
			return tx.Rollback() //nolint:errcheck
		}
		return err
	}

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO heartbeat_configs (device_id, method, target, interval_seconds, timeout_seconds, snmp_community, snmp_oid, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(device_id, method) DO UPDATE SET
			target = excluded.target,
			interval_seconds = excluded.interval_seconds,
			timeout_seconds = excluded.timeout_seconds,
			snmp_community = excluded.snmp_community,
			snmp_oid = excluded.snmp_oid`)
	if err != nil {
		// The unique constraint (device_id, method) may not exist in the
		// legacy schema; fall back to check-then-upsert per spec.
		return r.legacyUpsertHeartbeats(ctx, tx, deviceID, specs)
	}
	defer stmt.Close()

	for _, s := range specs {
		interval := s.IntervalSeconds
		if interval == 0 {
			interval = r.defaultHBInterval
		}
		timeout := s.TimeoutSeconds
		if timeout == 0 {
			timeout = r.defaultHBTimeout
		}
		community := s.SNMPCommunity
		if community == "" {
			community = r.defaultSNMPCommunity
		}
		oid := s.SNMPOID
		if oid == "" {
			oid = r.defaultSNMPOID
		}
		if _, err := stmt.ExecContext(ctx, deviceID, s.Method, s.Target, interval, timeout, community, oid); err != nil {
			r.logger.Debug("upsert heartbeat failed", "ip", ip, "method", s.Method, "error", err)
		}
	}
	return tx.Commit()
}

// legacyUpsertHeartbeats is the fallback when the (device_id, method) unique
// index is absent: check-then-update-or-insert per spec.
func (r *SQLiteRepository) legacyUpsertHeartbeats(ctx context.Context, tx *sql.Tx, deviceID int64, specs []scannerv2.HeartbeatSpec) error {
	upd, err := tx.PrepareContext(ctx, `
		UPDATE heartbeat_configs SET target=?, interval_seconds=?, timeout_seconds=?, snmp_community=?, snmp_oid=?
		WHERE device_id=? AND method=?`)
	if err != nil {
		return err
	}
	defer upd.Close()

	ins, err := tx.PrepareContext(ctx, `
		INSERT INTO heartbeat_configs (device_id, method, target, interval_seconds, timeout_seconds, snmp_community, snmp_oid, enabled)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1)`)
	if err != nil {
		return err
	}
	defer ins.Close()

	for _, s := range specs {
		interval := s.IntervalSeconds
		if interval == 0 {
			interval = r.defaultHBInterval
		}
		timeout := s.TimeoutSeconds
		if timeout == 0 {
			timeout = r.defaultHBTimeout
		}
		community := s.SNMPCommunity
		if community == "" {
			community = r.defaultSNMPCommunity
		}
		oid := s.SNMPOID
		if oid == "" {
			oid = r.defaultSNMPOID
		}
		var existing int64
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM heartbeat_configs WHERE device_id=? AND method=?`, deviceID, s.Method).Scan(&existing)
		if existing > 0 {
			_, err := upd.ExecContext(ctx, s.Target, interval, timeout, community, oid, deviceID, s.Method)
			if err != nil {
				r.logger.Warn("update heartbeat failed", "device_id", deviceID, "method", s.Method, "error", err)
			}
		} else {
			_, err := ins.ExecContext(ctx, deviceID, s.Method, s.Target, interval, timeout, community, oid)
			if err != nil {
				r.logger.Warn("insert heartbeat failed", "device_id", deviceID, "method", s.Method, "error", err)
			}
		}
	}
	return tx.Commit()
}

// RecordNeighbors persists L2 adjacency edges (LLDP/CDP/Bridge-MIB/ARP) for the
// device at ip. It resolves ip → device_id (MAC-primary, then (ip, network_id)
// fallback, same identity rule as RecordDevice), then upserts each neighbor on
// (device_id, neighbor_mac, protocol). The neighbor's MAC is the cross-agent
// merge key; neighbor_device_id is left NULL (reconciled later when/if the
// neighbor is scanned). Failures are logged and never abort a scan.
func (r *SQLiteRepository) RecordNeighbors(ctx context.Context, ip, agentID string, neighbors []scannerv2.NeighborSpec) error {
	if len(neighbors) == 0 {
		return nil
	}
	deviceID, err := r.resolveDeviceID(ctx, ip)
	if err != nil || deviceID == 0 {
		// Device not yet persisted (the orchestrator may call RecordNeighbors
		// before RecordDevice lands). Skip, the next scan re-discovers.
		r.logger.Debug("record neighbors: device not found", "ip", ip)
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	now := scannerv2.DBTime(time.Now())
	var networkID sql.NullInt64
	_ = tx.QueryRowContext(ctx, `SELECT network_id FROM devices WHERE id = ?`, deviceID).Scan(&networkID)

	for _, n := range neighbors {
		if n.NeighborMAC == "" || n.Protocol == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_neighbors (device_id, neighbor_mac, protocol, local_port, remote_port, network_id, agent_id, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, neighbor_mac, protocol) DO UPDATE SET
				local_port = CASE WHEN excluded.local_port != '' THEN excluded.local_port ELSE device_neighbors.local_port END,
				remote_port = CASE WHEN excluded.remote_port != '' THEN excluded.remote_port ELSE device_neighbors.remote_port END,
				agent_id = CASE WHEN excluded.agent_id != '' THEN excluded.agent_id ELSE device_neighbors.agent_id END,
				last_seen = excluded.last_seen`,
			deviceID, n.NeighborMAC, n.Protocol, n.LocalPort, n.RemotePort, networkID, agentID, now, now); err != nil {
			r.logger.Debug("upsert neighbor failed", "ip", ip, "neighbor_mac", n.NeighborMAC, "error", err)
		}
	}
	return tx.Commit()
}

// RecordNeighborsByMAC persists L2 adjacency for the device identified by the
// surveyed interface's MAC — the key the LLDP/CDP frame listeners actually
// hold (#501). MAC-keyed mirror of RecordNeighbors: the local end resolves
// globally by canonical MAC (freshest row wins when duplicates exist), then
// the same (device_id, neighbor_mac, protocol) upsert applies, including the
// empty-port-preserving merge. Unknown MAC is a logged skip, not an error —
// the listener host simply isn't in the inventory (yet).
func (r *SQLiteRepository) RecordNeighborsByMAC(ctx context.Context, localMAC string, neighbors []scannerv2.NeighborSpec) error {
	if len(neighbors) == 0 {
		return nil
	}
	mac := NormalizeMAC(localMAC)
	if mac == "" {
		return nil
	}
	var deviceID int64
	var networkID sql.NullInt64
	// Ordering aligned with ResolveDeviceIdentity (#539 item 14): prefer the
	// online row, then freshest — the two resolvers must pick the same device
	// when duplicate MAC rows exist, or neighbors and identity updates land
	// on different devices.
	err := r.db.QueryRowContext(ctx,
		`SELECT id, network_id FROM devices WHERE mac_address = ?
		 ORDER BY (status='online') DESC, last_seen DESC LIMIT 1`, mac).
		Scan(&deviceID, &networkID)
	if err != nil {
		r.logger.Debug("record neighbors by mac: device not found", "mac", mac)
		return nil
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	now := scannerv2.DBTime(time.Now())
	for _, n := range neighbors {
		if n.NeighborMAC == "" || n.Protocol == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_neighbors (device_id, neighbor_mac, protocol, local_port, remote_port, network_id, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, neighbor_mac, protocol) DO UPDATE SET
				local_port = CASE WHEN excluded.local_port != '' THEN excluded.local_port ELSE device_neighbors.local_port END,
				remote_port = CASE WHEN excluded.remote_port != '' THEN excluded.remote_port ELSE device_neighbors.remote_port END,
				last_seen = excluded.last_seen`,
			deviceID, NormalizeMAC(n.NeighborMAC), n.Protocol, n.LocalPort, n.RemotePort, networkID, now, now); err != nil {
			r.logger.Debug("upsert neighbor failed", "mac", mac, "neighbor_mac", n.NeighborMAC, "error", err)
		}
	}
	return tx.Commit()
}

// AnchorLocalInterfaces fills the MAC into device rows sitting on the scan
// center's own interface IPs (#522). The center's self-scan can never learn
// its own MACs: ARP to a local address takes the kernel's loopback shortcut,
// no wire frame is ever seen — so the center's device row stayed MAC-less and
// every MAC-keyed neighbor source (LLDP/CDP frame listeners, hostapd edges)
// silently dropped its rows for lack of a local anchor.
//
// Fill-empty-only (a learned MAC on the row is trusted as-is), scoped by the
// per-call network (same clause as the identity methods — a same-string IP in
// a foreign network is not ours to touch). Returns the number of rows
// anchored; failures on one pair don't abort the rest.
func (r *SQLiteRepository) AnchorLocalInterfaces(ctx context.Context, networkID sql.NullInt64, pairs []scannerv2.IPMACPair) (int64, error) {
	if len(pairs) == 0 {
		return 0, nil
	}
	netClause, netArg := identityNetworkClause(networkID)

	var anchored int64
	for _, p := range pairs {
		mac := NormalizeMAC(p.MAC)
		if mac == "" || p.IP == "" || scannerv2.CarriesNoLocation(p.IP) {
			continue
		}
		res, err := r.db.ExecContext(ctx, `
			UPDATE devices SET mac_address = ?, updated_at = ?
			WHERE ip_address = ? AND `+netClause+` AND (mac_address IS NULL OR mac_address = '') AND archived_at IS NULL`,
			append([]any{mac, scannerv2.DBTime(time.Now()), p.IP}, netArg...)...)
		if err != nil {
			r.logger.Debug("anchor local interface failed", "ip", p.IP, "error", err)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			anchored += n
		}
	}
	return anchored, nil
}

// RecordSighting upserts one address observation into device_sightings
// (#527/#529): the same (device, ip, mac, vantage, source) tuple refreshes
// last_seen and bumps see_count; a changed tuple appends history. Failures
// return to the caller (writers log-and-continue like every persistence tail).
func (r *SQLiteRepository) RecordSighting(ctx context.Context, deviceID int64, ip, mac string, networkID sql.NullInt64, vantage, source string, at time.Time) error {
	if deviceID == 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO device_sightings (device_id, ip_address, mac_address, network_id, vantage, source, first_seen, last_seen, see_count)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(device_id, ip_address, mac_address, vantage, source) DO UPDATE SET
			last_seen = CASE WHEN excluded.last_seen > device_sightings.last_seen THEN excluded.last_seen ELSE device_sightings.last_seen END,
			see_count = device_sightings.see_count + 1`,
		deviceID, ip, NormalizeMAC(mac), networkID, vantage, source,
		scannerv2.DBTime(at), scannerv2.DBTime(at))
	return err
}

// UpsertNetworkPresence records that the device is actively present in a
// network at an address (#526): the multi-homed identity layer behind the
// single graph node. Same (device, network) refreshes ip/vantage/last_seen.
func (r *SQLiteRepository) UpsertNetworkPresence(ctx context.Context, deviceID, networkID int64, ip, vantage string, at time.Time) error {
	if deviceID == 0 || networkID <= 0 {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO device_network_presence (device_id, network_id, ip_address, vantage, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id, network_id) DO UPDATE SET
			ip_address = excluded.ip_address,
			vantage = excluded.vantage,
			last_seen = excluded.last_seen`,
		deviceID, networkID, ip, vantage, scannerv2.DBTime(at), scannerv2.DBTime(at))
	return err
}

// HasFreshPresenceOutside answers the multi-homed decision input (#526): does
// the device hold a presence row in ANY network other than the reporting one,
// refreshed within maxAge? True while a foreign network still sees the asset
// (dual-homed router: don't roam the row); false once every other presence
// went stale (the asset moved: relocate).
func (r *SQLiteRepository) HasFreshPresenceOutside(ctx context.Context, deviceID, reportingNetworkID int64, maxAge time.Duration) bool {
	if deviceID == 0 {
		return false
	}
	var n int
	err := r.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM device_network_presence
		 WHERE device_id = ? AND network_id != ? AND last_seen >= ?`,
		deviceID, reportingNetworkID, scannerv2.DBTime(time.Now().UTC().Add(-maxAge))).Scan(&n)
	return err == nil && n > 0
}

// ListNetworkPresences returns the device's per-network presence rows for the
// topology node (which segments the asset bridges, and at which addresses).
func (r *SQLiteRepository) ListNetworkPresences(ctx context.Context, deviceID int64) ([]scannerv2.NetworkPresence, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT network_id, ip_address, vantage, first_seen, last_seen
		 FROM device_network_presence WHERE device_id = ? ORDER BY network_id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []scannerv2.NetworkPresence
	for rows.Next() {
		var p scannerv2.NetworkPresence
		var first, last string
		if err := rows.Scan(&p.NetworkID, &p.IPAddress, &p.Vantage, &first, &last); err != nil {
			continue
		}
		p.FirstSeen, _ = time.Parse(time.RFC3339, first)
		p.LastSeen, _ = time.Parse(time.RFC3339, last)
		out = append(out, p)
	}
	return out, rows.Err()
}

// RecordInterfaces upserts the device's interface census (#529). One row per
// (device, ifIndex); a re-walk refreshes the mutable fields (names change,
// IPs move with DHCP) while first_seen survives. Ports that vanished from a
// later walk keep their last row (frozen last_seen) - the census is history,
// not deletion.
func (r *SQLiteRepository) recordInterfaces(ctx context.Context, deviceID int64, specs []scannerv2.InterfaceSpec) error {
	if deviceID == 0 || len(specs) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	now := scannerv2.DBTime(time.Now())
	for _, sp := range specs {
		if sp.IfIndex <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO device_interfaces (device_id, if_index, if_name, if_descr, mac_address, ip_address, speed, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, if_index) DO UPDATE SET
				if_name = CASE WHEN excluded.if_name != '' THEN excluded.if_name ELSE device_interfaces.if_name END,
				if_descr = CASE WHEN excluded.if_descr != '' THEN excluded.if_descr ELSE device_interfaces.if_descr END,
				mac_address = CASE WHEN excluded.mac_address != '' THEN excluded.mac_address ELSE device_interfaces.mac_address END,
				ip_address = CASE WHEN excluded.ip_address != '' THEN excluded.ip_address ELSE device_interfaces.ip_address END,
				speed = CASE WHEN excluded.speed > 0 THEN excluded.speed ELSE device_interfaces.speed END,
				last_seen = excluded.last_seen`,
			deviceID, sp.IfIndex, sp.IfName, sp.IfDescr, NormalizeMAC(sp.MAC), sp.IP, sp.Speed, now, now); err != nil {
			r.logger.Debug("record interface failed", "device_id", deviceID, "if_index", sp.IfIndex, "error", err)
		}
	}
	return tx.Commit()
}

// RecordRoutes materializes route-table edges (#528). Each route whose next
// hop resolves to a KNOWN device (by ip, any network - preferring the freshest
// row like the identity resolvers) becomes one topology edge
// (router -> next hop, edge_type l3, via route-table). Routes sharing the same
// hop device collapse onto the UNIQUE(from,to,edge_type) edge; the more
// specific destination subnet (shorter CIDR prefix length) wins the metadata.
// Self/zero next hops and unresolvable hops are skipped - the raw rows stay
// in service_evidence for audit.
func (r *SQLiteRepository) recordRoutes(ctx context.Context, deviceID int64, routes []scannerv2.RouteSpec) error {
	if deviceID == 0 || len(routes) == 0 {
		return nil
	}
	now := scannerv2.DBTime(time.Now())
	for _, rt := range routes {
		if rt.NextHop == "" || rt.NextHop == "0.0.0.0" {
			continue
		}
		var toID int64
		err := r.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE ip_address = ? AND id != ?
			 ORDER BY (archived_at IS NULL) DESC, (status='online') DESC, last_seen DESC LIMIT 1`,
			rt.NextHop, deviceID).Scan(&toID)
		if err != nil {
			continue // next hop not in the inventory (yet)
		}
		meta := map[string]string{
			"dest_subnet": rt.DestCIDR,
			"next_hop":    rt.NextHop,
			"route_proto": rt.Proto,
		}
		// Same-hop routes collapse onto one edge; the more specific
		// destination subnet (longer prefix) is the one worth showing.
		var existing string
		_ = r.db.QueryRowContext(ctx,
			`SELECT metadata FROM topology_edges WHERE from_device_id = ? AND to_device_id = ? AND edge_type = 'l3'`,
			deviceID, toID).Scan(&existing)
		if existing != "" {
			var prev map[string]string
			if json.Unmarshal([]byte(existing), &prev) == nil {
				if cidrPrefixBits(prev["dest_subnet"]) >= cidrPrefixBits(rt.DestCIDR) {
					meta["dest_subnet"] = prev["dest_subnet"]
					if v := prev["route_proto"]; v != "" {
						meta["route_proto"] = v
					}
				}
			}
		}
		metaJSON, _ := json.Marshal(meta)
		if _, err := r.db.ExecContext(ctx, `
			INSERT INTO topology_edges (from_device_id, to_device_id, edge_type, via_protocol, confidence, metadata, first_seen, last_seen)
			VALUES (?, ?, 'l3', 'route-table', 0.7, ?, ?, ?)
			ON CONFLICT(from_device_id, to_device_id, edge_type) DO UPDATE SET
				metadata = json_patch(metadata, excluded.metadata),
				confidence = MAX(confidence, excluded.confidence),
				last_seen = excluded.last_seen`,
			deviceID, toID, string(metaJSON), now, now); err != nil {
			r.logger.Debug("record route edge failed", "device_id", deviceID, "next_hop", rt.NextHop, "error", err)
		}
	}
	return nil
}

// RecordInterfaces is the Repository-facing, IP-keyed entry: resolve the
// device by the scan's ip (same identity rule as RecordNeighbors), then
// upsert the census. Unknown ip is a logged skip - the device row may not
// exist yet on a racing apply.
func (r *SQLiteRepository) RecordInterfaces(ctx context.Context, ip string, specs []scannerv2.InterfaceSpec) error {
	if len(specs) == 0 {
		return nil
	}
	deviceID, err := r.resolveDeviceID(ctx, ip)
	if err != nil || deviceID == 0 {
		r.logger.Debug("record interfaces: device not found", "ip", ip)
		return nil
	}
	return r.recordInterfaces(ctx, deviceID, specs)
}

// RecordRoutes is the IP-keyed route-edge materializer (#528).
func (r *SQLiteRepository) RecordRoutes(ctx context.Context, ip string, routes []scannerv2.RouteSpec) error {
	if len(routes) == 0 {
		return nil
	}
	deviceID, err := r.resolveDeviceID(ctx, ip)
	if err != nil || deviceID == 0 {
		r.logger.Debug("record routes: device not found", "ip", ip)
		return nil
	}
	return r.recordRoutes(ctx, deviceID, routes)
}

// cidrPrefixBits returns the prefix length of a CIDR string (-1 when
// unparseable). Longer = more specific.
func cidrPrefixBits(cidr string) int {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return -1
	}
	ones, _ := ipnet.Mask.Size()
	return ones
}

// EnrichDeviceByMAC updates vendor/model/type/hostname fields for a device
// identified by MAC address. Only non-empty fields are applied; existing values
// are preserved for empty-string keys. Unknown keys are merged into
// scan_attributes.extras. Returns nil when no device matches the MAC.
func (r *SQLiteRepository) EnrichDeviceByMAC(ctx context.Context, mac string, fields map[string]string) error {
	mac = NormalizeMAC(mac)
	if mac == "" || len(fields) == 0 {
		return nil
	}

	// Look up device by MAC; return nil if not found (enrich-existing-only).
	var deviceID int64
	var scanAttrsRaw string
	err := r.db.QueryRowContext(ctx,
		`SELECT id, COALESCE(scan_attributes, '{}') FROM devices WHERE mac_address = ? LIMIT 1`, mac).Scan(&deviceID, &scanAttrsRaw)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}

	// Parse known and unknown fields.
	vendor := fields["vendor"]
	model := fields["model"]
	name := fields["hostname"]
	if name == "" {
		name = fields["sys_name"]
	}

	// Remaining unknown keys go into scan_attributes.extras.
	unknown := make(map[string]string)
	// "known" lists Fields keys that map to typed scan_attributes columns (or are
	// otherwise handled) and must NOT leak into the free-form Extras panel. Keep
	// in sync with the ScanAttributes struct + the orchestrator's evidence fold.
	known := map[string]bool{
		"vendor": true, "model": true, "type": true, "hostname": true, "sys_name": true,
		"mac": true, "oui_prefix": true, "oui_vendor": true,
	}
	for k, v := range fields {
		if !known[k] && v != "" {
			unknown[k] = v
		}
	}

	// Merge unknown keys into existing scan_attributes.extras.
	var scanAttrsJSON string
	if len(unknown) > 0 {
		attrs, err := domain.UnmarshalScanAttributes(scanAttrsRaw)
		if err != nil {
			attrs = domain.ScanAttributes{}
		}
		if attrs.Extras == nil {
			attrs.Extras = make(map[string]string)
		}
		for k, v := range unknown {
			attrs.Extras[k] = v
		}
		out, err := domain.MarshalScanAttributes(attrs)
		if err != nil {
			return err
		}
		scanAttrsJSON = out
	} else {
		scanAttrsJSON = scanAttrsRaw // unchanged
	}

	now := scannerv2.DBTime(time.Now())
	_, err = r.db.ExecContext(ctx, `
		UPDATE devices SET
		    brand = CASE WHEN ? != '' THEN ? ELSE brand END,
		    model = CASE WHEN ? != '' THEN ? ELSE model END,
		    name = CASE WHEN ? != '' THEN ? ELSE name END,
		    scan_attributes = json_patch(scan_attributes, ?),
		    updated_at = ?
		WHERE id = ?`,
		vendor, vendor, model, model, name, name,
		scanAttrsJSON, now, deviceID)
	return err
}

// resolveDeviceID finds the devices.id for an IP using the MAC-primary →
// (ip, network_id) identity rule. Returns 0 if the device doesn't exist yet.
func (r *SQLiteRepository) resolveDeviceID(ctx context.Context, ip string) (int64, error) {
	// Try by IP + this repo's network first (the common case, the device was
	// upserted by RecordDevice on this scan or a prior one). Live rows win
	// over archived ones at the same address (#737: with the partial slot
	// index an archived record and a live row can share an IP — attribution
	// goes to the live occupant, the archive entry is history).
	if r.networkID.Valid {
		var id int64
		err := r.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE ip_address = ? AND network_id = ?
			 ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`, ip, r.networkID.Int64).Scan(&id)
		if err == nil {
			return id, nil
		}
	}
	// Fall back to IP alone (legacy NULL-network or cross-network match).
	var id int64
	err := r.db.QueryRowContext(ctx,
		`SELECT id FROM devices WHERE ip_address = ?
		 ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`, ip).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// resolveDeviceUUID returns the stable device_uuid for an IP using the same
// identity rule as resolveDeviceID (network-scoped IP match, then global IP).
// Returns "" when no device matches, the caller writes "" into the satellite
// row and it is healed on the next scan. The empty-string sentinel is safe
// because devices.device_uuid is always populated (non-empty) once a row
// exists (device creation generates one; the schema default is only a
// pre-population placeholder).
//
// Results are memoized in r.uuidCache (IP → UUID). UUIDs are stable device
// identity, so the cache is correct across calls; a /24 scan with 50 alive
// hosts previously triggered ~200 DB round-trips here (one per Record* call per
// host). The cache collapses that to ~50 (one per unique IP). (#162)
func (r *SQLiteRepository) resolveDeviceUUID(ctx context.Context, ip string) (string, error) {
	// Fast path: cache hit (includes cached "" for known-absent IPs).
	r.uuidMu.Lock()
	if u, ok := r.uuidCache[ip]; ok {
		r.uuidMu.Unlock()
		return u, nil
	}
	r.uuidMu.Unlock()

	var q string
	var args []any
	if r.networkID.Valid {
		q = `SELECT device_uuid FROM devices WHERE ip_address = ? AND network_id = ? AND identity_merged_into IS NULL ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`
		args = []any{ip, r.networkID.Int64}
	} else {
		q = `SELECT device_uuid FROM devices WHERE ip_address = ? AND identity_merged_into IS NULL AND (network_id IS NULL OR network_id = (SELECT MIN(network_id) FROM devices WHERE ip_address = ? AND identity_merged_into IS NULL)) ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`
		args = []any{ip, ip}
	}
	var u string
	err := r.db.QueryRowContext(ctx, q, args...).Scan(&u)
	if err == sql.ErrNoRows || err != nil {
		// Fall back to any device with this IP (cross-network / NULL-network).
		if r.networkID.Valid {
			err = r.db.QueryRowContext(ctx,
				`SELECT device_uuid FROM devices WHERE ip_address = ? AND identity_merged_into IS NULL ORDER BY (archived_at IS NULL) DESC, last_seen DESC LIMIT 1`, ip).Scan(&u)
		}
		if err != nil {
			// Do NOT cache the negative result (""), a device may be created
			// between scan passes (the heal scenario the tests verify), so a
			// stale "" would block the UUID from ever resolving. Only non-empty
			// results are cached (UUIDs are stable once assigned). (#162)
			return "", err
		}
	}
	r.uuidMu.Lock()
	r.uuidCache[ip] = u
	r.uuidMu.Unlock()
	return u, nil
}

// macIsHolderAlias reports whether mac is listed in the device's
// scan_attributes.mac_aliases — the recorded other NICs of a multi-homed
// host (written when a take-over/replacement force-changed the slot's MAC).
func (r *SQLiteRepository) macIsHolderAlias(ctx context.Context, deviceID int64, mac string) bool {
	var approved bool
	if err := r.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM identity_mac_aliases WHERE mac_address=? AND device_id=? AND status='approved')`,
		normalizeScannerMAC(mac), deviceID).Scan(&approved); err == nil && approved {
		return true
	}
	var aliases string
	if err := r.db.QueryRowContext(ctx,
		`SELECT COALESCE(json_extract(scan_attributes, '$.mac_aliases'), '[]') FROM devices WHERE id = ?`,
		deviceID).Scan(&aliases); err != nil {
		return false
	}
	var list []string
	if err := json.Unmarshal([]byte(aliases), &list); err != nil {
		return false
	}
	for _, a := range list {
		if strings.EqualFold(a, mac) {
			return true
		}
	}
	return false
}

// recordHolderAlias appends mac to the device's scan_attributes.mac_aliases
// (dedup, case-insensitive) — called BEFORE a force MAC overwrite so the
// multi-homed host's other NIC stays resolvable to this row.
func (r *SQLiteRepository) recordHolderAlias(ctx context.Context, deviceID int64, mac string) {
	if mac == "" {
		return
	}
	var attrs string
	if err := r.db.QueryRowContext(ctx,
		`SELECT scan_attributes FROM devices WHERE id = ?`, deviceID).Scan(&attrs); err != nil || attrs == "" {
		attrs = "{}"
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(attrs), &m); err != nil {
		m = map[string]any{}
	}
	var list []string
	if raw, ok := m["mac_aliases"].([]any); ok {
		for _, v := range raw {
			if sv, ok := v.(string); ok {
				list = append(list, sv)
			}
		}
	}
	for _, existing := range list {
		if strings.EqualFold(existing, mac) {
			return // already recorded
		}
	}
	list = append(list, mac)
	m["mac_aliases"] = list
	blob, err := json.Marshal(m)
	if err != nil {
		return
	}
	_, _ = r.db.ExecContext(ctx,
		`UPDATE devices SET scan_attributes = ? WHERE id = ?`, string(blob), deviceID)
}

// placeholders builds a "?,?,…" list of n bind markers for IN clauses.
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	out := make([]byte, 0, 2*n)
	for i := 0; i < n; i++ {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, '?')
	}
	return string(out)
}
