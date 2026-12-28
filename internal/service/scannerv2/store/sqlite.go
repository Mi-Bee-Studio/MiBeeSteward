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
	"strings"
	"sync"
	"time"

	"mibee-steward/internal/domain"

	"mibee-steward/internal/db"
	"mibee-steward/internal/service/scannerv2"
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
