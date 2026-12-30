-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
--
-- This file is part of MiBee Steward, distributed under the GNU Affero General
-- Public License v3.0 or later. You may use, modify, and redistribute it under
-- those terms; see LICENSE for the full text. A commercial license is available
-- for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

-- Consolidated schema - final state of all migrations
-- Generated from 000001_init_schema, 000002_audit_logs, 000005_device_systems
-- with ALTER TABLE columns from 000003_account_lockout and 000004_force_password merged in.

-- === Topology container tables (must precede devices: devices.network_id and
-- === vlans/subnets reference networks, and SQLite validates FK target tables
-- === exist at CREATE TABLE time.) Empty in the single-instance phase; exist so
-- === topology data can be added later without a migration on a populated DB.
CREATE TABLE IF NOT EXISTS networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,    -- natural key; one row per named network (resolveNetworkID upserts on it)
    cidr TEXT,                    -- "192.168.1.0/24" (advisory; not enforced)
    site TEXT,                    -- site label (branch / datacenter / cloud)
    agent_id TEXT,                -- discovering agent id (distributed phase)
    metadata TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(metadata)),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS vlans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vlan_tag INTEGER NOT NULL,    -- 802.1Q tag (1-4094)
    name TEXT,
    description TEXT,
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    first_seen DATETIME,
    last_seen DATETIME,
    UNIQUE(vlan_tag, network_id)
);

-- Users table (includes columns added by 000003 and 000004)
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin', 'operator', 'viewer', 'user')),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMP,
    password_changed_at DATETIME,
    must_change_password BOOLEAN NOT NULL DEFAULT 0,
    token_version INTEGER NOT NULL DEFAULT 0
);

-- Devices table
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_uuid TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'other' CHECK(type IN ('pc', 'embedded', 'iot', 'other', 'server', 'switch', 'router', 'firewall', 'nas', 'camera', 'phone', 'printer')),
    brand TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unknown' CHECK(status IN ('online', 'offline', 'unknown')),
    ip_address TEXT NOT NULL DEFAULT '',
    mac_address TEXT NOT NULL DEFAULT '',
    serial_number TEXT NOT NULL DEFAULT '',
    purchase_date TEXT NOT NULL DEFAULT '',
    warranty_expiry TEXT NOT NULL DEFAULT '',
    -- DEPRECATED (#665): free-form tags string, superseded by the tags
    -- dictionary + device_tags association. Kept physically until the next
    -- schema crossing removes it; new code must not read or write it.
    tags TEXT NOT NULL DEFAULT '{}',
    scan_source TEXT NOT NULL DEFAULT 'manual',
    prometheus_labels TEXT NOT NULL DEFAULT '{}',
    last_scanned_at TIMESTAMP,
    last_scan_task_id INTEGER,
    open_ports TEXT NOT NULL DEFAULT '[]',
    detected_services TEXT NOT NULL DEFAULT '[]',
    prometheus_url TEXT NOT NULL DEFAULT '',
    node_exporter_url TEXT NOT NULL DEFAULT '',
    last_scan_rtt_ms INTEGER NOT NULL DEFAULT 0,
    -- Dual JSON layer: scan_attributes (engine-written discovery aggregation)
    -- and user_attributes (free-form user-edited key/value map). See
    -- internal/domain/device_attributes.go for the typed structs.
    scan_attributes TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(scan_attributes)),
    user_attributes TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(user_attributes)),
    -- Hot-path generated columns extracted from scan_attributes for filtering/
    -- indexing. STORED so they can be indexed directly. Added via ALTER on
    -- existing DBs (see cmd/server/main.go rebuild migration); defined inline
    -- here so fresh installs get them automatically.
    scan_vendor   TEXT GENERATED ALWAYS AS (json_extract(scan_attributes, '$.vendor')) STORED,
    scan_mac      TEXT GENERATED ALWAYS AS (json_extract(scan_attributes, '$.mac')) STORED,
    scan_os       TEXT GENERATED ALWAYS AS (json_extract(scan_attributes, '$.os')) STORED,
    scan_hostname TEXT GENERATED ALWAYS AS (json_extract(scan_attributes, '$.hostname')) STORED,
    -- network_id ties a device to the logical network that discovered it
    -- (distributed/multi-LAN support). NULL = single-instance / unknown origin;
    -- the (ip_address, network_id) composite unique index is created in
    -- cmd/server/main.go (applyIdentityIndexMigrations) so existing rows can be
    -- de-duplicated first.
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    -- ssh_credential_id binds this device to an SSH credential for the config-
    -- backup probe (#137). NULL = this device is not config-backed-up.
    -- ON DELETE SET NULL so deleting the credential pauses backup for the device
    -- (rather than dropping the device row).
    ssh_credential_id INTEGER REFERENCES ssh_credentials(id) ON DELETE SET NULL,
    -- first_seen / last_seen record when the device was first/last observed
    -- ONLINE by a scan (distinct from created_at/updated_at which track the
    -- row's own lifetime and bump on any write). Needed for asset-freshness
    -- across distributed instances.
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    -- offline_since is stamped when the device FLIPS to 'offline' (all heartbeat
    -- configs failed past the offline_threshold, or scan lost-detection / lease
    -- sweeper marked it gone) and cleared to NULL when it comes back online. It
    -- is the signal for the silent-device retention sweep: a device whose
    -- offline_since is older than the configured window (7d with a MAC, 24h
    -- without) is auto-pruned. Distinct from last_seen (which is scan-derived
    -- and not refreshed on heartbeat-online) - offline_since is the authoritative
    -- "how long has this device had no heartbeat" timestamp.
    offline_since TIMESTAMP,
    -- === Asset archive layer (#662) ===
    -- archived_at: NULL = active in the asset library; non-NULL = archived
    -- to the asset archive. Archiving REPLACES the old silent-device
    -- physical prune: the row plus every FK-attached history (configs, certs,
    -- documents, sightings, events) stays. Auto-archive fires when
    -- offline_since outlives the effective threshold (per-device override >
    -- global archive.offline_days; default 7d).
    archived_at TIMESTAMP,
    -- archive_pin: manual override with the HIGHEST priority in the
    -- lifecycle state machine. 'force_archive' = never auto-restored
    -- (stays archived even while online); 'force_active' = never
    -- auto-archived. '' = fully automatic lifecycle.
    archive_pin TEXT NOT NULL DEFAULT '' CHECK(archive_pin IN ('', 'force_archive', 'force_active')),
    -- archive_offline_days_override: per-device auto-archive threshold in
    -- days. NULL = follow the global archive.offline_days.
    archive_offline_days_override INTEGER,
    -- Identity v1 soft-merge tombstone. NULL = independent active identity;
    -- non-NULL = this row is retained as history but resolves to the canonical
    -- target device. archived_at is also set by a merge so the source cannot
    -- hold a live IP slot, but this column is the authoritative identity state.
    identity_merged_into INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    -- online_since: stamped when status flips offline->online and cleared
    -- on the reverse flip. Shared by the auto-restore timer (an archived
    -- device must stay CONTINUOUSLY online >= archive.restore_online_minutes
    -- before re-entering the library; brief 1-2 blips never accumulate) and
    -- the continuous-online display for active devices.
    online_since TIMESTAMP,
    -- periodic / periodic_cycle_days: smart pattern recognition (#664). A
    -- device that keeps returning on a stable cycle (e.g. appears once a
    -- month), learned from archive<->online transitions over >= 60 days of
    -- history, is exempt from auto-archive. cycle_days = 0 = not learned.
    periodic INTEGER NOT NULL DEFAULT 0 CHECK(periodic IN (0, 1)),
    periodic_cycle_days REAL NOT NULL DEFAULT 0,
    -- === Asset register columns (#669; schema lands here, UI later) ===
    lifecycle_state TEXT NOT NULL DEFAULT 'in_use' CHECK(lifecycle_state IN ('in_use', 'spare', 'repair', 'lent', 'retired')),
    owner TEXT NOT NULL DEFAULT '',
    asset_no TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- Documents table
-- deleted_at: soft-delete tombstone. DELETE /documents/{id} only stamps it
-- (so the UI's undo/restore can bring the row + its file back); all read
-- queries filter on it. Physical purge is a later retention concern.
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'url' CHECK(type IN ('url', 'file')),
    url TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL DEFAULT '',
    file_size INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    deleted_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Device-Documents association (many-to-many)
CREATE TABLE IF NOT EXISTS device_documents (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    document_id INTEGER NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (device_id, document_id)
);

-- Heartbeat configurations
CREATE TABLE IF NOT EXISTS heartbeat_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    method TEXT NOT NULL CHECK(method IN ('icmp', 'http', 'tcp', 'snmp')),
    target TEXT NOT NULL,
    interval_seconds INTEGER NOT NULL DEFAULT 30,
    timeout_seconds INTEGER NOT NULL DEFAULT 5,
    snmp_community TEXT NOT NULL DEFAULT 'public',
    snmp_oid TEXT NOT NULL DEFAULT '1.3.6.1.2.1.1.3.0', -- sysUpTimeInstance; keep in sync with config.SysUpTimeOID (DDL can't reference the Go const)
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Heartbeat results
CREATE TABLE IF NOT EXISTS heartbeat_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    config_id INTEGER NOT NULL REFERENCES heartbeat_configs(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('success', 'fail', 'timeout')),
    latency_ms REAL NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    checked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Device liveness verdict series. NOTE: this table is DECLARED here so sqlc can
-- generate query code against it, but it LIVES in the dedicated heartbeat.db
-- (alongside heartbeat_results) - see internal/service/heartbeat_store.go for
-- the authoritative DDL (no FKs, since cross-DB FKs are impossible in SQLite).
-- It stores the per-device online/offline VERDICT (one row per tick), not the
-- per-config probe results. It is a DISPOSABLE derived cache: devices.status is
-- the source of truth; this series can be dropped and rebuilt. Consumed by the
-- change-detection engine's multi-period jitter-vs-transition judgment.
CREATE TABLE IF NOT EXISTS device_liveness (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('online', 'offline', 'unknown')),
    source TEXT NOT NULL,
    checked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_device_liveness_device ON device_liveness(device_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_device_liveness_checked_at ON device_liveness(checked_at);

-- Dashboard configurations
CREATE TABLE IF NOT EXISTS dashboard_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK(type IN ('gauge', 'line', 'bar', 'pie', 'list')),
    data_source TEXT NOT NULL DEFAULT 'prometheus' CHECK(data_source IN ('prometheus', 'victoriametrics', 'builtin')),
    query TEXT NOT NULL DEFAULT '',
    refresh_interval INTEGER NOT NULL DEFAULT 30,
    -- 1-based display order (lowest = first). 0 is never stored: the service
    -- layer auto-assigns max(position)+1 on create. Was TEXT '{}' in the first
    -- release, which no side of the contract (API JSON number, frontend numeric
    -- sort, drag-persist) ever actually wanted; migrated in runMigrations (#247).
    position INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Audit logs (from 000002)
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    ip_address TEXT,
    user_agent TEXT,
    details TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Device systems table (from 000005)
CREATE TABLE IF NOT EXISTS device_systems (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    entry_url TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'custom' CHECK(category IN ('web_app', 'database', 'middleware', 'custom')),
    metrics_url TEXT NOT NULL DEFAULT '',
    metrics_enabled INTEGER NOT NULL DEFAULT 0,
    tags TEXT NOT NULL DEFAULT '{}',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
CREATE INDEX IF NOT EXISTS idx_devices_type ON devices(type);
-- NOTE: scan_attributes expression indexes are created in
-- cmd/server/main.go (runMigrations) AFTER the ALTER TABLE that adds the
-- scan_attributes column. They cannot live here because schema replay runs
-- before the ALTER on existing DBs and would fail with "no such column".
-- (Fresh installs get them via the same migration step, which is idempotent.)
-- One heartbeat config per (device, method). Scan-time seeding must be
-- idempotent: repeated scans / dual seeding paths re-assert the same spec
-- instead of failing the UNIQUE index (#291). Declared here for fresh
-- installs; runMigrations creates it for existing DBs.
CREATE UNIQUE INDEX IF NOT EXISTS idx_heartbeat_configs_device_method ON heartbeat_configs(device_id, method);
CREATE INDEX IF NOT EXISTS idx_heartbeat_results_device ON heartbeat_results(device_id, checked_at);
CREATE INDEX IF NOT EXISTS idx_heartbeat_results_checked_at ON heartbeat_results(checked_at);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_device_systems_device ON device_systems(device_id);
CREATE INDEX IF NOT EXISTS idx_device_systems_category ON device_systems(category);
CREATE INDEX IF NOT EXISTS idx_device_systems_metrics_enabled ON device_systems(metrics_enabled);

-- Notification channels
CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type TEXT NOT NULL CHECK(type IN ('webhook', 'email', 'feishu', 'wecom', 'telegram', 'discord')), -- widened #284
    config TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Notification log
-- rule_id is kept as a plain nullable integer (no FK) for historical rows
-- produced before the alert_rules table was removed. New rows insert NULL.
CREATE TABLE IF NOT EXISTS notification_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id INTEGER,
    channel_id INTEGER REFERENCES notification_channels(id) ON DELETE SET NULL,
    status TEXT NOT NULL CHECK(status IN ('sent', 'failed')),
    payload TEXT NOT NULL DEFAULT '{}',
    error_message TEXT NOT NULL DEFAULT '',
    sent_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Notification rules (#139): bind a change-detection event type to a delivery
-- channel with an optional scope filter and per-rule cooldown. The RuleEngine
-- subscribes to changedetect.Watcher, matches incoming db.ChangeLog rows
-- against these rules, and dispatches via the existing notification.Dispatcher.
-- rule_id on notification_log (above) is populated by rule-triggered dispatches.
CREATE TABLE IF NOT EXISTS notification_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    event_type TEXT NOT NULL,                  -- device_lost|device_recovered|device_added|device_changed|speaks_with_new|listen_port_added|probe_failed|probe_recovered|agent_offline|agent_recovered
    scope_type TEXT NOT NULL DEFAULT 'all',    -- all|network|device
    scope_network_id INTEGER REFERENCES networks(id) ON DELETE CASCADE,
    scope_device_uuid TEXT NOT NULL DEFAULT '',-- device scope: device_uuid (stable across IP changes)
    channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    cooldown_minutes INTEGER NOT NULL DEFAULT 30, -- per-(rule,device) anti-flap window
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at TIMESTAMP,               -- last dispatch by this rule (display + diagnostics)
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Per-user notification read state. notification_log is system-wide (no
-- recipient concept - it's a delivery log), so a separate join table tracks
-- which (user_id, notification_log_id) pairs each user has read. This lets
-- the header bell show a per-user unread count and clear on dropdown open.
CREATE TABLE IF NOT EXISTS notification_read_states (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    notification_log_id INTEGER NOT NULL REFERENCES notification_log(id) ON DELETE CASCADE,
    read_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, notification_log_id)
);

-- User TOTP (2FA)
CREATE TABLE IF NOT EXISTS user_totp (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    secret TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    backup_codes TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for new tables
CREATE INDEX IF NOT EXISTS idx_notification_log_sent_at ON notification_log(sent_at);
CREATE INDEX IF NOT EXISTS idx_notification_rules_event ON notification_rules(event_type, enabled);


-- === SNMP credentials (issue #135 - SNMPv3 support) ===
-- snmp_credentials stores per-credential SNMP authentication material.
CREATE TABLE IF NOT EXISTS snmp_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    security_level TEXT NOT NULL,
    community TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    auth_protocol TEXT NOT NULL DEFAULT '',
    auth_passphrase_enc TEXT NOT NULL DEFAULT '',
    priv_protocol TEXT NOT NULL DEFAULT '',
    priv_passphrase_enc TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_snmp_credentials_name ON snmp_credentials(name);

-- Scan task schedules
CREATE TABLE IF NOT EXISTS scan_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    targets TEXT NOT NULL,
    cron_expr TEXT NOT NULL DEFAULT '0 */6 * * *',
    pipeline_config TEXT NOT NULL DEFAULT '{}',
    global_labels TEXT NOT NULL DEFAULT '{}',
    timeout INTEGER NOT NULL DEFAULT 300,
    concurrent_hosts INTEGER NOT NULL DEFAULT 50,
    -- credential_id optionally binds this task to an SNMPv3 (or v1/v2c)
    -- credential row. NULL/0 = use the engine's global default (v1/v2c via
    -- scanner.snmp_community). Set when the task should run with a specific
    -- v3 credential. Added by issue #135 (SNMPv3); backfilled onto existing
    -- DBs by the runMigrations ALTER TABLE below.
    credential_id INTEGER REFERENCES snmp_credentials(id) ON DELETE SET NULL,
    -- network_id: the object-level network this task's targets resolve to
    -- (#138 Phase 2c). Stamped at task create/update when the targets are a
    -- single CIDR exactly matching a networks.cidr row; NULL = cross-network
    -- or unresolved (visible to admins, hidden from restricted scopes).
    -- Runs (scan_task_runs) and results (scan_results) scope through their
    -- task via this column - they have no network_id of their own. Backfilled
    -- onto existing DBs by runMigrations.
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TIMESTAMP,
    next_run_at TIMESTAMP,
    last_run_status TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- idx_scan_tasks_network is created by runMigrations (after the ALTER that adds
-- network_id to pre-existing tables) - creating it here would fail on old DBs
-- where CREATE TABLE IF NOT EXISTS leaves scan_tasks without the column.

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    run_id INTEGER,
    ip TEXT NOT NULL,
    alive INTEGER NOT NULL DEFAULT 0,
    rtt_ms INTEGER NOT NULL DEFAULT 0,
    ports TEXT NOT NULL DEFAULT '[]',
    services TEXT NOT NULL DEFAULT '{}',
    snmp_data TEXT NOT NULL DEFAULT '{}',
    prometheus_detected INTEGER NOT NULL DEFAULT 0,
    prometheus_url TEXT NOT NULL DEFAULT '',
    node_exporter_detected INTEGER NOT NULL DEFAULT 0,
    node_exporter_url TEXT NOT NULL DEFAULT '',
    node_exporter_data TEXT NOT NULL DEFAULT '{}',
    scanned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scan_task_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES scan_tasks(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'running', 'completed', 'failed', 'cancelled')),
    total_hosts INTEGER NOT NULL DEFAULT 0,
    alive_hosts INTEGER NOT NULL DEFAULT 0,
    new_hosts INTEGER NOT NULL DEFAULT 0,
    updated_hosts INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    error_message TEXT NOT NULL DEFAULT '',
    started_at TIMESTAMP,
    finished_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Indexes for scan tables
CREATE INDEX IF NOT EXISTS idx_scan_results_task ON scan_results(task_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_ip ON scan_results(ip);
CREATE INDEX IF NOT EXISTS idx_scan_results_scanned_at ON scan_results(scanned_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_results_task_ip ON scan_results(task_id, ip);
CREATE INDEX IF NOT EXISTS idx_scan_task_runs_task ON scan_task_runs(task_id);
CREATE INDEX IF NOT EXISTS idx_scan_task_runs_status ON scan_task_runs(status);
-- created_at index backs the retention-sweeper DELETE (WHERE created_at < cutoff);
-- without it the prune scans the whole table.
CREATE INDEX IF NOT EXISTS idx_scan_task_runs_created_at ON scan_task_runs(created_at);

-- NOTE: the UNIQUE indexes on devices(ip_address) and
-- heartbeat_configs(device_id, method) are NOT created here. They're created
-- by applyUniqueIndexMigrations() in cmd/server/main.go, which de-duplicates
-- existing rows first - necessary because long-running DBs may have accumulated
-- dupes via the original (un-guarded) insert path, and CREATE UNIQUE INDEX
-- would fail on those. On a fresh install the migration's de-dup is a no-op.

-- === scannerv2 (v2 engine) tables ===
-- These are written by the v2 pipeline's persistence layer and coexist with
-- the v1 scan_* tables above during the transition. They are independent of
-- scan_tasks/runs: a v2 scan records evidence + identities against the device
-- directly, decoupled from the run-oriented v1 schema.

-- service_evidence stores raw probe evidence for a host (sampling-controlled
-- by config scanner.persist_raw_evidence; when disabled, this table stays
-- empty). Useful for forensic re-classification and debugging.
CREATE TABLE IF NOT EXISTS service_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    device_uuid TEXT NOT NULL DEFAULT '',  -- stable device identity (backfilled); empty = unresolved at write time
    source TEXT NOT NULL,         -- e.g. "active:tcp", "passive:ebpf:tc"
    kind TEXT NOT NULL,           -- e.g. "banner", "port_open", "snmp"
    port INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT '',
    raw_data TEXT NOT NULL DEFAULT '{}',  -- JSON object
    confidence REAL NOT NULL DEFAULT 0,
    observed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_service_evidence_ip ON service_evidence(ip);
CREATE INDEX IF NOT EXISTS idx_service_evidence_observed ON service_evidence(observed_at);

-- host_services stores the classified service identities for a host. Each
-- scan replaces the host's row set (delete + insert within a tx). One row per
-- (ip, service, port) so multiple services coexist.
CREATE TABLE IF NOT EXISTS host_services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    device_uuid TEXT NOT NULL DEFAULT '',  -- stable device identity (replaces ip as the key once backfilled)
    service TEXT NOT NULL,        -- "ssh", "http", "rtsp", "onvif", ...
    port INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0,
    metadata TEXT NOT NULL DEFAULT '{}',  -- JSON object (brand, version, ...)
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_host_services_ip_svc_port ON host_services(ip, service, port);
CREATE INDEX IF NOT EXISTS idx_host_services_service ON host_services(service);

-- host_tls_certs stores TLS/SSL certificates collected from TLS-speaking
-- services. The scanner probes the default TLS ports (443/8443/9443/4443 and
-- the well-known TLS-wrapped service ports 465/636/989/990/992/993/994/995)
-- and any port a classifier identifies as a TLS service. Each successful
-- handshake yields one or more rows here: one row per certificate in the
-- server's chain (cert_index 0 is the leaf/server cert, 1..N are issuers up
-- the chain). The full PEM is stored for the "view/export certificate" use
-- case; the typed columns support queryability (expiry sweeps, self-signed
-- inventory, etc.).
CREATE TABLE IF NOT EXISTS host_tls_certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    device_uuid TEXT NOT NULL DEFAULT '',  -- stable device identity (replaces ip in the device join once backfilled)
    port INTEGER NOT NULL DEFAULT 0,
    cert_index INTEGER NOT NULL DEFAULT 0,        -- 0 = leaf/server cert, 1..N = chain issuers
    -- Identity
    subject_cn TEXT NOT NULL DEFAULT '',
    subject_org TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',             -- full RFC 4514 distinguished name
    issuer_cn TEXT NOT NULL DEFAULT '',
    issuer_org TEXT NOT NULL DEFAULT '',
    issuer TEXT NOT NULL DEFAULT '',
    san_dns TEXT NOT NULL DEFAULT '',             -- comma-separated DNS names
    san_ip TEXT NOT NULL DEFAULT '',              -- comma-separated IP addresses
    san_email TEXT NOT NULL DEFAULT '',           -- comma-separated email addresses
    serial TEXT NOT NULL DEFAULT '',              -- decimal string (x509.SerialNumber.Text)
    -- Validity, ISO 8601 UTC for queryability (parsed from cert.NotBefore/NotAfter)
    not_before TEXT NOT NULL DEFAULT '',
    not_after TEXT NOT NULL DEFAULT '',
    -- Crypto details
    sig_algorithm TEXT NOT NULL DEFAULT '',       -- e.g. SHA256-RSA, ECDSA-SHA256
    key_algorithm TEXT NOT NULL DEFAULT '',       -- RSA, ECDSA, Ed25519
    key_bits INTEGER NOT NULL DEFAULT 0,          -- RSA modulus bits / ECDSA curve order bits
    is_ca INTEGER NOT NULL DEFAULT 0,             -- 1 if BasicConstraints CA=true
    self_signed INTEGER NOT NULL DEFAULT 0,       -- 1 if Subject == Issuer (cheap heuristic)
    fingerprint_sha256 TEXT NOT NULL DEFAULT '',  -- uppercase hex of SHA-256(cert.Raw)
    pem TEXT NOT NULL DEFAULT '',                 -- full PEM ("-----BEGIN CERTIFICATE-----" ...)
    -- TLS handshake metadata (only meaningful for cert_index=0; empty for chain certs)
    tls_version TEXT NOT NULL DEFAULT '',         -- e.g. TLS 1.3
    cipher_suite TEXT NOT NULL DEFAULT '',        -- e.g. TLS_AES_128_GCM_SHA256
    trusted INTEGER NOT NULL DEFAULT 0,           -- 1 if chains to system roots (best-effort)
    error TEXT NOT NULL DEFAULT '',               -- non-empty when the handshake failed; port column still set
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_host_tls_certs_ip_port ON host_tls_certs(ip, port);
CREATE INDEX IF NOT EXISTS idx_host_tls_certs_expiring ON host_tls_certs(not_after);

-- === Topology / relationship / change layer ===
-- Schema groundwork for cross-network distributed discovery (see
-- docs/private/architecture-future.md section 6). These tables are empty in the
-- single-instance phase; they exist so that topology/change data can be added
-- later WITHOUT a schema migration on a populated DB. The networks/subnets/
-- vlans tables are the container layer (agent deployment boundaries),
-- device_neighbors/topology_edges are the edge layer (LLDP/CDP/ARP "who-connects-
-- to-whom"), and change_log is the event stream produced by the change-detection
-- engine. All are CREATE TABLE IF NOT EXISTS - safe on existing installs.
-- (networks + vlans are defined near the top of this file because devices and
-- subnets reference them and SQLite validates FK targets at CREATE TABLE time.)

-- subnets: IP subnets within a network. One network may span several
-- subnets/VLANs (router-on-a-stick, multi-VLAN topology).
CREATE TABLE IF NOT EXISTS subnets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    cidr TEXT NOT NULL,
    vlan_id INTEGER REFERENCES vlans(id) ON DELETE SET NULL,
    gateway TEXT,
    metadata TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(metadata)),
    first_seen DATETIME,
    last_seen DATETIME
);
CREATE INDEX IF NOT EXISTS idx_subnets_network ON subnets(network_id);

-- device_neighbors: L2 adjacency discovered via LLDP / CDP / Bridge-MIB / ARP.
-- The neighbor may not yet be a known device (neighbor_device_id NULL); it is
-- keyed by MAC so cross-agent topology merge can reconcile edges.
CREATE TABLE IF NOT EXISTS device_neighbors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,      -- local end
    neighbor_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,     -- remote end (NULL = unidentified)
    neighbor_mac TEXT NOT NULL,                                               -- remote MAC (merge key)
    protocol TEXT NOT NULL,                                                   -- LLDP / CDP / ARP / Bridge-MIB
    local_port TEXT,
    remote_port TEXT,
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    agent_id TEXT NOT NULL DEFAULT '',                                        -- vantage provenance (#527): '' = center-local, else the reporting agent
    first_seen DATETIME,
    last_seen DATETIME,
    UNIQUE(device_id, neighbor_mac, protocol)
);
CREATE INDEX IF NOT EXISTS idx_device_neighbors_device ON device_neighbors(device_id);
CREATE INDEX IF NOT EXISTS idx_device_neighbors_neighbor_mac ON device_neighbors(neighbor_mac);
CREATE INDEX IF NOT EXISTS idx_device_neighbors_network ON device_neighbors(network_id);
CREATE INDEX IF NOT EXISTS idx_device_neighbors_last_seen ON device_neighbors(last_seen);

-- topology_edges: higher-level device-to-device edges (physical / l2 / l3).
-- Can be derived from device_neighbors or discovered independently (e.g. route
-- tables). confidence rises when multiple protocols corroborate an edge.
CREATE TABLE IF NOT EXISTS topology_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    to_device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    edge_type TEXT NOT NULL,        -- physical / l2 / l3
    via_protocol TEXT,              -- LLDP / CDP / route-table
    confidence REAL,                -- 0.0-1.0
    metadata TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(metadata)),
    first_seen DATETIME,
    last_seen DATETIME,
    UNIQUE(from_device_id, to_device_id, edge_type)
);
CREATE INDEX IF NOT EXISTS idx_topology_edges_from ON topology_edges(from_device_id);
CREATE INDEX IF NOT EXISTS idx_topology_edges_to ON topology_edges(to_device_id);

-- device_speaks_with: device-level traffic aggregates (#500). The passive
-- observer's raw flow samples are folded in memory; ONLY these per
-- (device, peer) byte totals persist (the #500 privacy red line — raw
-- per-port flows never reach storage). peer_device_id is resolved at write
-- time (NULL = external/unmanaged peer) and refreshed on later upserts.
CREATE TABLE IF NOT EXISTS device_speaks_with (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    peer_ip TEXT NOT NULL,
    peer_device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    UNIQUE(device_id, peer_ip)
);
CREATE INDEX IF NOT EXISTS idx_device_speaks_device ON device_speaks_with(device_id);
CREATE INDEX IF NOT EXISTS idx_device_speaks_peer ON device_speaks_with(peer_device_id);

-- device_sightings (#527/#529): append-style history of address observations.
-- Every writer that resolves a host to a device row (scan bridge, agent
-- reports, passive ARP/ND sightings) upserts here: the same
-- (device, ip, mac, vantage, source) tuple refreshes last_seen + bumps
-- see_count; a changed tuple adds a row. Answers "which vantage saw this MAC
-- where, and when" - roaming archaeology and address-drift audits. Bounded by
-- the tuple space (devices x addresses x sources), no retention sweep needed.
CREATE TABLE IF NOT EXISTS device_sightings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL DEFAULT '',
    mac_address TEXT NOT NULL DEFAULT '',
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    vantage TEXT NOT NULL DEFAULT '',     -- '' = center-local, else the agent id
    source TEXT NOT NULL DEFAULT '',      -- scan | agent-report | passive:ebpf:arp | discovery:...
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    see_count INTEGER NOT NULL DEFAULT 1,
    UNIQUE(device_id, ip_address, mac_address, vantage, source)
);
CREATE INDEX IF NOT EXISTS idx_device_sightings_device ON device_sightings(device_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_device_sightings_vantage ON device_sightings(vantage);

-- device_network_presence (#526): the multi-homed identity layer. The devices
-- row stays the single graph node (MAC-primary, one "home" network); this
-- table records every network the asset is ACTIVELY seen in, with that
-- network's current ip. A dual-homed router bridging two LANs gets one node
-- plus two presence rows - the graph answers "which device interconnects
-- these segments" from collected fact instead of splitting the router into
-- per-network ghosts. Presence freshness is what tells a multi-homed asset
-- (foreign-network reports arrive, home presence keeps refreshing) from a
-- genuine mover (home presence goes stale, the row relocates).
CREATE TABLE IF NOT EXISTS device_network_presence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL DEFAULT '',
    vantage TEXT NOT NULL DEFAULT '',
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    UNIQUE(device_id, network_id)
);
CREATE INDEX IF NOT EXISTS idx_device_presence_device ON device_network_presence(device_id);
CREATE INDEX IF NOT EXISTS idx_device_presence_network ON device_network_presence(network_id);

-- device_interfaces (#529): the device's own interface inventory from IF-MIB +
-- ipAddrTable walks - ifIndex/name/description/MAC/speed, plus the IPv4 the
-- interface answers at (the multi-homed gold: which address lives on which
-- port). Upserted per (device, ifIndex) on every walk; scan snapshots carry
-- only the CURRENT single ip/mac, this table holds the full port census.
CREATE TABLE IF NOT EXISTS device_interfaces (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    if_index INTEGER NOT NULL,
    if_name TEXT NOT NULL DEFAULT '',
    if_descr TEXT NOT NULL DEFAULT '',
    mac_address TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    speed INTEGER NOT NULL DEFAULT 0,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    UNIQUE(device_id, if_index)
);
CREATE INDEX IF NOT EXISTS idx_device_interfaces_device ON device_interfaces(device_id);

-- change_log: the event stream produced by the change-detection engine
-- (added / lost / changed for devices, services, neighbors, topology edges).
-- Carries agent_id + network_id provenance so a future aggregation center can
-- reconcile changes from multiple agents. Populated from Phase 3 onward.
CREATE TABLE IF NOT EXISTS change_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT,
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    change_type TEXT NOT NULL,      -- device_added / device_lost / device_changed /
                                    -- probe_failed / probe_recovered /
                                    -- agent_offline / agent_recovered
    entity_type TEXT NOT NULL,      -- device / probe_target / agent / (service, neighbor reserved)
    entity_id INTEGER,
    before_data TEXT,               -- JSON snapshot (lost/changed)
    after_data TEXT,                -- JSON snapshot (added/changed)
    detected_at DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_change_log_type_time ON change_log(change_type, detected_at);
CREATE INDEX IF NOT EXISTS idx_change_log_entity ON change_log(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_change_log_detected_at ON change_log(detected_at);

-- === Agent authentication (distributed phase) ===
-- agent_tokens holds the long-lived opaque bearer tokens discovery agents
-- present to the center's ingestion endpoints (POST /api/v1/agents/report).
-- Only the SHA-256 hash is stored; the plaintext is returned once at creation
-- time. An admin creates a token per network/agent and hands it to the agent
-- operator. Revocation = setting revoked_at. This is the machine-auth path -
-- distinct from the human user JWT flow (users.role CHECK is admin/operator/viewer/user).
CREATE TABLE IF NOT EXISTS agent_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL UNIQUE,    -- stable identifier the agent reports as
    token_hash TEXT NOT NULL UNIQUE,  -- sha256(plaintext), hex-encoded
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    name TEXT NOT NULL DEFAULT '',    -- human label for the admin UI
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at DATETIME,
    revoked_at DATETIME               -- non-NULL = revoked (auth fails)
);
CREATE INDEX IF NOT EXISTS idx_agent_tokens_network ON agent_tokens(network_id);

-- === Change detection (Phase 3) ===
-- scan_snapshots tracks, per network+IP, the last-seen state and a miss counter
-- used to detect device_lost with a grace period (a device must be absent from
-- N consecutive scans before being declared lost - single missed scans from ICMP
-- drop / network jitter must not flap a device offline). This is NOT a full
-- per-scan snapshot; it's the minimal "known alive set + miss count" needed to
-- compute the alive-vs-known set difference after each scan.
--   - A device PRESENT in a scan -> miss_count reset to 0, last_seen_at refreshed.
--   - A device ABSENT from a scan -> miss_count incremented.
--   - miss_count >= lost_threshold AND devices.status='online' -> device_lost.
-- See docs/private/architecture-future.md section 8 (grace period / drop jitter).
CREATE TABLE IF NOT EXISTS scan_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    task_id INTEGER,                       -- which scan task last touched it (NULL = agent report)
    ip TEXT NOT NULL,
    mac TEXT NOT NULL DEFAULT '',          -- MAC-primary identity key (empty when unknown)
    device_uuid TEXT NOT NULL DEFAULT '',  -- stable device identity (replaces ip as the lost-detection key once backfilled); empty during transition
    miss_count INTEGER NOT NULL DEFAULT 0, -- consecutive scans this IP was absent
    last_seen_at DATETIME NOT NULL,        -- last time this IP appeared alive in a scan
    flap_count INTEGER NOT NULL DEFAULT 0, -- liveness transitions (lost+recovered) - used by the lease sweeper's flap state-machine to debounce intermittently-seen agent devices
    last_flap_at DATETIME,                 -- when flap_count was last incremented; NULL never. Used to age-out flapping after a stable period.
    UNIQUE(network_id, ip)
);
CREATE INDEX IF NOT EXISTS idx_scan_snapshots_network ON scan_snapshots(network_id);
CREATE INDEX IF NOT EXISTS idx_scan_snapshots_miss ON scan_snapshots(miss_count);

-- === Agent command queue (Phase 5c) ===
-- agent_commands holds ad-hoc commands the center wants a specific agent to
-- execute (currently: "scan these targets now"). The agent polls
-- GET /api/v1/agents/commands on each report cycle and pops its pending
-- commands. This is the center->agent command channel - a pull model (the agent
-- fetches; no inbound connection needed from the center, which fits the
-- agent-behind-NAT deployment shape).
CREATE TABLE IF NOT EXISTS agent_commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,              -- which agent should run this (agent_tokens.agent_id)
    command TEXT NOT NULL,               -- "scan" (extensible)
    payload TEXT NOT NULL DEFAULT '{}',  -- JSON: {"targets": "192.168.2.0/24", "timeout": 120}
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'acknowledged', 'done', 'failed')),
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    acknowledged_at DATETIME,
    result TEXT                          -- JSON result/err from the agent (optional)
);
CREATE INDEX IF NOT EXISTS idx_agent_commands_agent_status ON agent_commands(agent_id, status);

-- agent_status: the fleet-observability snapshot keyed by agent_id (#278).
-- Refreshed on EVERY authenticated agent report (including empty and
-- anti-entropy fast-path ones): version/go_version/hostname/uptime come from
-- the report's meta block; clock_offset_seconds is center_receive_time minus
-- the report's ScannedAt (agent clock skew -- includes transit, so treat as an
-- approximation; a consistent offset across reports is the signal);
-- scans_total is the agent's cumulative report-batch counter. Read by the
-- Agents admin view and joined onto agent_tokens for the fleet table.
CREATE TABLE IF NOT EXISTS agent_status (
    agent_id TEXT PRIMARY KEY,
    version TEXT NOT NULL DEFAULT '',
    go_version TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    uptime_seconds INTEGER NOT NULL DEFAULT 0,
    clock_offset_seconds REAL NOT NULL DEFAULT 0,
    scans_total INTEGER NOT NULL DEFAULT 0,
    fingerprint_rev TEXT NOT NULL DEFAULT '',   -- corpus revision the agent runs (corpus adoption view)
    -- Probe modules this agent binary can execute (#604), comma-separated
    -- ('icmp,http,tls,tcp,dns'); '' = legacy agent that never reported
    -- capabilities (dispatcher treats it as the historical set icmp/http/tls).
    supported_modules TEXT NOT NULL DEFAULT '',
    -- Command names this agent binary can execute, comma-separated
    -- ('scan,probe,egress,gateway_probe,wake,...'); '' = legacy agent that
    -- never declared command capabilities (the wake dispatcher treats that as
    -- "no wake support" rather than optimistically queueing a command the
    -- agent will fail with "unknown command").
    supported_commands TEXT NOT NULL DEFAULT '',
    -- Last report's source address as the center saw it (#747): the peer
    -- address for the mesh-matrix autogen (agent-to-agent and
    -- center-to-agent icmp targets). '' until the first report lands.
    last_source_ip TEXT NOT NULL DEFAULT '',
    -- Calibrated SNTP clock offset from the agent's meta (#749), local
    -- minus server, milliseconds. 0 = unknown/skipped; the report-time
    -- clock_offset_seconds heuristic stays the coarse signal.
    sntp_offset_ms REAL NOT NULL DEFAULT 0,
    -- Agent self-update identity/capability (additive; installed by
    -- internal/agentupdate.EnsureSchema on existing databases):
    -- os/arch match signed update manifest artifacts ('linux'/'amd64'...);
    -- install_mode is 'package' | 'binary' | 'unknown'; update_capable is
    -- 1 only when the agent can atomically replace its own binary; otherwise
    -- update_reason carries the operator-facing refusal reason.
    os TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    install_mode TEXT NOT NULL DEFAULT '',
    update_capable INTEGER NOT NULL DEFAULT 0,
    update_reason TEXT NOT NULL DEFAULT '',
    last_report_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- device_configs: versioned running-config snapshots (Oxidized/RANCID-style
-- config backup, #137). Each row is one fetched running-config for a device;
-- fetched_at orders the versions, config_hash is a cheap "has changed" gate
-- (sha256 of config_text) so an unchanged rescan need not store a duplicate
-- version, and diff_from_prev holds the unified diff vs the prior version
-- (computed by internal/configdiff). protocol records how it was fetched
-- (ssh_show_run / scp / tftp). Cascades with the device (a deleted device's
-- config history goes too - change_log retains the audit trail if needed).
CREATE TABLE IF NOT EXISTS device_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    config_hash TEXT NOT NULL,                -- sha256(config_text): cheap changed-check
    config_text TEXT NOT NULL DEFAULT '',     -- the running-config snapshot
    protocol TEXT NOT NULL DEFAULT '',        -- fetch method: 'ssh_show_run', 'scp', 'tftp', ...
    diff_from_prev TEXT NOT NULL DEFAULT '',  -- unified diff vs the prior version (configdiff)
    fetched_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_device_configs_device_id ON device_configs(device_id, id);

-- ssh_credentials: encrypted SSH credentials for the device config-backup probe
-- (#137). secret_enc holds the AES-GCM ciphertext of the password OR the PEM
-- private key; passphrase_enc holds the ciphertext of an encrypted key's
-- passphrase (empty if the key is unencrypted). Encryption reuses the SNMP
-- master_key crypto.Cipher (security.master_key) so there is ONE key source.
-- host_key_fp is the expected SSH host-key fingerprint (TOFU pinning): the probe
-- accepts+stores it on first connect, then rejects a change (MITM guard).
CREATE TABLE IF NOT EXISTS ssh_credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    auth_method TEXT NOT NULL CHECK(auth_method IN ('password', 'key')),
    username TEXT NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL DEFAULT '',       -- AES-GCM(password | PEM private key)
    passphrase_enc TEXT NOT NULL DEFAULT '',   -- AES-GCM(key passphrase); '' = unencrypted key
    host_key_fp TEXT NOT NULL DEFAULT '',       -- expected SHA256 fp (TOFU); '' = not yet pinned
    enabled INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- user_network_grants: object-level network scope for non-admin roles (#138
-- Phase 2). A grant lets a user see/operate the devices of a given network.
-- admin bypasses scope entirely (sees all networks); a non-admin user's
-- effective scope is the set of network_ids they hold a grant for. The scope
-- mode (open/closed) is config-driven (rbac.scope_default): in "open" (default)
-- a non-admin with NO grants still sees everything (preserves single-team
-- deployments); in "closed" a non-admin sees only granted networks (MSP /
-- multi-tenant). UNIQUE(user_id, network_id) makes a grant idempotent.
CREATE TABLE IF NOT EXISTS user_network_grants (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    granted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, network_id)
);
CREATE INDEX IF NOT EXISTS idx_user_network_grants_user ON user_network_grants(user_id);

-- === Synthetic probing layer (synthetic-probe) ===
-- probe_targets: user-configured probing of arbitrary EXPLICIT endpoints -
-- typically external/internet resources (public HTTPS site, hosted mail TLS
-- port, vendor gateway), as opposed to the scanner (discovery-driven) and
-- heartbeat (device-bound). Modeled on Prometheus blackbox_exporter: a module
-- (http/tls/tcp/icmp) applied to a target on an interval. The engine
-- (internal/service/probetarget) re-reads enabled targets every tick, so CRUD
-- changes take effect without a restart. last_* columns denormalize the most
-- recent outcome so the list view needs no join; the full series lives in
-- probe_results.
CREATE TABLE IF NOT EXISTS probe_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    module TEXT NOT NULL CHECK(module IN ('http', 'tls', 'tcp', 'icmp', 'dns')),
    target TEXT NOT NULL,               -- full URL (http); host:port (tls/tcp); host or IP (icmp/dns)
    interval_seconds INTEGER NOT NULL DEFAULT 60 CHECK(interval_seconds >= 10 AND interval_seconds <= 86400),
    timeout_seconds INTEGER NOT NULL DEFAULT 10 CHECK(timeout_seconds >= 1 AND timeout_seconds <= 60),
    enabled INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT '',
    last_run_at TEXT NOT NULL DEFAULT '',          -- RFC3339 UTC; '' = never run
    last_status TEXT NOT NULL DEFAULT '' CHECK(last_status IN ('', 'success', 'fail', 'timeout')),
    last_latency_ms REAL NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- Execution-plan vantage (#277 step 1): 'center' (default), 'agent:{agent_id}',
    -- or 'all' (expands to center + every agent at run time, never stored
    -- expanded). Deliberately NOT part of target identity: name stays UNIQUE
    -- alone and results split per vantage in probe_results, so one target row
    -- can carry multiple vantages' series. Kept at the table tail so fresh
    -- (schema.sql) and migrated (ALTER TABLE append) column orders match.
    vantage TEXT NOT NULL DEFAULT 'center',
    -- Per-module execution options as JSON (#605): http method/expected
    -- status codes/keyword match/ignore_tls_errors, dns record/resolver/
    -- expected IPs, tcp send/expect banner matching. Validated per module at
    -- CRUD time; '' = no options. Deliberately NOT a secrets store: no
    -- credentials or auth headers ever go here (the agent command channel
    -- must stay secret-free).
    options TEXT NOT NULL DEFAULT '',
    -- Optional device binding (#606): links a target to a discovered asset
    -- (discover-then-probe). NULL = free target (the blackbox norm). The
    -- main DB does not enable the foreign_keys pragma, so device deletion
    -- detaches explicitly (DetachProbeTargetsFromDevice).
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    -- Provenance (#606): 'manual' (user-created), 'auto' (policy-generated
    -- from discovered services), 'system' (built-in egress-quality matrix,
    -- #608). Only manual rows are user-managed lifecycles; auto rows follow
    -- their origin service, system rows are reseeded from config at startup.
    source TEXT NOT NULL DEFAULT 'manual' CHECK(source IN ('manual', 'auto', 'system'))
);
CREATE INDEX IF NOT EXISTS idx_probe_targets_enabled ON probe_targets(enabled);
CREATE INDEX IF NOT EXISTS idx_probe_targets_device ON probe_targets(device_id);

-- probe_results: time-series outcome of every probe execution (synthetic-probehistory).
-- Volume is tiny next to heartbeat_results (a handful of user-configured
-- targets), so this lives in the main DB with a retention sweep
-- (retention.probe_results_days) instead of a dedicated store. checked_at is
-- an RFC3339 UTC string on purpose: modernc's time.Time serialization appends
-- a monotonic suffix that breaks SQLite date() - same lesson as
-- heartbeat_results. The TLS summary columns let the history view chart
-- certificate expiry over time without joining probe_tls_certs.
-- NOTE: at runtime this table is shadowed by a TEMP VIEW onto
-- data/probe_history.db (internal/probehist + dbopen.OpenWithAttach): the app
-- handle attaches the side database on every pooled connection, so inserts,
-- reads and the retention delete all land there. The DDL stays here because
-- schema.sql remains the canonical shape for fresh databases, sqlc and tests;
-- the copies in main are left empty (legacy rows are migrated out on boot).
CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES probe_targets(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('success', 'fail', 'timeout')),
    latency_ms REAL NOT NULL DEFAULT 0,
    status_code INTEGER NOT NULL DEFAULT 0,       -- HTTP status code (http module; 0 otherwise)
    error_message TEXT NOT NULL DEFAULT '',
    tls_version TEXT NOT NULL DEFAULT '',
    cert_not_after TEXT NOT NULL DEFAULT '',      -- leaf cert expiry, RFC3339 UTC; '' = none collected
    cert_trusted INTEGER NOT NULL DEFAULT -1 CHECK(cert_trusted IN (-1, 0, 1)),  -- -1 = no cert this run
    checked_at TEXT NOT NULL DEFAULT '',
    -- Which executor produced this row (#277): 'center' or 'agent:{agent_id}'.
    -- Mirrors probe_targets.vantage (the plan); results are the per-vantage
    -- tracks. Tail placement keeps fresh/migrated column orders identical.
    vantage TEXT NOT NULL DEFAULT 'center',
    -- Burst sampling metrics (#744): packet loss percentage and jitter (mean
    -- absolute difference of consecutive echo RTTs) from one burst round of
    -- the icmp module. 0 defaults keep pre-burst rows meaning "not measured";
    -- a burst_count=1 run folds loss into status alone (single echo), so the
    -- columns are only meaningful when the run carried a burst.
    loss_pct REAL NOT NULL DEFAULT 0,
    jitter_ms REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_probe_results_target_time ON probe_results(target_id, checked_at DESC);
CREATE INDEX IF NOT EXISTS idx_probe_results_checked_at ON probe_results(checked_at);
CREATE INDEX IF NOT EXISTS idx_probe_results_target_vantage_time ON probe_results(target_id, vantage, checked_at DESC);

-- vantage_hostnet: per-vantage local network facts from the agent-rs HostNet
-- sampler (#746) — the attribution question "did THIS vantage's own network
-- degrade, or the target" answered with counters instead of guesses.
-- Append-only series like probe_results; quality attribution reads the last
-- few samples per vantage, retention sweeps the rest. Raw counters are stored
-- (deltas computed center-side between consecutive rows; a counter going
-- backwards = interface reset, treated as reset not regression).
-- NOTE: shadowed at runtime by a TEMP VIEW onto data/probe_history.db (see the
-- probe_results note above). The DDL keeps the canonical shape for fresh
-- databases, sqlc and tests; application traffic lands in the side database.
CREATE TABLE IF NOT EXISTS vantage_hostnet (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vantage TEXT NOT NULL,                       -- 'agent:{agent_id}'
    checked_at TEXT NOT NULL DEFAULT '',         -- RFC3339 UTC, sampler clock
    -- Per-interface raw counters:
    -- {"eth0": {"rx_errors": n, "tx_errors": n, "rx_dropped": n, "tx_dropped": n}}
    iface_stats TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(iface_stats)),
    -- Default-route fingerprint "iface|gateway" ('' = none found): a change
    -- between consecutive samples is a route event.
    default_route TEXT NOT NULL DEFAULT '',
    dns_ms REAL NOT NULL DEFAULT 0,              -- last DNS resolution latency sample
    note TEXT NOT NULL DEFAULT ''                -- sampler remarks (skipped reason, resolver used)
);
CREATE INDEX IF NOT EXISTS idx_vantage_hostnet_vantage_time ON vantage_hostnet(vantage, checked_at DESC);

-- probe_tls_certs: certificate chains collected from probe targets - the
-- external sibling of host_tls_certs (same column set, keyed by target_id
-- instead of ip/device, because external hosts don't resolve to a devices row).
-- One row per cert in the chain; delete-then-insert per target on every
-- successful collection so the table always reflects the CURRENT chain (cert
-- rotation visibility), unlike probe_results which is an append-only series.
CREATE TABLE IF NOT EXISTS probe_tls_certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES probe_targets(id) ON DELETE CASCADE,
    port INTEGER NOT NULL DEFAULT 0,
    cert_index INTEGER NOT NULL DEFAULT 0,        -- 0 = leaf/server cert, 1..N = chain issuers
    -- Identity
    subject_cn TEXT NOT NULL DEFAULT '',
    subject_org TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',             -- full RFC 4514 distinguished name
    issuer_cn TEXT NOT NULL DEFAULT '',
    issuer_org TEXT NOT NULL DEFAULT '',
    issuer TEXT NOT NULL DEFAULT '',
    san_dns TEXT NOT NULL DEFAULT '',             -- comma-separated DNS names
    san_ip TEXT NOT NULL DEFAULT '',              -- comma-separated IP addresses
    san_email TEXT NOT NULL DEFAULT '',           -- comma-separated email addresses
    serial TEXT NOT NULL DEFAULT '',              -- decimal string (x509.SerialNumber.Text)
    -- Validity, ISO 8601 UTC for queryability
    not_before TEXT NOT NULL DEFAULT '',
    not_after TEXT NOT NULL DEFAULT '',
    -- Crypto details
    sig_algorithm TEXT NOT NULL DEFAULT '',
    key_algorithm TEXT NOT NULL DEFAULT '',
    key_bits INTEGER NOT NULL DEFAULT 0,
    is_ca INTEGER NOT NULL DEFAULT 0,
    self_signed INTEGER NOT NULL DEFAULT 0,
    fingerprint_sha256 TEXT NOT NULL DEFAULT '',  -- uppercase hex of SHA-256(cert.Raw)
    pem TEXT NOT NULL DEFAULT '',
    -- TLS handshake metadata (meaningful for cert_index=0; inherited by chain rows for UI simplicity)
    tls_version TEXT NOT NULL DEFAULT '',
    cipher_suite TEXT NOT NULL DEFAULT '',
    trusted INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',               -- non-empty when the handshake failed
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_probe_tls_certs_target ON probe_tls_certs(target_id, cert_index);
CREATE INDEX IF NOT EXISTS idx_probe_tls_certs_expiring ON probe_tls_certs(not_after);


-- === Asset archive layer (#662) ===
-- asset_archive_events: append-only lifecycle event stream for the asset
-- archive. Every archive / restore / pin / pattern transition writes one
-- row. It is the durable backbone for (a) the dossier timeline and (b) the
-- smart periodic-pattern learner (#664) - change_log (30d retention) and
-- device_liveness (7d, disposable cache) cannot back its 60-day window.
-- Volume is one row per lifecycle transition, so it is retained
-- indefinitely (no retention sweep).
CREATE TABLE IF NOT EXISTS asset_archive_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    event TEXT NOT NULL CHECK(event IN ('archived', 'restored', 'online_blip', 'pattern_learned', 'pattern_cleared', 'pin_set', 'pin_cleared')),
    triggered_by TEXT NOT NULL CHECK(triggered_by IN ('auto_offline', 'auto_restore', 'pattern', 'manual')),
    detail TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(detail)),  -- e.g. {"online_minutes":12,"cycle_days":30.5}
    occurred_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_asset_archive_events_device ON asset_archive_events(device_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_asset_archive_events_event ON asset_archive_events(event);
CREATE INDEX IF NOT EXISTS idx_asset_archive_events_occurred ON asset_archive_events(occurred_at);

-- Archive listing filter (WHERE archived_at IS NOT NULL ORDER BY archived_at).
CREATE INDEX IF NOT EXISTS idx_devices_archived ON devices(archived_at);
CREATE INDEX IF NOT EXISTS idx_devices_identity_merged ON devices(identity_merged_into) WHERE identity_merged_into IS NOT NULL;

-- === Tag dictionary (#662 schema groundwork; service + seeds land in #665) ===
-- Distinguishes e.g. internal assets from visitors' devices that were
-- recorded because they temporarily used the network. Built-in seeds
-- (internal / external / temporary / pending) are planted idempotently at
-- startup by the tag service; the frontend localizes built-ins by key while
-- `name` stays the (editable) default label.
CREATE TABLE IF NOT EXISTS tags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL UNIQUE,       -- stable slug; identity for API + i18n
    name TEXT NOT NULL,             -- display label (editable)
    color TEXT NOT NULL DEFAULT '', -- hex, e.g. '#2563eb'
    description TEXT NOT NULL DEFAULT '',
    builtin INTEGER NOT NULL DEFAULT 0,  -- 1 = seeded built-in: cannot be deleted
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Device-tag association (many-to-many, in the device_documents style).
-- Filtering by tag resolves through idx_device_tags_tag.
CREATE TABLE IF NOT EXISTS device_tags (
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (device_id, tag_id)
);
CREATE INDEX IF NOT EXISTS idx_device_tags_tag ON device_tags(tag_id);


-- Identity + lookup indexes (created by the migration chain on legacy DBs;
-- listed here too so FRESH installs get the same shape — the #268 schema
-- equivalence test asserts both paths produce identical structures).
-- idx_devices_ip_network is UNIQUE (composite identity invariant): the same
-- private IP may exist on different networks, but only ONCE per network. The
-- chain's applyIdentityIndexMigrations drops the plain variant this name
-- briefly carried (2026-08..09, post-#312 fresh installs) and recreates it
-- as UNIQUE after the de-dup sweep.
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_uuid ON devices(device_uuid);
-- The (ip, network) slot is unique among LIVE rows only (#737): an archived
-- device's ip_address is historical ("the last IP it was recorded at") and
-- must not block a new occupant of that address, nor be hijacked by one. The
-- identity resolver treats archived rows as slot-invisible (the MAC-primary
-- path still finds them — that is how an archived device returns).
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_ip_network ON devices(ip_address, network_id) WHERE archived_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_devices_mac_address ON devices(mac_address);
CREATE INDEX IF NOT EXISTS idx_devices_scan_mac_expr ON devices(json_extract(scan_attributes, '$.mac'));
CREATE INDEX IF NOT EXISTS idx_devices_scan_vendor_expr ON devices(json_extract(scan_attributes, '$.vendor'));
CREATE INDEX IF NOT EXISTS idx_networks_name ON networks(name);
CREATE INDEX IF NOT EXISTS idx_scan_tasks_network ON scan_tasks(network_id);


-- system_settings: runtime-editable settings overlay (the settings center).
-- Values are JSON blobs keyed by a dotted setting name (e.g.
-- "auth.password_policy"). Precedence: this overlay > YAML config > compiled
-- defaults — consumers resolve through SettingsService, which keeps an
-- in-memory snapshot so reads are cheap and writes notify subscribers
-- (future hot-reload of engine-level knobs). Migrations pick this up via the
-- shared CREATE TABLE IF NOT EXISTS chain.
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Optional AI Copilot durable UTC-day budgets (#788). This ledger stores
-- counters only: never prompts, evidence, explanations, provider responses or
-- key material. tokens_reserved is charged before outbound I/O so a crash or
-- ambiguous timeout cannot reset the day's portable cost guardrail.
CREATE TABLE IF NOT EXISTS copilot_daily_usage (
    day TEXT PRIMARY KEY,
    requests INTEGER NOT NULL DEFAULT 0,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    tokens_reserved INTEGER NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- === Trusted asset identity v1 ===
-- A merge is a durable operation journal, never a physical delete. The source
-- row and every attached history row remain intact. Undo writes a linked state
-- transition on the same operation instead of erasing it.
CREATE TABLE IF NOT EXISTS identity_merges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    target_device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK(status IN ('active', 'undone')),
    reason TEXT NOT NULL,
    source_archived_at TIMESTAMP,
    source_archive_pin TEXT NOT NULL,
    source_archive_offline_days_override INTEGER,
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    undone_by INTEGER REFERENCES users(id),
    undone_at TIMESTAMP,
    undo_reason TEXT NOT NULL DEFAULT '',
    CHECK(source_device_id != target_device_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_identity_merges_active_source
    ON identity_merges(source_device_id) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_identity_merges_target
    ON identity_merges(target_device_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_identity_merges_created
    ON identity_merges(created_at DESC);

-- Approved MAC aliases are an explicit human trust decision. Raw scanner
-- mac_aliases remain observations and never become approved aliases by score.
CREATE TABLE IF NOT EXISTS identity_mac_aliases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac_address TEXT NOT NULL,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK(status IN ('approved', 'revoked')),
    note TEXT NOT NULL DEFAULT '',
    merge_id INTEGER REFERENCES identity_merges(id) ON DELETE SET NULL,
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_by INTEGER REFERENCES users(id),
    revoked_at TIMESTAMP,
    revocation_reason TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_identity_mac_aliases_active_mac
    ON identity_mac_aliases(mac_address) WHERE status = 'approved';
CREATE INDEX IF NOT EXISTS idx_identity_mac_aliases_device
    ON identity_mac_aliases(device_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_identity_mac_aliases_merge
    ON identity_mac_aliases(merge_id) WHERE merge_id IS NOT NULL;

-- Center-local DHCP lease and ARP-cache observations. These are facts about
-- what the center observed, not automatic identity decisions. event_key makes
-- source retries idempotent; correlation_key groups causal evidence without
-- storing packet captures, credentials, or arbitrary free text.
CREATE TABLE IF NOT EXISTS identity_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_key TEXT NOT NULL UNIQUE,
    device_id INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    kind TEXT NOT NULL CHECK(kind IN ('dhcp_lease', 'arp_cache')),
    source TEXT NOT NULL,
    network_id INTEGER REFERENCES networks(id) ON DELETE SET NULL,
    mac_address TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    correlation_key TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details_json)),
    observed_at TIMESTAMP NOT NULL,
    received_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_identity_observations_device_time
    ON identity_observations(device_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_identity_observations_mac_time
    ON identity_observations(mac_address, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_identity_observations_ip_time
    ON identity_observations(ip_address, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_identity_observations_correlation
    ON identity_observations(correlation_key, observed_at);
-- === Wake-on-LAN (LAN wake / scheduled wake) ===
-- The wake feature is an ACTION on the asset ledger, not a power-management
-- subsystem: it sends a standard magic packet from the center or from an agent
-- on the target's L2 segment, then observes whether the device comes back.
-- Remote wake (P2P + mobile app, paid entitlement) is a reserved sender kind;
-- it is gated by wake.remote.enabled and is not implemented in this release.

-- Per-device wake overrides. A missing row means "all defaults": MAC from
-- devices.mac_address (falling back to scan_mac), port from wake.default_port,
-- sender auto-resolved from the device IP. The capability columns are
-- EVIDENCE, not configuration: 'verified' is stamped only after a wake attempt
-- is followed by an observed online transition; 'failed' means the last
-- attempt was sent but no online transition was observed (it is NOT proof the
-- device lacks WoL support).
CREATE TABLE IF NOT EXISTS device_wake_configs (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL DEFAULT 1,
    mac_override TEXT NOT NULL DEFAULT '',
    broadcast_override TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 9,
    wake_capability TEXT NOT NULL DEFAULT 'unknown' CHECK(wake_capability IN ('unknown', 'verified', 'failed')),
    verified_at DATETIME,
    last_wake_result TEXT NOT NULL DEFAULT '',
    last_wake_at DATETIME,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- One row per wake request (manual or scheduled). status is a small state
-- machine: queued -> sent -> online; queued -> expired (agent never picked it
-- up before the TTL); queued/sent -> failed; sent -> timeout (no observed
-- online transition within wake.verify_timeout_seconds). `online_at` is the
-- observed transition time, not the moment the device replied.
CREATE TABLE IF NOT EXISTS wake_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    requested_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    source TEXT NOT NULL DEFAULT 'manual' CHECK(source IN ('manual', 'schedule')),
    schedule_id INTEGER,
    sender_kind TEXT NOT NULL DEFAULT '',       -- center | agent | remote
    sender_id TEXT NOT NULL DEFAULT '',         -- agent id, '' for center
    mac TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    broadcast TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 9,
    status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued', 'sent', 'online', 'timeout', 'failed', 'expired')),
    error TEXT NOT NULL DEFAULT '',
    agent_command_id INTEGER REFERENCES agent_commands(id) ON DELETE SET NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    sent_at DATETIME,
    online_at DATETIME,
    completed_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_wake_attempts_device ON wake_attempts(device_id, id);
CREATE INDEX IF NOT EXISTS idx_wake_attempts_status ON wake_attempts(status, created_at);
CREATE INDEX IF NOT EXISTS idx_wake_attempts_agent_command ON wake_attempts(agent_command_id);

-- Cron-driven wake schedules. The DB is the source of truth; the service's
-- in-memory ticker only evaluates due rows. next_run_at is stored in UTC.
-- last_status is a compact human-readable result ('queued', 'skipped_online',
-- 'failed: …', …); the attempt row carries the full outcome.
CREATE TABLE IF NOT EXISTS wake_schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    cron_expr TEXT NOT NULL,
    timezone TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    next_run_at DATETIME,
    last_run_at DATETIME,
    last_attempt_id INTEGER REFERENCES wake_attempts(id) ON DELETE SET NULL,
    last_status TEXT NOT NULL DEFAULT '',
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_wake_schedules_due ON wake_schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_wake_schedules_device ON wake_schedules(device_id);