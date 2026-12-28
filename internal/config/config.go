// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/knadh/koanf/parsers/yaml"
	"github.com/knadh/koanf/providers/env"
	"github.com/knadh/koanf/providers/file"
	"github.com/knadh/koanf/v2"
)

// Config is the root configuration struct.
type Config struct {
	Server    ServerConfig    `koanf:"server"`
	Database  DatabaseConfig  `koanf:"database"`
	Auth      AuthConfig      `koanf:"auth"`
	Heartbeat HeartbeatConfig `koanf:"heartbeat"`
	Probe     ProbeConfig     `koanf:"probe"`
	// Copilot is the optional, default-off AI assistance layer (#788).
	Copilot    CopilotConfig    `koanf:"copilot"`
	Notify     NotifyConfig     `koanf:"notify"`
	Prometheus PrometheusConfig `koanf:"prometheus"`
	Dashboard  DashboardConfig  `koanf:"dashboard"`
	Storage    StorageConfig    `koanf:"storage"`
	Log        LogConfig        `koanf:"log"`
	CORS       CORSConfig       `koanf:"cors"`
	RateLimit  RateLimitConfig  `koanf:"rate_limit"`
	SMTP       SMTPConfig       `koanf:"smtp"`
	Scanner    ScannerConfig    `koanf:"scanner"`
	// AgentFleet is the center-side fleet-management block (#278).
	AgentFleet AgentFleetConfig `koanf:"agent_fleet"`
	// Wake is the Wake-on-LAN action block: sending magic packets from the
	// center or an agent on the target's L2 segment, plus cron-scheduled wake.
	// Default OFF (like other active network actions); the remote sub-block
	// is a RESERVED future paid capability (P2P + mobile app) and is not
	// implemented in this release.
	Wake WakeConfig `koanf:"wake"`
	// SNMPTrap is the inbound SNMP trap receiver (#509): the unprompted
	// channel (linkDown/linkUp/coldStart...) landing as snmp_trap evidence.
	// Default off — it opens a listening socket (UDP 162; ports below 1024
	// need CAP_NET_BIND_SERVICE) and expects firewall allowance.
	SNMPTrap SNMPTrapConfig `koanf:"snmp_trap"`
	// Announce is the LAN self-announcement block (#729, Scout docs/02 §8
	// ecosystem service discovery): mDNS advertisement, the public well-known
	// identity endpoint, and the UDP discovery responder. Default ON — the
	// Scout app shows nothing it cannot find (ruling ⑨A), so announcing is
	// what makes this instance appear; deployments that must stay invisible
	// set announce.enabled: false. Named "announce" (not "discovery") to
	// stay unambiguous next to scanner.discovery — THAT block is this
	// instance DISCOVERING others; this block is being discoverable.
	Announce AnnounceConfig `koanf:"announce"`
	// ListenWatch diffs the local LISTEN table and alerts on newly opened
	// listening sockets (#500). Default OFF.
	ListenWatch ListenWatchConfig `koanf:"listen_watch"`
	// Peer is the federated-peer reporter (#379): mirrors THIS center's own
	// network to a peer center over the agent-report channel. Default OFF;
	// enabling requires center_url + auth_token (minted on the peer).
	Peer PeerConfig `koanf:"peer"`
	// Retention governs the periodic background sweep that prunes high-volume
	// detail tables (heartbeat_results, scan_results, …). Without it these
	// tables grow unbounded, heartbeat_results alone accumulates ~270k rows/day.
	Retention RetentionConfig `koanf:"retention"`
	// Archive drives the asset-archive lifecycle engine (#663): offline
	// devices are ARCHIVED (row + FK history preserved) instead of physically
	// deleted, and archived devices continuously online past the restore
	// threshold re-enter the asset library. The engine always runs (like the
	// retention sweeper); these knobs tune thresholds only.
	Archive ArchiveConfig `koanf:"archive"`
	// Network identifies the logical network this instance is responsible for.
	// Used to resolve devices.network_id (seeded into the networks table at
	// startup). Single-instance default name is "default"; in a distributed
	// deployment each agent sets a distinct name (e.g. "lan-63", "branch-bj").
	Network NetworkConfig `koanf:"network"`
	// Center configures a discovery AGENT's upstream aggregation center. When
	// URL is non-empty the binary runs in agent mode: it runs the scannerv2
	// engine locally and reports results to this center via POST /agents/report
	// (auth: AuthToken, a long-lived agent token minted on the center). Empty
	// URL = center/standalone mode (serve API + SPA, no upstream reporting).
	Center CenterConfig `koanf:"center"`
	// Security holds process-wide secrets settings. Today this is the master
	// key used to encrypt SNMPv3 USM passphrases at rest (see internal/crypto).
	// Unlike auth.jwt_secret, the master key is OPTIONAL at startup: existing
	// deployments without it keep working for v1/v2c scans; it only becomes
	// required when the first SNMPv3 credential is created or read.
	Security SecurityConfig `koanf:"security"`
	// RBAC holds role-based access control tuning. Today this is the object-
	// level network-scope mode (#138 Phase 2): whether a non-admin user without
	// any network grants sees all networks ("open", default, preserves single-
	// team deployments) or nothing ("closed", MSP / multi-tenant isolation).
	RBAC RBACConfig `koanf:"rbac"`
}

// SecurityConfig carries the process-wide secret keying material. The master
// key protects secrets stored in SQLite (SNMPv3 USM auth/priv passphrases).
// Set it via the security.master_key YAML key or MIBEE_SECURITY_MASTER_KEY.
type SecurityConfig struct {
	// MasterKey is the raw AES-256 master key used by internal/crypto.Cipher.
	// It MUST be exactly 32 bytes. It is held in memory only (never persisted).
	// Leave empty to disable v3 credential storage (v1/v2c scans are unaffected).
	// Once any v3 credential exists in the DB, this key becomes required: change
	// it and the existing passphrases can no longer be decrypted (re-encrypt
	// them first via the migration path).
	MasterKey string `koanf:"master_key"`
}

// RBACConfig tunes role-based access control. ScopeDefault controls object-level
// network scope for non-admin users (#138 Phase 2):
//   - "open" (default): a non-admin user sees EVERY network (current behavior).
//     Network grants are ignored for visibility (still recorded for future use).
//   - "closed": a non-admin user sees ONLY the networks they hold a grant for
//     (MSP / multi-tenant isolation). Admin always bypasses scope.
//
// Set via rbac.scope_default YAML or MIBEE_RBAC_SCOPE_DEFAULT. Unknown values
// fall back to "open" (fail-safe against accidental lockout).
type RBACConfig struct {
	ScopeDefault string `koanf:"scope_default"`
}

// CenterConfig configures an agent's upstream center.
type CenterConfig struct {
	// URL is the center's base URL (e.g. "http://192.168.1.101:8080"). Empty =
	// standalone/center mode (no upstream reporting).
	URL string `koanf:"url"`
	// AuthToken is the agent's bearer token (minted on the center via
	// POST /api/v1/agents/tokens). Presented on every report.
	AuthToken string `koanf:"auth_token"`
	// ReportInterval is how often to flush buffered scan results upstream when
	// the buffer isn't full. Default 30s. Errors retry with exponential backoff.
	ReportInterval string `koanf:"report_interval"`
	// RemoteOpsEnabled opts THIS AGENT into executing remote-ops commands
	// (restart / config-reload / logs-tail) received over the command channel
	// (#278). Default false; the CENTER-side switch (agent_fleet.
	// remote_ops_enabled) must ALSO be on, both sides gate independently.
	RemoteOpsEnabled bool `koanf:"remote_ops_enabled"`
	// FingerprintSync opts the agent into the corpus-distribution channel
	// (GET /agents/fingerprints): poll the center's corpus revision, and when
	// it moves, download + validate + swap the local corpus and re-exec to
	// activate it. Default off; the synced corpus dir lands next to the agent
	// DB and is loaded when scanner.fingerprint_path is unset.
	FingerprintSync FingerprintSyncConfig `koanf:"fingerprint_sync"`
}

// FingerprintSyncConfig configures the agent→center corpus sync (C channel
// of the no-recompile fingerprint-update story).
type FingerprintSyncConfig struct {
	// Enabled turns the sync loop on.
	Enabled bool `koanf:"enabled"`
	// Interval is the poll cadence (duration string, default "10m"; clamped
	// to >= 1m — the corpus changes rarely).
	Interval string `koanf:"interval"`
}

// NotifyConfig tunes the notification dispatcher (#633). RetryWindowMinutes
// bounds how long a retryable delivery failure (receiver briefly
// unreachable) keeps requeueing with growing backoff before a final failed
// row: 0 = the documented default (30), negative = disabled (give up after
// the fast in-process ladder). In-memory only — a window does not survive a
// restart.
type NotifyConfig struct {
	RetryWindowMinutes int `koanf:"retry_window_minutes"`
}

// AgentFleetConfig is the CENTER-side fleet-management switch block (#278).
type AgentFleetConfig struct {
	// RemoteOpsEnabled allows enqueueing remote-ops commands (restart /
	// config-reload / logs-tail) for agents. Default false: the enqueue API
	// rejects ops commands with 403 until an operator explicitly enables this.
	// The agent still needs its own center.remote_ops_enabled opt-in to
	// execute them, either side can keep ops from running.
	RemoteOpsEnabled bool `koanf:"remote_ops_enabled"`
	// OfflineThresholdMinutes is how stale an agent's last_report_at must be
	// before agent_offline fires (0 = default 10; the agentwatch sweeper).
	// The recommended probe cadence is 300s, so the default tolerates two
	// fully quiet cycles before declaring.
	OfflineThresholdMinutes int `koanf:"offline_threshold_minutes"`
}

// WakeConfig configures Wake-on-LAN. The feature is deliberately an ACTION
// on the asset ledger (not a power-management subsystem): it sends a standard
// magic packet and observes whether the device returns. A zero value here is
// normalized to the documented defaults; Enabled remains false unless the
// operator explicitly turns it on.
type WakeConfig struct {
	// Enabled is the master switch for the whole wake action surface (manual
	// wake + schedules). Default false.
	Enabled bool `koanf:"enabled"`
	// DefaultPort is the UDP destination port for magic packets (9 is the
	// standard discard port; 7 is the historical echo alternative). Per-device
	// overrides live in device_wake_configs.
	DefaultPort int `koanf:"default_port"`
	// Repeat is how many identical magic packets to send per attempt. Three
	// covers NICs that occasionally drop the first broadcast without turning a
	// wake into a broadcast storm.
	Repeat int `koanf:"repeat"`
	// CooldownSeconds is the per-device minimum gap between attempts. 0 is
	// normalized to 30; the API returns 429 while the cooldown is active.
	CooldownSeconds int `koanf:"cooldown_seconds"`
	// VerifyTimeoutSeconds is how long an attempt stays in `sent` waiting for
	// an observed online transition before it becomes `timeout`. This is
	// best-effort: it depends on heartbeat/scan cadence, not on the NIC.
	VerifyTimeoutSeconds int `koanf:"verify_timeout_seconds"`
	// AgentStaleSeconds is how stale an agent's last_report_at may be before
	// the dispatcher refuses to queue a wake command to it. Queueing to an
	// agent that will not poll before the TTL only produces an expired row.
	AgentStaleSeconds int `koanf:"agent_stale_seconds"`
	// Remote is the RESERVED remote-wake block (P2P relay + mobile app, paid
	// entitlement). When disabled, the API rejects sender="remote" with 403;
	// when enabled, this build still returns "not implemented" (501) until the
	// relay/provider lands. Keeping the switch here lets the paid gate be
	// wired without changing the wire contract later.
	Remote RemoteWakeConfig `koanf:"remote"`
}

// RemoteWakeConfig is the reserved remote-wake provider block. Provider is an
// opaque provider identifier (e.g. a P2P relay name/URL) consumed by a future
// sender implementation; it is never used by the LAN senders.
type RemoteWakeConfig struct {
	Enabled  bool   `koanf:"enabled"`
	Provider string `koanf:"provider"`
}

// NetworkConfig describes the logical network this instance scans/owns.
type NetworkConfig struct {
	// Name is the human-readable network identifier (resolved to a networks.id
	// at startup). Empty is treated as "default" at resolve time.
	Name string `koanf:"name"`
	// CIDR is the advisory network range (e.g. "192.168.1.0/24"). Not enforced;
	// recorded on the networks row for display and future subnet inference.
	CIDR string `koanf:"cidr"`
	// Site is an optional site label (branch / datacenter / cloud).
	Site string `koanf:"site"`
}

// RetentionConfig holds per-table retention windows and sweep tuning. A field
// of 0 means "use the documented default" (applied in Normalize), NOT "keep
// forever", keeping forever is never the intent for these detail tables.
type RetentionConfig struct {
	// Per-table retention windows (days). Defaults reflect each table's mix of
	// troubleshooting value vs. volume: heartbeat is high-volume/low-value (7d),
	// audit is low-volume/high-value (90d).
	HeartbeatResultsDays int `koanf:"heartbeat_results_days"`
	// DeviceLivenessDays is the retention window for device_liveness (the
	// per-device online/offline verdict series). It must be long enough to cover
	// the longest multi-period window the change engine queries (24h trend), so
	// the default matches heartbeat_results (7d). The series is disposable
	// (devices.status is source of truth), so a tight window is fine.
	DeviceLivenessDays  int `koanf:"device_liveness_days"`
	ScanResultsDays     int `koanf:"scan_results_days"`
	ScanTaskRunsDays    int `koanf:"scan_task_runs_days"`
	AuditLogsDays       int `koanf:"audit_logs_days"`
	NotificationLogDays int `koanf:"notification_log_days"`
	ServiceEvidenceDays int `koanf:"service_evidence_days"`
	// ChangeLogDays is the retention window for change_log (device_added /
	// changed / lost events). Default 30 (high value for asset-history audits,
	// but change_log grows fast, one row per real change per scan).
	ChangeLogDays int `koanf:"change_log_days"`
	// DeviceNeighborsDays is the retention window for device_neighbors (L2
	// adjacency edges, Bridge-MIB / LLDP). Default 90 (low write volume, one
	// row per real adjacency, refreshed by upsert, and high value for topology
	// history).
	DeviceNeighborsDays int `koanf:"device_neighbors_days"`
	// DeviceSpeaksDays: idle speaks-with aggregates retention (#500).
	DeviceSpeaksDays int `koanf:"device_speaks_days"`
	// HostServicesDays is the retention window for host_services (classified
	// service identities). host_services is upserted, not appended, but rows
	// for gone-silent hosts linger. Default 30.
	HostServicesDays int `koanf:"host_services_days"`
	// HostTLSCertsDays is the retention window for host_tls_certs (the TLS
	// certificate chain rows). host_tls_certs is replaced per (ip, port) on
	// each successful scan, but a host that drops offline leaves its stale
	// cert chain behind. PEM payload is a few KB per row, so we default tighter
	// than host_services. Default 30.
	HostTLSCertsDays int `koanf:"host_tls_certs_days"`
	// ProbeResultsDays is the retention window for probe_results (the 拨测
	// synthetic-probe history series). Volume is one row per target per
	// interval, small, but unbounded over time. Default 30 (matches
	// scan_results: enough for month-scale trend charts of latency/cert
	// expiry). probe_tls_certs is NOT swept, it holds only each target's
	// current chain, replaced on every successful collection.
	ProbeResultsDays int `koanf:"probe_results_days"`
	// ProbeExtDays is the retention window for the probe_ext.db side database
	// (#716/#718/#719): egress echo rounds and path samples. Volume is small
	// (one round row per source per interval, one sample row per traced
	// target per interval). Default 30. probe_phases has its own (tighter)
	// window — see ProbePhasesDays.
	ProbeExtDays int `koanf:"probe_ext_days"`
	// ProbePhasesDays is the retention window for probe_phases (the
	// per-stage timing series in probe_ext.db, #717). It is chart detail with
	// a much higher row rate than egress/path data (one row per target per
	// vantage per interval: ~28k rows/day on a 117-target deployment), so it
	// defaults tighter than ProbeExtDays. Default 7.
	ProbePhasesDays int `koanf:"probe_phases_days"`
	// VantageHostnetDays is the retention window for vantage_hostnet (the
	// per-vantage local-network facts series, #746). Attribution only reads
	// the newest few samples per vantage; every row carries per-interface
	// JSON, so this series is wide (~1KB/sample on a busy agent) and defaults
	// tighter than probe_results. Default 7.
	VantageHostnetDays int `koanf:"vantage_hostnet_days"`
	// AgentCommandsDays is the retention window for TERMINAL agent_commands
	// rows (status done/failed). Pending and acknowledged rows are queued work
	// and are never pruned here. Completed rows keep the dispatched plan
	// payload only until completion (Complete blanks it), but the row itself —
	// result, timestamps, command type — is the admin command history.
	// Default 7.
	AgentCommandsDays int `koanf:"agent_commands_days"`
	// (silent_device_days_mac / silent_device_hours_no_mac RETIRED, #663: the
	// silent-device physical prune is replaced by the asset-archive engine —
	// ArchiveConfig + internal/service/archive. Scanner devices offline past
	// the archive threshold are ARCHIVED, not deleted; only the roamed-orphan
	// duplicate prune remains in cleanup.)
	// SweepIntervalHours is how often the retention sweeper runs across all
	// tables. Default 6h, frequent enough that no table drifts far past its
	// window, rare enough to be negligible overhead.
	SweepIntervalHours int `koanf:"sweep_interval_hours"`
	// BatchSize caps rows deleted per single DELETE statement. Very large
	// deletes on million-row tables hold the write lock too long and bloat WAL;
	// batching keeps each transaction small so WAL can checkpoint between batches.
	BatchSize int `koanf:"batch_size"`
}

// ArchiveConfig tunes the asset-archive lifecycle engine (#663). The engine
// REPLACES the old silent-device physical prune: a scanner-discovered device
// offline past the threshold is archived (archived_at stamped, history kept);
// an archived device continuously online past RestoreOnlineMinutes re-enters
// the asset library; brief 1-2 blips never accumulate to a restore. Pins
// (devices.archive_pin) override everything: force_active is never
// auto-archived, force_archive is never auto-restored. Manual devices
// (scan_source != 'scanner_v2') respond to manual archive only.
type ArchiveConfig struct {
	// OfflineDays is the global auto-archive threshold: days a device may stay
	// offline before it moves to the archive. Per-device override:
	// devices.archive_offline_days_override (NULL/0 = follow this). 0 → 7.
	OfflineDays int `koanf:"offline_days" json:"offline_days"`
	// RestoreOnlineMinutes is how long an archived device must stay
	// CONTINUOUSLY online before it auto-restores into the asset library.
	// Shorter appearances record online_blip events and stay archived. 0 → 60.
	RestoreOnlineMinutes int `koanf:"restore_online_minutes" json:"restore_online_minutes"`
	// SweepIntervalSeconds is the archive engine tick. The restore timer needs
	// finer granularity than the retention sweeper's 6h, so the engine runs its
	// own fast loop over the (small) archived set. 0 → 60.
	SweepIntervalSeconds int `koanf:"sweep_interval_seconds" json:"sweep_interval_seconds"`
	// Smart tunes the periodic-pattern learner (#664): a device that keeps
	// returning on a stable cycle (e.g. appears once a month) is exempt from
	// auto-archive once enough history accumulates.
	Smart ArchiveSmartConfig `koanf:"smart" json:"smart"`
}

// ArchiveSmartConfig tunes the periodic-pattern learner (#664). The exemption
// only engages when ALL of: the learner is not disabled, the device's
// appearance-event history spans ≥ MinHistoryDays, the effective archive
// threshold is < MaxThresholdDays, and ≥2 consecutive appearance intervals
// are stable (±25% of their median). A recognized pattern auto-expires once
// the device has been absent longer than 2× the learned cycle.
type ArchiveSmartConfig struct {
	// Disabled opts OUT of the learner. Inverted flag name so the Go zero
	// value (false) is the default-ON behavior — house convention keeps bools
	// honest with koanf's zero value.
	Disabled bool `koanf:"disabled" json:"disabled"`
	// MinHistoryDays is the minimum event-history span before the learner
	// trusts a pattern (user rule: "历史数据不足2个月则智能识别失效").
	// 0 → 60.
	MinHistoryDays int `koanf:"min_history_days" json:"min_history_days"`
	// MaxThresholdDays caps which thresholds the exemption applies to: only
	// effective thresholds (per-device override > global) BELOW this engage
	// the learner (user rule: 阈值小于一个月才有智能豁免). 0 → 30.
	MaxThresholdDays int `koanf:"max_threshold_days" json:"max_threshold_days"`
}

type ServerConfig struct {
	Port int    `koanf:"port"`
	Host string `koanf:"host"`
	// DemoMode seeds a fictional demo inventory (#285): on an EMPTY database
	// the first boot populates 2 networks + ~20 devices (RFC 5737 TEST-NET
	// ranges only) + change history + probe results, and a 45s activity
	// ticker keeps the dashboard moving. Also enabled with `mibee-steward -demo`.
	DemoMode bool `koanf:"demo_mode"`
	// ReadTimeout bounds how long the server waits for a client to send the
	// full request (headers + body). Default 15s; raise only if clients upload
	// very large bodies slowly (uploads use a separate streaming path).
	ReadTimeout string `koanf:"read_timeout"`
	// WriteTimeout bounds the full response lifetime. This MUST exceed the
	// slowest synchronous endpoint, primarily POST /scanner/scan, which can
	// run for minutes on large CIDRs. Default "5m". Set lower only if you
	// never run large synchronous scans (use the async task API instead).
	WriteTimeout string `koanf:"write_timeout"`
	// IdleTimeout bounds keep-alive idle connections. Default "120s".
	IdleTimeout string `koanf:"idle_timeout"`
	// TrustedProxies is the list of CIDRs (or bare IPs) authorized to set
	// X-Forwarded-For. When the TCP peer is inside one of these networks, the
	// RealIP middleware takes the leftmost X-Forwarded-For entry as the client
	// IP (for rate limiting / audit logs). Empty (default) = trust NO proxy:
	// the TCP peer is the client, the safe default for direct exposure.
	// Populate with your reverse proxy's source range when deployed behind
	// nginx/another proxy (e.g. ["127.0.0.1/32"] for localhost nginx).
	TrustedProxies []string `koanf:"trusted_proxies"`
	// FrameAncestors lists extra CSP frame-ancestors sources allowed to
	// embed the web UI in an iframe. NAS desktop shells do this: fnOS opens
	// an app in an iframe window served from the NAS's own origin, usually on
	// a different port than the app itself. Empty (default) keeps the UI
	// unframeable (X-Frame-Options: DENY). The literal {host} is replaced per
	// request with the request's hostname (port dropped), so a package can
	// allow "this NAS, any port" without knowing the NAS address at install
	// time:
	//   frame_ancestors: ["http://{host}:*", "https://{host}:*"]
	FrameAncestors []string `koanf:"frame_ancestors"`
	// UnixSocket starts a SECOND HTTP listener on a Unix domain socket at
	// this path, alongside the TCP listener. It exists for the fnOS unified
	// gateway: the NAS validates the desktop session and forwards requests
	// here, injecting the verified user as X-Trim-* headers. Those headers
	// are trusted ONLY on this listener (see middleware.GatewayAuth); on the
	// TCP listener they are ignored, so direct access keeps the normal JWT
	// login. Empty = no socket listener (every other deployment).
	UnixSocket string `koanf:"unix_socket"`
	// PublicURL is the externally reachable base URL of this app (scheme +
	// host [+ port]), e.g. "https://steward.example.com". Set it when the app
	// sits behind a reverse proxy or TLS terminator: absolute self-URLs (the
	// fnOS desktop SSO redirect) then use it instead of deriving host and
	// port from the request. This is also what makes the desktop embeddable
	// from an HTTPS fnOS desktop - the plain-HTTP app would otherwise be
	// blocked as mixed content. Empty = derive from the request.
	PublicURL string `koanf:"public_url"`
}

type DatabaseConfig struct {
	SQLite SQLiteConfig `koanf:"sqlite"`
}

type SQLiteConfig struct {
	Path string `koanf:"path"`
}

type AuthConfig struct {
	JWTSecret            string `koanf:"jwt_secret"`
	TokenExpiry          string `koanf:"token_expiry"`
	InitialAdminPassword string `koanf:"initial_admin_password"`
	CookieDomain         string `koanf:"cookie_domain"`
	CookieSecure         bool   `koanf:"cookie_secure"`
	CookieSameSite       string `koanf:"cookie_same_site"`
	CookieMaxAge         string `koanf:"cookie_max_age"`
	// PasswordPolicy is the admin-tunable strength policy for user passwords
	// (register / change / reset paths all enforce it). Defaults are seeded
	// before the YAML load, so a config that sets only one knob keeps the
	// documented defaults for the rest, see authDefaults.
	PasswordPolicy PasswordPolicyConfig `koanf:"password_policy"`
	// Lockout is the failed-login lockout policy (see LockoutConfig). Same
	// partial-override semantics as PasswordPolicy.
	Lockout LockoutConfig `koanf:"lockout"`
}

// LockoutConfig tunes the account lockout on consecutive failed logins.
// Defaults reproduce the historical hardcoded behavior (5 attempts,
// 30 minutes). lock_minutes <= 0 also falls back to 30 at use time.
// JSON tags serve the settings-center overlay (system_settings stores these
// structs as JSON; the API is snake_case like everywhere else).
type LockoutConfig struct {
	MaxFailedAttempts int `koanf:"max_failed_attempts" json:"max_failed_attempts"`
	LockMinutes       int `koanf:"lock_minutes" json:"lock_minutes"`
}

// PasswordPolicyConfig mirrors the checks of the (formerly hardcoded)
// validatePassword in internal/service. Booleans turn individual character
// class requirements off; min_length floors the length check. The
// must-not-equal-username rule is always on (it is not a strength knob).
// JSON tags serve the settings-center overlay (system_settings stores these
// structs as JSON; the API is snake_case like everywhere else).
type PasswordPolicyConfig struct {
	MinLength        int  `koanf:"min_length" json:"min_length"`
	RequireUppercase bool `koanf:"require_uppercase" json:"require_uppercase"`
	RequireLowercase bool `koanf:"require_lowercase" json:"require_lowercase"`
	RequireDigit     bool `koanf:"require_digit" json:"require_digit"`
	RequireSpecial   bool `koanf:"require_special" json:"require_special"`
}

// passwordPolicyDefaults seeds koanf BEFORE the YAML load so a partial
// `auth.password_policy` block overrides only the keys it names (koanf merge
// semantics) instead of zeroing the rest. Default is length-only (min 8):
// mandatory character classes kept tripping up the home/SOHO audience, and
// the first-run seed path does not depend on policy anyway (SeedAdmin
// bypasses validation). The rules remain fully configurable, YAML here, or
// at runtime via the settings center (PUT /api/v1/settings/auth →
// system_settings overlay).
// Nested-map form (not flat dot keys): koanf treats dot keys from a raw
// provider map as literal key names, which would never reach the struct.
var authDefaults = map[string]interface{}{
	"auth": map[string]interface{}{
		"password_policy": map[string]interface{}{
			"min_length":        8,
			"require_uppercase": false,
			"require_lowercase": false,
			"require_digit":     false,
			"require_special":   false,
		},
		"lockout": map[string]interface{}{
			"max_failed_attempts": 5,
			"lock_minutes":        30,
		},
	},
}

// announceDefaults seeds the announce block (#729) ON by default: the Scout
// app shows nothing it cannot find, so announcing is what makes the instance
// appear. A deployment's yaml omits the block entirely (the #727 upgrade
// path) and still gets announcing; explicit keys (including enabled: false)
// override per key.
var announceDefaults = map[string]interface{}{
	"announce": map[string]interface{}{
		"enabled":  true,
		"mdns":     true,
		"udp":      true,
		"udp_port": 49091,
	},
}

type HeartbeatConfig struct {
	DefaultInterval int `koanf:"default_interval"`
	Timeout         int `koanf:"timeout"`
	RetentionDays   int `koanf:"retention_days"`
	// TickIntervalSeconds is the cadence of the heartbeat probing loop in
	// seconds (default 30). The loop polls every device whose heartbeat config
	// is due and writes verdicts to the in-memory status cache. Distinct from
	// DefaultInterval (which is the per-device probe interval stored in
	// heartbeat_configs.interval_seconds and feeds the isDue window), that
	// value is also defaulted to TickIntervalSeconds when 0, so out of the box
	// a device is probed once per tick. Operators with large fleets or tight
	// RTT budgets can lower the tick for faster liveness detection or raise it
	// to reduce probe load. 0 means "use the default" (30s).
	TickIntervalSeconds int `koanf:"tick_interval_seconds"`
	// OfflineThreshold is the number of consecutive probe failures before a
	// device flips to "offline" (default 5). Together with scanner.lost_threshold
	// it defines the full death-detection behavior: this knob is the
	// heartbeat-side (probe-based) sensitivity, lost_threshold is the scan-side
	// (absence-based) sensitivity. Lower = more responsive but more flap-prone;
	// higher = more stable but slower to declare dead. 0 means "use the default".
	OfflineThreshold int `koanf:"offline_threshold"`
	// OfflineBackoffTicks throttles probing of devices already marked offline.
	// A value of N means an offline device is probed once every N ticks instead
	// of every tick (default 10 → on a 30s ticker that's ~5min between probes
	// for known-dead hosts vs 30s for live ones). This stops the steady write
	// of timeout rows into heartbeat_results for devices that won't answer
	// (the test env had 81 offline devices still probed every 30s). A scan that
	// revives a host clears its failure count + flips status back to online, so
	// backoff never delays real recovery detection. 0 disables backoff (probe
	// every tick, the old behavior).
	OfflineBackoffTicks int `koanf:"offline_backoff_ticks"`
}

type PrometheusConfig struct {
	Enabled     bool   `koanf:"enabled"`
	MetricsPath string `koanf:"metrics_path"`
}

type DashboardConfig struct {
	DataSourceType string `koanf:"data_source_type"`
	PrometheusURL  string `koanf:"prometheus_url"`
}

type StorageConfig struct {
	UploadPath  string `koanf:"upload_path"`
	MaxFileSize int64  `koanf:"max_file_size"`
}

type LogConfig struct {
	Level  string `koanf:"level"`
	Format string `koanf:"format"`
}

type CORSConfig struct {
	AllowedOrigins []string `koanf:"allowed_origins"`
}

type RateLimitConfig struct {
	LoginPerMinute  float64 `koanf:"login_per_minute"`
	GlobalPerMinute float64 `koanf:"global_per_minute"`
	ScanPerMinute   float64 `koanf:"scan_per_minute"`
}

type SMTPConfig struct {
	Host        string `koanf:"host"`
	Port        int    `koanf:"port"`
	Username    string `koanf:"username"`
	Password    string `koanf:"password"`
	FromAddress string `koanf:"from_address"`
}

// ScannerConfig and its sub-types (RouterARPConfig, RDNSConfig, MDNSConfig,
// ARPScanConfig, EBPFConfig, DiscoveryConfig, PipelineDefaultsConfig, etc.)
// live in scanner_config.go, extracted to keep this file manageable. (#160)

// mapProvider adapts a flat map[string]interface{} (dot-delimited keys) to
// the koanf Provider interface, so defaults can be seeded without pulling an
// extra koanf provider module into go.mod.
type mapProvider map[string]interface{}

func (m mapProvider) ReadBytes() ([]byte, error) {
	return nil, fmt.Errorf("mapProvider: bytes not supported")
}
func (m mapProvider) Read() (map[string]any, error) {
	return m, nil
}

// Load reads configuration from a YAML file and overrides with environment variables.
func Load(configPath string) (*Config, error) {
	k := koanf.New(".")

	// Seed defaults first: later loads (YAML/env) override only the keys they
	// actually name, so partial blocks don't zero out unmentioned fields.
	if err := k.Load(mapProvider(authDefaults), nil); err != nil {
		return nil, err
	}
	if err := k.Load(mapProvider(announceDefaults), nil); err != nil {
		return nil, err
	}

	// Load YAML file
	if configPath != "" {
		if err := k.Load(file.Provider(configPath), yaml.Parser()); err != nil {
			return nil, err
		}
	}

	// Load env vars with MIBEE_ prefix. The transform resolves against the
	// exact env-name → key table derived from the Config struct first, so
	// keys with underscores in a segment (auth.initial_admin_password ←
	// MIBEE_AUTH_INITIAL_ADMIN_PASSWORD) land correctly (#331); vars matching
	// no known key keep the legacy blind underscore→dot split.
	exactKeys := envKeyMap("MIBEE_")
	if err := k.Load(env.Provider("MIBEE_", ".", func(s string) string {
		if key, ok := exactKeys[s]; ok {
			return key
		}
		return strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(s, "MIBEE_")), "_", ".")
	}), nil); err != nil {
		return nil, err
	}

	// Unmarshal into Config
	var cfg Config
	if err := k.Unmarshal("", &cfg); err != nil {
		return nil, err
	}
	// STEWARD_LISTEN_HOST pins the bind host (fnOS install wizard: 0.0.0.0 by
	// default, :: only when public IPv6 is explicitly enabled). Env wins over
	// the config file so upgrading an existing package picks up the toggle.
	if host := ListenHost(); host != "" {
		cfg.Server.Host = host
	}

	// Apply retention defaults (and the scanner.retention_days back-compat
	// fallback for scan_results) before validation.
	normalizeRetention(&cfg)
	normalizeArchive(&cfg)
	// Apply passive-discovery defaults (interval, trigger_identify, per-source
	// toggles). Done before validation so the service sees a fully-populated cfg.
	normalizeDiscovery(&cfg)
	normalizeRBAC(&cfg)
	normalizeProbe(&cfg)
	NormalizeCopilot(&cfg.Copilot)
	normalizeWake(&cfg)
	// agent_fleet.offline_threshold_minutes: 0 = the documented default (10).
	if cfg.AgentFleet.OfflineThresholdMinutes == 0 {
		cfg.AgentFleet.OfflineThresholdMinutes = 10
	}
	// notify.retry_window_minutes: 0 = the documented default (30); negative
	// disables the delayed-retry window (#633).
	if cfg.Notify.RetryWindowMinutes == 0 {
		cfg.Notify.RetryWindowMinutes = 30
	} else if cfg.Notify.RetryWindowMinutes < 0 {
		cfg.Notify.RetryWindowMinutes = 0
	}

	// Validate
	if err := Validate(&cfg); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// normalizeRetention fills in default retention windows for any field left at
// 0 by the config. A 0 in the YAML means "use the default", NOT "keep forever"
// - these detail tables are never meant to be retained indefinitely.
//
// Back-compat: the legacy scanner.retention_days (and heartbeat.retention_days)
// settings still drive their respective tables if the new retention.* key isn't
// set, so existing deployments keep their configured behavior on upgrade.
func normalizeRetention(cfg *Config) {
	r := &cfg.Retention
	if r.HeartbeatResultsDays <= 0 {
		// Fall back to legacy heartbeat.retention_days if set, else default 7.
		if cfg.Heartbeat.RetentionDays > 0 {
			r.HeartbeatResultsDays = cfg.Heartbeat.RetentionDays
		} else {
			r.HeartbeatResultsDays = 7
		}
	}
	if r.DeviceLivenessDays <= 0 {
		// Mirror heartbeat_results: the liveness series needs to cover the
		// longest multi-period window the change engine queries (24h trend), so
		// 7d is plenty. Default to the heartbeat window when unset.
		r.DeviceLivenessDays = r.HeartbeatResultsDays
	}
	if r.ScanResultsDays <= 0 {
		// Fall back to legacy scanner.retention_days if set, else default 30.
		if cfg.Scanner.RetentionDays > 0 {
			r.ScanResultsDays = cfg.Scanner.RetentionDays
		} else {
			r.ScanResultsDays = 30
		}
	}
	if r.ScanTaskRunsDays <= 0 {
		r.ScanTaskRunsDays = 30
	}
	if r.AuditLogsDays <= 0 {
		r.AuditLogsDays = 90
	}
	if r.NotificationLogDays <= 0 {
		r.NotificationLogDays = 30
	}
	if r.ServiceEvidenceDays <= 0 {
		r.ServiceEvidenceDays = 14
	}
	if r.ChangeLogDays <= 0 {
		r.ChangeLogDays = 30
	}
	if r.DeviceNeighborsDays <= 0 {
		r.DeviceNeighborsDays = 90
	}
	if r.DeviceSpeaksDays <= 0 {
		r.DeviceSpeaksDays = 30
	}
	if r.HostServicesDays <= 0 {
		r.HostServicesDays = 30
	}
	if r.HostTLSCertsDays <= 0 {
		r.HostTLSCertsDays = 30
	}
	if r.ProbeResultsDays <= 0 {
		r.ProbeResultsDays = 30
	}
	if r.ProbeExtDays <= 0 {
		r.ProbeExtDays = 30
	}
	if r.ProbePhasesDays <= 0 {
		r.ProbePhasesDays = 7
	}
	if r.VantageHostnetDays <= 0 {
		r.VantageHostnetDays = 7
	}
	if r.AgentCommandsDays <= 0 {
		r.AgentCommandsDays = 7
	}
	if r.SweepIntervalHours <= 0 {
		r.SweepIntervalHours = 6
	}
	if r.BatchSize <= 0 {
		r.BatchSize = 5000
	}
}

// normalizeArchive fills the asset-archive engine defaults (#663): 7d offline
// threshold, 60min continuous-online restore, 60s engine tick. Same zero-value
// convention as normalizeRetention: 0 means "use the default", never "disabled".
func normalizeArchive(cfg *Config) {
	a := &cfg.Archive
	if a.OfflineDays <= 0 {
		a.OfflineDays = 7
	}
	if a.RestoreOnlineMinutes <= 0 {
		a.RestoreOnlineMinutes = 60
	}
	if a.SweepIntervalSeconds <= 0 {
		a.SweepIntervalSeconds = 60
	}
	if a.Smart.MinHistoryDays <= 0 {
		a.Smart.MinHistoryDays = 60
	}
	if a.Smart.MaxThresholdDays <= 0 {
		a.Smart.MaxThresholdDays = 30
	}
}

// normalizeDiscovery fills in passive-discovery defaults for any field left at
// its zero value. Only Interval is normalized here (0 → 60s). The boolean
// fields (Enabled, TriggerIdentify, the per-source toggles) keep their Go zero
// value (false) when unset, so the recommended defaults are visible through
// configs/config.example.yaml rather than silently applied, this respects a
// user's explicit `false` instead of clobbering it.
func normalizeDiscovery(cfg *Config) {
	d := &cfg.Scanner.Discovery
	if !d.Enabled {
		return
	}
	if d.Interval <= 0 {
		d.Interval = 60
	}
}

// normalizeRBAC canonicalizes rbac.scope_default. Empty or unrecognized values
// fall back to "open", the non-lockout, backward-compatible default (a non-admin
// with no grants sees every network, preserving existing single-team installs).
// The canonical string values mirror domain.ScopeModeOpen/Closed (source of
// truth); config keeps to raw strings to avoid a config→domain dependency.
func normalizeRBAC(cfg *Config) {
	switch strings.ToLower(cfg.RBAC.ScopeDefault) {
	case "open", "closed":
		cfg.RBAC.ScopeDefault = strings.ToLower(cfg.RBAC.ScopeDefault)
	default:
		cfg.RBAC.ScopeDefault = "open"
	}
}

// isPlaceholderSecret catches the public examples shipped in templates and
// docs. A length check alone is not enough: several placeholders are longer
// than 32 characters and would otherwise become valid signing keys or admin
// passwords on a forgetful first deploy. Matching is deliberately limited to
// known template markers rather than generic words such as "secret" so real
// random values are not rejected.
func isPlaceholderSecret(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	if strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">") {
		return true
	}
	compact := strings.NewReplacer("_", "-", " ", "").Replace(v)
	for _, marker := range []string{
		"change-this", "changeme", "change-me",
		"replace-this", "replaceme", "replace-me",
		"your-secret", "your-password", "your-strong",
		"placeholder", "example-secret",
	} {
		if strings.Contains(compact, marker) {
			return true
		}
	}
	return false
}

// normalizeWake fills the documented wake defaults. Zero means "use the
// default", never "disabled" (Enabled is the only off switch).
func normalizeWake(cfg *Config) {
	w := &cfg.Wake
	if w.DefaultPort <= 0 {
		w.DefaultPort = 9
	}
	if w.Repeat <= 0 {
		w.Repeat = 3
	}
	if w.CooldownSeconds <= 0 {
		w.CooldownSeconds = 30
	}
	if w.VerifyTimeoutSeconds <= 0 {
		w.VerifyTimeoutSeconds = 300
	}
	if w.AgentStaleSeconds <= 0 {
		w.AgentStaleSeconds = 300
	}
}

// validateWake rejects nonsensical wake tuning. The ranges are intentionally
// tight: these knobs gate network actions, not display preferences.
func validateWake(cfg *Config) error {
	w := cfg.Wake
	// Zero means "use the normalized default" (Validate is also called on a
	// bare Config in tests and a few call sites before Load's normalize pass).
	if w.DefaultPort != 0 && (w.DefaultPort < 1 || w.DefaultPort > 65535) {
		return fmt.Errorf("wake.default_port must be between 1 and 65535")
	}
	if w.Repeat != 0 && (w.Repeat < 1 || w.Repeat > 10) {
		return fmt.Errorf("wake.repeat must be between 1 and 10")
	}
	if w.CooldownSeconds < 0 || w.CooldownSeconds > 3600 {
		return fmt.Errorf("wake.cooldown_seconds must be between 0 and 3600")
	}
	if w.VerifyTimeoutSeconds != 0 && (w.VerifyTimeoutSeconds < 10 || w.VerifyTimeoutSeconds > 3600) {
		return fmt.Errorf("wake.verify_timeout_seconds must be between 10 and 3600")
	}
	if w.AgentStaleSeconds != 0 && (w.AgentStaleSeconds < 30 || w.AgentStaleSeconds > 3600) {
		return fmt.Errorf("wake.agent_stale_seconds must be between 30 and 3600")
	}
	return nil
}

// Validate checks the configuration for errors.
func Validate(cfg *Config) error {
	if err := ValidateCopilot(cfg.Copilot); err != nil {
		return err
	}
	// Agent mode (center URL set) doesn't serve users/SPA, so it has no JWT,
	// no admin seed, no auth cookie surface. Validate the agent-specific bits
	// instead and skip the center-only checks below.
	if cfg.Center.URL != "" {
		if cfg.Copilot.Enabled {
			return errors.New("copilot.enabled is not supported in agent mode")
		}
		if cfg.Center.AuthToken == "" {
			return errors.New("center.auth_token is required in agent mode (mint one on the center via POST /api/v1/agents/tokens)")
		}
		if cfg.Network.Name == "" {
			return errors.New("network.name is required in agent mode (must match the network the token is bound to)")
		}
		return nil
	}

	// Center / standalone mode: validate JWT secret
	if cfg.Auth.JWTSecret == "" {
		return errors.New("auth.jwt_secret is required")
	}
	if len(cfg.Auth.JWTSecret) < 32 {
		return errors.New("auth.jwt_secret must be at least 32 characters long")
	}
	if isPlaceholderSecret(cfg.Auth.JWTSecret) {
		return errors.New("auth.jwt_secret must be changed from the template placeholder to a random secret")
	}
	if cfg.Auth.InitialAdminPassword != "" && isPlaceholderSecret(cfg.Auth.InitialAdminPassword) {
		return errors.New("auth.initial_admin_password must be changed from the template placeholder (or left empty for browser first-run setup)")
	}

	// Validation warnings for insecure configurations
	if !cfg.Auth.CookieSecure {
		fmt.Fprintf(os.Stderr, "WARNING: auth.cookie_secure is false: cookies will be sent over HTTP. Set true for production.\n")
	}
	// frame_ancestors entries are spliced into the CSP header verbatim: a
	// semicolon or whitespace would end the frame-ancestors directive and
	// inject other CSP directives, so reject instead of guessing.
	for _, src := range cfg.Server.FrameAncestors {
		if src == "" || strings.ContainsAny(src, "; \t\r\n") {
			return fmt.Errorf("server.frame_ancestors entry %q is not a single CSP source", src)
		}
	}
	// public_url is used verbatim as the base of absolute self-URLs: a value
	// without scheme/host would produce a broken (or attacker-chosen)
	// redirect target.
	if pu := cfg.Server.PublicURL; pu != "" {
		u, err := url.Parse(pu)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("server.public_url %q must be an absolute http(s) URL", pu)
		}
	}
	for _, origin := range cfg.CORS.AllowedOrigins {
		if strings.Contains(origin, "localhost") || strings.Contains(origin, "127.0.0.1") {
			fmt.Fprintf(os.Stderr, "WARNING: CORS allowed_origins contains localhost (%s): remove for production.\n", origin)
		}
	}

	// security.master_key protects SNMPv3 USM passphrases at rest. It is
	// OPTIONAL (so existing deployments keep working for v1/v2c) but MUST be
	// exactly 32 bytes when set, a short key would silently weaken the
	// encryption, and internal/crypto.NewCipher rejects anything other than 32.
	// We warn here rather than fail so a config without v3 credentials isn't
	// blocked at startup; the hard error appears at first v3 credential use.
	if cfg.Security.MasterKey != "" && len(cfg.Security.MasterKey) != 32 {
		fmt.Fprintf(os.Stderr,
			"WARNING: security.master_key must be exactly 32 bytes long (got %d). "+
				"SNMPv3 credential storage will be unavailable until it is corrected.\n",
			len(cfg.Security.MasterKey))
	}
	if cfg.Security.MasterKey == "" {
		fmt.Fprintf(os.Stderr, "NOTE: security.master_key is not set: SNMPv3 credential storage disabled (v1/v2c scans unaffected). Set it to a 32-byte value to enable v3.\n")
	}

	if err := validateProbe(cfg); err != nil {
		return err
	}
	if err := validateWake(cfg); err != nil {
		return err
	}
	if m := cfg.AgentFleet.OfflineThresholdMinutes; m < 0 || m > 1440 {
		return fmt.Errorf("agent_fleet.offline_threshold_minutes must be between 1 and 1440")
	}
	if m := cfg.Notify.RetryWindowMinutes; m > 1440 {
		return fmt.Errorf("notify.retry_window_minutes must be at most 1440")
	}

	return nil
}

// SNMPTrapConfig configures the SNMP trap receiver (#509). Community is the
// v2c community traps must carry; v3 traps (USM) are the designed follow-up
// and deliberately have no keys here yet. Bind ":162" needs root or
// AmbientCapabilities=CAP_NET_BIND_SERVICE under systemd; a high port
// (e.g. ":1162") works unprivileged with matching sender configuration.
type SNMPTrapConfig struct {
	Enabled   bool   `koanf:"enabled"`
	Bind      string `koanf:"bind"`
	Community string `koanf:"community"`
}

// AnnounceConfig controls LAN self-announcement (#729, Scout docs/02 §8):
// the ecosystem service discovery trio so the Scout app's one-shot LAN scan
// recognizes this instance (type=steward) instead of requiring a hand-typed
// address. All three surfaces (mDNS, well-known endpoint, UDP responder)
// hang off one Enabled switch; sub-switches allow partial shutdown. The
// published data is deliberately minimal (a stable ID, the instance name,
// the API port) — same disclosure posture as /health. The yaml key is
// "announce" (Go type AnnounceConfig) to stay unambiguous next to
// scanner.discovery, which is the opposite direction (this instance
// discovering OTHERS).
type AnnounceConfig struct {
	// Enabled is the master switch, default ON (seeded in discoveryDefaults):
	// discovery is what makes the instance visible to the Scout app, and a
	// false here also unregisters the well-known HTTP endpoint (404).
	Enabled bool `koanf:"enabled"`
	// Name is the announced instance name (mDNS instance label + TXT name +
	// well-known "name"). Empty = OS hostname. Trimmed before use.
	Name string `koanf:"name"`
	// MDNS toggles the _mibee-steward._tcp advertisement (the App's primary
	// discovery path; 5353/udp multicast, coexists with avahi/umdns).
	MDNS bool `koanf:"mdns"`
	// UDP toggles the discovery responder (the App's fallback path for
	// multicast-restricted Wi-Fi). It answers the shared MIBEE-NVR-DISCv1?
	// probe frame with a type=steward payload.
	UDP bool `koanf:"udp"`
	// UDPPort is the steward discovery port, default 49091 (adjacent to the
	// NVR's 49090 so the MiBee services form a port group; the Scout docs/02
	// §8.3 registry confirmation for this number is tracked in #729 — until
	// then it is our proposal, changeable per-deployment).
	UDPPort int `koanf:"udp_port"`
	// TLS is the announced scheme hint (mDNS TXT tls= / UDP "tls"): whether
	// clients should talk https to the API port. The binary itself serves
	// plain HTTP; set true only when a TLS-terminating reverse proxy fronts
	// the SAME port mapping clients discover.
	TLS bool `koanf:"tls"`
}

// ListenWatchConfig controls the listen-table diff source (#500).
type ListenWatchConfig struct {
	Enabled bool `koanf:"enabled"`
	// IntervalSeconds is the poll cadence; <= 0 = 15s.
	IntervalSeconds int `koanf:"interval"`
	// DeviceIP optionally binds the emitted events to that device's
	// change_log entity (rules scoped to that device then match); empty
	// leaves events unbound (global-scope rules still fire).
	DeviceIP string `koanf:"device_ip"`
}

// PeerConfig is the federated-peer reporter block (#379). The center embeds
// the reporter and ships its own network's device portraits to a peer center
// using the agent-report protocol; the peer's networks row must exist and a
// peer token minted there (POST /agents/tokens binds the network and stamps
// networks.agent_id, which also arms the peer's read-only fence).
type PeerConfig struct {
	Enabled   bool   `koanf:"enabled"`
	CenterURL string `koanf:"center_url"`
	// AuthToken is the peer bearer token minted ON THE PEER center.
	AuthToken string `koanf:"auth_token"`
	// AgentID is the advisory label the peer sees in its fleet view.
	AgentID string `koanf:"agent_id"`
	// NetworkCIDR overrides the reported cidr (defaults to network.cidr).
	NetworkCIDR string `koanf:"network_cidr"`
	// FlushInterval is the max interval between report flushes (seconds).
	FlushInterval int `koanf:"flush_interval"`
}
