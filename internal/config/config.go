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

	"mibee-steward/internal/agentupdate"
	"mibee-steward/internal/version"
)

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
		// Public keys are a list; parse the env form manually after Unmarshal
		// (comma-separated base64) so mapstructure never sees a scalar where
		// the struct expects a slice.
		if s == "MIBEE_AGENT_FLEET_UPDATE_MANIFEST_PUBLIC_KEYS" || s == "MIBEE_AGENT_UPDATE_PUBLIC_KEYS" {
			return "agent_fleet.update.manifest_public_keys_env"
		}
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
	if raw := strings.TrimSpace(os.Getenv("MIBEE_AGENT_FLEET_UPDATE_MANIFEST_PUBLIC_KEYS")); raw != "" {
		cfg.AgentFleet.Update.ManifestPublicKeys = splitKeyList(raw)
	} else if raw := strings.TrimSpace(os.Getenv("MIBEE_AGENT_UPDATE_PUBLIC_KEYS")); raw != "" {
		cfg.AgentFleet.Update.ManifestPublicKeys = splitKeyList(raw)
	}
	normalizeAgentFleet(&cfg)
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
	if m := cfg.AgentFleet.MinAgentVersion; m != "" && !version.Valid(m) {
		return fmt.Errorf("agent_fleet.min_agent_version %q is not a valid semantic version", m)
	}
	if v := cfg.AgentFleet.Update.DesiredVersion; v != "" && !version.Valid(v) {
		return fmt.Errorf("agent_fleet.update.desired_version %q is not a valid semantic version", v)
	}
	// agent_fleet.update.batch_size: 0 = the documented default (1) before normalization.
	if b := cfg.AgentFleet.Update.BatchSize; b < 0 || b > 100 {
		return fmt.Errorf("agent_fleet.update.batch_size must be between 1 and 100")
	}
	if u := cfg.AgentFleet.Update.ManifestURL; u != "" {
		parsed, perr := url.Parse(u)
		if perr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("agent_fleet.update.manifest_url must be an http(s) URL")
		}
	}
	if _, err := agentupdate.ParsePublicKeys(cfg.AgentFleet.Update.ManifestPublicKeys); err != nil {
		return fmt.Errorf("agent_fleet.update.manifest_public_keys: %w", err)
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
