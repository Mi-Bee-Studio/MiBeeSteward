// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package config

import (
	"fmt"
	"strings"
)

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
// threshold (1d for MAC-less provisional rows), 60min continuous-online
// restore, 60s engine tick. Same zero-value convention as normalizeRetention:
// 0 means "use the default", never "disabled".
func normalizeArchive(cfg *Config) {
	a := &cfg.Archive
	if a.OfflineDays <= 0 {
		a.OfflineDays = 7
	}
	if a.OfflineDaysNoMAC <= 0 {
		a.OfflineDaysNoMAC = 1
	}
	if a.OfflineDaysNoMAC > a.OfflineDays {
		a.OfflineDaysNoMAC = a.OfflineDays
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
	// Seed TTL: one scan cadence + the discovery poll. Clamped to a sane floor
	// (30s) so a typo can never expire observations faster than a sweep runs.
	if d.SeedTTLSeconds <= 0 {
		d.SeedTTLSeconds = 600
	}
	if d.SeedTTLSeconds < 30 {
		d.SeedTTLSeconds = 30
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
