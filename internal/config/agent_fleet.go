// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package config

import (
	"fmt"
	"strings"

	"mibee-steward/internal/version"
)

// AgentUpdatePolicy is the web-editable subset of the agent update config
// persisted in the settings overlay under agent_fleet.update_policy. It
// overrides the YAML agent_fleet.min_agent_version and agent_fleet.update
// desired_version/batch_size/auto_converge values at runtime.
type AgentUpdatePolicy struct {
	DesiredVersion  string `json:"desired_version" koanf:"desired_version"`
	MinAgentVersion string `json:"min_agent_version" koanf:"min_agent_version"`
	BatchSize       int    `json:"batch_size" koanf:"batch_size"`
	AutoConverge    bool   `json:"auto_converge" koanf:"auto_converge"`
}

// Normalize canonicalizes versions and fills the batch-size default.
func (p *AgentUpdatePolicy) Normalize() {
	p.DesiredVersion = version.Normalize(p.DesiredVersion)
	p.MinAgentVersion = version.Normalize(p.MinAgentVersion)
	if p.BatchSize == 0 {
		p.BatchSize = 1
	}
}

// Validate checks the policy's semantic version and batch bounds.
func (p AgentUpdatePolicy) Validate() error {
	if p.DesiredVersion != "" && !version.Valid(p.DesiredVersion) {
		return fmt.Errorf("desired_version %q is not a valid semantic version", p.DesiredVersion)
	}
	if p.MinAgentVersion != "" && !version.Valid(p.MinAgentVersion) {
		return fmt.Errorf("min_agent_version %q is not a valid semantic version", p.MinAgentVersion)
	}
	if p.BatchSize < 1 || p.BatchSize > 100 {
		return fmt.Errorf("batch_size must be between 1 and 100")
	}
	if p.AutoConverge && p.DesiredVersion == "" {
		return fmt.Errorf("auto_converge requires desired_version")
	}
	return nil
}

// AgentFleetPolicyFromConfig derives the effective base policy from YAML.
func AgentFleetPolicyFromConfig(cfg *Config) AgentUpdatePolicy {
	if cfg == nil {
		p := AgentUpdatePolicy{BatchSize: 1}
		return p
	}
	p := AgentUpdatePolicy{
		DesiredVersion:  cfg.AgentFleet.Update.DesiredVersion,
		MinAgentVersion: cfg.AgentFleet.MinAgentVersion,
		BatchSize:       cfg.AgentFleet.Update.BatchSize,
		AutoConverge:    cfg.AgentFleet.Update.AutoConverge,
	}
	p.Normalize()
	return p
}

// normalizeAgentFleet canonicalizes optional version fields and fills the
// batch-size default. Validation runs afterward in Validate.
func normalizeAgentFleet(cfg *Config) {
	fleet := &cfg.AgentFleet
	fleet.MinAgentVersion = version.Normalize(fleet.MinAgentVersion)
	fleet.Update.DesiredVersion = version.Normalize(fleet.Update.DesiredVersion)
	if fleet.Update.BatchSize == 0 {
		fleet.Update.BatchSize = 1
	}
	keys := make([]string, 0, len(fleet.Update.ManifestPublicKeys))
	for _, k := range fleet.Update.ManifestPublicKeys {
		if s := strings.TrimSpace(k); s != "" {
			keys = append(keys, s)
		}
	}
	fleet.Update.ManifestPublicKeys = keys
}

func splitKeyList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
