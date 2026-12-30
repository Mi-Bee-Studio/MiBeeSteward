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
	"os"
	"strings"
	"testing"
)

func TestAgentUpdatePolicyNormalizeAndValidate(t *testing.T) {
	p := AgentUpdatePolicy{DesiredVersion: "0.12.0", MinAgentVersion: "mibee-agent-rs/0.11.0"}
	p.Normalize()
	if p.DesiredVersion != "v0.12.0" || p.MinAgentVersion != "v0.11.0" || p.BatchSize != 1 {
		t.Fatalf("unexpected normalize: %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}

	// Empty desired/min is valid when auto_converge is off.
	empty := AgentUpdatePolicy{BatchSize: 1}
	if err := empty.Validate(); err != nil {
		t.Fatalf("empty policy rejected: %v", err)
	}

	cases := []struct {
		name string
		p    AgentUpdatePolicy
		want string
	}{
		{"bad desired", AgentUpdatePolicy{DesiredVersion: "nope", BatchSize: 1}, "desired_version"},
		{"bad min", AgentUpdatePolicy{MinAgentVersion: "1.x", BatchSize: 1}, "min_agent_version"},
		{"batch zero", AgentUpdatePolicy{BatchSize: 0}, "batch_size"},
		{"batch too big", AgentUpdatePolicy{BatchSize: 101}, "batch_size"},
		{"auto without desired", AgentUpdatePolicy{AutoConverge: true, BatchSize: 1}, "auto_converge requires desired_version"},
	}
	for _, tc := range cases {
		if err := tc.p.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: got %v, want error containing %q", tc.name, err, tc.want)
		}
	}
}

func TestAgentFleetPolicyFromConfig(t *testing.T) {
	if p := AgentFleetPolicyFromConfig(nil); p.BatchSize != 1 || p.DesiredVersion != "" {
		t.Fatalf("nil config policy = %+v", p)
	}
	cfg := &Config{AgentFleet: AgentFleetConfig{
		MinAgentVersion: "0.11.0",
		Update: AgentUpdateConfig{
			DesiredVersion: "0.12.0",
			BatchSize:      3,
			AutoConverge:   true,
		},
	}}
	p := AgentFleetPolicyFromConfig(cfg)
	if p.MinAgentVersion != "v0.11.0" || p.DesiredVersion != "v0.12.0" || p.BatchSize != 3 || !p.AutoConverge {
		t.Fatalf("policy from config = %+v", p)
	}
}

func TestLoadAgentFleetConfigAndEnv(t *testing.T) {
	yaml := writeConfigYAML(t)
	// Append agent_fleet YAML via a second temp file read/modify.
	raw, err := os.ReadFile(yaml)
	if err != nil {
		t.Fatal(err)
	}
	yaml = createTempConfig(t, string(raw)+`
agent_fleet:
  min_agent_version: "0.11.0"
  update:
    desired_version: "0.12.0"
    batch_size: 4
    auto_converge: true
    manifest_url: "https://releases.example/manifest.json"
    manifest_public_keys:
      - "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    cache_dir: "/tmp/agent-cache"
`)
	cfg, err := Load(yaml)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.AgentFleet.MinAgentVersion != "v0.11.0" {
		t.Fatalf("MinAgentVersion = %q", cfg.AgentFleet.MinAgentVersion)
	}
	if cfg.AgentFleet.Update.DesiredVersion != "v0.12.0" || cfg.AgentFleet.Update.BatchSize != 4 || !cfg.AgentFleet.Update.AutoConverge {
		t.Fatalf("Update = %+v", cfg.AgentFleet.Update)
	}
	if cfg.AgentFleet.Update.ManifestURL != "https://releases.example/manifest.json" {
		t.Fatalf("ManifestURL = %q", cfg.AgentFleet.Update.ManifestURL)
	}
	if len(cfg.AgentFleet.Update.ManifestPublicKeys) != 1 {
		t.Fatalf("ManifestPublicKeys = %v", cfg.AgentFleet.Update.ManifestPublicKeys)
	}
	if cfg.AgentFleet.Update.CacheDir != "/tmp/agent-cache" {
		t.Fatalf("CacheDir = %q", cfg.AgentFleet.Update.CacheDir)
	}

	// Defaults: batch size 1, offline threshold 10.
	cfgDefault, err := Load(writeConfigYAML(t))
	if err != nil {
		t.Fatalf("Load default failed: %v", err)
	}
	if cfgDefault.AgentFleet.Update.BatchSize != 1 || cfgDefault.AgentFleet.OfflineThresholdMinutes != 10 {
		t.Fatalf("defaults = %+v", cfgDefault.AgentFleet)
	}

	// Env overrides resolve through the exact env-key map.
	t.Setenv("MIBEE_AGENT_FLEET_MIN_AGENT_VERSION", "v0.13.0")
	t.Setenv("MIBEE_AGENT_FLEET_UPDATE_DESIRED_VERSION", "v0.14.0")
	t.Setenv("MIBEE_AGENT_FLEET_UPDATE_BATCH_SIZE", "2")
	t.Setenv("MIBEE_AGENT_FLEET_UPDATE_AUTO_CONVERGE", "true")
	t.Setenv("MIBEE_AGENT_FLEET_UPDATE_MANIFEST_PUBLIC_KEYS", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=,AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
	cfgEnv, err := Load(writeConfigYAML(t))
	if err != nil {
		t.Fatalf("Load env failed: %v", err)
	}
	if cfgEnv.AgentFleet.MinAgentVersion != "v0.13.0" {
		t.Fatalf("env MinAgentVersion = %q", cfgEnv.AgentFleet.MinAgentVersion)
	}
	if cfgEnv.AgentFleet.Update.DesiredVersion != "v0.14.0" || cfgEnv.AgentFleet.Update.BatchSize != 2 || !cfgEnv.AgentFleet.Update.AutoConverge {
		t.Fatalf("env Update = %+v", cfgEnv.AgentFleet.Update)
	}
	// Invalid key material is rejected at Load validation.
	if len(cfgEnv.AgentFleet.Update.ManifestPublicKeys) != 2 {
		t.Fatalf("env public keys = %v", cfgEnv.AgentFleet.Update.ManifestPublicKeys)
	}
}

func TestLoadAgentFleetValidationErrors(t *testing.T) {
	base := func(t *testing.T) string {
		raw, err := os.ReadFile(writeConfigYAML(t))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	cases := []struct {
		name string
		sect string
		want string
	}{
		{"bad min version", "agent_fleet:\n  min_agent_version: nope\n", "min_agent_version"},
		{"bad desired version", "agent_fleet:\n  update:\n    desired_version: nope\n", "desired_version"},
		{"bad batch", "agent_fleet:\n  update:\n    batch_size: 101\n", "batch_size"},
		{"negative batch", "agent_fleet:\n  update:\n    batch_size: -1\n", "batch_size"},
		{"bad manifest url", "agent_fleet:\n  update:\n    manifest_url: ftp://example/x\n", "manifest_url"},
		{"bad public key", "agent_fleet:\n  update:\n    manifest_public_keys: [\"notbase64!\"]\n", "manifest_public_keys"},
		{"negative offline", "agent_fleet:\n  offline_threshold_minutes: -1\n", "offline_threshold_minutes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := createTempConfig(t, base(t)+tc.sect)
			_, err := Load(path)
			if err == nil {
				t.Fatalf("expected error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestSplitKeyList(t *testing.T) {
	got := splitKeyList(" key1 , ,key2, key3 ")
	if len(got) != 3 || got[0] != "key1" || got[1] != "key2" || got[2] != "key3" {
		t.Fatalf("splitKeyList = %v", got)
	}
	if got := splitKeyList("   "); len(got) != 0 {
		t.Fatalf("blank splitKeyList = %v", got)
	}
}
