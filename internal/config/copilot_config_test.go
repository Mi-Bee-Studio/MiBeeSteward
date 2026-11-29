// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func enabledCopilot() CopilotConfig {
	return CopilotConfig{
		Enabled: true,
		Provider: CopilotProviderConfig{
			Type: "openai_compatible", BaseURL: "http://127.0.0.1:11434/v1", Model: "local-model",
		},
		TimeoutSeconds: 30, MaxConcurrency: 2, MaxInputTokens: 4000, MaxInputBytes: 24576,
		MaxOutputTokens: 800, MaxRequestsPerDay: 50, MaxTokensPerDay: 50000,
	}
}

func TestCopilotDefaultsAndDisabledValidation(t *testing.T) {
	var cfg CopilotConfig
	NormalizeCopilot(&cfg)
	require.False(t, cfg.Enabled)
	require.Equal(t, "openai_compatible", cfg.Provider.Type)
	require.Equal(t, "http://127.0.0.1:11434/v1", cfg.Provider.BaseURL)
	require.Equal(t, 30, cfg.TimeoutSeconds)
	require.NoError(t, ValidateCopilot(cfg), "disabled needs no model/key/network")
}

func TestCopilotProviderValidation(t *testing.T) {
	cfg := enabledCopilot()
	require.NoError(t, ValidateCopilot(cfg), "local compatible providers may omit a key")

	cfg.Provider.Type = "openai"
	cfg.Provider.BaseURL = "https://api.openai.com/v1"
	require.ErrorContains(t, ValidateCopilot(cfg), "api_key")
	cfg.Provider.APIKey = "secret"
	require.NoError(t, ValidateCopilot(cfg))

	cfg.Provider.BaseURL = "http://example.com/v1"
	require.ErrorContains(t, ValidateCopilot(cfg), "http only")
	cfg.Provider.BaseURL = "https://user:pass@example.com/v1"
	require.ErrorContains(t, ValidateCopilot(cfg), "userinfo")
	cfg.Provider.BaseURL = "https://example.com/v1?x=1"
	require.ErrorContains(t, ValidateCopilot(cfg), "query")
	cfg.Provider.BaseURL = "ftp://example.com/v1"
	require.ErrorContains(t, ValidateCopilot(cfg), "absolute http(s)")
	cfg.Provider.BaseURL = "https://example.com/v1"
	cfg.Provider.Type = "mystery"
	require.ErrorContains(t, ValidateCopilot(cfg), "provider.type")
}

func TestCopilotBoundsAndAgentMode(t *testing.T) {
	cfg := enabledCopilot()
	cfg.MaxConcurrency = 99
	require.ErrorContains(t, ValidateCopilot(cfg), "max_concurrency")
	cfg = enabledCopilot()
	cfg.Provider.Model = ""
	require.ErrorContains(t, ValidateCopilot(cfg), "model")

	root := &Config{Copilot: enabledCopilot(), Center: CenterConfig{URL: "https://center.example", AuthToken: "token"}, Network: NetworkConfig{Name: "lan"}}
	require.ErrorContains(t, Validate(root), "agent mode")
}

func TestCopilotEnvironmentKeyMapping(t *testing.T) {
	keys := envKeyMap("MIBEE_")
	require.Equal(t, "copilot.provider.api_key", keys["MIBEE_COPILOT_PROVIDER_API_KEY"])
	require.Equal(t, "copilot.provider.base_url", keys["MIBEE_COPILOT_PROVIDER_BASE_URL"])
}
