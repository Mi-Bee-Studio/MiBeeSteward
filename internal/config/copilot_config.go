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
	"fmt"
	"net"
	"net/url"
	"strings"
)

// CopilotConfig is the optional AI Copilot block (#788). It is deliberately
// default-off: an absent block performs no provider initialization, starts no
// worker and makes no outbound request. AI is advisory only; the deterministic
// diagnosis/identity services remain authoritative.
type CopilotConfig struct {
	Enabled  bool                  `koanf:"enabled"`
	Provider CopilotProviderConfig `koanf:"provider"`
	// TimeoutSeconds covers queue wait plus the provider request.
	TimeoutSeconds int `koanf:"timeout_seconds"`
	// MaxConcurrency bounds simultaneous provider calls.
	MaxConcurrency int `koanf:"max_concurrency"`
	// Input ceilings apply to the canonical pseudonymized evidence payload.
	MaxInputTokens  int `koanf:"max_input_tokens"`
	MaxInputBytes   int `koanf:"max_input_bytes"`
	MaxOutputTokens int `koanf:"max_output_tokens"`
	// Durable UTC-day budgets. Tokens are the portable cost guardrail because
	// OpenAI-compatible providers do not share universal pricing.
	MaxRequestsPerDay int `koanf:"max_requests_per_day"`
	MaxTokensPerDay   int `koanf:"max_tokens_per_day"`
}

// CopilotProviderConfig selects a cloud OpenAI endpoint or a local/private
// OpenAI-compatible endpoint. APIKey is read from YAML/env only; it is never
// stored in the settings overlay or returned by the API.
type CopilotProviderConfig struct {
	Type    string `koanf:"type"`
	BaseURL string `koanf:"base_url"`
	Model   string `koanf:"model"`
	APIKey  string `koanf:"api_key"`
}

// CopilotPolicy is the web-editable, secret-free settings overlay. Applying it
// preserves the YAML/env API key. A full policy replaces the previous overlay.
type CopilotPolicy struct {
	Enabled           bool   `json:"enabled"`
	ProviderType      string `json:"provider_type"`
	ProviderBaseURL   string `json:"provider_base_url"`
	ProviderModel     string `json:"provider_model"`
	TimeoutSeconds    int    `json:"timeout_seconds"`
	MaxConcurrency    int    `json:"max_concurrency"`
	MaxInputTokens    int    `json:"max_input_tokens"`
	MaxInputBytes     int    `json:"max_input_bytes"`
	MaxOutputTokens   int    `json:"max_output_tokens"`
	MaxRequestsPerDay int    `json:"max_requests_per_day"`
	MaxTokensPerDay   int    `json:"max_tokens_per_day"`
}

// Apply overlays secret-free policy fields while retaining the configured key.
func (p CopilotPolicy) Apply(cfg CopilotConfig) CopilotConfig {
	cfg.Enabled = p.Enabled
	cfg.Provider.Type = p.ProviderType
	cfg.Provider.BaseURL = p.ProviderBaseURL
	cfg.Provider.Model = p.ProviderModel
	cfg.TimeoutSeconds = p.TimeoutSeconds
	cfg.MaxConcurrency = p.MaxConcurrency
	cfg.MaxInputTokens = p.MaxInputTokens
	cfg.MaxInputBytes = p.MaxInputBytes
	cfg.MaxOutputTokens = p.MaxOutputTokens
	cfg.MaxRequestsPerDay = p.MaxRequestsPerDay
	cfg.MaxTokensPerDay = p.MaxTokensPerDay
	NormalizeCopilot(&cfg)
	return cfg
}

// NormalizeCopilot fills zero-valued defaults. Negative values are retained so
// validation rejects them instead of silently turning a typo into a default.
func NormalizeCopilot(cfg *CopilotConfig) {
	p := &cfg.Provider
	p.Type = strings.ToLower(strings.TrimSpace(p.Type))
	if p.Type == "" {
		p.Type = "openai_compatible"
	}
	p.BaseURL = strings.TrimSpace(p.BaseURL)
	p.Model = strings.TrimSpace(p.Model)
	p.APIKey = strings.TrimSpace(p.APIKey)
	if p.BaseURL == "" {
		switch p.Type {
		case "openai":
			p.BaseURL = "https://api.openai.com/v1"
		case "openai_compatible":
			p.BaseURL = "http://127.0.0.1:11434/v1"
		}
	}
	if cfg.TimeoutSeconds == 0 {
		cfg.TimeoutSeconds = 30
	}
	if cfg.MaxConcurrency == 0 {
		cfg.MaxConcurrency = 2
	}
	if cfg.MaxInputTokens == 0 {
		cfg.MaxInputTokens = 4000
	}
	if cfg.MaxInputBytes == 0 {
		cfg.MaxInputBytes = 24576
	}
	if cfg.MaxOutputTokens == 0 {
		cfg.MaxOutputTokens = 800
	}
	if cfg.MaxRequestsPerDay == 0 {
		cfg.MaxRequestsPerDay = 50
	}
	if cfg.MaxTokensPerDay == 0 {
		cfg.MaxTokensPerDay = 50000
	}
}

// ValidateCopilot validates the block without requiring secrets while disabled.
func ValidateCopilot(cfg CopilotConfig) error {
	if !cfg.Enabled {
		return nil
	}
	switch cfg.Provider.Type {
	case "openai", "openai_compatible":
	default:
		return fmt.Errorf("copilot.provider.type must be openai or openai_compatible")
	}
	if cfg.Provider.Model == "" {
		return fmt.Errorf("copilot.provider.model is required when copilot is enabled")
	}
	if cfg.Provider.Type == "openai" && cfg.Provider.APIKey == "" {
		return fmt.Errorf("copilot.provider.api_key is required for the openai provider")
	}
	if err := validateCopilotBaseURL(cfg.Provider.BaseURL); err != nil {
		return err
	}
	bounds := []struct {
		name        string
		v, min, max int
	}{
		{"timeout_seconds", cfg.TimeoutSeconds, 1, 120},
		{"max_concurrency", cfg.MaxConcurrency, 1, 8},
		{"max_input_tokens", cfg.MaxInputTokens, 100, 32000},
		{"max_input_bytes", cfg.MaxInputBytes, 1024, 262144},
		{"max_output_tokens", cfg.MaxOutputTokens, 1, 8192},
		{"max_requests_per_day", cfg.MaxRequestsPerDay, 1, 10000},
		{"max_tokens_per_day", cfg.MaxTokensPerDay, 100, 2000000},
	}
	for _, b := range bounds {
		if b.v < b.min || b.v > b.max {
			return fmt.Errorf("copilot.%s must be between %d and %d", b.name, b.min, b.max)
		}
	}
	return nil
}

func validateCopilotBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("copilot.provider.base_url must be an absolute http(s) URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("copilot.provider.base_url must not contain userinfo, query or fragment")
	}
	if u.Scheme == "http" && !isLocalProviderHost(u.Hostname()) {
		return fmt.Errorf("copilot.provider.base_url may use http only for loopback/private/local providers; use https for remote endpoints")
	}
	return nil
}

func isLocalProviderHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}
