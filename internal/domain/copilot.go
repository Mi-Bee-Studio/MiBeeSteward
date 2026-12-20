// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package domain

import "time"

// Copilot settings are secret-free on the wire. Provider API keys come from
// YAML/environment only and are never stored in system_settings or returned.
type CopilotSettings struct {
	Enabled              bool   `json:"enabled"`
	ProviderType         string `json:"provider_type"`
	ProviderBaseURL      string `json:"provider_base_url"`
	ProviderModel        string `json:"provider_model"`
	APIKeyConfigured     bool   `json:"api_key_configured"`
	TimeoutSeconds       int    `json:"timeout_seconds"`
	MaxConcurrency       int    `json:"max_concurrency"`
	MaxInputTokens       int    `json:"max_input_tokens"`
	MaxInputBytes        int    `json:"max_input_bytes"`
	MaxOutputTokens      int    `json:"max_output_tokens"`
	MaxRequestsPerDay    int    `json:"max_requests_per_day"`
	MaxTokensPerDay      int    `json:"max_tokens_per_day"`
	Source               string `json:"source"`
	PrivacySchemaVersion int    `json:"privacy_schema_version"`
}

type CopilotStatus struct {
	Enabled        bool   `json:"enabled"`
	Configured     bool   `json:"configured"`
	ProviderModel  string `json:"provider_model,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

type ExplainDiagnosisRequest struct {
	Locale string `json:"locale,omitempty"`
}

// CopilotExplanation is ephemeral and explicitly marked AI-generated. Finding
// and evidence indices refer to the deterministic diagnosis returned by the
// existing /devices/{id}/diagnosis endpoint; no model text is authoritative.
type CopilotExplanation struct {
	AIGenerated bool                        `json:"ai_generated"`
	Provider    string                      `json:"provider"`
	Model       string                      `json:"model"`
	GeneratedAt time.Time                   `json:"generated_at"`
	Summary     string                      `json:"summary"`
	Findings    []CopilotFindingExplanation `json:"findings"`
	Caveats     []string                    `json:"caveats"`
	Truncated   bool                        `json:"truncated"`
	Usage       CopilotTokenUsage           `json:"usage"`
}

type CopilotFindingExplanation struct {
	FindingIndex    int    `json:"finding_index"`
	Explanation     string `json:"explanation"`
	EvidenceIndices []int  `json:"evidence_indices"`
}

type CopilotTokenUsage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// CopilotDraftValidation is the deterministic gate result for a generated
// fingerprint-rule draft (#788 red line: every draft passes the real loader
// and actually fires on the device's evidence before it is offered).
type CopilotDraftValidation struct {
	Compiled bool     `json:"compiled"`         // parsed + compiled through fp.RuleClassifier.LoadFromDir
	Rules    int      `json:"rules"`            // rules in the draft file
	Matched  []string `json:"matched"`          // "service port/protocol" identities the draft fires on this device's evidence
	Errors   []string `json:"errors,omitempty"` // deterministic validation failures (empty = usable draft)
}

// CopilotFingerprintDraft is ephemeral and explicitly marked AI-generated.
// RuleYAML is a community-draft suggestion only — it never auto-applies; the
// operator reviews it and submits it through the normal fingerprint-contribution
// path (PR against the corpus).
type CopilotFingerprintDraft struct {
	AIGenerated  bool                   `json:"ai_generated"`
	Provider     string                 `json:"provider"`
	Model        string                 `json:"model"`
	GeneratedAt  time.Time              `json:"generated_at"`
	RuleYAML     string                 `json:"rule_yaml"`
	Validation   CopilotDraftValidation `json:"validation"`
	EvidenceHash string                 `json:"evidence_hash"`
	Truncated    bool                   `json:"truncated"`
	Usage        CopilotTokenUsage      `json:"usage"`
}
