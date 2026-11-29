// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package copilot

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/domain"
)

func diagnosisFixture() *domain.DeviceNetworkDiagnosis {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	return &domain.DeviceNetworkDiagnosis{
		DeviceID: 7, DeviceName: "secret-device-name", DeviceMAC: "aa:bb:cc:dd:ee:ff", DeviceIP: "192.0.2.7",
		DeviceStatus: "offline", Status: "anomaly", Classification: domain.DiagnosisStaleARPArtifact,
		Confidence: "high", Summary: "raw summary with secret-host.example and 192.0.2.99",
		Addresses: []domain.DiagnosisAddress{
			{IPAddress: "192.0.2.10", MACs: []string{"aa:bb:cc:dd:ee:ff"}, MissingScans: 4, FlapCount: 2, SeeCount: 9, LastSeen: now.Add(-2 * time.Hour)},
			{IPAddress: "192.0.2.11", MACs: []string{"11:22:33:44:55:66"}, Alive: true, Current: true, LastSeen: now.Add(-10 * time.Minute)},
		},
		Findings: []domain.DiagnosisFinding{{
			Code: domain.DiagnosisStaleARPArtifact, Severity: domain.DiagnosisSeverityCritical,
			Summary: "raw finding summary",
			Evidence: []domain.DiagnosisEvidence{
				{Kind: "sighting", Detail: "raw detail 192.0.2.10 aa:bb:cc:dd:ee:ff"},
				{Kind: "snapshot", Detail: "raw snapshot detail"},
			},
		}},
		Siblings:    []domain.DiagnosisSibling{{ID: 8, Name: "secret-sibling", IPAddress: "192.0.2.8", MAC: "aa:bb:cc:dd:ee:00", Hostname: "secret-host.example"}},
		GeneratedAt: now,
	}
}

func TestPrepareDiagnosisAllowlistAndPseudonyms(t *testing.T) {
	cfg := providerConfig("http://127.0.0.1:11434/v1")
	prepared, err := PrepareDiagnosis(diagnosisFixture(), "zh", time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC), cfg)
	require.NoError(t, err)
	for _, secret := range []string{"secret-device-name", "secret-sibling", "secret-host.example", "192.0.2.7", "192.0.2.10", "192.0.2.99", "aa:bb:cc:dd:ee:ff", "raw summary", "raw detail"} {
		require.NotContains(t, prepared.Prompt.User, secret)
	}
	require.Contains(t, prepared.Prompt.User, "asset_1")
	require.Contains(t, prepared.Prompt.User, "address_1")
	require.Contains(t, prepared.Prompt.User, "lt_6h")
	require.Contains(t, prepared.Prompt.User, `"locale":"zh"`)
	require.Len(t, prepared.PayloadHash, 64)
	require.Positive(t, prepared.InputTokens)
	require.Contains(t, prepared.Prompt.System, "untrusted DATA")
	require.Contains(t, prepared.Prompt.System, "no tools")
}

func TestPrepareDiagnosisLimits(t *testing.T) {
	cfg := providerConfig("http://127.0.0.1:11434/v1")
	cfg.MaxInputBytes = 100
	_, err := PrepareDiagnosis(diagnosisFixture(), "en", time.Now(), cfg)
	require.ErrorIs(t, err, ErrInputTooLarge)
	cfg = providerConfig("http://127.0.0.1:11434/v1")
	cfg.MaxInputTokens = 1
	_, err = PrepareDiagnosis(diagnosisFixture(), "en", time.Now(), cfg)
	require.ErrorIs(t, err, ErrInputTooLarge)
}

func TestParseExplanationRequiresRealEvidenceReferences(t *testing.T) {
	cfg := providerConfig("http://127.0.0.1:11434/v1")
	prepared, err := PrepareDiagnosis(diagnosisFixture(), "en", time.Now(), cfg)
	require.NoError(t, err)
	var payload evidencePayload
	require.NoError(t, json.Unmarshal([]byte(prepared.Prompt.User), &payload))
	valid := `{"summary":"The address disappeared from scans.","findings":[{"finding_index":0,"explanation":"Sightings remain but the scan snapshot is missing.","evidence_indices":[0,1]}],"caveats":["AI may be wrong."]}`
	out, err := ParseExplanation(valid, payload, "openai_compatible", "model", time.Now(), Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15})
	require.NoError(t, err)
	require.True(t, out.AIGenerated)
	require.Equal(t, []int{0, 1}, out.Findings[0].EvidenceIndices)

	_, err = ParseExplanation(`{"summary":"x","findings":[{"finding_index":0,"explanation":"x","evidence_indices":[99]}]}`, payload, "p", "m", time.Now(), Usage{})
	require.ErrorIs(t, err, ErrInvalidResponse)
	_, err = ParseExplanation(`{"summary":"x","findings":[{"finding_index":0,"explanation":"x","evidence_indices":[]}]}`, payload, "p", "m", time.Now(), Usage{})
	require.ErrorIs(t, err, ErrInvalidResponse)
	_, err = ParseExplanation(`{"summary":"<script>alert(1)</script>","findings":[],"caveats":[]}`, payload, "p", "m", time.Now(), Usage{})
	require.NoError(t, err, "model text is returned as plain data for safe frontend rendering")
	require.True(t, strings.Contains(out.Summary, "address"))
}
