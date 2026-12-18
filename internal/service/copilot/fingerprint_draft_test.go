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
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// seedDraftDevice pins a uuid on the fixture device and seeds one banner
// evidence row bound to it (the same evidence family the mechanical draft reads).
func seedDraftDevice(t *testing.T, svc *Service, deviceID int64) string {
	t.Helper()
	db := svc.db
	const uuid = "copilot-fp-uuid-1"
	_, err := db.Exec(`UPDATE devices SET device_uuid = ? WHERE id = ?`, uuid, deviceID)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO service_evidence
		(device_uuid, ip, source, kind, port, protocol, raw_data, confidence, observed_at)
		VALUES (?, '192.0.2.10', 'active:tcp', 'banner', 22, 'tcp', '{"banner":"SSH-2.0-OpenSSH_9.6"}', 0.9, '2026-11-29T08:00:00Z')`, uuid)
	require.NoError(t, err)
	return uuid
}

const validDraftYAML = `version: 1
rules:
  - id: draft-banner-openssh
    source: community-draft
    match:
      kind: banner
      field: banner
      op: prefix_ci
      value: SSH-2.0-OpenSSH_9.6
      ci: true
    service: ssh
    protocol: tcp
    confidence: 0.9
`

func yamlCompletionBody(y string) string {
	return `{"choices":[{"message":{"content":"` + jsonEscape(y) + `"}}],"usage":{"prompt_tokens":30,"completion_tokens":10,"total_tokens":40}}`
}

func jsonEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\\':
			b.WriteString(`\\`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// httptestJSONServer stands in for the OpenAI-compatible provider with a
// per-request hook, so tests can capture the prompt payload they received.
func httptestJSONServer(t *testing.T, handle func(request map[string]any) (int, string), calls *atomic.Int64) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var request map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		status, body := handle(request)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server
}

func TestDisabledCopilotDraftMakesNoRequest(t *testing.T) {
	var calls atomic.Int64
	server := completionServer(t, http.StatusOK, `{}`, &calls)
	cfg := providerConfig(server.URL)
	cfg.Enabled = false
	svc, _, _, deviceID := setupCopilot(t, cfg)
	uuid := seedDraftDevice(t, svc, deviceID)

	_, err := svc.DraftFingerprintRule(context.Background(), uuid)
	require.ErrorIs(t, err, ErrDisabled)
	require.Zero(t, calls.Load())
}

func TestFingerprintDraftHappyPath(t *testing.T) {
	var calls atomic.Int64
	var userPayload string
	server := httptestJSONServer(t, func(request map[string]any) (int, string) {
		user := request["messages"].([]any)[1].(map[string]any)["content"].(string)
		userPayload = user
		// Privacy: IPs and raw device names never enter the draft payload.
		require.NotContains(t, user, "192.0.2.10")
		require.NotContains(t, user, "raw-name")
		return http.StatusOK, yamlCompletionBody(validDraftYAML)
	}, &calls)
	cfg := providerConfig(server.URL)
	svc, _, _, deviceID := setupCopilot(t, cfg)
	uuid := seedDraftDevice(t, svc, deviceID)

	result, err := svc.DraftFingerprintRule(context.Background(), uuid)
	require.NoError(t, err)
	require.True(t, result.Draft.AIGenerated)
	require.Equal(t, "openai_compatible", result.Draft.Provider)
	require.NotEmpty(t, result.Draft.EvidenceHash)
	require.True(t, result.Draft.Validation.Compiled)
	require.Equal(t, 1, result.Draft.Validation.Rules)
	require.Empty(t, result.Draft.Validation.Errors)
	require.NotEmpty(t, result.Draft.Validation.Matched)
	require.Contains(t, result.Draft.Validation.Matched[0], "ssh")
	// The payload carried the evidence value verbatim (grounding material).
	require.Contains(t, userPayload, "SSH-2.0-OpenSSH_9.6")
	// Budget settled durably on the pinned service clock (2026-11-29).
	requests, tokens, err := svc.Usage(context.Background(), "2026-11-29")
	require.NoError(t, err)
	require.Equal(t, 1, requests)
	require.GreaterOrEqual(t, tokens, 40)
}

func TestFingerprintDraftRejectedWhenUngrounded(t *testing.T) {
	ungrounded := strings.Replace(validDraftYAML, "SSH-2.0-OpenSSH_9.6", "SSH-2.0-InventedDevice_XYZ", 1)
	var calls atomic.Int64
	server := httptestJSONServer(t, func(map[string]any) (int, string) {
		return http.StatusOK, yamlCompletionBody(ungrounded)
	}, &calls)
	cfg := providerConfig(server.URL)
	svc, _, _, deviceID := setupCopilot(t, cfg)
	uuid := seedDraftDevice(t, svc, deviceID)

	result, err := svc.DraftFingerprintRule(context.Background(), uuid)
	require.ErrorIs(t, err, ErrDraftRejected)
	require.NotEmpty(t, result.Draft.Validation.Errors)
	require.Contains(t, result.Draft.Validation.Errors[0], "not grounded")
	require.False(t, result.Draft.Validation.Compiled)
	// The budget is still settled (provider tokens were spent).
	requests, _, err := svc.Usage(context.Background(), "2026-11-29")
	require.NoError(t, err)
	require.Equal(t, 1, requests)
}

func TestFingerprintDraftLoaderRejectsGarbage(t *testing.T) {
	garbage := "version: 1\nrules:\n  - id: [unclosed"
	var calls atomic.Int64
	server := httptestJSONServer(t, func(map[string]any) (int, string) {
		return http.StatusOK, yamlCompletionBody(garbage)
	}, &calls)
	cfg := providerConfig(server.URL)
	svc, _, _, deviceID := setupCopilot(t, cfg)
	uuid := seedDraftDevice(t, svc, deviceID)

	_, err := svc.DraftFingerprintRule(context.Background(), uuid)
	require.ErrorIs(t, err, ErrDraftRejected)
}

func TestFingerprintDraftNoEvidenceFailsFast(t *testing.T) {
	var calls atomic.Int64
	server := httptestJSONServer(t, func(map[string]any) (int, string) {
		return http.StatusOK, yamlCompletionBody(validDraftYAML)
	}, &calls)
	cfg := providerConfig(server.URL)
	svc, _, _, deviceID := setupCopilot(t, cfg) // no evidence seeded
	_, err := svc.db.Exec(`UPDATE devices SET device_uuid = 'copilot-fp-uuid-2' WHERE id = ?`, deviceID)
	require.NoError(t, err)

	_, err = svc.DraftFingerprintRule(context.Background(), "copilot-fp-uuid-2")
	require.ErrorIs(t, err, ErrNoEvidence)
	require.Zero(t, calls.Load(), "no provider call and no budget spent without evidence")
}

func TestFingerprintDraftNoEvidenceLeavesBudgetUntouched(t *testing.T) {
	var calls atomic.Int64
	server := httptestJSONServer(t, func(map[string]any) (int, string) {
		return http.StatusOK, yamlCompletionBody(validDraftYAML)
	}, &calls)
	cfg := providerConfig(server.URL)
	svc, _, _, deviceID := setupCopilot(t, cfg)
	_, err := svc.db.Exec(`UPDATE devices SET device_uuid = 'copilot-fp-uuid-2' WHERE id = ?`, deviceID)
	require.NoError(t, err)
	_, err = svc.DraftFingerprintRule(context.Background(), "copilot-fp-uuid-2")
	require.ErrorIs(t, err, ErrNoEvidence)
	requests, tokens, err := svc.Usage(context.Background(), "2026-11-29")
	require.NoError(t, err)
	require.Zero(t, requests)
	require.Zero(t, tokens)
	require.Zero(t, calls.Load())
}
