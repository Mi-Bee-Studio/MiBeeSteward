// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/testutil"
)

func TestCompatibilityHandler_AgentVersionPolicyEnrichment(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer conn.Close()

	now := time.Now().UTC().Truncate(time.Second)
	ts := now.Format(time.RFC3339)
	_, err = conn.Exec(`INSERT INTO agent_status
		(agent_id, version, go_version, fingerprint_rev, last_report_at, sntp_offset_ms,
		 os, arch, install_mode, update_capable, update_reason)
		VALUES
		 ('legacy', 'mibee-agent-rs/0.11.0', 'rust', 'rev-1', ?, 0, 'linux', 'amd64', 'binary', 1, ''),
		 ('old', 'v0.10.0', 'rust', 'rev-1', ?, 0, 'linux', 'amd64', 'package', 0, 'managed by the system package manager'),
		 ('dev', 'dev', 'rust', 'rev-1', ?, 0, 'linux', 'amd64', 'binary', 1, ''),
		 ('current', 'v0.12.0', 'rust', 'rev-1', ?, 0, 'linux', 'amd64', 'binary', 1, '')`,
		ts, ts, ts, ts)
	require.NoError(t, err)

	h := handler.NewCompatibilityHandler(conn, func() string { return "rev-1" })
	h.SetPolicyProvider(func() (string, string) {
		return "0.11.0", "0.12.0"
	})
	rec := httptest.NewRecorder()
	h.Compatibility(rec, httptest.NewRequest(http.MethodGet, "/api/v1/fleet/compatibility", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp handler.FleetCompatibilityResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, "v0.11.0", resp.MinAgentVersion)
	require.Equal(t, "v0.12.0", resp.DesiredAgentVersion)
	require.Equal(t, 4, resp.Summary.Total)
	require.Equal(t, 1, resp.Summary.Healthy)

	byID := map[string]handler.AgentCompatibility{}
	for _, a := range resp.Agents {
		byID[a.AgentID] = a
	}
	legacy := byID["legacy"]
	require.Equal(t, "v0.11.0", legacy.VersionNormalized)
	require.True(t, legacy.MinVersionOK)
	require.Equal(t, []string{"version_outdated"}, legacy.Reasons)
	require.True(t, legacy.UpdateCapable)
	require.Equal(t, "linux", legacy.OS)
	require.Equal(t, "amd64", legacy.Arch)
	require.Equal(t, "binary", legacy.InstallMode)
	require.Empty(t, legacy.UpdateReason)

	old := byID["old"]
	require.Equal(t, "v0.10.0", old.VersionNormalized)
	require.False(t, old.MinVersionOK)
	require.Contains(t, old.Reasons, "below_min_version")
	require.Contains(t, old.Reasons, "version_outdated")
	require.False(t, old.UpdateCapable)

	dev := byID["dev"]
	require.True(t, dev.UpdateCapable)
	require.False(t, dev.MinVersionOK)
	require.Contains(t, dev.Reasons, "below_min_version")
	require.Contains(t, dev.Reasons, "version_outdated")

	current := byID["current"]
	require.True(t, current.MinVersionOK)
	require.Equal(t, "healthy", current.Status)
	require.True(t, current.UpdateCapable)
}
