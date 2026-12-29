// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/domain"
)

// TestParseDeviceFilterQuery pins the "export current filters" contract: the
// device export accepts the same query surface as the device list.
func TestParseDeviceFilterQuery(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/v1/devices/export?format=csv&status=online&type=pc&search=cam"+
		"&created_from=2026-01-01&created_to=2026-02-01T03:04:05Z&network_id=3&tag_id=5"+
		"&lifecycle_state=spare&sort=name&order=desc&archived=only", nil)
	f, err := parseDeviceFilterQuery(req)
	require.NoError(t, err)
	require.Equal(t, "online", f.Status)
	require.Equal(t, "pc", f.Type)
	require.Equal(t, "cam", f.Search)
	require.Equal(t, "spare", f.LifecycleState)
	require.Equal(t, "name", f.SortBy)
	require.Equal(t, "desc", f.Order)
	require.Equal(t, "only", f.Archived)
	require.NotNil(t, f.CreatedAtFrom)
	require.Equal(t, 2026, f.CreatedAtFrom.Year())
	require.NotNil(t, f.CreatedAtTo)
	require.NotNil(t, f.NetworkID)
	require.EqualValues(t, 3, *f.NetworkID)
	require.NotNil(t, f.TagID)
	require.EqualValues(t, 5, *f.TagID)

	// Defaults: archived=all (whole inventory), no scope restriction.
	req2 := httptest.NewRequest("GET", "/api/v1/devices/export", nil)
	f2, err := parseDeviceFilterQuery(req2)
	require.NoError(t, err)
	require.Equal(t, "all", f2.Archived)
	require.False(t, f2.ScopeRestricted)

	// Object-level scope rides the request context like on the list endpoint.
	req3 := httptest.NewRequest("GET", "/api/v1/devices/export?network_id=3", nil)
	req3 = req3.WithContext(context.WithValue(req3.Context(), domain.ContextKeyUserScope,
		domain.Scope{NetworkIDs: []int64{3}}))
	f3, err := parseDeviceFilterQuery(req3)
	require.NoError(t, err)
	require.True(t, f3.ScopeRestricted)
	require.Equal(t, []int64{3}, f3.ScopeNetworkIDs)

	// Malformed numeric params degrade to "no filter", not 400.
	req4 := httptest.NewRequest("GET", "/api/v1/devices/export?network_id=abc&tag_id=-1", nil)
	f4, err := parseDeviceFilterQuery(req4)
	require.NoError(t, err)
	require.Nil(t, f4.NetworkID)
	require.Nil(t, f4.TagID)
}

// TestParseAuditQuery pins the audit export/list filter parsing, including the
// bare-date bounds the page's date inputs send.
func TestParseAuditQuery(t *testing.T) {
	q := map[string][]string{
		"user_id":       {"7"},
		"action":        {"device.update"},
		"resource_type": {"device"},
		"date_from":     {"2026-01-01"},
		"date_to":       {"2026-01-02"},
		"search":        {"admin"},
	}
	f, err := parseAuditQuery(q)
	require.NoError(t, err)
	require.NotNil(t, f.UserID)
	require.EqualValues(t, 7, *f.UserID)
	require.Equal(t, "device.update", *f.Action)
	require.Equal(t, "device", *f.ResourceType)
	require.Equal(t, "admin", f.Search)
	require.NotNil(t, f.DateFrom)
	// A bare "from" date reads as start-of-day, "to" as end-of-day, so the
	// inclusive range covers both full days.
	require.Equal(t, 0, f.DateFrom.Hour())
	require.Equal(t, 23, f.DateTo.Hour())
	require.Equal(t, 59, f.DateTo.Minute())

	// RFC3339 timestamps pass through unchanged.
	f2, err := parseAuditQuery(map[string][]string{"date_from": {"2026-01-01T08:00:00Z"}})
	require.NoError(t, err)
	want, _ := time.Parse(time.RFC3339, "2026-01-01T08:00:00Z")
	require.True(t, f2.DateFrom.Equal(want))

	// Malformed values degrade to "no filter".
	f3, err := parseAuditQuery(map[string][]string{"user_id": {"abc"}, "date_from": {"nonsense"}})
	require.NoError(t, err)
	require.Nil(t, f3.UserID)
	require.Nil(t, f3.DateFrom)
}
