// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package service

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/testutil"
)

// TestExport_Devices_HonorsFiltersAndScope pins the "export current filters"
// contract on the service: search/status/lifecycle narrow the stream, and the
// caller's object-level scope (#138) bounds it to the granted networks.
func TestExport_Devices_HonorsFiltersAndScope(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	seed := func(name, ip, status string, networkID any, lifecycle string) {
		_, err := conn.Exec(`INSERT INTO devices (device_uuid, name, ip_address, status, network_id, lifecycle_state)
			VALUES (?, ?, ?, ?, ?, ?)`, "uuid-"+ip, name, ip, status, networkID, lifecycle)
		require.NoError(t, err)
	}
	seed("alpha-cam", "10.5.0.10", "online", int64(1), "in_use")
	seed("beta-cam", "10.5.0.11", "online", int64(1), "retired")
	seed("gamma-nas", "10.6.0.10", "offline", int64(2), "in_use")

	svc := NewExportService(db.New(conn), nil, conn)
	ctx := context.Background()

	exportCSV := func(f domain.DeviceFilter) string {
		var buf bytes.Buffer
		require.NoError(t, svc.Devices(ctx, "csv", &buf, f))
		return buf.String()
	}

	// Search narrows the stream.
	out := exportCSV(domain.DeviceFilter{Archived: "all", Search: "alpha"})
	require.Contains(t, out, "alpha-cam")
	require.NotContains(t, out, "beta-cam")
	require.NotContains(t, out, "gamma-nas")

	// Status + lifecycle compose.
	out = exportCSV(domain.DeviceFilter{Archived: "all", Status: "online", LifecycleState: "retired"})
	require.Contains(t, out, "beta-cam")
	require.NotContains(t, out, "alpha-cam")
	require.NotContains(t, out, "gamma-nas")

	// Object-level scope bounds the export to granted networks.
	out = exportCSV(domain.DeviceFilter{Archived: "all",
		ScopeRestricted: true, ScopeNetworkIDs: []int64{1}})
	require.Contains(t, out, "10.5.0.10")
	require.NotContains(t, out, "10.6.0.10", "out-of-scope device must not leak")

	// A restricted caller with NO grants exports nothing (fail-closed).
	out = exportCSV(domain.DeviceFilter{Archived: "all",
		ScopeRestricted: true, ScopeNetworkIDs: nil})
	require.NotContains(t, out, "10.5.0.10")
	require.NotContains(t, out, "10.6.0.10")
}

// TestExport_AuditLogs_HonorsFilters pins the audit export's filter plumbing.
func TestExport_AuditLogs_HonorsFilters(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	_, err = conn.Exec(`INSERT INTO users (id, username, email, password_hash, role) VALUES
		(1, 'alice', 'a@example.com', 'x', 'viewer'), (2, 'bob', 'b@example.com', 'x', 'admin')`)
	require.NoError(t, err)
	for i := 0; i < 4; i++ {
		uid := int64(1)
		action := "device.update"
		if i%2 == 1 {
			uid = 2
			action = "auth.login"
		}
		_, err := conn.Exec(`INSERT INTO audit_logs (user_id, action, resource_type, ip_address)
			VALUES (?, ?, 'device', '127.0.0.1')`, uid, action)
		require.NoError(t, err)
	}

	svc := NewExportService(db.New(conn), nil, conn)
	var buf bytes.Buffer
	require.NoError(t, svc.AuditLogs(context.Background(), "csv", &buf, domain.AuditLogFilter{
		UserID: int64Ptr(2),
	}))
	out := buf.String()
	require.Contains(t, out, "bob")
	require.NotContains(t, out, "alice")

	buf.Reset()
	require.NoError(t, svc.AuditLogs(context.Background(), "csv", &buf, domain.AuditLogFilter{
		Action: strPtr("auth.login"),
	}))
	out = buf.String()
	require.Contains(t, out, "auth.login")
	require.NotContains(t, out, "device.update")

	buf.Reset()
	// Search matches the action column.
	require.NoError(t, svc.AuditLogs(context.Background(), "csv", &buf, domain.AuditLogFilter{
		Search: "login",
	}))
	require.Contains(t, buf.String(), "auth.login")
	require.NotContains(t, buf.String(), "device.update")
}

func int64Ptr(v int64) *int64 { return &v }
