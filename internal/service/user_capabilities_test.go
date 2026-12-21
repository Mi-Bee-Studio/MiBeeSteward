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
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

func TestToUserResponse_Capabilities(t *testing.T) {
	admin := toUserResponse(db.User{ID: 1, Username: "admin", Role: string(domain.RoleAdmin)})
	require.Contains(t, admin.Capabilities, string(domain.CapDeviceRead))
	require.Contains(t, admin.Capabilities, string(domain.CapDashboardManage))

	viewer := toUserResponse(db.User{ID: 2, Username: "viewer", Role: string(domain.RoleViewer)})
	require.Contains(t, viewer.Capabilities, string(domain.CapDeviceRead))
	require.NotContains(t, viewer.Capabilities, string(domain.CapDashboardManage))
}
