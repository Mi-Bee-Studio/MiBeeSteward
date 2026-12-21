// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"mibee-steward/internal/api/middleware"
)

func gatewayIdentity(t *testing.T, headers map[string]string) *middleware.GatewayIdentity {
	t.Helper()
	var got *middleware.GatewayIdentity
	req := httptest.NewRequest(http.MethodGet, "/app/mibee-steward", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	middleware.GatewayAuth(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = middleware.GatewayIdentityFrom(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), req)
	return got
}

func TestGatewayAuth_ParsesTrimIdentity(t *testing.T) {
	id := gatewayIdentity(t, map[string]string{
		"X-Trim-Userid":   "1000",
		"X-Trim-Username": "admin",
		"X-Trim-Isadmin":  "True",
	})
	if id == nil {
		t.Fatal("identity missing with X-Trim headers present")
	}
	if id.UserID != "1000" || id.Username != "admin" || !id.Admin {
		t.Errorf("identity = %+v, want {1000 admin true}", *id)
	}
}

func TestGatewayAuth_NonAdmin(t *testing.T) {
	id := gatewayIdentity(t, map[string]string{
		"X-Trim-Username": "guest",
		"X-Trim-Isadmin":  "false",
	})
	if id == nil || id.Admin {
		t.Fatalf("identity = %+v, want non-admin identity", id)
	}
}

// TestGatewayAuth_NoHeaders: without the gateway headers there is no identity,
// which is exactly what the TCP listener looks like when a browser sets
// X-Trim-* itself (the middleware is only mounted on the trusted socket).
func TestGatewayAuth_NoHeaders(t *testing.T) {
	if id := gatewayIdentity(t, nil); id != nil {
		t.Fatalf("identity = %+v, want nil without gateway headers", *id)
	}
}
