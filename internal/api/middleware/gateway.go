// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package middleware

import (
	"context"
	"net/http"
	"strings"
)

// fnOS unified-gateway integration (same pattern as MiBeeNvr/MiBeeBell): the
// NAS gateway validates the fnOS desktop session, forwards the request to the
// app's Unix socket (server.unix_socket) and injects the verified identity:
//
//	X-Trim-Userid:   1000
//	X-Trim-Isadmin:  true | false
//	X-Trim-Username: admin
//
// GatewayAuth must be mounted ONLY on the Unix-socket listener (cmd/server does
// so when server.unix_socket is configured). On the TCP listener the same
// headers are untrusted and simply ignored, so a browser hitting :8080
// directly still needs the normal JWT login. That asymmetry IS the "desktop
// embed = no second login, direct access = login" contract.

// GatewayIdentity is the fnOS-gateway-verified user context of a request.
type GatewayIdentity struct {
	Username string
	UserID   string
	Admin    bool
}

type gatewayContextKey struct{}

// GatewayAuth extracts the trusted X-Trim-* identity into the request context.
// Mount on the gateway (Unix socket) listener only.
func GatewayAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := &GatewayIdentity{
			UserID:   strings.TrimSpace(r.Header.Get("X-Trim-Userid")),
			Username: strings.TrimSpace(r.Header.Get("X-Trim-Username")),
			Admin:    strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Trim-Isadmin")), "true"),
		}
		// Any X-Trim-* header means the gateway forwarded this request. The
		// gateway may send a subset of the three fields; trust what arrives,
		// the socket mount point is the trust boundary, not header
		// completeness.
		if id.Username != "" || id.UserID != "" || r.Header.Get("X-Trim-Isadmin") != "" {
			ctx := context.WithValue(r.Context(), gatewayContextKey{}, id)
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

// GatewayIdentityFrom returns the gateway-verified identity, if the request
// arrived through the trusted listener carrying X-Trim-* headers.
func GatewayIdentityFrom(ctx context.Context) *GatewayIdentity {
	id, _ := ctx.Value(gatewayContextKey{}).(*GatewayIdentity)
	return id
}
