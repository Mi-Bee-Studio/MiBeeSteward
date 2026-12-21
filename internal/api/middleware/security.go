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
	"net"
	"net/http"
	"strings"
)

// baseCSP is the policy every response carries. frame-ancestors is appended
// only when embedding is explicitly allowed (see SecurityHeaders).
//
// font-src 'self' data:, the @fontsource inter/jetbrains-mono bundle is
// served from /_app/immutable/assets/*.woff2 ('self'), and some libs
// inline fonts as data: URIs. Without an explicit font-src, data: fonts
// fall back to default-src 'self' and get blocked.
const baseCSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:"

// SecurityHeaders adds security-related headers to all responses.
//
// frameAncestors lists extra CSP frame-ancestors sources
// (config.ServerConfig.FrameAncestors). Empty keeps the UI unframeable
// (X-Frame-Options: DENY). When set, X-Frame-Options is omitted (it only
// knows DENY/SAMEORIGIN, and a cross-port NAS desktop origin is neither) and
// frame-ancestors carries the policy instead; 'self' is always included.
// The literal {host} is replaced per request with the request's hostname
// (port dropped) so a NAS package can allow its own desktop without
// hardcoding the NAS address.
func SecurityHeaders(frameAncestors []string) func(http.Handler) http.Handler {
	allowFraming := len(frameAncestors) > 0
	policy := strings.Join(frameAncestors, " ")
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-XSS-Protection", "0")
			if allowFraming {
				fa := strings.ReplaceAll(policy, "{host}", cspHost(r.Host))
				w.Header().Set("Content-Security-Policy", baseCSP+"; frame-ancestors 'self' "+fa)
			} else {
				w.Header().Set("X-Frame-Options", "DENY")
				w.Header().Set("Content-Security-Policy", baseCSP)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// cspHost renders a request Host value as a CSP host-source host: the port is
// dropped (sources add their own, e.g. "http://{host}:*") and IPv6 literals are
// re-bracketed, as the CSP host-source grammar requires.
func cspHost(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}
