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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func runSecurityHeaders(t *testing.T, ancestors []string, host string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = host
	handler := SecurityHeaders(ancestors)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(rec, req)
	return rec
}

// TestSecurityHeaders_DefaultDeniesFraming pins the secure default: without
// explicit frame_ancestors the UI cannot be embedded at all.
func TestSecurityHeaders_DefaultDeniesFraming(t *testing.T) {
	rec := runSecurityHeaders(t, nil, "192.168.63.60:8080")
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); strings.Contains(csp, "frame-ancestors") {
		t.Errorf("default CSP must not contain frame-ancestors, got %q", csp)
	}
}

// TestSecurityHeaders_FrameAncestorsSubstitutesHost covers the NAS-desktop
// case: the desktop origin's port is unknown at install time, so the policy
// allows the request's own host on any port. X-Frame-Options must be dropped
// (it cannot express a cross-port origin) and {host} substituted from
// r.Host with the port stripped.
func TestSecurityHeaders_FrameAncestorsSubstitutesHost(t *testing.T) {
	rec := runSecurityHeaders(t,
		[]string{"http://{host}:*", "https://{host}:*"},
		"192.168.63.60:8080")
	if got := rec.Header().Get("X-Frame-Options"); got != "" {
		t.Errorf("X-Frame-Options = %q, want omitted when framing is allowed", got)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"frame-ancestors 'self'",
		"http://192.168.63.60:*",
		"https://192.168.63.60:*",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q missing %q", csp, want)
		}
	}
}

// TestSecurityHeaders_FrameAncestorsIPv6Host: CSP host-source grammar wants
// IPv6 literals bracketed; r.Host arrives bracketed WITH a port, so the
// brackets must survive the port strip.
func TestSecurityHeaders_FrameAncestorsIPv6Host(t *testing.T) {
	rec := runSecurityHeaders(t, []string{"http://{host}:*"}, "[fd00::1]:8080")
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "http://[fd00::1]:*") {
		t.Errorf("CSP %q missing bracketed IPv6 ancestor", csp)
	}
}
