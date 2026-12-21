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
)

// TestNormalizeExporterAddress pins the URL → (addr, scheme, path) triple the
// exporter SD view consumes. http defaults to port 9100 (the exporter default
// — deliberately NOT :80), https to 443.
func TestNormalizeExporterAddress(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		fallback string
		wantAddr string
		wantSche string
		wantPath string
	}{
		{name: "full url with path", raw: "http://192.168.60.1:9100/metrics", wantAddr: "192.168.60.1:9100", wantSche: "http", wantPath: "/metrics"},
		{name: "url without path", raw: "http://10.0.0.5:9200", wantAddr: "10.0.0.5:9200", wantSche: "http", wantPath: "/metrics"},
		{name: "bare host:port", raw: "10.0.0.5:9100", wantAddr: "10.0.0.5:9100", wantSche: "http", wantPath: "/metrics"},
		{name: "bare host defaults 9100", raw: "10.0.0.5", wantAddr: "10.0.0.5:9100", wantSche: "http", wantPath: "/metrics"},
		{name: "https defaults 443", raw: "https://exp.lan", wantAddr: "exp.lan:443", wantSche: "https", wantPath: "/metrics"},
		{name: "ipv6 url", raw: "http://[fd00::1]:9100/metrics", wantAddr: "[fd00::1]:9100", wantSche: "http", wantPath: "/metrics"},
		{name: "ipv6 bare", raw: "[fd00::1]:9100", wantAddr: "[fd00::1]:9100", wantSche: "http", wantPath: "/metrics"},
		{name: "empty uses fallback ip", raw: "", fallback: "10.9.9.9", wantAddr: "10.9.9.9:9100", wantSche: "http", wantPath: "/metrics"},
		{name: "empty without fallback", raw: "", fallback: "", wantAddr: "", wantSche: "", wantPath: ""},
		{name: "non-http scheme rejected", raw: "ftp://10.0.0.5:9100", wantAddr: "", wantSche: "", wantPath: ""},
		{name: "unparsable rejected", raw: "http://[bad", wantAddr: "", wantSche: "", wantPath: ""},
		{name: "custom path kept", raw: "http://10.0.0.5:9100/metrics/tail", wantAddr: "10.0.0.5:9100", wantSche: "http", wantPath: "/metrics/tail"},
		{name: "port above 65535 rejected", raw: "http://10.0.0.5:99999/metrics", wantAddr: "", wantSche: "", wantPath: ""},
		{name: "port zero rejected", raw: "http://10.0.0.5:0/metrics", wantAddr: "", wantSche: "", wantPath: ""},
		{name: "bare host port above 65535 rejected", raw: "10.0.0.5:70000", wantAddr: "", wantSche: "", wantPath: ""},
		{name: "max valid port kept", raw: "http://10.0.0.5:65535/metrics", wantAddr: "10.0.0.5:65535", wantSche: "http", wantPath: "/metrics"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, scheme, path := NormalizeExporterAddress(tt.raw, tt.fallback)
			require.Equal(t, tt.wantAddr, addr)
			require.Equal(t, tt.wantSche, scheme)
			require.Equal(t, tt.wantPath, path)
		})
	}
}
