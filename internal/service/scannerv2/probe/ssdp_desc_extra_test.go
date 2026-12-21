// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchUPnPDescription(t *testing.T) {
	if got := fetchUPnPDescription(context.Background(), "://bad-url"); got != nil {
		t.Fatalf("invalid url = %v, want nil", got)
	}
	if got := fetchUPnPDescription(context.Background(), "http://127.0.0.1:1/none"); got != nil {
		t.Fatalf("unreachable = %v, want nil", got)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><root><device><friendlyName>Test Device</friendlyName><manufacturer>Acme</manufacturer><modelName>X1</modelName></device></root>`))
		case "/garbage":
			_, _ = w.Write([]byte("not xml at all"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	if got := fetchUPnPDescription(context.Background(), srv.URL+"/ok"); got == nil {
		t.Error("valid description parsed to nil")
	}
	if got := fetchUPnPDescription(context.Background(), srv.URL+"/500"); got != nil {
		t.Fatalf("non-200 = %v, want nil", got)
	}
	// Malformed XML must not panic; the parser decides what survives.
	_ = fetchUPnPDescription(context.Background(), srv.URL+"/garbage")
}
