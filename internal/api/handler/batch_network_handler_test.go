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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBatchUpdateDeviceNetworkValidation(t *testing.T) {
	h := &BatchHandler{}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", "{", http.StatusBadRequest},
		{"empty ids", `{"ids":[],"network_id":1}`, http.StatusBadRequest},
		{"non-positive id", `{"ids":[0],"network_id":1}`, http.StatusBadRequest},
		{"missing network", `{"ids":[1],"network_id":0}`, http.StatusBadRequest},
		{"unauthorized", `{"ids":[1],"network_id":1}`, http.StatusUnauthorized},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/batch-update-network", strings.NewReader(c.body))
		rec := httptest.NewRecorder()
		h.BatchUpdateDeviceNetwork(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: code = %d, want %d (%s)", c.name, rec.Code, c.want, rec.Body.String())
		}
	}
}
