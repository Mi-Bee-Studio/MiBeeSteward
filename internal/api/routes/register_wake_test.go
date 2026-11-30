// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"testing"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/wake"
)

// Registration is pure wiring; a nil resolver/db is never touched without a
// request, so this pins the route surface (and its capability groups) cheaply.
func TestRegisterWakeRoutesWiring(t *testing.T) {
	r := chi.NewRouter()
	registerWakeRoutes(r, nil, nil, handler.NewWakeHandler(nil))
	for _, route := range []struct{ method, path string }{
		{"GET", "/api/v1/devices/1/wake"},
		{"POST", "/api/v1/devices/1/wake"},
		{"GET", "/api/v1/devices/1/wake/attempts"},
		{"PUT", "/api/v1/devices/1/wake/config"},
		{"GET", "/api/v1/wake-schedules"},
		{"POST", "/api/v1/wake-schedules"},
		{"PUT", "/api/v1/wake-schedules/1"},
		{"DELETE", "/api/v1/wake-schedules/1"},
		{"POST", "/api/v1/wake-schedules/1/trigger"},
	} {
		if !r.Match(chi.NewRouteContext(), route.method, route.path) {
			t.Fatalf("route not registered: %s %s", route.method, route.path)
		}
	}
}

// A nil audit repository must be a no-op, not a panic; the wake service accepts
// a nil AuditLogger in degraded/test mode.
func TestWakeAuditAdapterNilRepo(_ *testing.T) {
	wakeAuditAdapter{}.Log(context.Background(), wake.AuditEntry{Action: "device.wake"})
}
