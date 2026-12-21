// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package probetarget

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"mibee-steward/internal/db"
)

func TestRunTargetModules(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	if got := RunTarget(ctx, db.ProbeTarget{Module: "http", Target: srv.URL, TimeoutSeconds: 5}); got.Status == "" {
		t.Errorf("http outcome has no status: %+v", got)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	if got := RunTarget(ctx, db.ProbeTarget{Module: "tcp", Target: ln.Addr().String(), TimeoutSeconds: 5}); got.Status == "" {
		t.Errorf("tcp outcome has no status: %+v", got)
	}

	// Unknown module: a fail outcome, never a panic.
	if got := RunTarget(ctx, db.ProbeTarget{Module: "not-a-module", Target: "127.0.0.1", TimeoutSeconds: 1}); got.Status == "" {
		t.Errorf("unknown-module outcome has no status: %+v", got)
	}
}
