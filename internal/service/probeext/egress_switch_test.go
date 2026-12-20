// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package probeext

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"mibee-steward/internal/config"
)

// fakeSettings is the settings-center overlay seam for switch tests.
type fakeSettings struct{ rows map[string]any }

func (f fakeSettings) Get(key string, dst any) bool {
	v, ok := f.rows[key]
	if !ok {
		return false
	}
	b, ok := v.(*bool)
	if !ok {
		return false
	}
	if p, ok := dst.(*config.ProbeEgressPolicy); ok {
		p.Enabled = b
		return true
	}
	return false
}

func TestEgressOverlayFlip(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("93.184.216.110\n"))
	}))
	defer httpSrv.Close()
	queries, _ := openTestQueries(t)
	store := openTestStore(t)

	on := true
	off := false

	// Case 1: config OFF, overlay flips ON — the round must run without a restart.
	cfg := testServiceCfg()
	cfg.Egress = config.ProbeEgressConfig{
		Enabled:         false,
		IntervalSeconds: 300,
		Sources:         []config.ProbeEgressSource{{Name: "http-local", Kind: "http", Target: httpSrv.URL}},
	}
	svc := NewService(cfg, store, queries, nil)
	svc.SetSettings(fakeSettings{rows: map[string]any{"probe.egress": &on}})
	svc.tick(context.Background())

	views, err := store.LatestEgress(context.Background(), 24*time.Hour)
	if err != nil || len(views) != 1 {
		t.Fatalf("overlay-on: views = %+v err=%v (round should have run)", views, err)
	}

	// Case 2: config ON, overlay flips OFF — the round must be suppressed.
	store2 := openTestStore(t)
	cfg2 := testServiceCfg()
	cfg2.Egress = config.ProbeEgressConfig{
		Enabled:         true,
		IntervalSeconds: 300,
		Sources:         []config.ProbeEgressSource{{Name: "http-local", Kind: "http", Target: httpSrv.URL}},
	}
	svc2 := NewService(cfg2, store2, queries, nil)
	svc2.SetSettings(fakeSettings{rows: map[string]any{"probe.egress": &off}})
	svc2.tick(context.Background())

	views2, err := store2.LatestEgress(context.Background(), 24*time.Hour)
	if err != nil {
		t.Fatalf("overlay-off: err=%v", err)
	}
	if len(views2) != 0 {
		t.Fatalf("overlay-off: views = %+v (round should be suppressed)", views2)
	}

	// Case 3: no overlay row — config governs (backward compatibility).
	store3 := openTestStore(t)
	svc3 := NewService(cfg2, store3, queries, nil) // config ON, no settings attached
	svc3.tick(context.Background())
	views3, err := store3.LatestEgress(context.Background(), 24*time.Hour)
	if err != nil || len(views3) != 1 {
		t.Fatalf("config-fallback: views = %+v err=%v (config-on round should run)", views3, err)
	}
}

func TestEgressEnabledOverlayMalformed(t *testing.T) {
	// A row that fails to unmarshal into the policy must fail closed to the
	// startup config value (config OFF ⇒ stay off), same semantics as the
	// copilot overlay's malformed handling.
	queries, _ := openTestQueries(t)
	store := openTestStore(t)
	cfg := testServiceCfg()
	cfg.Egress = config.ProbeEgressConfig{Enabled: false}
	svc := NewService(cfg, store, queries, nil)
	svc.SetSettings(brokenSettings{})
	if svc.egressEnabled() {
		t.Fatalf("malformed overlay must fall back to config (off)")
	}
}

type brokenSettings struct{}

func (brokenSettings) Get(string, any) bool { return false }
