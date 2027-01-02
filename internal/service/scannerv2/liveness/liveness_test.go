// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see the LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not
// accommodate; see LICENSE-COMMERCIAL.md.

package liveness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	fp "github.com/Mi-Bee-Studio/mibee-fingerprints-go"
)

// vectorsPath is repo-relative; the Go test runs with the package dir as CWD,
// the Rust mirror include_str!s the same file from its crate dir.
const vectorsPath = "../../../../contracts/liveness/vectors.json"

type vectorEvidence struct {
	Source     string            `json:"source"`
	Kind       string            `json:"kind"`
	IP         string            `json:"ip"`
	Port       int               `json:"port"`
	RawData    map[string]string `json:"raw_data"`
	ObservedAt string            `json:"observed_at"`
}

type vectorExpect struct {
	Alive       bool     `json:"alive"`
	Basis       string   `json:"basis"`
	Bases       []string `json:"bases"`
	PassiveOnly bool     `json:"passive_only"`
	Kept        int      `json:"kept"`
	At          string   `json:"at"`
}

type vector struct {
	Name                  string           `json:"name"`
	Now                   string           `json:"now"`
	TTLSeconds            int              `json:"ttl_seconds"`
	ARPResolvedDuringScan bool             `json:"arp_resolved_during_scan"`
	Evidence              []vectorEvidence `json:"evidence"`
	Expect                vectorExpect     `json:"expect"`
}

type vectorsFile struct {
	Version           int      `json:"version"`
	DefaultTTLSeconds int      `json:"default_ttl_seconds"`
	Cases             []vector `json:"cases"`
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	if s == "" {
		return time.Time{}
	}
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("bad timestamp %q: %v", s, err)
	}
	return ts
}

func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.FromSlash(vectorsPath))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf vectorsFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if vf.Version != 1 {
		t.Fatalf("unsupported vectors version %d", vf.Version)
	}
	if len(vf.Cases) < 20 {
		t.Fatalf("expected a meaningful vector set, got %d cases", len(vf.Cases))
	}
	defaultTTL := time.Duration(vf.DefaultTTLSeconds) * time.Second

	for _, c := range vf.Cases {
		c := c
		t.Run(c.Name, func(t *testing.T) {
			ev := make([]fp.Evidence, 0, len(c.Evidence))
			for _, e := range c.Evidence {
				ev = append(ev, fp.Evidence{
					Source: e.Source, Kind: e.Kind, IP: e.IP, Port: e.Port,
					RawData: e.RawData, ObservedAt: mustTime(t, e.ObservedAt),
				})
			}
			ttl := defaultTTL
			if c.TTLSeconds > 0 {
				ttl = time.Duration(c.TTLSeconds) * time.Second
			}
			got := Evaluate(ev, Options{
				Now:                   mustTime(t, c.Now),
				SeedTTL:               ttl,
				ARPResolvedDuringScan: c.ARPResolvedDuringScan,
			})

			if got.Alive != c.Expect.Alive {
				t.Fatalf("alive: got %v want %v", got.Alive, c.Expect.Alive)
			}
			if string(got.Basis) != c.Expect.Basis {
				t.Fatalf("basis: got %q want %q", got.Basis, c.Expect.Basis)
			}
			gotBases := make([]string, 0, len(got.Bases))
			for _, b := range got.Bases {
				gotBases = append(gotBases, string(b))
			}
			wantBases := c.Expect.Bases
			if wantBases == nil {
				wantBases = []string{}
			}
			if !reflect.DeepEqual(gotBases, wantBases) {
				t.Fatalf("bases: got %v want %v", gotBases, wantBases)
			}
			if got.PassiveOnly != c.Expect.PassiveOnly {
				t.Fatalf("passive_only: got %v want %v", got.PassiveOnly, c.Expect.PassiveOnly)
			}
			if len(got.Evidence) != c.Expect.Kept {
				t.Fatalf("kept: got %d want %d", len(got.Evidence), c.Expect.Kept)
			}
			if c.Expect.At != "" && !got.At.Equal(mustTime(t, c.Expect.At)) {
				t.Fatalf("at: got %s want %s", got.At.Format(time.RFC3339), c.Expect.At)
			}
		})
	}
}

func TestEventVouchesPresence(t *testing.T) {
	vouch := []string{"mdns", "ssdp", "multicast", "arp_cache", "arp_scan", "conntrack", "dns_log", "hostapd", "lldp_frame", "cdp_frame", "passive:ebpf:nd"}
	for _, s := range vouch {
		if !EventVouchesPresence(s) {
			t.Errorf("%q should vouch for presence", s)
		}
	}
	notVouch := []string{"dhcp_leases", "router_arp", "", "something_new"}
	for _, s := range notVouch {
		if EventVouchesPresence(s) {
			t.Errorf("%q must NOT vouch for presence", s)
		}
	}
}

func TestParseBasis(t *testing.T) {
	for _, b := range precedence {
		if ParseBasis(string(b)) != b {
			t.Errorf("ParseBasis(%q) round-trip failed", b)
		}
	}
	for _, junk := range []string{"", "ICMP", "ping", "magic"} {
		if ParseBasis(junk) != BasisNone {
			t.Errorf("ParseBasis(%q) = %q, want none", junk, ParseBasis(junk))
		}
	}
}

func TestEvaluateZeroNowUsesTimeNow(t *testing.T) {
	got := Evaluate([]fp.Evidence{{Source: "active:icmp", Kind: "echo"}}, Options{})
	if !got.Alive || got.Basis != BasisICMP {
		t.Fatalf("zero Now must still evaluate active responses: %+v", got)
	}
	if got.At.IsZero() {
		t.Fatalf("At must be stamped")
	}
}
