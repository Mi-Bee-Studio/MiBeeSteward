// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see the LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not
// accommodate; see LICENSE-COMMERCIAL.md.

package scannerv2

import (
	"context"
	"testing"
	"time"
)

// These tests pin the orchestrator's integration with the liveness contract
// (package liveness): the per-host Run must never report a host alive on
// identity-only evidence, must report WHAT proved presence, and must honor
// the pre/post neighbour reads for the arp basis.

func livenessOrch(reg *Registry) *Orchestrator {
	return NewOrchestrator(reg, newRecordRepo(), OrchestratorConfig{MaxConcurrentHosts: 1}, nil)
}

// TestRun_IdentityOnlyEvidenceIsNotAlive: a kernel ARP-cache row and a
// reverse-DNS answer describe the host; neither proves it answered anything.
// This is the dual-center ghost factory (lease/PTR-backed rows marked online).
func TestRun_IdentityOnlyEvidenceIsNotAlive(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterProbe(stubProbe{name: "active:arp", ev: []Evidence{
		{Kind: "mac", IP: "10.0.0.5", RawData: map[string]string{"mac": "aa:bb:cc:dd:ee:05"}},
	}})
	reg.RegisterProbe(stubProbe{name: "active:rdns", ev: []Evidence{
		{Kind: "hostname", IP: "10.0.0.5", RawData: map[string]string{"hostname": "phone.tail1234.ts.net"}},
	}})
	orch := livenessOrch(reg)
	// A pre-existing cache row (present before gather) is not a resolution.
	orch.SetARPLookups(func(string) string { return "aa:bb:cc:dd:ee:05" }, func(string) string { return "aa:bb:cc:dd:ee:05" })

	rep := orch.Run(context.Background(), "10.0.0.5", ProbeHint{Timeout: time.Second})
	if rep.Alive {
		t.Fatalf("ARP-cache row + rDNS answer must not be presence; got alive basis %q", rep.LivenessBasis)
	}
	if rep.LivenessBasis != "" || len(rep.LivenessBases) != 0 {
		t.Fatalf("no basis may fire, got %q %v", rep.LivenessBasis, rep.LivenessBases)
	}
	// Identity evidence is still kept for the record (it is true, just not presence).
	if len(rep.Evidence) != 2 {
		t.Fatalf("identity evidence must be kept, got %d rows", len(rep.Evidence))
	}
}

// TestRun_ARPResolvedDuringScanIsPresence: the neighbour entry was absent
// before gather and resolved after — the device answered ARP inside this scan.
func TestRun_ARPResolvedDuringScanIsPresence(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterProbe(stubProbe{name: "active:icmp", ev: nil}) // ICMP dropped by the device
	orch := livenessOrch(reg)
	orch.SetARPLookups(func(string) string { return "" }, func(string) string { return "aa:bb:cc:dd:ee:06" })

	rep := orch.Run(context.Background(), "10.0.0.6", ProbeHint{Timeout: time.Second})
	if !rep.Alive || rep.LivenessBasis != "arp" {
		t.Fatalf("a neighbour resolved during the scan is presence; got alive=%v basis=%q", rep.Alive, rep.LivenessBasis)
	}
	if rep.LivenessAt.IsZero() {
		t.Fatalf("LivenessAt must be stamped")
	}
}

// TestRun_ARPLookupsNotWiredMeansNoArpBasis: without both local reads the arp
// basis can never fire (a router-table MAC is not a local resolution).
func TestRun_ARPLookupsNotWiredMeansNoArpBasis(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterProbe(stubProbe{name: "active:icmp", ev: nil})
	orch := livenessOrch(reg)
	// Only the MAC resolver (which in production may fall back to a router's
	// SNMP ARP table) answers; no local pre/post reads are wired.
	orch.SetMACResolver(func(string) (string, string, string, string) { return "aa:bb:cc:dd:ee:07", "eth0", "", "" })

	rep := orch.Run(context.Background(), "10.0.0.7", ProbeHint{Timeout: time.Second})
	if rep.Alive {
		t.Fatalf("a resolver MAC without local ARP reads must not confer presence (basis %q)", rep.LivenessBasis)
	}
}

// TestRun_FreshPassiveSeedIsPassiveOnlyPresence: an overheard mDNS announcement
// within the TTL keeps a probe-silent device visible, flagged passive.
func TestRun_FreshPassiveSeedIsPassiveOnlyPresence(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterProbe(stubProbe{name: "active:icmp", ev: nil})
	orch := livenessOrch(reg)
	seen := time.Now().Add(-2 * time.Minute)
	orch.SetSeedEvidence(func(string) []Evidence {
		return []Evidence{{Kind: "mdns", Source: "discovery:multicast", IP: "10.0.0.8", ObservedAt: seen,
			RawData: map[string]string{"services": "_hap._tcp"}}}
	})

	rep := orch.Run(context.Background(), "10.0.0.8", ProbeHint{Timeout: time.Second})
	if !rep.Alive || rep.LivenessBasis != "passive" {
		t.Fatalf("fresh passive seed is presence; got alive=%v basis=%q", rep.Alive, rep.LivenessBasis)
	}
	if len(rep.LivenessBases) != 1 {
		t.Fatalf("passive-only must have exactly one basis, got %v", rep.LivenessBases)
	}
	if !rep.LivenessAt.Equal(seen) {
		t.Fatalf("LivenessAt must be the announcement time %v, got %v", seen, rep.LivenessAt)
	}
}

// TestRun_StaleSeedIsDroppedEntirely: an announcement older than the TTL is
// removed from the evidence (it may name the previous occupant) and the host
// is not alive.
func TestRun_StaleSeedIsDroppedEntirely(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterProbe(stubProbe{name: "active:icmp", ev: nil})
	orch := livenessOrch(reg)
	stale := time.Now().Add(-3 * time.Hour)
	orch.SetSeedEvidence(func(string) []Evidence {
		return []Evidence{{Kind: "mdns", Source: "discovery:multicast", IP: "10.0.0.9", ObservedAt: stale,
			RawData: map[string]string{"services": "_hap._tcp"}}}
	})

	rep := orch.Run(context.Background(), "10.0.0.9", ProbeHint{Timeout: time.Second})
	if rep.Alive {
		t.Fatalf("a stale seed must not keep a host alive (basis %q)", rep.LivenessBasis)
	}
	if len(rep.Evidence) != 0 {
		t.Fatalf("stale seed must be dropped from evidence, got %+v", rep.Evidence)
	}
}

// TestRun_ICMPOutrankPassiveSeed: with both a response and a fresh passive
// seed the strongest basis is reported and the row is not passive-only.
func TestRun_ICMPOutrankPassiveSeed(t *testing.T) {
	reg := NewRegistry()
	reg.RegisterProbe(stubProbe{name: "active:icmp", ev: []Evidence{{Kind: "echo", IP: "10.0.0.10", Protocol: "icmp"}}})
	orch := livenessOrch(reg)
	orch.SetSeedEvidence(func(string) []Evidence {
		return []Evidence{{Kind: "ssdp", Source: "discovery:multicast", IP: "10.0.0.10", ObservedAt: time.Now()}}
	})

	rep := orch.Run(context.Background(), "10.0.0.10", ProbeHint{Timeout: time.Second})
	if !rep.Alive || rep.LivenessBasis != "icmp" {
		t.Fatalf("icmp must outrank passive; got alive=%v basis=%q", rep.Alive, rep.LivenessBasis)
	}
	if len(rep.LivenessBases) != 2 || rep.LivenessBases[0] != "icmp" || rep.LivenessBases[1] != "passive" {
		t.Fatalf("bases = %v, want [icmp passive]", rep.LivenessBases)
	}
}
