// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see the LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not
// accommodate; see LICENSE-COMMERCIAL.md.

// Package liveness is the project-wide host-liveness contract: it decides
// whether a scan's evidence proves that a host is ON THE WIRE RIGHT NOW, and
// records WHAT proved it.
//
// Why a contract (2027-01, dual-center data audit): both engines used to
// treat "any evidence at all" as alive (`len(evidence) > 0`). Evidence,
// however, comes in three grades and only one of them is presence:
//
//   - RESPONSE evidence — the target answered a probe during this scan
//     (ICMP echo, TCP connect/RST, UDP reply, SNMP, HTTP/TLS/SMB/RTSP...).
//     Presence.
//   - IDENTITY-ONLY evidence — a kernel ARP-cache row, a reverse-DNS answer,
//     a DHCP lease, a router's ARP table. These say the device WAS here (or
//     is booked here); the responder was the scanner's own kernel or a DNS
//     server, never the target. Not presence. Treating them as presence is
//     what turned a /24 of DHCP leases and PTR records into "online" rows.
//   - PASSIVE observations — frames the device itself sent (mDNS/SSDP
//     announcements, NDP/eBPF sightings, conntrack flows, DNS queries,
//     hostapd associations). Presence, but time-bounded: an announcement
//     from three days ago vouches for nothing, so a passive observation
//     expires (SeedTTL).
//
// The Go center engine evaluates this contract in the orchestrator; the Rust
// agent (agent-rs/crates/mibee-agent/src/engine/liveness.rs) mirrors it
// one-to-one. contracts/liveness/vectors.json pins BOTH implementations to
// the same answers: change the contract here, extend the vectors, and both
// test suites fail until the mirror agrees.
package liveness

import (
	"sort"
	"strings"
	"time"

	fp "github.com/Mi-Bee-Studio/mibee-fingerprints-go"
)

// Basis names the evidence class that proved presence. The empty basis means
// "nothing proved presence".
type Basis string

const (
	BasisNone    Basis = ""
	BasisICMP    Basis = "icmp"    // echo reply
	BasisTCP     Basis = "tcp"     // connect success, banner, or RST (port_closed)
	BasisSNMP    Basis = "snmp"    // sys* Get or any *_mib walk
	BasisApp     Basis = "app"     // http, tls, smb, rtsp, onvif, http_metrics, ...
	BasisUDP     Basis = "udp"     // mDNS, SSDP, NetBIOS, WS-Discovery reply
	BasisARP     Basis = "arp"     // kernel neighbour entry created DURING this scan
	BasisPassive Basis = "passive" // fresh passive observation (seed)
)

// DefaultSeedTTL bounds how long a passive observation vouches for presence.
// One scan cadence (10 min) plus the discovery poll interval: an announcement
// older than that belongs to a previous cycle and must not keep a host alive.
const DefaultSeedTTL = 10 * time.Minute

// Source prefixes / well-known sources. Kept as constants so the engine, the
// discovery coordinator and the tests never disagree on a literal.
const (
	prefixActive  = "active:"
	prefixPassive = "passive:"

	// SourceARP is the kernel neighbour-cache READ (probe/arp.go). It is a
	// lookup in the scanner's own table, not an exchange with the target.
	SourceARP = "active:arp"
	// SourceRDNS is a PTR answer. The responder is the DNS server.
	SourceRDNS = "active:rdns"
)

// livenessGradeSeeds lists every passive source whose observation is a frame
// (or a kernel/flow fact) that proves the DEVICE acted: it may vouch for
// presence while fresh. Deliberately an allow-list: an unknown source must
// never mint presence by accident — register it here after proving it
// observes the device, not a table about the device.
var livenessGradeSeeds = map[string]bool{
	"discovery:multicast":  true, // overheard mDNS/SSDP from the device
	"discovery:arp_cache":  true, // the scanner's kernel just resolved it
	"discovery:arp_scan":   true, // answered an active who-has
	"discovery:conntrack":  true, // holds an ESTABLISHED/ASSURED flow
	"discovery:dns_log":    true, // sent a DNS query
	"discovery:hostapd":    true, // associated to the local AP
	"discovery:lldp_frame": true, // sent an LLDPDU
	"discovery:cdp_frame":  true, // sent a CDP frame
}

// isLivenessGradeSeed reports whether a passive source vouches for presence.
// eBPF sightings (passive:ebpf:*) are packets the device emitted by
// construction, so the whole namespace is liveness-grade.
func isLivenessGradeSeed(source string) bool {
	if strings.HasPrefix(source, prefixPassive) {
		return true
	}
	return livenessGradeSeeds[source]
}

// livenessGradeEvents maps discovery-coordinator event sources (the short
// names sources pass to Emit) onto the same grade. Sources that read a table
// about devices (dhcp_leases, router_arp) are identity-grade.
var livenessGradeEvents = map[string]bool{
	"mdns":       true,
	"ssdp":       true,
	"multicast":  true,
	"arp_cache":  true,
	"arp_scan":   true,
	"conntrack":  true,
	"dns_log":    true,
	"hostapd":    true,
	"lldp_frame": true,
	"cdp_frame":  true,
}

// EventVouchesPresence reports whether a discovery-coordinator sighting
// (NewHostEvent.Source) observed the DEVICE act, as opposed to reading a
// record about it. Only such a sighting may synthesize a device row without a
// positive probe; a lease table row must pass a probe first. Sources name
// themselves inconsistently ("arp_cache" vs "discovery:dns_log"), so the
// "discovery:" prefix is tolerated.
func EventVouchesPresence(source string) bool {
	if strings.HasPrefix(source, prefixPassive) {
		return true
	}
	if v, ok := livenessGradeEvents[source]; ok {
		return v
	}
	return livenessGradeEvents[strings.TrimPrefix(source, "discovery:")]
}

// basisForActiveSource maps a response-bearing active source onto its basis.
func basisForActiveSource(source string) Basis {
	switch {
	case source == "active:icmp":
		return BasisICMP
	case source == "active:tcp":
		return BasisTCP
	case source == "active:snmp" || strings.HasSuffix(source, "_mib"):
		return BasisSNMP
	case source == "active:mdns" || source == "active:ssdp" ||
		source == "active:netbios" || source == "active:wsdiscovery":
		return BasisUDP
	default:
		return BasisApp
	}
}

// precedence orders the bases strongest-first; index 0 is the strongest.
var precedence = []Basis{BasisICMP, BasisTCP, BasisSNMP, BasisApp, BasisUDP, BasisARP, BasisPassive}

func rank(b Basis) int {
	for i, p := range precedence {
		if p == b {
			return i
		}
	}
	return len(precedence)
}

// Verdict is the outcome of Evaluate: whether the host is present, what proved
// it, and the evidence worth keeping (stale passive observations removed).
type Verdict struct {
	// Alive is true iff at least one basis fired.
	Alive bool
	// Basis is the strongest basis that fired ("" when not alive).
	Basis Basis
	// Bases lists every basis that fired, strongest first.
	Bases []Basis
	// At is when the strongest basis was observed. Active responses and the
	// ARP resolution are observed at Options.Now; a passive seed carries its
	// own ObservedAt.
	At time.Time
	// PassiveOnly is true when presence rests solely on a fresh passive
	// observation: the device is on the wire but answered no probe.
	PassiveOnly bool
	// Evidence is the input with stale seeds dropped, original order kept
	// (seeds first, as the engine prepends them).
	Evidence []fp.Evidence
}

// Options parameterizes Evaluate.
type Options struct {
	// Now is the evaluation instant (scan time). Zero means time.Now().
	Now time.Time
	// SeedTTL bounds a passive observation's validity. <= 0 means DefaultSeedTTL.
	SeedTTL time.Duration
	// ARPResolvedDuringScan is true when the scanner's kernel neighbour
	// entry for this IP went from absent to resolved inside this scan: the
	// device answered ARP. A pre-existing (possibly STALE) entry does NOT
	// count — the orchestrator compares a pre-gather and a post-gather read.
	ARPResolvedDuringScan bool
}

// Evaluate applies the liveness contract to one host's evidence.
//
// The returned Evidence keeps every active probe output plus every FRESH seed
// (both grades: identity-grade seeds still enrich classification — a lease
// hostname is a valid hint — they just cannot make the host alive). Stale
// seeds are removed outright: they may describe the address's previous
// occupant and must not reach the classifiers either.
func Evaluate(evidence []fp.Evidence, opt Options) Verdict {
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	ttl := opt.SeedTTL
	if ttl <= 0 {
		ttl = DefaultSeedTTL
	}
	cutoff := now.Add(-ttl)

	var kept []fp.Evidence
	if len(evidence) > 0 {
		kept = make([]fp.Evidence, 0, len(evidence))
	}
	fired := map[Basis]bool{}
	var passiveAt time.Time

	for _, ev := range evidence {
		if strings.HasPrefix(ev.Source, prefixActive) {
			kept = append(kept, ev)
			// Identity-only active sources never confer presence.
			if ev.Source == SourceARP || ev.Source == SourceRDNS {
				continue
			}
			fired[basisForActiveSource(ev.Source)] = true
			continue
		}
		// Passive observation: expires.
		if ev.ObservedAt.IsZero() || ev.ObservedAt.Before(cutoff) {
			continue
		}
		kept = append(kept, ev)
		if isLivenessGradeSeed(ev.Source) {
			fired[BasisPassive] = true
			if ev.ObservedAt.After(passiveAt) {
				passiveAt = ev.ObservedAt
			}
		}
	}

	if opt.ARPResolvedDuringScan {
		fired[BasisARP] = true
	}

	v := Verdict{Evidence: kept}
	if len(fired) == 0 {
		return v
	}
	for _, b := range precedence {
		if fired[b] {
			v.Bases = append(v.Bases, b)
		}
	}
	v.Alive = true
	v.Basis = v.Bases[0]
	switch v.Basis {
	case BasisPassive:
		v.At = passiveAt
	default:
		v.At = now
	}
	v.PassiveOnly = len(v.Bases) == 1 && v.Basis == BasisPassive
	return v
}

// SortBases orders a basis slice strongest-first (helper for callers that
// assemble Bases from several sources, e.g. the wire ingest).
func SortBases(bases []Basis) {
	sort.SliceStable(bases, func(i, j int) bool { return rank(bases[i]) < rank(bases[j]) })
}

// ParseBasis validates a basis string from the wire (agents report it); an
// unknown value yields BasisNone so a buggy agent can never invent a basis.
func ParseBasis(s string) Basis {
	b := Basis(s)
	if rank(b) < len(precedence) {
		return b
	}
	return BasisNone
}
