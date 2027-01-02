//! SPDX-License-Identifier: AGPL-3.0-or-later
//!
//! Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//!
//! This file is part of MiBee Steward, distributed under the GNU Affero
//! General Public License v3.0 or later; see the LICENSE for the full text. A
//! commercial license is available for use cases the AGPL does not
//! accommodate; see LICENSE-COMMERCIAL.md.

//! Host-liveness contract — the Rust mirror of the Go center's
//! `internal/service/scannerv2/liveness`.
//!
//! Both engines used to treat "any evidence at all" as alive
//! (`evidence.is_empty()` ⇒ dead). Evidence comes in three grades, however,
//! and only two of them are presence:
//!
//! * **Response** — the target answered a probe *during this scan* (ICMP
//!   echo, TCP connect/RST, UDP reply, SNMP, HTTP/TLS/SMB/RTSP...). Presence.
//! * **Identity-only** — a record *about* the device: the kernel ARP-cache
//!   row, a reverse-DNS answer, a DHCP lease, a router's ARP table. The
//!   responder was the agent's own kernel or a DNS server, never the target.
//!   Not presence; treating it as presence minted an "online" row per lease
//!   and per PTR record.
//! * **Passive observation** — a frame/fact the device itself produced
//!   (mDNS/SSDP announcement, NDP/eBPF sighting, conntrack flow, DNS query,
//!   hostapd association, a neighbour entry the kernel resolved during this
//!   scan). Presence, but time-bounded: an announcement from three days ago
//!   vouches for nothing, so it expires after the seed TTL.
//!
//! `contracts/liveness/vectors.json` pins this module and the Go original to
//! the same answers; both test suites load it. Change the contract on one
//! side, extend the vectors, and the other side fails until it agrees.

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use mibee_fingerprints::Evidence;

/// The evidence class that proved presence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Basis {
    Icmp,
    Tcp,
    Snmp,
    App,
    Udp,
    /// The agent's kernel neighbour entry for the host went from absent to
    /// resolved inside this scan: the device answered ARP.
    Arp,
    /// A fresh passive observation (seed); the device answered no probe.
    Passive,
}

impl Basis {
    pub fn as_str(&self) -> &'static str {
        match self {
            Basis::Icmp => "icmp",
            Basis::Tcp => "tcp",
            Basis::Snmp => "snmp",
            Basis::App => "app",
            Basis::Udp => "udp",
            Basis::Arp => "arp",
            Basis::Passive => "passive",
        }
    }

    /// Wire/tuple decoding. An unknown value yields `None` so nothing can
    /// invent a basis the contract cannot explain.
    pub fn parse(s: &str) -> Option<Basis> {
        PRECEDENCE.iter().copied().find(|b| b.as_str() == s)
    }

    fn rank(self) -> usize {
        PRECEDENCE
            .iter()
            .position(|b| *b == self)
            .unwrap_or(PRECEDENCE.len())
    }
}

/// Strongest first; index 0 is the strongest.
const PRECEDENCE: [Basis; 7] = [
    Basis::Icmp,
    Basis::Tcp,
    Basis::Snmp,
    Basis::App,
    Basis::Udp,
    Basis::Arp,
    Basis::Passive,
];

/// One scan cadence plus the discovery poll: an older announcement belongs to
/// a previous cycle and must not keep a host alive.
pub const DEFAULT_SEED_TTL_SECS: i64 = 600;

pub const SOURCE_ARP: &str = "active:arp";
pub const SOURCE_RDNS: &str = "active:rdns";

const PREFIX_ACTIVE: &str = "active:";
const PREFIX_PASSIVE: &str = "passive:";

/// Passive sources whose observation is a frame (or a kernel/flow fact) that
/// proves the DEVICE acted. An allow-list on purpose: an unknown source must
/// never mint presence by accident.
const LIVENESS_GRADE_SEEDS: &[&str] = &[
    "discovery:multicast",
    "discovery:arp_cache",
    "discovery:arp_scan",
    "discovery:conntrack",
    "discovery:dns_log",
    "discovery:hostapd",
    "discovery:lldp_frame",
    "discovery:cdp_frame",
];

fn is_liveness_grade_seed(source: &str) -> bool {
    source.starts_with(PREFIX_PASSIVE) || LIVENESS_GRADE_SEEDS.contains(&source)
}

/// Discovery-coordinator sighting names (what `Discovery::sweep` and the
/// multicast/eBPF sources report under) that observed the DEVICE act, as
/// opposed to reading a record about it.
const LIVENESS_GRADE_EVENTS: &[&str] = &[
    "mdns",
    "ssdp",
    "multicast",
    "arp_cache",
    "arp_scan",
    "conntrack",
    "dns_log",
    "hostapd",
    "lldp_frame",
    "cdp_frame",
];

/// Whether a passive sighting source may report a host alive without a probe.
/// Table-reading sources (`dhcp_leases`, `router_arp`) must not: a lease is a
/// booking, a router's ARP row is a memory.
pub fn event_vouches_presence(source: &str) -> bool {
    if source.starts_with(PREFIX_PASSIVE) {
        return true;
    }
    LIVENESS_GRADE_EVENTS.contains(&source)
        || LIVENESS_GRADE_EVENTS.contains(&source.strip_prefix("discovery:").unwrap_or(source))
}

fn basis_for_active_source(source: &str) -> Basis {
    match source {
        "active:icmp" => Basis::Icmp,
        "active:tcp" => Basis::Tcp,
        "active:snmp" => Basis::Snmp,
        s if s.ends_with("_mib") => Basis::Snmp,
        "active:mdns" | "active:ssdp" | "active:netbios" | "active:wsdiscovery" => Basis::Udp,
        _ => Basis::App,
    }
}

/// Outcome of [`evaluate`].
#[derive(Debug, Clone)]
pub struct Verdict {
    pub alive: bool,
    /// Strongest basis that fired (`None` when not alive).
    pub basis: Option<Basis>,
    /// Every basis that fired, strongest first.
    pub bases: Vec<Basis>,
    /// Observation time of `basis`: active responses and the ARP resolution
    /// are observed at `Options::now`; a passive seed carries its own time.
    pub at: DateTime<Utc>,
    /// Presence rests solely on a fresh passive observation.
    pub passive_only: bool,
    /// The input with stale seeds dropped, original order kept.
    pub evidence: Vec<Evidence>,
}

/// Parameters for [`evaluate`].
#[derive(Debug, Clone)]
pub struct Options {
    pub now: DateTime<Utc>,
    pub seed_ttl: ChronoDuration,
    /// The agent's LOCAL kernel neighbour entry for the host went from absent
    /// (pre-gather read) to resolved (post-gather read). Must come from local
    /// reads only — a router-table MAC proves nothing about this scan.
    pub arp_resolved_during_scan: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            now: Utc::now(),
            seed_ttl: ChronoDuration::seconds(DEFAULT_SEED_TTL_SECS),
            arp_resolved_during_scan: false,
        }
    }
}

fn observed_at(ev: &Evidence) -> Option<DateTime<Utc>> {
    if ev.observed_at.is_empty() {
        return None;
    }
    DateTime::parse_from_rfc3339(&ev.observed_at)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// Apply the contract to one host's evidence.
///
/// Keeps every active probe output plus every FRESH seed (identity-grade seeds
/// still enrich classification — a lease hostname is a valid hint — they just
/// cannot make the host alive). Stale seeds are removed outright: they may
/// describe the address's previous occupant.
pub fn evaluate(evidence: &[Evidence], opt: Options) -> Verdict {
    let ttl = if opt.seed_ttl <= ChronoDuration::zero() {
        ChronoDuration::seconds(DEFAULT_SEED_TTL_SECS)
    } else {
        opt.seed_ttl
    };
    let cutoff = opt.now - ttl;

    let mut kept = Vec::with_capacity(evidence.len());
    let mut fired: Vec<Basis> = Vec::new();
    let mut passive_at: Option<DateTime<Utc>> = None;

    let mut mark = |fired: &mut Vec<Basis>, b: Basis| {
        if !fired.contains(&b) {
            fired.push(b);
        }
    };

    for ev in evidence {
        if ev.source.starts_with(PREFIX_ACTIVE) {
            kept.push(ev.clone());
            if ev.source == SOURCE_ARP || ev.source == SOURCE_RDNS {
                continue; // identity-only active sources never confer presence
            }
            mark(&mut fired, basis_for_active_source(&ev.source));
            continue;
        }
        // Passive observation: expires.
        let Some(at) = observed_at(ev) else { continue };
        if at < cutoff {
            continue;
        }
        kept.push(ev.clone());
        if is_liveness_grade_seed(&ev.source) {
            mark(&mut fired, Basis::Passive);
            if passive_at.is_none_or(|p| at > p) {
                passive_at = Some(at);
            }
        }
    }

    if opt.arp_resolved_during_scan {
        mark(&mut fired, Basis::Arp);
    }

    let mut verdict = Verdict {
        alive: false,
        basis: None,
        bases: Vec::new(),
        at: opt.now,
        passive_only: false,
        evidence: kept,
    };
    if fired.is_empty() {
        return verdict;
    }
    fired.sort_by_key(|b| b.rank());
    verdict.alive = true;
    verdict.basis = Some(fired[0]);
    verdict.bases = fired;
    if verdict.basis == Some(Basis::Passive) {
        verdict.at = passive_at.unwrap_or(opt.now);
    }
    verdict.passive_only = verdict.bases.len() == 1 && verdict.basis == Some(Basis::Passive);
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../contracts/liveness/vectors.json"
    ));

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s)
            .expect("rfc3339 timestamp")
            .with_timezone(&Utc)
    }

    /// The shared vectors: every case must produce exactly the expected
    /// verdict. The Go original runs the same file.
    #[test]
    fn shared_vectors_match_go() {
        let vf: serde_json::Value = serde_json::from_str(VECTORS).expect("vectors json");
        assert_eq!(vf["version"], 1, "unsupported vectors version");
        let default_ttl = ChronoDuration::seconds(vf["default_ttl_seconds"].as_i64().unwrap());
        let cases = vf["cases"].as_array().expect("cases");
        assert!(cases.len() >= 20, "expected a meaningful vector set");
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let now = ts(case["now"].as_str().unwrap());
            let ttl = match case["ttl_seconds"].as_i64() {
                Some(0) | None => default_ttl,
                Some(s) => ChronoDuration::seconds(s),
            };
            let evidence: Vec<Evidence> = case["evidence"]
                .as_array()
                .expect("evidence")
                .iter()
                .map(|e| {
                    let raw_data = e["raw_data"].as_object().map(|m| {
                        m.iter()
                            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                            .collect()
                    });
                    Evidence {
                        source: e["source"].as_str().unwrap_or("").to_string(),
                        kind: e["kind"].as_str().unwrap_or("").to_string(),
                        ip: e["ip"].as_str().unwrap_or("").to_string(),
                        port: e["port"].as_i64().unwrap_or(0),
                        protocol: String::new(),
                        raw_data,
                        confidence: 0.0,
                        observed_at: e["observed_at"].as_str().unwrap_or("").to_string(),
                    }
                })
                .collect();
            let got = evaluate(
                &evidence,
                Options {
                    now,
                    seed_ttl: ttl,
                    arp_resolved_during_scan: case["arp_resolved_during_scan"]
                        .as_bool()
                        .unwrap_or(false),
                },
            );
            let exp = &case["expect"];
            assert_eq!(got.alive, exp["alive"].as_bool().unwrap(), "{name}: alive");
            assert_eq!(
                got.basis.map(|b| b.as_str()).unwrap_or(""),
                exp["basis"].as_str().unwrap(),
                "{name}: basis"
            );
            let got_bases: Vec<&str> = got.bases.iter().map(|b| b.as_str()).collect();
            let want_bases: Vec<&str> = exp["bases"]
                .as_array()
                .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect())
                .unwrap_or_default();
            assert_eq!(got_bases, want_bases, "{name}: bases");
            assert_eq!(
                got.passive_only,
                exp["passive_only"].as_bool().unwrap(),
                "{name}: passive_only"
            );
            assert_eq!(
                got.evidence.len(),
                exp["kept"].as_u64().unwrap() as usize,
                "{name}: kept"
            );
            if let Some(at) = exp["at"].as_str() {
                assert_eq!(got.at, ts(at), "{name}: at");
            }
        }
    }

    #[test]
    fn event_vouches_presence_matches_go() {
        for s in [
            "mdns",
            "ssdp",
            "multicast",
            "arp_cache",
            "arp_scan",
            "conntrack",
            "dns_log",
            "hostapd",
            "lldp_frame",
            "cdp_frame",
            "passive:ebpf:nd",
            "discovery:dns_log",
        ] {
            assert!(event_vouches_presence(s), "{s} should vouch for presence");
        }
        for s in [
            "dhcp_leases",
            "router_arp",
            "",
            "something_new",
            "discovery:dhcp_leases",
        ] {
            assert!(
                !event_vouches_presence(s),
                "{s} must NOT vouch for presence"
            );
        }
    }

    #[test]
    fn basis_roundtrip() {
        for b in PRECEDENCE {
            assert_eq!(Basis::parse(b.as_str()), Some(b));
        }
        assert_eq!(Basis::parse("ICMP"), None);
        assert_eq!(Basis::parse("magic"), None);
    }
}
