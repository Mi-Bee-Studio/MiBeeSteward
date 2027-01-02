// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

// Package discovery implements the long-running passive host-discovery
// service.
//
// It complements the cron-driven full-subnet scan with a near-zero-traffic
// watcher that spots newly-appeared hosts and feeds them into the runner's
// device bridge (so they get device_added change events + heartbeat seeding)
// without waiting for the next scheduled scan.
//
// The discovery and identification concerns are decoupled:
//   - discovery (this package): cheap, continuous, mostly passive, answer
//     "did a NEW host show up?" via ARP-table diffs and mDNS/SSDP listening.
//   - identification (the existing scannerv2 probe/classify pipeline): run on
//     demand for a SINGLE newly-discovered IP, not the whole subnet.
//
// Sources emit NewHostEvents into the coordinator, which dedupes against both a
// short memory window (to avoid reprocessing the same burst) and the device DB
// (so only genuinely-unknown hosts trigger the expensive single-IP identify
// scan). All sources share the single coordinator goroutine for serialization,
// so the runner's device-bridge upserts are never concurrent with themselves.
package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"mibee-steward/internal/service/identity"
	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/engine"
	"mibee-steward/internal/service/scannerv2/liveness"
	"mibee-steward/internal/service/scannerv2/runner"
)

// NewHostEvent is what each discovery source produces: a host it has just
// noticed that it wants the coordinator to consider. MAC is optional (router
// ARP carries it; an mDNS-only sighting may not). Hints carry source-specific
// clues (e.g. an mDNS _onvif._tcp service → camera hint) the coordinator can
// attach to the synthesized report.
type NewHostEvent struct {
	IP         string
	MAC        string
	Source     string
	Hints      map[string]string
	Details    map[string]string
	ObservedAt time.Time
}

// HostSink is the coordinator's outlet: it hands a synthesized HostReport to
// the runner's device bridge. The runner's ApplyReport satisfies this via a
// thin adapter (the runner lives in a sibling package and uses sql.NullInt64,
// so the adapter keeps this package free of that detail).
type HostSink interface {
	// Apply runs rep through the device bridge (create/update + change detection
	// + heartbeat seeding). Returns whether the host was newly created.
	Apply(ctx context.Context, rep scannerv2.HostReport) (isNew bool)
}

// Identifier runs the full single-IP identification pipeline (the existing
// scannerv2 probe/classify/cascade set) against one IP and returns the
// resulting HostReport. The *engine.Engine satisfies this directly.
type Identifier interface {
	Identify(ctx context.Context, ip string) (scannerv2.HostReport, bool)
}

// engineIdentifier adapts *engine.Engine to the Identifier interface. It
// returns (report, true) when the host was alive and produced a report.
type engineIdentifier struct {
	engine *engine.Engine
}

func (e *engineIdentifier) Identify(ctx context.Context, ip string) (scannerv2.HostReport, bool) {
	if e.engine == nil {
		return scannerv2.HostReport{}, false
	}
	reports, err := e.engine.ScanTargets(ctx, ip, false, 0)
	if err != nil || len(reports) == 0 {
		return scannerv2.HostReport{}, false
	}
	rep := reports[0]
	return rep, rep.Alive
}

// Config configures the coordinator. Source-level enable flags live on each
// source's own config; this is the cross-cutting behavior.
type Config struct {
	// Interval is the poll cadence for the ARP-based sources (router_arp,
	// arp_cache). The multicast source ignores this (it listens continuously).
	Interval time.Duration
	// TriggerIdentify, when true, runs a single-IP full identification scan on
	// each genuinely-new host so it gets a type + services immediately. When
	// false, only a sighting that itself vouches for presence (the device
	// transmitted: mDNS/SSDP, ARP resolution, a conntrack flow...) is recorded,
	// as inferred_type="unknown" + a bare ICMP heartbeat. A table-reading
	// source (DHCP leases, router ARP) must pass a probe first either way: a
	// lease says the device is booked here, not that it is here.
	TriggerIdentify bool
	// SeedTTL bounds how long a passive observation stays usable as seed
	// evidence (and may vouch for presence). <= 0 selects the liveness
	// contract default. The engine's evaluator and this cache must agree.
	SeedTTL time.Duration
}

// seedTTL resolves the effective observation TTL.
func (c Config) seedTTL() time.Duration {
	if c.SeedTTL <= 0 {
		return liveness.DefaultSeedTTL
	}
	return c.SeedTTL
}

// Service is the passive-discovery coordinator. It owns the sources and the
// single consumer goroutine that processes NewHostEvents.
type Service struct {
	cfg      Config
	sink     HostSink
	ident    Identifier
	nid      sql.NullInt64
	db       *sql.DB // for the "is this host already known?" pre-check
	identity *identity.Service
	logger   *slog.Logger

	events chan NewHostEvent
	cancel context.CancelFunc
	done   chan struct{}

	// recent is a short memory window keyed by IP: hosts seen by the coordinator
	// within dedupTTL are not reprocessed even if another source reports them
	// again in the same burst. This is independent of the DB pre-check: the DB
	// check answers "is this host new to the system?", this answers "have I
	// already handled this IP in the last few minutes?".
	recent   map[string]time.Time
	recentMu sync.Mutex

	// obs is the passive-observation cache keyed by IP: the latest overheard
	// facts about a host (lease hostname, mDNS service announcements, SSDP
	// self-identifications) that scans pull as SEED EVIDENCE into the
	// fingerprint classifiers (#377, on real networks the passive channel is
	// often the ONLY source of these signals; active mDNS queries frequently
	// go unanswered). Sources call Observe; the engine's seed hook (wired in
	// routes.go) reads it via EvidenceFor.
	obs   map[string][]scannerv2.Evidence
	obsMu sync.Mutex

	// Observable runtime counters (atomic, read by the status endpoint from a
	// different goroutine than the consumer loop that writes them). These make
	// the service's internal behavior queryable without scraping logs.
	stats      statsSnapshot
	statsMu    sync.RWMutex
	nets       *NetworkResolver // gates off-subnet sightings; nil without a DB
	prom       *metrics         // Prometheus mirror of the same decision points; nil = disabled
	startedAt  time.Time
	lastEvents []recentEvent // ring of the most-recent handled events (status endpoint)
	sources    []string      // names of active discovery sources (for status endpoint)
}

// statsSnapshot holds the cumulative counters reported by Status(). They are
// written under statsMu (handle runs on the single consumer goroutine) and read
// by the status endpoint, so a RWMutex is sufficient, no atomics needed.
type statsSnapshot struct {
	EventsReceived      int64 // total events pushed into the consumer
	SuppressedRecent    int64 // dropped by the 5-min memory dedup
	KnownHostSkipped    int64 // dropped by the DB pre-check (already tracked)
	IdentifyTriggered   int64 // single-IP identify scan ran
	IdentifyAlive       int64 // identify scan found the host alive
	IdentifyDead        int64 // identify scan found the host unresponsive (recorded only when the sighting itself vouches for presence)
	DeviceRecorded      int64 // sink.Apply created a new device
	MACOnlyEnriched     int64 // MAC-only sighting merged wifi telemetry into a known device
	MACOnlyAnchored     int64 // MAC-only sighting of an unknown chassis synthesized a device row (#522)
	OffNetworkDropped   int64 // dropped: matched no known CIDR while geometry exists
	IdentityOnlySkipped int64 // dropped: a table-reading sighting failed its probe (no presence proof)
}

// recentEvent is one entry in the status endpoint's "last N discoveries" ring.
type recentEvent struct {
	IP      string    `json:"ip"`
	MAC     string    `json:"mac,omitempty"`
	Source  string    `json:"source"`
	Outcome string    `json:"outcome"` // "recorded" | "skipped_known" | "skipped_recent" | "identify_failed"
	At      time.Time `json:"at"`
}

const maxRecentEvents = 20

const dedupTTL = 5 * time.Minute

// macAnchorSources are the discovery sources whose MAC-only sightings vouch
// independent L2 presence — the device physically transmitted a frame on the
// wire (LLDP/CDP chassis broadcast, NDP packet) — and may therefore anchor a
// device row for an unknown MAC (#522). Sources like hostapd associations
// report the AP's view of a client, not a frame from the client itself, and
// stay enrich-existing-only.
var macAnchorSources = map[string]bool{
	"lldp_frame":      true,
	"cdp_frame":       true,
	"passive:ebpf:nd": true,
}

// hasWiFiHints reports whether a MAC-only event carries WiFi telemetry worth
// persisting (hostapd signal/SSID/connect-time). Re-sightings without hints
// must not write junk blobs.
func hasWiFiHints(ev NewHostEvent) bool {
	for _, k := range []string{"wifi_signal_dbm", "wifi_ssid", "wifi_connected_secs"} {
		if ev.Hints[k] != "" {
			return true
		}
	}
	return false
}

// New constructs the coordinator. dbConn is used for the known-host pre-check
// (SELECT from devices); networkID tags synthesized reports with the origin
// network (0/NULL for the legacy single-instance path, same convention as
// runner.New); registerer receives the mibee_discovery_events_total counter
// (nil disables metrics, tests, agent). ident may be nil (TriggerIdentify is
// then effectively forced off).
func New(cfg Config, sink HostSink, ident Identifier, dbConn *sql.DB, networkID int64, registerer prometheus.Registerer, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	var nid sql.NullInt64
	if networkID > 0 {
		nid = sql.NullInt64{Int64: networkID, Valid: true}
	}
	var identitySvc *identity.Service
	if dbConn != nil {
		identitySvc = identity.NewService(dbConn)
	}
	return &Service{
		cfg:      cfg,
		sink:     sink,
		ident:    ident,
		nets:     NewNetworkResolver(dbConn),
		nid:      nid,
		db:       dbConn,
		identity: identitySvc,
		prom:     newMetrics(registerer),
		logger:   logger,
		events:   make(chan NewHostEvent, 256),
		recent:   make(map[string]time.Time),
		obs:      make(map[string][]scannerv2.Evidence),
	}
}

// maxObservedIPs bounds the observation cache. A LAN-scale deployment sees
// hundreds of IPs; 4096 leaves generous headroom while keeping the map tiny.
const maxObservedIPs = 4096

// maxObsPerIP bounds how many observations are retained per IP, the latest
// few announcements are plenty for seeding; older ones only add noise.
const maxObsPerIP = 4

// Observe records the latest passive observations for an IP (called by the
// discovery sources, lease hostnames, mDNS/SSDP listeners). Observations are
// DATA, not new-host signals: they don't trigger the event pipeline, they wait
// to be pulled as seed evidence by the next scan of that IP.
func (s *Service) Observe(ip string, evs ...scannerv2.Evidence) {
	if ip == "" || len(evs) == 0 {
		return
	}
	// An observation is only as good as its timestamp: the seed TTL (and the
	// liveness contract's passive basis) key on ObservedAt, so a source that
	// forgot to stamp it gets the observation time it actually happened at —
	// never a zero time that would read as "stale forever" or "fresh forever"
	// depending on the reader.
	now := time.Now()
	for i := range evs {
		if evs[i].ObservedAt.IsZero() {
			evs[i].ObservedAt = now
		}
	}
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	if len(s.obs) >= maxObservedIPs {
		if _, known := s.obs[ip]; !known {
			// Over cap with an unseen IP: drop a stale entry (map iteration
			// order is arbitrary, fine for cache semantics).
			for k := range s.obs {
				delete(s.obs, k)
				break
			}
		}
	}
	// A new MAC for the same IP means the address changed hands (DHCP
	// reassignment, a roaming client): the older MAC observations for this IP
	// are stale identity evidence and must not survive to seed a scan.
	existing := s.obs[ip]
	for _, ev := range evs {
		if ev.Kind != "mac" {
			continue
		}
		mac := ev.RawData["mac"]
		if mac == "" {
			continue
		}
		kept := existing[:0]
		for _, old := range existing {
			if old.Kind == "mac" && old.RawData["mac"] != mac {
				continue
			}
			kept = append(kept, old)
		}
		existing = kept
	}
	// Newest first: consumers take the FIRST evidence of a kind (first-mac-wins,
	// first-hostname-wins), so the latest announcement must lead.
	merged := make([]scannerv2.Evidence, 0, len(evs)+len(existing))
	merged = append(merged, evs...)
	merged = append(merged, existing...)
	if excess := len(merged) - maxObsPerIP; excess > 0 {
		merged = merged[:len(merged)-excess] // drop the oldest (tail) entries
	}
	s.obs[ip] = merged
}

// EvidenceFor returns the cached passive observations for an IP, newest first
// (oldest dropped at the cap). The engine's seed hook calls this at scan time;
// an empty slice means "nothing overheard". Observations older than the seed
// TTL are NOT returned and are evicted from the cache: a lease hostname or an
// mDNS announcement from hours ago may describe the address's previous
// occupant, so it must reach neither the classifiers nor the liveness verdict.
func (s *Service) EvidenceFor(ip string) []scannerv2.Evidence {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	cached := s.obs[ip]
	if len(cached) == 0 {
		return nil
	}
	cutoff := time.Now().Add(-s.cfg.seedTTL())
	fresh := cached[:0:0]
	for _, ev := range cached {
		if ev.ObservedAt.Before(cutoff) {
			continue
		}
		fresh = append(fresh, ev)
	}
	if len(fresh) == 0 {
		delete(s.obs, ip)
		return nil
	}
	if len(fresh) != len(cached) {
		s.obs[ip] = fresh
	}
	out := make([]scannerv2.Evidence, len(fresh))
	copy(out, fresh)
	return out
}

// Start launches the coordinator's consumer goroutine. It is the caller's
// responsibility to also start each source (sources are returned/constructed
// separately so callers can decide which to run). Repeat calls are no-ops.
// cancel/done/startedAt are written under statsMu: Status() reads them from
// the status endpoint's goroutine, unsynchronized writes would be a race.
func (s *Service) Start(ctx context.Context) {
	s.statsMu.Lock()
	if s.cancel != nil {
		s.statsMu.Unlock()
		return // already started
	}
	ctx, s.cancel = context.WithCancel(ctx)
	s.done = make(chan struct{})
	s.startedAt = time.Now()
	done := s.done
	s.statsMu.Unlock()
	// loop's exit signal closes the channel captured at Start; reading
	// s.done at exit would race Stop() clearing the field.
	go func() {
		defer close(done)
		s.loop(ctx)
	}()
}

// Stop signals the consumer goroutine to exit and blocks until it has. Safe
// to call when never started (no-op) and safe to call concurrently with
// Status(). Must be called before db.Close().
func (s *Service) Stop() {
	s.statsMu.Lock()
	cancel := s.cancel
	done := s.done
	s.cancel = nil
	s.done = nil
	s.statsMu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	if done != nil {
		<-done
	}
}

// Emit pushes a NewHostEvent to the coordinator. Non-blocking: a full channel
// drops the event with a debug log (a transient burst shouldn't block a
// source's read loop).
func (s *Service) Emit(ev NewHostEvent) {
	select {
	case s.events <- ev:
	default:
		s.logger.Debug("discovery: event dropped (channel full)", "ip", ev.IP, "source", ev.Source)
	}
}

// loop is the single consumer. Serializing all source events here means the
// runner's device-bridge upserts are never concurrent with each other.
func (s *Service) loop(ctx context.Context) {
	// The exit-signal channel is closed by the Start closure, not here.
	// Periodically sweep the recent-memory window so it doesn't grow unbounded.
	sweep := time.NewTicker(dedupTTL)
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.events:
			s.handle(ctx, ev)
		case <-sweep.C:
			s.sweepRecent()
		}
	}
}

// recordIdentityObservation persists the center-local DHCP/ARP fact before
// dedup or known-host suppression. A ledger failure is non-fatal and must never
// interfere with discovery.
func (s *Service) recordIdentityObservation(ctx context.Context, ev NewHostEvent) {
	if s.identity == nil || (ev.Source != "arp_cache" && ev.Source != "dhcp_leases") {
		return
	}
	var networkID int64
	if s.nid.Valid {
		networkID = s.nid.Int64
	}
	if err := s.identity.RecordCenterObservation(ctx, identity.CenterObservation{
		Source: ev.Source, IPAddress: ev.IP, MACAddress: ev.MAC, NetworkID: networkID,
		ObservedAt: ev.ObservedAt, Details: ev.Details,
	}); err != nil {
		s.logger.Debug("discovery: identity observation persist failed", "ip", ev.IP, "source", ev.Source, "error", err)
	}
}

// handle processes one event: dedup against recent memory + the device DB, then
// either run a single-IP identify scan or synthesize a minimal report, and feed
// it to the sink. Each decision point increments an observable counter so the
// status endpoint can explain what the service is doing without log scraping.
func (s *Service) handle(ctx context.Context, ev NewHostEvent) {
	if ev.IP == "" {
		// MAC-only sighting (WiFi association, hostapd): no L3 address to
		// attribute, probe, or dedup on. Route it to the enrich-only path.
		if ev.MAC != "" {
			s.handleMACOnly(ctx, ev)
		}
		return
	}
	s.recordIdentityObservation(ctx, ev)
	s.statsMu.Lock()
	s.stats.EventsReceived++
	s.statsMu.Unlock()

	if s.seenRecently(ev.IP) {
		s.statsMu.Lock()
		s.stats.SuppressedRecent++
		s.statsMu.Unlock()
		s.recordEvent(ev, "skipped_recent")
		return
	}
	// Mark as recently-handled regardless of outcome so a repeated burst doesn't
	// re-enter; a genuine re-appearance after dedupTTL will be re-evaluated.
	s.markSeen(ev.IP)

	// Off-subnet gate (#397 family): when the networks table knows at least
	// one CIDR and this IP lies inside none of them, the sighting is foreign
	// (e.g. dhcp_leases rows for a dual-homed router's WAN arm). Drop it
	// instead of stamping the local network and growing the mismatch count.
	if nid, anyKnown := s.nets.ResolveGate(ctx, ev.IP); !nid.Valid && anyKnown {
		s.statsMu.Lock()
		s.stats.OffNetworkDropped++
		s.statsMu.Unlock()
		s.recordEvent(ev, "skipped_offnetwork")
		return
	}

	known, err := s.isKnownHost(ctx, ev.IP, ev.MAC)
	if err != nil {
		// On query error, assume known to avoid a noisy identify storm, the next
		// scheduled full scan will reconcile. Log for visibility.
		s.logger.Warn("discovery: known-host pre-check failed; skipping", "ip", ev.IP, "error", err)
		s.recordEvent(ev, "skipped_known")
		return
	}
	if known {
		s.statsMu.Lock()
		s.stats.KnownHostSkipped++
		s.statsMu.Unlock()
		s.recordEvent(ev, "skipped_known")
		return // already in the device DB: not new
	}

	s.logger.Info("discovery: new host found", "ip", ev.IP, "mac", ev.MAC, "source", ev.Source)

	// Presence gate (liveness contract). A sighting may mint a device row
	// only when something proves the device is on the wire: the identify
	// probe answering, or the sighting itself being a frame/fact the DEVICE
	// produced (liveness.EventVouchesPresence). A table-reading source — the
	// DHCP lease file, a router's SNMP ARP table — describes a booking or a
	// remembered neighbour; recording it as "online" is how sleeping phones
	// and long-gone laptops accumulated as ghosts. Such a sighting that fails
	// its probe is dropped: the next scan finds the device when it is really
	// back, and a device that never answers anything is invisible by design.
	vouches := liveness.EventVouchesPresence(ev.Source)
	identifyTry := s.cfg.TriggerIdentify && s.ident != nil
	var rep scannerv2.HostReport
	proven := false
	if identifyTry {
		s.statsMu.Lock()
		s.stats.IdentifyTriggered++
		s.statsMu.Unlock()
		if r, alive := s.ident.Identify(ctx, ev.IP); alive {
			// If the source carried a MAC the identify scan might not have
			// (cross-subnet), fold it in so the bridge's MAC-primary identity
			// matches across roamers.
			rep = foldHints(foldMAC(r, ev.MAC), ev.Hints)
			proven = true
			s.statsMu.Lock()
			s.stats.IdentifyAlive++
			s.statsMu.Unlock()
		}
	}
	switch {
	case proven:
		// Probe-proven report; falls through to Apply below.
	case vouches:
		// The device transmitted (mDNS announcement, ARP reply, flow...) but
		// answers no probe — a stealthy IoT box. Record it as a PASSIVE
		// presence with the sighting time, never as probe-proven.
		rep = synthesizeReport(ev)
		if identifyTry {
			s.statsMu.Lock()
			s.stats.IdentifyDead++
			s.statsMu.Unlock()
		}
	default:
		s.statsMu.Lock()
		if identifyTry {
			s.stats.IdentifyDead++
		}
		s.stats.IdentityOnlySkipped++
		s.statsMu.Unlock()
		s.recordEvent(ev, "skipped_no_presence")
		s.logger.Debug("discovery: sighting vouches for nothing and its probe did not answer; not recorded",
			"ip", ev.IP, "source", ev.Source)
		return
	}

	isNew := s.sink.Apply(ctx, rep)
	if isNew {
		s.statsMu.Lock()
		s.stats.DeviceRecorded++
		s.statsMu.Unlock()
		s.logger.Info("discovery: device recorded", "ip", ev.IP, "source", ev.Source)
		s.recordEvent(ev, "recorded")
	} else {
		s.recordEvent(ev, "identify_failed")
	}
}

// handleMACOnly processes an L2-only sighting (no IP). Two doctrines by source:
//
//   - L2 witnesses (macAnchorSources: LLDP/CDP chassis frames, NDP packets)
//     vouch the device is physically on the wire. An unknown chassis
//     synthesizes a MAC-anchored device row through the device bridge (#522):
//     the report IP is the anchor sentinel, so identity resolves purely by MAC
//     and the row merges into the real one when a scan or ARP sighting later
//     fills the address. A known chassis is a skip — the neighbor-edge path
//     owns its topology, there is nothing to enrich.
//   - Other MAC-only sources (hostapd WiFi associations) stay enrich-only: a
//     known device gets its WiFi telemetry merged into scan_attributes; an
//     unknown MAC is dropped, no device is fabricated. The device bridge is
//     bypassed on this path: its identity treats a missing IP as a roam target
//     and would blank the device's IP.
func (s *Service) handleMACOnly(ctx context.Context, ev NewHostEvent) {
	s.statsMu.Lock()
	s.stats.EventsReceived++
	s.statsMu.Unlock()

	// Dedup on the MAC (namespaced key; the recent map is IP-keyed elsewhere).
	key := "mac:" + ev.MAC
	if s.seenRecently(key) {
		s.statsMu.Lock()
		s.stats.SuppressedRecent++
		s.statsMu.Unlock()
		s.recordEvent(ev, "skipped_recent")
		return
	}
	s.markSeen(key)

	if s.db == nil {
		return
	}
	known, err := s.isKnownHost(ctx, "", ev.MAC)
	if err != nil {
		s.logger.Warn("discovery: known-host pre-check failed; skipping MAC-only event", "mac", ev.MAC, "error", err)
		s.recordEvent(ev, "skipped_known")
		return
	}
	if !known {
		if macAnchorSources[ev.Source] {
			rep := synthesizeReport(ev)
			// The anchor sentinel is the report's whole point: unique per MAC
			// (the unique (ip, network_id) index tolerates several chassis
			// rows in one network) and matched by no IP lookup, so the bridge
			// resolves this row purely by MAC until a real address lands.
			anchor := scannerv2.AnchorIP(ev.MAC)
			rep.IP = anchor
			rep.Device.IP = anchor
			if isNew := s.sink.Apply(ctx, rep); isNew {
				s.statsMu.Lock()
				s.stats.MACOnlyAnchored++
				s.stats.DeviceRecorded++
				s.statsMu.Unlock()
				s.logger.Info("discovery: chassis sighted, device anchored by MAC",
					"mac", ev.MAC, "source", ev.Source)
				s.recordEvent(ev, "anchored_mac")
			} else {
				s.recordEvent(ev, "skipped_known")
			}
			return
		}
		s.recordEvent(ev, "skipped_unknown_mac")
		return
	}

	// Known MAC: merge WiFi telemetry only from non-witness sources that
	// actually carry some (hostapd signal/SSID). A witness re-sighting has
	// nothing to add — no junk blob.
	if macAnchorSources[ev.Source] || !hasWiFiHints(ev) {
		s.recordEvent(ev, "skipped_known")
		return
	}

	wifi := map[string]string{"source": ev.Source, "seen_at": time.Now().UTC().Format(time.RFC3339)}
	for hint, key := range map[string]string{
		"wifi_signal_dbm":     "signal_dbm",
		"wifi_ssid":           "ssid",
		"wifi_connected_secs": "connected_secs",
	} {
		if v := ev.Hints[hint]; v != "" {
			wifi[key] = v
		}
	}
	patch, err := json.Marshal(map[string]interface{}{"wifi": wifi})
	if err != nil {
		s.recordEvent(ev, "skipped_known")
		return
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE devices SET scan_attributes = json_patch(scan_attributes, json(?)), updated_at = ? WHERE mac_address = ?`,
		string(patch), time.Now().UTC(), ev.MAC)
	if err != nil || res == nil {
		s.logger.Warn("discovery: MAC-only enrich failed", "mac", ev.MAC, "error", err)
		s.recordEvent(ev, "skipped_known")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		s.recordEvent(ev, "skipped_unknown_mac")
		return
	}
	s.statsMu.Lock()
	s.stats.MACOnlyEnriched++
	s.statsMu.Unlock()
	s.logger.Info("discovery: wifi telemetry merged for known MAC", "mac", ev.MAC, "source", ev.Source)
	s.recordEvent(ev, "enriched_mac")
}

// StatusResponse is the JSON shape returned by the status endpoint. It makes
// the discovery service's internal behavior observable: which sources are
// running, what they've found, and how the dedup/identify pipeline is
// performing, without requiring log scraping.
type StatusResponse struct {
	Enabled           bool          `json:"enabled"`
	StartedAt         time.Time     `json:"started_at"`
	Uptime            string        `json:"uptime"`
	Config            Config        `json:"config"`
	Sources           []string      `json:"sources"`
	Stats             statsSnapshot `json:"stats"`
	RecentDiscoveries []recentEvent `json:"recent_discoveries"`
}

// Status returns a snapshot of the service's runtime state for the status
// endpoint. Safe to call from any goroutine (RWMutex-guarded).
func (s *Service) Status() StatusResponse {
	s.statsMu.RLock()
	defer s.statsMu.RUnlock()
	resp := StatusResponse{
		Enabled:           s.cancel != nil,
		StartedAt:         s.startedAt,
		Config:            s.cfg,
		Stats:             s.stats,
		Sources:           append([]string(nil), s.sources...),
		RecentDiscoveries: append([]recentEvent(nil), s.lastEvents...),
	}
	if !s.startedAt.IsZero() {
		resp.Uptime = time.Since(s.startedAt).Round(time.Second).String()
	}
	return resp
}

// recordEvent appends to the recent-events ring (for the status endpoint).
// Called only from the single consumer goroutine, but guarded by statsMu for
// the concurrent Status() read.
func (s *Service) recordEvent(ev NewHostEvent, outcome string) {
	s.prom.recordEvent(ev.Source, outcome)
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	s.lastEvents = append(s.lastEvents, recentEvent{
		IP:      ev.IP,
		MAC:     ev.MAC,
		Source:  ev.Source,
		Outcome: outcome,
		At:      time.Now(),
	})
	// Trim to the ring size, keeping the most recent.
	if len(s.lastEvents) > maxRecentEvents {
		s.lastEvents = s.lastEvents[len(s.lastEvents)-maxRecentEvents:]
	}
}

// SetSources records which discovery sources are active, for the status
// endpoint. Called by the wiring layer (routes.go) after starting sources.
func (s *Service) SetSources(names []string) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	s.sources = append([]string(nil), names...)
}

// isKnownHost reports whether the host is already tracked. The lookup mirrors
// applyDeviceBridge's MAC-primary identity rule so the two stay in agreement:
//
//  1. When a MAC is known, match it GLOBALLY (across all networks/IPs) first.
//     This is the critical case for roaming/DHCP-churned hosts: a device that
//     was recorded as .143 may next appear in the ARP cache as .144 (same MAC,
//     new lease). Without this MAC check, the IP-only lookup below would miss
//     it, the coordinator would treat it as "new", and trigger an expensive
//     full single-IP identify scan, every poll cycle, forever. On a
//     memory-constrained host that scan loop can become a stability hazard.
//  2. Fall back to (ip, network_id), the identity rule for MAC-less sightings.
func (s *Service) isKnownHost(ctx context.Context, ip, mac string) (bool, error) {
	if s.db == nil {
		return false, nil
	}
	// 1. MAC-primary: a known MAC is a known host regardless of which IP it
	//    currently holds. (Empty MAC → skip, fall through to IP lookup.)
	if mac != "" {
		var macID int64
		err := s.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE mac_address = ? AND identity_merged_into IS NULL LIMIT 1`, mac).Scan(&macID)
		if err == nil {
			return true, nil
		}
		if err != sql.ErrNoRows {
			return false, err
		}
	}
	// 2. IP + network_id fallback.
	var id int64
	var err error
	if s.nid.Valid {
		err = s.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE ip_address = ? AND network_id = ? AND identity_merged_into IS NULL LIMIT 1`,
			ip, s.nid.Int64).Scan(&id)
	} else {
		err = s.db.QueryRowContext(ctx,
			`SELECT id FROM devices WHERE ip_address = ? AND network_id IS NULL AND identity_merged_into IS NULL LIMIT 1`,
			ip).Scan(&id)
	}
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) seenRecently(ip string) bool {
	s.recentMu.Lock()
	defer s.recentMu.Unlock()
	_, ok := s.recent[ip]
	return ok
}

func (s *Service) markSeen(ip string) {
	s.recentMu.Lock()
	s.recent[ip] = time.Now()
	s.recentMu.Unlock()
}

func (s *Service) sweepRecent() {
	cutoff := time.Now().Add(-dedupTTL)
	s.recentMu.Lock()
	for ip, t := range s.recent {
		if t.Before(cutoff) {
			delete(s.recent, ip)
		}
	}
	s.recentMu.Unlock()
	s.sweepObservations()
}

// sweepObservations evicts observation-cache entries whose newest fact is
// older than the seed TTL. Runs with the recent-map sweep so an IP that is
// never scanned (outside every task's targets, or a device that left and let
// its lease lapse) does not linger until the hard 4096-IP cap.
func (s *Service) sweepObservations() {
	cutoff := time.Now().Add(-s.cfg.seedTTL())
	s.obsMu.Lock()
	for ip, evs := range s.obs {
		fresh := false
		for _, ev := range evs {
			if !ev.ObservedAt.Before(cutoff) {
				fresh = true
				break
			}
		}
		if !fresh {
			delete(s.obs, ip)
		}
	}
	s.obsMu.Unlock()
}

// synthesizeReport builds a minimal HostReport for a host whose sighting
// itself vouches for presence (the device transmitted) but which was not (or
// could not be) identified by a probe. It carries the MAC as evidence (so the
// bridge's MAC-primary identity logic still works for roamers), an "unknown"
// type, and the PASSIVE liveness basis with the sighting time — the row is
// honest about being observed, not probed.
func synthesizeReport(ev NewHostEvent) scannerv2.HostReport {
	at := ev.ObservedAt
	if at.IsZero() {
		at = time.Now()
	}
	rep := scannerv2.HostReport{
		IP:            ev.IP,
		Alive:         true,
		LivenessBasis: string(liveness.BasisPassive),
		LivenessBases: []string{string(liveness.BasisPassive)},
		LivenessAt:    at,
		Device: scannerv2.DeviceRef{
			IP:     ev.IP,
			Fields: map[string]string{"inferred_type": "unknown"},
		},
	}
	if ev.MAC != "" {
		rep.Device.Fields["mac"] = ev.MAC
		rep.Evidence = append(rep.Evidence, scannerv2.Evidence{
			Source:     "discovery:" + ev.Source,
			Kind:       "mac",
			IP:         ev.IP,
			Protocol:   "arp",
			RawData:    map[string]string{"mac": ev.MAC},
			Confidence: 0.8,
			ObservedAt: time.Now(),
		})
	}
	// Fold source hints (e.g. _onvif._tcp → camera) into device fields.
	for k, v := range ev.Hints {
		rep.Device.Fields[k] = v
	}
	return rep
}

// foldMAC ensures the report carries the source-observed MAC when the identify
// scan couldn't resolve one (typical for cross-subnet passive sightings).
func foldMAC(rep scannerv2.HostReport, mac string) scannerv2.HostReport {
	if mac == "" {
		return rep
	}
	if rep.Device.Fields == nil {
		rep.Device.Fields = map[string]string{}
	}
	if _, ok := rep.Device.Fields["mac"]; !ok {
		rep.Device.Fields["mac"] = mac
		rep.Evidence = append(rep.Evidence, scannerv2.Evidence{
			Source:     "discovery:router_arp",
			Kind:       "mac",
			IP:         rep.IP,
			Protocol:   "arp",
			RawData:    map[string]string{"mac": mac},
			Confidence: 0.8,
			ObservedAt: time.Now(),
		})
	}
	return rep
}

// foldHints copies passive-source hints onto an identified report without
// clobbering fields the identify scan populated (e.g. don't overwrite a real
// inferred_type with a weak mDNS hint).
func foldHints(rep scannerv2.HostReport, hints map[string]string) scannerv2.HostReport {
	if len(hints) == 0 {
		return rep
	}
	if rep.Device.Fields == nil {
		rep.Device.Fields = map[string]string{}
	}
	for k, v := range hints {
		if _, exists := rep.Device.Fields[k]; !exists {
			rep.Device.Fields[k] = v
		}
	}
	return rep
}

// SinkAdapter adapts a *runner.Runner to the HostSink interface, binding the
// network identity and agent provenance into each Apply call.
type SinkAdapter struct {
	Runner  *runner.Runner
	AgentID string
	// Networks optionally resolves the report IP to the network whose CIDR
	// contains it (#386): on a form-C (router-resident) center the unfiltered
	// sources legitimately observe BOTH arms, and stamping those sightings
	// with the center's own network is what mibee_network_mismatches has been
	// counting. Nil (or no matching row) keeps the runner's own network;
	// the pre-#386 behavior. Data-driven by the networks table; no per-source
	// special cases.
	Networks *NetworkResolver
	// Forward, when set, receives each applied report so an agent can ship
	// passively-discovered hosts to its center between scans. Nil on the
	// center (passive sightings stay local there). Called after the local
	// bridge Apply, synchronously; implementations must not block (the agent
	// wires a buffering reporter).
	Forward func(ctx context.Context, rep scannerv2.HostReport)
}

// Apply hands rep to the runner's device bridge, attributed to the network
// its IP belongs to when that is resolvable, then forwards it upstream when
// the adapter is agent-side.
func (a SinkAdapter) Apply(ctx context.Context, rep scannerv2.HostReport) bool {
	// Passive sightings assert liveness/identity only (#612): mark the report
	// so the bridge leaves the service columns alone instead of overwriting
	// them with the empty observation. Every source feeding this sink is a
	// discovery source (ARP/diff, mDNS/SSDP, DHCP/DNS sightings); none of
	// them looked at the host's ports.
	rep.Passive = true
	nid := a.Runner.NetworkID()
	if resolved := a.Networks.Resolve(ctx, rep.IP); resolved.Valid {
		nid = resolved
	}
	isNew, _, _ := a.Runner.ApplyReport(ctx, rep, nid, a.AgentID)
	if a.Forward != nil {
		a.Forward(ctx, rep)
	}
	return isNew
}

// IdentifierAdapter adapts *engine.Engine to the Identifier interface.
func IdentifierAdapter(e *engine.Engine) Identifier { return &engineIdentifier{engine: e} }
