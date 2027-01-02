// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package scannerv2

import (
	"context"
	_ "embed"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"mibee-steward/internal/service/scannerv2/liveness"
)

// HostReport is the aggregated result of scanning one IP through the pipeline.
// The orchestrator returns one per scanned IP. The persistence layer (Phase 1)
// consumes it; the API handler translates it into domain.ScanResponse.
type HostReport struct {
	IP         string
	Alive      bool
	RTTMs      int64
	Evidence   []Evidence
	Services   []ServiceIdentity
	Heartbeats []HeartbeatSpec
	// Device is the enriched device view after all handlers ran.
	Device DeviceRef
	// Collected is the per-service deep-collection results, keyed by service.
	// Useful for the API response and for re-hydration in tests.
	Collected map[string]CollectedData
	// Passive marks a report that asserts liveness/identity only: its source
	// never looked at ports (the agent's discovery sweeps — DHCP leases, DNS
	// sightings, eBPF sightings). Such a report must NOT clear the service
	// columns: the bridge maps "no observation" to empty strings and the store
	// keeps the existing values (#612). Zero value (false) is the normal
	// behavior every active scan relies on: a scan that observed no services
	// DOES clear stale ones.
	Passive bool
	// Proxied marks a report whose MAC was stripped because it is a proxy-ARP
	// alias (one host answering for an address it routes to). The persisted
	// identity must be REPLACED from this report — the row may currently carry
	// the proxy host's name/brand/attributes, which fill-when-empty and a
	// json_patch merge would keep forever.
	Proxied bool
	// NoServiceData marks a scan whose pipeline ran no service/port stage: the
	// absence of services is NOT an observation that the host has none, so the
	// persisted service columns must be preserved. Honest "observed none" uses
	// the normal empty JSON instead.
	NoServiceData bool
	// LivenessBasis records WHAT proved the host on the wire at this scan
	// (the liveness contract: icmp|tcp|snmp|app|udp|arp|passive). Empty when
	// not alive. Persisted into scan_attributes so an "online" row is never a
	// bare assertion — the UI and the API can always answer "how do we know".
	LivenessBasis string
	// LivenessBases lists every basis that fired, strongest first.
	LivenessBases []string
	// LivenessAt is the observation time of the strongest basis. For a
	// passive-only sighting it is the announcement time, not the scan time.
	LivenessAt time.Time
}

// OrchestratorConfig tunes orchestrator behavior.
type OrchestratorConfig struct {
	// MaxConcurrentHosts caps parallel per-host scans (default 50).
	MaxConcurrentHosts int
	// MaxCascadeDepth caps handler→handler trigger chain depth to break
	// cycles (default 5). Depth 0 = no cascade.
	MaxCascadeDepth int
	// PerHostTimeout bounds a single host's full pipeline run (default 30s).
	// In fast-scan mode a shorter timeout is applied per host.
	PerHostTimeout time.Duration
	// FastScan, when true, restricts probes to fingerprint ports only and
	// applies a tighter per-host timeout.
	FastScan bool
}

func (c *OrchestratorConfig) applyDefaults() {
	if c.MaxConcurrentHosts <= 0 {
		c.MaxConcurrentHosts = 50
	}
	if c.MaxCascadeDepth <= 0 {
		c.MaxCascadeDepth = 5
	}
	if c.PerHostTimeout <= 0 {
		c.PerHostTimeout = 30 * time.Second
	}
}

// Orchestrator is the ⑤ pipeline driver. It is constructed with a Registry
// (the registered probes/classifiers/handlers) and a Persistence repository
// (Phase 1; nil allowed in tests, persistence failures never abort).
//
// Run flow per host:
//  1. gather:    run every ProbeSource in parallel, merge Evidence
//  2. persist ①: record evidence (if repo configured & enabled)
//  3. classify:  run every Classifier over the evidence, fuse into Services
//  4. persist ②: record service identities
//  5. dispatch:  for each service with a handler, Collect → EnrichDevice →
//     GenerateHeartbeat, following Triggers up to MaxCascadeDepth
//  6. persist ③: record heartbeats + enriched device
type Orchestrator struct {
	reg  *Registry
	repo Repository // may be nil (no persistence)
	cfg  OrchestratorConfig
	// cfgMu guards the mutable tuning fields (PerHostTimeout, MaxConcurrentHosts)
	// which SetTimeouts writes from one goroutine (the task runner / sync-scan
	// handler) while Run/ScanTargets read them from many. The rest of cfg is
	// immutable after construction.
	cfgMu  sync.RWMutex
	logger *slog.Logger
	// seedEvidence, when set, supplies passive-discovery observations for the
	// target IP (lease hostnames, overheard mDNS/SSDP announcements) that are
	// PREPENDED to the gather output, the passive channel's data then reaches
	// the fingerprint classifiers exactly like probe evidence (#377). nil
	// (default and unit tests) disables seeding.
	seedEvidence func(ip string) []Evidence
	// macResolver re-reads the kernel ARP cache after gather, closing the race
	// where the concurrent ARPProbe runs before ICMP has populated the cache.
	// Returns (mac, device, vendor, ouiPrefix), vendor + ouiPrefix come from
	// the OUI lookup the engine wires in via probe.SetPostScanResolver. nil
	// (default) disables the post-scan MAC re-read. Injected by the engine layer
	// to avoid a scannerv2 → probe → scannerv2 import cycle.
	macResolver func(ip string) (mac, device, vendor, ouiPrefix string)
	// arpPreLookup / arpPostLookup read the LOCAL kernel neighbour entry for
	// ip before and after gather. Absent-before / resolved-after means the
	// neighbour answered ARP during this scan (presence, basis arp);
	// present-before is a cache row of unknown age (identity only), so a STALE
	// row for a device that left minutes ago never keeps it alive. Both must
	// be LOCAL reads: the macResolver falls back to a router's SNMP ARP table
	// for cross-subnet hosts, and a table row on another box proves nothing
	// about this scan. nil disables the arp basis.
	arpPreLookup  func(ip string) (mac string)
	arpPostLookup func(ip string) (mac string)
	// seedTTL bounds how long a passive observation (seed) vouches for
	// presence; 0 = liveness.DefaultSeedTTL.
	seedTTL time.Duration
	// neighborIdentityInfer is called during the neighbor enrichment pass to infer
	// device identity (vendor/model/type) from neighbor evidence carrying identity
	// keys (sys_name, sys_desc, platform, version). Returns a map of fields to
	// enrich on the neighbor device, or nil if no inference can be made. nil
	// (default) disables enrichment.
	neighborIdentityInfer func(localMAC, neighborMAC, sysName, sysDesc, platform string) map[string]string
}

// SetSeedEvidence injects the passive-discovery observation lookup (the engine
// wires this to the discovery service's cache). Evidence returned here is
// prepended to each host's gather output before classification. Safe to call
// once at engine construction time; nil disables.
func (o *Orchestrator) SetSeedEvidence(f func(ip string) []Evidence) {
	o.seedEvidence = f
}

// SetMACResolver injects a post-scan MAC resolver (see ResolveMACPostScan in
// package probe). Passing nil disables the re-read. Safe to call once at engine
// construction time.
func (o *Orchestrator) SetMACResolver(f func(ip string) (mac, device, vendor, ouiPrefix string)) {
	o.macResolver = f
}

// SetARPLookups injects the local pre-/post-gather neighbour-cache reads (see
// LookupMACPreScan / LookupMACPostScan in package probe). Either nil disables
// the arp liveness basis. Safe to call once at engine construction time.
func (o *Orchestrator) SetARPLookups(pre, post func(ip string) (mac string)) {
	o.arpPreLookup = pre
	o.arpPostLookup = post
}

// SetSeedTTL bounds passive-observation validity for every scan. <= 0 selects
// the contract default. Safe to call once at engine construction time.
func (o *Orchestrator) SetSeedTTL(ttl time.Duration) {
	if ttl <= 0 {
		ttl = liveness.DefaultSeedTTL
	}
	o.seedTTL = ttl
}

// SetNeighborIdentityInfer injects a neighbor identity inference callback used
// during the enrichment pass after RecordNeighbors. nil (default) disables
// enrichment. Safe to call once at engine construction time.
func (o *Orchestrator) SetNeighborIdentityInfer(f func(localMAC, neighborMAC, sysName, sysDesc, platform string) map[string]string) {
	o.neighborIdentityInfer = f
}

// NewOrchestrator constructs an orchestrator. repo may be nil to disable
// persistence (used in unit tests). logger defaults to slog.Default if nil.
func NewOrchestrator(reg *Registry, repo Repository, cfg OrchestratorConfig, logger *slog.Logger) *Orchestrator {
	cfg.applyDefaults()
	if logger == nil {
		logger = slog.Default()
	}
	return &Orchestrator{reg: reg, repo: repo, cfg: cfg, logger: logger}
}

// MaxConcurrentHosts exposes the configured per-scan concurrency (read-only).
func (o *Orchestrator) MaxConcurrentHosts() int {
	o.cfgMu.RLock()
	defer o.cfgMu.RUnlock()
	return o.cfg.MaxConcurrentHosts
}

// PerHostTimeout exposes the configured per-host timeout (read-only).
func (o *Orchestrator) PerHostTimeout() time.Duration {
	o.cfgMu.RLock()
	defer o.cfgMu.RUnlock()
	return o.cfg.PerHostTimeout
}

// SetTimeouts reconfigures the per-host timeout and concurrency at runtime.
// Used by the task runner to apply per-task tuning between scans. Safe for
// concurrent callers: it takes the cfg write lock, and readers (MaxConcurrentHosts /
// PerHostTimeout / ScanTargets) take the read lock.
func (o *Orchestrator) SetTimeouts(perHost time.Duration, concurrentHosts int) {
	o.cfgMu.Lock()
	defer o.cfgMu.Unlock()
	o.cfg.applyDefaults() // keep floors
	if perHost > 0 {
		o.cfg.PerHostTimeout = perHost
	}
	if concurrentHosts > 0 {
		o.cfg.MaxConcurrentHosts = concurrentHosts
	}
}

// Run scans a single IP and returns its HostReport. It is the per-host entry
// point; ScanTargets fans out across IPs using Run.
func (o *Orchestrator) Run(ctx context.Context, ip string, hint ProbeHint) HostReport {
	report := HostReport{IP: ip, Collected: make(map[string]CollectedData)}

	// ⓪ Pre-gather neighbour snapshot. Whether the scanner's kernel already
	// holds a resolved entry for this IP tells, after gather, whether the
	// neighbour answered ARP DURING this scan (a fresh resolution = presence)
	// or merely still sits in the cache from an earlier exchange (a STALE row
	// for a device that left minutes ago is identity, never presence).
	preMAC := ""
	if o.arpPreLookup != nil {
		preMAC = o.arpPreLookup(ip)
	}
	// ① gather: run every probe in parallel, prepending any passive-discovery
	// seed evidence for this IP (lease hostnames / mDNS / SSDP announcements;
	// #377: the passive channel's data must reach the classifiers too).
	evidence := o.gather(ctx, ip, hint)
	if o.seedEvidence != nil {
		if seeds := o.seedEvidence(ip); len(seeds) > 0 {
			evidence = append(seeds, evidence...)
		}
	}

	// Post-gather MAC re-read: the concurrent ARPProbe may have run before the
	// ICMP/TCP probes populated the kernel's neighbour cache, missing the entry
	// on a cold scan. By now gather has completed, so re-query the cache and
	// synthesize a "mac" evidence. This lifts cold-scan MAC coverage from ~3%
	// to ~60%+ in testing. The resolver also carries the OUI-derived vendor so
	// the synthesized evidence matches the shape ARPProbe emits.
	//
	// The resolver's answer is CURRENT L2 truth and outranks every passive
	// seed: a DHCP lease / mDNS cache entry for this IP may name its PREVIOUS
	// occupant. The report builder takes the FIRST "mac" evidence, so a stale
	// seed used to win whenever the ARP probe missed, moving a live device onto
	// an address it no longer held (field-seen: .150/.41 shadow rows that made
	// the real host disappear from the inventory). Always ask the resolver and
	// put its answer first.
	var postMAC, postDev, postVendor, postPrefix string
	if o.macResolver != nil {
		postMAC, postDev, postVendor, postPrefix = o.macResolver(ip)
	}
	if postMAC != "" && firstMAC(evidence) != postMAC {
		raw := map[string]string{"mac": postMAC, "device": postDev}
		if postVendor != "" {
			raw["vendor"] = postVendor
			raw["oui_prefix"] = postPrefix
			raw["oui_vendor"] = postVendor
		}
		evidence = append([]Evidence{{
			Source:     "active:arp",
			Kind:       "mac",
			IP:         ip,
			Protocol:   "arp",
			RawData:    raw,
			Confidence: 1.0,
			ObservedAt: time.Now(),
		}}, evidence...)
	}

	// ①′ Liveness contract (package liveness): presence needs a RESPONSE
	// from the target during this scan, a neighbour entry the kernel resolved
	// during it, or a FRESH passive observation. Kernel ARP rows, reverse-DNS
	// answers and lease-table seeds describe the device without proving it is
	// on the wire — they enrich a live row but can never create one. Stale
	// seeds are dropped from the evidence altogether (they may name the
	// address's previous occupant). Both engines share this contract and the
	// vectors in contracts/liveness/.
	now := time.Now()
	// The arp basis uses LOCAL reads only (see arpPreLookup).
	localPostMAC := ""
	if o.arpPostLookup != nil {
		localPostMAC = o.arpPostLookup(ip)
	}
	verdict := liveness.Evaluate(evidence, liveness.Options{
		Now:                   now,
		SeedTTL:               o.seedTTL,
		ARPResolvedDuringScan: o.arpPreLookup != nil && o.arpPostLookup != nil && preMAC == "" && localPostMAC != "",
	})
	evidence = verdict.Evidence
	report.Evidence = evidence
	report.Alive = verdict.Alive
	report.LivenessBasis = string(verdict.Basis)
	report.LivenessBases = basesToStrings(verdict.Bases)
	report.LivenessAt = verdict.At

	// ① persist raw evidence (persistence failures never abort; see Phase 1).
	if o.repo != nil {
		if err := o.repo.RecordEvidence(ctx, evidence); err != nil {
			o.logger.Debug("record evidence failed", "ip", ip, "error", err)
		}
	}

	if !report.Alive {
		return report
	}

	// ② classify.
	var services []ServiceIdentity
	for _, c := range o.reg.Classifiers() {
		services = append(services, c.Classify(evidence)...)
	}
	report.Services = services

	// ② persist service identities. Called even with zero services when the
	// scan positively closed ports (RST evidence), confirmed-gone rows must
	// be removed; a zero-service cycle with no closure signal keeps the old
	// rows (a degraded scan must not wipe the service set, #256).
	if o.repo != nil && (len(services) > 0 || hasEvidenceKind(evidence, "port_closed")) {
		if err := o.repo.RecordServices(ctx, ip, services, closedPortsFromEvidence(evidence)); err != nil {
			o.logger.Debug("record services failed", "ip", ip, "error", err)
		}
	}

	// ③ dispatch handlers (with cascade).
	o.dispatch(ctx, &report, hint)

	return report
}

// basesToStrings renders the fired bases for the report (nil when none).
func basesToStrings(bases []liveness.Basis) []string {
	if len(bases) == 0 {
		return nil
	}
	out := make([]string, 0, len(bases))
	for _, b := range bases {
		out = append(out, string(b))
	}
	return out
}

// firstMAC returns the MAC carried by the first "mac" evidence, or "" when
// none does. The report builder's first-mac-wins rule makes this the identity
// authority, so callers prepend the freshest evidence.
func firstMAC(ev []Evidence) string {
	for _, e := range ev {
		if e.Kind == "mac" {
			return e.RawData["mac"]
		}
	}
	return ""
}

// hasEvidenceKind reports whether any evidence in ev has the given Kind.
func hasEvidenceKind(ev []Evidence, kind string) bool {
	for _, e := range ev {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

// closedPortsFromEvidence collects the ports the port scan positively closed
// (TCP RST → "port_closed" evidence). Only these justify deleting a host's
// existing service rows; a dial timeout is NOT closure (#256).
func closedPortsFromEvidence(ev []Evidence) []int {
	var closed []int
	for _, e := range ev {
		if e.Kind == "port_closed" && e.Port > 0 {
			closed = append(closed, e.Port)
		}
	}
	return closed
}

// stripWildcardPrefix removes a leading "*." from a TLS cert CN so it reads as
// a hostname ("*.hikvision.com" → "hikvision.com"). CNs without a wildcard are
// returned unchanged.
// plausibleHostname gates the names that may become node_hostname: valid
// UTF-8 with no control runes. Probe parsers (NBNS/mDNS name decoders) can
// emit mojibake for non-conforming responders, and a binary-garbage hostname
// both displays as junk and leaks into scan_attributes (field-found
// 2026-10-15). Legitimate non-ASCII names (CJK marketing suffixes like
// TL-XDR3040易展版) pass — only undecodable/control runes fail.
func plausibleHostname(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// PlausibleHostname is the exported form of plausibleHostname: the single
// plausibility gate every hostname must pass before it can reach a device
// record, wherever it came from (local-scan fold or an agent-reported wire
// field). The store's ingest path uses it so older agents that still emit
// mojibake cannot dirty rows.
func PlausibleHostname(s string) bool { return plausibleHostname(s) }

func stripWildcardPrefix(cn string) string {
	if len(cn) >= 2 && cn[0] == '*' && cn[1] == '.' {
		return cn[2:]
	}
	return cn
}

// isWebServerName reports whether a brand string is a generic web-server or
// media-server software name (nginx, Apache, Caddy, MiniDLNA, …) rather than
// a real device vendor. Used by the TLS evidence fold and the miot handler to
// decide whether a stronger device-derived brand should override it: the
// software fronting a device's web/UPnP UI is not the device's vendor
// (field-found: a Xiaomi gateway branded "nginx", a NAS branded "MiniDLNA",
// an fnOS NAS branded "Portable").
// webServerBrandDenylist are software names that appear in HTTP SERVER
// headers / SSDP SERVER fields and were historically folded into devices.brand
// before the junk guards existed. Single source of truth:
// configs/fingerprints/web-server-brands.txt, synced here and into the Rust
// agent's assets by `make sync-webserver-brands` (CI checks both copies for
// drift) so the two stacks can never disagree — the Rust copy had drifted
// (missing "sdk") while both were hardcoded. Exported (lowercase, for SQL IN
// lists) so the store's junk-brand heal can recognize rows still carrying one.
//
//go:embed web_server_brands.txt
var webServerBrandsFile string

var webServerBrandDenylist = func() []string {
	var names []string
	for _, line := range strings.Split(webServerBrandsFile, "\n") {
		line = strings.TrimSpace(strings.ToLower(line))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		names = append(names, line)
	}
	return names
}()

// WebServerBrandNames returns the lowercase denylist behind IsWebServerBrand.
func WebServerBrandNames() []string {
	return append([]string(nil), webServerBrandDenylist...)
}

func isWebServerName(brand string) bool {
	lower := lowerASCII(brand)
	for _, name := range webServerBrandDenylist {
		if lower == name {
			return true
		}
	}
	return false
}

// IsWebServerBrand is the exported form of isWebServerName for handlers in
// other packages (the miot handler overrides a web-server brand with the
// hostname-derived ecosystem brand, mirroring the TLS fold below).
func IsWebServerBrand(brand string) bool { return isWebServerName(brand) }

// IsJunkBrand reports whether a brand value is junk-class — a denylisted
// web-server software name or a letter-less value (numeric flag lists like
// AirPlay's "0,1,2"). The store's heal and the agent-report ingest both use
// it: junk-class brands never enter or stay in devices.brand (宁空勿错).
func IsJunkBrand(brand string) bool { return isWebServerName(brand) || looksLikeBrandJunk(brand) }

// looksLikeBrandJunk rejects mDNS TXT values that are numeric flag lists or
// codes rather than vendor names. AirPlay receivers publish txt.md="0,1,2"
// (receiver capability flags), which previously became the device brand
// verbatim. A value is junk when it carries no letters at all.
func looksLikeBrandJunk(v string) bool {
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// certCNToBrand extracts a vendor name from a TLS certificate's subject CN.
// Mirrors the classifier's vendorFromCertCN keyword matching, but runs in the
// orchestrator's evidence fold so the brand reaches Device.Fields (the path
// the device record reads from). Without this, TLS-derived brands (OpenWrt,
// GL.iNet, Hikvision, etc.) stay in identity metadata and never reach the
// device's scan_attributes.brand.
func certCNToBrand(cn string) string {
	lower := lowerASCII(cn)
	switch {
	case containsFold(lower, "hikvision") || containsFold(lower, "hik"):
		return "Hikvision"
	case containsFold(lower, "dahua"):
		return "Dahua"
	case containsFold(lower, "axis"):
		return "Axis"
	case containsFold(lower, "unifi") || containsFold(lower, "ubiquiti"):
		return "Ubiquiti"
	case containsFold(lower, "synology"):
		return "Synology"
	case containsFold(lower, "qnap"):
		return "QNAP"
	case containsFold(lower, "cisco"):
		return "Cisco"
	case containsFold(lower, "fortinet") || containsFold(lower, "fortigate"):
		return "Fortinet"
	case containsFold(lower, "openwrt"):
		return "OpenWrt"
	case containsFold(lower, "istoreos"):
		return "iStoreOS"
	case containsFold(lower, "gl-inet") || containsFold(lower, "glinet"):
		return "GL.iNet"
	}
	return ""
}

// certFieldsToBrand checks both subject_cn and issuer_org for vendor keywords.
// Some devices (iStoreOS routers) put the product name in subject_cn and
// "OpenWrt" in issuer_org, checking both maximizes coverage.
func certFieldsToBrand(subjectCN, issuerOrg string) string {
	if b := certCNToBrand(subjectCN); b != "" {
		return b
	}
	return certCNToBrand(issuerOrg)
}

func containsFold(s, substr string) bool {
	return len(s) >= len(substr) && (containsFoldImpl(s, substr))
}

func containsFoldImpl(s, substr string) bool {
	// case-insensitive substring without pulling strings into the root package
	// (classify already imports strings; orchestrator doesn't).
	ls := lowerASCII(s)
	lt := lowerASCII(substr)
	for i := 0; i+len(lt) <= len(ls); i++ {
		if ls[i:i+len(lt)] == lt {
			return true
		}
	}
	return false
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// ssdpServerToOS extracts a coarse OS label from an SSDP SERVER header. The
// header conventionally begins with "<OS>/<version>" (e.g. "Linux/4.4",
// "Windows/10.0", "macOS/12.5"). Returns "" for unparseable values.
func ssdpServerToOS(server string) string {
	if server == "" {
		return ""
	}
	// Take the first whitespace-delimited token, split on '/', keep the prefix.
	first := server
	if i := indexByte(server, ' '); i > 0 {
		first = server[:i]
	}
	if i := indexByte(first, '/'); i > 0 {
		return first[:i]
	}
	return ""
}

// ssdpServerToBrand pulls a product/brand token from the SSDP SERVER header
// tail (the third token, e.g. "MyDevice/1.0" in "Linux/4.4 UPnP/1.1 MyDevice/1.0").
// Returns "" when no product token is recognizable.
func ssdpServerToBrand(server string) string {
	if server == "" {
		return ""
	}
	tokens := splitWS(server)
	// Typical shape: OS/ver UPnP/ver Product/ver, product is the 3rd token.
	// Guard against short SERVER headers ("Linux/4.4" alone, etc.).
	if len(tokens) < 3 {
		return ""
	}
	for _, t := range tokens[2:] {
		// Skip the generic UPnP/SSDP tokens.
		if containsFold(t, "upnp") || containsFold(t, "ssdp") {
			continue
		}
		var product string
		if i := indexByte(t, '/'); i > 0 {
			product = t[:i]
		} else {
			product = t
		}
		// The media-server software hosting the UPnP stack is not the device's
		// vendor ("… UPnP/1.0 MiniDLNA/1.3.3" on a NAS). Same denylist the TLS
		// fold uses; returning "" leaves the brand for OUI/cert/hostname brands.
		if isWebServerName(product) || looksLikeBrandJunk(product) {
			return ""
		}
		return product
	}
	return ""
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func splitWS(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' || s[i] == '\t' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// gather runs every registered ProbeSource in parallel and merges their
// evidence. Per-probe errors are logged and do not abort the gather (a failing
// probe simply contributes no evidence).
func (o *Orchestrator) gather(ctx context.Context, ip string, hint ProbeHint) []Evidence {
	probes := o.reg.Probes()
	type probeResult struct {
		ev  []Evidence
		err error
	}
	results := make([]probeResult, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func(idx int, src ProbeSource) {
			defer wg.Done()
			ev, err := src.Probe(ctx, ip, hint)
			results[idx] = probeResult{ev: ev, err: err}
			if err != nil {
				o.logger.Debug("probe returned error", "source", src.Name(), "ip", ip, "error", err)
			}
		}(i, p)
	}
	wg.Wait()

	var merged []Evidence
	for _, r := range results {
		merged = append(merged, r.ev...)
	}
	return merged
}

// dispatch invokes the handler for each identified service, follows cascade
// triggers up to MaxCascadeDepth, and accumulates heartbeats + collected data +
// device enrichment into the report. Cycle-safe via a visited set keyed by
// service@port.
func (o *Orchestrator) dispatch(ctx context.Context, report *HostReport, _ ProbeHint) {
	// Seed device ref for handlers to mutate.
	if report.Device.IP == "" {
		report.Device = DeviceRef{IP: report.IP, Fields: map[string]string{}}
	}
	if report.Device.Fields == nil {
		report.Device.Fields = map[string]string{}
	}

	// Fold host-level L2/L3 evidence (MAC + OUI vendor from the ARP probe,
	// hostname from rDNS) into DeviceRef.Fields. These are host-level facts
	// that no per-service handler owns; without this fold they would be lost
	// on the store.RecordDevice path (which only sees DeviceRef, not the full
	// evidence slice). The runner's buildScanAttributes re-reads them as a
	// extra guard measure.
	for _, e := range report.Evidence {
		if e.RawData == nil {
			continue
		}
		switch e.Kind {
		case "mac":
			if v := e.RawData["mac"]; v != "" && report.Device.Fields["mac"] == "" {
				report.Device.Fields["mac"] = v
			}
			if v := e.RawData["vendor"]; v != "" && report.Device.Fields["inferred_brand"] == "" {
				report.Device.Fields["inferred_brand"] = v
			}
			// OUI prefix + vendor are factual registry data, kept separate from
			// the device's self-declared brand. Unconditional (not "when empty"):
			// the OUI lookup is deterministic, so a later evidence piece carrying
			// a fresher OUI result should win over an earlier stale one.
			if v := e.RawData["oui_prefix"]; v != "" {
				report.Device.Fields["oui_prefix"] = v
			}
			if v := e.RawData["oui_vendor"]; v != "" {
				report.Device.Fields["oui_vendor"] = v
			}
		case "hostname":
			if v := e.RawData["hostname"]; v != "" && report.Device.Fields["node_hostname"] == "" && plausibleHostname(v) {
				report.Device.Fields["node_hostname"] = v
			}
		case "tls":
			// TLS cert CN/SAN often carry the device's hostname or vendor
			// domain (e.g. "*.hikvision.com"). Prefer an explicit rDNS/mDNS
			// hostname, but fall back to a cert CN when nothing else is set.
			if v := e.RawData["subject_cn"]; v != "" && report.Device.Fields["node_hostname"] == "" && plausibleHostname(v) {
				report.Device.Fields["node_hostname"] = stripWildcardPrefix(v)
			}
			// Derive brand from the cert CN. TLS cert vendor (OpenWrt, GL.iNet,
			// Hikvision) is a STRONGER signal than the HTTP Server header
			// (nginx/Apache), so override when the current brand looks like a
			// generic web-server name. Only set when empty for genuine device
			// brands that don't conflict.
			cnBrand := certFieldsToBrand(e.RawData["subject_cn"], e.RawData["issuer_org"])
			if cnBrand != "" {
				current := report.Device.Fields["inferred_brand"]
				if current == "" || isWebServerName(current) {
					report.Device.Fields["inferred_brand"] = cnBrand
				}
			}
		case "http":
			// Deliberately NO brand from the Server header (decision
			// 2026-10-17, "宁空勿错"): the header's only mappable outputs
			// (nginx/Apache/Caddy/IIS/lighttpd) are ALL webServerBrandDenylist
			// members — software-stack names, never device vendors — so the
			// "last-resort brand" could only ever produce junk the store's
			// heal would later have to fight. An asset registry shows no
			// vendor rather than a wrong one; the Server string itself stays
			// visible in the service/identity evidence. The SSDP path made
			// the same call long ago (ssdpServerToBrand skips denylisted
			// tokens); this closes the philosophic gap between the two.
		case "mdns":
			// mDNS carries a hostname (from SRV/A), advertised services
			// (_onvif/_rtsp/_airplay), and high-signal TXT records (model,
			// vendor, serial). Hostname fills node_hostname; vendor TXT fills
			// inferred_brand; the rest lands under mdns.* for the attribute
			// builder to propagate.
			if v := e.RawData["hostname"]; v != "" && report.Device.Fields["node_hostname"] == "" && plausibleHostname(v) {
				report.Device.Fields["node_hostname"] = v
			}
			for _, key := range []string{"txt.vendor", "txt.manufacturer", "txt.md", "txt.ty"} {
				// looksLikeBrandJunk: AirPlay's txt.md is a numeric flag list
				// ("0,1,2"), not a model/brand — never let it become the brand.
				if v := e.RawData[key]; v != "" && !looksLikeBrandJunk(v) && report.Device.Fields["inferred_brand"] == "" {
					report.Device.Fields["inferred_brand"] = v
					break
				}
			}
		case "ssdp":
			// SSDP's SERVER header is often "<OS>/<version> <product>/<ver>"
			// (e.g. "Linux/4.4 UPnP/1.1 MyDevice/1.0"). It's a strong OS hint.
			if v := e.RawData["server"]; v != "" {
				if report.Device.Fields["os_type"] == "" {
					report.Device.Fields["os_type"] = ssdpServerToOS(v)
				}
				if report.Device.Fields["inferred_brand"] == "" {
					report.Device.Fields["inferred_brand"] = ssdpServerToBrand(v)
				}
			}
		case "netbios":
			// NetBIOS returns a Windows hostname + workgroup/domain. These are
			// the only source of hostname for many Windows hosts.
			if v := e.RawData["hostname"]; v != "" && report.Device.Fields["node_hostname"] == "" && plausibleHostname(v) {
				report.Device.Fields["node_hostname"] = v
			}
			if v := e.RawData["workgroup"]; v != "" && report.Device.Fields["netbios_workgroup"] == "" {
				report.Device.Fields["netbios_workgroup"] = v
			}
			// NOTE: do NOT infer os_type from a NetBIOS response. Samba, OpenWrt,
			// Synology DSM, and many routers/NAS appliances all run an SMB stack
			// that answers NetBIOS, so "responded to NetBIOS" is NOT evidence of
			// Windows, it was mislabeling Linux routers (e.g. an R68S running
			// dropbear + samba) as Windows. OS is now derived from stronger
			// signals only: SNMP sysDescr (osFromSysDescr), node_exporter, SSDP,
			// or SSH banner.
		}
	}

	type pending struct {
		svc     ServiceIdentity
		context map[string]string
		depth   int
	}
	visited := make(map[string]bool)
	var queue []pending
	for _, s := range report.Services {
		queue = append(queue, pending{svc: s, depth: 0})
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		key := cascadeKey(cur.svc)
		if visited[key] {
			continue // cycle guard
		}
		visited[key] = true
		if cur.depth > o.cfg.MaxCascadeDepth {
			o.logger.Debug("cascade depth exceeded, stopping", "service", cur.svc.Service, "depth", cur.depth)
			continue
		}

		handler := o.reg.HandlerFor(cur.svc.Service)
		if handler == nil {
			continue // no handler for this service; that's fine
		}

		svcCtx := ServiceContext{
			IP:       report.IP,
			Identity: cur.svc,
			Device:   report.Device,
			Evidence: report.Evidence,
		}
		// Fold cascade context into identity metadata for the handler to read.
		if cur.context != nil {
			if svcCtx.Identity.Metadata == nil {
				svcCtx.Identity.Metadata = map[string]string{}
			}
			for k, v := range cur.context {
				svcCtx.Identity.Metadata[k] = v
			}
		}

		data, triggers, err := handler.Collect(ctx, svcCtx)
		if err != nil {
			o.logger.Debug("handler collect failed", "service", cur.svc.Service, "ip", report.IP, "error", err)
		}
		if data != nil {
			report.Collected[cur.svc.Service] = data
		}
		// Always apply enrichment (even when Collect returned no data, many
		// handlers like Camera/SSH/RTSP do all their work in EnrichDevice and
		// return nil data). Re-snapshot the device so handlers see prior edits.
		svcCtx.Device = report.Device
		handler.EnrichDevice(svcCtx, data)
		report.Device = svcCtx.Device

		// Generate heartbeat for the original (depth-0) services. Cascaded
		// services usually inherit the parent's heartbeat (e.g. node_exporter
		// rides on the prometheus scrape), so we skip them by default.
		if cur.depth == 0 {
			if hb := handler.GenerateHeartbeat(svcCtx); hb != nil {
				report.Heartbeats = append(report.Heartbeats, *hb)
			}
		}

		// Enqueue cascaded triggers.
		for _, t := range triggers {
			queue = append(queue, pending{
				svc: ServiceIdentity{
					Service:  t.Service,
					Port:     t.Port,
					Metadata: t.Context,
				},
				context: t.Context,
				depth:   cur.depth + 1,
			})
		}
	}

	// Persist device enrichment + heartbeats (Phase 1).
	if o.repo != nil {
		if err := o.repo.RecordDevice(ctx, report.IP, report.Device); err != nil {
			o.logger.Debug("record device failed", "ip", report.IP, "error", err)
		}
		if err := o.repo.RecordHeartbeats(ctx, report.IP, report.Heartbeats); err != nil {
			o.logger.Debug("record heartbeats failed", "ip", report.IP, "error", err)
		}
		// Persist TLS certificate chains: every TLS-wrapped service handler
		// (https, ldaps, imaps, pop3s, smtps, ftps, ircs, telnets) returns a
		// TLSCertCollected payload from Collect(). We type-assert it out of the
		// Collected map and hand the records to the repo in one batch. Records
		// are logged, never fatal, like everything else here.
		if certs := extractTLSCerts(report.Collected); len(certs) > 0 {
			if err := o.repo.RecordTLSCerts(ctx, report.IP, certs); err != nil {
				o.logger.Debug("record tls certs failed", "ip", report.IP, "error", err)
			}
		}
		// Persist L2 neighbors (Phase 4): extract "neighbor"-kind evidence
		// (from the Bridge-MIB / LLDP / CDP probes) into NeighborSpecs and
		// record them. The store resolves ip→device_id and upserts edges.
		if neighbors := ExtractNeighbors(report.Evidence); len(neighbors) > 0 {
			if err := o.repo.RecordNeighbors(ctx, report.IP, "", neighbors); err != nil {
				o.logger.Debug("record neighbors failed", "ip", report.IP, "error", err)
			}
		}
		// Interface census (#529) + route-table edges (#528): same tail
		// pattern as the neighbors - IP-keyed, logged, never fatal.
		if faces := ExtractInterfaces(report.Evidence); len(faces) > 0 {
			if err := o.repo.RecordInterfaces(ctx, report.IP, faces); err != nil {
				o.logger.Debug("record interfaces failed", "ip", report.IP, "error", err)
			}
		}
		if routes := ExtractRoutes(report.Evidence); len(routes) > 0 {
			if err := o.repo.RecordRoutes(ctx, report.IP, routes); err != nil {
				o.logger.Debug("record routes failed", "ip", report.IP, "error", err)
			}
		}
		// Neighbor-identity enrichment: for each "neighbor"-kind evidence carrying
		// identity keys (sys_name, sys_desc, platform), infer fields and enrich the
		// neighbor device by MAC. Only runs when a callback is configured.
		if o.neighborIdentityInfer != nil {
			for _, e := range report.Evidence {
				if e.Kind != "neighbor" || e.RawData == nil {
					continue
				}
				neighborMAC := e.RawData["neighbor_mac"]
				if neighborMAC == "" {
					continue
				}
				sysName := e.RawData["sys_name"]
				sysDesc := e.RawData["sys_desc"]
				platform := e.RawData["platform"]
				if sysName == "" && sysDesc == "" && platform == "" {
					continue // no identity to enrich
				}
				fields := o.neighborIdentityInfer("", neighborMAC, sysName, sysDesc, platform)
				if len(fields) > 0 {
					if err := o.repo.EnrichDeviceByMAC(ctx, neighborMAC, fields); err != nil {
						o.logger.Debug("enrich device by MAC failed", "neighbor_mac", neighborMAC, "error", err)
					}
				}
			}
		}
	}
}

// ExtractInterfaces pulls the interface census out of "interface"-kind
// evidence (IF-MIB probe or an agent report's port rows, #529).
func ExtractInterfaces(evidence []Evidence) []InterfaceSpec {
	var out []InterfaceSpec
	for _, e := range evidence {
		if e.Kind != "interface" || e.RawData == nil {
			continue
		}
		idx, err := strconv.Atoi(e.RawData["if_index"])
		if err != nil || idx <= 0 {
			continue
		}
		sp := InterfaceSpec{IfIndex: idx, IfName: e.RawData["if_name"], IfDescr: e.RawData["if_descr"], MAC: e.RawData["mac"], IP: e.RawData["ip"]}
		if v, err := strconv.ParseInt(e.RawData["speed_mbps"], 10, 64); err == nil {
			sp.Speed = v
		}
		out = append(out, sp)
	}
	return out
}

// ExtractRoutes pulls routing rows out of "route"-kind evidence
// (ipRouteTable probe or an agent report, #528).
func ExtractRoutes(evidence []Evidence) []RouteSpec {
	var out []RouteSpec
	for _, e := range evidence {
		if e.Kind != "route" || e.RawData == nil {
			continue
		}
		if e.RawData["dest"] == "" || e.RawData["next_hop"] == "" {
			continue
		}
		sp := RouteSpec{DestCIDR: e.RawData["dest"], NextHop: e.RawData["next_hop"], Proto: e.RawData["proto"]}
		if v, err := strconv.Atoi(e.RawData["if_index"]); err == nil {
			sp.IfIndex = v
		}
		out = append(out, sp)
	}
	return out
}

// cascadeKey is the dedup key for the cycle guard: service@port.
func cascadeKey(s ServiceIdentity) string {
	return s.Service + "@" + itoa(s.Port)
}

// ExtractNeighbors pulls L2 adjacency edges from "neighbor"-kind evidence
// (emitted by the Bridge-MIB / LLDP / CDP / Q-BRIDGE / STP probes, or rebuilt
// from an agent report's wire neighbors array). Each evidence piece's RawData
// carries neighbor_mac + protocol + optional local/remote_port. The MAC is
// normalized (the store's RecordNeighbors expects canonical form). Exported
// because the runner's agent-report apply path shares it with the local-scan
// orchestrator apply.
func ExtractNeighbors(evidence []Evidence) []NeighborSpec {
	var out []NeighborSpec
	seen := map[string]bool{} // dedup (neighbor_mac, protocol) within one host
	for _, e := range evidence {
		if e.Kind != "neighbor" || e.RawData == nil {
			continue
		}
		mac := e.RawData["neighbor_mac"]
		protocol := e.RawData["protocol"]
		if mac == "" || protocol == "" {
			continue
		}
		key := mac + "|" + protocol
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, NeighborSpec{
			NeighborMAC: mac,
			Protocol:    protocol,
			LocalPort:   e.RawData["local_port"],
			RemotePort:  e.RawData["remote_port"],
			VLANTag:     e.RawData["vlan_tag"],
		})
	}
	return out
}

// extractTLSCerts pulls every TLSCertCollected payload out of the dispatch
// result map and flattens its certificate records into a single slice for
// persistence. Multiple TLS ports on one host (e.g. https/443 + ldaps/636)
// produce multiple Collected entries; we concat them so the repo gets one batch.
// Records carrying only an Error are still forwarded, the UI uses them to show
// "we tried this port".
func extractTLSCerts(collected map[string]CollectedData) []TLSCertRecord {
	var out []TLSCertRecord
	for _, data := range collected {
		tls, ok := data.(TLSCertCollected)
		if !ok {
			continue
		}
		out = append(out, tls.Certs...)
	}
	return out
}

// itoa avoids strconv import in this file.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
