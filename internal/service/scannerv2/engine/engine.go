// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

// Package engine assembles the scannerv2 layers (probes, classifiers, handlers,
// persistence, eBPF observer) into a single Engine that the API layer
// constructs once at startup and reuses per scan request.
//
// This package exists to break what would otherwise be an import cycle: the
// root scannerv2 package defines the shared types and the orchestrator, while
// the sub-packages (probe, classify, handler, store, ebpf) implement the
// layers against those types. Only this engine package is allowed to import
// all of them together.
package engine

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"sync"
	"time"

	fp "github.com/Mi-Bee-Studio/mibee-fingerprints-go"

	"mibee-steward/internal/fpsync"
	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/classify"
	"mibee-steward/internal/service/scannerv2/ebpf"
	"mibee-steward/internal/service/scannerv2/handler"
	"mibee-steward/internal/service/scannerv2/probe"
	"mibee-steward/internal/service/scannerv2/store"
	"mibee-steward/internal/service/scannerv2/vendor"
)

// Engine bundles everything the API layer needs to run a v2 scan: the
// configured orchestrator (registry wired with probes/classifiers/handlers),
// the persistence repository, and the eBPF observer.
type Engine struct {
	Orchestrator *scannerv2.Orchestrator
	Registry     *scannerv2.Registry
	Repository   scannerv2.Repository
	// perProbeTimeout bounds each individual probe attempt (passed to probes
	// via ProbeHint.Timeout). Stored on Engine so ScanTargets can read it
	// without re-deriving. <=0 falls back to 3s at use time.
	perProbeTimeout time.Duration
	// snmpCommunity is the default SNMP community string, passed to the SNMP
	// probe via ProbeHint.Community. Empty → probe defaults to "public".
	snmpCommunity string
	// credResolver turns a scan-task-bound credential_id into an in-process
	// SNMPCredential (decrypting the v3 USM passphrases). nil = no v3 support
	// (deployments without a master key); ScanTargets falls back to snmpCommunity.
	credResolver CredentialResolver
	// corpusMu guards corpusRev/corpusRules — the loaded corpus facts exposed
	// to the fingerprint-admin API (set at construction, replaced by
	// ReloadFingerprints).
	corpusMu    sync.Mutex
	corpusRev   string
	corpusRules int
	// allowReservedTargets mirrors scanner.allow_reserved_targets: when true
	// (the synthetic loadgen plane on 127/8), reserved-range targets are
	// allowed through expansion. Default false, reserved space is rejected
	// (#317).
	allowReservedTargets bool
	// scanSem caps the number of concurrent top-level scans (sync POST /scan +
	// cron-triggered task runs). Caps total resource use across the process;
	// per-host parallelism within a scan is governed by Orchestrator config.
	// A caller blocks on scanSem <- struct{}{} until a slot is free, releasing
	// it when the scan returns. <=0 means unbounded.
	scanSem chan struct{}
}

// CredentialResolver is the narrow interface the engine needs from the
// credresolver package (kept here to avoid importing credresolver, which would
// create a cycle: credresolver → scannerv2, engine → credresolver → scannerv2).
// The concrete *credresolver.Resolver satisfies it.
type CredentialResolver interface {
	// ResolveByID returns the decrypted credential for id. Returning
	// (nil, nil) means "no credential bound", the engine falls back to the
	// legacy community path. A non-nil error aborts the scan with that error
	// (e.g. master key missing for an encrypted credential).
	ResolveByID(ctx context.Context, id int64) (*scannerv2.SNMPCredential, error)
}

// Config carries the v2 engine tuning. It is derived from config.Config
// in the API/routes layer (so scannerv2 stays free of config imports).
type Config struct {
	// PortSpec is the TCP port range to scan (e.g. "22,80,443,8080,554,8554,9090,9100").
	// Empty → fingerprint ports only.
	PortSpec string
	// MaxConcurrentHosts caps per-scan parallelism (default 50).
	MaxConcurrentHosts int
	// AllowReservedTargets opts this instance out of the reserved-range
	// target rejection (#317), the scanner.allow_reserved_targets escape
	// hatch used by the synthetic loadgen plane on 127/8. Default false.
	AllowReservedTargets bool
	// PerHostTimeout bounds one host's full pipeline (default 30s). Enforced via
	// the per-host context deadline in ScanTargets, the upper bound for ALL
	// probes + handlers + cascade on a single host.
	PerHostTimeout time.Duration
	// PerProbeTimeout bounds a SINGLE probe attempt (one SNMP Get, one TCP dial,
	// one HTTP fetch). This is distinct from PerHostTimeout: a dead host should
	// fail fast (a few seconds) on each probe, not consume the whole host budget.
	// Without this cap, gosnmp/TCP dials on unresponsive hosts block for up to
	// PerHostTimeout (e.g. 5min), making /24 scans take 25+ minutes.
	PerProbeTimeout time.Duration
	// MaxConcurrentScans caps the number of top-level scans that may run at once
	// across the whole process (sync requests + cron tasks). <=0 disables the
	// limit. Backs the scanner.max_concurrent_scans config key.
	MaxConcurrentScans int
	// PersistRawEvidence toggles writing raw evidence rows (default off).
	PersistRawEvidence bool
	// SeedEvidence, when set, supplies passive-discovery observations for a
	// target IP (lease hostnames, overheard mDNS/SSDP announcements). The
	// orchestrator prepends them to each host's gather output so the passive
	// channel's data reaches the fingerprint classifiers (#377). routes.go
	// wires this to the discovery service's observation cache; nil (default,
	// unit tests) disables seeding.
	SeedEvidence func(ip string) []scannerv2.Evidence
	// SeedTTL bounds how long a passive observation (a SeedEvidence entry)
	// vouches for presence. <= 0 selects the liveness contract default. Must
	// match the discovery coordinator's own cache TTL so the two never disagree
	// about what "fresh" means. See package liveness.
	SeedTTL time.Duration
	// OUIPath is the path to the IEEE OUI vendor-mapping file (optional). When
	// empty or missing, the ARP probe still records MAC addresses but skips the
	// vendor lookup. The path is overridable via MIBEE_SCANNER_OUI_PATH.
	OUIPath string
	// FingerprintPath is the directory of fingerprint YAML files (see
	// configs/fingerprints/ + docs/en/fingerprint-spec.md). When set, the
	// RuleClassifier loads rules from it. When empty, the engine falls back to
	// the managed dir (if it holds a corpus) or the fingerprint rules embedded
	// in the binary (fingerprint-assets/), so data-driven classification works
	// with zero config. Overridable via MIBEE_SCANNER_FINGERPRINT_PATH.
	FingerprintPath string
	// FingerprintManagedDir is where web-uploaded corpora live (the admin
	// UI's upload/online-update target). Startup precedence mirrors the
	// admin + distribution handlers: FingerprintPath (operator-explicit)
	// > managed dir > embedded. Without this a restart silently reverts the
	// engine to the embedded corpus while the admin UI still reports the
	// managed one.
	FingerprintManagedDir string
	// SNMPCommunity is the default community string passed to the SNMP probe
	// via ProbeHint.Community (default "public" if empty).
	SNMPCommunity string
	// CredResolver, when set, lets ScanTargets resolve a scan-task-bound
	// credential_id into an SNMPCredential (v3 USM or a specific v1/v2c
	// community). nil = no v3 credential support (v1/v2c scans still work
	// via SNMPCommunity). Wired from routes.go when a master key is configured.
	CredResolver CredentialResolver
	// RouterARP enables cross-subnet MAC resolution by walking routers' SNMP
	// ARP tables (ipNetToMediaPhysAddress). Empty routers → cross-subnet MAC is
	// disabled and the scanner falls back to /proc/net/arp (local subnet only).
	RouterARP probe.RouterARPConfig
	// RDNS configures the reverse-DNS probe. DNSServers overrides the system
	// resolver so the probe can reach a LAN DNS that holds DHCP-PTR records the
	// center's /etc/resolv.conf can't. Issue #20.
	RDNS probe.RDNSConfig
	// MDNS configures the mDNS probe. UnicastQueries makes the probe also send
	// a unicast mDNS query to each target's 5353 port (in addition to the
	// multicast query), reaching devices that answer unicast but not multicast.
	// Issue #20.
	MDNS probe.MDNSConfig
	// HeartbeatInterval/Timeout are the defaults applied to generated configs.
	HeartbeatInterval int
	HeartbeatTimeout  int
	// NetworkID is the networks.id this engine tags discovered devices with
	// (devices.network_id). 0 leaves network_id NULL (legacy/unresolved).
	// Resolved from config `network` at startup; enables multi-LAN coexistence.
	NetworkID int64
	// EBPF controls the passive observer (no-op when disabled or stub build).
	EBPF ebpf.Config
}

// NewEngine constructs the full v2 engine: registry populated with the default
// probe/classifier/handler sets + the eBPF observer, an orchestrator, and a
// SQLite-backed repository. db may be nil for a no-persistence engine (tests).
func NewEngine(db *sql.DB, cfg Config, logger *slog.Logger) (*Engine, error) {
	if logger == nil {
		logger = slog.Default()
	}

	reg := scannerv2.NewRegistry()

	// Load the OUI vendor table once. When a path is configured, load the full
	// user-provided IEEE file (scripts/fetch-oui.sh produces MA-L+MA-M+MA-S);
	// otherwise fall back to the embedded curated table (a small CC-BY-SA set
	// of common vendor OUIs) so a fresh install gets vendor inference without
	// any setup. Either way, missing/unreadable files degrade silently, the
	// ARP probe still records MAC addresses, just without vendor.
	oui := vendor.New()
	if cfg.OUIPath != "" {
		if err := oui.Load(cfg.OUIPath); err != nil {
			logger.Warn("scannerv2: OUI file load failed; falling back to embedded curated table",
				"path", cfg.OUIPath, "error", err)
			oui.LoadEmbeddedCurated()
		} else if oui.Loaded() {
			logger.Info("scannerv2: OUI vendor table loaded",
				"path", cfg.OUIPath, "entries", oui.Size())
		} else {
			// Path set but file missing, degrade to the embedded curated table
			// rather than silently disabling vendor lookup entirely.
			logger.Info("scannerv2: OUI file not present; using embedded curated table",
				"path", cfg.OUIPath)
			oui.LoadEmbeddedCurated()
		}
	} else {
		oui.LoadEmbeddedCurated()
		logger.Info("scannerv2: no OUI path configured; using embedded curated table",
			"entries", oui.Size())
	}

	// ① Probes: active set + optional passive eBPF observer.
	for _, p := range probe.DefaultProbeSources(cfg.PortSpec, oui, cfg.RDNS, cfg.MDNS) {
		reg.RegisterProbe(p)
	}
	observer := ebpf.New(cfg.EBPF)
	reg.RegisterProbe(observer)
	if cfg.EBPF.Enabled {
		logger.Info("scannerv2: eBPF passive observer enabled",
			"interfaces", cfg.EBPF.Interfaces,
			"note", "active only if binary built with WITH_EBPF tag")
	}

	// ② Classifiers. The RuleClassifier comes from the standalone fingerprint
	// library (github.com/Mi-Bee-Studio/mibee-fingerprints-go). It loads data-driven YAML rules, from
	// FingerprintPath when configured, else from the managed dir (web corpus)
	// when it holds files, else from the rules embedded in the library binary
	// (zero-config). Hand-written logic classifiers (SNMP bitmask heuristic,
	// Camera cross-evidence fusion) run alongside.
	corpusDir := cfg.FingerprintPath
	if corpusDir == "" && cfg.FingerprintManagedDir != "" {
		if files, err := fpsync.ReadCorpusDir(cfg.FingerprintManagedDir); err == nil && len(files) > 0 {
			corpusDir = cfg.FingerprintManagedDir
			logger.Info("scannerv2: startup corpus from managed dir (web-uploaded)",
				"path", corpusDir, "files", len(files))
		}
	}
	rc := &fp.RuleClassifier{}
	if corpusDir != "" {
		if err := rc.LoadFromDir(corpusDir); err != nil {
			logger.Error("scannerv2: fingerprint dir load failed; falling back to embedded rules",
				"path", corpusDir, "error", err)
			if err := classify.LoadEmbeddedRules(rc); err != nil {
				logger.Warn("scannerv2: embedded fingerprint load failed; data-driven rules disabled",
					"error", err)
			}
		} else if rc.Loaded() {
			logger.Info("scannerv2: fingerprints loaded from dir",
				"path", corpusDir, "rules", rc.RuleCount())
		} else {
			logger.Info("scannerv2: fingerprint dir empty; falling back to embedded rules",
				"path", corpusDir)
			if err := classify.LoadEmbeddedRules(rc); err != nil {
				logger.Warn("scannerv2: embedded fingerprint load failed; data-driven rules disabled",
					"error", err)
			}
		}
	} else {
		// Zero-config fallback: the corpus embedded in the classify package;
		// the synced SUPERSET of the fingerprint library's own rules (adds
		// iot-identity.yaml #361 and mdns-ssdp.yaml #365, which the external
		// library doesn't ship). Loading the library's defaults instead
		// silently drops those corpora on every default deployment (#377).
		if err := classify.LoadEmbeddedRules(rc); err != nil {
			logger.Warn("scannerv2: embedded fingerprint load failed; data-driven rules disabled",
				"error", err)
		}
	}
	if rc.Loaded() {
		logger.Info("scannerv2: fingerprint rules active", "rules", rc.RuleCount())
	}
	for _, c := range classify.DefaultClassifiers(rc) {
		reg.RegisterClassifier(c)
	}

	// ③ ServiceHandlers.
	for _, h := range handler.DefaultHandlers() {
		reg.RegisterHandler(h)
	}

	// ④ Persistence (nil DB → no-op repository).
	var repo scannerv2.Repository = scannerv2.NoopRepository{}
	if db != nil {
		repo = store.NewSQLiteRepository(db, store.Options{
			PersistRawEvidence:       cfg.PersistRawEvidence,
			DefaultHeartbeatInterval: cfg.HeartbeatInterval,
			DefaultHeartbeatTimeout:  cfg.HeartbeatTimeout,
			NetworkID:                cfg.NetworkID,
		}, logger)
	}

	orch := scannerv2.NewOrchestrator(reg, repo, scannerv2.OrchestratorConfig{
		MaxConcurrentHosts: cfg.MaxConcurrentHosts,
		PerHostTimeout:     cfg.PerHostTimeout,
	}, logger)
	// Passive-discovery seed evidence (#377): observations overheard by the
	// discovery sources (lease hostnames, mDNS/SSDP announcements) join each
	// host's gather output ahead of classification.
	if cfg.SeedEvidence != nil {
		orch.SetSeedEvidence(cfg.SeedEvidence)
	}
	// Inject the post-scan MAC resolver so cold scans still capture MAC after the
	// ICMP/TCP probes have populated the kernel ARP cache. The engine (not the
	// scannerv2 root package) wires this to avoid an import cycle. The closure
	// carries the OUI table so the synthesized evidence includes the vendor.
	//
	// Resolution order: (1) /proc/net/arp (local subnet, populated by the ICMP
	// probe during gather); (2) when that misses AND routers are configured,
	// walk the router's SNMP ARP table (cross-subnet). The first hit wins.
	routerCfg := cfg.RouterARP
	probe.SetPostScanResolver(func(ip string) (mac, device, vendor, ouiPrefix string) {
		m, d := probe.LookupMACPostScan(ip)
		if m == "" && len(routerCfg.Routers) > 0 {
			// Cross-subnet: ask the router. The OUI lookup happens below on
			// whichever MAC we end up with.
			ctx, cancel := context.WithTimeout(context.Background(), routerCfg.Timeout)
			if rm, ok := probe.LookupMACViaRouters(ctx, routerCfg, ip); ok {
				m = rm
			}
			cancel()
		}
		if m == "" {
			return "", "", "", ""
		}
		v, p := "", ""
		if oui != nil {
			v, p = oui.LookupFull(m)
		}
		return m, d, v, p
	})
	orch.SetMACResolver(probe.ResolveMACPostScan)
	// Liveness contract wiring: the arp basis needs the LOCAL neighbour
	// entry before and after gather (see Orchestrator.SetARPLookups). The
	// pre-read rides the 1s cache; the post-read bypasses it so a neighbour
	// resolved by this scan's probes is always visible.
	orch.SetARPLookups(probe.LookupMACPreScan, func(ip string) string {
		m, _ := probe.LookupMACPostScan(ip)
		return m
	})
	orch.SetSeedTTL(cfg.SeedTTL)

	// Wire neighbor identity inference: when LLDP/CDP probes capture neighbor identity
	// (sys_name, sys_desc, platform), synthesize a classifiable Evidence, run it
	// through the RuleClassifier, and enrich the neighbor device by MAC.
	orch.SetNeighborIdentityInfer(func(_, _, sysName, sysDesc, platform string) map[string]string {
		if rc == nil || !rc.Loaded() {
			return nil
		}
		// Build synthetic evidence for classification.
		ev := scannerv2.Evidence{
			Kind:       "cdp",
			RawData:    make(map[string]string),
			Confidence: 0.9,
		}
		if platform != "" {
			ev.RawData["platform"] = platform
		}
		if sysDesc != "" {
			ev.RawData["sys_desc"] = sysDesc
		}
		if sysName != "" {
			ev.RawData["sys_name"] = sysName
		}
		// Run the rule classifier on this synthetic evidence.
		identities := rc.Classify([]scannerv2.Evidence{ev})
		if len(identities) == 0 {
			return nil
		}
		// Map the first identity's metadata to enrichment fields.
		fields := make(map[string]string)
		id := identities[0]
		if md := id.Metadata; md != nil {
			if v, ok := md["inferred_brand"]; ok && v != "" {
				fields["vendor"] = v
			}
			if v, ok := md["inferred_model"]; ok && v != "" {
				fields["model"] = v
			}
			if v, ok := md["device_type"]; ok && v != "" {
				fields["type"] = v
			}
		}
		return fields
	})

	logger.Info("scannerv2 engine ready", "registry", reg.String())
	// Log the evidence-persistence switch at startup: with it off (the
	// default, raw evidence is voluminous) service_evidence stays empty by
	// design and the 14d retention sweep is a no-op, which otherwise reads
	// exactly like a broken persistence chain (#255).
	logger.Info("scannerv2: raw-evidence persistence", "enabled", cfg.PersistRawEvidence)
	e := &Engine{Orchestrator: orch, Registry: reg, Repository: repo}
	if rc != nil && rc.Loaded() {
		e.corpusRules = rc.RuleCount()
		e.corpusRev = corpusRevOf(corpusDir)
	}
	e.allowReservedTargets = cfg.AllowReservedTargets
	// Per-probe timeout: bound each probe attempt so a dead host fails in
	// seconds instead of consuming the whole per-host budget. Default 3s.
	e.perProbeTimeout = cfg.PerProbeTimeout
	if e.perProbeTimeout <= 0 {
		e.perProbeTimeout = 3 * time.Second
	}
	e.snmpCommunity = cfg.SNMPCommunity
	e.credResolver = cfg.CredResolver
	logger.Info("scannerv2: per-probe timeout", "timeout", e.perProbeTimeout)
	if e.snmpCommunity != "" && e.snmpCommunity != "public" {
		logger.Info("scannerv2: SNMP community override configured", "community", e.snmpCommunity)
	}
	if cfg.MaxConcurrentScans > 0 {
		e.scanSem = make(chan struct{}, cfg.MaxConcurrentScans)
		logger.Info("scannerv2: concurrent-scan cap enabled", "max", cfg.MaxConcurrentScans)
	}
	return e, nil
}

// EstimateTargetCount parses the target spec and returns the number of IPs it
// would scan, WITHOUT executing. Used by the API layer to reject synchronous
// scans that would exceed a safe duration (callers should use the async task
// API for large ranges). Returns an error on invalid specs.
func (e *Engine) EstimateTargetCount(targets string) (int, error) {
	ips, err := e.expandTargets(targets)
	if err != nil {
		return 0, err
	}
	return len(ips), nil
}

// ScanTargets fans Run out across multiple IPs/CIDRs with concurrency control.
// It parses the target spec, runs the orchestrator per host, and returns one
// HostReport per alive host (dead hosts are omitted from the result but still
// persisted as not-alive via Run's persistence path).
//
// credentialID optionally binds this scan to an SNMP credential (v3 USM or a
// specific v1/v2c community). 0 = use the engine's global default community.
// When non-zero AND a CredResolver is configured, the credential is resolved
// (decrypting passphrases in-process) and threaded into the ProbeHint so every
// SNMP probe speaks v3 / the bound community instead of the global default.
func (e *Engine) ScanTargets(ctx context.Context, targets string, fastScan bool, credentialID int64) ([]scannerv2.HostReport, error) {
	return e.ScanTargetsWithPorts(ctx, targets, "", fastScan, credentialID)
}

// ScanTargetsWithPorts is ScanTargets with a per-scan TCP port whitelist
// (portSpec, e.g. "22,80,443,554-558"). Empty portSpec keeps the engine's
// global configured list. This is how a scan task's
// pipeline_config.port_scan.ports reaches the port probe without mutating
// shared engine state, concurrent scans each carry their own ProbeHint
// (#275; previously the task whitelist was validated and stored but never
// enforced).
func (e *Engine) ScanTargetsWithPorts(ctx context.Context, targets string, portSpec string, fastScan bool, credentialID int64) ([]scannerv2.HostReport, error) {
	ips, err := e.expandTargets(targets)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no targets to scan")
	}

	// Acquire a global scan slot so N concurrent scans can't overload the host
	// even when many sync requests or cron tasks fire at once. Released on
	// return (including error/ctx-cancel). No-op when scanSem is nil (unbounded).
	if e.scanSem != nil {
		select {
		case e.scanSem <- struct{}{}:
			defer func() { <-e.scanSem }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	maxConc := e.Orchestrator.MaxConcurrentHosts()
	// Per-probe timeout (NOT per-host): each probe attempt on each host gets
	// this long. A dead host fails in seconds across all its probes rather than
	// blocking the full PerHostTimeout on each. The per-host pipeline ceiling
	// is enforced separately by the hostCtx deadline below.
	hint := scannerv2.ProbeHint{Timeout: e.perProbeTimeout, Community: e.snmpCommunity, PortSpec: portSpec}

	// Resolve a bound SNMP credential (issue #135). A credential overrides the
	// global community for every SNMP probe in this scan. Resolution errors
	// (e.g. missing master key, deleted credential) abort the scan rather than
	// silently downgrading, a scan expecting v3 must not quietly fall back to
	// a community string the hardened target rejects anyway.
	if credentialID != 0 && e.credResolver != nil {
		cred, err := e.credResolver.ResolveByID(ctx, credentialID)
		if err != nil {
			return nil, fmt.Errorf("resolve snmp credential %d: %w", credentialID, err)
		}
		if cred != nil {
			hint.SNMPCredential = cred
		}
	}

	reports := make([]scannerv2.HostReport, len(ips))
	sem := make(chan struct{}, maxConc)
	var wg sync.WaitGroup
	for i, ip := range ips {
		select {
		case <-ctx.Done():
			return reports[:i], ctx.Err()
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, hostIP string) {
			defer wg.Done()
			defer func() { <-sem }()
			// Always bound per-host time. Previously only fastScan applied a
			// timeout, so a hung probe on a single unresponsive host in normal
			// mode could block the whole scan until the server WriteTimeout
			// fired. With a per-host deadline the rest of the /24 still completes.
			// (fastScan just uses the same PerHostTimeout; it no longer needs a
			// special branch since the timeout is now always applied.)
			_ = fastScan // retained for signature stability; no longer branched on
			perHost := e.Orchestrator.PerHostTimeout()
			hostCtx, cancel := context.WithTimeout(ctx, perHost)
			defer cancel()
			reports[idx] = e.Orchestrator.Run(hostCtx, hostIP, hint)
		}(i, ip)
	}
	wg.Wait()

	// Compact: drop dead hosts from the returned slice.
	alive := reports[:0]
	for _, r := range reports {
		if r.Alive {
			alive = append(alive, r)
		}
	}
	return alive, nil
}

// CorpusFacts returns the revision and rule count of the corpus the engine is
// currently classifying with (the fingerprint-admin status card).
func (e *Engine) CorpusFacts() (rev string, rules int) {
	e.corpusMu.Lock()
	defer e.corpusMu.Unlock()
	return e.corpusRev, e.corpusRules
}

// ReloadFingerprints hot-swaps the rule-based classifier: it builds a fresh
// RuleClassifier from dir (validated by the library's own loader — a corpus
// that fails to load or loads zero rules is REJECTED and the live classifier
// keeps running), then atomically replaces the registry entry. In-flight
// classifications finish on the old classifier; new ones see the new one.
// The hand-written classifiers (SNMP heuristics, camera fusion, …) are
// untouched — only the data-driven half depends on the corpus.
func (e *Engine) ReloadFingerprints(dir string, logger *slog.Logger) (rev string, rules int, err error) {
	if logger == nil {
		logger = slog.Default()
	}
	rc := &fp.RuleClassifier{}
	if dir != "" {
		if err := rc.LoadFromDir(dir); err != nil {
			return "", 0, fmt.Errorf("corpus rejected by rule engine: %w", err)
		}
		if !rc.Loaded() {
			return "", 0, fmt.Errorf("corpus at %s loaded zero rules", dir)
		}
	} else if err := classify.LoadEmbeddedRules(rc); err != nil {
		return "", 0, fmt.Errorf("embedded corpus: %w", err)
	}
	e.Registry.ReplaceClassifier(rc)
	e.corpusMu.Lock()
	e.corpusRev = fpsync.Hash(mustCorpusFiles(dir))
	e.corpusRules = rc.RuleCount()
	rev, rules = e.corpusRev, e.corpusRules
	e.corpusMu.Unlock()
	logger.Info("scannerv2: fingerprint corpus hot-reloaded", "rules", rules, "rev", rev, "path", corpusLabel(dir))
	return rev, rules, nil
}

// corpusRevOf computes the content revision for the corpus the engine loaded
// at construction (dir empty = embedded).
func corpusRevOf(dir string) string { return fpsync.Hash(mustCorpusFiles(dir)) }

func mustCorpusFiles(dir string) map[string][]byte {
	if dir != "" {
		if files, err := fpsync.ReadCorpusDir(dir); err == nil && len(files) > 0 {
			return files
		}
	}
	files, err := classify.EmbeddedCorpusFiles()
	if err != nil || len(files) == 0 {
		return map[string][]byte{}
	}
	return files
}

func corpusLabel(dir string) string {
	if dir == "" {
		return "embedded"
	}
	return dir
}
