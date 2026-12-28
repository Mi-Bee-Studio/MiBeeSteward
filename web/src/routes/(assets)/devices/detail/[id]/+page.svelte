<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { onMount, onDestroy } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { addToast } from '#lib/stores/toast.ts';
	import { auth } from '#lib/stores/auth.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { formatDateTime as formatTimestamp } from '#lib/utils/index.ts';
	import type { Device, Network, System, DeviceNeighbor, TLSPortCerts, HeartbeatResult, HeartbeatResultList, HeartbeatStats, DeviceSpeaks, DeviceSighting, DeviceInterfaceRow, ProbeTarget, ProbeTargetListResponse, WakeStatus, WakeAttempt, WakeAttemptListResponse } from '#lib/types/index.ts';

	// Network-anomaly diagnosis types (#761) - mirror of the API contract.
	interface DiagnosisEvidence {
		kind: string;
		detail: string;
		at?: string;
	}
	interface DiagnosisFinding {
		code: string;
		severity: 'info' | 'warning' | 'critical';
		summary: string;
		evidence: DiagnosisEvidence[];
	}
	interface DiagnosisAddress {
		ip_address: string;
		macs: string[];
		alive: boolean;
		missing_scans: number;
		flap_count: number;
		see_count: number;
		first_seen: string;
		last_seen: string;
		sources: string[];
		vantages: string[];
		current: boolean;
	}
	interface DiagnosisSibling {
		id: number;
		name: string;
		status: string;
		ip_address: string;
		mac_address?: string;
		hostname?: string;
		network_id: number;
		last_seen?: string;
	}

	// Static mapping for finding codes: paraglide message keys are fixed at
	// compile time, so dynamic template keys cannot be used here.
	// Localized one-line verdict per classification code: the server's
	// `summary` field is deliberately stable English data for API consumers;
	// the panel presents the verdict through these keys instead.
	function diagnosisSummaryLabel(code: string): string {
		switch (code) {
			case 'stale_arp_scan_artifact':
				return m['topology.Diagnosis Summary stale_arp_scan_artifact']();
			case 'multihomed_alias':
				return m['topology.Diagnosis Summary multihomed_alias']();
			case 'locally_administered_mac':
				return m['topology.Diagnosis Summary locally_administered_mac']();
			case 'ip_slot_takeover':
				return m['topology.Diagnosis Summary ip_slot_takeover']();
			case 'hostname_identity_split':
				return m['topology.Diagnosis Summary hostname_identity_split']();
			default:
				return m['topology.Diagnosis Summary Healthy']();
		}
	}

	// Evidence kinds are a closed set; localize the badge, keep the raw
	// detail line as the data (addresses/counts/timestamps are locale-neutral).
	function diagnosisKindLabel(kind: string): string {
		switch (kind) {
			case 'sighting':
				return m['topology.Diagnosis Kind sighting']();
			case 'snapshot':
				return m['topology.Diagnosis Kind snapshot']();
			case 'change':
				return m['topology.Diagnosis Kind change']();
			case 'attribute':
				return m['topology.Diagnosis Kind attribute']();
			case 'presence':
				return m['topology.Diagnosis Kind presence']();
			case 'sibling':
				return m['topology.Diagnosis Kind sibling']();
			default:
				return kind;
		}
	}

	function diagnosisCodeLabel(code: string): string {
		switch (code) {
			case 'stale_arp_scan_artifact':
				return m['topology.Diagnosis Code stale_arp_scan_artifact']();
			case 'multihomed_alias':
				return m['topology.Diagnosis Code multihomed_alias']();
			case 'locally_administered_mac':
				return m['topology.Diagnosis Code locally_administered_mac']();
			case 'ip_slot_takeover':
				return m['topology.Diagnosis Code ip_slot_takeover']();
			case 'hostname_identity_split':
				return m['topology.Diagnosis Code hostname_identity_split']();
			default:
				return code;
		}
	}
	interface DeviceDiagnosis {
		device_id: number;
		device_name: string;
		device_mac?: string;
		device_ip?: string;
		device_status: string;
		status: 'anomaly' | 'watch' | 'healthy';
		classification: string;
		confidence?: string;
		summary: string;
		findings: DiagnosisFinding[];
		addresses: DiagnosisAddress[];
		siblings: DiagnosisSibling[];
		generated_at: string;
	}
	import type { EChartsOption } from '#lib/charts/echarts.ts';
	import { certStatus } from '#lib/utils/certs.ts';
	import { defaultRange, presetWindowMs } from '#lib/utils/dateRange.ts';
	import { Monitor, BarChart3, FileText, Activity, Power, Clock, Settings2 } from '@lucide/svelte';

	import Modal from '#lib/components/Modal.svelte';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import LoadingButton from '#lib/components/LoadingButton.svelte';
	import DeviceEditModal from '#lib/components/DeviceEditModal.svelte';
	import SystemCard from '#lib/components/SystemCard.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import Skeleton from '#lib/components/Skeleton.svelte';
	import Pagination from '#lib/components/Pagination.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import Chart from '#lib/components/Chart.svelte';
	import DeviceMetricsSection from '#lib/components/DeviceMetricsSection.svelte';
	import LabelEditor from '#lib/components/scanner/LabelEditor.svelte';
	import CertificateModal from '#lib/components/CertificateModal.svelte';
	import IdentityReviewPanel from '#lib/components/IdentityReviewPanel.svelte';
	import IdentityGovernancePanel from '#lib/components/IdentityGovernancePanel.svelte';
	import DiagnosisAIExplanation from '#lib/components/DiagnosisAIExplanation.svelte';

	// --- Route param ---
	let deviceId = $derived(Number(page.params.id));
	// A non-numeric :id (e.g. /devices/abc) yields NaN; guard it so we render a
	// friendly EmptyState instead of firing /devices/NaN requests that 404.
	let invalidId = $derived(!Number.isFinite(deviceId));

	// --- Core state ---
	let device = $state<Device | null>(null);
	// --- Wake-on-LAN (manual + scheduled) ---
	let wake = $state<WakeStatus | null>(null);
	let wakeAttempts = $state<WakeAttempt[]>([]);
	let wakeLoading = $state(false);
	let wakeModalOpen = $state(false);
	let wakeSubmitting = $state(false);
	let wakeHistoryOpen = $state(false);
	let wakeSettingsOpen = $state(false);
	let wakeSettingsSaving = $state(false);
	let wakeEnabled = $state(true);
	let wakeMacOverride = $state('');
	let wakeBroadcastOverride = $state('');
	let wakePort = $state(9);
	let wakePollTimer: ReturnType<typeof setInterval> | null = null;
	let canWakeRole = $derived($auth.user?.role === 'admin' || $auth.user?.role === 'operator');
	let wakeCandidate = $derived(!!wake?.enabled && !!wake?.config?.enabled && device?.status !== 'online');
	let systems = $state<System[]>([]);
	let total = $state(0);
	let neighbors = $state<DeviceNeighbor[]>([]);
	let speaks = $state<DeviceSpeaks[]>([]);
	let sightings = $state<DeviceSighting[]>([]);
	// Network-anomaly diagnosis (#761): verdict computed on demand over the
	// sightings/snapshot/change facts. null = not loaded yet.
	let diagnosis = $state<DeviceDiagnosis | null>(null);
	let interfaces = $state<DeviceInterfaceRow[]>([]);
	// VLANs observed on the device's network (#273): tag + name (when the
	// gateway's dot1qVlanStaticName walk found one). null = not loaded yet.
	let networkVlans = $state<Array<{ id: number; vlan_tag: number; name: string | null; description: string | null }> | null>(null);
	// #379: whether this device is a mirror from an agent-managed or
	// federated-peer network (read-only here). Derived from the networks list.
	let remoteManaged = $state(false);
	async function fetchRemoteFlag() {
		if (!device?.network_id) return;
		try {
			const res = await api.get<{ networks: Network[]; total: number }>('/networks');
			const net = (res.networks || []).find((n) => n.id === device!.network_id);
			remoteManaged = !!net?.agent_id;
		} catch {
			remoteManaged = false;
		}
	}

	async function fetchNetworkVlans() {
		if (!device?.network_id) return;
		try {
			// #274 envelope: {vlans, total}.
			const res = await api.get<{ vlans: Array<{ id: number; vlan_tag: number; name: string | null; description: string | null }>; total: number }>(
				`/networks/${device.network_id}/vlans`);
			networkVlans = res.vlans ?? [];
		} catch {
			networkVlans = [];
		}
	}
	// `loading`/`error` here are owned by fetchSystems (the Systems tab). The
	// page-level device fetch has its own pair below so a fetchDevice failure
	// doesn't get silently swallowed on non-Systems tabs.
	let loading = $state(true);
	let error = $state('');
	// Page-level device fetch state. deviceLoading gates the initial skeleton;
	// deviceError renders a page-level EmptyState + retry (covers all tabs).
	let deviceLoading = $state(true);
	let deviceError = $state('');
	// Per-section fetch errors. Each sub-fetch (neighbors/TLS/heartbeat-configs)
	// records its own error instead of masking a server failure as an empty
	// list (which would mislead users into e.g. recreating a config that exists).
	let neighborsError = $state('');
	let tlsCertsError = $state('');
	let heartbeatConfigError = $state('');

	// --- TLS certificates (host_tls_certs): drives the TLS sub-panel + Modal ---
	let tlsCerts = $state<TLSPortCerts[]>([]);
	let certModalOpen = $state(false);
	let certModalPort = $state<TLSPortCerts | null>(null);

	// --- Running-config history (#137, device_configs): Config History tab ---
	// The list omits config_text (metadata only); the detail Modal fetches the
	// full text + diff_from_prev by id. Two versions can be selected for an
	// arbitrary A↔B compare via /configs/diff.
	interface ConfigSummary {
		id: number; device_id: number; config_hash: string; protocol: string;
		has_diff: boolean; fetched_at: string;
	}
	interface ConfigDetail {
		id: number; device_id: number; config_hash: string; config_text: string;
		protocol: string; diff_from_prev: string; fetched_at: string;
	}
	interface ConfigDiffResp {
		a: { id: number; fetched_at: string };
		b: { id: number; fetched_at: string };
		diff: string;
	}
	let configs = $state<ConfigSummary[]>([]);
	let configsError = $state('');
	let configsLoading = $state(false);
	let selectedConfigIds = $state<number[]>([]);
	let canCompareConfigs = $derived(selectedConfigIds.length === 2);
	let configDetail = $state<ConfigDetail | null>(null);
	let configDetailOpen = $state(false);
	let configDetailLoading = $state(false);
	let configDiff = $state<ConfigDiffResp | null>(null);
	let configDiffOpen = $state(false);
	let configDiffLoading = $state(false);

	// --- Filters ---
	let categoryFilter = $state('');
	let offset = $state(0);
	const limit = 12;

	// --- Form modal ---
	let formOpen = $state(false);
	let editingSystem = $state<System | null>(null);
	let formError = $state('');
	let formLoading = $state(false);

	let formName = $state('');
	let formEntryUrl = $state('');
	let formDescription = $state('');
	let formCategory = $state('web_app');
	let formMetricsUrl = $state('');
	let formMetricsEnabled = $state(false);
	let formTags = $state('');

	// --- Delete state (device-systems) ---
	let deleteOpen = $state(false);
	let deleteTarget = $state<System | null>(null);

	// --- Device edit/delete (the device itself, in the header) ---
	// Edit reuses the shared <DeviceEditModal> (same form as the list page);
	// delete uses a ConfirmDialog then returns to the list. Admin-only (#57).
	let editOpen = $state(false);
	let deviceDeleteOpen = $state(false);
	let isAdmin = $derived($auth.user?.role === 'admin');

	// --- Heartbeat trend state ---
	let trendLoading = $state(false);
	let trendPreset = $state('24h');
	// #UI-dates: the custom-range inputs always SHOW the currently active
	// period — prefilled with the default preset (24h) on mount and re-synced
	// whenever a preset pill is clicked, so they never stare bare
	// yyyy-MM-ddTHH:mm placeholders. Switching to 筛选 (custom) applies
	// whatever the inputs show, so display and applied stay identical.
	let trendFrom = $state('');
	let trendTo = $state('');
	let trendOption = $state<EChartsOption>({});
	let trendStats = $state<HeartbeatStats | null>(null);
	// trendError is set when the trend/stats fetch fails so the chart shows an
	// error banner (with retry) instead of disguising the failure as "No Data".
	let trendError = $state('');
	// --- Heartbeat config state ---
	let heartbeatConfigs = $state<Array<{ id: number; method: string; target: string; interval_seconds: number; timeout_seconds: number; enabled: number }>>([]);
	// Header-level existence probe (#251): the Health card needs to distinguish
	// "no heartbeat configs" (Not configured) from "configs exist but produced
	// no results yet" (No data yet): trendStats alone can't tell them apart,
	// and it only loads when the Heartbeat tab opens. Cheapest source of truth
	// is a limit=1 list call reading `total`.
	let heartbeatConfigCount = $state<number | null>(null);
	let heartbeatConfigLoading = $state(false);
	let creatingHeartbeat = $state(false);

	// Heartbeat export dropdown: click-toggle (not hover), so keyboard and
	// touch users can reach it. The previous group-hover:opacity-100 made it
	// invisible to everyone without a mouse.
	let heartbeatExportOpen = $state(false);

	// --- Heartbeat config edit/delete state ---
	let editingConfig = $state<typeof heartbeatConfigs[0] | null>(null);
	let editConfigLoading = $state(false);
	let deletingConfigId = $state<number | null>(null);
	let heartbeatDeleteOpen = $state(false);
	let deleteConfigLoading = $state(false);
	// --- Probes bound to this device (#606) ---
	// Read-time panel: lists /probe-targets?device_id={id} on the Overview
	// tab. null = not loaded yet; management (enable/delete/options) stays on
	// the /probes page, this panel only surfaces what is bound.
	let deviceProbes = $state<ProbeTarget[] | null>(null);
	let deviceProbesLoading = $state(false);

	async function fetchDeviceProbes() {
		if (invalidId) return;
		deviceProbesLoading = true;
		try {
			const res = await api.get<ProbeTargetListResponse>(`/probe-targets/?device_id=${deviceId}&limit=50`);
			deviceProbes = res.targets ?? [];
		} catch {
			deviceProbes = [];
		} finally {
			deviceProbesLoading = false;
		}
	}

	// Per-service probe-create button: maps a detected service onto the probes
	// page's prefill deep link (?create=1&module=…&target=…&device_id=…).
	// http/https → http module with the scheme's URL; anything else on a TCP
	// port → tcp module against ip:port.
	function probeLinkForService(name: string | undefined, port: number | undefined): string | null {
		const ip = device?.ip_address;
		if (!ip || !port || invalidId) return null;
		const n = (name || '').toLowerCase();
		let module = 'tcp';
		let target = `${ip}:${port}`;
		if (n.startsWith('https')) {
			module = 'http';
			target = `https://${ip}:${port}/`;
		} else if (n.startsWith('http')) {
			module = 'http';
			target = `http://${ip}:${port}/`;
		}
		return `/probes?create=1&module=${module}&target=${encodeURIComponent(target)}&device_id=${deviceId}`;
	}

	function createProbeForService(name: string | undefined, port: number | undefined) {
		const link = probeLinkForService(name, port);
		if (link) goto(link);
	}

	// Compact status for a bound target: mirrors the probes page's
	// latestOverall (newest vantage track wins, center breaks ties, else the
	// denormalized last_* fields).
	function probeLatest(t: ProbeTarget): { status: string; latency_ms: number } | null {
		const tracks = t.vantage_latest ?? [];
		if (tracks.length > 0) {
			let best = tracks[0];
			for (const tr of tracks) {
				if (tr.checked_at > best.checked_at || (tr.checked_at === best.checked_at && tr.vantage === 'center')) {
					best = tr;
				}
			}
			return { status: best.status, latency_ms: best.latency_ms };
		}
		if (!t.last_status) return null;
		return { status: t.last_status, latency_ms: t.last_latency_ms };
	}

	// A bound target whose port dropped out of the device's latest scan (the
	// service moved/went away but the probe still fires): subtle amber badge,
	// read-time only. Targets without a port (icmp/dns) and devices with no
	// port data at all never flag.
	function probePortMissing(t: ProbeTarget): boolean {
		if (!device) return false;
		const m = t.target.match(/:(\d{1,5})(?:\/|\?|#|$)/);
		if (!m) return false;
		const port = Number(m[1]);
		const known = new Set<number>();
		for (const p of parseJsonArray(device.open_ports) as Array<{ port?: number }>) {
			if (p.port) known.add(p.port);
		}
		for (const s of parseJsonArray(device.detected_services) as Array<{ port?: number }>) {
			if (s.port) known.add(s.port);
		}
		return known.size > 0 && !known.has(port);
	}

	// --- Label state ---
	let labelSaving = $state(false);

	function parseLabels(raw: string | undefined | null): Record<string, string> {
		if (!raw) return {};
		try { return JSON.parse(raw); }
		catch { return {}; }
	}

	// Device.tags on the wire is a JSON array string ("["iot","Smartmi"]" from the
	// scan bridge) or a plain CSV string (manual edit form): render values only,
	// never array indices (#429).
	function parseTags(raw: string | undefined | null): string[] {
		if (!raw || !raw.trim()) return [];
		try {
			const parsed: unknown = JSON.parse(raw);
			if (Array.isArray(parsed)) {
				// Dedupe: the tag chips are keyed by tag text, and a duplicated
				// tag would throw each_key_duplicate just like service ports.
				return [...new Set(parsed.filter((t): t is string => typeof t === 'string' && t.trim() !== '').map((t) => t.trim()))];
			}
		} catch { /* CSV fallback below */ }
		return [...new Set(raw.split(',').map((t) => t.trim()).filter((t) => t !== ''))];
	}

	function parseJsonArray(raw: string | undefined | null): unknown[] {
		if (!raw || !raw.trim()) return [];
		try {
			const parsed = JSON.parse(raw);
			return Array.isArray(parsed) ? parsed : [];
		} catch {
			return [];
		}
	}

	// Svelte keyed {#each} blocks throw `each_key_duplicate` when two rows share
	// a key, and that error aborts the whole page update — the detail page then
	// kept its loading skeleton on screen forever (observed live on a device
	// reporting http AND wsdiscovery on port 8080). Key services by their full
	// identity tuple and drop exact duplicates before rendering.
	function serviceKey(s: { port?: number; name?: string; protocol?: string; version?: string }): string {
		return `${s.port ?? ''}/${s.protocol ?? ''}/${s.name ?? ''}/${s.version ?? ''}`;
	}

	function dedupeBy<T>(list: readonly T[], key: (v: T) => string): T[] {
		const seen = new Set<string>();
		const out: T[] = [];
		for (const v of list) {
			const k = key(v);
			if (!seen.has(k)) {
				seen.add(k);
				out.push(v);
			}
		}
		return out;
	}

	async function handleSaveLabels(labels: Record<string, string>) {
		labelSaving = true;
		try {
			await api.put(`/devices/${deviceId}`, { prometheus_labels: JSON.stringify(labels) });
			addToast('success', m['labels.Labels Saved']());
			fetchDevice();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			labelSaving = false;
		}
	}

	// --- User attributes state (free-form key/value map) ---
	let userAttrSaving = $state(false);

	async function handleSaveUserAttributes(attrs: Record<string, string>) {
		userAttrSaving = true;
		try {
			// Send the full desired map as a patch. The backend merges: keys
			// present here are set/overwritten; empty-string values delete.
			// scan_attributes is engine-owned and not touched.
			await api.put(`/devices/${deviceId}`, { user_attributes: attrs });
			addToast('success', m['userfields.Attributes Saved']());
			fetchDevice();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			userAttrSaving = false;
		}
	}

	// Silent-device retention thresholds (must mirror retention.silent_device_*
	// defaults in configs/config.example.yaml: 7d with a MAC, 24h without). Used
	// only to display a cleanup-expiry hint on the detail page; the authoritative
	// cutoff is computed server-side from the configured values.
	const SILENT_DEVICE_DAYS_MAC = 7;
	const SILENT_DEVICE_HOURS_NO_MAC = 24;

	// formatDurationMs renders a Duration (ms) as a compact "2d 3h" / "4h 12m"
	// string for the cleanup-countdown display. (Distinct from formatDuration
	// above, which takes seconds for uptime.)
	function formatDurationMs(ms: number): string {
		if (ms <= 0) return '0m';
		const min = Math.floor(ms / 60000);
		const h = Math.floor(min / 60);
		const d = Math.floor(h / 24);
		if (d > 0) return `${d}d ${h % 24}h`;
		if (h > 0) return `${h}h ${min % 60}m`;
		return `${min}m`;
	}

	// cleanupExpiry returns {expiryMs, remainingMs, overdue} for a scanner_v2
	// device that is offline: expiryMs = how long until prune from offline_since;
	// remainingMs = ms left (negative = already overdue); overdue = prune pending.
	// Returns null for manual devices or devices without offline_since.
	function cleanupExpiry(dev: typeof device): { expiryLabel: string; remainingLabel: string; overdue: boolean } | null {
		if (!dev) return null;
		if (dev.scan_source === 'manual' || !dev.scan_source) return null;
		if (dev.status !== 'offline' || !dev.offline_since) return null;
		const since = new Date(dev.offline_since).getTime();
		if (Number.isNaN(since)) return null;
		const thresholdMs = dev.mac_address
			? SILENT_DEVICE_DAYS_MAC * 24 * 3600_000
			: SILENT_DEVICE_HOURS_NO_MAC * 3600_000;
		const now = Date.now();
		const expiryAt = since + thresholdMs;
		const remaining = expiryAt - now;
		return {
			expiryLabel: formatDurationMs(thresholdMs),
			remainingLabel: remaining > 0 ? formatDurationMs(remaining) : formatDurationMs(0),
			overdue: remaining <= 0,
		};
	}

	function formatBytes(bytes: number | undefined | null): string {
		if (!bytes || bytes <= 0) return '-';
		const units = ['B', 'KB', 'MB', 'GB', 'TB'];
		let v = bytes, i = 0;
		while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
		return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
	}

	function formatDuration(seconds: number | undefined | null): string {
		if (!seconds || seconds <= 0) return '-';
		const d = Math.floor(seconds / 86400);
		const h = Math.floor((seconds % 86400) / 3600);
		const min = Math.floor((seconds % 3600) / 60);
		if (d > 0) return `${d}d ${h}h`;
		if (h > 0) return `${h}h ${min}m`;
		return `${min}m`;
	}

	// Export the device's heartbeat results (CSV/JSON) via the unified api client.
	async function exportHeartbeatResults(format: 'csv' | 'json') {
		try {
			const blob = await api.download(`/devices/${deviceId}/heartbeat-results/export?format=${format}`);
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = `heartbeat-${deviceId}.${format}`;
			document.body.appendChild(a);
			a.click();
			a.remove();
			URL.revokeObjectURL(url);
			addToast('success', m['devices.Export']());
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}


	// --- In-page tab navigation ---
	// The detail page is a single long vertical scroll by default; the tab bar
	// splits it into focused panes (Overview / Identity / Scan Discovery /
	// Network & Certs / Systems / Heartbeat / Config) so a user can jump straight
	// to the question they're asking instead of scrolling past unrelated sections.
	type Tab = 'overview' | 'identity' | 'discovery' | 'network' | 'systems' | 'heartbeat' | 'config';
	let activeTab = $state<Tab>('overview');

	// Sync the active tab to ?tab= so links/reloads land on the right pane.
	function hydrateTabFromUrl(): Tab {
		if (typeof window === 'undefined') return 'overview';
		const sp = new URLSearchParams(window.location.search);
		const t = sp.get('tab');
		return (t === 'overview' || t === 'identity' || t === 'discovery' || t === 'network' || t === 'systems' || t === 'heartbeat' || t === 'config')
			? t : 'overview';
	}
	function setTab(t: Tab) {
		activeTab = t;
		const sp = new URLSearchParams(window.location.search);
		sp.set('tab', t);
		history.replaceState(null, '', `?${sp.toString()}`);
		loadTabData(t);
	}

	// Lazy-load the supporting data for a tab on first open (heartbeat/network/
	// config are NOT fetched up front: only Overview + Systems are, to keep the
	// initial load at 2 requests). Shared by setTab (user clicks a tab) AND
	// onMount (deep link to ?tab=…), so a reload landing directly on a lazy tab
	// still fetches its data instead of rendering an empty panel.
	function loadTabData(t: Tab) {
		if (t === 'heartbeat') {
			if (!heartbeatConfigs.length && !heartbeatConfigLoading) fetchHeartbeatConfigs();
			if (!trendStats && !trendLoading) fetchHeartbeatTrend();
		}
		if (t === 'network') {
			if (!tlsCerts.length) fetchTLSCerts();
			if (!neighbors.length) fetchNeighbors();
			if (!speaks.length) fetchSpeaks();
			if (!sightings.length) fetchSightings();
			if (!diagnosis) fetchDiagnosis();
			if (!interfaces.length) fetchInterfaces();
			if (networkVlans === null && device?.network_id) fetchNetworkVlans();
		}
		if (t === 'config') {
			if (!configs.length && !configsLoading) fetchConfigs();
		}
	}

	// --- Health summary (rolled up across the page's disparate sections) ---
	// Earliest-expiring cert across all ports, for the health banner.
	let soonestCertDays = $derived.by<number | null>(() => {
		if (!tlsCerts.length) return null;
		let soonest = Infinity;
		for (const pc of tlsCerts) {
			if (!pc.leaf) continue;
			const t = Date.parse(pc.leaf.not_after);
			if (Number.isNaN(t)) continue;
			const days = Math.ceil((t - Date.now()) / (24 * 3600 * 1000));
			if (days < soonest) soonest = days;
		}
		return Number.isFinite(soonest) ? soonest : null;
	});

	// Heartbeat success rate from the trend stats (null = not configured / no data).
	let heartbeatRate = $derived.by<number | null>(() => {
		if (!trendStats) return null;
		const total = trendStats.success_count + trendStats.fail_count + trendStats.timeout_count;
		if (total === 0) return null;
		return Math.round((trendStats.success_count / total) * 100);
	});

	// --- Lifecycle ---
	onMount(() => {
		activeTab = hydrateTabFromUrl();
		// #UI-dates: seed the custom-range inputs with the default preset's
		// window so they never show bare placeholders.
		const seed = defaultRange('datetime-local', presetWindowMs(trendPreset));
		trendFrom = seed.from;
		trendTo = seed.to;
		fetchDevice();
		// Wake status is independent of the device fetch: a disabled feature
		// 403s and simply hides the card.
		fetchWake();
		fetchWakeAttempts();
		// Only the Overview + Systems panes are needed up front; Discovery uses
		// the same `device` fetch, Network/Heartbeat/Config fetch on first open
		// via setTab. This cuts the initial load from 6 parallel requests to 2.
		fetchSystems();
		// Probes bound to this device (Overview panel, #606).
		fetchDeviceProbes();
		// Header Health card probe (see heartbeatConfigCount above).
		api.get<{ total: number }>(`/devices/${deviceId}/heartbeat-configs?limit=1`)
			.then((res) => { heartbeatConfigCount = res.total ?? 0; })
			.catch(() => { heartbeatConfigCount = null; });
		// A deep link (?tab=…) lands directly on a lazy tab: fetch its data so
		// the panel isn't empty until the user clicks away and back.
		loadTabData(activeTab);
	});

	onDestroy(stopWakePolling);

	// --- Data fetching ---
	async function fetchDevice() {
		// Non-numeric :id: never hit the API; the EmptyState below handles it.
		if (invalidId) {
			deviceLoading = false;
			return;
		}
		deviceLoading = true;
		deviceError = '';
		try {
			device = await api.get<Device>(`/devices/${deviceId}`);
		} catch (err: unknown) {
			// Page-level error: surfaces an EmptyState + retry across ALL tabs
			// (the per-tab {#if device} blocks would otherwise render blank).
			deviceError = getErrorMessage(err);
			addToast('error', deviceError);
		} finally {
			deviceLoading = false;
		}
	}

	// --- Wake-on-LAN ---
	async function fetchWake() {
		if (invalidId) return;
		wakeLoading = true;
		try {
			wake = await api.get<WakeStatus>(`/devices/${deviceId}/wake`);
			wakeEnabled = wake.config.enabled;
			wakeMacOverride = wake.config.mac_override ?? '';
			wakeBroadcastOverride = wake.config.broadcast_override ?? '';
			wakePort = wake.config.port ?? 9;
		} catch {
			// 403 = feature disabled / no capability; the card is simply hidden.
			wake = null;
		} finally {
			wakeLoading = false;
		}
	}

	async function fetchWakeAttempts() {
		if (invalidId) return;
		try {
			const res = await api.get<WakeAttemptListResponse>(`/devices/${deviceId}/wake/attempts?limit=20`);
			wakeAttempts = res.attempts ?? [];
		} catch {
			wakeAttempts = [];
		}
	}

	function wakeSenderLabel(w: WakeStatus | WakeAttempt): string {
		if (w.sender_kind === 'agent') return m['wake.Sender Agent']({ id: w.sender_id || '?' });
		if (w.sender_kind === 'remote') return m['wake.Sender Remote']();
		return m['wake.Sender Center']();
	}

	function wakeStatusLabel(status: string | undefined): string {
		switch (status) {
			case 'queued': return m['wake.Status queued']();
			case 'sent': return m['wake.Status sent']();
			case 'online': return m['wake.Status online']();
			case 'timeout': return m['wake.Status timeout']();
			case 'failed': return m['wake.Status failed']();
			case 'expired': return m['wake.Status expired']();
			default: return status || '';
		}
	}

	function wakeStatusClass(status: string | undefined): string {
		if (status === 'online') return 'badge-success';
		if (status === 'sent' || status === 'queued') return 'badge-warning';
		if (status === 'failed' || status === 'timeout' || status === 'expired') return 'badge-error';
		return 'badge';
	}

	function wakeCapabilityLabel(capability: string | undefined): string {
		if (capability === 'verified') return m['wake.Verified']();
		if (capability === 'failed') return m['wake.Failed']();
		return m['wake.Unverified']();
	}

	function wakeCapabilityClass(capability: string | undefined): string {
		if (capability === 'verified') return 'badge-success';
		if (capability === 'failed') return 'badge-warning';
		return 'badge';
	}

	function wakeReasonLabel(reason: string | undefined): string {
		switch (reason) {
			case 'wake_disabled': return m['wake.Feature Off']();
			case 'device_wake_disabled': return m['wake.Device Disabled']();
			case 'no_mac': return m['wake.No MAC']();
			case 'no_ip': return m['wake.No IP']();
			case 'device_online': return m['wake.Device Online']();
			default: return reason || m['wake.Unavailable']();
		}
	}

	function wakeTimeToOnline(a: WakeAttempt): string | null {
		if (!a.sent_at || !a.online_at) return null;
		const seconds = Math.max(0, Math.round((new Date(a.online_at).getTime() - new Date(a.sent_at).getTime()) / 1000));
		return m['wake.Time To Online']({ seconds });
	}

	function openWakeModal() {
		if (!wake) return;
		if (!wake.available) {
			addToast('error', wakeReasonLabel(wake.reason));
			return;
		}
		wakeModalOpen = true;
	}

	async function confirmWake() {
		wakeSubmitting = true;
		try {
			const attempt = await api.post<WakeAttempt>(`/devices/${deviceId}/wake`, { force: false });
			wakeModalOpen = false;
			addToast('success', attempt.status === 'queued' ? m['wake.Queued']() : m['wake.Sent']());
			await Promise.all([fetchWake(), fetchWakeAttempts()]);
			startWakePolling();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			wakeSubmitting = false;
		}
	}

	function startWakePolling() {
		stopWakePolling();
		let ticks = 0;
		wakePollTimer = setInterval(async () => {
			ticks++;
			await Promise.all([fetchWake(), fetchWakeAttempts()]);
			const latest = wake?.latest_attempt;
			if (!latest || ['online', 'timeout', 'failed', 'expired'].includes(latest.status) || ticks > 60) {
				stopWakePolling();
			}
		}, 3000);
	}

	function stopWakePolling() {
		if (wakePollTimer) {
			clearInterval(wakePollTimer);
			wakePollTimer = null;
		}
	}

	async function saveWakeSettings() {
		wakeSettingsSaving = true;
		try {
			await api.put(`/devices/${deviceId}/wake/config`, {
				enabled: wakeEnabled,
				mac_override: wakeMacOverride.trim(),
				broadcast_override: wakeBroadcastOverride.trim(),
				port: Number(wakePort)
			});
			addToast('success', m['wake.Saved']());
			wakeSettingsOpen = false;
			await fetchWake();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			wakeSettingsSaving = false;
		}
	}

	async function fetchHeartbeatConfigs() {
		heartbeatConfigLoading = true;
		heartbeatConfigError = '';
		try {
			const res = await api.get<{ configs: typeof heartbeatConfigs; total: number }>(`/devices/${deviceId}/heartbeat-configs`);
			heartbeatConfigs = res.configs || [];
		} catch (err: unknown) {
			// Don't clear heartbeatConfigs (keep last good data); record the
			// error so the section shows a banner instead of the misleading
			// "create config" empty-state CTA.
			heartbeatConfigError = getErrorMessage(err);
		} finally {
			heartbeatConfigLoading = false;
		}
	}

		async function createDefaultHeartbeatConfig() {
			creatingHeartbeat = true;
			try {
				const target = device?.ip_address || '';
				if (!target) {
					addToast('error', m['devicedetail.No IP Address']());
					return;
				}
				await api.post(`/devices/${deviceId}/heartbeat-configs`, {
					method: 'icmp',
					target,
					interval_seconds: 30,
					timeout_seconds: 5,
					enabled: 1
				});
				addToast('success', m['heartbeat.Config Created']());
				await fetchHeartbeatConfigs();
			} catch (err: unknown) {
				addToast('error', getErrorMessage(err));
			} finally {
				creatingHeartbeat = false;
			}
		}

		// Edit a heartbeat config: open the modal with a copy of the config so
		// the form edits a draft without mutating the list entry directly.
		function openEditConfig(cfg: typeof heartbeatConfigs[0]) {
			// Agent-reported configs carry interval/timeout 0 = "center
			// default" (the prober falls back to 30s/5s). Prefill the defaults
			// so the min=1 form doesn't open on an invalid 0 the user never
			// chose (#-era agent heartbeats all arrive as 0/0).
			editingConfig = {
				...cfg,
				interval_seconds: cfg.interval_seconds > 0 ? cfg.interval_seconds : 30,
				timeout_seconds: cfg.timeout_seconds > 0 ? cfg.timeout_seconds : 5
			};
		}

		async function saveEditConfig(e: Event) {
			e.preventDefault();
			if (!editingConfig) return;
			editConfigLoading = true;
			try {
				await api.put(`/heartbeat-configs/${editingConfig.id}`, {
					method: editingConfig.method,
					target: editingConfig.target,
					interval_seconds: editingConfig.interval_seconds,
					timeout_seconds: editingConfig.timeout_seconds,
					enabled: editingConfig.enabled
				});
				addToast('success', m['heartbeat.Config Updated']());
				editingConfig = null;
				await fetchHeartbeatConfigs();
			} catch (err: unknown) {
				addToast('error', getErrorMessage(err));
			} finally {
				editConfigLoading = false;
			}
		}

		async function deleteConfig(cfg: typeof heartbeatConfigs[0]) {
			deleteConfigLoading = true;
			try {
				await api.delete(`/heartbeat-configs/${cfg.id}`);
				addToast('success', m['heartbeat.Config Deleted']());
				deletingConfigId = null;
				heartbeatDeleteOpen = false;
				await fetchHeartbeatConfigs();
			} catch (err: unknown) {
				addToast('error', getErrorMessage(err));
			} finally {
				deleteConfigLoading = false;
			}
		}


	async function fetchSystems() {
		loading = true;
		error = '';
		try {
			const params = new URLSearchParams();
			if (categoryFilter) params.set('category', categoryFilter);
			params.set('limit', String(limit));
			params.set('offset', String(offset));
			const res = await api.get<{ systems: System[]; total: number }>(
				`/devices/${deviceId}/systems?${params}`
			);
			systems = res.systems || [];
			total = res.total || 0;
		} catch (err: unknown) {
			error = getErrorMessage(err);
			addToast('error', error);
		} finally {
			loading = false;
		}
	}

	function applyFilter() {
		offset = 0;
		fetchSystems();
	}

	// L2 neighbors (Bridge-MIB / LLDP): read-only enrichment for the detail
	// page. Failures are silent (the panel just shows "no neighbors").
	async function fetchNeighbors() {
		neighborsError = '';
		try {
			const res = await api.get<{ neighbors: DeviceNeighbor[]; total: number }>(
				`/devices/${deviceId}/neighbors`
			);
			neighbors = res.neighbors || [];
		} catch (err: unknown) {
			// Keep last good neighbors list; record error for the section banner.
			neighborsError = getErrorMessage(err);
		}
	}

	// Compact byte formatting for the traffic profile (1.2 MB style).
	function fmtBytes(n: number): string {
		if (n < 1024) return `${n} B`;
		const units = ['KB', 'MB', 'GB', 'TB'];
		let v = n;
		let i = -1;
		do {
			v /= 1024;
			i++;
		} while (v >= 1024 && i < units.length - 1);
		return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
	}

	$effect(() => {
		if (device?.network_id !== undefined && device?.network_id !== null) fetchRemoteFlag();
	});

	// Speaks-with traffic profile (#500): passive flow aggregates, heaviest
	// peers first. Failures are silent (empty panel).
	async function fetchSpeaks() {
		try {
			const res = await api.get<{ speaks: DeviceSpeaks[]; total: number }>(
				`/devices/${deviceId}/speaks`
			);
			speaks = res.speaks || [];
		} catch {
			// passive enrichment: keep empty
		}
	}

	// Interface census (#529): IF-MIB ports with per-port addresses.
	async function fetchInterfaces() {
		try {
			const res = await api.get<{ interfaces: DeviceInterfaceRow[]; total: number }>(
				`/devices/${deviceId}/interfaces`
			);
			interfaces = res.interfaces || [];
		} catch {
			// census enrichment: keep empty
		}
	}

	// Sighting history (#527): address observations with vantage provenance.
	// Newest first; failures are silent (empty panel).
	async function fetchSightings() {
		try {
			const res = await api.get<{ sightings: DeviceSighting[]; total: number }>(
				`/devices/${deviceId}/sightings?limit=100`
			);
			sightings = res.sightings || [];
		} catch {
			// history enrichment: keep empty
		}
	}

	// Network-anomaly diagnosis (#761): classified verdict + evidence chain.
	// Failures are silent (section simply does not render).
	async function fetchDiagnosis() {
		try {
			diagnosis = await api.get<DeviceDiagnosis>(`/devices/${deviceId}/diagnosis`);
		} catch {
			diagnosis = null;
		}
	}

	// TLS certificates (host_tls_certs): read-only. Drives the device-detail TLS
	// sub-panel and the per-port certificate Modal (full chain + PEM).
	async function fetchTLSCerts() {
		tlsCertsError = '';
		try {
			const res = await api.get<{ certificates: TLSPortCerts[]; total: number }>(
				`/devices/${deviceId}/certificates`
			);
			tlsCerts = res.certificates || [];
		} catch (err: unknown) {
			// Keep last good certs list; record error for the section banner.
			tlsCertsError = getErrorMessage(err);
		}
	}

	// --- Running-config history (#137) ---
	// List = metadata only (config_text omitted); the detail Modal fetches the
	// full text + diff_from_prev by id. Failures record an error banner (Retry),
	// never masking a server failure as an empty list.
	async function fetchConfigs() {
		configsLoading = true;
		configsError = '';
		try {
			const res = await api.get<{ items: ConfigSummary[]; total: number }>(
				`/devices/${deviceId}/configs`
			);
			configs = res.items || [];
			selectedConfigIds = [];
		} catch (err: unknown) {
			configsError = getErrorMessage(err);
		} finally {
			configsLoading = false;
		}
	}

	// Open the detail Modal for one version: full config_text + the unified diff
	// vs its immediate predecessor (diff_from_prev).
	async function openConfigDetail(id: number) {
		configDetailLoading = true;
		configDetailOpen = true;
		configDetail = null;
		try {
			configDetail = await api.get<ConfigDetail>(`/devices/${deviceId}/configs/${id}`);
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
			configDetailOpen = false;
		} finally {
			configDetailLoading = false;
		}
	}

	// Compare any two captured versions via /configs/diff. The selection caps at
	// 2 (the Compare button is enabled only when exactly 2 are picked).
	function toggleConfigSelect(id: number) {
		const i = selectedConfigIds.indexOf(id);
		if (i >= 0) {
			selectedConfigIds = selectedConfigIds.filter((x) => x !== id);
		} else {
			selectedConfigIds = [...selectedConfigIds, id].slice(-2);
		}
	}

	async function compareConfigs() {
		if (selectedConfigIds.length !== 2) return;
		const [a, b] = selectedConfigIds;
		configDiffLoading = true;
		configDiffOpen = true;
		configDiff = null;
		try {
			configDiff = await api.get<ConfigDiffResp>(
				`/devices/${deviceId}/configs/diff?a=${a}&b=${b}`
			);
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
			configDiffOpen = false;
		} finally {
			configDiffLoading = false;
		}
	}

	// Classify a unified-diff line for +/- coloring (hand-rolled: the project
	// deliberately ships no diff-rendering dependency).
	function diffLineClass(line: string): string {
		if (line.startsWith('+++') || line.startsWith('---')) return 'diff-meta';
		if (line.startsWith('@@')) return 'diff-hunk';
		if (line.startsWith('+')) return 'diff-add';
		if (line.startsWith('-')) return 'diff-del';
		return 'diff-ctx';
	}

	// Open the certificate Modal for a specific port. Defensive: the row is only
	// clickable when portCerts is non-null, but guard anyway.
	function openCertModal(port: TLSPortCerts) {
		certModalPort = port;
		certModalOpen = true;
	}

	// Expiry classification: shared between the sub-panel row and (mirrored in
	// the Modal). Returns 'expired' | 'expiring' | 'valid' | 'error'.
	// certStatus is shared via #lib/utils/certs.ts so the detail page and the
	// CertificateModal can't drift on the 15-day warning window or error cases.

	// Compact day-delta badge text for the sub-panel (e.g. "23d" / "-3d").
	function certDayShort(port: TLSPortCerts): string {
		if (!port.leaf) return '';
		const t = Date.parse(port.leaf.not_after);
		if (Number.isNaN(t)) return '';
		const days = Math.ceil((t - Date.now()) / (24 * 3600 * 1000));
		return m['certificates.DaysShort']({ days });
	}

	// --- Form helpers ---
	function resetForm() {
		formName = '';
		formEntryUrl = '';
		formDescription = '';
		formCategory = 'web_app';
		formMetricsUrl = '';
		formMetricsEnabled = false;
		formTags = '';
		formError = '';
		editingSystem = null;
	}

	function openCreate() {
		resetForm();
		formOpen = true;
	}

	function openEdit(system: System) {
		editingSystem = system;
		formName = system.name;
		formEntryUrl = system.entry_url || '';
		formDescription = system.description || '';
		formCategory = system.category || 'custom';
		formMetricsUrl = system.metrics_url || '';
		formMetricsEnabled = system.metrics_enabled || false;
		formTags = system.tags || '';
		formError = '';
		formOpen = true;
	}

	async function handleSubmit(e: Event) {
		e.preventDefault();
		formLoading = true;
		formError = '';

		if (!formName.trim()) {
			formError = m['systems.Name required']();
			formLoading = false;
			return;
		}

		const body = {
			name: formName.trim(),
			entry_url: formEntryUrl.trim(),
			description: formDescription.trim(),
			category: formCategory,
			metrics_url: formMetricsUrl.trim(),
			metrics_enabled: formMetricsEnabled,
			tags: formTags.trim()
		};

		try {
			if (editingSystem) {
				await api.put(`/devices/${deviceId}/systems/${editingSystem.id}`, body);
				addToast('success', m['systems.Updated']());
			} else {
				await api.post(`/devices/${deviceId}/systems`, body);
				addToast('success', m['systems.Created']());
			}
			formOpen = false;
			resetForm();
			fetchSystems();
		} catch (err: unknown) {
			const msg = getErrorMessage(err);
			formError = msg;
			addToast('error', msg);
		} finally {
			formLoading = false;
		}
	}

	async function confirmDelete() {
		if (!deleteTarget) return;
		try {
			await api.delete(`/devices/${deviceId}/systems/${deleteTarget.id}`);
			addToast('success', m['systems.Deleted']());
			deleteTarget = null;
			fetchSystems();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	// Delete the device itself (header "Delete" button). On success the device
	// is gone, so navigate back to the list rather than refreshing this page.
	async function confirmDeviceDelete() {
		try {
			await api.delete(`/devices/${deviceId}`);
			addToast('success', m['devices.Deleted']());
			goto('/devices');
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	// --- Helpers ---
	function statusDotClass(status: string): string {
		if (status === 'online') return 'bg-success animate-pulse-green';
		if (status === 'offline') return 'bg-error animate-pulse-red';
		return 'bg-muted';
	}

	const typeLabel: Record<string, string> = {
		pc: m['devices.PC'](),
		embedded: m['devices.Embedded'](),
		iot: m['devices.IoT'](),
		server: m['devices.Server'](),
		switch: m['devices.Switch'](),
		router: m['devices.Router'](),
		firewall: m['devices.Firewall'](),
		nas: m['devices.NAS'](),
		camera: m['devices.Camera'](),
		phone: m['devices.Phone'](),
		printer: m['devices.Printer'](),
		other: m['devices.Other']()
	};

	// --- Heartbeat trend helpers ---
	type TimePreset = '1h' | '6h' | '24h' | '7d' | '30d';

	function getTimeRange(preset: TimePreset): { from: string; to: string } {
		const now = new Date();
		const from = new Date(now);
		switch (preset) {
			case '1h': from.setHours(from.getHours() - 1); break;
			case '6h': from.setHours(from.getHours() - 6); break;
			case '24h': from.setDate(from.getDate() - 1); break;
			case '7d': from.setDate(from.getDate() - 7); break;
			case '30d': from.setDate(from.getDate() - 30); break;
		}
		return { from: from.toISOString(), to: now.toISOString() };
	}

	function getCSSVar(name: string, fallback: string): string {
		return getComputedStyle(document.documentElement)
			.getPropertyValue(name)
			.trim() || fallback;
	}

	async function fetchHeartbeatTrend() {
		trendLoading = true;
		trendError = '';
		let from: string;
		let to: string;
		if (trendPreset === 'custom' && trendFrom && trendTo) {
			from = new Date(trendFrom).toISOString();
			to = new Date(trendTo).toISOString();
		} else {
			const range = getTimeRange(trendPreset as TimePreset);
			from = range.from;
			to = range.to;
		}
		try {
			const [historyRes, statsRes] = await Promise.all([
				api.get<HeartbeatResultList>(
					`/devices/${deviceId}/heartbeat-history?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&limit=1000`
				),
				api.get<HeartbeatStats>(
					`/devices/${deviceId}/heartbeat-stats?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`
				)
			]);
			trendStats = statsRes;
			buildTrendChart(historyRes.results || []);
		} catch (err: unknown) {
			// Record the failure so the chart shows an error banner + retry
			// instead of the misleading "No Data" empty-state (#65).
			trendStats = null;
			trendOption = {};
			trendError = getErrorMessage(err);
		} finally {
			trendLoading = false;
		}
	}

	function buildTrendChart(results: HeartbeatResult[]) {
		if (results.length === 0) {
			trendOption = {};
			return;
		}

		const textColor = getCSSVar('--color-text', '#fafafa');
		const mutedColor = getCSSVar('--color-text-muted', '#a1a1aa');
		const borderColor = getCSSVar('--color-border', '#27272a');
		const successColor = getCSSVar('--color-success', '#10b981');
		const errorColor = getCSSVar('--color-error', '#ef4444');
		const warningColor = getCSSVar('--color-warning', '#f59e0b');
		const primaryColor = getCSSVar('--color-primary', '#6366f1');

		const successData: [string, number][] = [];
		const failData: [string, number][] = [];
		const timeoutData: [string, number][] = [];

		for (const r of results) {
			const time = r.checked_at;
			const latency = r.latency_ms ?? 0;
			if (r.status === 'success') successData.push([time, latency]);
			else if (r.status === 'fail') failData.push([time, latency]);
			else timeoutData.push([time, latency]);
		}

		const allLatencies = results.map(r => r.latency_ms ?? 0);
		const maxLatency = Math.max(...allLatencies, 10);
		const yAxisMax = Math.ceil(maxLatency * 1.2);

		trendOption = {
			backgroundColor: 'transparent',
			tooltip: {
				trigger: 'axis',
				backgroundColor: 'rgba(24, 24, 27, 0.95)',
				borderColor: borderColor,
				textStyle: { color: textColor, fontSize: 12 },
				formatter(params: unknown) {
					const items = params as Array<{ seriesName: string; data: [string, number]; color: string }>;
					if (!Array.isArray(items) || items.length === 0) return '';
					const time = formatTimestamp(items[0].data[0]);
					let html = `<div style="margin-bottom:4px;font-weight:600">${time}</div>`;
					for (const item of items) {
						if (item.data[1] !== undefined) {
							html += `<div style="display:flex;align-items:center;gap:6px">
								<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${item.color}"></span>
								${item.seriesName}: <b>${item.data[1]} ${m['heartbeat.ms']()}</b>
							</div>`;
						}
					}
					return html;
				}
			},
			legend: {
				data: [
					{ name: m['heartbeat.Success Status'](), itemStyle: { color: successColor } },
					{ name: m['heartbeat.Fail Status'](), itemStyle: { color: errorColor } },
					{ name: m['heartbeat.Timeout Status'](), itemStyle: { color: warningColor } }
				],
				textStyle: { color: mutedColor, fontSize: 11 },
				top: 0,
				right: 0
			},
			grid: { top: 36, right: 16, bottom: 28, left: 52 },
			xAxis: {
				type: 'time',
				axisLabel: { color: mutedColor, fontSize: 10, formatter: '{HH}:{mm}' },
				axisLine: { lineStyle: { color: borderColor } },
				splitLine: { show: false }
			},
			yAxis: {
				type: 'value',
				name: m['heartbeat.Latency'](),
				nameTextStyle: { color: mutedColor, fontSize: 11 },
				max: yAxisMax,
				axisLabel: { color: mutedColor, fontSize: 10 },
				axisLine: { lineStyle: { color: borderColor } },
				splitLine: { lineStyle: { color: borderColor, type: 'dashed' } }
			},
			series: [
				{
					name: m['heartbeat.Success Status'](),
					type: 'scatter',
					data: successData,
					symbolSize: 6,
					itemStyle: { color: successColor },
					z: 10
				},
				{
					name: m['heartbeat.Fail Status'](),
					type: 'scatter',
					data: failData,
					symbolSize: 8,
					itemStyle: { color: errorColor },
					symbol: 'diamond',
					z: 10
				},
				{
					name: m['heartbeat.Timeout Status'](),
					type: 'scatter',
					data: timeoutData,
					symbolSize: 7,
					itemStyle: { color: warningColor },
					symbol: 'triangle',
					z: 10
				},
				{
					type: 'line',
					data: results.map(r => [r.checked_at, r.latency_ms ?? 0] as [string, number]),
					smooth: true,
					symbol: 'none',
					lineStyle: { color: primaryColor, width: 1.5, opacity: 0.4 },
					z: 1
				}
			]
		};
	}
</script>

<div class="p-6">
	<!-- Breadcrumb -->
	<nav class="flex items-center gap-2 text-sm text-muted mb-6" aria-label="Breadcrumb">
		<a href="/devices" class="hover:text-primary transition-colors">{m['navigation.Devices']()}</a>
		<svg xmlns="http://www.w3.org/2000/svg" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m9 18 6-6-6-6"/></svg>
		<span class="text-text" aria-current="page">{device?.name ?? '...'}</span>
	</nav>

	<!-- Device info header -->
	{#if device}
		{const sa = $derived(device.scan_attributes)}
		{const mac = $derived(sa?.mac || device.mac_address)}
		{const gwNat = $derived((sa as { gateway?: { nat_mapping?: string } } | undefined)?.gateway?.nat_mapping)}
		<div class="device-info-header">
			<div class="flex items-center justify-between gap-3 flex-wrap">
				<div class="flex items-center gap-3">
					<span class="inline-block w-3 h-3 rounded-full {statusDotClass(device.status)}" aria-hidden="true"></span>
					<h2 class="text-2xl font-bold text-primary">{device.name}</h2>
					<span class="sr-only">{device.status}</span>
					<span class="text-xs px-2 py-0.5 rounded-full bg-primary/10 text-primary font-medium">
						{typeLabel[device.type] || typeLabel['other']!}
					</span>
					{#if sa?.inferred_type && sa.inferred_type !== device.type}
						<span class="text-xs px-2 py-0.5 rounded-full bg-accent/10 text-accent font-medium" title={m['scanfields.Inferred Type']()}>
							{m['scanfields.Inferred Type']()}: {sa.inferred_type}
						</span>
					{/if}
					{#if device.network_name}
						<span class="text-xs px-2 py-0.5 rounded-full bg-surface-2 text-muted font-medium">
							{device.network_name}
						</span>
					{/if}
					<!-- Gateway NAT mapping (#754): surface the cone/symmetric verdict
					     in the header so it needs no digging through the discovery tab.
					     Same source (scan_attributes.gateway) and i18n keys as the
					     deep "Network Profile" card — never a second opinion. -->
					{#if gwNat}
						<span class="text-xs px-2 py-0.5 rounded-full font-medium {gwNat === 'eim' ? 'bg-success/15 text-success' : gwNat === 'edm' ? 'bg-warning/15 text-warning' : 'bg-surface-2 text-muted'}"
							title={m['scanfields.Gateway NAT']()}>
							{gwNat === 'eim' ? m['scanfields.Gateway NAT Eim']() : gwNat === 'edm' ? m['scanfields.Gateway NAT Edm']() : m['scanfields.Gateway NAT Unknown']()}
						</span>
					{/if}
				</div>
				<div class="flex items-center gap-2">
					{#if canWakeRole && wakeCandidate}
						<button
							onclick={openWakeModal}
							class="btn btn-secondary text-sm inline-flex items-center gap-1.5"
							disabled={!wake?.available}
							title={wake?.available ? m['wake.Wake Now']() : wakeReasonLabel(wake?.reason)}
						>
							<Power class="w-4 h-4" aria-hidden="true" />
							{m['wake.Button']()}
						</button>
					{/if}
					{#if isAdmin && !remoteManaged}
						<button onclick={() => editOpen = true} class="btn btn-secondary text-sm">
							{m['common.Edit']()}
						</button>
						<button onclick={() => deviceDeleteOpen = true} class="btn text-sm text-error hover:bg-error/10 border border-error/30">
							{m['common.Delete']()}
						</button>
					{/if}
					{#if remoteManaged}
						<!-- #379 read-only fence: mirrored device, edits belong on its own center. -->
						<span class="text-xs px-2 py-1 rounded-full bg-surface-2 text-muted font-medium"
							title={m['devicedetail.Remote Network Desc']()}>
							{m['devicedetail.Remote Network']()}
						</span>
					{/if}
				</div>
			</div>
				<div class="device-meta">
					{#if device.ip_address}
						<span class="device-meta-item">
							<svg xmlns="http://www.w3.org/2000/svg" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><circle cx="6" cy="6" r="1"/><circle cx="6" cy="18" r="1"/></svg>
							<span class="font-mono">{device.ip_address}</span>
						</span>
					{/if}
					{#if mac}
						<span class="device-meta-item">
							<svg xmlns="http://www.w3.org/2000/svg" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/></svg>
							<span class="font-mono text-xs">{mac}</span>
						</span>
					{/if}
					{#if device.location}
						<span class="device-meta-item">
							<svg xmlns="http://www.w3.org/2000/svg" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg>
							{device.location}
						</span>
					{/if}
					{#if device.serial_number}
						<span class="device-meta-item">
							<svg xmlns="http://www.w3.org/2000/svg" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7h18M3 12h18M3 17h18"/></svg>
							<span class="font-mono text-xs">{device.serial_number}</span>
						</span>
					{/if}
				</div>
			</div>
		{/if}

	<!-- Health summary banner: rolls up status + heartbeat + soonest cert
	     expiry so a user can answer "is this device healthy?" at a glance
	     instead of scrolling to three separate sections. -->
	{#if device}
		<div class="health-banner mt-4">
			<div class="health-item">
				<span class="health-label">{m['devicedetail.Health Status']()}</span>
				<span class="health-value">
					<span class="inline-block w-2 h-2 rounded-full {statusDotClass(device.status)}" aria-hidden="true"></span>
					{device.status}
				</span>
			</div>
			<div class="health-item">
				<span class="health-label">{m['devicedetail.Health Heartbeat']()}</span>
				<span class="health-value">
					{#if heartbeatRate !== null}
						<span class="font-mono {heartbeatRate >= 90 ? 'text-success' : heartbeatRate >= 50 ? 'text-warning' : 'text-error'}">
							{m['devicedetail.Health Success Rate']({ rate: heartbeatRate })}
						</span>
					{:else if heartbeatConfigCount !== null && heartbeatConfigCount > 0}
						<span class="text-muted">{m['devicedetail.Health No Data']()}</span>
					{:else}
						<span class="text-muted">{m['devicedetail.Health Not Configured']()}</span>
					{/if}
				</span>
			</div>
			<div class="health-item">
				<span class="health-label">{m['devicedetail.Health Certificates']()}</span>
				<span class="health-value">
					{#if soonestCertDays === null}
						<span class="text-muted">{m['devicedetail.Health No Certs']()}</span>
					{:else if soonestCertDays < 0}
						<span class="text-error font-mono">{m['certificates.DaysShort']({ days: soonestCertDays })}</span>
					{:else if soonestCertDays < 15}
						<span class="text-warning font-mono">{m['certificates.DaysShort']({ days: soonestCertDays })}</span>
					{:else}
						<span class="text-success font-mono">{m['certificates.DaysShort']({ days: soonestCertDays })}</span>
					{/if}
				</span>
			</div>
		</div>
	{/if}

	<!-- Wake-on-LAN card: manual wake + capability evidence + entry points to
	     history/settings/schedules. Hidden entirely when the feature is off. -->
	{#if wake && wake.enabled && device}
		<div class="bg-surface border border-border rounded-xl p-4 mt-4">
			<div class="flex items-center justify-between gap-3 flex-wrap">
				<div class="flex items-center gap-2">
					<Power class="w-4 h-4 text-primary" aria-hidden="true" />
					<span class="font-semibold text-sm">{m['wake.Title']()}</span>
					<span class="badge {wakeCapabilityClass(wake.config.capability)}">
						{wakeCapabilityLabel(wake.config.capability)}
					</span>
					{#if wake.latest_attempt}
						<span class="badge {wakeStatusClass(wake.latest_attempt.status)}">
							{wakeStatusLabel(wake.latest_attempt.status)}
						</span>
					{/if}
				</div>
				<div class="flex items-center gap-2 flex-wrap">
					{#if canWakeRole}
						<button
							onclick={openWakeModal}
							class="btn btn-primary text-sm inline-flex items-center gap-1.5"
							disabled={!wake.available}
							title={wake.available ? m['wake.Wake Now']() : wakeReasonLabel(wake.reason)}
						>
							<Power class="w-4 h-4" aria-hidden="true" />
							{m['wake.Wake Now']()}
						</button>
					{/if}
					<button onclick={() => { wakeHistoryOpen = true; fetchWakeAttempts(); }} class="btn btn-secondary text-sm">
						{m['wake.History']()}
					</button>
					{#if isAdmin || $auth.user?.role === 'operator'}
						<button onclick={() => { wakeSettingsOpen = true; }} class="btn btn-secondary text-sm inline-flex items-center gap-1.5">
							<Settings2 class="w-4 h-4" aria-hidden="true" />
							{m['wake.Settings']()}
						</button>
					{/if}
					{#if canWakeRole}
						<a href="/wake" class="btn btn-secondary text-sm inline-flex items-center gap-1.5">
							<Clock class="w-4 h-4" aria-hidden="true" />
							{m['wake.Schedule Tab']()}
						</a>
					{/if}
				</div>
			</div>
			<div class="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted mt-2">
				{#if wake.available}
					<span>{m['wake.Sender']()}: <strong>{wakeSenderLabel(wake)}</strong></span>
				{:else}
					<span class="text-warning">{wakeReasonLabel(wake.reason)}</span>
				{/if}
				{#if wake.latest_attempt?.sent_at}
					<span>{m['wake.Last Run']()}: {formatTimestamp(wake.latest_attempt.sent_at)}</span>
				{/if}
				{#if wake.latest_attempt}
					{const toOnline = $derived(wakeTimeToOnline(wake.latest_attempt))}
					{#if toOnline}<span>{toOnline}</span>{/if}
				{/if}
				{#if wake.remote_enabled}
					<span class="text-muted">{m['wake.Remote Reserved']()}</span>
				{/if}
			</div>
		</div>
	{/if}

	<!-- Page-level device-loading-or-error guard: while the device hasn't loaded
	     (or failed to load), show a skeleton / error+retry INSTEAD of the tab bar
	     + tab panels. Without this, a fetchDevice failure leaves every non-Systems
	     tab blank because their content is gated on {#if device}. -->
	{#if invalidId}
		<!-- Non-numeric :id: never reached the API. Offer a way back to the list. -->
		<EmptyState
			icon="⚠"
			title={m["devices.Invalid ID"]()}
			description={m["devices.Invalid ID Desc"]()}
			actionLabel={m["navigation.Devices"]()}
			onAction={() => goto('/devices')}
		/>
	{:else if deviceLoading && !device}
		<PageSkeleton type="detail" />
	{:else if deviceError && !device}
		<EmptyState
			icon="⚠"
			title={m["common.Error"]()}
			description={deviceError}
			actionLabel={m["common.Retry"]()}
			onAction={fetchDevice}
		/>
	{:else}
	<!-- Sticky in-page tab bar -->
	<div class="tab-bar" role="tablist" aria-label={m['navigation.Devices']()}>
		{#each [['overview', m['devicedetail.Tab Overview']()], ['identity', m['identity.Device Identity']()], ['discovery', m['devicedetail.Tab Discovery']()], ['network', m['devicedetail.Tab Network']()], ['systems', m['devicedetail.Tab Systems']()], ['heartbeat', m['devicedetail.Tab Heartbeat']()], ['config', m['devicedetail.Tab Config']()]] as [key, label] (key)}
			<button
				role="tab"
				aria-selected={activeTab === key}
				aria-controls="tab-panel-{key}"
				id="tab-btn-{key}"
				onclick={() => setTab(key as Tab)}
				class="tab-btn {activeTab === key ? 'tab-btn-active' : ''}"
			>{label}</button>
		{/each}
	</div>

	<!-- ── OVERVIEW TAB ── -->
	{#if activeTab === 'overview'}
	<div id="tab-panel-overview" role="tabpanel" aria-labelledby="tab-btn-overview">

	<!-- Asset Information (form fields surfaced as read-only display) -->
	{#if device}
		{const hasAssetInfo = $derived(device.brand || device.model || device.purchase_date ||
			device.warranty_expiry || device.purpose || device.description || device.tags)}
		{#if hasAssetInfo}
				{const tags = $derived(parseTags(device.tags))}
			<div class="scan-info-panel mt-4">
				<h3 class="scan-info-title">
					<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 7h-9"/><path d="M14 17H5"/><circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/></svg>
					{m['assetinfo.Title']()}
				</h3>
				<div class="scan-info-grid">
					{#if device.brand || device.model}
						<div class="scan-info-field">
							<span class="scan-info-label">{m['devices.Brand']()} / {m['devices.Model']()}</span>
							<span class="scan-info-value">{[device.brand, device.model].filter(Boolean).join(' · ') || '-'}</span>
						</div>
					{/if}
					{#if device.purchase_date}
						<div class="scan-info-field">
							<span class="scan-info-label">{m['devices.Purchase Date']()}</span>
							<span class="scan-info-value">{device.purchase_date}</span>
						</div>
					{/if}
					{#if device.warranty_expiry}
						<div class="scan-info-field">
							<span class="scan-info-label">{m['devices.Warranty Expiry']()}</span>
							<span class="scan-info-value">{device.warranty_expiry}</span>
						</div>
					{/if}
					{#if device.purpose}
						<div class="scan-info-field">
							<span class="scan-info-label">{m['devices.Purpose']()}</span>
							<span class="scan-info-value">{device.purpose}</span>
						</div>
					{/if}
					{#if device.description}
						<div class="scan-info-field">
							<span class="scan-info-label">{m['common.Description']()}</span>
							<span class="scan-info-value">{device.description}</span>
						</div>
					{/if}
					{#if tags.length > 0}
						<div class="scan-info-field">
							<span class="scan-info-label">{m['common.Tags']()}</span>
							<div class="flex flex-wrap gap-1 mt-1">
								{#each tags as tag (tag)}
									<span class="service-badge">{tag}</span>
								{/each}
							</div>
						</div>
					{/if}
				</div>
			</div>
		{/if}
	{/if}

	<!-- Scan Info + Prometheus Labels -->
	{#if device}
		<div class="grid grid-cols-1 lg:grid-cols-2 gap-4 mt-6">
			<!-- Scan Info Panel -->
			<div class="scan-info-panel">
				<h3 class="scan-info-title">
					<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>
					{m['scaninfo.Title']()}
				</h3>

				{#if device.scan_source || device.last_scanned_at}
					<div class="scan-info-grid">
						{#if device.last_scanned_at}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['scaninfo.Last Scanned']()}</span>
								<span class="scan-info-value">{formatTimestamp(device.last_scanned_at)}</span>
							</div>
						{/if}
						{#if device.scan_source}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['scaninfo.Scan Source']()}</span>
								<span class="scan-info-source-badge {device.scan_source !== 'manual' ? 'scan-source-scanner' : 'scan-source-manual'}">
									{device.scan_source !== 'manual' ? m['scaninfo.Scanner']() : m['scaninfo.Manual']()}
								</span>
							</div>
						{/if}
						{#if device.scan_source !== 'manual' && device.last_scan_task_id}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['scaninfo.Source Task']()}</span>
								<span class="scan-info-value font-mono text-xs">{m['scaninfo.Task ID']({ id: device.last_scan_task_id })}</span>
							</div>
						{/if}
					{#if device.scan_source && device.scan_source !== 'manual'}
						{const parsedServices = $derived(dedupeBy(parseJsonArray(device.detected_services) as Array<{port?: number; name?: string; protocol?: string; version?: string}>, serviceKey))}
						{const parsedPorts = $derived(parseJsonArray(device.open_ports) as Array<{port?: number; service?: string}>)}
						<div class="scan-info-field">
							<span class="scan-info-label flex items-center gap-2">
								{m['scaninfo.Detected Services']()}
								{#if device.scan_attributes?.proxy_services}
									<span
										class="badge badge-warning !text-[0.625rem] !px-1.5"
										title={m['scaninfo.Proxy Services Note']()}
									>{m['scaninfo.Proxy Services']()}</span>
								{/if}
							</span>
							<div class="flex flex-wrap gap-1 mt-1">
								{#if parsedServices.length > 0}
									{#each parsedServices as svc (serviceKey(svc))}
										<span class="service-badge inline-flex items-center gap-1">
											{svc.port}/{svc.name ?? svc.protocol ?? ''}
											{#if probeLinkForService(svc.name, svc.port)}
												<button
													type="button"
													class="text-primary hover:text-primary/70 transition-colors"
													title={m['devicedetail.Probe Create']()}
													aria-label={m['devicedetail.Probe Create']() + ': ' + (svc.name ?? '') + ' ' + (svc.port ?? '')}
													onclick={() => createProbeForService(svc.name, svc.port)}
												>
													<Activity class="w-3 h-3" />
												</button>
											{/if}
										</span>
									{/each}
								{:else}
									<span class="text-xs text-muted italic">{m['scaninfo.No Services']()}</span>
								{/if}
							</div>
						</div>
						<div class="scan-info-field">
							<span class="scan-info-label">{m['scaninfo.Open Ports']()}</span>
							<div class="flex flex-wrap gap-1 mt-1">
								{#if parsedPorts.length > 0}
									{#each parsedPorts as p}
										<span class="service-badge">{p.port}{p.service ? '/' + p.service : ''}</span>
									{/each}
								{:else}
									<span class="text-xs text-muted italic">{m['scaninfo.No Ports']()}</span>
								{/if}
							</div>
						</div>
						{#if device.prometheus_url}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['scaninfo.Prometheus URL']()}</span>
								<a href={device.prometheus_url} target="_blank" rel="noopener" class="text-primary hover:underline font-mono text-xs">{device.prometheus_url}</a>
							</div>
						{/if}
						{#if device.node_exporter_url}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['scaninfo.Node Exporter URL']()}</span>
								<a href={device.node_exporter_url} target="_blank" rel="noopener" class="text-primary hover:underline font-mono text-xs">{device.node_exporter_url}</a>
							</div>
						{/if}
						{#if device.last_scan_rtt_ms && device.last_scan_rtt_ms > 0}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['scaninfo.Last Scan RTT']()}</span>
								<span class="scan-info-value">{m['scaninfo.Scan RTT Value']({ rtt: device.last_scan_rtt_ms })}</span>
							</div>
						{/if}
						{/if}

					</div>
				{:else}
					<p class="text-xs text-muted italic">{m['scaninfo.Never Scanned']()}</p>
				{/if}
			</div>

			<!-- Liveness Panel: last confirmed alive + silent-retention countdown.
			     Surfaces offline_since (the prune clock) so an operator can judge
			     whether the retention sweep is about to prune this device. -->
			{#if device && (device.last_online_at || device.last_seen || device.offline_since)}
				{const expiry = $derived(cleanupExpiry(device))}
				<div class="scan-info-panel">
					<h3 class="scan-info-title">
						<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
						{m['liveness.Title']()}
					</h3>
					<div class="scan-info-grid">
						{#if device.last_online_at || device.last_seen}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['liveness.Last Alive']()}</span>
								<span class="scan-info-value">{formatTimestamp(device.last_online_at ?? device.last_seen)}</span>
							</div>
						{/if}
						{#if device.status === 'offline' && device.offline_since}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['liveness.Offline Since']()}</span>
								<span class="scan-info-value">{formatTimestamp(device.offline_since)}</span>
							</div>
						{/if}
						{#if expiry}
							<div class="scan-info-field">
								<span class="scan-info-label">{m['liveness.Cleanup Expiry']()}</span>
								<span class="scan-info-value {expiry.overdue ? 'text-red-500 font-semibold' : ''}">
									{#if expiry.overdue}
										{m['liveness.Prune Pending']()}
									{:else}
										{m['liveness.In Window']({ threshold: expiry.expiryLabel, remaining: expiry.remainingLabel })}
									{/if}
								</span>
							</div>
						{/if}
					</div>
				</div>
			{/if}

			<!-- Prometheus Labels Panel -->
				<div class="scan-info-panel">
					<h3 class="scan-info-title">
						<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
						{m['labels.Per Device Labels']()}
					</h3>
					<LabelEditor
						labels={parseLabels(device.prometheus_labels)}
						onSave={handleSaveLabels}
					/>
				</div>
			</div>
		{/if}

		<!-- Probes bound to this device (#606): compact read-only list, management
		     lives on /probes. A bound target whose port vanished from the latest
		     scan gets a subtle amber badge (read-time only). -->
		{#if !invalidId}
			<div class="scan-info-panel mt-6">
				<h3 class="scan-info-title">
					<Activity class="w-4 h-4 text-primary" />
					{m['devicedetail.Probes Title']()}
				</h3>
				<p class="text-xs text-text-muted mb-3">{m['devicedetail.Probes Desc']()}</p>
				{#if deviceProbes === null || deviceProbesLoading}
					<p class="text-xs text-muted py-2">…</p>
				{:else if deviceProbes.length === 0}
					<p class="text-xs text-muted italic py-2">{m['devicedetail.Probes Empty']()}</p>
				{:else}
					<div class="divide-y divide-border/50">
						{#each deviceProbes as pt (pt.id)}
							{const latest = $derived(probeLatest(pt))}
							<div class="flex items-center gap-2 py-1.5">
								<span class="badge badge-info uppercase !text-[0.625rem] !px-1.5">{pt.module}</span>
								<a href="/probes" class="text-sm text-primary hover:underline truncate">{pt.name}</a>
								<span class="font-mono text-xs text-text-muted truncate">{pt.target}</span>
								<span class="flex-1"></span>
								{#if probePortMissing(pt)}
									<span class="badge badge-warning !text-[0.625rem] !px-1.5">{m['devicedetail.Probe Port Gone']()}</span>
								{/if}
								{#if latest}
									<span class="badge {latest.status === 'success' ? 'badge-success' : latest.status === 'timeout' ? 'badge-warning' : 'badge-error'}">{latest.status}</span>
								{:else}
									<span class="badge">{m['probes.Never Run']()}</span>
								{/if}
							</div>
						{/each}
					</div>
					<a href="/probes" class="text-xs text-primary hover:underline mt-2 inline-block">{m['devicedetail.Probes Manage']()} →</a>
				{/if}
			</div>
		{/if}

		</div><!-- /overview tabpanel -->
	{/if}<!-- /overview tab -->

	<!-- ── IDENTITY TAB ── -->
	{#if activeTab === 'identity'}
	<div id="tab-panel-identity" role="tabpanel" aria-labelledby="tab-btn-identity">
		<IdentityReviewPanel {deviceId} />
		<div class="mt-6 border-t border-border pt-6">
			<IdentityGovernancePanel deviceId={deviceId} showRegistry={false} />
		</div>
	</div>
	{/if}

	<!-- ── DISCOVERY TAB ── -->
	{#if activeTab === 'discovery'}
	<div id="tab-panel-discovery" role="tabpanel" aria-labelledby="tab-btn-discovery">

	<!-- Scan Discovery Attributes (from scan_attributes JSON) -->
	{#if device?.scan_attributes}
		{const sa = $derived(device.scan_attributes)}
		{const extras = $derived((sa.extras ?? {}) as Record<string, string>)}
		{const wifi = $derived((sa as { wifi?: { source?: string; seen_at?: string; signal_dbm?: string | number; ssid?: string; connected_secs?: string | number } }).wifi)}
		{const gw = $derived((sa as { gateway?: { checked_at?: string; upnp_available?: boolean; upnp_server?: string; wan_ip?: string; port_mapping_ok?: boolean; nat_mapping?: string; public_ip?: string; stun_servers_seen?: number; hole_punch_viable?: boolean; note?: string } }).gateway)}
		{const hasDiscoveryData = $derived(Boolean(
			sa.vendor || sa.mac || sa.hostname || sa.os || sa.os_version ||
			sa.kernel_version || sa.firmware_version || sa.cpu_count || sa.cpu_model ||
			sa.memory_total_bytes || sa.uptime_seconds || sa.ttl || sa.inferred_type ||
			sa.inferred_description || (sa.snmp && (sa.snmp.sys_descr || sa.snmp.sys_object_id || sa.snmp.sys_location || sa.snmp.sys_contact)) ||
			(sa.prometheus && (sa.prometheus.url || sa.prometheus.node_exporter_url)) ||
			(sa.open_ports && sa.open_ports.length > 0) ||
			(sa.detected_services && sa.detected_services.length > 0) ||
			(wifi && (wifi.ssid || wifi.signal_dbm != null)) ||
			(gw && (gw.nat_mapping || gw.upnp_available || gw.wan_ip)) ||
			Object.keys(extras).length > 0
		))}
		{#if hasDiscoveryData}
			<div class="scan-info-panel mt-4">
				<h3 class="scan-info-title">
					<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1.06 6.7 2.82L21 8"/><path d="M21 3v5h-5"/></svg>
					{m['scanfields.Discovery']()}
				</h3>
				<div class="scan-info-grid">
					{#if sa.vendor}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Vendor']()}</span><span class="scan-info-value">{sa.vendor}</span></div>{/if}
					{#if sa.oui_vendor}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.OUI Vendor']()}</span><span class="scan-info-value font-mono text-xs" title={sa.oui_prefix ? `IEEE block ${sa.oui_prefix}` : ''}>{sa.oui_vendor}</span></div>{/if}
					{#if sa.mac}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.MAC']()}</span><span class="scan-info-value font-mono text-xs">{sa.mac}{#if sa.mac_is_locally_administered}<span class="badge badge-warning ml-2 align-middle" title={m['scanfields.Locally Administered MAC Hint']()}>{m['scanfields.Locally Administered MAC']()}</span>{/if}</span></div>{/if}
					{#if sa.hostname}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Hostname']()}</span><span class="scan-info-value">{sa.hostname}</span></div>{/if}
					{#if sa.os || sa.os_version}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.OS']()}</span><span class="scan-info-value">{[sa.os, sa.os_version].filter(Boolean).join(' ')}</span></div>{/if}
					{#if sa.kernel_version}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Kernel']()}</span><span class="scan-info-value font-mono text-xs">{sa.kernel_version}</span></div>{/if}
					{#if sa.firmware_version}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Firmware']()}</span><span class="scan-info-value">{sa.firmware_version}</span></div>{/if}
					{#if sa.cpu_count || sa.cpu_model}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.CPU']()}</span><span class="scan-info-value">{sa.cpu_model ? sa.cpu_model : m['scanfields.CPU Value']({ count: sa.cpu_count ?? 0 })}{#if sa.cpu_model && sa.cpu_count} {m['scanfields.vCPU Count']({ count: sa.cpu_count ?? 0 })}{/if}</span></div>{/if}
					{#if sa.memory_total_bytes}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Memory']()}</span><span class="scan-info-value">{formatBytes(sa.memory_total_bytes)}</span></div>{/if}
					{#if sa.uptime_seconds}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Uptime']()}</span><span class="scan-info-value">{formatDuration(sa.uptime_seconds)}</span></div>{/if}
					{#if sa.ttl}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.TTL']()}</span><span class="scan-info-value font-mono text-xs">{sa.ttl}</span></div>{/if}
					{#if sa.inferred_type}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Inferred Type']()}</span><span class="scan-info-value">{sa.inferred_type}</span></div>{/if}
					{#if sa.inferred_description}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Description']()}</span><span class="scan-info-value">{sa.inferred_description}</span></div>{/if}
					{#if wifi && (wifi.ssid || wifi.signal_dbm != null)}
						<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.WiFi SSID']()}</span><span class="scan-info-value">{wifi.ssid ?? '-'}</span></div>
						<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.WiFi Signal']()}</span><span class="scan-info-value font-mono text-xs">{wifi.signal_dbm} dBm</span></div>
						{#if wifi.connected_secs}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.WiFi Connected']()}</span><span class="scan-info-value">{formatDurationMs(Number(wifi.connected_secs) * 1000)}</span></div>{/if}
						{#if wifi.seen_at}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.WiFi Seen']()}</span><span class="scan-info-value text-xs">{wifi.seen_at}</span></div>{/if}
					{/if}
				</div>

				<!-- SNMP sub-card -->
				{#if sa.snmp && (sa.snmp.sys_descr || sa.snmp.sys_object_id || sa.snmp.sys_location || sa.snmp.sys_contact || sa.snmp.sys_services != null)}
					<div class="mt-3 pt-3 border-t border-border">
						<h4 class="scan-info-label mb-2">SNMP</h4>
						<div class="scan-info-grid">
							{#if sa.snmp.sys_name}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.SNMP Name']()}</span><span class="scan-info-value text-xs font-mono">{sa.snmp.sys_name}</span></div>{/if}
							{#if sa.snmp.sys_descr}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.SNMP Descr']()}</span><span class="scan-info-value text-xs">{sa.snmp.sys_descr}</span></div>{/if}
							{#if sa.snmp.sys_object_id}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.SNMP OID']()}</span><span class="scan-info-value text-xs font-mono">{sa.snmp.sys_object_id}</span></div>{/if}
							{#if sa.snmp.sys_location}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.SNMP Location']()}</span><span class="scan-info-value text-xs">{sa.snmp.sys_location}</span></div>{/if}
							{#if sa.snmp.sys_contact}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.SNMP Contact']()}</span><span class="scan-info-value text-xs">{sa.snmp.sys_contact}</span></div>{/if}
							{#if sa.snmp.sys_services != null}<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.SNMP Services']()}</span><span class="scan-info-value text-xs font-mono">{sa.snmp.sys_services}</span></div>{/if}
						</div>
					</div>
				{/if}

				<!-- Gateway profile sub-card (#754): UPnP IGD + NAT mapping
				     behavior from the gateway_probe command. Only rendered
				     when the agent actually probed something. -->
				{#if gw && (gw.nat_mapping || gw.upnp_available || gw.wan_ip)}
					<div class="mt-3 pt-3 border-t border-border">
						<h4 class="scan-info-label mb-2">{m['scanfields.Gateway Profile']()}</h4>
						<div class="scan-info-grid">
							{#if gw.nat_mapping}
								<div class="scan-info-field">
									<span class="scan-info-label">{m['scanfields.Gateway NAT']()}</span>
									<span class="scan-info-value">
										<span class="badge {gw.nat_mapping === 'eim' ? 'badge-success' : gw.nat_mapping === 'edm' ? 'badge-warning' : ''} ml-0">{gw.nat_mapping === 'eim' ? m['scanfields.Gateway NAT Eim']() : gw.nat_mapping === 'edm' ? m['scanfields.Gateway NAT Edm']() : m['scanfields.Gateway NAT Unknown']()}</span>
									</span>
								</div>
							{/if}
							{#if gw.upnp_server}
								<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Gateway UPnP']()}</span><span class="scan-info-value font-mono text-xs" title={gw.upnp_server}>{gw.upnp_server}</span></div>
							{/if}
							{#if gw.wan_ip || gw.public_ip}
								<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Gateway WAN IP']()}</span><span class="scan-info-value font-mono text-xs">{gw.wan_ip || gw.public_ip}</span></div>
							{/if}
							{#if gw.upnp_available}
								<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Gateway Port Mapping']()}</span><span class="scan-info-value">{gw.port_mapping_ok ? m['scanfields.Gateway Mapping OK']() : m['scanfields.Gateway Mapping Refused']()}</span></div>
							{/if}
							{#if gw.stun_servers_seen}
								<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Gateway STUN Seen']()}</span><span class="scan-info-value font-mono text-xs">{gw.stun_servers_seen}</span></div>
							{/if}
							{#if gw.hole_punch_viable}
								<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Gateway Hole Punch']()}</span><span class="scan-info-value">✓</span></div>
							{/if}
							{#if gw.note}
								<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Gateway Note']()}</span><span class="scan-info-value text-xs text-muted">{gw.note}</span></div>
							{/if}
							{#if gw.checked_at}
								<div class="scan-info-field"><span class="scan-info-label">{m['scanfields.Gateway Sampled']()}</span><span class="scan-info-value text-xs">{gw.checked_at}</span></div>
							{/if}
						</div>
					</div>
				{/if}

				<!-- Services & ports (prefer typed scan_attributes) -->
				{#if (sa.detected_services && sa.detected_services.length > 0) || (sa.open_ports && sa.open_ports.length > 0)}
					<div class="mt-3 pt-3 border-t border-border">
						<h4 class="scan-info-label mb-2 flex items-center gap-2">
							{m['scaninfo.Detected Services']()}
							{#if sa.proxy_services}
								<span
									class="badge badge-warning !text-[0.625rem] !px-1.5"
									title={m['scaninfo.Proxy Services Note']()}
								>{m['scaninfo.Proxy Services']()}</span>
							{/if}
						</h4>
						<div class="flex flex-wrap gap-1">
							{#each dedupeBy(sa.detected_services ?? [], serviceKey) as svc (serviceKey(svc))}
								<span class="service-badge inline-flex items-center gap-1">
									{svc.port}/{svc.name}{svc.protocol ? ' · ' + svc.protocol : ''}{svc.version ? ' ' + svc.version : ''}
									{#if probeLinkForService(svc.name, svc.port)}
										<button
											type="button"
											class="text-primary hover:text-primary/70 transition-colors"
											title={m['devicedetail.Probe Create']()}
											aria-label={m['devicedetail.Probe Create']() + ': ' + (svc.name ?? '') + ' ' + (svc.port ?? '')}
											onclick={() => createProbeForService(svc.name, svc.port)}
										>
											<Activity class="w-3 h-3" />
										</button>
									{/if}
								</span>
							{/each}
							{#each dedupeBy(sa.open_ports ?? [], (p) => String(p.port)) as p (p.port)}
								{#if !(sa.detected_services ?? []).some((s) => s.port === p.port)}
									<span class="service-badge opacity-70">{p.port}{p.service ? '/' + p.service : ''}</span>
								{/if}
							{/each}
						</div>
					</div>
				{/if}

				<!-- Monitoring endpoints (from scan_attributes.prometheus) -->
				{#if sa.prometheus && (sa.prometheus.url || sa.prometheus.node_exporter_url)}
					<div class="mt-3 pt-3 border-t border-border">
						<h4 class="scan-info-label mb-2">{m['scanfields.Monitoring']()}</h4>
						<div class="scan-info-grid">
							{#if sa.prometheus.url}<div class="scan-info-field"><span class="scan-info-label">Prometheus</span><a href={sa.prometheus.url} target="_blank" rel="noopener" class="text-primary hover:underline font-mono text-xs">{sa.prometheus.url}</a></div>{/if}
							{#if sa.prometheus.node_exporter_url}<div class="scan-info-field"><span class="scan-info-label">Node Exporter</span><a href={sa.prometheus.node_exporter_url} target="_blank" rel="noopener" class="text-primary hover:underline font-mono text-xs">{sa.prometheus.node_exporter_url}</a></div>{/if}
						</div>
					</div>
				{/if}

				<!-- Discovery extras (grouped by dotted namespace) -->
				{#if Object.keys(extras).length > 0}
					<div class="mt-3 pt-3 border-t border-border">
						<h4 class="scan-info-label mb-2">{m['scanfields.Extras']()}</h4>
						<div class="scan-info-grid">
							{#each Object.entries(extras).sort(([a], [b]) => a.localeCompare(b)) as [k, v]}
								<div class="scan-info-field"><span class="scan-info-label font-mono">{k}</span><span class="scan-info-value text-xs">{v}</span></div>
							{/each}
						</div>
					</div>
				{/if}
			</div>
		{/if}
	{/if}

	<!-- User Attributes (free-form key/value, user-editable): lives in the
	     Discovery tab alongside the other inferred/scanned data. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7V4h16v3"/><path d="M9 20h6"/><path d="M12 4v16"/></svg>
				{m['userfields.Custom Attributes']()}
			</h3>
			<LabelEditor
				labels={device.user_attributes ?? {}}
				onSave={handleSaveUserAttributes}
			/>
		</div>
	{/if}

	</div><!-- /discovery tabpanel -->
	{/if}<!-- /discovery tab -->

	<!-- ── NETWORK TAB ── -->
	{#if activeTab === 'network'}
	<div id="tab-panel-network" role="tabpanel" aria-labelledby="tab-btn-network">

	<!-- VLANs observed on this device's network (Q-BRIDGE-MIB, #273) -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/></svg>
				{m['devicedetail.Network Vlans']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['devicedetail.Network Vlans Desc']()}</p>
			{#if networkVlans === null}
				<p class="text-xs text-muted py-2">…</p>
			{:else if networkVlans.length === 0}
				<p class="text-xs text-muted py-2">{m['devicedetail.Network Vlans Empty']()}</p>
			{:else}
				<div class="flex flex-wrap gap-2">
					{#each networkVlans as v (v.id)}
						<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-primary/10 text-primary text-xs">
							<span class="font-mono font-semibold">VLAN {v.vlan_tag}</span>
							{#if v.name}<span class="text-primary/80">{v.name}</span>{/if}
						</span>
					{/each}
				</div>
			{/if}
		</div>
	{/if}

	<!-- Traffic Profile (speaks-with, #500): passive flow aggregates per
	     peer — heaviest first. Empty until the eBPF observer runs on a
	     vantage that sees this device's traffic. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
				{m['topology.Speaks']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Speaks Desc']()}</p>
			{#if speaks.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Speaks Peer']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Speaks Out']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Speaks In']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each speaks as sp}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 text-sm">
										{#if sp.peer_device_id}
											<a href={`/devices/detail/${sp.peer_device_id}`} class="text-primary hover:underline font-medium">
												{sp.peer_name ?? sp.peer_ip}
											</a>
											{#if sp.peer_ip && sp.peer_name}
												<span class="block text-xs text-text-muted font-mono">{sp.peer_ip}</span>
											{/if}
										{:else}
											<span class="font-mono text-xs">{sp.peer_ip}</span>
											<span class="ml-2 text-xs px-1.5 py-0.5 rounded bg-bg-hover text-text-muted">{m['topology.Speaks External']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 font-mono text-xs">{fmtBytes(sp.bytes_out)}</td>
									<td class="px-3 py-2 font-mono text-xs">{fmtBytes(sp.bytes_in)}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{sp.last_seen}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-xs text-text-muted italic">{m['topology.Speaks Empty']()}</p>
			{/if}
		</div>
	{/if}

	<!-- Interface Census (#529): IF-MIB ports with per-port addresses. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h.01M18 12h.01"/></svg>
				{m['topology.Interfaces']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Interfaces Desc']()}</p>
			{#if interfaces.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces IfIndex']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces Port']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces MAC']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces IP']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces Speed']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each interfaces as ifc}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{ifc.if_index}</td>
									<td class="px-3 py-2 text-sm">{ifc.if_name}</td>
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{ifc.mac_address || '—'}</td>
									<td class="px-3 py-2 font-mono text-xs">{ifc.ip_address || '—'}</td>
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{ifc.speed ? `${ifc.speed} Mbps` : '—'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-xs text-text-muted italic">{m['topology.Interfaces Empty']()}</p>
			{/if}
		</div>
	{/if}

	<!-- Network-anomaly diagnosis (#761): classified verdict + evidence chain,
	     computed on demand over the sightings/snapshot/change facts. -->
	{#if device && diagnosis}
		<div class="scan-info-panel mt-4" data-diagnosis-panel>
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg>
				{m['topology.Diagnosis']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Diagnosis Desc']()}</p>

			<!-- Verdict row -->
			<div class="flex flex-wrap items-center gap-2 mb-2">
				{#if diagnosis.status === 'anomaly'}
					<span class="px-2 py-0.5 rounded text-xs font-medium bg-red-500/10 text-red-500">{m['topology.Diagnosis Verdict Anomaly']()}</span>
				{:else if diagnosis.status === 'watch'}
					<span class="px-2 py-0.5 rounded text-xs font-medium bg-amber-500/10 text-amber-600">{m['topology.Diagnosis Verdict Watch']()}</span>
				{:else}
					<span class="px-2 py-0.5 rounded text-xs font-medium bg-green-500/10 text-green-600">{m['topology.Diagnosis Verdict Healthy']()}</span>
				{/if}
				{#if diagnosis.classification}
					<span class="px-1.5 py-0.5 rounded bg-bg-hover text-text-muted font-mono text-xs">{diagnosis.classification ? diagnosisCodeLabel(diagnosis.classification) : ''}</span>
				{/if}
				{#if diagnosis.confidence}
					<span class="px-1.5 py-0.5 rounded bg-primary/10 text-primary text-xs">{diagnosis.confidence === 'high' ? m['topology.Diagnosis Confidence High']() : m['topology.Diagnosis Confidence Medium']()}</span>
				{/if}
			</div>
			<p class="text-sm mb-3">{diagnosisSummaryLabel(diagnosis.status === 'healthy' ? '' : diagnosis.classification)}</p>

			<!-- Findings + evidence chain -->
			{#if diagnosis.findings.length > 0}
				<div class="space-y-2 mb-3">
					{#each diagnosis.findings as f}
						<div class="border border-border/60 rounded-lg p-2">
							<div class="flex items-center gap-2">
								<span class="w-1.5 h-1.5 rounded-full {f.severity === 'critical' ? 'bg-red-500' : f.severity === 'warning' ? 'bg-amber-500' : 'bg-blue-400'}"></span>
								<span class="text-xs font-medium">{diagnosisCodeLabel(f.code)}</span>
							</div>
							<p class="text-xs text-text-muted mt-1">{diagnosisSummaryLabel(f.code)}</p>
							{#if f.evidence.length > 0}
								<details class="mt-1">
									<summary class="text-xs text-primary cursor-pointer">{m['topology.Diagnosis Evidence']()} ({f.evidence.length})</summary>
									<ul class="mt-1 space-y-0.5">
										{#each f.evidence as e}
											<li class="text-xs text-text-muted break-all">
												<span class="px-1 py-0.5 rounded bg-bg-hover text-text-muted mr-1">{diagnosisKindLabel(e.kind)}</span>
												<span class="font-mono">{e.detail}</span>
											</li>
										{/each}
									</ul>
								</details>
							{/if}
						</div>
					{/each}
				</div>
			{/if}

			<!-- Address timeline with liveness facts -->
			{#if diagnosis.addresses.length > 0}
				<div class="overflow-x-auto mb-2">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col IP']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col State']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col Flaps']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col Seen']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each diagnosis.addresses as a}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 font-mono text-xs">
										{a.ip_address}
										{#if a.current}<span class="ml-1 px-1 py-0.5 rounded bg-primary/10 text-primary text-[10px]">{m['topology.Diagnosis Current']()}</span>{/if}
									</td>
									<td class="px-3 py-2 text-xs">
										{#if a.alive}
											<span class="text-green-600">{m['topology.Diagnosis Alive']()}</span>
										{:else if a.missing_scans < 0}
											<span class="text-text-muted italic">{m['topology.Diagnosis Never Alive']()}</span>
										{:else}
											<span class="text-red-500">{m['topology.Diagnosis Dead']()} ({a.missing_scans})</span>
										{/if}
									</td>
									<td class="px-3 py-2 font-mono text-xs">{a.flap_count < 0 ? '-' : a.flap_count}</td>
									<td class="px-3 py-2 font-mono text-xs">{a.see_count}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{a.last_seen}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}

			<!-- Sibling identity rows -->
			{#if diagnosis.siblings.length > 0}
				<p class="text-xs text-text-muted">
					<span class="font-medium">{m['topology.Diagnosis Siblings']()}:</span>
					{#each diagnosis.siblings as sib, i}
						<span class="font-mono">#{sib.id} {sib.ip_address}{sib.mac_address ? ` (${sib.mac_address})` : ''}</span>{i < diagnosis.siblings.length - 1 ? ', ' : ''}
					{/each}
				</p>
			{/if}

			<!-- Explicit-only AI interpretation. The component performs a safe
			     status GET, but never requests an explanation until clicked. -->
			<DiagnosisAIExplanation {deviceId} {diagnosis} />
		</div>
	{/if}

	<!-- Sighting History (#527): address observations with vantage
	     provenance - the roaming/move archaeology feed. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
				{m['topology.Sightings']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Sightings Desc']()}</p>
			{#if sightings.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings IP']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings Vantage']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings Source']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings Count']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings First Seen']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each sightings as sg}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 font-mono text-xs">{sg.ip_address}</td>
									<td class="px-3 py-2 text-xs">
										{#if sg.vantage}
											<span class="px-1.5 py-0.5 rounded bg-bg-hover text-text-muted font-mono">{sg.vantage}</span>
										{:else}
											<span class="px-1.5 py-0.5 rounded bg-primary/10 text-primary">{m['topology.Sightings Local']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 text-xs text-text-muted font-mono">{sg.source}</td>
									<td class="px-3 py-2 font-mono text-xs">{sg.see_count}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{sg.first_seen}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{sg.last_seen}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-xs text-text-muted italic">{m['topology.Sightings Empty']()}</p>
			{/if}
		</div>
	{/if}

	<!-- L2 Neighbors (Bridge-MIB / LLDP adjacency): always shown so users know
	     this section exists; empty state explains how to populate it. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M9 6h6"/><path d="M6 9v6"/><path d="M18 9v6"/></svg>
				{m['topology.Neighbors']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Neighbors Desc']()}</p>
			{#if neighborsError}
				<div class="mb-3 px-4 py-2 bg-error/10 border border-error/30 rounded-lg text-sm text-error flex items-center justify-between gap-2">
					<span>{neighborsError}</span>
					<button class="btn btn-sm btn-ghost" onclick={fetchNeighbors}>{m['common.Retry']()}</button>
				</div>
			{:else if neighbors.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Neighbor Device']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col MAC']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Protocol']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Local Port']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Remote Port']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Neighbors Vantage']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each neighbors as nb}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 text-sm">
										{#if nb.neighbor_device_id}
											<a href={`/devices/detail/${nb.neighbor_device_id}`} class="text-primary hover:underline font-medium">
												{nb.neighbor_name ?? nb.neighbor_ip ?? nb.neighbor_mac}
											</a>
											{#if nb.neighbor_ip && nb.neighbor_name}
												<span class="block text-xs text-text-muted font-mono">{nb.neighbor_ip}</span>
											{/if}
											{#if nb.neighbor_type}
												<span class="ml-2 text-xs px-1.5 py-0.5 rounded bg-primary/10 text-primary">{nb.neighbor_type}</span>
											{/if}
										{:else}
											<span class="text-text-muted italic text-xs">{m['topology.Unidentified Neighbor']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{nb.neighbor_mac}</td>
									<td class="px-3 py-2">
										<span class="text-xs px-2 py-0.5 rounded-full font-mono {nb.protocol === 'LLDP' ? 'bg-blue-500/10 text-blue-400' : 'bg-emerald-500/10 text-emerald-400'}">{nb.protocol}</span>
									</td>
									<td class="px-3 py-2 font-mono text-xs text-text">{nb.local_port ?? '-'}</td>
									<td class="px-3 py-2 font-mono text-xs text-text">{nb.remote_port ?? '-'}</td>
									<td class="px-3 py-2 text-xs">
										{#if nb.agent_id}
											<span class="px-1.5 py-0.5 rounded bg-bg-hover text-text-muted font-mono" title={m['topology.Neighbors Vantage']()}>{nb.agent_id}</span>
										{:else}
											<span class="px-1.5 py-0.5 rounded bg-primary/10 text-primary">{m['topology.Sightings Local']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 text-xs text-text-muted">{formatTimestamp(nb.last_seen)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<!-- Empty state: explain how to populate, so the panel isn't a mystery. -->
				<div class="border border-dashed border-border rounded-lg p-4 text-center">
					<p class="text-sm text-text-muted">{m['topology.No Neighbors Yet']()}</p>
					<p class="text-xs text-text-muted mt-1">{m['topology.No Neighbors Hint']()}</p>
				</div>
			{/if}
		</div>
	{/if}

	<!-- TLS Certificates (host_tls_certs): per-port rows; click a row to open
	     the certificate Modal with the full chain + PEM. Always shown so users
	     know the section exists; empty state explains how to populate it. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>
				{m['certificates.Title']()}
				{#if tlsCerts.length > 0}
					<span class="text-xs text-text-muted font-normal ml-1">({tlsCerts.length})</span>
				{/if}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['certificates.NoCertificatesHint']()}</p>
			{#if tlsCertsError}
				<div class="mb-3 px-4 py-2 bg-error/10 border border-error/30 rounded-lg text-sm text-error flex items-center justify-between gap-2">
					<span>{tlsCertsError}</span>
					<button class="btn btn-sm btn-ghost" onclick={fetchTLSCerts}>{m['common.Retry']()}</button>
				</div>
			{:else if tlsCerts.length > 0}
				<div class="tls-cert-list">
					{#each tlsCerts as portCerts (portCerts.port)}
						<button
							type="button"
							class="tls-cert-row"
							data-status={certStatus(portCerts)}
							onclick={() => openCertModal(portCerts)}
							aria-label={m['certificates.ViewDetails']()}
						>
							<div class="tls-cert-port">
								<span class="tls-cert-port-num">:{portCerts.port}</span>
								{#if portCerts.tls_version}
									<span class="tls-cert-tls">{portCerts.tls_version}</span>
								{/if}
							</div>
							<div class="tls-cert-identity">
								{#if portCerts.error}
									<span class="tls-cert-cn text-text-muted italic">{m['certificates.CollectionError']()}</span>
								{:else if portCerts.leaf}
									<span class="tls-cert-cn">{portCerts.leaf.subject_cn || portCerts.leaf.subject}</span>
									<span class="tls-cert-issuer">{m['certificates.Issuer']()}: {portCerts.leaf.issuer_cn || portCerts.leaf.issuer_org}</span>
								{/if}
							</div>
							<div class="tls-cert-meta">
								{#if !portCerts.error && portCerts.leaf}
									<span class="tls-cert-day" data-status={certStatus(portCerts)}>
										{certDayShort(portCerts)}
									</span>
								{/if}
								{#if portCerts.leaf?.self_signed}
									<span class="tls-tag tls-tag-self">{m['certificates.SelfSigned']()}</span>
								{/if}
								{#if portCerts.trusted}
									<span class="tls-tag tls-tag-trusted">{m['certificates.Trusted']()}</span>
								{/if}
								<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-text-muted" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 18 6-6-6-6"/></svg>
							</div>
						</button>
					{/each}
				</div>
			{:else}
				<div class="border border-dashed border-border rounded-lg p-4 text-center">
					<p class="text-sm text-text-muted">{m['certificates.NoCertificates']()}</p>
				</div>
			{/if}
		</div>
	{/if}

	</div><!-- /network tabpanel -->
	{/if}<!-- /network tab -->

	<!-- ── SYSTEMS TAB ── -->
	{#if activeTab === 'systems'}
	<div id="tab-panel-systems" role="tabpanel" aria-labelledby="tab-btn-systems">

	<!-- Systems section header -->
	<div class="flex items-center justify-between mb-4 mt-8">
		<h3 class="text-lg font-semibold text-text">
			{m['systems.Systems']()} <span class="text-muted font-normal text-sm">({total})</span>
		</h3>
		<div class="flex gap-3">
			<select
				bind:value={categoryFilter}
				onchange={applyFilter}
				class="input"
			>
				<option value="">{m['systems.All Categories']()}</option>
				<option value="web_app">{m['systems.Web Application']()}</option>
				<option value="database">{m['systems.Database']()}</option>
				<option value="middleware">{m['systems.Middleware']()}</option>
				<option value="custom">{m['systems.Custom']()}</option>
			</select>
			<button
				onclick={openCreate}
				class="btn btn-primary"
			>
				+ {m['systems.Create System']()}
			</button>
		</div>
	</div>

	<!-- Systems-only error (device loaded OK but the systems fetch failed).
	     A device-level fetch failure is handled by the page-level guard above. -->
	{#if error}
		<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error" aria-live="polite">
			{error}
		</div>
	{/if}

	<!-- Loading skeleton -->
	{#if loading}
		<PageSkeleton type="table" />
{:else if systems.length === 0}
	<EmptyState
		icon={Monitor}
		title={m['systems.No Systems']()}
		description={m['systems.No Systems Desc']()}
	/>
	{:else}
		<!-- Card grid -->
		<div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
			{#each systems as system (system.id)}
				<SystemCard
					{system}
					onEdit={() => openEdit(system)}
					onDelete={() => { deleteTarget = system; deleteOpen = true; }}
				/>
			{/each}
		</div>

		<Pagination {total} {limit} {offset} onPageChange={(o) => { offset = o; fetchSystems(); }} />
	{/if}

	</div><!-- /systems tabpanel -->
	{/if}<!-- /systems tab -->

	<!-- ── HEARTBEAT TAB ── -->
	{#if activeTab === 'heartbeat'}
	<div id="tab-panel-heartbeat" role="tabpanel" aria-labelledby="tab-btn-heartbeat">

	<!-- Heartbeat Trend Section -->
	<div class="mt-10">
		<div class="flex items-center justify-between mb-4">
			<h3 class="text-lg font-semibold text-text">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-5 h-5 inline-block mr-1.5 text-primary align-text-bottom" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
				{m['heartbeat.Trend Title']()}
			</h3>
			<div class="flex items-center gap-2">
					<div class="relative">
						<button
							onclick={() => (heartbeatExportOpen = !heartbeatExportOpen)}
							aria-expanded={heartbeatExportOpen}
							aria-haspopup="menu"
							class="px-3 py-1.5 border border-border text-text-muted rounded-lg
								hover:border-primary hover:text-primary transition-colors text-xs"
						>
							{m['devices.Export']()}
						</button>
						{#if heartbeatExportOpen}
							<!-- svelte-ignore a11y_no_static_element_interactions a11y_click_events_have_key_events -->
							<div
								class="fixed inset-0 z-10"
								onclick={() => (heartbeatExportOpen = false)}
								role="presentation"
							></div>
							<div
								class="absolute right-0 top-full mt-1 bg-surface border border-border rounded-lg z-20 min-w-[100px]"
								style="box-shadow: var(--shadow-md);"
								role="menu"
							>
								<button
									onclick={() => { exportHeartbeatResults('csv'); heartbeatExportOpen = false; }}
									role="menuitem"
									class="w-full text-left px-3 py-1.5 text-xs text-text hover:bg-surface-2 rounded-t-lg">
									CSV
								</button>
								<button
									onclick={() => { exportHeartbeatResults('json'); heartbeatExportOpen = false; }}
									role="menuitem"
									class="w-full text-left px-3 py-1.5 text-xs text-text hover:bg-surface-2 rounded-b-lg">
									JSON
								</button>
							</div>
						{/if}
					</div>
				{#if heartbeatConfigError}
					<div class="px-4 py-2 bg-error/10 border border-error/30 rounded-lg text-sm text-error flex items-center justify-between gap-2">
						<span>{heartbeatConfigError}</span>
						<button class="btn btn-sm btn-ghost" onclick={fetchHeartbeatConfigs}>{m['common.Retry']()}</button>
					</div>
				{:else if !heartbeatConfigLoading && heartbeatConfigs.length === 0 && device?.ip_address}
					<button
						onclick={createDefaultHeartbeatConfig}
						disabled={creatingHeartbeat}
						class="btn btn-primary"
					>
						{creatingHeartbeat ? '...' : m['heartbeat.Create Config']()}
					</button>
				{/if}
			</div>
		</div>

		<!-- Heartbeat Configs (discovered by the scanner) -->
		{#if !heartbeatConfigLoading && heartbeatConfigs.length > 0}
			<div class="bg-surface border border-border rounded-xl p-4 mb-4">
				<div class="flex items-center justify-between mb-3">
					<div>
						<h4 class="text-sm font-semibold text-text">{m['heartbeat.Configs Title']()}</h4>
						<p class="text-xs text-muted mt-0.5">{m['heartbeat.Configs Desc']()}</p>
					</div>
					<span class="text-xs px-2 py-0.5 rounded-full bg-primary/10 text-primary font-medium">
						{heartbeatConfigs.length}
					</span>
				</div>
				<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
					{#each heartbeatConfigs as cfg}
						<div class="flex items-start gap-2 p-2.5 rounded-lg bg-bg/50 border border-border/60">
							<span class="shrink-0 mt-0.5 inline-flex items-center justify-center w-12 py-0.5 rounded text-[10px] font-bold uppercase tracking-wide
								{cfg.method === 'icmp' ? 'bg-accent/15 text-accent'
								: cfg.method === 'tcp' ? 'bg-primary/15 text-primary'
								: cfg.method === 'http' ? 'bg-success/15 text-success'
								: 'bg-accent-purple/15 text-accent-purple'}">
								{cfg.method}
							</span>
							<div class="min-w-0 flex-1">
								<div class="font-mono text-xs text-text truncate" title={cfg.target}>{cfg.target}</div>
								<div class="flex items-center gap-2 mt-0.5 text-[11px] text-muted">
									<span title={m['heartbeat.Uses Default']()}>{m['heartbeat.Interval']()}:
										{#if cfg.interval_seconds > 0}{cfg.interval_seconds}{m['heartbeat.Seconds Short']()}{:else}{m['heartbeat.Default Short']()}{/if}
									</span>
									<span>·</span>
									<span title={m['heartbeat.Uses Default']()}>{m['heartbeat.Timeout']()}:
										{#if cfg.timeout_seconds > 0}{cfg.timeout_seconds}{m['heartbeat.Seconds Short']()}{:else}{m['heartbeat.Default Short']()}{/if}
									</span>
									{#if cfg.enabled === 0}
										<span class="px-1 py-0 rounded bg-error/10 text-error font-medium">{m['heartbeat.Disabled Badge']()}</span>
									{/if}
								</div>
							</div>
							<div class="shrink-0 flex items-center gap-1 mt-0.5">
								<button
									type="button"
									onclick={() => openEditConfig(cfg)}
									class="p-1 rounded text-muted hover:text-primary hover:bg-primary/10 transition-colors"
									aria-label={m['heartbeat.Edit Config']()}
									title={m['heartbeat.Edit Config']()}
								>
									<svg xmlns="http://www.w3.org/2000/svg" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>
								</button>
								<button
									type="button"
									onclick={() => { deletingConfigId = cfg.id; heartbeatDeleteOpen = true; }}
									class="p-1 rounded text-muted hover:text-error hover:bg-error/10 transition-colors"
									aria-label={m['heartbeat.Delete Config']()}
									title={m['heartbeat.Delete Config']()}
								>
									<svg xmlns="http://www.w3.org/2000/svg" class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><line x1="10" y1="11" x2="10" y2="17"/><line x1="14" y1="11" x2="14" y2="17"/></svg>
								</button>
							</div>
						</div>
					{/each}
				</div>
			</div>
		{/if}

		<!-- Time range selector -->
		<div class="flex flex-wrap items-center gap-2 mb-4">
			{#each ['1h', '6h', '24h', '7d', '30d'] as preset}
				<button
					onclick={() => {
					trendPreset = preset;
					// #UI-dates: keep the custom-range inputs displaying the
					// active preset's window (re-apply seeds them too).
					const seed = defaultRange('datetime-local', presetWindowMs(preset));
					trendFrom = seed.from;
					trendTo = seed.to;
					fetchHeartbeatTrend();
				}}
					class="px-3 py-1.5 rounded-lg text-xs font-medium transition-colors
						{trendPreset === preset
							? 'bg-primary text-inverse'
							: 'bg-surface border border-border text-muted hover:text-text hover:border-primary'}"
				>
					{(m[`heartbeat.Last ${preset}` as keyof typeof m] as () => string)()}
				</button>
			{/each}
			<div class="flex items-center gap-2 ml-2">
				<input
					type="datetime-local"
					bind:value={trendFrom}
					class="input px-2 py-1.5 text-xs"
				/>
				<span class="text-muted text-xs">~</span>
				<input
					type="datetime-local"
					bind:value={trendTo}
					class="input px-2 py-1.5 text-xs"
				/>
				<button
					onclick={() => { trendPreset = 'custom'; fetchHeartbeatTrend(); }}
					disabled={!trendFrom || !trendTo}
					class="px-3 py-1.5 rounded-lg text-xs font-medium bg-surface border border-border text-muted
						hover:text-text hover:border-primary disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
				>
					{m['common.Filter']()}
				</button>
			</div>
		</div>

		<!-- Stats cards -->
		{#if trendStats}
			{const totalChecks = $derived(trendStats.success_count + trendStats.fail_count + trendStats.timeout_count)}
			{const successRate = $derived(totalChecks > 0 ? ((trendStats.success_count / totalChecks) * 100).toFixed(1) : '0.0')}
			<div class="grid grid-cols-3 gap-3 mb-4">
				<div class="trend-stat-card">
					<div class="trend-stat-label">{m['heartbeat.Avg Latency']()}</div>
					<div class="trend-stat-value" style="color: var(--color-primary)">
						{trendStats.avg_latency_ms.toFixed(1)}<span class="trend-stat-unit">{m['heartbeat.ms']()}</span>
					</div>
				</div>
				<div class="trend-stat-card">
					<div class="trend-stat-label">{m['heartbeat.Success Rate']()}</div>
					<div class="trend-stat-value" style="color: var(--color-success)">
						{successRate}<span class="trend-stat-unit">%</span>
					</div>
				</div>
				<div class="trend-stat-card">
					<div class="trend-stat-label">{m['heartbeat.Total Checks']()}</div>
					<div class="trend-stat-value" style="color: var(--color-text)">
						{totalChecks}
					</div>
				</div>
			</div>
		{/if}

		<!-- No config warning (suppressed when the config fetch itself failed;
		     otherwise a server error would masquerade as "no config" here too). -->
		{#if !heartbeatConfigLoading && !heartbeatConfigError && heartbeatConfigs.length === 0 && !trendLoading}
			<div class="mb-4 px-4 py-3 bg-warning/10 border border-warning/30 rounded-lg text-sm text-warning">
				{m['heartbeat.NoConfig']()}: {m['heartbeat.NoConfigDesc']()}
				{#if device?.ip_address}
					<button
						onclick={createDefaultHeartbeatConfig}
						disabled={creatingHeartbeat}
						class="ml-2 px-3 py-1 bg-primary text-inverse font-semibold rounded-lg
							hover:bg-primary-hover transition-colors text-xs disabled:opacity-50"
					>
						{creatingHeartbeat ? '...' : m['heartbeat.Create Config']()}
					</button>
				{/if}
			</div>
		{/if}

		<!-- Chart -->
		{#if trendError}
			<div class="mb-3 px-4 py-2 bg-error/10 border border-error/30 rounded-lg text-sm text-error flex items-center justify-between gap-2">
				<span>{trendError}</span>
				<button class="btn btn-sm btn-ghost" onclick={fetchHeartbeatTrend}>{m['common.Retry']()}</button>
			</div>
		{:else if trendLoading}
			<!-- Single chart: a table skeleton was misleading; use a chart-shaped rect. -->
			<div class="bg-surface border border-border rounded-xl p-4" role="status" aria-busy="true">
				<Skeleton variant="rect" width="100%" height="320px" />
			</div>
		{:else if Object.keys(trendOption).length > 0}
			<div class="bg-surface border border-border rounded-xl p-4">
				<Chart option={trendOption} height="320px" />
			</div>
		{:else}
			<EmptyState
				icon={BarChart3}
				title={m['heartbeat.No Data']()}
				description=""
			/>
		{/if}
	</div>

	</div><!-- /heartbeat tabpanel -->
	{/if}<!-- /heartbeat tab -->

	<!-- ── CONFIG HISTORY TAB (#137, device_configs) ── -->
	{#if activeTab === 'config'}
	<div id="tab-panel-config" role="tabpanel" aria-labelledby="tab-btn-config">
		<div class="scan-info-panel mt-4">
			<div class="flex items-center justify-between gap-3 mb-3">
				<h3 class="scan-info-title">
					<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><line x1="10" y1="9" x2="8" y2="9"/></svg>
					{m['devicedetail.Tab Config']()}
					{#if configs.length > 0}
						<span class="text-xs text-text-muted font-normal ml-1">({configs.length})</span>
					{/if}
				</h3>
				{#if canCompareConfigs}
					<button class="btn btn-sm btn-primary" onclick={compareConfigs}>
						{m['devicedetail.Config Compare']()}
					</button>
				{/if}
			</div>
			<p class="text-xs text-text-muted mb-3">
				{#if selectedConfigIds.length > 0 && !canCompareConfigs}
					{m['devicedetail.Config Select Two']()}
				{:else}
					{m['devicedetail.Config Empty']()}
				{/if}
			</p>

			{#if configsError}
				<div class="mb-3 px-4 py-2 bg-error/10 border border-error/30 rounded-lg text-sm text-error flex items-center justify-between gap-2">
					<span>{configsError}</span>
					<button class="btn btn-sm btn-ghost" onclick={fetchConfigs}>{m['common.Retry']()}</button>
				</div>
			{:else if configsLoading}
				<div class="space-y-2">
					<Skeleton variant="rect" height="3rem" count={3} />
				</div>
			{:else if configs.length > 0}
				<div class="config-list">
					{#each configs as c (c.id)}
						{const selected = $derived(selectedConfigIds.includes(c.id))}
						<div class="config-row" data-selected={selected}>
							<label class="config-check" title={m['devicedetail.Config Select Two']()}>
								<input
									type="checkbox"
									checked={selected}
									disabled={selectedConfigIds.length >= 2 && !selected}
									onchange={() => toggleConfigSelect(c.id)}
								/>
							</label>
							<button type="button" class="config-main" onclick={() => openConfigDetail(c.id)}>
								<div class="config-meta">
									<span class="config-fetched">{formatTimestamp(c.fetched_at)}</span>
									{#if c.protocol}
										<span class="config-proto">{c.protocol}</span>
									{/if}
									{#if c.has_diff}
										<span class="config-badge config-badge-changed">{m['devicedetail.Config Changed']()}</span>
									{:else}
										<span class="config-badge config-badge-unchanged">{m['devicedetail.Config Unchanged']()}</span>
									{/if}
								</div>
								<span class="config-hash text-text-muted">{c.config_hash.slice(0, 12)}</span>
							</button>
							<button type="button" class="config-view-btn" onclick={() => openConfigDetail(c.id)} aria-label={m['devicedetail.Config View']()}>
								{m['devicedetail.Config View']()}
							</button>
						</div>
					{/each}
				</div>
			{:else}
				<EmptyState
					icon={FileText}
					title={m['devicedetail.Config Empty']()}
					description=""
				/>
			{/if}
		</div>
	</div>
	{/if}<!-- /config tab -->
{/if}<!-- /page-level device-loading-or-error guard -->

</div><!-- /p-6 page wrapper -->

<!-- Create/Edit Modal -->
<Modal bind:open={formOpen} title={editingSystem ? m['systems.Edit System']() : m['systems.Create System']()} maxWidth="36rem" onClose={resetForm}>
	{#if formError}
		<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error">
			{formError}
		</div>
	{/if}

	<form onsubmit={handleSubmit} class="space-y-4">
		<!-- Name -->
		<div>
			<label for="sys-form-name" class="block text-xs text-muted mb-1">{m['systems.System Name']()} *</label>
			<input
				id="sys-form-name"
				bind:value={formName}
				required
				class="input"
			/>
		</div>

		<!-- Entry URL -->
		<div>
			<label for="sys-form-entry-url" class="block text-xs text-muted mb-1">{m['systems.Entry URL']()}</label>
			<input
				id="sys-form-entry-url"
				bind:value={formEntryUrl}
				type="url"
				placeholder="https://..."
				class="input"
			/>
		</div>

		<!-- Description -->
		<div>
			<label for="sys-form-desc" class="block text-xs text-muted mb-1">{m['systems.Description']()}</label>
			<textarea
				id="sys-form-desc"
				bind:value={formDescription}
				rows="2"
				class="input resize-y"
			></textarea>
		</div>

		<!-- Category -->
		<div>
			<label for="sys-form-category" class="block text-xs text-muted mb-1">{m['systems.Category']()}</label>
			<select
				id="sys-form-category"
				bind:value={formCategory}
				class="input"
			>
				<option value="web_app">{m['systems.Web Application']()}</option>
				<option value="database">{m['systems.Database']()}</option>
				<option value="middleware">{m['systems.Middleware']()}</option>
				<option value="custom">{m['systems.Custom']()}</option>
			</select>
		</div>

		<!-- Metrics URL -->
		<div>
			<label for="sys-form-metrics-url" class="block text-xs text-muted mb-1">{m['systems.Metrics URL']()}</label>
			<input
				id="sys-form-metrics-url"
				bind:value={formMetricsUrl}
				type="url"
				placeholder="https://..."
				class="input"
			/>
		</div>

		<!-- Metrics enabled -->
		<div class="flex items-center gap-2">
			<input
				type="checkbox"
				bind:checked={formMetricsEnabled}
				id="metrics-enabled"
				class="w-4 h-4 rounded border-border text-primary focus:ring-primary accent-primary"
			/>
			<label for="metrics-enabled" class="text-sm text-text">{m['systems.Enable Metrics']()}</label>
		</div>

		<!-- Tags -->
		<div>
			<label for="sys-form-tags" class="block text-xs text-muted mb-1">{m['systems.Tags']()}</label>
			<input
				id="sys-form-tags"
				bind:value={formTags}
				placeholder="monitoring,production"
				class="input"
			/>
		</div>

		<!-- Actions -->
		<div class="flex gap-3 pt-2">
			<button type="submit" disabled={formLoading}
				class="btn btn-primary">
				{formLoading ? '...' : m['common.Save']()}
			</button>
			<button type="button" onclick={() => { formOpen = false; resetForm(); }}
				class="px-6 py-2 border border-border text-muted rounded-lg
					hover:border-primary transition-colors text-sm">
				{m['common.Cancel']()}
			</button>
		</div>
	</form>
</Modal>

<!-- Delete confirmation -->
<ConfirmDialog
	bind:open={deleteOpen}
	title={m['systems.Delete System']()}
	message={`${m['common.Are you sure?']()} "${deleteTarget?.name ?? ''}"`}
	confirmLabel={m['common.Delete']()}
	confirmVariant="danger"
	onConfirm={confirmDelete}
	onCancel={() => { deleteTarget = null; }}
/>

<!-- Heartbeat config edit modal -->
<Modal
	open={editingConfig !== null}
	title={m['heartbeat.Edit Config']()}
	maxWidth="32rem"
	onClose={() => { editingConfig = null; }}
>
	{#if editingConfig}
		<form onsubmit={saveEditConfig} class="space-y-4">
			<!-- Method -->
			<div>
				<label for="hb-cfg-method" class="block text-xs text-muted mb-1">{m['heartbeat.Method']()}</label>
				<select id="hb-cfg-method" bind:value={editingConfig.method} class="input">
					<option value="icmp">icmp</option>
					<option value="tcp">tcp</option>
					<option value="http">http</option>
					<option value="snmp">snmp</option>
				</select>
			</div>

			<!-- Target -->
			<div>
				<label for="hb-cfg-target" class="block text-xs text-muted mb-1">{m['heartbeat.Target']()}</label>
				<input id="hb-cfg-target" bind:value={editingConfig.target} required class="input" />
			</div>

			<!-- Interval seconds -->
			<div>
				<label for="hb-cfg-interval" class="block text-xs text-muted mb-1">{m['heartbeat.Interval Seconds']()}</label>
				<input id="hb-cfg-interval" type="number" min="1" bind:value={editingConfig.interval_seconds} required class="input" />
			</div>

			<!-- Timeout seconds -->
			<div>
				<label for="hb-cfg-timeout" class="block text-xs text-muted mb-1">{m['heartbeat.Timeout Seconds']()}</label>
				<input id="hb-cfg-timeout" type="number" min="1" bind:value={editingConfig.timeout_seconds} required class="input" />
			</div>

			<!-- Enabled -->
			<div class="flex items-center gap-2">
				<input
					type="checkbox"
					checked={editingConfig.enabled !== 0}
					onchange={(e) => { editingConfig!.enabled = e.currentTarget.checked ? 1 : 0; }}
					id="config-enabled"
					class="w-4 h-4 rounded border-border text-primary focus:ring-primary accent-primary"
				/>
				<label for="config-enabled" class="text-sm text-text">{m['heartbeat.Enabled Toggle']()}</label>
			</div>

			<!-- Actions -->
			<div class="flex gap-3 pt-2">
				<button type="submit" disabled={editConfigLoading} class="btn btn-primary">
					{editConfigLoading ? '...' : m['common.Save']()}
				</button>
				<button type="button" onclick={() => { editingConfig = null; }}
					class="px-6 py-2 border border-border text-muted rounded-lg
						hover:border-primary transition-colors text-sm">
					{m['common.Cancel']()}
				</button>
			</div>
		</form>
	{/if}
</Modal>

<!-- Heartbeat config delete confirmation -->
<ConfirmDialog
	bind:open={heartbeatDeleteOpen}
	title={m['heartbeat.Delete Config']()}
	message={m['heartbeat.Delete Confirm']()}
	confirmLabel={m['common.Delete']()}
	confirmVariant="danger"
	onConfirm={() => {
		if (deletingConfigId !== null) {
			const cfg = heartbeatConfigs.find((c) => c.id === deletingConfigId);
			if (cfg) return deleteConfig(cfg);
		}
	}}
	onCancel={() => { deletingConfigId = null; }}
/>

<!-- TLS certificate Modal: full chain + PEM for the selected port. -->
<CertificateModal
	bind:open={certModalOpen}
	portCerts={certModalPort}
	onClose={() => { certModalPort = null; }}
/>

<!-- Config version detail Modal (#137): full config_text + diff vs predecessor. -->
<Modal
	bind:open={configDetailOpen}
	title={configDetail ? `${m['devicedetail.Config View']()} · ${formatTimestamp(configDetail.fetched_at)}` : m['devicedetail.Config View']()}
	maxWidth="48rem"
	onClose={() => { configDetail = null; }}
>
	{#if configDetailLoading || !configDetail}
		<div class="space-y-2"><Skeleton variant="text" count={6} /></div>
	{:else}
		{#if configDetail.diff_from_prev}
			<h4 class="text-xs font-semibold text-text-muted uppercase tracking-wide mt-1 mb-1">
				{m['devicedetail.Config Diff Prev']()}
			</h4>
			<pre class="diff-view mb-3">{#each configDetail.diff_from_prev.split('\n') as line}<span class={diffLineClass(line)}>{line}</span>{'\n'}{/each}</pre>
		{:else}
			<p class="text-xs text-text-muted mb-3">{m['devicedetail.Config No Diff Prev']()}</p>
		{/if}
		<pre class="config-text-view">{configDetail.config_text}</pre>
	{/if}
</Modal>

<!-- Device metrics charts: node_exporter panels from the configured
     remote TSDB, rendered only when the metrics source is enabled. Sits after
     the inventory sections, before the modals. -->
{#if device}
	<div class="scan-info-panel mt-4">
		<h3 class="scan-info-title">
			<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="m7 9 3 3 3-3 3 5"/></svg>
			{m['deviceMetrics.Title']()}
		</h3>
		<p class="text-xs text-text-muted mb-3">{m['deviceMetrics.Desc']()}</p>
		<DeviceMetricsSection deviceId={deviceId} />
	</div>
{/if}

<!-- Config two-version compare Modal (#137): unified diff from /configs/diff. -->
<Modal
	bind:open={configDiffOpen}
	title={m['devicedetail.Config Compare Title']()}
	maxWidth="48rem"
	onClose={() => { configDiff = null; }}
>
	{#if configDiffLoading || !configDiff}
		<div class="space-y-2"><Skeleton variant="text" count={6} /></div>
	{:else if configDiff.diff}
		<pre class="diff-view">{#each configDiff.diff.split('\n') as line}<span class={diffLineClass(line)}>{line}</span>{'\n'}{/each}</pre>
	{:else}
		<p class="text-sm text-text-muted">{m['devicedetail.Config Identical']()}</p>
	{/if}
</Modal>

<!-- Device edit (shared form with the list page) + delete. Header buttons (#57). -->
<Modal bind:open={wakeModalOpen} title={m['wake.Confirm Title']()} maxWidth="30rem">
	{#if wake}
		<p class="text-sm text-muted mb-4">
			{m['wake.Confirm Body']({ mac: wake.config.mac_override || device?.mac_address || '—', sender: wakeSenderLabel(wake) })}
		</p>
		<div class="flex justify-end gap-2">
			<button class="btn btn-secondary text-sm" onclick={() => (wakeModalOpen = false)}>{m['common.Cancel']()}</button>
			<LoadingButton loading={wakeSubmitting} label={m['wake.Wake Now']()} onclick={confirmWake} />
		</div>
	{/if}
</Modal>

<Modal bind:open={wakeHistoryOpen} title={m['wake.History']()} maxWidth="52rem">
	{#if wakeAttempts.length === 0}
		<p class="text-sm text-muted">{m['wake.No History']()}</p>
	{:else}
		<div class="overflow-auto max-h-[60vh]">
			<table class="w-full text-sm">
				<thead>
					<tr class="text-left text-muted">
						<th class="py-2 pr-3">{m['wake.Sent At']()}</th>
						<th class="py-2 pr-3">{m['wake.Last Status']()}</th>
						<th class="py-2 pr-3">{m['wake.Sender']()}</th>
						<th class="py-2 pr-3">MAC</th>
						<th class="py-2 pr-3">IP</th>
						<th class="py-2">{m['wake.Time To Online Col']()}</th>
					</tr>
				</thead>
				<tbody>
					{#each wakeAttempts as a (a.id)}
						<tr class="border-t border-border">
							<td class="py-2 pr-3 whitespace-nowrap">{formatTimestamp(a.created_at)}</td>
							<td class="py-2 pr-3"><span class="badge {wakeStatusClass(a.status)}">{wakeStatusLabel(a.status)}</span></td>
							<td class="py-2 pr-3">{wakeSenderLabel(a)}</td>
							<td class="py-2 pr-3 font-mono text-xs">{a.mac || '—'}</td>
							<td class="py-2 pr-3 font-mono text-xs">{a.ip || '—'}</td>
							<td class="py-2 text-muted">{wakeTimeToOnline(a) ?? '—'}</td>
						</tr>
						{#if a.error}
							<tr><td colspan="6" class="pb-2 text-xs text-error">{a.error}</td></tr>
						{/if}
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</Modal>

<Modal bind:open={wakeSettingsOpen} title={m['wake.Settings']()} maxWidth="30rem">
	<div class="space-y-4">
		<label class="flex items-center gap-2 text-sm">
			<input type="checkbox" bind:checked={wakeEnabled} />
			<span>{m['wake.Device Enabled']()}</span>
		</label>
		<div>
			<label class="block text-sm font-medium mb-1" for="wake-mac">{m['wake.MAC Override']()}</label>
			<input id="wake-mac" class="input w-full font-mono text-sm" bind:value={wakeMacOverride} placeholder={device?.mac_address || 'aa:bb:cc:dd:ee:ff'} />
			<p class="text-xs text-muted mt-1">{m['wake.MAC Hint']()}</p>
		</div>
		<div>
			<label class="block text-sm font-medium mb-1" for="wake-broadcast">{m['wake.Broadcast Override']()}</label>
			<input id="wake-broadcast" class="input w-full font-mono text-sm" bind:value={wakeBroadcastOverride} placeholder="192.168.1.255" />
			<p class="text-xs text-muted mt-1">{m['wake.Broadcast Hint']()}</p>
		</div>
		<div>
			<label class="block text-sm font-medium mb-1" for="wake-port">{m['wake.Port']()}</label>
			<input id="wake-port" type="number" min="1" max="65535" class="input w-32" bind:value={wakePort} />
		</div>
		<div class="flex justify-end gap-2 pt-2">
			<button class="btn btn-secondary text-sm" onclick={() => (wakeSettingsOpen = false)}>{m['common.Cancel']()}</button>
			<LoadingButton loading={wakeSettingsSaving} label={m['wake.Save']()} onclick={saveWakeSettings} />
		</div>
	</div>
</Modal>

<DeviceEditModal bind:open={editOpen} device={device} onSaved={fetchDevice} />
<ConfirmDialog
	bind:open={deviceDeleteOpen}
	title={m['devices.Delete Device']()}
	message={`${m['common.Are you sure?']()} "${device?.name ?? ''}"`}
	confirmLabel={m['common.Delete']()}
	confirmVariant="danger"
	onConfirm={confirmDeviceDelete}
/>

<style>
	/* Health summary banner: rolls up status + heartbeat + cert expiry. */
	.health-banner {
		display: grid;
		grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
		gap: 1rem;
		padding: 0.875rem 1.25rem;
		background: var(--color-surface);
		border: 1px solid var(--color-border);
		border-radius: 0.75rem;
	}
	.health-item {
		display: flex;
		flex-direction: column;
		gap: 0.25rem;
		min-width: 0;
	}
	.health-label {
		font-size: 0.7rem;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--color-text-muted);
		font-weight: 600;
	}
	.health-value {
		font-size: 0.95rem;
		color: var(--color-text);
		display: flex;
		align-items: center;
		gap: 0.4rem;
	}

	/* Sticky in-page tab bar. */
	.tab-bar {
		position: sticky;
		top: 0;
		z-index: 20;
		display: flex;
		gap: 0.25rem;
		padding: 0.5rem 0;
		margin-top: 1rem;
		margin-bottom: 0.5rem;
		background: var(--color-bg);
		border-bottom: 1px solid var(--color-border);
		overflow-x: auto;
	}
	.tab-btn {
		padding: 0.5rem 0.875rem;
		font-size: 0.875rem;
		font-weight: 500;
		color: var(--color-text-muted);
		background: transparent;
		border: none;
		border-bottom: 2px solid transparent;
		white-space: nowrap;
		cursor: pointer;
		transition: color 0.15s ease, border-color 0.15s ease;
	}
	.tab-btn:hover {
		color: var(--color-text);
	}
	.tab-btn-active {
		color: var(--color-primary);
		border-bottom-color: var(--color-primary);
	}
	.tab-btn:focus-visible {
		outline: 2px solid var(--color-primary);
		outline-offset: 2px;
		border-radius: var(--radius-sm);
	}

	.device-info-header {
		display: flex;
		flex-direction: column;
		gap: 0.5rem;
		padding: 1rem 1.25rem;
		background: var(--color-surface);
		border: 1px solid var(--color-border);
		border-radius: 0.75rem;
	}

	@media (max-width: 480px) {
		.device-info-header {
			padding: 0.75rem;
		}
	}

	.device-meta {
		display: flex;
		flex-wrap: wrap;
		gap: 1rem;
		padding-left: 1.5rem;
	}

	@media (max-width: 480px) {
		.device-meta {
			gap: 0.5rem;
			padding-left: 1.25rem;
		}
	}

	.device-meta-item {
		display: flex;
		align-items: center;
		gap: 0.375rem;
		font-size: 0.8125rem;
		color: var(--color-text-muted);
	}

	.trend-stat-card {
		padding: 0.75rem 1rem;
		background: var(--color-surface);
		border: 1px solid var(--color-border);
		border-radius: 0.625rem;
	}

	.trend-stat-label {
		font-size: 0.6875rem;
		color: var(--color-text-muted);
		text-transform: uppercase;
		letter-spacing: 0.05em;
		margin-bottom: 0.25rem;
	}

	.trend-stat-value {
		font-size: 1.375rem;
		font-weight: 700;
		font-family: var(--font-mono);
		line-height: 1.2;
	}

	.trend-stat-unit {
		font-size: 0.6875rem;
		font-weight: 400;
		margin-left: 0.25rem;
		opacity: 0.6;
	}

	@media (max-width: 640px) {
		.trend-stat-value {
			font-size: 1.125rem;
		}
	}
	.scan-info-panel {
		padding: 1rem 1.25rem;
		background: var(--color-surface);
		border: 1px solid var(--color-border);
		border-radius: 0.75rem;
	}

	.scan-info-title {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		font-size: 0.9375rem;
		font-weight: 600;
		color: var(--color-text);
		margin: 0 0 0.75rem;
	}

	.scan-info-grid {
		display: flex;
		flex-direction: column;
		gap: 0.625rem;
	}

	.scan-info-field {
		display: flex;
		flex-direction: column;
		gap: 0.125rem;
	}

	.scan-info-label {
		font-size: 0.6875rem;
		color: var(--color-text-muted);
		text-transform: uppercase;
		letter-spacing: 0.05em;
	}

	.scan-info-value {
		font-size: 0.8125rem;
		color: var(--color-text);
	}

	.scan-info-source-badge {
		display: inline-block;
		width: fit-content;
		padding: 0.125rem 0.5rem;
		font-size: 0.75rem;
		font-weight: 500;
		border-radius: 9999px;
	}

	.scan-source-scanner {
		background: rgba(16, 185, 129, 0.15);
		color: var(--color-success);
	}

	.scan-source-manual {
		background: rgba(129, 140, 248, 0.15);
		color: var(--color-accent);
	}

	.service-badge {
		display: inline-block;
		padding: 0.0625rem 0.5rem;
		font-size: 0.6875rem;
		font-weight: 500;
		border-radius: 9999px;
		background: rgba(99, 102, 241, 0.12);
		color: var(--color-accent);
		border: 1px solid rgba(99, 102, 241, 0.2);
	}

	/* TLS certificate sub-panel: one clickable row per port. */
	.tls-cert-list {
		display: flex;
		flex-direction: column;
		gap: 0.375rem;
	}
	.tls-cert-row {
		display: flex;
		align-items: center;
		gap: 0.875rem;
		width: 100%;
		padding: 0.625rem 0.75rem;
		border: 1px solid var(--color-border);
		border-left-width: 3px;
		border-radius: var(--radius-sm);
		cursor: pointer;
		transition: background 0.15s ease, border-color 0.15s ease;
		background: var(--color-surface);
		/* <button> reset so it renders like the old <div> (full width, left-aligned,
		   inherits text color/font: button defaults to centered/its own font). */
		text-align: left;
		font: inherit;
		color: inherit;
	}
	.tls-cert-row:hover {
		background: var(--color-surface-2);
		border-color: var(--color-primary);
	}
	.tls-cert-row:focus-visible {
		outline: 2px solid var(--color-primary);
		outline-offset: 1px;
	}
	/* Left-border color signals the cert status at a glance. */
	.tls-cert-row[data-status='valid'] { border-left-color: var(--color-success); }
	.tls-cert-row[data-status='expiring'] { border-left-color: var(--color-warning); }
	.tls-cert-row[data-status='expired'],
	.tls-cert-row[data-status='error'] { border-left-color: var(--color-error); }

	.tls-cert-port {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: 0.125rem;
		min-width: 3.5rem;
		flex-shrink: 0;
	}
	.tls-cert-port-num {
		font-family: var(--font-mono, monospace);
		font-size: 0.875rem;
		font-weight: 600;
		color: var(--color-text);
	}
	.tls-cert-tls {
		font-size: 0.625rem;
		font-family: var(--font-mono, monospace);
		color: var(--color-text-muted);
	}

	.tls-cert-identity {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 0.125rem;
	}
	.tls-cert-cn {
		font-size: 0.8125rem;
		font-weight: 500;
		color: var(--color-text);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.tls-cert-issuer {
		font-size: 0.6875rem;
		color: var(--color-text-muted);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.tls-cert-meta {
		display: flex;
		align-items: center;
		gap: 0.375rem;
		flex-shrink: 0;
	}
	.tls-cert-day {
		font-size: 0.6875rem;
		font-weight: 600;
		font-family: var(--font-mono, monospace);
		padding: 0.125rem 0.4375rem;
		border-radius: var(--radius-sm);
	}
	.tls-cert-day[data-status='valid'] {
		background: color-mix(in srgb, var(--color-success) 14%, transparent);
		color: var(--color-success);
	}
	.tls-cert-day[data-status='expiring'] {
		background: color-mix(in srgb, var(--color-warning) 14%, transparent);
		color: var(--color-warning);
	}
	.tls-cert-day[data-status='expired'],
	.tls-cert-day[data-status='error'] {
		background: color-mix(in srgb, var(--color-error) 14%, transparent);
		color: var(--color-error);
	}
	.tls-tag {
		font-size: 0.625rem;
		font-weight: 600;
		text-transform: uppercase;
		letter-spacing: 0.02em;
		padding: 0.125rem 0.4375rem;
		border-radius: 9999px;
	}
	.tls-tag-self {
		background: color-mix(in srgb, var(--color-warning) 16%, transparent);
		color: var(--color-warning);
	}
	.tls-tag-trusted {
		background: color-mix(in srgb, var(--color-success) 16%, transparent);
		color: var(--color-success);
	}

	/* --- Config History (#137) --- */
	.config-list {
		display: flex;
		flex-direction: column;
		gap: 0.5rem;
	}
	.config-row {
		display: flex;
		align-items: center;
		gap: 0.75rem;
		padding: 0.5rem 0.75rem;
		border: 1px solid var(--color-border);
		border-radius: 0.5rem;
		background: var(--color-surface);
	}
	.config-row[data-selected='true'] {
		border-color: var(--color-primary);
		background: color-mix(in srgb, var(--color-primary) 8%, var(--color-surface));
	}
	.config-check {
		display: flex;
		align-items: center;
		cursor: pointer;
	}
	.config-main {
		flex: 1;
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: 0.15rem;
		text-align: left;
		background: transparent;
		border: none;
		cursor: pointer;
		padding: 0;
	}
	.config-meta {
		display: flex;
		align-items: center;
		gap: 0.5rem;
		flex-wrap: wrap;
	}
	.config-fetched {
		font-size: 0.875rem;
		font-weight: 500;
	}
	.config-proto {
		font-size: 0.7rem;
		padding: 0.05rem 0.4rem;
		border-radius: 0.3rem;
		background: var(--color-surface-2, color-mix(in srgb, var(--color-text) 8%, transparent));
		color: var(--color-text-muted);
	}
	.config-badge {
		font-size: 0.7rem;
		padding: 0.05rem 0.4rem;
		border-radius: 0.3rem;
	}
	.config-badge-changed {
		background: color-mix(in srgb, var(--color-warning) 18%, transparent);
		color: var(--color-warning);
	}
	.config-badge-unchanged {
		background: color-mix(in srgb, var(--color-text) 8%, transparent);
		color: var(--color-text-muted);
	}
	.config-hash {
		font-size: 0.7rem;
		font-family: var(--font-mono, monospace);
	}
	.config-view-btn {
		font-size: 0.75rem;
		padding: 0.25rem 0.6rem;
		border-radius: 0.375rem;
		border: 1px solid var(--color-border);
		background: transparent;
		color: var(--color-text);
		cursor: pointer;
		white-space: nowrap;
	}
	.config-view-btn:hover {
		background: var(--color-surface-2, color-mix(in srgb, var(--color-text) 6%, transparent));
	}

	/* Unified-diff renderer (config detail + compare Modals). Hand-rolled: no
	   diff-rendering dependency; lines are colored by their first char. */
	.diff-view,
	.config-text-view {
		margin: 0;
		padding: 0.75rem;
		max-height: 60vh;
		overflow: auto;
		background: var(--color-surface-2, color-mix(in srgb, var(--color-text) 5%, transparent));
		border: 1px solid var(--color-border);
		border-radius: 0.5rem;
		font-family: var(--font-mono, ui-monospace, monospace);
		font-size: 0.78rem;
		line-height: 1.5;
		white-space: pre;
		tab-size: 4;
	}
	.diff-view span {
		display: block;
		white-space: pre-wrap;
		word-break: break-word;
	}
	.diff-view .diff-add {
		background: color-mix(in srgb, var(--color-success) 14%, transparent);
		color: var(--color-success);
	}
	.diff-view .diff-del {
		background: color-mix(in srgb, var(--color-error) 14%, transparent);
		color: var(--color-error);
	}
	.diff-view .diff-hunk {
		color: var(--color-primary);
		font-weight: 600;
	}
	.diff-view .diff-meta {
		color: var(--color-text-muted);
		font-weight: 600;
	}
	.diff-view .diff-ctx {
		color: var(--color-text);
	}

</style>
