<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later; see LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate; see
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { auth } from '#lib/stores/auth.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { onMount, onDestroy } from 'svelte';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import {
		html,
		escapeAttr,
		escapeHtml,
		formatClockTime,
		formatDateTime as formatTime,
		formatShortDate
	} from '#lib/utils/index.ts';
	import { probeTargetSchema, validateField, validateForm } from '#lib/utils/validation.ts';
	import { addToast } from '#lib/stores/toast.ts';

	import Modal from '#lib/components/Modal.svelte';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import EpisodeDetail from '#lib/components/EpisodeDetail.svelte';
	import DataTable from '#lib/components/DataTable.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import CertificateModal from '#lib/components/CertificateModal.svelte';
	import Chart from '#lib/components/Chart.svelte';
	import type { EChartsOption } from '#lib/charts/echarts.ts';
	import { Activity as ActivityIcon, ChevronDown, Info, Search } from '@lucide/svelte';

	import type {
		ProbeTarget,
		ProbeTargetListResponse,
		ProbeResult,
		ProbeResultListResponse,
		ProbeTriggerResponse,
		ProbeVantageLatest,
		ProbeOptions,
		ProbeQualityReport,
		ProbeQualityCategory,
		ProbeQualityGroup,
	ProbeQualityTarget,
		ProbeQualityVantage,
		ProbeQualityTrack,
		ProbeMatrixReport,
		ProbeMatrixCell,
		ProbeQualityHistoryReport,
		ProbeQualityHistoryGroup,
		ProbeQualityHistorySeries,
		ProbeEgressVantage,
		ProbePathSample,
		ProbeQualityEpisode,
		ProbePhaseRow,
		TLSPortCerts,
		DeviceCertificatesResponse,
		Network
	} from '#lib/types/index.ts';
	import { certDayDelta } from '#lib/utils/certs.ts';
	import { probeCategory, PROBE_CATEGORIES } from '#lib/utils/probes.ts';
	import type { ProbeCategory } from '#lib/utils/probes.ts';
	import {
		PHASE_STAGES,
		hasPhaseData,
		phaseTracks,
		stageData,
		ttlData
	} from '#lib/probePhases.ts';
	import {
		type HealthKey,
		type PathGroupRow,
		episodeAxisTicks,
		episodeBars,
		groupPathsByTarget,
		healthSegments,
		latencyHeat
	} from '#lib/utils/probeOverview.ts';

	// --- State ---
	let targets = $state<ProbeTarget[]>([]);
	let loading = $state(true);
	let error = $state('');
	// Registered agent ids (networks.agent_id): options for the vantage
	// selector (#277). Fetched best-effort; empty = center-only deployment.
	let agentIds = $state<string[]>([]);
	// Leaf-cert expiry per target id (for the table's certificate badge). Fetched
	// from /certificates after each list refresh: only tls/http targets have any.
	let certExpiry = $state<Record<number, string>>({});

	// --- Batch operations (#276): multi-select + toolbar actions -------------
	let selectedIds = $state<Set<number>>(new Set());
	let batchBusy = $state(false);

	function toggleSelected(id: number) {
		const next = new Set(selectedIds);
		if (next.has(id)) next.delete(id);
		else next.add(id);
		selectedIds = next;
	}

	// Per-section select-all (#613): each category header's checkbox works on
	// that section's visible rows only; the global batch toolbar above keeps
	// operating on the combined selection across sections.
	function sectionAllSelected(sec: CategorySection): boolean {
		return sec.rows.length > 0 && sec.rows.every((t) => selectedIds.has(t.id));
	}

	function toggleSelectSection(sec: CategorySection) {
		const ids = sec.rows.map((t) => t.id);
		if (ids.length === 0) return;
		const clear = ids.every((id) => selectedIds.has(id));
		const next = new Set(selectedIds);
		for (const id of ids) {
			if (clear) next.delete(id);
			else next.add(id);
		}
		selectedIds = next;
	}

	async function runBatch(op: (t: ProbeTarget) => Promise<unknown>, label: string) {
		const list = targets.filter((t) => selectedIds.has(t.id));
		if (list.length === 0) return;
		batchBusy = true;
		let ok = 0;
		await Promise.all(
			list.map(async (t) => {
				try {
					await op(t);
					ok++;
				} catch (err) {
					addToast('error', `${t.name}: ${getErrorMessage(err)}`);
				}
			})
		);
		batchBusy = false;
		selectedIds = new Set();
		addToast(ok === list.length ? 'success' : 'warning', `${label}: ${ok}/${list.length}`);
		fetchTargets();
	}

	const batchEnable = () => runBatch((t) => api.put(`/probe-targets/${t.id}`, { enabled: true }), m['probes.Batch Enable']());
	const batchDisable = () => runBatch((t) => api.put(`/probe-targets/${t.id}`, { enabled: false }), m['probes.Batch Disable']());

	function batchInterval() {
		const v = prompt(m['probes.Batch Interval Prompt'](), '60');
		const n = Number(v);
		if (!v || !Number.isFinite(n) || n < 10 || n > 86400) {
			if (v !== null) addToast('error', m['probes.Batch Interval Invalid']());
			return;
		}
		runBatch((t) => api.put(`/probe-targets/${t.id}`, { interval_seconds: n }), `${m['probes.Batch Interval']()}=${n}s`);
	}

	function batchDelete() {
		if (!confirm(m['probes.Batch Delete Confirm']({ count: selectedIds.size }))) return;
		runBatch((t) => api.delete(`/probe-targets/${t.id}`), m['common.Delete']());
	}

	// All selectable modules (#605 adds dns). Drives the create/edit form's
	// module select.
	type ProbeModule = 'http' | 'tls' | 'tcp' | 'icmp' | 'dns';
	// A target's effective latest outcome: the newest row across vantage
	// tracks when any exist (agent-vantage plans never write last_*), else the
	// denormalized center fields. Ties on checked_at prefer the center track.
	function latestOverall(t: ProbeTarget): { status: string; latency_ms: number } | null {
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
	// --- Health-first redesign: problem rank + overview derivations ----------
	// A target's problem rank uses the SAME latestOverall the section summary
	// counts (fail < timeout < success < no data), so the health bar, the
	// "problems only" filter, the failing-first sort and the ok/failing counts
	// can never disagree about a row. Never-run rows rank last, not as failing.
	function problemRank(t: ProbeTarget): number {
		const latest = latestOverall(t);
		if (!latest) return 3;
		if (latest.status === 'fail') return 0;
		if (latest.status === 'timeout') return 1;
		return 2;
	}
	// "Failing" counts ENABLED targets only: a parked target's last result is
	// stale by definition, and counting it made the headline claim problems
	// the visible (enabled) board didn't show (#UI-probe-summary).
	const failingTargets = $derived(targets.filter((t) => t.enabled && problemRank(t) <= 1));
	const pausedCount = $derived(targets.filter((t) => !t.enabled).length);
	// Failing breakdown by module ("http 2 · dns 1") — the one number the
	// removed module overview cards carried that still matters for discovery.
	const failingByModule = $derived.by(() => {
		const parts: string[] = [];
		for (const mod of ['http', 'tls', 'tcp', 'icmp', 'dns'] as const) {
			const n = failingTargets.filter((t) => t.module === mod).length;
			if (n > 0) parts.push(`${mod} ${n}`);
		}
		return parts;
	});
	// Stacked health bar (#UI-declutter): proportions speak faster than the
	// "68 of 113" line. fail vs timeout split comes from the latest statuses;
	// enabled targets with no result yet are "nodata".
	const healthStack = $derived.by(() => {
		const counts: Record<HealthKey, number> = { ok: 0, fail: 0, timeout: 0, nodata: 0, paused: 0 };
		for (const t of targets) {
			if (!t.enabled) {
				counts.paused++;
				continue;
			}
			const latest = latestOverall(t);
			if (!latest) counts.nodata++;
			else if (latest.status === 'success') counts.ok++;
			else if (latest.status === 'timeout') counts.timeout++;
			else counts.fail++;
		}
		return healthSegments(counts);
	});
	const healthSegCls: Record<HealthKey, string> = {
		ok: 'bg-success',
		fail: 'bg-error',
		timeout: 'bg-warning',
		nodata: 'bg-border',
		paused: 'bg-surface-2 border-r border-border'
	};
	function healthSegTitle(key: HealthKey, count: number): string {
		switch (key) {
			case 'ok':
				return m['probes.Health Ok']({ count });
			case 'fail':
				return m['probes.Health Fail']({ count });
			case 'timeout':
				return m['probes.Health Timeout']({ count });
			case 'nodata':
				return m['probes.Health Nodata']({ count });
			default:
				return m['probes.Overview Paused']({ count });
		}
	}

	// --- Category sections (#613): the list groups into three collapsible
	// sections in a fixed order — LAN (device-bound / auto targets), external
	// business (manual, unbound), egress quality (source=system matrix). The
	// derivation lives in #lib/utils/probes.ts so it stays aligned with the
	// backend's TargetCategory.
	interface CategorySection {
		key: ProbeCategory;
		label: string;
		// Rows visible in this section after the page-level search; the
		// summary always describes the WHOLE category so a filter can't mask
		// its health. ok/bad count ENABLED rows only (a parked row's stale
		// last result is not a live problem); paused is reported separately.
		rows: ProbeTarget[];
		summary: { enabled: number; ok: number; bad: number; paused: number };
	}

	// One page-level search box (replaces the single table's built-in one):
	// it applies within every section; a section with no match hides itself.
	// Two pill filters ride next to it: "problems only" (any failing/timeout
	// row) and "cert expiring" — with either active a section hides itself
	// exactly like a search miss (the health bar's blocks toggle the same
	// state, so there is one filter model).
	let searchQuery = $state('');
	let problemFilter = $state(false);
	let certFilter = $state(false);
	// Disabled targets are hidden by default (#UI-declutter): 60 paused rows
	// of a 113-target board were pure noise. Any explicit intent (search,
	// problem/cert pills) overrides the hide so a deliberate lookup still
	// finds them.
	let showDisabled = $state(false);
	const filterActive = $derived(problemFilter || certFilter);

	function matchesSearch(t: ProbeTarget): boolean {
		if (!searchQuery) return true;
		const q = searchQuery.toLowerCase();
		return t.name.toLowerCase().includes(q) || t.target.toLowerCase().includes(q);
	}

	function categoryLabel(key: ProbeCategory): string {
		switch (key) {
			case 'lan':
				return m['probes.Category LAN']();
			case 'external':
				return m['probes.Category External']();
			default:
				return m['probes.Category Quality']();
		}
	}

	function categoryEmptyHint(key: ProbeCategory): string {
		switch (key) {
			case 'lan':
				return m['probes.Section Empty LAN']();
			case 'external':
				return m['probes.Section Empty External']();
			default:
				return m['probes.Section Empty Quality']();
		}
	}

	// --- Empty-state actions: the section hints used to point at config-file
	// keys with no web path; now the empty state IS the control. The autogen
	// sweep runs one reconcile immediately; the quality enable flips the
	// settings-center switch (admin) which reseeds the matrix on the server.
	let sweepRunning = $state(false);
	let qualityEnabling = $state(false);
	let isAdmin = $derived($auth.user?.role === 'admin');

	async function runAutogenSweep() {
		sweepRunning = true;
		try {
			const res = await api.post<{ created: number; enabled: number; disabled: number }>(
				'/probe-targets/autogen-sweep',
				{}
			);
			addToast(
				'success',
				m['probes.Autogen Sweep Done']({
					created: res.created,
					enabled: res.enabled,
					disabled: res.disabled
				})
			);
			await fetchTargets();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			sweepRunning = false;
		}
	}

	async function enableQualityMatrix() {
		qualityEnabling = true;
		try {
			await api.put('/settings/probes', { quality: { enabled: true } });
			addToast('success', m['probes.Quality Enabled Toast']());
			await fetchTargets();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			qualityEnabling = false;
		}
	}

	const sections = $derived.by<CategorySection[]>(() => {
		return PROBE_CATEGORIES.map((key) => {
			const all = targets.filter((t) => probeCategory(t) === key);
			let ok = 0;
			let bad = 0;
			let paused = 0;
			for (const t of all) {
				if (!t.enabled) {
					paused++;
					continue;
				}
				const latest = latestOverall(t);
				if (!latest) continue;
				if (latest.status === 'success') ok++;
				else bad++;
			}
			return {
				key,
				label: categoryLabel(key),
				// Search + filters, then failing-first: the stable sort keeps
				// insertion order within the same rank, so a healthy list
				// looks unchanged and problems float to the top.
				rows: all
					.filter(matchesRow)
					.sort((a, b) => problemRank(a) - problemRank(b)),
				summary: { enabled: all.filter((t) => t.enabled).length, ok, bad, paused }
			};
		});
	});

	// Collapsed/expanded per section, persisted so the choice survives reloads
	// (same localStorage pattern as ColumnPicker). Default: ALL COLLAPSED
	// (layout iteration 2) — the header already carries the count + health
	// summary, so a collapsed section loses no signal; rows are one click
	// away. Search/filter matches auto-expand a section regardless (the
	// user asked for those rows), and collapse back when the query clears.
	const SECTIONS_STORAGE_KEY = 'mibee.probes.sections';
	const SECTIONS_DEFAULT: Record<ProbeCategory, boolean> = { lan: false, external: false, quality: false };

	function loadSectionToggles(): Record<ProbeCategory, boolean> {
		if (typeof localStorage === 'undefined') return { ...SECTIONS_DEFAULT };
		try {
			const raw = localStorage.getItem(SECTIONS_STORAGE_KEY);
			if (raw) return { ...SECTIONS_DEFAULT, ...(JSON.parse(raw) as Partial<Record<ProbeCategory, boolean>>) };
		} catch {
			// Corrupt entry: fall through to the default (all expanded).
		}
		return { ...SECTIONS_DEFAULT };
	}

	let sectionsOpen = $state<Record<ProbeCategory, boolean>>(loadSectionToggles());

	function toggleSection(key: ProbeCategory) {
		sectionsOpen = { ...sectionsOpen, [key]: !sectionsOpen[key] };
		if (typeof localStorage === 'undefined') return;
		try {
			localStorage.setItem(SECTIONS_STORAGE_KEY, JSON.stringify(sectionsOpen));
		} catch {
			// Storage unavailable: the toggle still holds for this session.
		}
	}

	// Effective open state: the user's stored choice, overridden while a
	// search or filter is active — a section holding MATCHES expands itself
	// so results are visible without a second click, and collapses back
	// when the query clears.
	function sectionEffectiveOpen(key: ProbeCategory, rows: number): boolean {
		if ((searchQuery || filterActive) && rows > 0) return true;
		return sectionsOpen[key];
	}

	// --- Egress quality report (#608): GET /probe-quality, fetched once on
	// mount + manual refresh. The report is computed read-time server-side, no
	// point polling it on the 10s target cadence.
	let quality = $state<ProbeQualityReport | null>(null);
	let qualityLoading = $state(false);
	let qualityError = $state('');

	async function fetchQuality() {
		qualityLoading = true;
		qualityError = '';
		try {
			quality = await api.get<ProbeQualityReport>(`/probe-quality?window=${qualityWindow}`);
		} catch (err: unknown) {
			qualityError = getErrorMessage(err);
		} finally {
			qualityLoading = false;
		}
	}

	function setQualityWindow(minutes: number) {
		if (qualityWindow === minutes) return;
		qualityWindow = minutes;
		fetchQuality();
	}

	// --- Site-to-site N×N matrix (#748): GET /probe-matrix. Same window as
	// the quality panel (the legs are icmp burst targets in the quality
	// category) but rendered as a heat grid: rows = source vantage, columns =
	// destination vantage. Fetched lazily — the grid is a drill-down, so the
	// mount path stays light until the operator opens it.
	let matrix = $state<ProbeMatrixReport | null>(null);
	let matrixLoading = $state(false);
	let matrixError = $state('');
	let matrixOpen = $state(false);
	// Cell drill-down reuses openResults() with the row from `targets` (the
	// matrix cell only carries the target id).

	async function fetchMatrix() {
		matrixLoading = true;
		matrixError = '';
		try {
			matrix = await api.get<ProbeMatrixReport>(`/probe-matrix?window=${qualityWindow}`);
		} catch (err: unknown) {
			matrixError = getErrorMessage(err);
		} finally {
			matrixLoading = false;
		}
	}

	function toggleMatrixOpen() {
		matrixOpen = !matrixOpen;
		// First open (or a window change while open) does the fetch; the
		// quality window chips are shared, so stale data must not linger.
		if (matrixOpen && matrix === null) fetchMatrix();
	}

	// The grid is sparse: not every (source, destination) pair exists (a
	// single-agent fleet has no agent→agent legs at all). Index by "src|dst"
	// so the markup stays a double loop instead of a search per cell.
	const matrixCellIndex = $derived.by(() => {
		const idx = new Map<string, ProbeMatrixCell>();
		for (const c of matrix?.cells ?? []) idx.set(`${c.source}|${c.destination}`, c);
		return idx;
	});

	// Heat scale: latency buckets against the cell's own ok rate. A leg with
	// no samples or a failing leg is never "fast" — the colour carries both
	// signals so a 5 ms timeout burn cannot look healthy.
	function matrixCellClass(c: ProbeMatrixCell | undefined): string {
		if (!c || c.samples === 0) return 'bg-surface-2/40 text-text-muted';
		if (!c.enabled) return 'bg-surface-2/40 text-text-muted';
		if (c.ok_rate < 0.5) return 'bg-error/15 text-error';
		if (c.loss_pct >= 5 || c.jitter_ms >= 30) return 'bg-warning/15 text-warning';
		if (c.p50_ms <= 20) return 'bg-success/10 text-success';
		if (c.p50_ms <= 80) return 'bg-success/5 text-text';
		return 'bg-warning/10 text-warning';
	}

	function matrixCellText(c: ProbeMatrixCell | undefined): string {
		if (!c) return '—';
		if (c.samples === 0) return c.enabled ? '…' : '—';
		const parts = [`${Math.round(c.p50_ms)}ms`];
		if (c.loss_pct > 0) parts.push(`${c.loss_pct.toFixed(1)}%`);
		return parts.join(' · ');
	}

	function matrixNodeLabel(id: string): string {
		const node = [...(matrix?.sources ?? []), ...(matrix?.destinations ?? [])].find((n) => n.id === id);
		return node?.label && node.label !== id ? node.label : id.replace(/^agent:/, '');
	}

	// --- Category view of the report (#613): the payload carries lan,
	// external and quality. The panel renders quality (verdict-chain groups)
	// then external — #615 removed the lan matrix from the panel; the lan
	// category's per-vantage health is the quiet strip inside the lan list
	// section. The category-level vantages of quality mirror the primary
	// group, so the panel renders the nested groups directly.
	function qualityCat(name: ProbeCategory): ProbeQualityCategory {
		return quality?.categories?.find((c) => c.category === name) ?? { category: name, vantages: [], targets: [] };
	}

	// External is the panel's one simple category: a compact matrix whose
	// verdicts are plain window health (ok/degraded/insufficient).
	const externalCat = $derived(qualityCat('external'));
	// LAN health strip (#615): the lan category's per-vantage verdicts feed
	// the single badge row at the top of the lan list section — same one
	// /probe-quality fetch the panel consumes.
	const lanVantages = $derived(qualityCat('lan').vantages ?? []);
	// Column cap for the compact matrix so it stays compact; the overflow is
	// noted under the table ("+N more").
	const MATRIX_MAX_TARGETS = 8;

	function simpleCatEmpty(cat: ProbeQualityCategory): boolean {
		return (cat.targets ?? []).length === 0 && (cat.vantages ?? []).length === 0;
	}

	// Primary group first, reference groups after it (by name) so the network
	// verdict leads and the comparison groups read as context.
	const qualityGroups = $derived.by<ProbeQualityGroup[]>(() => {
		const groups = qualityCat('quality').groups ?? [];
		return [...groups].sort((a, b) => {
			const rank = (g: ProbeQualityGroup) => (g.role === 'primary' ? 0 : 1);
			return rank(a) - rank(b) || a.name.localeCompare(b.name);
		});
	});
	// Quality category empty = no groups at all, or none with a single
	// observed vantage yet.
	const qualityEmpty = $derived.by(() => {
		if (quality === null) return false;
		const groups = qualityCat('quality').groups ?? [];
		return groups.length === 0 || groups.every((g) => (g.vantages ?? []).length === 0);
	});

	// Worst verdict per vantage across every category and group (severity:
	// egress_down > dns_fault > upstream_resolver > degraded > ok; anything
	// else, i.e. insufficient, never counts as an alert). Feeds the health
	// bar's egress block and decides the quality panel's default state — the
	// one "is MY egress broken" signal that must be visible without expanding
	// anything.
	const VERDICT_SEVERITY: Record<string, number> = {
		ok: 0,
		degraded: 1,
		upstream_resolver: 2,
		dns_fault: 3,
		egress_down: 4
	};
	function verdictSeverity(v: string): number {
		return VERDICT_SEVERITY[v] ?? -1;
	}
	const worstVantages = $derived.by<ProbeQualityVantage[]>(() => {
		if (!quality) return [];
		const worst = new Map<string, ProbeQualityVantage>();
		const consider = (v: ProbeQualityVantage | undefined) => {
			if (!v) return;
			const cur = worst.get(v.vantage);
			if (!cur || verdictSeverity(v.verdict) > verdictSeverity(cur.verdict)) worst.set(v.vantage, v);
		};
		for (const cat of quality.categories ?? []) {
			for (const v of cat.vantages ?? []) consider(v);
			for (const g of cat.groups ?? []) {
				for (const v of g.vantages ?? []) consider(v);
			}
		}
		const order = (v: string) => (v === 'center' ? 0 : 1);
		return [...worst.values()].sort(
			(a, b) => order(a.vantage) - order(b.vantage) || a.vantage.localeCompare(b.vantage)
		);
	});
	const egressAlert = $derived(worstVantages.some((v) => verdictSeverity(v.verdict) >= 1));

	// Collapsed-by-default drill-down (layout iteration 2): the health bar
	// carries the summary, these panels are pure on-demand. The stored
	// preference still wins once the user has toggled manually.
	const QUALITY_OPEN_KEY = 'mibee.probes.qualityOpen';
	function loadOpenPref(key: string): boolean | null {
		if (typeof localStorage === 'undefined') return null;
		try {
			const raw = localStorage.getItem(key);
			return raw === null ? null : raw === 'true';
		} catch {
			return null;
		}
	}
	function saveOpenPref(key: string, v: boolean) {
		if (typeof localStorage === 'undefined') return;
		try {
			localStorage.setItem(key, String(v));
		} catch {
			// Storage unavailable: the toggle still holds for this session.
		}
	}
	let qualityOpenPref = loadOpenPref(QUALITY_OPEN_KEY);
	let qualityOpen = $state(qualityOpenPref ?? false);

	function toggleQualityOpen() {
		qualityOpen = !qualityOpen;
		qualityOpenPref = qualityOpen;
		saveOpenPref(QUALITY_OPEN_KEY, qualityOpen);
	}

	// --- Window selector + trend (#608 follow-up) -----------------------------
	// The matrices answer "what is it like right now"; the window chips widen
	// that lookback to at most 24h (the API clamps 5..1440 minutes). Longer
	// horizons are the TREND below: /probe-quality/history buckets the same
	// verdict chain per hour (7d) or day (30d) SQL-side, so months stay cheap.
	const QUALITY_WINDOWS = [
		{ label: '15m', minutes: 15 },
		{ label: '1h', minutes: 60 },
		{ label: '6h', minutes: 360 },
		{ label: '24h', minutes: 1440 }
	] as const;
	let qualityWindow = $state(15);

	// Trend state: one cached report per range; switching chips re-fetches
	// only when the target range was never loaded.
	let historyDays = $state<7 | 30>(7);
	let historyCache = $state<Record<number, ProbeQualityHistoryReport | null>>({});
	let historyLoading = $state(false);
	let historyError = $state('');

	// The trend is a sub-drill-down inside the panel: collapsed until asked,
	// and its query (seconds on the ARM rig) runs ONLY on first open — the
	// mount path stays light.
	let trendOpen = $state(false);

	function toggleTrendOpen() {
		trendOpen = !trendOpen;
		if (trendOpen) fetchHistory(historyDays);
	}

	async function fetchHistory(days: 7 | 30) {
		if (historyCache[days] !== undefined && historyCache[days] !== null) return;
		historyLoading = true;
		historyError = '';
		try {
			const res = await api.get<ProbeQualityHistoryReport>(`/probe-quality/history?days=${days}`);
			historyCache = { ...historyCache, [days]: res };
		} catch (err: unknown) {
			historyError = getErrorMessage(err);
		} finally {
			historyLoading = false;
		}
	}

	function switchHistoryDays(days: 7 | 30) {
		historyDays = days;
		fetchHistory(days);
	}

	const historyReport = $derived<ProbeQualityHistoryReport | null>(
		historyCache[historyDays] ?? null
	);
	const historyEmpty = $derived(
		historyReport !== null && (historyReport.groups ?? []).every((g) => (g.series ?? []).length === 0)
	);
	// Trend series colors follow the page's vantage convention: center =
	// theme accent, agents the fixed readable palette (same mapping as the
	// history modal's latency chart).
	const historySeriesColors = $derived.by<Map<string, string>>(() => {
		const map = new Map<string, string>();
		let agentIdx = 0;
		for (const g of historyReport?.groups ?? []) {
			for (const s of g.series ?? []) {
				if (map.has(s.vantage)) continue;
				map.set(
					s.vantage,
					s.vantage === 'center'
						? cssVar('--color-accent', '#818cf8')
						: TRACK_PALETTE[agentIdx++ % TRACK_PALETTE.length]
				);
			}
		}
		return map;
	});

	function trendChartOption(g: ProbeQualityHistoryGroup): import('echarts').EChartsCoreOption {
		const series = (g.series ?? []).map((s: ProbeQualityHistorySeries) => {
			const color = historySeriesColors.get(s.vantage);
			return {
				name: s.network_name || s.vantage,
				type: 'line' as const,
				symbolSize: 3,
				showSymbol: false,
				connectNulls: false,
				emphasis: { focus: 'series' },
				data: (s.points ?? []).map((p) => [p.t, Math.round(p.ok_rate * 1000) / 10]),
				lineStyle: { width: 2, color, type: g.role === 'reference' ? 'dashed' : 'solid' },
				itemStyle: { color }
			};
		});
		return {
			animation: false,
			grid: { left: 44, right: 12, top: 12, bottom: 40 },
			tooltip: {
				trigger: 'axis',
				valueFormatter: (v: unknown) => `${v}%`
			},
			legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 10 } },
			xAxis: { type: 'time', axisLabel: { hideOverlap: true } },
			yAxis: { type: 'value', min: 0, max: 100, axisLabel: { formatter: '{value}%' } },
			series
		};
	}

	// Verdict cell colors for the trend strip (the same grammar the results
	// modal's status timeline uses).
	const trendStripCls = (verdict: string) => {
		switch (verdict) {
			case 'ok':
				return 'bg-success';
			case 'degraded':
				return 'bg-warning';
			case 'egress_down':
			case 'dns_fault':
				return 'bg-error';
			case 'upstream_resolver':
				return 'bg-[#fb923c]';
			default:
				return 'bg-border';
		}
	};

	// Row label: the human network name when the vantage maps to one, else the
	// raw vantage token; center renders with its friendly name.
	function vantageLabel(v: { vantage: string; network_name?: string }): string {
		if (v.network_name) return v.network_name;
		if (v.vantage === 'center') return m['probes.Vantage Center']();
		return v.vantage;
	}

	// Compact vantage token for the path matrix chips: "中心（本机）" and
	// "agent:agent-lan-63" are too wide side by side — chips read "中心" /
	// "agent-lan-63" (full label in the tooltip).
	function vantageShortLabel(v: { vantage: string; network_name?: string }): string {
		if (v.network_name) return v.network_name;
		if (v.vantage === 'center') return m['probes.Vantage Center Short']();
		return v.vantage.startsWith('agent:') ? v.vantage.slice('agent:'.length) : v.vantage;
	}

	function verdictLabel(verdict: string): string {
		switch (verdict) {
			case 'ok':
				return m['probes.Verdict Ok']();
			case 'degraded':
				return m['probes.Verdict Degraded']();
			case 'egress_down':
				return m['probes.Verdict Egress Down']();
			case 'dns_fault':
				return m['probes.Verdict Dns Fault']();
			case 'upstream_resolver':
				return m['probes.Verdict Upstream Resolver']();
			default:
				return m['probes.Verdict Insufficient']();
		}
	}

	// ok=green, degraded=amber, dns_fault/egress_down=red, upstream_resolver
	// =orange (distinct from degraded's amber), insufficient=gray (the bare
	// .badge default). Orange has no theme token; the inline style pins it
	// like the chart palette does.
	function verdictCls(verdict: string): string {
		switch (verdict) {
			case 'ok':
				return 'badge-success';
			case 'degraded':
				return 'badge-warning';
			case 'dns_fault':
			case 'egress_down':
				return 'badge-error';
			default:
				return '';
		}
	}
	function verdictStyle(verdict: string): string {
		return verdict === 'upstream_resolver'
			? 'color:#fb923c;background:color-mix(in srgb, #fb923c 14%, transparent)'
			: '';
	}

	// Stable reason codes (#608 quality.go) → localized chips.
	// upstream_resolver.failing:<name> carries the failing target's name.
	function reasonLabel(code: string): string {
		if (code === 'egress_down.all_paths_failing') return m['probes.Reason Egress Down']();
		if (code === 'dns_fault.direct_ok_name_resolution_dead') return m['probes.Reason Dns Fault']();
		if (code === 'ok_rate_low') return m['probes.Reason Ok Rate Low']();
		if (code === 'latency_high') return m['probes.Reason Latency High']();
		if (code === 'insufficient_data') return m['probes.Reason Insufficient']();
		const prefix = 'upstream_resolver.failing:';
		if (code.startsWith(prefix)) {
			return m['probes.Reason Upstream Resolver']({ name: code.slice(prefix.length) });
		}
		return code;
	}

	// Cell state from a track: the newest status leads; when the window has
	// samples but no last_status, the ok_rate band decides.
	function trackState(tr: ProbeQualityTrack | undefined): 'ok' | 'warn' | 'err' | 'none' {
		if (!tr || !tr.samples) return 'none';
		if (tr.last_status === 'success') return 'ok';
		if (tr.last_status === 'timeout') return 'warn';
		if (tr.last_status) return 'err';
		if (tr.ok_rate >= 0.9) return 'ok';
		if (tr.ok_rate >= 0.5) return 'warn';
		return 'err';
	}
	const trackDotCls: Record<'ok' | 'warn' | 'err' | 'none', string> = {
		ok: 'bg-success',
		warn: 'bg-warning',
		err: 'bg-error',
		none: 'bg-border'
	};
	const trackTextCls: Record<'ok' | 'warn' | 'err' | 'none', string> = {
		ok: 'text-success',
		warn: 'text-warning',
		err: 'text-error',
		none: 'text-text-muted'
	};

	// --- Cert expiry timeline (#276): TLS/http targets on a 0..90d+ scale -----
	interface TimelineEntry {
		t: ProbeTarget;
		days: number;
		notAfter: string;
	}
	const certTimeline = $derived.by<TimelineEntry[]>(() => {
		const entries: TimelineEntry[] = [];
		for (const t of targets) {
			if (t.module !== 'tls' && t.module !== 'http') continue;
			const notAfter = certExpiry[t.id];
			if (!notAfter) continue;
			entries.push({ t, days: certDayDelta(notAfter), notAfter });
		}
		return entries.sort((a, b) => a.days - b.days);
	});
	// Targets whose leaf cert is inside the warning window (expired included).
	// One set drives the health bar's cert block, the "cert expiring" filter
	// and the timeline panel's default state.
	const certExpiringIds = $derived.by<Set<number>>(() => {
		const ids = new Set<number>();
		for (const e of certTimeline) {
			if (e.days < expiryWarnDays) ids.add(e.t.id);
		}
		return ids;
	});
	const certExpiredCount = $derived(certTimeline.filter((e) => e.days < 0).length);
	const certAlert = $derived(certExpiringIds.size > 0);
	// Expiry warning threshold (days): persisted per browser (#276 goal: configurable).
	let expiryWarnDays = $state<number>(
		Number(localStorage.getItem('probes.expiryWarnDays')) || 30
	);
	function setExpiryWarn(n: number) {
		expiryWarnDays = n;
		localStorage.setItem('probes.expiryWarnDays', String(n));
	}
	// Same collapse doctrine as the quality panel: pure on-demand.
	const CERT_OPEN_KEY = 'mibee.probes.certOpen';
	let certOpenPref = loadOpenPref(CERT_OPEN_KEY);
	let certOpen = $state(certOpenPref ?? false);

	function toggleCertOpen() {
		certOpen = !certOpen;
		certOpenPref = certOpen;
		saveOpenPref(CERT_OPEN_KEY, certOpen);
	}

	// --- Egress & paths panel (#716/#718/#719) ---
	// Always-on low-cadence fetch (60s) so the collapsed header can show the
	// current public IP; expanding reveals the cards and the path table.
	const EGRESS_OPEN_KEY = 'mibee.probes.egressOpen';
	let egressOpenPref = loadOpenPref(EGRESS_OPEN_KEY);
	let egressOpen = $state(egressOpenPref ?? false);
	function toggleEgressOpen() {
		egressOpen = !egressOpen;
		egressOpenPref = egressOpen;
		saveOpenPref(EGRESS_OPEN_KEY, egressOpen);
	}
	let egress = $state<ProbeEgressVantage[] | null>(null);
	let egressError = $state('');
	let paths: ProbePathSample[] | null = $state(null);
	let pathsError = $state('');
	let episodes = $state<ProbeQualityEpisode[] | null>(null);
	let episodesModalOpen = $state(false);
	let egressSourcesOpen = $state(false);
	let pathModalSample = $state<ProbePathSample | null>(null);
	let pathModalOpen = $state(false);
	let traceBusyId = $state<number | null>(null);
	// The center card is what the collapsed summary shows.
	const centerEgress = $derived(egress?.find((v: ProbeEgressVantage) => v.vantage === 'center') ?? null);
	const hasAgentTargets = $derived(targets.some((t) => t.vantage !== 'center'));

	// probe_ext.db reads (egress / paths / episodes) share one side database
	// with the path tracer and the retention sweep. A stalled read is bounded
	// at 10s so the panel reports "request timeout" within one refresh cycle
	// instead of burning the 30s default (timeouts are never retried) while the
	// rest of the page is perfectly healthy.
	const SIDE_DB_TIMEOUT_MS = 10_000;

	async function fetchEgress() {
		try {
			const j = await api.get<{ vantages: ProbeEgressVantage[] }>('/probe-egress', {
				timeoutMs: SIDE_DB_TIMEOUT_MS
			});
			egress = j.vantages ?? [];
			egressError = '';
		} catch (e) {
			egressError = e instanceof Error ? e.message : String(e);
		}
	}
	async function fetchPaths() {
		try {
			const j = await api.get<{ paths: ProbePathSample[] }>('/probe-paths', {
				timeoutMs: SIDE_DB_TIMEOUT_MS
			});
			paths = j.paths ?? [];
			pathsError = '';
		} catch (e) {
			pathsError = e instanceof Error ? e.message : String(e);
		}
	}
	// Quality episodes (#720): the impact-only alert surface. 24h window;
	// the banner distinguishes notified (red) from recorded-only (yellow).
	async function fetchEpisodes() {
		try {
			const j = await api.get<{ episodes: ProbeQualityEpisode[] }>('/probe-quality/episodes?days=1', {
				timeoutMs: SIDE_DB_TIMEOUT_MS
			});
			episodes = j.episodes ?? [];
		} catch {
			// Non-fatal: the banner simply stays hidden.
			episodes = episodes ?? [];
		}
	}
	const activeEpisodes = $derived((episodes ?? []).filter((e) => !e.resolved_at));
	const notifiedActive = $derived(activeEpisodes.some((e) => e.notified));
	const showEpisodeBanner = $derived(episodes !== null && episodes.length > 0);
	// 24h timeline strip (#UI-declutter): episode bars over the fetch window,
	// laid out by the pure helper — "17 个" becomes a visible distribution.
	const episodeStrip = $derived.by(() => {
		if (!episodes || episodes.length === 0) return [];
		return episodeBars(episodes, Date.now());
	});
	// Clock-aligned axis ticks under the strip: bars answer "when", the axis
	// answers "what time was that" without mental subtraction.
	const episodeAxis = $derived.by(() => {
		if (!episodes || episodes.length === 0) return [];
		return episodeAxisTicks(Date.now());
	});
	function episodeBarTitle(b: (typeof episodeStrip)[number]): string {
		const e = b.episode;
		const kind = e.kind === 'network' ? m['probes.Episode Kind Network']() : m['probes.Episode Kind Path']();
		const state = !e.resolved_at ? m['probes.Episode State Active']() : m['probes.Episode Resolved']();
		return `${kind} · ${e.vantage_group}${e.target_group ? ' · ' + e.target_group : ''}\n${formatTime(e.started_at)} → ${state}${e.notified ? ' · ' + m['probes.Episode Notified']() : ''}`;
	}
	// Paths grouped one-row-per-target (#UI-declutter): the 39-row table
	// collapses to a colored state matrix; problem rows float to the top.
	const pathGroups: PathGroupRow[] = $derived(paths === null ? [] : groupPathsByTarget(paths));
	function openEpisodesModal() {
		episodesModalOpen = true;
	}
	function closeEpisodesModal() {
		episodesModalOpen = false;
	}
	async function traceNow(targetId: number) {
		traceBusyId = targetId;
		try {
			const sample = await api.post<ProbePathSample>(`/probe-targets/${targetId}/trace`, {});
			openPathModal(sample);
			if (paths !== null) await fetchPaths();
		} catch (e) {
			addToast('error', e instanceof Error ? e.message : String(e));
		} finally {
			traceBusyId = null;
		}
	}
	function pathStatusBadge(p: ProbePathSample): { cls: string; label: string } {
		if (p.end_state === 'reached') {
			return { cls: 'badge badge-success !text-[0.625rem]', label: m['probes.Paths Status Reached']() };
		}
		if (p.end_state === 'error') {
			return { cls: 'badge badge-error !text-[0.625rem]', label: m['probes.Paths Status Error']() };
		}
		return { cls: 'badge badge-warning !text-[0.625rem]', label: m['probes.Paths Status MaxTtl']() };
	}

	// Row passes the search box AND the pill filters (OR across the two
	// filters when both are active — each names its own kind of problem).
	// Disabled rows hide by default unless some explicit intent (search or a
	// pill) is expressed.
	function matchesRow(t: ProbeTarget): boolean {
		if (!matchesSearch(t)) return false;
		if (!showDisabled && !t.enabled && !searchQuery && !filterActive) return false;
		if (!filterActive) return true;
		if (problemFilter && problemRank(t) <= 1) return true;
		if (certFilter && certExpiringIds.has(t.id)) return true;
		return false;
	}

	let pollTimer: ReturnType<typeof setInterval> | null = null;
	let egressTimer: ReturnType<typeof setInterval> | null = null;

	// --- Create/Edit modal ---
	let editModalOpen = $state(false);
	let editingId = $state<number | null>(null); // null = create
	let formName = $state('');
	let formModule = $state<ProbeModule>('http');
	let formTarget = $state('');
	let formInterval = $state(60);
	let formTimeout = $state(10);
	let formNotes = $state('');
	let formEnabled = $state(true);
	let formVantage = $state('center');
	// Optional device binding (#606): prefilled from ?device_id= (device detail
	// page's per-service create button) or the edited target's existing value.
	let formDeviceId = $state<number | null>(null);
	let formLoading = $state(false);
	let fieldErrors = $state<Record<string, string>>({});

	// --- Per-module options (#605) ---
	// Text inputs for list fields (expected_status / expected_ips) hold
	// comma-separated values; buildFormOptions() turns them into arrays and
	// drops empty values so the payload only carries what the user set.
	let optMethod = $state<'GET' | 'HEAD'>('GET');
	let optExpectedStatus = $state('');
	let optKeyword = $state('');
	let optKeywordMode = $state<'contains' | 'not_contains' | 'regex'>('contains');
	let optIgnoreTls = $state(false);
	let optRecord = $state<'A' | 'AAAA' | 'CNAME' | 'TXT'>('A');
	let optResolver = $state('');
	let optExpectedIps = $state('');
	let optSend = $state('');
	let optExpect = $state('');
	let optExpectMode = $state<'contains' | 'regex'>('contains');
	// #744: icmp burst sampling — echoes per round (empty = legacy single
	// ping) and the gap between them in ms.
	let optBurstCount = $state('');
	let optBurstIntervalMs = $state('');

	function resetOptionFields() {
		optMethod = 'GET';
		optExpectedStatus = '';
		optKeyword = '';
		optKeywordMode = 'contains';
		optIgnoreTls = false;
		optRecord = 'A';
		optResolver = '';
		optExpectedIps = '';
		optSend = '';
		optExpect = '';
		optExpectMode = 'contains';
		optBurstCount = '';
		optBurstIntervalMs = '';
	}

	// Build the module's options object from the form fields, omitting empty
	// values and defaults (server omitempty semantics). Returns undefined when
	// nothing is set (create then omits the key entirely).
	function buildFormOptions(): ProbeOptions | undefined {
		const o: ProbeOptions = {};
		if (formModule === 'http') {
			if (optMethod !== 'GET') o.method = optMethod;
			const codes = optExpectedStatus
				.split(',')
				.map((s) => s.trim())
				.filter(Boolean)
				.map(Number);
			if (codes.length) o.expected_status = codes;
			if (optKeyword.trim()) {
				o.keyword = optKeyword.trim();
				if (optKeywordMode !== 'contains') o.keyword_mode = optKeywordMode;
			}
			if (optIgnoreTls) o.ignore_tls_errors = true;
		} else if (formModule === 'dns') {
			if (optRecord !== 'A') o.record = optRecord;
			if (optResolver.trim()) o.resolver = optResolver.trim();
			const ips = optExpectedIps
				.split(',')
				.map((s) => s.trim())
				.filter(Boolean);
			if (ips.length) o.expected_ips = ips;
		} else if (formModule === 'tcp') {
			if (optSend) o.send = optSend;
			if (optExpect) {
				o.expect = optExpect;
				if (optExpectMode !== 'contains') o.expect_mode = optExpectMode;
			}
		} else if (formModule === 'icmp') {
			// #744: burst sampling. Empty count = legacy single ping (no key);
			// interval only rides when a count is set (server-side rule too).
			const n = Number(optBurstCount);
			if (optBurstCount.trim() !== '' && Number.isFinite(n) && n > 0) {
				o.burst_count = Math.floor(n);
				const iv = Number(optBurstIntervalMs);
				if (optBurstIntervalMs.trim() !== '' && Number.isFinite(iv) && iv > 0) {
					o.burst_interval_ms = Math.floor(iv);
				}
			}
		}
		return Object.keys(o).length ? o : undefined;
	}

	// --- Trigger (per-row, in-flight marker disables just that row's button) ---
	let triggeringId = $state<number | null>(null);

	// --- Expandable troubleshoot row: click a target's name to open the
	// per-vantage latest results (with full error text) + quick actions
	// without opening the history modal. One row open across all sections.
	let expandedId = $state<number | null>(null);

	function toggleExpand(id: number) {
		expandedId = expandedId === id ? null : id;
	}

	// --- Delete confirm ---
	let deleteDialogOpen = $state(false);
	let deleteTarget: ProbeTarget | null = null;

	// --- Results history modal ---
	let resultsModalOpen = $state(false);
	let resultsTarget = $state<ProbeTarget | null>(null);
	let results = $state<ProbeResult[]>([]);
	let resultsTotal = $state(0);
	let resultsLoading = $state(false);
	// Chart is the default view (#277 follow-up); the raw rows stay one tab away.
	let resultsTab = $state<'chart' | 'detail'>('chart');
	// #717: per-stage rows ride along when the target's module measures them
	// (http/tcp/icmp). The phases toggle only appears when some row carried a
	// stage; a fetch failure is non-fatal (the total chart still works).
	let phaseRows = $state<ProbePhaseRow[]>([]);
	// #744: burst mode appears when the target samples bursts (rows carry
	// loss_pct / jitter_ms); it shows loss % + jitter instead of latency.
	let chartMode = $state<'total' | 'phases' | 'burst'>('total');

	// --- Certificate modal (reuses the shared component: same DTO shape) ---
	let certModalOpen = $state(false);
	let certPortCerts = $state<TLSPortCerts | null>(null);

	// Path modal: open is writable (Modal binds it); the sample drives the
	// content. Setting both happens in openPathModal().
	function openPathModal(p: ProbePathSample) {
		pathModalSample = p;
		pathModalOpen = true;
	}
	function closePathModal() {
		pathModalOpen = false;
		pathModalSample = null;
	}

	onMount(() => {
		fetchTargets();
		fetchAgents();
		fetchQuality();
		fetchEgress();
		fetchPaths();
		fetchEpisodes();
		pollTimer = setInterval(fetchTargets, 10000);
		// Egress & paths: low-cadence refresh (60s) - the collapsed header
		// always shows the current public IP (#716). Episodes ride the same
		// cadence (#720 banner).
		egressTimer = setInterval(() => {
			void fetchEgress();
			void fetchPaths();
			void fetchEpisodes();
		}, 60000);
		// Deep-link prefill from the device detail page's per-service create
		// button (#606): ?create=1&module=…&target=…&device_id=… opens the
		// create modal prefilled. Read once from window.location (the page is
		// an SPA route; no server-side load involved).
		const sp = new URLSearchParams(window.location.search);
		if (sp.get('create') === '1') {
			openCreate();
			const mod = sp.get('module');
			if (mod === 'http' || mod === 'tls' || mod === 'tcp' || mod === 'icmp' || mod === 'dns') {
				formModule = mod;
			}
			const tgt = sp.get('target');
			if (tgt) formTarget = tgt;
			const dev = Number(sp.get('device_id'));
			if (Number.isFinite(dev) && dev > 0) formDeviceId = dev;
		}
	});
	onDestroy(() => {
		if (pollTimer) clearInterval(pollTimer);
		if (egressTimer) clearInterval(egressTimer);
	});

	async function fetchTargets() {
		try {
			// Fetch EVERY page, not just the first: once #606 auto-generation
			// pushed a busy LAN past one page of targets, a single limit=100
			// fetch silently hid everything beyond it — later-created targets
			// kept probing but were invisible on this page. Loop pages until
			// the reported total is covered (bounded; a page short of the
			// limit also ends the loop without trusting total).
			const PAGE = 100;
			let all: ProbeTarget[] = [];
			let offset = 0;
			for (let page = 0; page < 50; page++) {
				const res = await api.get<ProbeTargetListResponse>(
					`/probe-targets/?limit=${PAGE}&offset=${offset}`
				);
				const batch = res.targets || [];
				all = all.concat(batch);
				offset += batch.length;
				if (batch.length < PAGE || (res.total != null && all.length >= res.total)) break;
			}
			targets = all;
			error = '';
			fetchCertSummaries();
		} catch (err: unknown) {
			// Only surface the error banner on the first load; later poll
			// failures would flash the banner every 10s.
			if (loading) error = getErrorMessage(err);
		} finally {
			loading = false;
		}
	}

	// Registered agents for the vantage selector: the same population the
	// probe dispatcher routes plans to (networks.agent_id). Best-effort: the
	// form degrades to center/all options when this fails.
	async function fetchAgents() {
		try {
			const netsRes = await api.get<{ networks: Network[]; total: number }>('/networks');
			const ids = new Set<string>();
			for (const n of netsRes.networks || []) {
				if (n.agent_id) ids.add(n.agent_id);
			}
			agentIds = [...ids].sort();
		} catch {
			agentIds = [];
		}
	}

	// Per-target certificate leaf expiry for the table badge. Certificates
	// are collected by the probe ENGINE per run, so between runs a target's
	// chain cannot change: the 10s list poll only refetches targets whose
	// last_run_at ADVANCED since we last looked. On an autogen fleet (50+
	// http targets on this rig) the old fetch-every-poll burst blew the
	// global 600/min/IP rate limit — a console full of 429s
	// (field-reported 2026-10-24). Failed fetches cache as empty too and
	// wait for the next run, so a rate-limited sweep cannot retry-loop.
	// Requests go out in chunks of 5 so even the cold-start sweep stays
	// polite to the limiter.
	let certFetchRuns: Record<number, string> = {};
	async function fetchCertSummaries() {
		const liveIds = new Set(targets.map((t) => t.id));
		for (const id of Object.keys(certFetchRuns).map(Number)) {
			if (!liveIds.has(id)) delete certFetchRuns[id];
		}
		const stale = targets.filter(
			(t) =>
				(t.module === 'tls' || t.module === 'http') &&
				certFetchRuns[t.id] !== (t.last_run_at ?? '')
		);
		if (stale.length === 0) return;
		for (let i = 0; i < stale.length; i += 5) {
			const entries = await Promise.all(
				stale.slice(i, i + 5).map(async (t) => {
					certFetchRuns[t.id] = t.last_run_at ?? '';
					try {
						const res = await api.get<DeviceCertificatesResponse>(`/probe-targets/${t.id}/certificates`);
						const leaf = res.certificates?.[0]?.leaf;
						return [t.id, leaf ? leaf.not_after : ''] as const;
					} catch {
						return [t.id, ''] as const;
					}
				})
			);
			const map = { ...certExpiry };
			for (const id of Object.keys(map).map(Number)) {
				if (!liveIds.has(id)) delete map[id];
			}
			for (const [id, notAfter] of entries) {
				if (notAfter) map[id] = notAfter;
				else delete map[id];
			}
			certExpiry = map;
		}
	}

	// --- Create / Edit ---
	function openCreate() {
		editingId = null;
		formName = '';
		formModule = 'http';
		formTarget = '';
		formInterval = 60;
		formTimeout = 10;
		formNotes = '';
		formEnabled = true;
		formVantage = 'center';
		formDeviceId = null;
		resetOptionFields();
		fieldErrors = {};
		editModalOpen = true;
	}

	function openEdit(t: ProbeTarget) {
		editingId = t.id;
		formName = t.name;
		formModule = t.module;
		formTarget = t.target;
		formInterval = t.interval_seconds;
		formTimeout = t.timeout_seconds;
		formNotes = t.notes || '';
		formEnabled = t.enabled;
		formVantage = t.vantage || 'center';
		// Keep the existing device binding on edit (no unbind UI; deleting the
		// binding is a device-page/probes-list concern, not this form's).
		formDeviceId = t.device_id ?? null;
		resetOptionFields();
		const o = t.options;
		if (o) {
			if (o.method === 'HEAD') optMethod = 'HEAD';
			if (o.expected_status?.length) optExpectedStatus = o.expected_status.join(',');
			if (o.keyword) optKeyword = o.keyword;
			if (o.keyword_mode === 'not_contains' || o.keyword_mode === 'regex') optKeywordMode = o.keyword_mode;
			if (o.ignore_tls_errors) optIgnoreTls = true;
			if (o.record === 'AAAA' || o.record === 'CNAME' || o.record === 'TXT') optRecord = o.record;
			if (o.resolver) optResolver = o.resolver;
			if (o.expected_ips?.length) optExpectedIps = o.expected_ips.join(',');
			if (o.send) optSend = o.send;
			if (o.expect) optExpect = o.expect;
			if (o.expect_mode === 'regex') optExpectMode = 'regex';
			if (o.burst_count && o.burst_count > 0) optBurstCount = String(o.burst_count);
			if (o.burst_interval_ms && o.burst_interval_ms > 0) optBurstIntervalMs = String(o.burst_interval_ms);
		}
		fieldErrors = {};
		editModalOpen = true;
	}

	// Vantage selector options (#277). An agent-specific value whose agent is
	// no longer registered still round-trips (marked unregistered) so an edit
	// can't silently rewrite the plan to something else.
	const vantageOptions = $derived.by<{ value: string; label: string }[]>(() => {
		const opts = [
			{ value: 'center', label: m['probes.Vantage Center']() },
			{ value: 'all', label: m['probes.Vantage All']() }
		];
		for (const id of agentIds) opts.push({ value: `agent:${id}`, label: m['probes.Vantage Agent']({ id }) });
		if (formVantage.startsWith('agent:') && !agentIds.includes(formVantage.slice('agent:'.length))) {
			opts.push({
				value: formVantage,
				label: m['probes.Vantage Agent Missing']({ id: formVantage.slice('agent:'.length) })
			});
		}
		return opts;
	});

	function moduleHelp(mod: string): string {
		switch (mod) {
			case 'tls':
				return m['probes.Module tls Help']();
			case 'tcp':
				return m['probes.Module tcp Help']();
			case 'icmp':
				return m['probes.Module icmp Help']();
			case 'dns':
				return m['probes.Module dns Help']();
			default:
				return m['probes.Module http Help']();
		}
	}

	function targetPlaceholder(mod: string): string {
		switch (mod) {
			case 'http':
				return 'https://example.com/healthz';
			case 'tls':
				return 'example.com:443';
			case 'tcp':
				return 'example.com:80';
			case 'dns':
				return 'www.example.com';
			default:
				return 'example.com';
		}
	}

	function validate(field: string, value: unknown) {
		const res = validateField(probeTargetSchema, field as never, value);
		if (!res.valid) fieldErrors[field] = res.error || '';
		else delete fieldErrors[field];
	}

	async function handleSubmit(e: Event) {
		e.preventDefault();
		const options = buildFormOptions();
		const validation = validateForm(probeTargetSchema, {
			name: formName,
			module: formModule,
			target: formTarget.trim(),
			interval_seconds: formInterval,
			timeout_seconds: formTimeout,
			notes: formNotes,
			options
		});
		if (!validation.valid) {
			fieldErrors = validation.errors;
			return;
		}
		fieldErrors = {};
		formLoading = true;
		try {
			const body: Record<string, unknown> = {
				name: formName.trim(),
				module: formModule,
				target: formTarget.trim(),
				interval_seconds: formInterval,
				timeout_seconds: formTimeout,
				notes: formNotes,
				enabled: formEnabled,
				vantage: formVantage
			};
			if (formDeviceId) body.device_id = formDeviceId;
			if (editingId === null) {
				// Create: omit options entirely when nothing is set.
				if (options) body.options = options;
				await api.post('/probe-targets/', body);
				addToast('success', m['probes.Target Created']());
			} else {
				// Update is partial (nil keeps current): an explicit empty
				// object clears stale options so switching the module can't
				// leave another module's fields behind in the DB.
				body.options = options ?? {};
				await api.put(`/probe-targets/${editingId}`, body);
				addToast('success', m['probes.Target Updated']());
			}
			editModalOpen = false;
			fetchTargets();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			formLoading = false;
		}
	}

	// --- Enabled toggle (partial update) ---
	async function toggleEnabled(t: ProbeTarget) {
		try {
			await api.put(`/probe-targets/${t.id}`, { enabled: !t.enabled });
			fetchTargets();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	// --- Trigger now (synchronous: response carries the just-recorded result) ---
	async function triggerNow(t: ProbeTarget) {
		triggeringId = t.id;
		try {
			const res = await api.post<ProbeTriggerResponse>(`/probe-targets/${t.id}/trigger`, {});
			const status = res.status === 'success' ? '✓' : '✗';
			addToast(res.status === 'success' ? 'success' : 'error', `${status} ${m['probes.Trigger Done']({ status: res.status })}`);
			fetchTargets();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			triggeringId = null;
		}
	}

	// --- Delete ---
	function openDelete(t: ProbeTarget) {
		deleteTarget = t;
		deleteDialogOpen = true;
	}

	async function confirmDelete() {
		if (!deleteTarget) return;
		try {
			await api.delete(`/probe-targets/${deleteTarget.id}`);
			addToast('success', m['probes.Target Deleted']());
			if (expandedId === deleteTarget.id) expandedId = null;
			deleteTarget = null;
			fetchTargets();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	// --- Results history ---
	async function openResults(t: ProbeTarget) {
		resultsTarget = t;
		results = [];
		resultsTotal = 0;
		resultsTab = 'chart';
		phaseRows = [];
		chartMode = 'total';
		resultsModalOpen = true;
		resultsLoading = true;
		// Phase history (#717) loads in parallel; failure leaves the modal on
		// the total chart (dns/tls targets have no phase rows anyway).
		const phasesP = api
			.get<{ phases?: ProbePhaseRow[] }>(`/probe-targets/${t.id}/phases?limit=200`)
			.then((res) => {
				phaseRows = res.phases || [];
			})
			.catch(() => {});
		try {
			const res = await api.get<ProbeResultListResponse>(`/probe-targets/${t.id}/results?limit=100`);
			results = res.results || [];
			resultsTotal = res.total || 0;
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			await phasesP;
			resultsLoading = false;
		}
	}

	// --- Certificate chain (shared CertificateModal; response DTO is the same
	// tlsPortCerts shape as the device endpoint) ---
	async function openCerts(t: ProbeTarget) {
		try {
			const res = await api.get<DeviceCertificatesResponse>(`/probe-targets/${t.id}/certificates`);
			certPortCerts = res.certificates?.[0] ?? null;
			certModalOpen = true;
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	// --- Table columns (render path uses the auto-escaping html helper) ---
	const statusBadge = (s: string) => {
		if (!s) return html`<span class="text-text-muted text-xs">${m['probes.Never Run']()}</span>`;
		const cls = s === 'success' ? 'badge-success' : s === 'timeout' ? 'badge-warning' : 'badge-error';
		return html`<span class="badge ${cls}">${s}</span>`;
	};

	const fmtLatency = (v: number) => (v < 1000 ? `${Math.round(v)}ms` : `${(v / 1000).toFixed(2)}s`);

	// Status cell: one line per vantage track so agent outcomes are visible at
	// a glance (last_* mirrors the center track only). A lone center track
	// renders as compactly as the old single badge. The troubleshoot fast
	// path: a non-success track prints its error_message right in the cell
	// (truncated, full text on hover) — "why is it red" no longer requires
	// opening the history modal.
	//
	// Fragments (head / line / errLine) are built with html`` and are therefore
	// ALREADY escaped. Wrapping them into a cell means composing them in a
	// PLAIN template literal — markup concatenates as-is. Passing them through
	// html`` again escapes them a second time (html() escapes every
	// interpolation; its output is an ordinary string), and the cell printed the
	// literal `<div class="flex items-center gap-1.5">…` tags as visible text.
	// Only literal, trusted class strings go in raw alongside them.
	const vantageStatusCell = (row: Record<string, unknown>) => {
		const tracks = row.vantage_latest as ProbeVantageLatest[] | undefined;
		const plan = String(row.vantage || 'center');
		const agentExpected = plan === 'all' || plan.startsWith('agent:');
		if (!tracks || tracks.length === 0) {
			if (agentExpected) {
				return html`<div class="space-y-0.5"><div class="text-text-muted text-xs">${m['probes.Never Run']()}</div><div class="text-warning text-xs">${m['probes.Agent No Results']()}</div></div>`;
			}
			return html`<span class="text-text-muted text-xs">${m['probes.Never Run']()}</span>`;
		}
		const truncErr = (s: string) => (s.length > 48 ? s.slice(0, 48) + '…' : s);
		const errLine = (msg?: string) =>
			msg
				? html`<div class="mt-0.5 max-w-[15rem] truncate text-[0.625rem] leading-tight text-error" title="${msg}">${truncErr(msg)}</div>`
				: '';
		if (tracks.length === 1 && tracks[0].vantage === 'center' && !agentExpected) {
			const t = tracks[0];
			const head =
				t.latency_ms > 0
					? html`<div class="flex items-center gap-2"><span class="badge ${t.status === 'success' ? 'badge-success' : t.status === 'timeout' ? 'badge-warning' : 'badge-error'}">${t.status}</span><span class="text-xs font-mono">${fmtLatency(t.latency_ms)}</span></div>`
					: statusBadge(t.status);
			if (t.status === 'success' || !t.error_message) return head;
			return `<div class="space-y-0.5">${head}${errLine(t.error_message)}</div>`;
		}
		const disagree = new Set(tracks.map((t) => t.status === 'success')).size > 1;
		const lines = tracks.map((t) => {
			const dot = t.status === 'success' ? 'bg-success' : t.status === 'timeout' ? 'bg-warning' : 'bg-error';
			const title = t.error_message ? `${t.vantage}: ${t.error_message}` : t.vantage;
			const line = html`<div class="flex items-center gap-1.5"><span class="inline-block h-2 w-2 shrink-0 rounded-full ${dot}"></span><span class="max-w-[9rem] truncate font-mono text-xs text-text-muted" title="${title}">${t.vantage}</span><span class="text-xs font-mono text-text-muted">${t.latency_ms > 0 ? fmtLatency(t.latency_ms) : ''}</span></div>`;
			if (t.status === 'success' || !t.error_message) return line;
			return `<div>${line}${errLine(t.error_message)}</div>`;
		});
		if (agentExpected && !tracks.some((t) => t.vantage !== 'center')) {
			lines.push(html`<div class="text-warning text-xs">${m['probes.Agent No Results']()}</div>`);
		}
		const wrap = disagree
			? 'space-y-0.5 rounded-md border border-warning/40 bg-warning/5 px-2 py-1'
			: 'space-y-0.5';
		// `wrap` is a literal class string and `lines` are escaped fragments:
		// a plain template joins them without a second escape pass.
		return `<div class="${wrap}">${lines.join('')}</div>`;
	};

	// Vantage values are protocol tokens (center / all / agent:{id}): shown
	// raw, not localized. Center is the quiet default (plain text); plans that
	// involve agents get a badge so multi-vantage targets stand out.
	const vantageBadge = (v: string) => {
		const val = v || 'center';
		if (val === 'center') return html`<span class="text-xs text-text-muted">center</span>`;
		const cls = val === 'all' ? 'badge-info' : 'badge-primary';
		return html`<span class="badge ${cls} font-mono">${val}</span>`;
	};

	// An agent-only target cannot be triggered from the center (the engine
	// returns 409 ErrProbeVantageNotLocal): reflect that in the button state.
	const isAgentOnly = (t: ProbeTarget) => (t.vantage || 'center').startsWith('agent:');

	// Source badges (#606/#608): system = config-managed egress-quality matrix
	// (shield), auto = policy-generated from a discovered service (magic wand).
	// The table renders cells through the escaping html`` helper, so the icons
	// are static trusted markup concatenated onto the escaped name fragment
	// (interpolating markup through html`` would escape it).
	const SOURCE_SVG = {
		system:
			'<svg xmlns="http://www.w3.org/2000/svg" class="h-3 w-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1 1 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>',
		auto: '<svg xmlns="http://www.w3.org/2000/svg" class="h-3 w-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.64 3.64-1.28-1.28a1.21 1.21 0 0 0-1.72 0L2.36 18.64a1.21 1.21 0 0 0 0 1.72l1.28 1.28a1.2 1.2 0 0 0 1.72 0L21.64 5.36a1.2 1.2 0 0 0 0-1.72Z"/><path d="m14 7 3 3"/><path d="M5 6v4"/><path d="M19 14v4"/><path d="M10 2v2"/><path d="M7 8H3"/><path d="M21 16h-4"/><path d="M11 3H9"/></svg>'
	};
	const sourceIcon = (row: Record<string, unknown>): string => {
		const src = String(row.source || 'manual');
		if (src === 'system') {
			return `<span class="ml-1 inline-flex items-center align-middle text-text-muted" title="${escapeAttr(m['probes.Source System']())}">${SOURCE_SVG.system}</span>`;
		}
		if (src === 'auto') {
			return `<span class="ml-1 inline-flex items-center align-middle text-text-muted" title="${escapeAttr(m['probes.Source Auto']())}">${SOURCE_SVG.auto}</span>`;
		}
		return '';
	};

	// Table columns (render path uses the auto-escaping html helper). The name
	// and cert columns are interactive: the name button toggles the expandable
	// troubleshoot row, the cert badge opens the chain — both render via the
	// cell snippet (#167 keyboard-accessible path), not render strings.
	const columns = $derived([
		{ key: 'select', label: m['probes.Batch Select'](), interactive: true },
		{ key: 'name', label: m['probes.Name'](), sortable: true, interactive: true },
		{ key: 'module', label: m['probes.Module'](), render: (row: Record<string, unknown>) => html`<span class="badge badge-info uppercase">${row.module}</span>` },
		{ key: 'target', label: m['probes.Target'](), render: (row: Record<string, unknown>) => html`<span class="font-mono text-xs">${row.target}</span>` },
		{ key: 'vantage', label: m['probes.Vantage'](), render: (row: Record<string, unknown>) => vantageBadge(String(row.vantage || '')) },
		{ key: 'interval_seconds', label: m['probes.Interval'](), render: (row: Record<string, unknown>) => html`<span class="text-xs">${row.interval_seconds}s</span>` },
		{ key: 'last_status', label: m['probes.Vantage Status'](), sortable: true, render: (row: Record<string, unknown>) => vantageStatusCell(row) },
		{ key: 'cert', label: m['probes.Cert Expiry'](), interactive: true },
		{ key: 'enabled', label: m['probes.Enabled'](), interactive: true },
		{ key: 'actions', label: m['probes.Actions'](), interactive: true }
	]);

	// Failing/timeout rows get a quiet error tint so a scan down the list
	// stops on them (they are also sorted to the top of their section).
	function rowClass(row: Record<string, unknown>): string {
		return problemRank(row as unknown as ProbeTarget) <= 1 ? 'bg-error/5' : '';
	}

	// The expandable row's track list: vantage_latest when any track exists,
	// else the denormalized center fields as a single pseudo-track (targets
	// whose agent plans never wrote last_* but carry a center run).
	interface ExpandedTrack {
		vantage: string;
		status: string;
		latency_ms: number;
		checked_at: string;
		error_message?: string;
	}
	function expandedTracks(t: ProbeTarget): ExpandedTrack[] {
		if ((t.vantage_latest ?? []).length > 0) return t.vantage_latest as ExpandedTrack[];
		if (!t.last_status || !t.last_run_at) return [];
		return [
			{
				vantage: 'center',
				status: t.last_status,
				latency_ms: t.last_latency_ms,
				checked_at: t.last_run_at,
				error_message: t.last_error || undefined
			}
		];
	}

	// Per-vantage tracks for the results modal (#277): each executor's newest
	// row, side by side. `results` arrive newest-first from the API, so the
	// first row seen per vantage is that track's latest; `rows` is the same
	// set chronological for the chart and the status timeline.
	interface VantageTrack {
		vantage: string;
		latest?: ProbeResult;
		rows: ProbeResult[];
		samples: number;
		okCount: number;
	}
	const vantageTracks = $derived.by<VantageTrack[]>(() => {
		const map = new Map<string, VantageTrack>();
		for (const r of results) {
			const key = r.vantage || 'center';
			let track = map.get(key);
			if (!track) {
				track = { vantage: key, rows: [], samples: 0, okCount: 0 };
				map.set(key, track);
			}
			track.samples++;
			track.rows.unshift(r);
			if (r.status === 'success') track.okCount++;
			if (!track.latest) track.latest = r;
		}
		const order = (v: string) => (v === 'center' ? 0 : 1);
		return [...map.values()].sort(
			(a, b) => order(a.vantage) - order(b.vantage) || a.vantage.localeCompare(b.vantage)
		);
	});
	// Disagreement = ≥2 tracks whose LATEST verdicts differ on success: the
	// "reachable from A, not from B" case the multi-vantage view exists for.
	const vantageDisagree = $derived(
		vantageTracks.length >= 2 && new Set(vantageTracks.map((t) => t.latest?.status === 'success')).size > 1
	);

	// ECharts renders to canvas, which does NOT resolve CSS custom properties;
	// read the computed accent from :root (falls back to a literal so an unset
	// var still draws something). Agent tracks use a fixed readable palette.
	function cssVar(name: string, fallback: string): string {
		const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
		return v || fallback;
	}
	const TRACK_PALETTE = ['#34d399', '#fbbf24', '#38bdf8', '#f97316', '#c084fc'];
	const trackColors = $derived.by<Map<string, string>>(() => {
		const map = new Map<string, string>();
		let agentIdx = 0;
		for (const track of vantageTracks) {
			map.set(
				track.vantage,
				track.vantage === 'center'
					? cssVar('--color-accent', '#818cf8')
					: TRACK_PALETTE[agentIdx++ % TRACK_PALETTE.length]
			);
		}
		return map;
	});

	// Latency time series, one line per vantage. Failed probes map to null so
	// the line breaks there (connectNulls stays false); the status timeline
	// below the chart is the explicit record of those gaps. Tracks of the same
	// target usually sit within a few ms of each other, so agent tracks draw
	// dashed with their own symbol and hover focuses one series: solid lines
	// stacking on solid lines would read as a single line.
	const latencyChartOption = $derived.by<import('echarts').EChartsCoreOption>(() => {
		const series = vantageTracks.map((track) => {
			const isCenter = track.vantage === 'center';
			const color = trackColors.get(track.vantage);
			return {
				name: track.vantage,
				type: 'line' as const,
				symbolSize: 5,
				showSymbol: true,
				symbol: isCenter ? 'circle' : 'triangle',
				emphasis: { focus: 'series' },
				data: track.rows.map((r) => [
					r.checked_at,
					r.status === 'success' && r.latency_ms > 0 ? Math.round(r.latency_ms) : null
				]),
				lineStyle: { width: 2, color, type: isCenter ? 'solid' : 'dashed' },
				itemStyle: { color }
			};
		});
		return {
			animation: false,
			grid: { left: 52, right: 12, top: 12, bottom: 44 },
			tooltip: { trigger: 'axis' },
			legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 10 } },
			xAxis: { type: 'time', axisLabel: { hideOverlap: true } },
			yAxis: { type: 'value', scale: true, axisLabel: { formatter: '{value} ms' } },
			series
		};
	});

	const statusStripCls = (s: string) =>
		s === 'success' ? 'bg-success' : s === 'timeout' ? 'bg-warning' : 'bg-error';

	// #744: burst sampling visibility — the toggle and columns appear only
	// for burst targets (options.burst_count > 1). Row-field presence is NOT
	// a reliable signal: the Go response uses omitempty, so a clean 0%-loss
	// round omits the fields entirely.
	const burstAvailable = $derived((resultsTarget?.options?.burst_count ?? 0) > 1);

	// Burst view (#744): loss % per vantage (left axis, area) over the burst
	// rounds, jitter (mean consecutive-RTT delta, ms) as a line on the right
	// axis. Same vantage color/dash conventions as the latency chart.
	const burstChartOption = $derived.by<import('echarts').EChartsCoreOption>(() => {
		const lossSeries = vantageTracks.map((track) => {
			const isCenter = track.vantage === 'center';
			const color = trackColors.get(track.vantage);
			return {
				name: `${track.vantage} · ${m['probes.Burst Loss']()}`,
				type: 'line' as const,
				symbolSize: 5,
				symbol: isCenter ? 'circle' : 'triangle',
				emphasis: { focus: 'series' },
				areaStyle: { opacity: 0.15 },
				data: track.rows.map((r) => [r.checked_at, Math.round((r.loss_pct ?? 0) * 10) / 10]),
				lineStyle: { width: 2, color, type: isCenter ? 'solid' : 'dashed' },
				itemStyle: { color }
			};
		});
		const jitterSeries = vantageTracks.map((track) => {
			const isCenter = track.vantage === 'center';
			const color = trackColors.get(track.vantage);
			return {
				name: `${track.vantage} · ${m['probes.Burst Jitter']()}`,
				type: 'line' as const,
				yAxisIndex: 1,
				symbolSize: 4,
				symbol: isCenter ? 'circle' : 'triangle',
				emphasis: { focus: 'series' },
				data: track.rows.map((r) => [r.checked_at, Math.round((r.jitter_ms ?? 0) * 10) / 10]),
				lineStyle: { width: 1.5, color, type: 'dotted' as const },
				itemStyle: { color }
			};
		});
		return {
			animation: false,
			grid: { left: 44, right: 44, top: 12, bottom: 44 },
			tooltip: { trigger: 'axis' },
			legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 10 } },
			xAxis: { type: 'time', axisLabel: { hideOverlap: true } },
			yAxis: [
				{ type: 'value', scale: true, max: 100, axisLabel: { formatter: '{value} %' } },
				{ type: 'value', scale: true, axisLabel: { formatter: '{value} ms' }, splitLine: { show: false } }
			],
			series: [...lossSeries, ...jitterSeries]
		};
	});

	// #717: per-stage stacked view. Fixed stage colors across vantages (the
	// color answers "which stage", the x-cluster answers "which vantage");
	// stacks are per-vantage so same-timestamp tracks sit side by side. The
	// icmp reply TTL rides a dashed line on a second axis — hop budget, not
	// milliseconds, and its drops are route-change smoke.
	const PHASE_STAGE_COLORS: Record<string, string> = {
		dns: '#38bdf8',
		connect: '#34d399',
		tls: '#c084fc',
		ttfb: '#fbbf24'
	};
	const stageLabel = (s: string) =>
		s === 'dns'
			? m['probes.Stage Dns']()
			: s === 'connect'
				? m['probes.Stage Connect']()
				: s === 'tls'
					? m['probes.Stage Tls']()
					: m['probes.Stage Ttfb']();
	const phasesChartOption = $derived.by<import('echarts').EChartsCoreOption>(() => {
		const tracks = phaseTracks(phaseRows);
		const series: Record<string, unknown>[] = [];
		for (const track of tracks) {
			for (const stage of PHASE_STAGES) {
				series.push({
					name: `${track.vantage} · ${stageLabel(stage)}`,
					type: 'bar',
					stack: track.vantage,
					barMaxWidth: 14,
					itemStyle: { color: PHASE_STAGE_COLORS[stage] },
					emphasis: { focus: 'series' },
					data: stageData(track, stage).map((d) => ({
						value: [d.time, d.ms],
						row: d.row
					}))
				});
			}
		}
		const ttls = ttlData(phaseRows);
		if (ttls.length > 0) {
			series.push({
				name: m['probes.Paths Reply Ttl'](),
				type: 'line',
				yAxisIndex: 1,
				symbol: 'diamond',
				symbolSize: 6,
				connectNulls: false,
				lineStyle: { width: 1.5, type: 'dashed', color: '#94a3b8' },
				itemStyle: { color: '#94a3b8' },
				data: ttls
			});
		}
		return {
			animation: false,
			grid: { left: 52, right: ttls.length > 0 ? 40 : 12, top: 12, bottom: 44 },
			tooltip: {
				trigger: 'axis',
				// Rows carry their own extras (resolved IP, reply TTL, run
				// total); append them under the per-stage values.
				formatter: (params: unknown) => {
					const list = (Array.isArray(params) ? params : [params]) as Array<{
						value: [string, number];
						row?: ProbePhaseRow;
						marker?: string;
						seriesName?: string;
					}>;
					if (list.length === 0) return '';
					// ECharts renders this formatter's output as HTML, so every
					// data-derived piece (target names, resolved IPs, series
					// labels) must be escaped — a target named `<b>x` would
					// otherwise inject markup into the tooltip. `p.marker` is
					// ECharts' own HTML token and stays raw.
					const lines: string[] = [escapeHtml(String(list[0].value?.[0] ?? ''))];
					for (const p of list) {
						if (!p.value || p.value[1] == null) continue;
						lines.push(`${p.marker ?? ''}${escapeHtml(`${p.seriesName ?? ''}: ${Math.round(p.value[1] * 10) / 10}`)}`);
					}
					const row = list.find((p) => p.row)?.row;
					if (row) {
						const extras: string[] = [];
						if (row.resolved_ip) extras.push(escapeHtml(`${m['probes.Paths Resolved']()}: ${row.resolved_ip}`));
						if ((row.reply_ttl ?? 0) > 0) extras.push(escapeHtml(`${m['probes.Paths Reply Ttl']()}: ${row.reply_ttl}`));
						extras.push(escapeHtml(`${m['probes.Total']()}: ${fmtLatency(row.latency_ms ?? 0)}`));
						lines.push(...extras.map((e) => `<div style="color:#94a3b8">${e}</div>`));
					}
					return lines.join('<br/>');
				}
			},
			legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 10 } },
			xAxis: { type: 'time', axisLabel: { hideOverlap: true } },
			yAxis: [
				{ type: 'value', scale: true, axisLabel: { formatter: '{value} ms' } },
				{
					type: 'value',
					min: 0,
					max: 64,
					position: 'right',
					axisLabel: { formatter: 'TTL {value}' },
					splitLine: { show: false }
				}
			],
			series
		};
	});

	const resultColumns = $derived([
		{ key: 'vantage', label: m['probes.Vantage'](), render: (row: Record<string, unknown>) => vantageBadge(String(row.vantage || '')) },
		{ key: 'checked_at', label: m['probes.Checked At'](), render: (row: Record<string, unknown>) => html`<span class="text-xs text-text-muted">${formatTime(String(row.checked_at))}</span>` },
		{ key: 'status', label: m['probes.Status'](), render: (row: Record<string, unknown>) => statusBadge(String(row.status)) },
		{
			key: 'latency_ms',
			label: m['probes.Latency'](),
			render: (row: Record<string, unknown>) => {
				const v = row.latency_ms as number;
				return html`<span class="text-xs font-mono">${fmtLatency(v)}</span>`;
			}
		},
		// #744: burst metrics only for burst-sampling targets (omitempty
		// hides them on clean rounds, so the columns are target-gated).
		...(burstAvailable
			? [
					{
						key: 'loss_pct',
						label: m['probes.Col Loss'](),
						render: (row: Record<string, unknown>) => {
							const v = row.loss_pct as number | undefined;
							const shown = v ?? 0;
							const cls = shown > 5 ? 'text-error' : shown > 0 ? 'text-warning' : 'text-text-muted';
							return html`<span class="text-xs font-mono ${cls}">${Math.round(shown * 10) / 10}%</span>`;
						}
					},
					{
						key: 'jitter_ms',
						label: m['probes.Col Jitter'](),
						render: (row: Record<string, unknown>) => {
							const v = row.jitter_ms as number | undefined;
							return html`<span class="text-xs font-mono">${v === undefined ? '-' : `${Math.round((v ?? 0) * 10) / 10}ms`}</span>`;
						}
					}
				]
			: []),
		{
			key: 'status_code',
			label: m['probes.Status Code'](),
			render: (row: Record<string, unknown>) => {
				const v = row.status_code as number;
				return v ? html`<span class="text-xs font-mono">${v}</span>` : html`<span class="text-text-muted text-xs">-</span>`;
			}
		},
		{ key: 'tls_version', label: m['probes.TLS Version'](), render: (row: Record<string, unknown>) => html`<span class="text-xs">${row.tls_version || '-'}</span>` },
		{
			key: 'cert_not_after',
			label: m['probes.Cert Not After'](),
			render: (row: Record<string, unknown>) => {
				const v = row.cert_not_after as string | undefined;
				return v ? html`<span class="text-xs">${v.slice(0, 10)}</span>` : html`<span class="text-text-muted text-xs">-</span>`;
			}
		},
		{
			key: 'error_message',
			label: m['probes.Error'](),
			render: (row: Record<string, unknown>) => {
				const v = row.error_message as string | undefined;
				return v ? html`<span class="text-xs text-error" title="${v}">${v.length > 40 ? v.slice(0, 40) + '…' : v}</span>` : html`<span class="text-text-muted text-xs">-</span>`;
			}
		}
	]);
</script>

{#if !$auth.token}
	<div class="p-6 text-center text-text-muted">
		<p>{m['errors.Unauthorized Desc']()}</p>
		<a href="/login" class="text-primary hover:underline text-sm mt-2 inline-block">{m['navigation.Login']()}</a>
	</div>
{:else}
	<div class="p-6">
		<!-- Header -->
		<div class="flex items-center justify-between mb-1">
			<h2 class="text-2xl font-bold text-primary">{m['probes.Title']()}</h2>
			<button onclick={openCreate} class="btn btn-primary">
				+ {m['probes.Add Target']()}
			</button>
		</div>
		<p class="text-sm text-text-muted mb-6">{m['probes.Subtitle']()}</p>

		<!-- Quality matrix snippet (#608/#613): rows = vantages, columns =
		     targets, cells = ok% · p50 colored by ok-rate, trailing verdict
		     badge + score; reason chips for actionable verdicts. `more` counts
		     target columns omitted past the compact cap (0 = all shown). -->
		{#snippet qualityMatrix(vantages: ProbeQualityVantage[], cols: ProbeQualityTarget[], more: number)}
			<div class="overflow-x-auto">
				<table class="w-full text-xs">
					<thead>
						<tr class="text-left text-text-muted border-b border-border">
							<th class="py-1.5 pr-4 font-medium whitespace-nowrap">{m['probes.Quality Vantage']()}</th>
							{#each cols as t (t.name)}
								<th class="py-1.5 pr-4 font-medium font-mono whitespace-nowrap" title={t.target}>{t.name}</th>
							{/each}
							<th class="py-1.5 font-medium whitespace-nowrap">{m['probes.Quality Verdict']()}</th>
						</tr>
					</thead>
					<tbody>
						{#each vantages as v, vi (v.vantage)}
							<!-- A reference row whose every column is target-side dead
							     (failing from ALL vantages — e.g. region-blocked
							     international legs) is not this network's fault and not
							     "insufficient data": it reads as 不可达 (neutral), which
							     kills the "the matrix never initialized" misread. -->
							{@const rowUnreachable = cols.length > 0 && cols.every((c) => c.cross_vantage === 'target_down')}
							<tr class="border-b border-border/40 last:border-0">
								<td class="py-1.5 pr-4 whitespace-nowrap">
									<span class="truncate" title="{v.network_name ? v.vantage : ''}">{vantageLabel(v)}</span>
								</td>
								{#each cols as t (t.name)}
									{@const tr = t.per_vantage?.[v.vantage]}
									{@const st = trackState(tr)}
									<!-- Latency heat (#UI-declutter): tint slow legs vs the
									     target's best vantage so a 3.3s row pops next to 9ms. -->
									{@const heat = latencyHeat(vantages.map((vv) => t.per_vantage?.[vv.vantage]?.p50_ms))[vi]}
									<td
										class="py-1.5 pr-4 font-mono whitespace-nowrap {heat === 'hot' ? 'rounded bg-error/10' : heat === 'warm' ? 'rounded bg-warning/10' : ''}"
										title={tr && tr.samples ? m['probes.Vantage Samples']({ count: tr.samples }) : ''}
									>
										{#if st === 'none'}
											<span class="text-text-muted">—</span>
										{:else if t.cross_vantage === 'target_down'}
											<span class="text-text-muted" title={m['probes.Ref Unreachable Title']()}>{m['probes.Ref Unreachable Cell']()}</span>
										{:else}
											<span class="inline-flex items-center gap-1.5 {trackTextCls[st]}">
												<span class="inline-block h-2 w-2 shrink-0 rounded-full {trackDotCls[st]}"></span>
												{Math.round((tr?.ok_rate ?? 0) * 100)}% · {Math.round(tr?.p50_ms ?? 0)}ms
											</span>
										{/if}
									</td>
								{/each}
								<td class="py-1.5">
									{#if rowUnreachable}
										<span class="badge bg-surface-2 text-text-muted border border-border" title={m['probes.Ref Unreachable Title']()}>
											{m['probes.Ref Unreachable']()}
										</span>
									{:else}
										<span class="badge {verdictCls(v.verdict)}" style={verdictStyle(v.verdict)}>
											{verdictLabel(v.verdict)} · {v.score}
										</span>
									{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
			{#if more > 0}
				<p class="mt-1 text-xs text-text-muted">{m['probes.Quality More Targets']({ count: more })}</p>
			{/if}
			<!-- Reason chips: only for actionable verdicts (not ok /
			     insufficient, which carry no actionable detail). -->
			{#each vantages as v (v.vantage)}
				{#if v.verdict !== 'ok' && v.verdict !== 'insufficient' && (v.reasons ?? []).length > 0}
					<div class="mt-1.5 flex flex-wrap items-center gap-1.5">
						<span class="text-xs text-text-muted">{vantageLabel(v)}:</span>
						{#each v.reasons as r (r)}
							<span class="badge badge-warning !text-[0.625rem] !px-1.5 !py-0.5">{reasonLabel(r)}</span>
						{/each}
					</div>
				{/if}
			{/each}
		{/snippet}

		<!-- Health summary bar: the page's one-glance answer to "any problems
		     right now" — failing targets (button = problems-only filter), the
		     worst egress verdict per vantage (button = quality panel below),
		     and cert expiry counts (button = cert timeline below). Replaces
		     the old module overview cards: their per-module success rate rode
		     on single-sample noise and duplicated the section summaries; the
		     failing-by-module breakdown keeps the one useful part. -->
		{#if loading}
			<div class="mb-6 h-24 rounded-lg border border-border bg-surface animate-pulse" data-health-summary></div>
		{:else}
			<div class="mb-6 grid grid-cols-1 gap-3 md:grid-cols-3" data-health-summary>
				<!-- Targets: the list's own health -->
				<div class="rounded-lg border bg-surface px-4 py-3 {failingTargets.length > 0 ? 'border-error/40' : 'border-border'}">
					<div class="flex items-center justify-between gap-2">
						<span class="text-xs font-medium text-text-muted">{m['probes.Overview Targets']()}</span>
						<button
							type="button"
							onclick={() => (problemFilter = !problemFilter)}
							disabled={failingTargets.length === 0}
							aria-pressed={problemFilter}
							aria-label={m['probes.Overview Targets Aria']()}
							class="btn btn-secondary !py-1 !px-2.5 text-xs {problemFilter ? '!text-primary !border-primary/40' : ''}"
						>{m['probes.Filter Problems']()}</button>
					</div>
					<p class="mt-1.5 text-sm font-semibold {failingTargets.length > 0 ? 'text-error' : 'text-success'}">
						{#if failingTargets.length > 0}
							{m['probes.Overview Failing']({ count: failingTargets.length, total: targets.length })}
						{:else}
							{m['probes.Overview All Healthy']({ total: targets.length })}
						{/if}
					</p>
					{#if healthStack.length > 0}
						<!-- Proportions at a glance (#UI-declutter): one flex bar,
						     segment widths are the percentages; tooltips carry counts. -->
						<div class="mt-2 flex h-2 w-full overflow-hidden rounded-full bg-surface-2" data-health-bar
							role="img" aria-label={failingTargets.length > 0 ? m['probes.Overview Failing']({ count: failingTargets.length, total: targets.length }) : m['probes.Overview All Healthy']({ total: targets.length })}
						>
							{#each healthStack as seg (seg.key)}
								<span
									class="{healthSegCls[seg.key]} h-full {seg.key === 'paused' ? 'opacity-70' : ''}"
									style="width: {seg.pct}%"
									title={healthSegTitle(seg.key, seg.count)}
								></span>
							{/each}
						</div>
					{/if}
					{#if failingTargets.length > 0 || pausedCount > 0}
						<p class="mt-0.5 truncate text-xs text-text-muted">
							{#if failingTargets.length > 0}{failingByModule.join(' · ')}{/if}
							{#if pausedCount > 0}{failingTargets.length > 0 ? ' · ' : ''}{m['probes.Overview Paused']({ count: pausedCount })}{/if}
						</p>
					{/if}
				</div>
				<!-- Egress: worst verdict per vantage; the whole block toggles
				     the quality panel (drill-down below the list) -->
				<button
					type="button"
					onclick={toggleQualityOpen}
					aria-expanded={qualityOpen}
					aria-label={m['probes.Overview Egress Aria']()}
					class="rounded-lg border bg-surface px-4 py-3 text-left {egressAlert ? 'border-warning/40' : 'border-border'}"
				>
					<span class="flex items-center justify-between gap-2">
						<span class="text-xs font-medium text-text-muted">{m['probes.Overview Egress']()}</span>
						<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {qualityOpen ? '' : '-rotate-90'}" />
					</span>
					{#if qualityError}
						<span class="mt-1.5 block text-sm font-semibold text-error">{m['probes.Overview Egress Error']()}</span>
					{:else if quality === null}
						<span class="mt-1.5 block text-sm font-semibold text-text-muted">…</span>
					{:else if worstVantages.length === 0}
						<span class="mt-1.5 block text-sm font-semibold text-text-muted">{m['probes.Quality Empty']()}</span>
					{:else}
						<span class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1" data-egress-chips>
							{#each worstVantages as v (v.vantage)}
								<span class="inline-flex items-center gap-1">
									<span class="text-xs text-text-muted" title="{v.network_name ? v.vantage : ''}">{vantageLabel(v)}</span>
									<span class="badge {verdictCls(v.verdict)}" style={verdictStyle(v.verdict)}>{verdictLabel(v.verdict)}</span>
								</span>
							{/each}
						</span>
					{/if}
				</button>
				<!-- Certs: expiry counts; the whole block toggles the timeline -->
				<button
					type="button"
					onclick={toggleCertOpen}
					aria-expanded={certOpen}
					aria-label={m['probes.Overview Certs Aria']()}
					class="rounded-lg border bg-surface px-4 py-3 text-left {certExpiredCount > 0 ? 'border-error/40' : certAlert ? 'border-warning/40' : 'border-border'}"
				>
					<span class="flex items-center justify-between gap-2">
						<span class="text-xs font-medium text-text-muted">{m['probes.Overview Certs']()}</span>
						<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {certOpen ? '' : '-rotate-90'}" />
					</span>
					<span class="mt-1.5 block text-sm font-semibold {certExpiredCount > 0 ? 'text-error' : certAlert ? 'text-warning' : 'text-success'}">
						{#if certAlert}
							{@const soon = certExpiringIds.size - certExpiredCount}
							{m['probes.Overview Certs Expiring']({ count: soon, days: expiryWarnDays })}
							{#if certExpiredCount > 0} · {m['probes.Overview Certs Expired']({ count: certExpiredCount })}{/if}
						{:else}
							{m['probes.Overview Certs Ok']()}
						{/if}
					</span>
				</button>
			</div>
		{/if}

		<!-- Quality degradation episodes (#720): impact-only alert surface.
		     Red = notified (attributed, fired); yellow = recorded-only (no
		     same-window change to attribute). Hidden entirely when the last
		     24h saw no episode. -->
		{#if showEpisodeBanner}
			<button
				type="button"
				onclick={openEpisodesModal}
				data-quality-banner
				class="flex w-full flex-col gap-1.5 rounded-lg border px-4 py-2.5 text-left {notifiedActive ? 'border-error/40 bg-error/5' : 'border-warning/40 bg-warning/5'}"
			>
				<span class="flex w-full items-center gap-2">
					<span class="text-sm font-semibold {notifiedActive ? 'text-error' : 'text-warning'}">
						{activeEpisodes.length > 0
							? m['probes.Episode Banner Active']({ count: activeEpisodes.length })
							: m['probes.Episode Banner Recent']({ count: episodes!.length })}
					</span>
					<span class="text-xs text-text-muted">{m['probes.Episode Banner Hint']()}</span>
					<span class="ml-auto text-xs text-text-muted">{m['probes.Episode Banner View']()} →</span>
				</span>
				{#if episodeStrip.length > 0}
					<!-- 24h distribution strip (#UI-declutter): when it happened
						     answers more than how many. Bars = episodes over the fetch
						     window; red = notified AND still active. -->
					<span class="relative block h-3.5 w-full overflow-hidden rounded bg-surface-2" data-episode-strip
						role="img"
						aria-label={m['probes.Episode Strip Aria']({ count: episodeStrip.length })}
					>
						{#each episodeStrip as b (b.episode.id)}
							<span
								class="absolute top-0 h-full {b.cls === 'bar-error' ? 'bg-error' : 'bg-warning'}"
								style="left: {b.leftPct}%; width: {b.widthPct}%"
								title={episodeBarTitle(b)}
							></span>
						{/each}
					</span>
					<!-- Clock-aligned axis (6h ticks): bars answer "when", the ticks
						     answer "what time was that". Midnight ticks carry the date;
						     decorative — aria-hidden, the modal is the accessible detail. -->
					{#if episodeAxis.length > 0}
						<span class="relative block h-5 w-full text-[10px] leading-none text-text-muted" data-episode-axis aria-hidden="true">
							{#each episodeAxis as tick (tick.atMs)}
								<span
									class="absolute top-0 flex flex-col items-center"
									style="left: {tick.pct}%; transform: translateX({tick.pct <= 0 ? '0' : tick.pct >= 100 ? '-100%' : '-50%'})"
								>
									<span class="h-1 w-px bg-border"></span>
									<span class="mt-0.5 whitespace-nowrap tabular-nums">
										{tick.midnight ? `${formatShortDate(tick.atMs)} ${formatClockTime(tick.atMs)}` : formatClockTime(tick.atMs)}
									</span>
								</span>
							{/each}
						</span>
					{/if}
				{/if}
			</button>
		{/if}

		<!-- Site-to-site matrix (#748): the N×N grid over the mesh-* autogen
		     legs (#747). Collapsed by default and fetched lazily: it is a
		     fleet-level drill-down, and a single-agent install has no
		     agent→agent legs at all. Rows = source, columns = destination;
		     a missing pair renders as an em dash, an unreported one as an
		     ellipsis, so "no leg" never reads as "0 ms". -->
		<div class="bg-surface border border-border rounded-lg p-4 mb-6" data-matrix-panel>
			<div class="flex items-center justify-between gap-4">
				<div class="min-w-0">
					<div class="flex items-center gap-1.5">
						<button
							type="button"
							onclick={toggleMatrixOpen}
							aria-expanded={matrixOpen}
							aria-label={m['probes.Matrix Aria']()}
							class="flex h-6 w-6 items-center justify-center rounded hover:bg-surface-2"
						>
							<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {matrixOpen ? '' : '-rotate-90'}" />
						</button>
						<h3 class="text-sm font-semibold text-text">{m['probes.Matrix Title']()}</h3>
						{#if matrix && matrix.cells.length > 0}
							<span class="badge">{matrix.cells.length}</span>
						{/if}
					</div>
					<p class="text-xs text-muted">{m['probes.Matrix Desc']({ window: matrix?.window_minutes ?? qualityWindow })}</p>
				</div>
				{#if matrixOpen}
					<div class="flex items-center gap-2 shrink-0">
						<div class="flex items-center rounded-full border border-border overflow-hidden" role="group" aria-label={m['probes.Matrix Window']()} data-matrix-window>
							{#each QUALITY_WINDOWS as w (w.label)}
								<button
									type="button"
									onclick={() => {
										if (qualityWindow === w.minutes) return;
										qualityWindow = w.minutes;
										fetchQuality();
										if (matrix) fetchMatrix();
									}}
									aria-pressed={qualityWindow === w.minutes}
									class="px-2.5 py-1 text-xs transition-colors {qualityWindow === w.minutes ? 'bg-primary/10 text-primary font-medium' : 'text-text-muted hover:text-text'}"
								>{w.label}</button>
							{/each}
						</div>
						<button onclick={fetchMatrix} disabled={matrixLoading} class="btn btn-secondary !py-1 !px-3 text-xs shrink-0">
							{matrixLoading ? '…' : m['probes.Refresh']()}
						</button>
					</div>
				{/if}
			</div>
			{#if matrixError}
				<p class="mt-2 text-xs text-error">{m['probes.Matrix Error']()}: {matrixError}</p>
			{/if}
			{#if matrixOpen}
				{#if matrixLoading && matrix === null}
					<p class="mt-3 text-xs text-muted py-2">…</p>
				{:else if matrix && matrix.sources.length <= 1 && matrix.destinations.length <= 1}
					<div class="mt-3 rounded-md border border-dashed border-border px-3 py-4 text-center">
						<p class="text-xs text-text-muted">{m['probes.Matrix Empty']()}</p>
						<p class="mt-1 text-xs text-text-muted">{m['probes.Matrix Empty Hint']()}</p>
					</div>
				{:else if matrix}
					<div class="mt-3 overflow-x-auto">
						<table class="w-full border-collapse text-xs" data-matrix-grid>
							<thead>
								<tr>
									<th class="sticky left-0 z-10 bg-surface px-2 py-1.5 text-left font-medium text-text-muted">
										{m['probes.Matrix Source Header']()}
									</th>
									{#each matrix.destinations as d (d.id)}
										<th class="px-2 py-1.5 text-center font-medium text-text-muted" title={d.network_name ?? d.id}>
											{d.label}
										</th>
									{/each}
								</tr>
							</thead>
							<tbody>
								{#each matrix.sources as s (s.id)}
									<tr>
										<th class="sticky left-0 z-10 bg-surface px-2 py-1.5 text-left font-medium text-text" title={s.network_name ?? s.id}>
											{s.label}
										</th>
										{#each matrix.destinations as d (d.id)}
											{@const cell = s.id === d.id ? undefined : matrixCellIndex.get(`${s.id}|${d.id}`)}
											<td class="p-0.5">
												{#if s.id === d.id}
													<div class="rounded bg-surface-2/30 px-2 py-1.5 text-center text-text-muted">·</div>
												{:else}
													<button
														type="button"
														class="w-full rounded px-2 py-1.5 text-center font-mono tabular-nums transition-colors hover:ring-1 hover:ring-primary/40 {matrixCellClass(cell)}"
														disabled={!cell || cell.samples === 0}
														title={cell
															? `${matrixNodeLabel(cell.source)} → ${matrixNodeLabel(cell.destination)} · ${cell.target}\n${m['probes.Matrix Cell Tooltip']({ samples: cell.samples, ok: Math.round(cell.ok_rate * 100), p50: Math.round(cell.p50_ms), loss: cell.loss_pct.toFixed(1), jitter: cell.jitter_ms.toFixed(1) })}`
															: m['probes.Matrix No Leg']()}
														onclick={() => {
															if (!cell) return;
															const t = targets.find((x) => x.id === cell.target_id);
															if (t) openResults(t);
														}}
													>
														{matrixCellText(cell)}
													</button>
												{/if}
											</td>
										{/each}
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
					<p class="mt-2 text-xs text-text-muted">{m['probes.Matrix Legend']()}</p>
				{/if}
			{/if}
		</div>

			<!-- Egress quality (#608/#613): per-category vantage × target
			     matrices with verdicts — quality first (verdict-chain config
			     groups; primary group leads, reference groups render visually
			     secondary), then external as one compact matrix (window health
			     only). #615: the lan category does NOT render here; its
			     per-vantage health is the strip inside the lan list section
			     above. Moved below the list (health-first redesign): the
			     health bar's verdict chips carry the summary, these matrices
			     are the drill-down — collapsed when healthy, open on any
			     alert (manual toggles remembered per browser). -->
			<div class="bg-surface border border-border rounded-lg p-4 mb-6" data-quality-panel>
				<div class="flex items-center justify-between gap-4">
					<div class="min-w-0">
						<div class="flex items-center gap-1.5">
							<button
								type="button"
								onclick={toggleQualityOpen}
								aria-expanded={qualityOpen}
								aria-label={m['probes.Overview Egress Aria']()}
								class="flex h-6 w-6 items-center justify-center rounded hover:bg-surface-2"
							>
								<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {qualityOpen ? '' : '-rotate-90'}" />
							</button>
							<h3 class="text-sm font-semibold text-text">{m['probes.Quality Title']()}</h3>
							<!-- Help (#613): hover (or keyboard focus) reveals the verdict
							     formulas. Pure CSS reveal — the content always stays in the
							     DOM, so screen readers (and tests) see it either way. -->
							<div class="relative inline-flex group">
								<button
									type="button"
									class="inline-flex h-5 w-5 items-center justify-center rounded-full border border-border text-text-muted transition-colors hover:border-text-muted hover:text-text"
									aria-label={m['probes.Quality Help Title']()}
									aria-describedby="probes-quality-help"
								>
									<Info class="h-3.5 w-3.5" />
								</button>
								<div
									id="probes-quality-help"
									role="tooltip"
									data-quality-help
									class="invisible pointer-events-none absolute left-0 top-full z-40 mt-2 w-[26rem] max-w-[80vw] rounded-lg border border-border bg-surface p-3 shadow-lg transition-opacity opacity-0
										group-hover:visible group-hover:opacity-100 group-hover:pointer-events-auto
										group-focus-within:visible group-focus-within:opacity-100 group-focus-within:pointer-events-auto"
								>
									<p class="mb-2 text-xs font-semibold text-text">{m['probes.Quality Help Title']()}</p>
									<dl class="space-y-1.5">
										<div class="flex gap-2">
											<dt class="w-28 shrink-0 text-xs font-medium text-text">{m['probes.Quality Help Window Label']()}</dt>
											<dd class="min-w-0 flex-1 text-xs text-text-muted">{m['probes.Quality Help Window']({ window: quality?.window_minutes ?? 15 })}</dd>
										</div>
										<div class="flex gap-2">
											<dt class="w-28 shrink-0 text-xs font-medium text-text">{m['probes.Quality Help Cell Label']()}</dt>
											<dd class="min-w-0 flex-1 text-xs text-text-muted">{m['probes.Quality Help Cell']()}</dd>
										</div>
										<div class="flex gap-2">
											<dt class="w-28 shrink-0 text-xs font-medium text-text">{m['probes.Quality Help Simple Label']()}</dt>
											<dd class="min-w-0 flex-1 text-xs text-text-muted">{m['probes.Quality Help Simple']()}</dd>
										</div>
										<div class="flex gap-2">
											<dt class="w-28 shrink-0 text-xs font-medium text-text">{m['probes.Quality Help Chain Label']()}</dt>
											<dd class="min-w-0 flex-1 text-xs text-text-muted">{m['probes.Quality Help Chain']()}</dd>
										</div>
										<div class="flex gap-2">
											<dt class="w-28 shrink-0 text-xs font-medium text-text">{m['probes.Quality Help Thresholds Label']()}</dt>
											<dd class="min-w-0 flex-1 text-xs text-text-muted">{m['probes.Quality Help Thresholds']()}</dd>
										</div>
									</dl>
								</div>
							</div>
						</div>
						<p class="text-xs text-muted">{m['probes.Quality Desc']({ window: quality?.window_minutes ?? 15 })}</p>
					</div>
					<div class="flex items-center gap-2 shrink-0">
						<!-- Window chips (#608 follow-up): widen the matrices' lookback
						     (API clamps 5..1440 min). Longer horizons = the trend below. -->
						<div class="flex items-center rounded-full border border-border overflow-hidden" role="group" aria-label={m['probes.Quality Window']()} data-quality-window>
							{#each QUALITY_WINDOWS as w (w.label)}
								<button
									type="button"
									onclick={() => setQualityWindow(w.minutes)}
									aria-pressed={qualityWindow === w.minutes}
									class="px-2.5 py-1 text-xs transition-colors {qualityWindow === w.minutes ? 'bg-primary/10 text-primary font-medium' : 'text-text-muted hover:text-text'}"
								>{w.label}</button>
							{/each}
						</div>
						<button onclick={fetchQuality} disabled={qualityLoading} class="btn btn-secondary !py-1 !px-3 text-xs shrink-0">
							{qualityLoading ? '…' : m['probes.Refresh']()}
						</button>
					</div>
				</div>
				{#if qualityError}
					<p class="mt-2 text-xs text-error">{m['probes.Quality Error']()}: {qualityError}</p>
				{/if}
				{#if qualityOpen}
					{#if quality === null && !qualityError}
						<p class="mt-3 text-xs text-muted py-2">…</p>
					{:else}
						<!-- quality: the egress verdict-chain groups, as before (#608);
						     they lead the panel (#615). -->
						<div class="mt-3 mb-3 last:mb-0">
							<div class="flex items-center gap-2 mb-1.5">
								<h4 class="text-xs font-semibold text-text">{categoryLabel('quality')}</h4>
							</div>
							{#if qualityEmpty}
								<div class="flex flex-wrap items-center gap-3">
									<p class="text-xs text-muted italic">{m['probes.Quality Empty']()}</p>
									{#if isAdmin}
										<button
											type="button"
											onclick={enableQualityMatrix}
											disabled={qualityEnabling}
											class="btn btn-secondary !py-1 !px-3 text-xs"
											data-quality-empty-enable
										>
											{m['probes.Quality Enable Now']()}
										</button>
									{/if}
								</div>
							{:else}
								{#each qualityGroups as g (g.name)}
									<div class="mb-3 last:mb-0 {g.role === 'reference' ? 'opacity-80' : ''}">
										<div class="flex items-center gap-2 mb-1.5">
											<h5 class="text-xs font-semibold {g.role === 'reference' ? 'text-text-muted' : 'text-text'}">{g.name}</h5>
											{#if g.role === 'reference'}
												<span class="badge badge-info !text-[0.625rem] !px-1.5">{m['probes.Quality Reference']()}</span>
											{/if}
										</div>
										{@render qualityMatrix(g.vantages ?? [], g.targets ?? [], 0)}
									</div>
								{/each}
							{/if}
						</div>
						<!-- external: its compact window-health matrix with verdict
						     badges + reason chips (#615: the lan matrix left the panel —
						     LAN health renders as the strip in the lan list section). -->
						<div class="mb-3 last:mb-0">
							<div class="flex items-center gap-2 mb-1.5">
								<h4 class="text-xs font-semibold text-text">{categoryLabel('external')}</h4>
							</div>
							{#if simpleCatEmpty(externalCat)}
								<p class="text-xs text-muted italic">{m['probes.Quality Cat Empty']()}</p>
							{:else}
								{@render qualityMatrix(
									externalCat.vantages ?? [],
									(externalCat.targets ?? []).slice(0, MATRIX_MAX_TARGETS),
									Math.max(0, (externalCat.targets ?? []).length - MATRIX_MAX_TARGETS)
								)}
							{/if}
						</div>
						<!-- Trend (#608 follow-up): the same verdict chain replayed per
						     hour (7d) / day (30d) bucket — the week/month answer. A
						     sub-drill-down inside the panel: collapsed until asked,
						     fetched lazily on first open. One ok-rate line chart per
						     config group (reference dashed), the primary group also
						     gets a per-vantage verdict strip in the same grammar as
						     the history modal's status timeline. -->
						<div class="mt-4 border-t border-border pt-3" data-quality-trend>
							<div class="flex flex-wrap items-center justify-between gap-2">
								<button
									type="button"
									onclick={toggleTrendOpen}
									aria-expanded={trendOpen}
									aria-label={m['probes.Trend Toggle']()}
									class="flex h-6 w-6 items-center justify-center rounded hover:bg-surface-2 shrink-0"
								>
									<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {trendOpen ? '' : '-rotate-90'}" />
								</button>
								<h4 class="whitespace-nowrap text-xs font-semibold text-text">{m['probes.Quality Trend']()}</h4>
								<span class="min-w-0 flex-1 truncate text-xs text-text-muted">
									{trendOpen && historyReport ? m['probes.Quality Trend Desc']({ bucket: historyReport.bucket }) : ''}
								</span>
								{#if trendOpen}
									<div class="flex items-center rounded-full border border-border overflow-hidden shrink-0" role="group" aria-label={m['probes.Quality Trend']()} data-trend-range>
										<button
											type="button"
											onclick={() => switchHistoryDays(7)}
											aria-pressed={historyDays === 7}
											class="px-2.5 py-1 text-xs transition-colors {historyDays === 7 ? 'bg-primary/10 text-primary font-medium' : 'text-text-muted hover:text-text'}"
										>{m['probes.Trend Days 7']()}</button>
										<button
											type="button"
											onclick={() => switchHistoryDays(30)}
											aria-pressed={historyDays === 30}
											class="px-2.5 py-1 text-xs transition-colors {historyDays === 30 ? 'bg-primary/10 text-primary font-medium' : 'text-text-muted hover:text-text'}"
										>{m['probes.Trend Days 30']()}</button>
									</div>
								{/if}
							</div>
							{#if trendOpen}
								{#if historyError}
									<p class="mt-2 text-xs text-error">{m['probes.Quality Error']()}: {historyError}</p>
								{:else if historyLoading && !historyReport}
									<p class="py-4 text-center text-xs text-muted">…</p>
								{:else if historyEmpty}
									<p class="py-4 text-center text-xs text-muted italic">{m['probes.Quality Trend Empty']()}</p>
								{:else if historyReport}
									{#each historyReport.groups ?? [] as g (g.name)}
										<div class="mb-3 last:mb-0 {g.role === 'reference' ? 'opacity-80' : ''}" data-trend-group={g.name}>
											<div class="flex items-center gap-2 mb-1.5">
												<h5 class="text-xs font-semibold {g.role === 'reference' ? 'text-text-muted' : 'text-text'}">{g.name}</h5>
												{#if g.role === 'reference'}
													<span class="badge badge-info !text-[0.625rem] !px-1.5">{m['probes.Quality Reference']()}</span>
												{/if}
											</div>
											<Chart option={trendChartOption(g)} height="200px" />
											{#if g.role === 'primary'}
												<!-- Verdict strip per vantage: one cell per bucket,
												     colored by the replayed verdict; gaps stay gaps. -->
												<div class="mt-2 space-y-1">
													{#each g.series ?? [] as s (s.vantage)}
														<div class="flex items-center gap-2">
															<span class="w-36 shrink-0 truncate font-mono text-xs text-text-muted" title={s.vantage}>
																{s.network_name || s.vantage}
															</span>
															<div class="flex flex-1 gap-[2px] overflow-hidden" role="img"
																aria-label="{s.network_name || s.vantage}: {s.points?.length ?? 0} buckets"
															>
																{#each s.points ?? [] as p (p.t)}
																	<span
																		class="h-3.5 min-w-[3px] flex-1 rounded-sm {trendStripCls(p.verdict)}"
																		title="{p.t} · {p.verdict} · {Math.round(p.ok_rate * 100)}%"
																	></span>
																{/each}
															</div>
														</div>
													{/each}
												</div>
											{/if}
										</div>
									{/each}
								{/if}
							{/if}
						</div>
					{/if}
				{/if}
			</div>

			<!-- Egress & paths (#716/#718/#719): the current egress identity
			     (latest public-IP echo round + ASN + local gateway) and the
			     latest traced path per external target. Recording only —
			     changes never notify. The summary in the collapsed header keeps
			     the current public IP visible without expanding. -->
			<div class="bg-surface border border-border rounded-lg p-4 mb-6" data-egress-panel>
				<button
					type="button"
					onclick={toggleEgressOpen}
					aria-expanded={egressOpen}
					aria-label={m['probes.Egress Panel Aria']()}
					class="flex w-full items-start justify-between gap-4 text-left"
				>
					<span class="flex min-w-0 flex-1 flex-col gap-0.5">
						<span class="flex items-center gap-2 text-sm font-semibold">
							<ChevronDown class="h-4 w-4 transition-transform {egressOpen ? '' : '-rotate-90'}" />
							{m['probes.Egress Panel Title']()}
						</span>
						<span class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-text-muted" data-egress-summary>
							{#if egressError}
								<span class="font-semibold text-error">{m['probes.Egress Fetch Failed']()}</span>
							{:else if egress === null}
								<span>…</span>
							{:else if centerEgress === null}
								<span>{m['probes.Egress No Data']()}</span>
							{:else}
								<span class="font-mono" data-egress-first-ip>{centerEgress.ips[0]?.ip ?? m['probes.Egress No Ip']()}</span>
								{#if centerEgress.ips.length > 1}
									<span>{m['probes.Egress Ip Count']({ count: centerEgress.ips.length })}</span>
									<span class="hidden md:inline" title={m['probes.Egress Pool Note']()}>{m['probes.Egress Pool Badge']()}</span>
								{/if}
								{#if centerEgress.ips[0]?.asn}
									<span>AS{centerEgress.ips[0].asn}</span>
								{/if}
								{#if paths !== null && paths.length > 0}
									<span>{m['probes.Paths Count']({ count: paths.length })}</span>
								{/if}
							{/if}
						</span>
					</span>
				</button>
				{#if egressOpen}
					<div class="mt-4 space-y-4">
						{#if egressError}
							<p class="text-sm text-error">{egressError}</p>
						{:else if egress === null}
							<p class="text-sm text-text-muted">…</p>
						{:else}
							<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
								{#each egress as v (v.vantage)}
									<div class="rounded-lg border border-border p-3" data-egress-card>
										<div class="mb-2 flex items-center justify-between gap-2">
											<span class="text-sm font-semibold">{vantageLabel(v)}</span>
											<span class="text-xs text-text-muted">{v.round_at ? formatTime(v.round_at) : ''}</span>
										</div>
										{#if v.ips.length === 0}
											<p class="text-xs text-text-muted">{m['probes.Egress No Ip']()}</p>
										{:else}
											<ul class="space-y-1.5">
												{#each v.ips as ip (ip.ip)}
													<li class="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm">
														<span class="font-mono">{ip.ip}</span>
														{#if ip.asn}
															<span class="badge badge-info !text-[0.625rem]" title={ip.as_name}>AS{ip.asn}</span>
														{/if}
														<span class="text-xs text-text-muted">{ip.sources?.join(' · ')}</span>
													</li>
												{/each}
											</ul>
											{#if v.ips.length > 1}
												<p class="mt-1.5 text-xs text-text-muted" title={m['probes.Egress Pool Note']()}>{m['probes.Egress Pool Badge']()}</p>
											{/if}
										{/if}
										{#if v.local_gateway}
											<p class="mt-2 text-xs text-text-muted">
												{m['probes.Egress Local']()}:
												<span class="font-mono">{v.local_iface} → {v.local_gateway}</span>
											</p>
										{/if}
										{#if v.sources.length > 0}
											<button
												type="button"
												class="mt-2 text-xs text-text-muted hover:text-text"
												onclick={() => (egressSourcesOpen = !egressSourcesOpen)}
												aria-expanded={egressSourcesOpen}
											>
												{m['probes.Egress Sources Ok']({ ok: v.sources.filter((s) => s.ok).length, total: v.sources.length })}
												<ChevronDown class="inline h-3 w-3 transition-transform {egressSourcesOpen ? '' : '-rotate-90'}" />
											</button>
											{#if egressSourcesOpen}
												<table class="mt-1.5 w-full text-xs" data-egress-sources>
													{#each v.sources as s (s.source)}
														<tr class="{s.ok ? '' : 'opacity-60'}">
															<td class="py-0.5 pr-2">{s.source}</td>
															<td class="py-0.5 pr-2 font-mono">{s.ok ? s.ip : ''}</td>
															<td class="py-0.5 pr-2 text-text-muted">{s.ok ? Math.round(s.ms) + 'ms' : (s.err || '').slice(0, 40)}</td>
														</tr>
													{/each}
												</table>
											{/if}
										{/if}
									</div>
								{/each}
							</div>
							{#if hasAgentTargets && !egress.some((v) => v.vantage !== 'center')}
								<p class="text-xs text-text-muted">{m['probes.Egress Agent Pending']()}</p>
							{/if}
						{/if}

						<div>
							<h4 class="mb-2 text-sm font-semibold">{m['probes.Paths Title']()}</h4>
							{#if pathsError}
								<p class="text-sm text-error">{pathsError}</p>
							{:else if paths === null}
								<p class="text-sm text-text-muted">…</p>
							{:else if paths.length === 0}
								<p class="text-sm text-text-muted">{m['probes.Paths None Yet']()}</p>
							{:else}
								<!-- One row per target (#UI-declutter): the per-vantage
									     table (rows = target × vantage, 13 targets × 3 vantages
									     = 39 mostly-green rows) collapsed into a state matrix —
									     one chip per vantage colored by path state, problem rows
									     float to the top. Click a chip for the hop-by-hop modal;
									     full detail lives one click away, healthy rows read at a
									     glance as a green strip. -->
								<div class="space-y-1.5" data-paths-matrix>
									<div class="flex items-center gap-2 text-xs text-text-muted">
										<span>{m['probes.Paths Matrix Hint']()}</span>
									</div>
									{#each pathGroups as g (g.targetId)}
										<div
											class="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md border bg-surface px-2.5 py-1.5 {g.worst === 'error' ? 'border-error/40' : g.worst === 'max_ttl' ? 'border-warning/40' : 'border-border/60'}"
											data-path-row
										>
											<span class="w-44 shrink-0 truncate text-sm font-medium {g.worst === 'error' ? 'text-error' : ''}" title={g.targetName}>{g.targetName}</span>
											{#each g.cells as c (c.sample.vantage)}
												<button
													type="button"
													class="inline-flex max-w-[13rem] items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-xs transition-colors {c.state === 'reached'
														? 'border-success/30 bg-success/5 text-success hover:bg-success/10'
														: c.state === 'error'
															? 'border-error/40 bg-error/10 text-error hover:bg-error/15'
															: 'border-warning/40 bg-warning/10 text-warning hover:bg-warning/15'}"
													title="{vantageLabel(c.sample)}: {pathStatusBadge(c.sample).label} · {m['probes.Paths Reached']()} {c.sample.reached_ttl || '—'} / {m['probes.Paths Reply Ttl']()} {c.sample.reply_ttl || '—'} · {m['probes.Paths Visible']()} {c.sample.visible_hops}\n{c.sample.resolved_ip} · {formatTime(c.sample.traced_at)}"
													onclick={() => openPathModal(c.sample)}
												>
													<span class="truncate">{vantageShortLabel(c.sample)}</span>
													{#if c.state === 'reached'}
														<span>{c.sample.reached_ttl || '—'}→{c.sample.reply_ttl || '—'}</span>
													{:else}
														<span>{c.state === 'error' ? '✕' : 'TTL'}</span>
													{/if}
												</button>
											{/each}
											<span class="ml-auto shrink-0 text-xs text-text-muted">{formatTime(g.tracedAt)}</span>
											<button
												type="button"
												class="btn btn-ghost btn-xs shrink-0"
												disabled={traceBusyId === g.targetId}
												onclick={() => traceNow(g.targetId)}
											>
												{traceBusyId === g.targetId ? m['probes.Paths Tracing']() : m['probes.Paths Trace Now']()}
											</button>
										</div>
									{/each}
								</div>
								<p class="mt-1.5 text-xs text-text-muted">{m['probes.Paths Silent Note']()}</p>
							{/if}
						</div>
					</div>
				{/if}
			</div>

			<!-- Cert expiry timeline (#276): TLS/http targets sorted by
			     days-left. Collapsed unless something expires inside the
			     warning window (first visit follows the data; manual toggles
			     remembered per browser). -->
			{#if certTimeline.length > 0}
				<div class="bg-surface border border-border rounded-lg p-4 mb-6" data-cert-panel>
					<div class="flex items-center justify-between gap-4 mb-3">
						<div class="flex items-center gap-1.5 min-w-0">
							<button
								type="button"
								onclick={toggleCertOpen}
								aria-expanded={certOpen}
								aria-label={m['probes.Overview Certs Aria']()}
								class="flex h-6 w-6 items-center justify-center rounded hover:bg-surface-2"
							>
								<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {certOpen ? '' : '-rotate-90'}" />
							</button>
							<h3 class="text-sm font-semibold text-text whitespace-nowrap">{m['probes.Cert Timeline']()}</h3>
							{#if certAlert}
								<span class="badge {certExpiredCount > 0 ? 'badge-error' : 'badge-warning'}">{certExpiringIds.size}</span>
							{/if}
							<p class="truncate text-xs text-muted">{m['probes.Cert Timeline Desc']()}</p>
						</div>
						<select
							value={expiryWarnDays}
							onchange={(e) => setExpiryWarn(Number((e.target as HTMLSelectElement).value))}
							class="input !w-auto text-xs shrink-0"
							aria-label={m['probes.Expiry Threshold']()}
						>
							{#each [15, 30, 60, 90] as d (d)}
								<option value={d}>{m['probes.Expiry Threshold Option']({ days: d })}</option>
							{/each}
						</select>
					</div>
					{#if certOpen}
						<div class="space-y-1.5">
							{#each certTimeline as e (e.t.id)}
								{@const pct = Math.max(2, Math.min(100, (e.days / 90) * 100))}
								{@const cls = e.days < 0 ? 'bg-error' : e.days < expiryWarnDays ? 'bg-warning' : 'bg-success'}
								<button
									type="button"
									onclick={() => openCerts(e.t)}
									class="w-full flex items-center gap-3 group text-left"
									title={e.notAfter}
								>
									<span class="w-40 shrink-0 truncate text-xs font-medium group-hover:text-primary">{e.t.name}</span>
									<span class="flex-1 h-3 rounded-full bg-border/50 overflow-hidden">
										<span class="block h-full {cls} rounded-full transition-all" style="width: {pct}%"></span>
									</span>
									<span class="w-20 shrink-0 text-right text-xs font-mono {e.days < expiryWarnDays ? 'text-warning' : 'text-muted'}">
										{e.days < 0 ? m['probes.Cert Expired']() : m['probes.Cert Days']({ days: e.days })}
									</span>
								</button>
							{/each}
						</div>
						{#if certTimeline.some((e) => e.days >= 0 && e.days < expiryWarnDays)}
							<p class="mt-3 text-xs text-warning">
								{m['probes.Cert Expiring Hint']()}
								<a href="/settings/notifications" class="text-primary hover:underline">{m['probes.Cert Configure Rule']()}</a>
							</p>
						{/if}
					{/if}
				</div>
			{/if}
		<!-- Batch toolbar (#276) -->
		{#if selectedIds.size > 0}
			<div class="mb-4 flex flex-wrap items-center gap-2 px-4 py-2.5 bg-primary/5 border border-primary/20 rounded-lg">
				<span class="text-sm font-medium text-primary">{m['probes.Batch Selected']({ count: selectedIds.size })}</span>
				<div class="flex-1"></div>
				<button onclick={batchEnable} disabled={batchBusy} class="btn btn-secondary !py-1 !px-3 text-xs">{m['probes.Batch Enable']()}</button>
				<button onclick={batchDisable} disabled={batchBusy} class="btn btn-secondary !py-1 !px-3 text-xs">{m['probes.Batch Disable']()}</button>
				<button onclick={batchInterval} disabled={batchBusy} class="btn btn-secondary !py-1 !px-3 text-xs">{m['probes.Batch Interval']()}</button>
				<button onclick={batchDelete} disabled={batchBusy} class="btn btn-secondary !py-1 !px-3 text-xs !text-error !border-error/30">{m['common.Delete']()}</button>
				<button onclick={() => (selectedIds = new Set())} disabled={batchBusy} class="btn btn-secondary !py-1 !px-3 text-xs">{m['common.Cancel']()}</button>
			</div>
		{/if}

		{#if error}
			<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error">
				{error}
			</div>
		{/if}

		{#if loading}
			<PageSkeleton type="table" />
		{:else if targets.length === 0}
			<EmptyState
				icon={ActivityIcon}
				title={m['probes.No Targets']()}
				description={m['probes.No Targets Desc']()}
				actionLabel={m['probes.Add Target']()}
				onAction={openCreate}
			/>
		{:else}
			<!-- Category sections (#613): three collapsible sub-tables — LAN,
			     external business, egress quality — one page-level search box
			     plus the problems/cert filters applying within each. An empty
			     section keeps its header + hint; a section with no SEARCH or
			     FILTER match hides itself entirely. -->
			{#snippet expandedRow(row: Record<string, unknown>)}
				{@const t = targets.find((x) => x.id === row.id)}
				{#if t}
					<div class="border-b border-border bg-surface-2/60 px-4 py-3" data-expanded-row>
						<div class="mb-2 flex flex-wrap items-center justify-between gap-3">
							<span class="text-xs font-semibold text-text">{m['probes.Expanded Latest']()}</span>
							<div class="flex items-center gap-2">
								<button
									onclick={() => triggerNow(t)}
									disabled={triggeringId !== null || isAgentOnly(t)}
									title={isAgentOnly(t) ? m['probes.Trigger Agent Only']() : ''}
									class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors disabled:opacity-50"
								>{triggeringId === t.id ? m['probes.Triggering']() : m['probes.Trigger']()}</button>
								<button
									onclick={() => openResults(t)}
									class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors"
								>{m['probes.View Results']()}</button>
								{#if t.module === 'tls' || t.module === 'http'}
									<button
										onclick={() => openCerts(t)}
										class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors"
									>{m['probes.View Cert']()}</button>
								{/if}
								<button
									onclick={() => openEdit(t)}
									class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors"
								>{m['common.Edit']()}</button>
							</div>
						</div>
						<div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
							{#each expandedTracks(t) as tr (tr.vantage)}
								<div class="rounded-md border border-border bg-surface px-3 py-2">
									<div class="flex flex-wrap items-center gap-2">
										<span class="font-mono text-xs text-text-muted">{tr.vantage}</span>
										<span class="badge {tr.status === 'success' ? 'badge-success' : tr.status === 'timeout' ? 'badge-warning' : 'badge-error'}">{tr.status}</span>
										{#if tr.latency_ms > 0}
											<span class="font-mono text-xs text-text-muted">{fmtLatency(tr.latency_ms)}</span>
										{/if}
										<span class="text-xs text-text-muted">{formatTime(tr.checked_at)}</span>
									</div>
									{#if tr.error_message}
										<p class="mt-1 break-words text-xs text-error">{tr.error_message}</p>
									{/if}
								</div>
							{:else}
								<p class="text-xs text-text-muted italic">{m['probes.Never Run']()}</p>
							{/each}
						</div>
					</div>
				{/if}
			{/snippet}
			<div class="bg-surface border border-border rounded-lg p-4">
				<div class="mb-4 flex flex-wrap items-center gap-2">
					<div class="relative min-w-[12rem] max-w-md flex-1">
						<Search class="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-muted pointer-events-none" />
						<input
							type="text"
							bind:value={searchQuery}
							placeholder={m['common.Search']() + '...'}
							aria-label={m['common.Search']()}
							class="input pl-10"
						/>
					</div>
					<button
						type="button"
						onclick={() => (problemFilter = !problemFilter)}
						aria-pressed={problemFilter}
						class="rounded-full border px-3 py-1.5 text-xs transition-colors {problemFilter ? 'border-error/50 bg-error/10 text-error' : 'border-border text-text-muted hover:text-text'}"
					>{m['probes.Filter Problems']()}{#if failingTargets.length > 0} · {failingTargets.length}{/if}</button>
					{#if pausedCount > 0}
						<!-- Disabled targets hide by default (#UI-declutter): the pill
						     brings the 60 paused rows back without a search. -->
						<button
							type="button"
							onclick={() => (showDisabled = !showDisabled)}
							aria-pressed={showDisabled}
							data-filter-disabled
							class="rounded-full border px-3 py-1.5 text-xs transition-colors {showDisabled ? 'border-primary/50 bg-primary/10 text-primary' : 'border-border text-text-muted hover:text-text'}"
						>{m['probes.Filter Disabled']()} · {pausedCount}</button>
					{/if}
					{#if certTimeline.length > 0}
						<button
							type="button"
							onclick={() => (certFilter = !certFilter)}
							aria-pressed={certFilter}
							class="rounded-full border px-3 py-1.5 text-xs transition-colors {certFilter ? 'border-warning/50 bg-warning/10 text-warning' : 'border-border text-text-muted hover:text-text'}"
						>{m['probes.Filter Certs']()}{#if certExpiringIds.size > 0} · {certExpiringIds.size}{/if}</button>
					{/if}
				</div>
				{#each sections as sec (sec.key)}
					{#if sec.rows.length > 0 || !(searchQuery || filterActive)}
						{@const open = sectionEffectiveOpen(sec.key, sec.rows.length)}
						<section class="mb-5 last:mb-0" data-category={sec.key}>
							<div class="flex items-center gap-3 border-b border-border pb-2 mb-3">
								<button
									type="button"
									class="flex min-w-0 flex-1 items-center gap-2 text-left"
									onclick={() => toggleSection(sec.key)}
									aria-expanded={open}
									aria-controls="probes-section-{sec.key}"
									aria-label={m['probes.Section Toggle']({ name: sec.label })}
								>
									<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {open ? '' : '-rotate-90'}" />
									<span class="whitespace-nowrap text-sm font-semibold text-text">{sec.label}</span>
									<span class="whitespace-nowrap text-xs text-text-muted">{sec.rows.length}</span>
									<!-- Failing badge: a collapsed section must still
									     scream its problems (the summary text stays,
									     the badge is the scannable signal). -->
									{#if sec.summary.bad > 0}
										<span class="badge badge-error !px-1.5 !py-0.5 !text-[0.625rem] shrink-0">{sec.summary.bad}</span>
									{/if}
									<span class="truncate text-xs text-text-muted">
										{#if sec.summary.paused > 0}
											{m['probes.Section Summary With Paused']({ enabled: sec.summary.enabled, ok: sec.summary.ok, bad: sec.summary.bad, paused: sec.summary.paused })}
										{:else}
											{m['probes.Section Summary']({ enabled: sec.summary.enabled, ok: sec.summary.ok, bad: sec.summary.bad })}
										{/if}
									</span>
								</button>
								<!-- Section select-all: works on this section's rows
								     only; the global batch toolbar merges selections. -->
								<input
									type="checkbox"
									class="checkbox shrink-0"
									checked={sectionAllSelected(sec)}
									onchange={() => toggleSelectSection(sec)}
									aria-label={m['probes.Select Section']({ name: sec.label })}
								/>
							</div>
							{#if open}
								<div id="probes-section-{sec.key}">
									<!-- LAN health strip (#615): one quiet row of per-vantage
									     verdict badges above the sub-table, fed by the same
									     /probe-quality fetch the egress panel uses. No lan
									     vantages → nothing renders. -->
									{#if sec.key === 'lan' && lanVantages.length > 0}
										<div class="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1" data-lan-health>
											{#each lanVantages as v (v.vantage)}
												<span class="inline-flex items-center gap-1.5">
													<span class="text-xs text-text-muted" title="{v.network_name ? v.vantage : ''}">{vantageLabel(v)}</span>
													<span class="badge {verdictCls(v.verdict)}" style={verdictStyle(v.verdict)}>
														{verdictLabel(v.verdict)} · {v.score}
													</span>
												</span>
											{/each}
										</div>
									{/if}
									{#if sec.rows.length === 0}
										<div class="py-3 flex flex-wrap items-center gap-3">
											<p class="text-xs text-text-muted italic">{categoryEmptyHint(sec.key)}</p>
											{#if sec.key === 'lan'}
												<button
													type="button"
													onclick={runAutogenSweep}
													disabled={sweepRunning}
													class="btn btn-secondary !py-1 !px-3 text-xs"
													data-lan-empty-sweep
												>
													{m['probes.Autogen Sweep Now']()}
												</button>
												{#if isAdmin}
													<a href="/settings#probes" class="text-xs text-primary hover:underline">{m['probes.Empty Go Settings']()}</a>
												{/if}
											{/if}
											{#if sec.key === 'quality' && isAdmin}
												<button
													type="button"
													onclick={enableQualityMatrix}
													disabled={qualityEnabling}
													class="btn btn-secondary !py-1 !px-3 text-xs"
													data-quality-empty-enable
												>
													{m['probes.Quality Enable Now']()}
												</button>
											{/if}
										</div>
									{:else}
										<DataTable
											{columns}
											rows={sec.rows as unknown as Record<string, unknown>[]}
											rowClassName={rowClass}
											expandedRowId={expandedId}
											expandedContent={expandedRow}
											searchableKeys={[]}
											emptyTitle={m['probes.No Targets']()}
										>
											{#snippet cell(row, col)}
												{#if col.key === 'select'}
													{@const t = targets.find((x) => x.id === row.id)}
													{#if t}
														<input
															type="checkbox"
															checked={selectedIds.has(t.id)}
															onchange={() => toggleSelected(t.id)}
															aria-label={m['probes.Batch Select Row']({ name: t.name })}
															class="checkbox"
														/>
													{/if}
												{:else if col.key === 'name'}
													{@const t = targets.find((x) => x.id === row.id)}
													{#if t}
														<span class="inline-flex items-center">
															<!-- The name is the troubleshoot affordance: click to
															     open the expandable row (per-vantage latest + full
															     error + quick actions). -->
															<button
																type="button"
																onclick={() => toggleExpand(t.id)}
																aria-expanded={expandedId === t.id}
																aria-label={m['probes.Inspect Row']({ name: t.name })}
																class="font-medium hover:text-primary transition-colors {expandedId === t.id ? 'text-primary' : ''}"
															>{t.name}</button>
															{@html sourceIcon(row)}
														</span>
													{/if}
												{:else if col.key === 'cert'}
													{@const t = targets.find((x) => x.id === row.id)}
													{#if t && (t.module === 'tls' || t.module === 'http') && certExpiry[t.id]}
														{@const days = certDayDelta(certExpiry[t.id])}
														<!-- The badge IS the cert button (the dedicated action
														     button moved into the expandable row). -->
														<button
															type="button"
															onclick={() => openCerts(t)}
															title={certExpiry[t.id]}
															class="badge {days < 0 ? 'badge-error' : days < 15 ? 'badge-warning' : 'badge-success'}"
														>{m['probes.Cert Days']({ days })}</button>
													{:else}
														<span class="text-text-muted text-xs">-</span>
													{/if}
												{:else if col.key === 'enabled'}
													{@const t = targets.find((x) => x.id === row.id)}
													{#if t}
														<button
															onclick={() => toggleEnabled(t)}
															role="switch"
															aria-checked={t.enabled}
															aria-label={t.enabled ? m['probes.Enabled']() : m['probes.Disabled']()}
															class="relative inline-flex h-5 w-9 items-center rounded-full transition-colors
																{t.enabled ? 'bg-success' : 'bg-border'}"
														>
															<span class="inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition-transform
																{t.enabled ? 'translate-x-4.5' : 'translate-x-0.5'}"></span>
														</button>
													{/if}
												{:else if col.key === 'actions'}
													{@const t = targets.find((x) => x.id === row.id)}
													{#if t}
														<div class="flex items-center gap-2">
															<button
																onclick={() => triggerNow(t)}
																disabled={triggeringId !== null || isAgentOnly(t)}
																title={isAgentOnly(t) ? m['probes.Trigger Agent Only']() : ''}
																class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors disabled:opacity-50"
															>{triggeringId === t.id ? m['probes.Triggering']() : m['probes.Trigger']()}</button>
															<button
																onclick={() => openResults(t)}
																class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors"
															>{m['probes.View Results']()}</button>
															<button
																onclick={() => openEdit(t)}
																class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors"
															>{m['common.Edit']()}</button>
															<button
																onclick={() => openDelete(t)}
																class="text-xs px-2 py-1 rounded text-error hover:bg-error/10 transition-colors"
															>{m['probes.Delete Target']()}</button>
														</div>
													{/if}
												{/if}
											{/snippet}
										</DataTable>
									{/if}
								</div>
							{/if}
						</section>
					{/if}
				{/each}
				{#if searchQuery && sections.every((s) => s.rows.length === 0)}
					<p class="py-6 text-center text-sm text-text-muted">{m['probes.No Match']()}</p>
				{:else if !searchQuery && filterActive && sections.every((s) => s.rows.length === 0)}
					<p class="py-6 text-center text-sm text-success">{m['probes.Filter No Problems']()}</p>
				{/if}
			</div>
		{/if}
		</div>
	{/if}

<!-- Create/Edit Modal -->
<Modal
	bind:open={editModalOpen}
	title={editingId === null ? m['probes.Add Target']() : m['probes.Edit Target']()}
>
	<form onsubmit={handleSubmit} class="space-y-4">
		<div>
			<label class="block text-xs text-text-muted mb-1" for="probe-name">{m['probes.Name']()}</label>
			<input
				id="probe-name"
				class="input"
				class:input-error={!!fieldErrors.name}
				bind:value={formName}
				onblur={() => validate('name', formName)}
				placeholder="github-tls"
			/>
			{#if fieldErrors.name}<p class="text-xs text-error mt-1">{fieldErrors.name}</p>{/if}
		</div>

		<div>
			<label class="block text-xs text-text-muted mb-1" for="probe-module">{m['probes.Module']()}</label>
			<select id="probe-module" class="input" bind:value={formModule}>
				<option value="http">http</option>
				<option value="tls">tls</option>
				<option value="tcp">tcp</option>
				<option value="icmp">icmp</option>
				<option value="dns">dns</option>
			</select>
			<p class="text-xs text-text-muted mt-1">{moduleHelp(formModule)}</p>
		</div>

		<!-- Per-module options (#605): only the selected module's fields render;
		     empty values are omitted from the payload on submit. -->
		{#if formModule === 'http'}
			<div class="rounded-md border border-border p-3 space-y-3">
				<p class="text-xs font-semibold text-text-muted">{m['probes.Options Title']()}</p>
				<div class="grid grid-cols-2 gap-3">
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-method">{m['probes.Opt Method']()}</label>
						<select id="probe-opt-method" class="input" bind:value={optMethod}>
							<option value="GET">GET</option>
							<option value="HEAD">HEAD</option>
						</select>
					</div>
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-status">{m['probes.Opt Expected Status']()}</label>
						<input id="probe-opt-status" class="input font-mono text-xs" bind:value={optExpectedStatus} placeholder="200,204" />
						{#if fieldErrors['options.expected_status']}
							<p class="text-xs text-error mt-1">{fieldErrors['options.expected_status']}</p>
						{/if}
					</div>
				</div>
				<div>
					<label class="block text-xs text-text-muted mb-1" for="probe-opt-keyword">{m['probes.Opt Keyword']()}</label>
					<input id="probe-opt-keyword" class="input" bind:value={optKeyword} placeholder="ok" />
				</div>
				<div class="flex items-end gap-3">
					<div class="flex-1">
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-keyword-mode">{m['probes.Opt Keyword Mode']()}</label>
						<select id="probe-opt-keyword-mode" class="input" bind:value={optKeywordMode}>
							<option value="contains">contains</option>
							<option value="not_contains">not_contains</option>
							<option value="regex">regex</option>
						</select>
					</div>
					<label class="flex items-center gap-2 text-sm text-text pb-2">
						<input type="checkbox" bind:checked={optIgnoreTls} class="checkbox" />
						{m['probes.Opt Ignore Tls']()}
					</label>
				</div>
			</div>
		{:else if formModule === 'dns'}
			<div class="rounded-md border border-border p-3 space-y-3">
				<p class="text-xs font-semibold text-text-muted">{m['probes.Options Title']()}</p>
				<div class="grid grid-cols-2 gap-3">
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-record">{m['probes.Opt Record']()}</label>
						<select id="probe-opt-record" class="input" bind:value={optRecord}>
							<option value="A">A</option>
							<option value="AAAA">AAAA</option>
							<option value="CNAME">CNAME</option>
							<option value="TXT">TXT</option>
						</select>
					</div>
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-resolver">{m['probes.Opt Resolver']()}</label>
						<input id="probe-opt-resolver" class="input font-mono text-xs" bind:value={optResolver} placeholder="223.5.5.5" />
						{#if fieldErrors['options.resolver']}
							<p class="text-xs text-error mt-1">{fieldErrors['options.resolver']}</p>
						{/if}
					</div>
				</div>
				<div>
					<label class="block text-xs text-text-muted mb-1" for="probe-opt-ips">{m['probes.Opt Expected Ips']()}</label>
					<input id="probe-opt-ips" class="input font-mono text-xs" bind:value={optExpectedIps} placeholder="1.2.3.4,5.6.7.8" />
					{#if fieldErrors['options.expected_ips']}
						<p class="text-xs text-error mt-1">{fieldErrors['options.expected_ips']}</p>
					{/if}
				</div>
			</div>
		{:else if formModule === 'tcp'}
			<div class="rounded-md border border-border p-3 space-y-3">
				<p class="text-xs font-semibold text-text-muted">{m['probes.Options Title']()}</p>
				<div class="grid grid-cols-2 gap-3">
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-send">{m['probes.Opt Send']()}</label>
						<input id="probe-opt-send" class="input font-mono text-xs" bind:value={optSend} placeholder="GET / HTTP/1.0" />
					</div>
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-expect">{m['probes.Opt Expect']()}</label>
						<input id="probe-opt-expect" class="input font-mono text-xs" bind:value={optExpect} placeholder="220" />
					</div>
				</div>
				<div>
					<label class="block text-xs text-text-muted mb-1" for="probe-opt-expect-mode">{m['probes.Opt Expect Mode']()}</label>
					<select id="probe-opt-expect-mode" class="input" bind:value={optExpectMode}>
						<option value="contains">contains</option>
						<option value="regex">regex</option>
					</select>
				</div>
			</div>
		{:else if formModule === 'icmp'}
			<!-- #744: burst sampling — loss % / jitter become measurable only
			     when a round carries several echoes. Empty count = legacy
			     single ping. -->
			<div class="rounded-md border border-border p-3 space-y-3">
				<p class="text-xs font-semibold text-text-muted">{m['probes.Options Title']()}</p>
				<div class="grid grid-cols-2 gap-3">
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-burst-count">{m['probes.Opt Burst Count']()}</label>
						<input id="probe-opt-burst-count" class="input font-mono text-xs" bind:value={optBurstCount} placeholder="10" inputmode="numeric" />
						{#if fieldErrors['options.burst_count']}
							<p class="text-xs text-error mt-1">{fieldErrors['options.burst_count']}</p>
						{/if}
					</div>
					<div>
						<label class="block text-xs text-text-muted mb-1" for="probe-opt-burst-interval">{m['probes.Opt Burst Interval']()}</label>
						<input id="probe-opt-burst-interval" class="input font-mono text-xs" bind:value={optBurstIntervalMs} placeholder="20" inputmode="numeric" />
						{#if fieldErrors['options.burst_interval_ms']}
							<p class="text-xs text-error mt-1">{fieldErrors['options.burst_interval_ms']}</p>
						{/if}
					</div>
				</div>
				<p class="text-[0.625rem] leading-tight text-text-muted">{m['probes.Burst Note']()}</p>
			</div>
		{/if}

		<div>
			<label class="block text-xs text-text-muted mb-1" for="probe-target">{m['probes.Target']()}</label>
			<input
				id="probe-target"
				class="input font-mono text-xs"
				class:input-error={!!fieldErrors.target}
				bind:value={formTarget}
				onblur={() => validate('target', formTarget.trim())}
				placeholder={targetPlaceholder(formModule)}
			/>
			{#if fieldErrors.target}<p class="text-xs text-error mt-1">{fieldErrors.target}</p>{/if}
			{#if formDeviceId}
				<p class="text-xs text-text-muted mt-1">{m['probes.Device Bound']({ id: formDeviceId })}</p>
			{/if}
		</div>

		<div>
			<label class="block text-xs text-text-muted mb-1" for="probe-vantage">{m['probes.Vantage']()}</label>
			<select id="probe-vantage" class="input" bind:value={formVantage}>
				{#each vantageOptions as opt (opt.value)}
					<option value={opt.value}>{opt.label}</option>
				{/each}
			</select>
			<p class="text-xs text-text-muted mt-1">{m['probes.Vantage Help']()}</p>
			{#if formVantage === 'all' && agentIds.length === 0}
				<p class="text-xs text-warning mt-1">{m['probes.Vantage All No Agents']()}</p>
			{/if}
		</div>

		<div class="grid grid-cols-2 gap-4">
			<div>
				<label class="block text-xs text-text-muted mb-1" for="probe-interval">{m['probes.Interval']()}</label>
				<input
					id="probe-interval"
					type="number"
					class="input"
					class:input-error={!!fieldErrors.interval_seconds}
					bind:value={formInterval}
					onblur={() => validate('interval_seconds', formInterval)}
					min="10"
					max="86400"
				/>
				{#if fieldErrors.interval_seconds}
					<p class="text-xs text-error mt-1">{fieldErrors.interval_seconds}</p>
				{:else}
					<p class="text-xs text-text-muted mt-1">{m['probes.Interval Help']()}</p>
				{/if}
			</div>
			<div>
				<label class="block text-xs text-text-muted mb-1" for="probe-timeout">{m['heartbeat.Timeout']()}</label>
				<input
					id="probe-timeout"
					type="number"
					class="input"
					class:input-error={!!fieldErrors.timeout_seconds}
					bind:value={formTimeout}
					onblur={() => validate('timeout_seconds', formTimeout)}
					min="1"
					max="60"
				/>
				{#if fieldErrors.timeout_seconds}
					<p class="text-xs text-error mt-1">{fieldErrors.timeout_seconds}</p>
				{:else}
					<p class="text-xs text-text-muted mt-1">{m['probes.Timeout Help']()}</p>
				{/if}
			</div>
		</div>

		<div>
			<label class="block text-xs text-text-muted mb-1" for="probe-notes">{m['probes.Notes']()}</label>
			<textarea id="probe-notes" class="input" rows="2" bind:value={formNotes} onblur={() => validate('notes', formNotes)}></textarea>
			{#if fieldErrors.notes}<p class="text-xs text-error mt-1">{fieldErrors.notes}</p>{/if}
		</div>

		<label class="flex items-center gap-2 text-sm text-text">
			<input type="checkbox" bind:checked={formEnabled} class="checkbox" />
			{m['probes.Enabled']()}
		</label>

		<div class="flex justify-end gap-2 pt-2">
			<button type="button" class="btn btn-secondary" onclick={() => (editModalOpen = false)}>{m['common.Cancel']()}</button>
			<button type="submit" class="btn btn-primary" disabled={formLoading}>
				{editingId === null ? m['probes.Add Target']() : m['common.Save']()}
			</button>
		</div>
	</form>
</Modal>

<!-- Results history Modal: chart first (latency lines per vantage + status
     timeline), raw rows one tab away. -->
<Modal
	bind:open={resultsModalOpen}
	title={m['probes.Results Title']({ name: resultsTarget?.name || '' })}
	maxWidth="56rem"
>
	{#if resultsLoading}
		<div class="py-8 text-center text-sm text-text-muted">…</div>
	{:else if results.length === 0}
		<div class="py-8 text-center">
			<p class="text-sm text-text-muted">{m['probes.No Results']()}</p>
			<p class="text-xs text-text-muted mt-1">{m['probes.No Results Desc']()}</p>
		</div>
	{:else}
		{#if vantageTracks.length >= 2}
			<!-- Latest-per-vantage panel (#277): the side-by-side "where is it
			     reachable from" view; highlighted when tracks disagree. -->
			<div class="mb-3 rounded-lg border p-3 {vantageDisagree ? 'border-warning/50 bg-warning/5' : 'border-border'}">
				<div class="flex items-center gap-2 mb-2">
					<span class="text-xs font-semibold text-text">{m['probes.Vantage Latest']()}</span>
					{#if vantageDisagree}
						<span class="badge badge-warning">{m['probes.Vantage Diff']()}</span>
					{/if}
				</div>
				<div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
					{#each vantageTracks as track (track.vantage)}
						{@const s = track.latest?.status}
						<div class="flex items-center gap-2 rounded-md border border-border bg-surface px-2.5 py-1.5">
							<span class="text-xs font-mono text-text-muted shrink-0" title={track.vantage}>{track.vantage}</span>
							<span class="badge {s === 'success' ? 'badge-success' : s === 'timeout' ? 'badge-warning' : 'badge-error'}">{s || '—'}</span>
							{#if track.latest && track.latest.latency_ms > 0}
								<span class="text-xs font-mono text-text-muted">{fmtLatency(track.latest.latency_ms)}</span>
							{/if}
							<span class="flex-1"></span>
							<span class="text-xs text-text-muted shrink-0">{m['probes.Vantage Samples']({ count: track.samples })}</span>
						</div>
					{/each}
				</div>
			</div>
		{/if}
		<div class="flex items-center gap-1 mb-3 border-b border-border">
			<button
				type="button"
				onclick={() => (resultsTab = 'chart')}
				class="px-3 py-1.5 text-sm rounded-t-md transition-colors {resultsTab === 'chart' ? 'text-primary border-b-2 border-primary font-medium' : 'text-text-muted hover:text-text'}"
			>{m['probes.Tab Chart']()}</button>
			<button
				type="button"
				onclick={() => (resultsTab = 'detail')}
				class="px-3 py-1.5 text-sm rounded-t-md transition-colors {resultsTab === 'detail' ? 'text-primary border-b-2 border-primary font-medium' : 'text-text-muted hover:text-text'}"
			>{m['probes.Tab Detail']()}</button>
			<span class="flex-1"></span>
			<span class="text-xs text-text-muted">{m['probes.Vantage Samples']({ count: resultsTotal })}</span>
		</div>
		{#if resultsTab === 'chart'}
			<div class="flex items-center justify-between gap-2 mb-1">
				<div class="text-xs font-semibold text-text">
					{chartMode === 'total'
						? m['probes.Latency Chart']()
						: chartMode === 'burst'
							? m['probes.Burst Chart']()
							: m['probes.Phases Chart']()}
				</div>
				<div class="flex gap-2">
					{#if burstAvailable}
						<!-- #744: loss/jitter view, only for burst-sampling targets. -->
						<div class="flex rounded-md border border-border text-xs overflow-hidden" data-burst-toggle>
							<button
								type="button"
								onclick={() => (chartMode = 'burst')}
								class="px-2.5 py-1 transition-colors {chartMode === 'burst' ? 'bg-primary text-white' : 'text-text-muted hover:text-text'}"
							>{m['probes.Chart Burst']()}</button>
						</div>
					{/if}
					{#if hasPhaseData(phaseRows)}
						<!-- #717: total vs per-stage switch. Only offered when the
						     target's module actually produced phase rows. -->
						<div class="flex rounded-md border border-border text-xs overflow-hidden" data-phase-toggle>
							<button
								type="button"
								onclick={() => (chartMode = 'total')}
								class="px-2.5 py-1 transition-colors {chartMode === 'total' ? 'bg-primary text-white' : 'text-text-muted hover:text-text'}"
							>{m['probes.Chart Total']()}</button>
							<button
								type="button"
								onclick={() => (chartMode = 'phases')}
								class="px-2.5 py-1 transition-colors {chartMode === 'phases' ? 'bg-primary text-white' : 'text-text-muted hover:text-text'}"
							>{m['probes.Chart Stages']()}</button>
						</div>
					{/if}
				</div>
			</div>
			{#if chartMode === 'total'}
				<Chart option={latencyChartOption} height="240px" />
			{:else if chartMode === 'burst'}
				<Chart option={burstChartOption} height="240px" />
				<p class="mt-1 text-[0.625rem] leading-tight text-text-muted">{m['probes.Burst Note']()}</p>
			{:else}
				<Chart option={phasesChartOption} height="240px" />
				<p class="mt-1 text-[0.625rem] leading-tight text-text-muted">{m['probes.Phases Note']()}</p>
			{/if}
			<div class="mt-4">
				<div class="text-xs font-semibold text-text mb-2">{m['probes.Status Timeline']()}</div>
				<div class="space-y-1.5">
					{#each vantageTracks as track (track.vantage)}
						{@const pct = track.samples > 0 ? Math.round((track.okCount / track.samples) * 100) : 0}
						<div class="flex items-center gap-2">
							<span class="w-36 shrink-0 truncate font-mono text-xs text-text-muted" title={track.vantage}>{track.vantage}</span>
							<div class="flex flex-1 gap-[2px] overflow-hidden" role="img"
								aria-label="{track.vantage}: {pct}% {m['probes.Success Rate']()}">
								{#each track.rows as r (r.id)}
									<span
										class="h-4 min-w-[3px] flex-1 rounded-sm {statusStripCls(r.status)}"
										title="{formatTime(r.checked_at)} · {r.status}{r.error_message ? ` · ${r.error_message}` : ''}"
									></span>
								{/each}
							</div>
							<span class="w-14 shrink-0 text-right text-xs font-mono {pct >= 100 ? 'text-success' : pct >= 50 ? 'text-warning' : 'text-error'}">{pct}%</span>
						</div>
					{/each}
				</div>
			</div>
		{:else}
			<p class="text-xs text-text-muted mb-2">{resultsTotal}</p>
			<div class="max-h-[45vh] overflow-y-auto">
				<DataTable
					columns={resultColumns}
					rows={results as unknown as Record<string, unknown>[]}
					searchableKeys={[]}
					emptyTitle={m['probes.No Results']()}
				/>
			</div>
		{/if}
	{/if}
</Modal>

<!-- Delete confirm -->
<ConfirmDialog
	bind:open={deleteDialogOpen}
	title={m['probes.Delete Title']()}
	message={m['probes.Delete Message']({ name: deleteTarget?.name || '' })}
	confirmLabel={m['common.Delete']()}
	confirmVariant="danger"
	onConfirm={confirmDelete}
/>

<!-- Certificate chain (shared component, same DTO as the device endpoint) -->
<CertificateModal bind:open={certModalOpen} portCerts={certPortCerts} />

<!-- Path detail (#719): hop table of one trace. -->
<Modal bind:open={pathModalOpen} title={m['probes.Paths Modal Title']()} maxWidth="48rem" onClose={closePathModal}>
	{#if pathModalSample}
		<div class="space-y-3">
			<p class="text-sm text-text-muted">
				{pathModalSample.target_name}
				· {vantageLabel(pathModalSample)}
				· <span class="font-mono">{pathModalSample.resolved_ip}</span>
				· {pathModalSample.method.toUpperCase()}
				· {m['probes.Paths Reached']()} {pathModalSample.reached_ttl || '—'}
				{#if pathModalSample.reply_ttl}
					· {m['probes.Paths Reply Ttl']()} {pathModalSample.reply_ttl}
				{/if}
				· {formatTime(pathModalSample.traced_at)}
			</p>
			{#if pathModalSample.err}
				<p class="text-sm text-error">{pathModalSample.err}</p>
			{/if}
			<div class="max-h-80 overflow-y-auto">
				<table class="w-full text-sm" data-path-hops>
					<thead>
						<tr class="border-b border-border text-left text-xs text-text-muted">
							<th class="py-1.5 pr-3">TTL</th>
							<th class="py-1.5 pr-3">{m['probes.Paths Hop Ip']()}</th>
							<th class="py-1.5 pr-3">{m['probes.Paths Hop Rtt']()}</th>
						</tr>
					</thead>
					<tbody>
						{#each pathModalSample.hops as hop (hop.ttl)}
							<tr
								class="border-b border-border/50 {hop.ip && hop.ip === pathModalSample.resolved_ip
									? 'bg-success/10 font-medium'
									: ''}"
							>
								<td class="py-1.5 pr-3">{hop.ttl}</td>
								<td class="py-1.5 pr-3 font-mono">{hop.ip || '—'}</td>
								<td class="py-1.5 pr-3">{hop.ip && hop.ms ? Math.round(hop.ms) + 'ms' : ''}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
			<p class="text-xs text-text-muted">{m['probes.Paths Silent Note']()}</p>
		</div>
	{/if}
</Modal>

<!-- Quality episodes: last-24h list (#720). -->
<Modal bind:open={episodesModalOpen} title={m['probes.Episodes Modal Title']()} maxWidth="44rem" onClose={closeEpisodesModal}>
	<div class="max-h-[70vh] space-y-2 overflow-y-auto" data-episodes-modal>
		{#each episodes ?? [] as episode (episode.id)}
			<EpisodeDetail {episode} />
		{:else}
			<p class="text-sm text-text-muted">{m['probes.Episode Empty']()}</p>
		{/each}
	</div>
</Modal>
