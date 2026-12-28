<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
import { onMount } from 'svelte';
import { writable } from 'svelte/store';
import Chart from '#lib/components/Chart.svelte';
import DashboardWidget from '#lib/components/DashboardWidget.svelte';
import WidgetPicker from '#lib/components/WidgetPicker.svelte';
import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
import Modal from '#lib/components/Modal.svelte';
import NetworkSuggestModal from '#lib/components/NetworkSuggestModal.svelte';
import OnboardingChecklist from '#lib/components/OnboardingChecklist.svelte';
import PageSkeleton from '#lib/components/PageSkeleton.svelte';
import EmptyState from '#lib/components/EmptyState.svelte';
import { browser } from '$app/env';
import { api } from '#lib/api/client.ts';
import { m } from '#lib/i18n-paraglide.ts';
import { buildPie3d, buildVBar3d, buildHBar3d, type Pie3dItem } from '#lib/charts/chart3d.ts';
	import { Plus, RotateCw, Puzzle, BarChart3, AlertTriangle, CheckCircle2, Radar, CircleHelp } from '@lucide/svelte';
	import { goto } from '$app/navigation';
	import { formatDuration } from '#lib/utils/format.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { scanRunStatusBadge } from '#lib/utils/badges.ts';
	import { formatTime } from '#lib/utils/index.ts';
	import { createPolling } from '#lib/utils/polling.ts';
	import { auth } from '#lib/stores/auth.ts';
	import type { EChartsOption } from '#lib/charts/echarts.ts';
	import type { DashboardListItem, DashboardWidgetConfig, ProbeQualityReport } from '#lib/types/index.ts';

	interface DeviceStats {
		by_status: { online: number; offline: number; unknown: number };
	}

	interface Device {
		id: string;
		name: string;
		type: string;
		location: string;
		status: string;
	}

	interface DevicesResponse {
		devices: Device[];
		total: number;
	}

	// Overview mirrors GET /dashboard/overview: the aggregated payload that
	// feeds the type/location distributions (full population, not a 200-row
	// sample), scan activity, and the offline-device list.
	interface OverviewScanRun {
		id: number; task_id: number; status: string;
		total_hosts: number; alive_hosts: number; new_hosts: number;
		duration_ms: number; error_message?: string;
		started_at?: string; finished_at?: string;
	}
	interface OverviewDevice {
		id: number; name: string; ip_address: string;
		type: string; status: string; last_scanned_at?: string;
	}
	interface OverviewResponse {
		devices: {
			total: number; online: number; offline: number; unknown: number; online_rate: number;
			by_type: Record<string, number>;
			by_location: Record<string, number>;
			// Asset-ledger calibers (#669): ACTIVE devices only; by_tag counts
			// a device once per carried tag (sum may exceed active total).
			by_lifecycle?: Record<string, number>;
			by_tag?: Record<string, number>;
		};
		scanning: {
			tasks_total: number; runs_total: number;
			recent_runs: OverviewScanRun[];
			runs_by_status: Record<string, number>;
			last_discovery?: OverviewScanRun;
		};
		abnormal: OverviewDevice[];
		generated: string;
	}

	// GET /changes: feeds the builtin "recent changes" list widget.
	interface ChangeRow {
		id: number;
		change_type: string; // device_added | device_changed | device_lost | device_config_changed | ...
		entity_type: string;
		before_data?: string;
		after_data?: string;
		detected_at: string;
	}
	interface ChangesResponse {
		changes: ChangeRow[];
		total: number;
	}

	// GET /probe-targets: feeds the builtin "probe status" list widget. Only
	// the fields the widget renders are declared.
	interface ProbeTargetRow {
		id: number;
		name: string;
		target: string;
		enabled: boolean;
		last_run_at?: string;
		last_status?: string;
		last_latency_ms?: number;
	}
	interface ProbeTargetsResponse {
		targets: ProbeTargetRow[];
		total: number;
	}

	// DashboardConfig is the shared API shape (from #lib/types/index.ts). The route
	// keeps a local alias so the DashboardConfigsResponse + editingWidget types
	// read naturally, and WidgetState extends it with runtime UI fields (#71).
	type DashboardConfig = DashboardWidgetConfig;

	interface DashboardConfigsResponse {
		configs: DashboardConfig[];
		total: number;
	}

	interface WidgetState extends DashboardConfig {
		chartOption: EChartsOption;
		loading: boolean;
		// Rows for builtin list widgets (type "list"); chart widgets leave it
		// empty and render chartOption instead.
		listItems?: DashboardListItem[];
	}

	// loading is a writable store (not $state). A bare {#if loading} backed by
	// $state failed to re-evaluate under prerender hydration: the {#if}'s
	// dependency subscription never fired on the true→false transition, even
	// though the assignment happened (verified via console). Other $state vars
	// (overview/stats) in the same component updated fine, so this is specific
	// to the {#if <state-var>} re-evaluation path. A store with the $ prefix
	// ($loading) uses Svelte's long-stable auto-subscription, which reliably
	// re-renders. (devices/+page.svelte uses $state loading and works: the
	// difference is unrooted in Svelte 5 runes hydration; the store sidesteps it.)
	const loading = writable(true);
	let refreshing = $state(false);
	let lastUpdated = $state<Date | null>(null);
	let stats = $state<DeviceStats | null>(null);
	let devices = $state<Device[]>([]);
	let overview = $state<OverviewResponse | null>(null);
	let widgets = $state<WidgetState[]>([]);
	let useCustomLayout = $state(false);
	// isAdmin is derived from the $auth store. The previous implementation kept
	// it as a $state updated by a top-level auth.subscribe() that never
	// unsubscribed: that subscription during component init poisoned Svelte 5's
	// effect scheduler under hydration and froze the DOM on the loading skeleton
	// (data loaded, $state set, but no re-render). Deriving from $auth directly
	// aligns with how +layout.svelte already consumes the store.
	let isAdmin = $derived($auth.user?.role === 'admin');
	// First-use smart scan flow (#678): the empty-state "Scan Network" button
	// opens the detected-networks picker instead of a bare page hop.
	let smartScanOpen = $state(false);

	let pickerOpen = $state(false);
	let editingWidget = $state<DashboardConfig | null>(null);
	let confirmOpen = $state(false);
	let removingWidgetId = $state<number | null>(null);
	let helpOpen = $state(false);

	let draggedId: number | null = $state(null);
	let refreshTimers: (() => void)[] = [];

	// ipv4OrV6 matches a bare IPv4 (a.b.c.d) or IPv6 literal. Used to detect
	// when a device's stored name has degenerated to an IP (common after a DHCP
	// roam: a scanner first discovered the host at .170 and recorded that IP as
	// the name, then DHCP reassigned .167: the name field did not follow the
	// roam). In that case we show the CURRENT ip_address instead, so the device
	// list name, IP column, and search link all agree (#197).
	const IPV4_OR_V6 = /^(\d{1,3}\.){3}\d{1,3}$|^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;
	function displayName(dev: OverviewDevice): string {
		// User-set names are always honored; a degenerated IP name should not
		// override the live ip_address (which is what the search link uses).
		if (dev.name && !IPV4_OR_V6.test(dev.name)) return dev.name;
		return dev.ip_address;
	}

	function getCSSVar(name: string, fallback: string): string {
		return getComputedStyle(document.documentElement)
			.getPropertyValue(name)
			.trim() || fallback;
	}

	function getTextColor(): string {
		return getCSSVar('--color-text', '#e5e7eb');
	}

	function getTextMutedColor(): string {
		return getCSSVar('--color-text-muted', '#6b7280');
	}

	function getBorderColor(): string {
		return getCSSVar('--color-border', '#1f2937');
	}

	function getPrimaryColor(): string {
		return getCSSVar('--color-primary', '#6366f1');
	}

	// ── Chart dimension (2D/3D toggle) ──
	// Mirrors the topology view's 2D/3D segmented pill. The 3D forms are
	// isometric pseudo-3D drawn by custom-series builders (lib/charts/
	// chart3d.ts) — no echarts-gl (not echarts-6-compatible) and no extra
	// dependency. Preference persists in localStorage; the gauge card has no
	// 3D analog and stays 2D in both modes.
	//
	// A writable STORE, not $state: this page is prerendered, and under
	// hydration a bare $state flip did not re-render the chart options'
	// template expressions (the same sickness that forced `loading` into a
	// store — see the note above loadAll). The $store auto-subscription path
	// is the reliable one on this page.
	const CHART_DIM_KEY = 'dashboard.chartDim';
	const chartDim = writable<'2d' | '3d'>(
		browser && localStorage.getItem(CHART_DIM_KEY) === '3d' ? '3d' : '2d'
	);
	function setChartDim(dim: '2d' | '3d') {
		chartDim.set(dim);
		if (browser) {
			try {
				localStorage.setItem(CHART_DIM_KEY, dim);
			} catch {
				/* private mode: preference just won't persist */
			}
		}
	}

	// ── Chart builders (for default fallback layout) ──
	// Each family card shares its data preparation between the 2D builder and
	// the 3D wrapper (statusPieItems / typePieItems / locationEntries /
	// lifecycleEntries / tagEntries), so the two dimensions can never drift.

	// statusPieItems: the shared status-slice payload (2D donut + 3D pie).
	function statusPieItems(data: DeviceStats): Pie3dItem[] {
		const { online = 0, offline = 0, unknown = 0 } = data.by_status;
		return [
			{ name: m["devices.Online"](), value: online, color: getPrimaryColor() },
			{ name: m["devices.Offline"](), value: offline, color: getCSSVar('--color-error', '#ef4444') },
			{ name: m["devices.Unknown"](), value: unknown, color: getTextMutedColor() }
		];
	}

	function buildStatusPie(data: DeviceStats): EChartsOption {
		const items = statusPieItems(data);
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
			legend: {
				orient: 'vertical',
				right: 10,
				top: 'center',
				textStyle: { color: getTextMutedColor() }
			},
			series: [{
				type: 'pie',
				radius: ['40%', '70%'],
				center: ['40%', '50%'],
				avoidLabelOverlap: false,
				itemStyle: { borderRadius: 6, borderColor: 'transparent', borderWidth: 2 },
				label: { show: false },
				emphasis: {
					label: { show: true, fontSize: 14, fontWeight: 'bold', color: getTextColor() }
				},
				data: items.map((it) => ({ value: it.value, name: it.name, itemStyle: { color: it.color } }))
			}]
		};
	}

	function buildStatusPie3d(data: DeviceStats): EChartsOption {
		return buildPie3d(statusPieItems(data));
	}

	function buildHeartbeatGauge(data: DeviceStats): EChartsOption {
		const { online = 0, offline = 0, unknown = 0 } = data.by_status;
		const total = online + offline + unknown;
		const rate = total > 0 ? Math.round((online / total) * 100) : 0;
		const primary = getPrimaryColor();
		return {
			backgroundColor: 'transparent',
			series: [{
				type: 'gauge',
				startAngle: 200,
				endAngle: -20,
				min: 0,
				max: 100,
				splitNumber: 10,
				itemStyle: { color: primary },
				progress: { show: true, width: 18 },
				pointer: { show: false },
				axisLine: { lineStyle: { width: 18, color: [[1, getBorderColor()]] } },
				axisTick: { show: false },
				splitLine: { show: false },
				axisLabel: { show: false },
				title: { fontSize: 14, color: getTextMutedColor(), offsetCenter: [0, '70%'] },
				detail: {
					valueAnimation: true,
					fontSize: 28,
					fontWeight: 'bold',
					color: primary,
					offsetCenter: [0, '40%'],
					formatter: '{value}%'
				},
				data: [{ value: rate, name: m["heartbeat.Success Rate"]() }]
			}]
		};
	}

	// typePieItems: full-population type slices (2D donut + 3D pie). Color map
	// keyed on the RAW type token (pc/embedded/...), NOT the translated label.
	// The old version keyed on the translated label, which broke under i18n
	// (zh label "嵌入式" never matched the "Embedded" key, so every non-PC
	// slice fell back to cyan).
	function typePieItems(byType: Record<string, number>): Pie3dItem[] {
		const colorByType: Record<string, string> = {
			pc: getPrimaryColor(),
			embedded: getCSSVar('--color-accent', '#818cf8'),
			iot: getCSSVar('--color-accent-purple', '#a78bfa'),
			server: getCSSVar('--color-success', '#22c55e'),
			camera: getCSSVar('--color-accent-cyan', '#67e8f9'),
			switch: getCSSVar('--color-warning', '#f59e0b'),
			router: getCSSVar('--color-accent-purple', '#ec4899'),
			firewall: getCSSVar('--color-error', '#ef4444'),
			nas: getCSSVar('--color-info', '#14b8a6'),
			phone: getCSSVar('--color-warning', '#f97316'),
			printer: getCSSVar('--color-info', '#0ea5e9'),
			other: getCSSVar('--color-accent-cyan', '#67e8f9'),
			unknown: getCSSVar('--color-accent-cyan', '#67e8f9')
		};
		const typeLabel: Record<string, string> = {
			pc: m["devices.PC"](),
			embedded: m["devices.Embedded"](),
			iot: m["devices.IoT"](),
			server: m["devices.Server"](),
			camera: m["devices.Camera"](),
			switch: m["devices.Switch"](),
			router: m["devices.Router"](),
			firewall: m["devices.Firewall"](),
			nas: m["devices.NAS"](),
			phone: m["devices.Phone"](),
			printer: m["devices.Printer"](),
			other: m["devices.Other"](),
			unknown: m["devices.Other"]()
		};
		// Prefer the full-population overview.by_type when available; fall back to
		// the 200-row device sample so the chart still renders if overview failed.
		const source = (overview?.devices.by_type && Object.keys(overview.devices.by_type).length > 0)
			? overview.devices.by_type
			: byType;
		return Object.entries(source)
			.sort((a, b) => b[1] - a[1])
			.map(([type, value]) => ({
				name: typeLabel[type] ?? type,
				value,
				color: colorByType[type] ?? getCSSVar('--color-accent-cyan', '#67e8f9')
			}));
	}

	function buildTypePie(byType: Record<string, number>): EChartsOption {
		const pieData = typePieItems(byType);
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
			legend: {
				orient: 'vertical',
				right: 10,
				top: 'center',
				textStyle: { color: getTextMutedColor() }
			},
			series: [{
				type: 'pie',
				radius: ['40%', '70%'],
				center: ['40%', '50%'],
				avoidLabelOverlap: false,
				itemStyle: { borderRadius: 6, borderColor: 'transparent', borderWidth: 2 },
				label: { show: false },
				emphasis: {
					label: { show: true, fontSize: 14, fontWeight: 'bold', color: getTextColor() }
				},
				data: pieData.length > 0
					? pieData.map((it) => ({ value: it.value, name: it.name, itemStyle: { color: it.color } }))
					: [{ value: 0, name: m["dashboard.No Data"](), itemStyle: { color: getBorderColor() } }]
			}]
		};
	}

	function buildTypePie3d(byType: Record<string, number>): EChartsOption {
		return buildPie3d(typePieItems(byType));
	}

	// locationEntries: count-sorted location distribution, full population
	// preferred (2D bars + 3D bars).
	function locationEntries(devs: Device[]): [string, number][] {
		const sample: Record<string, number> = {};
		for (const d of devs) {
			const loc = d.location || 'N/A';
			sample[loc] = (sample[loc] || 0) + 1;
		}
		const source = (overview?.devices.by_location && Object.keys(overview.devices.by_location).length > 0)
			? overview.devices.by_location
			: sample;
		return Object.entries(source).sort((a, b) => b[1] - a[1]);
	}

	function buildLocationBar(devs: Device[]): EChartsOption {
		const entries = locationEntries(devs);
		const border = getBorderColor();
		const primary = getPrimaryColor();
		if (entries.length === 0) {
			return {
				backgroundColor: 'transparent',
				title: {
					text: m["dashboard.No Data"](),
					left: 'center',
					top: 'center',
					textStyle: { color: getTextMutedColor(), fontSize: 14 }
				}
			};
		}
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'axis' },
			grid: { left: '3%', right: '4%', bottom: '3%', containLabel: true },
			xAxis: {
				type: 'category',
				data: entries.map((e) => e[0]),
				axisLabel: { color: getTextMutedColor(), fontSize: 11, rotate: 30, formatter: (v: string) => v.length > 8 ? v.substring(0, 8) + '...' : v },
				axisLine: { lineStyle: { color: border } }
			},
			yAxis: {
				type: 'value',
				axisLabel: { color: getTextMutedColor() },
				splitLine: { lineStyle: { color: `${border}40` } }
			},
			series: [{
				type: 'bar',
				data: entries.map((e) => e[1]),
				itemStyle: { color: primary, borderRadius: [4, 4, 0, 0] },
				barMaxWidth: 40
			}]
		};
	}

	function buildLocationBar3d(devs: Device[]): EChartsOption {
		return buildVBar3d(
			locationEntries(devs).map(([label, value]) => ({ label, value })),
			{
				color: getPrimaryColor(),
				labelColor: getTextMutedColor(),
				axisColor: getBorderColor(),
				splitColor: `${getBorderColor()}40`,
				rotate: 30,
				truncate: 8
			}
		);
	}

	// buildLifecycleBar (#669): ACTIVE-device lifecycle distribution as a
	// horizontal bar. Fixed state order (not count-sorted) so the ledger reads
	// like the lifecycle itself: in_use → spare → repair → lent → retired.
	function lifecycleStateLabel(s: string): string {
		switch (s) {
			case 'in_use': return m['devices.Lifecycle In Use']();
			case 'spare': return m['devices.Lifecycle Spare']();
			case 'repair': return m['devices.Lifecycle Repair']();
			case 'lent': return m['devices.Lifecycle Lent']();
			case 'retired': return m['devices.Lifecycle Retired']();
			default: return s;
		}
	}
	const LIFECYCLE_ORDER = ['in_use', 'spare', 'repair', 'lent', 'retired'];
	// lifecycleColorMap: the shared per-state palette (2D bars + 3D bars).
	function lifecycleColorMap(): Record<string, string> {
		return {
			in_use: getCSSVar('--color-success', '#34d399'),
			spare: getPrimaryColor(),
			repair: getCSSVar('--color-warning', '#fbbf24'),
			lent: getCSSVar('--color-accent', '#67e8f9'),
			retired: getTextMutedColor()
		};
	}

	function buildLifecycleBar(): EChartsOption {
		const src = overview?.devices.by_lifecycle ?? {};
		const entries = LIFECYCLE_ORDER.map((s) => [s, src[s] ?? 0] as [string, number]);
		const border = getBorderColor();
		const colors = lifecycleColorMap();
		const total = entries.reduce((a, e) => a + e[1], 0);
		if (total === 0) {
			return {
				backgroundColor: 'transparent',
				title: { text: m["dashboard.No Data"](), left: 'center', top: 'center', textStyle: { color: getTextMutedColor(), fontSize: 14 } }
			};
		}
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
			grid: { left: '3%', right: '8%', top: '3%', bottom: '3%', containLabel: true },
			xAxis: { type: 'value', axisLabel: { color: getTextMutedColor() }, splitLine: { lineStyle: { color: `${border}40` } } },
			yAxis: {
				type: 'category',
				data: entries.map((e) => lifecycleStateLabel(e[0])),
				axisLabel: { color: getTextMutedColor(), fontSize: 11 },
				axisLine: { lineStyle: { color: border } }
			},
			series: [{
				type: 'bar',
				data: entries.map((e) => ({ value: e[1], itemStyle: { color: colors[e[0]] ?? getPrimaryColor(), borderRadius: [0, 4, 4, 0] } })),
				barMaxWidth: 22,
				label: { show: true, position: 'right', color: getTextMutedColor() }
			}]
		};
	}

	function buildLifecycleBar3d(): EChartsOption {
		const src = overview?.devices.by_lifecycle ?? {};
		const colorMap = lifecycleColorMap();
		return buildHBar3d(
			LIFECYCLE_ORDER.map((s) => ({ label: lifecycleStateLabel(s), value: src[s] ?? 0 })),
			{
				color: getPrimaryColor(),
				colors: LIFECYCLE_ORDER.map((s) => colorMap[s] ?? getPrimaryColor()),
				labelColor: getTextMutedColor(),
				axisColor: getBorderColor(),
				splitColor: `${getBorderColor()}40`,
				valueLabelColor: getTextMutedColor()
			}
		);
	}

	// buildTagBar (#669): ACTIVE-device count per dictionary tag, count-sorted,
	// top 8 (long tails make unreadable bars). Caliber: a device counts once
	// per carried tag, so the sum can exceed the active total.
	function tagEntries(): [string, number][] {
		const src = overview?.devices.by_tag ?? {};
		return Object.entries(src).sort((a, b) => b[1] - a[1]).slice(0, 8);
	}

	function buildTagBar(): EChartsOption {
		const entries = tagEntries();
		const border = getBorderColor();
		if (entries.length === 0) {
			return {
				backgroundColor: 'transparent',
				title: { text: m["dashboard.No Data"](), left: 'center', top: 'center', textStyle: { color: getTextMutedColor(), fontSize: 14 } }
			};
		}
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
			grid: { left: '3%', right: '8%', top: '3%', bottom: '3%', containLabel: true },
			xAxis: { type: 'value', axisLabel: { color: getTextMutedColor() }, splitLine: { lineStyle: { color: `${border}40` } } },
			yAxis: {
				type: 'category',
				data: entries.map((e) => e[0]).reverse(),
				axisLabel: { color: getTextMutedColor(), fontSize: 11, formatter: (v: string) => v.length > 10 ? v.substring(0, 10) + '...' : v },
				axisLine: { lineStyle: { color: border } }
			},
			series: [{
				type: 'bar',
				data: entries.map((e) => e[1]).reverse(),
				itemStyle: { color: getPrimaryColor(), borderRadius: [0, 4, 4, 0] },
				barMaxWidth: 22,
				label: { show: true, position: 'right', color: getTextMutedColor() }
			}]
		};
	}

	function buildTagBar3d(): EChartsOption {
		// Reversed like the 2D bars: category axis reads bottom-up, so the
		// largest tag ends up on top.
		return buildHBar3d(
			tagEntries().map(([label, value]) => ({ label, value })).reverse(),
			{
				color: getPrimaryColor(),
				labelColor: getTextMutedColor(),
				axisColor: getBorderColor(),
				splitColor: `${getBorderColor()}40`,
				valueLabelColor: getTextMutedColor(),
				truncate: 10
			}
		);
	}

	// ── Prometheus → ECharts option builders ──

	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	function promToGaugeOption(data: any, widgetName: string): EChartsOption {
		const value = data?.data?.result?.[0]?.value?.[1]
			? parseFloat(data.data.result[0].value[1])
			: 0;
		const primary = getPrimaryColor();
		return {
			backgroundColor: 'transparent',
			series: [{
				type: 'gauge',
				startAngle: 200,
				endAngle: -20,
				min: 0,
				max: 100,
				splitNumber: 10,
				itemStyle: { color: primary },
				progress: { show: true, width: 18 },
				pointer: { show: false },
				axisLine: { lineStyle: { width: 18, color: [[1, getBorderColor()]] } },
				axisTick: { show: false },
				splitLine: { show: false },
				axisLabel: { show: false },
				title: { fontSize: 14, color: getTextMutedColor(), offsetCenter: [0, '70%'] },
				detail: {
					valueAnimation: true,
					fontSize: 28,
					fontWeight: 'bold',
					color: primary,
					offsetCenter: [0, '40%'],
					formatter: '{value}'
				},
				data: [{ value: isNaN(value) ? 0 : Math.round(value), name: widgetName }]
			}]
		};
	}

	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	function promToLineOption(data: any, widgetName: string): EChartsOption {
		const result = data?.data?.result?.[0];
		const primary = getPrimaryColor();
		const border = getBorderColor();
		if (!result?.values?.length) {
			return {
				backgroundColor: 'transparent',
				title: { text: m["dashboard.No Data"](), left: 'center', top: 'center', textStyle: { color: getTextMutedColor(), fontSize: 14 } }
			};
		}
		// eslint-disable-next-line @typescript-eslint/no-explicit-any
		const times = result.values.map((v: any) => formatTime(v[0] * 1000));
		// eslint-disable-next-line @typescript-eslint/no-explicit-any
		const values = result.values.map((v: any) => parseFloat(v[1]));
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'axis' },
			grid: { left: '3%', right: '4%', bottom: '3%', containLabel: true },
			xAxis: { type: 'category', data: times, axisLabel: { color: getTextMutedColor(), fontSize: 10 }, axisLine: { lineStyle: { color: border } } },
			yAxis: { type: 'value', axisLabel: { color: getTextMutedColor() }, splitLine: { lineStyle: { color: `${border}40` } } },
			series: [{ type: 'line', data: values, smooth: true, itemStyle: { color: primary }, lineStyle: { width: 2 } }]
		};
	}

	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	function promToBarOption(data: any, widgetName: string): EChartsOption {
		const results = data?.data?.result || [];
		const primary = getPrimaryColor();
		const border = getBorderColor();
		if (results.length === 0) {
			return {
				backgroundColor: 'transparent',
				title: { text: m["dashboard.No Data"](), left: 'center', top: 'center', textStyle: { color: getTextMutedColor(), fontSize: 14 } }
			};
		}
		const labels = results.map((r: { metric: { [key: string]: string } }) => r.metric.__name__ || r.metric.job || widgetName);
		const values = results.map((r: { value: [number, string] }) => parseFloat(r.value[1]));
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'axis' },
			grid: { left: '3%', right: '4%', bottom: '3%', containLabel: true },
			xAxis: { type: 'category', data: labels, axisLabel: { color: getTextMutedColor(), fontSize: 10 }, axisLine: { lineStyle: { color: border } } },
			yAxis: { type: 'value', axisLabel: { color: getTextMutedColor() }, splitLine: { lineStyle: { color: `${border}40` } } },
			series: [{ type: 'bar', data: values, itemStyle: { color: primary, borderRadius: [4, 4, 0, 0] }, barMaxWidth: 40 }]
		};
	}

	// eslint-disable-next-line @typescript-eslint/no-explicit-any
	function promToPieOption(data: any, widgetName: string): EChartsOption {
		const results = data?.data?.result || [];
		if (results.length === 0) {
			return {
				backgroundColor: 'transparent',
				title: { text: m["dashboard.No Data"](), left: 'center', top: 'center', textStyle: { color: getTextMutedColor(), fontSize: 14 } }
			};
		}
		// Theme-aware palette (resolved from CSS vars so the pie follows dark/light).
		const palette = [
			getCSSVar('--color-primary', '#6366f1'),
			getCSSVar('--color-accent', '#818cf8'),
			getCSSVar('--color-accent-purple', '#a78bfa'),
			getCSSVar('--color-accent-cyan', '#67e8f9'),
			getCSSVar('--color-warning', '#f59e0b'),
			getCSSVar('--color-error', '#ef4444'),
			getCSSVar('--color-success', '#10b981')
		];
		const pieData = results.map((r: { metric: { [key: string]: string }; value: [number, string] }, i: number) => ({
			value: parseFloat(r.value[1]),
			name: r.metric.__name__ || r.metric.job || `${widgetName} ${i + 1}`,
			itemStyle: { color: palette[i % palette.length] }
		}));
		return {
			backgroundColor: 'transparent',
			tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
			legend: {
				orient: 'vertical',
				right: 10,
				top: 'center',
				textStyle: { color: getTextMutedColor() }
			},
			series: [{
				type: 'pie',
				radius: ['40%', '70%'],
				center: ['40%', '50%'],
				avoidLabelOverlap: false,
				itemStyle: { borderRadius: 6, borderColor: 'transparent', borderWidth: 2 },
				label: { show: false },
				emphasis: {
					label: { show: true, fontSize: 14, fontWeight: 'bold', color: getTextColor() }
				},
				data: pieData
			}]
		};
	}

	// ── Data fetching ──

	async function fetchCustomWidgets() {
		try {
			const res = await api.get<DashboardConfigsResponse>('/dashboard/configs');
			if (res.configs && res.configs.length > 0) {
				useCustomLayout = true;
				widgets = res.configs
					.sort((a, b) => a.position - b.position)
					.map((cfg) => ({
						id: cfg.id,
						name: cfg.name,
						type: cfg.type,
						data_source: cfg.data_source,
						query: cfg.query,
						refresh_interval: cfg.refresh_interval,
						position: cfg.position,
						chartOption: {} as EChartsOption,
						loading: true,
						listItems: [],
						created_at: cfg.created_at,
						updated_at: cfg.updated_at
					}));
				// Fetch data for each widget
				await Promise.all(widgets.map((w) => refreshWidgetData(w)));
			} else {
				useCustomLayout = false;
				widgets = [];
			}
		} catch (err) {
			// A silent fallback here hid a broken contract for a month (#247):
			// custom widgets never rendered and nothing said why.
			addToast('error', getErrorMessage(err));
			useCustomLayout = false;
			widgets = [];
		}
	}

	// applyWidgetPatch merges a refresh result into the widgets array. Shared
	// by the builtin and prometheus paths so both settle loading the same way.
	function applyWidgetPatch(id: number, patch: Partial<WidgetState>) {
		const idx = widgets.findIndex((x) => x.id === id);
		if (idx >= 0) {
			widgets[idx] = { ...widgets[idx], ...patch, loading: false };
		}
	}

	async function refreshWidgetData(w: WidgetState) {
		try {
			if (w.data_source === 'builtin') {
				await refreshBuiltinWidget(w);
				return;
			}

			const now = Math.floor(Date.now() / 1000);
			let chartOption: EChartsOption;

			if (w.type === 'line') {
				const data = await api.get(`/dashboard/query_range?query=${encodeURIComponent(w.query)}&start=${now - 3600}&end=${now}&step=60`);
				chartOption = promToLineOption(data, w.name);
			} else {
				const data = await api.get(`/dashboard/query?query=${encodeURIComponent(w.query)}&time=${now}`);
				if (w.type === 'gauge') chartOption = promToGaugeOption(data, w.name);
				else if (w.type === 'bar') chartOption = promToBarOption(data, w.name);
				else chartOption = promToPieOption(data, w.name);
			}

			applyWidgetPatch(w.id, { chartOption });
		} catch {
			applyWidgetPatch(w.id, {});
		}
	}

	// ── Builtin preset data ──
	// Presets are backed by the app's own read APIs: no Prometheus, no query
	// language. The template keys (w.query) mirror the backend whitelist in
	// internal/api/handler/dashboard.go (builtinWidgetTemplates); unknown keys
	// render an empty widget rather than erroring the whole dashboard.

	// fetchOverviewForWidget re-reads the aggregated overview for chart/list
	// presets that derive from it. It refreshes the shared `overview` state
	// too, so the banner and default cards benefit from the same fetch.
	async function fetchOverviewForWidget(): Promise<OverviewResponse | null> {
		try {
			overview = await api.get<OverviewResponse>('/dashboard/overview');
		} catch {
			// Keep whatever overview we already have; widgets fall back to it.
		}
		return overview;
	}

	function buildRateGauge(rate01: number, widgetName: string): EChartsOption {
		const value = Math.round(Math.max(0, Math.min(1, rate01)) * 100);
		const primary = getPrimaryColor();
		return {
			backgroundColor: 'transparent',
			series: [{
				type: 'gauge',
				startAngle: 200,
				endAngle: -20,
				min: 0,
				max: 100,
				splitNumber: 10,
				itemStyle: { color: primary },
				progress: { show: true, width: 18 },
				pointer: { show: false },
				axisLine: { lineStyle: { width: 18, color: [[1, getBorderColor()]] } },
				axisTick: { show: false },
				splitLine: { show: false },
				axisLabel: { show: false },
				title: { fontSize: 14, color: getTextMutedColor(), offsetCenter: [0, '70%'] },
				detail: {
					valueAnimation: true,
					fontSize: 28,
					fontWeight: 'bold',
					color: primary,
					offsetCenter: [0, '40%'],
					formatter: '{value}%'
				},
				data: [{ value, name: widgetName }]
			}]
		};
	}

	// changeStatusChip maps a change_log row's change_type onto the CSS chip
	// classes DashboardWidget understands (status-added/-lost/-changed/…).
	function changeStatusChip(changeType: string): string {
		switch (changeType) {
			case 'device_added': return 'added';
			case 'device_lost': return 'lost';
			case 'device_removed': return 'changed';
			default: return 'changed'; // device_changed, device_config_changed, …
		}
	}

	// changeToItem extracts the display name/IP from a change row's
	// before/after JSON snapshots (after_data preferred: it is the newest
	// state for adds/changes; lost rows only have before_data).
	function changeToItem(row: ChangeRow): DashboardListItem {
		// eslint-disable-next-line @typescript-eslint/no-explicit-any
		let payload: any = {};
		try {
			payload = JSON.parse(row.after_data || row.before_data || '{}');
		} catch {
			// Malformed snapshot: fall back to the raw change type as title.
		}
		const ip: string = payload.ip_address ?? '';
		const name = payload.name && !IPV4_OR_V6.test(payload.name) ? payload.name : ip;
		return {
			title: name || row.change_type,
			subtitle: ip && ip !== name ? ip : undefined,
			status: changeStatusChip(row.change_type),
			time: row.detected_at ? formatTime(new Date(row.detected_at)) : undefined,
			href: ip ? `/devices?search=${ip}` : undefined
		};
	}

	// Egress-quality verdict (#608) → list-row chip: verdict text reuses the
	// probes page's labels; status maps onto DashboardWidget's chip classes
	// (ok=success, degraded=warning, dns_fault/egress_down=error, the rest
	// neutral — DashboardWidget renders unknown statuses in its muted default).
	function qualityVerdictText(verdict: string): string {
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
	function qualityVerdictStatus(verdict: string): string {
		if (verdict === 'ok') return 'success';
		if (verdict === 'degraded') return 'warning';
		if (verdict === 'dns_fault' || verdict === 'egress_down') return 'error';
		return 'neutral';
	}

	async function refreshBuiltinWidget(w: WidgetState) {
		switch (w.query) {
			case 'builtin:device_status': {
				const s = await api.get<DeviceStats>('/devices/stats');
				applyWidgetPatch(w.id, { chartOption: buildStatusPie(s) });
				break;
			}
			case 'builtin:device_types': {
				const o = await fetchOverviewForWidget();
				applyWidgetPatch(w.id, { chartOption: buildTypePie(o?.devices.by_type ?? {}) });
				break;
			}
			case 'builtin:device_locations': {
				const o = await fetchOverviewForWidget();
				applyWidgetPatch(w.id, { chartOption: buildLocationBar(o ? devices : []) });
				break;
			}
			case 'builtin:online_rate': {
				const o = await fetchOverviewForWidget();
				applyWidgetPatch(w.id, { chartOption: buildRateGauge(o?.devices.online_rate ?? 0, w.name) });
				break;
			}
			case 'builtin:recent_changes': {
				const res = await api.get<ChangesResponse>('/changes?limit=10');
				applyWidgetPatch(w.id, { listItems: (res.changes ?? []).map(changeToItem) });
				break;
			}
			case 'builtin:offline_devices': {
				const o = await fetchOverviewForWidget();
				applyWidgetPatch(w.id, {
					listItems: (o?.abnormal ?? []).map((d) => ({
						title: displayName(d),
						subtitle:
							displayName(d) !== d.ip_address && !d.ip_address.startsWith('#park:')
								? d.ip_address
								: undefined,
						status: 'offline',
						href: `/devices?search=${encodeURIComponent(d.name || d.ip_address)}`
					}))
				});
				break;
			}
			case 'builtin:scan_activity': {
				const o = await fetchOverviewForWidget();
				applyWidgetPatch(w.id, {
					listItems: (o?.scanning.recent_runs ?? []).map((run) => ({
						title: `#${run.id}`,
						subtitle: `${run.alive_hosts}/${run.total_hosts} · ${formatDuration(run.duration_ms)}`,
						status: run.status,
						time: run.started_at ? formatTime(new Date(run.started_at)) : undefined
					}))
				});
				break;
			}
			case 'builtin:probe_status': {
				const res = await api.get<ProbeTargetsResponse>('/probe-targets');
				applyWidgetPatch(w.id, {
					listItems: (res.targets ?? []).map((t) => ({
						title: t.name,
						subtitle: t.last_latency_ms != null ? `${t.target} · ${t.last_latency_ms}ms` : t.target,
						status: t.last_status ?? (t.enabled ? 'unknown' : 'disabled'),
						time: t.last_run_at ? formatTime(new Date(t.last_run_at)) : undefined,
						href: '/probes'
					}))
				});
				break;
			}
			case 'builtin:probe_quality': {
				// Egress quality (#608): one row per vantage of the primary
				// group (the network verdict; reference groups stay on the
				// /probes quality matrix). #613 made the report per-category —
				// the widget keeps reading the quality category's groups.
				// #720: an active degradation episode on the vantage marks
				// the row (best-effort; a failed fetch just skips the mark).
				const q = await api.get<ProbeQualityReport>('/probe-quality');
				const groups = q.categories?.find((c) => c.category === 'quality')?.groups ?? [];
				const primary = groups.find((g) => g.role === 'primary') ?? groups[0];
				let degraded: Set<string> = new Set();
				try {
					const eps = await api.get<{ episodes: { vantage_group: string; resolved_at?: string }[] }>(
						'/probe-quality/episodes?days=1&active=1'
					);
					degraded = new Set((eps.episodes ?? []).map((e) => e.vantage_group));
				} catch {
					/* marking is best-effort */
				}
				applyWidgetPatch(w.id, {
					listItems: (primary?.vantages ?? []).map((v) => ({
						title: v.network_name || (v.vantage === 'center' ? m['probes.Vantage Center']() : v.vantage),
						subtitle: `${qualityVerdictText(v.verdict)} · ${v.score}` + (degraded.has(v.vantage) ? ` · ${m['dashboard.Probe Episode Mark']()}` : ''),
						status: degraded.has(v.vantage) ? 'error' : qualityVerdictStatus(v.verdict),
						time: formatTime(new Date()),
						href: '/probes'
					}))
				});
				break;
			}
			default:
				// Unknown template key: renders the empty-list state.
				applyWidgetPatch(w.id, { listItems: [] });
		}
	}

	// fetchOverview loads the banner payload (attention counts, scan activity,
	// offline list). Runs in BOTH layouts: the custom-widget layout skips the
	// default cards' stats/device fetch, but the banner still needs overview;
	// without it the banner fell back to the totalDevices===0 onboarding state
	// and told the user "no devices yet" over a populated inventory.
	async function fetchOverview() {
		try {
			overview = await api.get<OverviewResponse>('/dashboard/overview');
		} catch {
			// Non-fatal: legacy charts still render; type/location pies fall back
			// to the 200-row sample, scan/offline sections render empty.
			overview = null;
		}
	}

	async function fetchDefaultData() {
		// stats (status pie + gauge) for the default-layout cards. overview is
		// fetched separately (fetchOverview) so both layouts share it.
		try {
			const [statsRes, devsRes] = await Promise.all([
				api.get<DeviceStats>('/devices/stats'),
				api.get<DevicesResponse>('/devices?limit=200')
			]);
			stats = statsRes;
			devices = devsRes.devices || [];
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
			stats = { by_status: { online: 0, offline: 0, unknown: 0 } };
			devices = [];
		}
	}

	// loadAll is async and toggles loading itself (in finally). The caller
	// (onMount) fires it WITHOUT await: under prerender hydration, an awaited
	// async onMount's post-await $state writes (e.g. loading=false) didn't
	// re-render the {#if loading} block: the await moves the write out of
	// Svelte's effect-scheduling context. Mirrors the working devices-page
	// pattern (sync onMount + fire-and-forget fetch with internal loading toggle).
	async function loadAll() {
		// Re-assert loading=true at the start of every load. devices-page does
		// the same in fetchDevices: the explicit write (even when already true)
		// is what establishes Svelte's dependency subscription for the {#if}
		// block under prerender hydration; without it the initial true→false
		// transition didn't re-render.
		loading.set(true);
		try {
			await fetchCustomWidgets();
			// Banner payload in BOTH layouts (see fetchOverview).
			await fetchOverview();
			// Append-mode layout: the default cards always render, so their
			// data is always fetched: adding a custom widget no longer hides
			// the overview cards (the old replace-mode trap).
			await fetchDefaultData();
			lastUpdated = new Date();
		} finally {
			loading.set(false);
		}
	}

	function setupRefreshTimers() {
		clearRefreshTimers();
		// Default cards + banner refresh on the 30s cadence…
		const pagePoll = createPolling(loadAll, { intervalMs: 30_000 });
		pagePoll.start();
		refreshTimers.push(pagePoll.stop);
		// …and each custom widget keeps its own interval (a widget may want to
		// refresh faster than the page-level cadence).
		for (const w of widgets) {
			if (w.refresh_interval > 0) {
				const widgetPoll = createPolling(() => refreshWidgetData(w), { intervalMs: w.refresh_interval * 1000 });
				widgetPoll.start();
				refreshTimers.push(widgetPoll.stop);
			}
		}
	}

	function clearRefreshTimers() {
		for (const stop of refreshTimers) stop();
		refreshTimers = [];
	}

	// ── Drag and drop ──

	function handleDragStart(_e: DragEvent, id: number) {
		draggedId = id;
	}

	function handleDragOver(_e: DragEvent) {
		// needed for drop to fire
	}

	async function handleDrop(_e: DragEvent, targetId: number) {
		if (!draggedId || draggedId === targetId) return;

		const fromIdx = widgets.findIndex((w) => w.id === draggedId);
		const toIdx = widgets.findIndex((w) => w.id === targetId);
		if (fromIdx < 0 || toIdx < 0) return;

		// Swap
		const updated = [...widgets];
		const temp = updated[fromIdx];
		updated[fromIdx] = updated[toIdx];
		updated[toIdx] = temp;

		// Update positions (1-based: 0 is the backend's "unspecified" sentinel)
		widgets = updated.map((w, i) => ({ ...w, position: i + 1 }));

		// Persist positions. Wait for all puts and, on failure, toast + re-sync
		// from the server so the UI doesn't show an order that wasn't saved
		// (which a reload would silently snap back: #65).
		if (isAdmin) {
			try {
				await Promise.all(
					widgets.map((w) => api.put(`/dashboard/configs/${w.id}`, {
						name: w.name,
						type: w.type,
						data_source: w.data_source,
						query: w.query,
						refresh_interval: w.refresh_interval,
						position: w.position
					}))
				);
			} catch (err: unknown) {
				addToast('error', getErrorMessage(err));
				// Re-sync: the server has the truth; reload discards the unsaved swap.
				await loadAll();
			}
		}

		draggedId = null;
	}

	// Keyboard reorder: move a widget up/down by one slot (mirrors the drag
	// swap). Wired to the drag handle's arrow-key handler so keyboard users can
	// reorder without dragging (#71).
	async function handleMoveWidget(id: number, direction: 'up' | 'down') {
		const fromIdx = widgets.findIndex((w) => w.id === id);
		if (fromIdx < 0) return;
		const toIdx = direction === 'up' ? fromIdx - 1 : fromIdx + 1;
		if (toIdx < 0 || toIdx >= widgets.length) return;

		const updated = [...widgets];
		const temp = updated[fromIdx];
		updated[fromIdx] = updated[toIdx];
		updated[toIdx] = temp;
		widgets = updated.map((w, i) => ({ ...w, position: i + 1 }));

		if (isAdmin) {
			try {
				await Promise.all(
					widgets.map((w) => api.put(`/dashboard/configs/${w.id}`, {
						name: w.name,
						type: w.type,
						data_source: w.data_source,
						query: w.query,
						refresh_interval: w.refresh_interval,
						position: w.position
					}))
				);
			} catch (err: unknown) {
				addToast('error', getErrorMessage(err));
				await loadAll();
			}
		}
	}

	// ── Widget actions ──

	function handleAddWidget() {
		editingWidget = null;
		pickerOpen = true;
	}

	function handleEditWidget(id: number) {
		const w = widgets.find((x) => x.id === id);
		if (w) {
			editingWidget = {
				id: w.id,
				name: w.name,
				type: w.type,
				data_source: w.data_source,
				query: w.query,
				refresh_interval: w.refresh_interval,
				position: w.position,
				created_at: w.created_at,
				updated_at: w.updated_at
			};
			pickerOpen = true;
		}
	}

	function handleRemoveWidget(id: number) {
		removingWidgetId = id;
		confirmOpen = true;
	}

	async function confirmRemoveWidget() {
		if (!removingWidgetId) return;
		try {
			await api.delete(`/dashboard/configs/${removingWidgetId}`);
			addToast('success', m["dashboard.Widget Deleted"]());
			await loadAll();
			setupRefreshTimers();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	async function onWidgetSaved() {
		await loadAll();
		setupRefreshTimers();
	}

	function handleRefresh() {
		refreshing = true;
		loadAll().finally(() => {
			refreshing = false;
			setupRefreshTimers();
		});
	}

	// ── Lifecycle ──
	// (The top-level auth.subscribe that used to live here was removed: see the
	// note above isAdmin. The $auth store is consumed directly in the markup.)

	onMount(() => {
		// Fire-and-forget: loadAll toggles loading=false in its own finally so the
		// {#if loading} block re-renders correctly under hydration.
		void loadAll();
		setupRefreshTimers();
		return clearRefreshTimers;
	});
</script>

<div class="p-4 md:p-8">
	<!-- Header -->
	<div class="flex items-center justify-between mb-6 md:mb-8 gap-4">
		<div class="flex items-center gap-4 min-w-0">
			<h2 class="text-2xl font-bold text-primary">{m["dashboard.Dashboard"]()}</h2>
			{#if lastUpdated}
				<span class="text-xs text-muted whitespace-nowrap">
					{formatTime(lastUpdated)}
				</span>
			{/if}
			{#if useCustomLayout}
				<span class="text-xs text-muted px-2 py-0.5 rounded bg-border">
					{m["dashboard.Custom Widgets"]()}
				</span>
			{:else}
				<span class="text-xs text-muted px-2 py-0.5 rounded bg-border">
					{m["dashboard.Default Layout"]()}
				</span>
			{/if}
		</div>
		<div class="flex items-center gap-2">
			<!-- Chart dimension pill (2D/3D), mirrors the topology view's toggle.
			     Persists in localStorage; swaps every pie/bar card to its
			     isometric custom-series form (see lib/charts/chart3d.ts). -->
			<div
				class="flex border border-border rounded-lg overflow-hidden text-sm shrink-0"
				role="group"
				aria-label={m["dashboard.Chart Dim"]()}
				title={m["dashboard.Chart Dim"]()}
			>
				<button
					onclick={() => setChartDim('2d')}
					aria-pressed={$chartDim === '2d'}
					class="px-2.5 py-1.5 transition-colors
						{$chartDim === '2d' ? 'bg-primary text-text-inverse' : 'text-text-muted hover:text-text hover:bg-surface-2'}"
				>
					2D
				</button>
				<button
					onclick={() => setChartDim('3d')}
					aria-pressed={$chartDim === '3d'}
					class="px-2.5 py-1.5 border-l border-border transition-colors
						{$chartDim === '3d' ? 'bg-primary text-text-inverse' : 'text-text-muted hover:text-text hover:bg-surface-2'}"
				>
					3D
				</button>
			</div>
			<button
				onclick={() => (helpOpen = true)}
				class="btn btn-secondary shrink-0"
				title={m["dashboard.Help"]()}
				aria-label={m["dashboard.Help"]()}
			>
				<CircleHelp class="w-4 h-4" />
			</button>
			{#if isAdmin}
				<button
					onclick={handleAddWidget}
					class="btn btn-secondary shrink-0"
				>
					<Plus class="w-4 h-4" />
					<span>{m["dashboard.Add Widget"]()}</span>
				</button>
			{/if}
			<button
				onclick={handleRefresh}
					disabled={refreshing}
				class="btn btn-primary shrink-0"
			>
				<RotateCw class="w-4 h-4 {refreshing ? 'animate-spin' : ''}" />
				<span>{m["dashboard.Refresh"]()}</span>
			</button>
		</div>
	</div>

	{#if !$loading}
		<!-- Attention banner + primary action. Answers the two questions a user
		     opens the dashboard for: (1) is anything wrong right now? (2) what
		     should I do first? Empty-data state turns into onboarding. -->
		{@const offCount = overview?.devices.offline ?? stats?.by_status.offline ?? 0}
		{@const lastNew = overview?.scanning.last_discovery?.new_hosts ?? 0}
		{@const totalDevices = overview?.devices.total ?? Object.values(stats?.by_status ?? {}).reduce((a, b) => a + b, 0)}
		{#if isAdmin}
			<OnboardingChecklist {totalDevices} onOpenSmartScan={() => (smartScanOpen = true)} />
		{/if}
		<div class="attention-banner {totalDevices === 0 ? 'attention-empty' : offCount > 0 ? 'attention-warn' : 'attention-ok'} mb-6">
			<div class="flex items-center gap-3 min-w-0 flex-1">
				{#if totalDevices === 0}
					<Radar class="w-5 h-5 shrink-0 text-primary" />
					<div class="min-w-0">
						<p class="font-medium text-text">{m['dashboard.Empty Title']()}</p>
						<p class="text-sm text-muted">{m['dashboard.Empty Desc']()}</p>
					</div>
				{:else if offCount > 0}
					<AlertTriangle class="w-5 h-5 shrink-0 text-warning" />
					<div class="min-w-0">
						<p class="font-medium text-text">
							{m['dashboard.Attention Title']()}
							<span class="text-warning ml-1">{m['dashboard.Attention Offline']({ count: offCount })}</span>
							{#if lastNew > 0}
								<span class="text-muted mx-1">·</span>
								<span class="text-success">{m['dashboard.Attention New']({ count: lastNew })}</span>
							{/if}
						</p>
					</div>
				{:else}
					<CheckCircle2 class="w-5 h-5 shrink-0 text-success" />
					<p class="font-medium text-text">{m['dashboard.Attention All Good']()}</p>
				{/if}
			</div>
			{#if isAdmin}
				<button
					onclick={() => (smartScanOpen = true)}
					class="btn btn-primary shrink-0"
				>
					<Radar class="w-4 h-4" />
					{m['dashboard.Scan Network']()}
				</button>
			{/if}
		</div>
	{/if}

	<NetworkSuggestModal bind:open={smartScanOpen} />


			<!-- Rendered-content block keyed on the NEGATIVE store read ({#if !$loading})
		    : the same shape as the banner block above, which reliably
		     re-renders under prerender hydration. The previous positive form
		     ({#if $loading} skeleton {:else if ...}) left the skeleton branch
		     mounted forever after the first custom-layout load: the else-if
		     chain's effect never re-evaluated on the store's true→false flip,
		     so the widget grid never appeared. -->
		{#if $loading}
			<!-- Top-level skeleton: previously the dashboard rendered nothing at all
			     while stats/overview/widgets loaded: no feedback that work was
			     happening. The $loading store path (vs a bare $state) is required
			     under prerender hydration (see the note above loadAll). -->
			<PageSkeleton type="dashboard" />
		{:else if devices.length === 0 && stats && stats.by_status.online + stats.by_status.offline + stats.by_status.unknown === 0 && widgets.length === 0}
			<EmptyState
				icon={BarChart3}
				title={m["dashboard.No Data"]()}
				description={m["devices.No Devices Desc"]()}
				actionLabel={m["devices.Create Device"]()}
			/>
		{:else}
			<!-- Default 2x2 Chart Grid: always rendered (append-mode layout:
			     custom widgets go BELOW these, they never replace them). -->
			<div class="grid grid-cols-1 md:grid-cols-2 gap-6">
				<!-- Device Status Distribution (Pie) -->
				<div class="bg-surface border border-border rounded-lg overflow-hidden">
					<div class="px-4 py-3 border-b border-border">
						<h3 class="text-sm font-semibold text-text">{m["dashboard.Device Status Distribution"]()}</h3>
						<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Status Desc"]()}</p>
					</div>
					<div class="p-2 md:p-4 h-[200px] md:h-[280px]">
						<Chart
							reinitKey={$chartDim}
							option={$chartDim === '3d'
								? buildStatusPie3d(stats || { by_status: { online: 0, offline: 0, unknown: 0 } })
								: buildStatusPie(stats || { by_status: { online: 0, offline: 0, unknown: 0 } })}
							height="100%"
						/>
					</div>
				</div>

				<!-- Heartbeat Success Rate (Gauge) -->
				<div class="bg-surface border border-border rounded-lg overflow-hidden">
					<div class="px-4 py-3 border-b border-border">
						<h3 class="text-sm font-semibold text-text">{m["dashboard.Heartbeat Success Rate"]()}</h3>
						<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Heartbeat Desc"]()}</p>
					</div>
					<div class="p-2 md:p-4 h-[200px] md:h-[280px]">
						<Chart option={buildHeartbeatGauge(stats || { by_status: { online: 0, offline: 0, unknown: 0 } })} height="100%" />
					</div>
				</div>

				<!-- Device Type Distribution (Pie) -->
				<div class="bg-surface border border-border rounded-lg overflow-hidden">
					<div class="px-4 py-3 border-b border-border">
						<h3 class="text-sm font-semibold text-text">{m["dashboard.Device Type Distribution"]()}</h3>
						<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Types Desc"]()}</p>
					</div>
					<div class="p-2 md:p-4 h-[200px] md:h-[280px]">
						<Chart
							reinitKey={$chartDim}
							option={$chartDim === '3d'
								? buildTypePie3d(overview?.devices.by_type ?? {})
								: buildTypePie(overview?.devices.by_type ?? {})}
							height="100%"
						/>
					</div>
				</div>

				<!-- Device Count by Location (Bar) -->
				<div class="bg-surface border border-border rounded-lg overflow-hidden">
					<div class="px-4 py-3 border-b border-border">
						<h3 class="text-sm font-semibold text-text">{m["dashboard.Device Count by Location"]()}</h3>
						<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Location Desc"]()}</p>
					</div>
					<div class="p-2 md:p-4 h-[200px] md:h-[280px]">
						<Chart
							reinitKey={$chartDim}
							option={$chartDim === '3d'
								? buildLocationBar3d(devices)
								: buildLocationBar(devices)}
							height="100%"
						/>
					</div>
				</div>

				<!-- Lifecycle distribution (#669, ledger caliber: ACTIVE devices) -->
				<div class="bg-surface border border-border rounded-lg overflow-hidden">
					<div class="px-4 py-3 border-b border-border">
						<h3 class="text-sm font-semibold text-text">{m["dashboard.Lifecycle Distribution"]()}</h3>
						<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Lifecycle Desc"]()}</p>
					</div>
					<div class="p-2 md:p-4 h-[200px] md:h-[280px]">
						<Chart
							reinitKey={$chartDim}
							option={$chartDim === '3d' ? buildLifecycleBar3d() : buildLifecycleBar()}
							height="100%"
						/>
					</div>
				</div>

				<!-- Tag distribution (#669, a device counts once per tag) -->
				<div class="bg-surface border border-border rounded-lg overflow-hidden">
					<div class="px-4 py-3 border-b border-border">
						<h3 class="text-sm font-semibold text-text">{m["dashboard.Tag Distribution"]()}</h3>
						<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Tag Desc"]()}</p>
					</div>
					<div class="p-2 md:p-4 h-[200px] md:h-[280px]">
						<Chart
							reinitKey={$chartDim}
							option={$chartDim === '3d' ? buildTagBar3d() : buildTagBar()}
							height="100%"
						/>
					</div>
				</div>

				<!-- Scan Activity: reflects "discovery", the system's core job -->
				<div class="bg-surface border border-border rounded-lg overflow-hidden md:col-span-2">
					<div class="px-4 py-3 border-b border-border flex items-center justify-between gap-4">
						<div class="min-w-0">
							<h3 class="text-sm font-semibold text-text">{m["dashboard.Scan Activity"]()}</h3>
							<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Scan Desc"]()}</p>
						</div>
						{#if overview?.scanning.last_discovery}
							<span class="text-xs text-muted shrink-0">
								{m["dashboard.Last Discovery"]()}:
								<strong class="text-success ml-1">{overview.scanning.last_discovery.alive_hosts}/{overview.scanning.last_discovery.total_hosts}</strong>
							</span>
						{/if}
					</div>
				<div class="p-4">
					{#if overview?.scanning?.recent_runs?.length}
						<div class="overflow-x-auto">
							<table class="w-full text-sm">
								<thead>
									<tr class="text-left text-xs text-muted border-b border-border">
										<th class="py-2 pr-3">#</th>
										<th class="py-2 pr-3">{m["common.Status"]()}</th>
										<th class="py-2 pr-3 tabular-nums">{m["devices.Alive"]()}</th>
										<th class="py-2 pr-3 tabular-nums">{m["scanner.New"]()}</th>
										<th class="py-2 pr-3 tabular-nums">{m["scanner.Duration"]()}</th>
									</tr>
								</thead>
								<tbody>
									{#each overview.scanning.recent_runs as run}
										{@const s = scanRunStatusBadge(run.status)}
										<tr class="border-b border-border/50 last:border-0">
											<td class="py-2 pr-3 font-mono text-xs">#{run.id}</td>
											<td class="py-2 pr-3">
												<span class="inline-flex items-center gap-1 {s.cls}">
													{s.label}
												</span>
											</td>
											<td class="py-2 pr-3 tabular-nums">{run.alive_hosts}/{run.total_hosts}</td>
											<td class="py-2 pr-3 tabular-nums">{run.new_hosts}</td>
											<td class="py-2 pr-3 tabular-nums text-muted">{formatDuration(run.duration_ms)}</td>
										</tr>
									{/each}
								</tbody>
							</table>
						</div>
					{:else}
						<p class="text-sm text-muted py-4 text-center">{m["dashboard.No Scan Activity"]()}</p>
					{/if}
				</div>
			</div>

			<!-- Abnormal Devices: offline list, clickable to the device page -->
			<div class="bg-surface border border-border rounded-lg overflow-hidden md:col-span-2">
				<div class="px-4 py-3 border-b border-border flex items-center justify-between gap-4">
					<div class="min-w-0">
						<h3 class="text-sm font-semibold text-text">{m["dashboard.Offline Devices"]()}</h3>
						<p class="text-xs text-muted mt-0.5">{m["dashboard.Card Offline Desc"]()}</p>
					</div>
					<a href="/devices?status=offline" class="text-xs text-primary hover:underline shrink-0">
						{m["dashboard.View All"]()} →
					</a>
				</div>
				<div class="p-2">
					{#if overview?.abnormal?.length}
						<div class="divide-y divide-border/50">
							{#each overview.abnormal as dev}
								{@const label = displayName(dev)}
								<!-- Parked rows (#741 follow-up to the #740 widget fix): the
								     default-layout card leaked the raw '#park:<id>' sentinel
								     as subtitle + search term — suppress it here exactly like
								     the widget card, and search by the label instead. -->
								{@const searchable = !dev.ip_address.startsWith('#park:') && label !== dev.ip_address ? dev.ip_address : label}
								<a href={`/devices?search=${encodeURIComponent(searchable)}`} class="flex items-center justify-between px-2 py-2 hover:bg-surface-2 rounded transition-colors">
									<div class="flex items-center gap-2 min-w-0">
										<span class="inline-block w-2 h-2 rounded-full bg-error shrink-0"></span>
										<span class="text-sm truncate" title={dev.ip_address.startsWith('#park:') ? m['devices.Parked Hint']() : undefined}>{label}</span>
										{#if label !== dev.ip_address && !dev.ip_address.startsWith('#park:')}
											<span class="text-xs text-muted font-mono truncate">{dev.ip_address}</span>
										{/if}
									</div>
									<span class="text-xs text-muted shrink-0 ml-2">{dev.type || '-'}</span>
								</a>
							{/each}
						</div>
					{:else}
						<p class="text-sm text-muted py-4 text-center">
							{m["dashboard.No Offline Devices"]()}
						</p>
					{/if}
				</div>
			</div>
		</div>
	{/if}

	<!-- Custom widgets: appended BELOW the default grid (they extend the
	     dashboard, never replace the overview cards). -->
	{#if widgets.length > 0}
		<div class="custom-widgets-section">
			<div class="flex items-center justify-between mb-3">
				<h3 class="text-sm font-semibold text-text flex items-center gap-1.5">
					<Puzzle class="w-4 h-4 text-muted" />
					{m["dashboard.Custom Widgets"]()}
				</h3>
				{#if isAdmin}
					<span class="text-xs text-muted">{m["dashboard.Drag to Reorder"]()}</span>
				{/if}
			</div>
			<div class="widget-grid">
				{#each widgets as widget (widget.id)}
					<DashboardWidget
						{widget}
						onEdit={handleEditWidget}
						onRemove={handleRemoveWidget}
						onMove={handleMoveWidget}
						ondragstart={handleDragStart}
						ondragover={handleDragOver}
						ondrop={handleDrop}
					/>
				{/each}
			</div>
		</div>
	{/if}
</div>

<!-- Plain-language guide: answers "what is this page and where do I
     start?" for first-time users. -->
<Modal bind:open={helpOpen} title={m["dashboard.Help Title"]()} maxWidth="30rem">
	<div class="help-body">
		<p>{m["dashboard.Help P1"]()}</p>
		<p>{m["dashboard.Help P2"]()}</p>
		<p>{m["dashboard.Help P3"]()}</p>
		<div class="help-actions">
			<button type="button" class="btn btn-primary" onclick={() => { helpOpen = false; goto('/devices/scan-tasks'); }}>
				<Radar class="w-4 h-4" />
				{m['dashboard.Scan Network']()}
			</button>
			<button type="button" class="btn btn-secondary" onclick={() => (helpOpen = false)}>
				{m["common.Close"]()}
			</button>
		</div>
	</div>
</Modal>

<WidgetPicker bind:open={pickerOpen} editWidget={editingWidget} onSaved={onWidgetSaved} />
<ConfirmDialog
	bind:open={confirmOpen}
	title={m["dashboard.Remove Widget"]()}
	message={m["dashboard.Remove Confirm"]()}
	confirmLabel={m["common.Delete"]()}
	confirmVariant="danger"
	onConfirm={confirmRemoveWidget}
/>

<style>
	.widget-grid {
		display: grid;
		grid-template-columns: repeat(auto-fill, minmax(400px, 1fr));
		gap: 1rem;
	}

	@media (max-width: 480px) {
		.widget-grid {
			grid-template-columns: 1fr;
		}
	}

	.custom-widgets-section {
		margin-top: 2rem;
	}

	.help-body {
		display: flex;
		flex-direction: column;
		gap: 0.75rem;
	}

	.help-body p {
		margin: 0;
		font-size: 0.875rem;
		line-height: 1.6;
		color: var(--color-text);
	}

	.help-actions {
		display: flex;
		justify-content: flex-end;
		gap: 0.75rem;
		margin-top: 0.5rem;
	}

	/* Attention banner: sits between the header and the charts. Three states:
	 * - attention-empty: no devices yet (onboarding, primary-tinted)
	 * - attention-warn:  devices offline (warning-tinted)
	 * - attention-ok:    all healthy (success-tinted, subdued) */
	.attention-banner {
		display: flex;
		align-items: center;
		gap: 1rem;
		padding: 0.875rem 1.25rem;
		background: var(--color-surface);
		border: 1px solid var(--color-border);
		border-radius: var(--radius-lg);
	}
	.attention-empty {
		border-color: color-mix(in srgb, var(--color-primary) 35%, transparent);
		background: color-mix(in srgb, var(--color-primary) 8%, var(--color-surface));
	}
	.attention-warn {
		border-color: color-mix(in srgb, var(--color-warning) 35%, transparent);
		background: color-mix(in srgb, var(--color-warning) 8%, var(--color-surface));
	}
	.attention-ok {
		border-color: color-mix(in srgb, var(--color-success) 25%, transparent);
	}
</style>
