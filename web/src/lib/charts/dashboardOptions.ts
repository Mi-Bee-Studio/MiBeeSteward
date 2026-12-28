/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 * This file is part of MiBee Steward, distributed under the GNU Affero General
 * Public License v3.0 or later. See LICENSE for the full text. A commercial
 * license is available for use cases the AGPL does not accommodate. See
 * LICENSE-COMMERCIAL.md.
 *
 * Pure chart-option builders extracted from routes/dashboard/+page.svelte so
 * the default dashboard cards can be unit-tested without mounting the page.
 * Dependencies (i18n, CSS color helpers, reactive overview) are injected via
 * createDashboardChartOptions; getOverview is called on each build so Svelte
 * reactivity is preserved.
 */
import { buildPie3d, buildVBar3d, buildHBar3d, type Pie3dItem } from '#lib/charts/chart3d.ts';
import type { EChartsOption } from '#lib/charts/echarts.ts';
import { m } from '#lib/i18n-paraglide.ts';

export interface DeviceStats {
	by_status: { online: number; offline: number; unknown: number };
}

export interface Device {
	id: string;
	name: string;
	type: string;
	location: string;
	status: string;
}

export interface DashboardOverview {
	devices: {
		total: number; online: number; offline: number; unknown: number; online_rate: number;
		by_type: Record<string, number>;
		by_location: Record<string, number>;
		by_lifecycle?: Record<string, number>;
		by_tag?: Record<string, number>;
	};
}

export interface DashboardChartDeps {
	getOverview: () => DashboardOverview | null;
	getCSSVar: (name: string, fallback: string) => string;
	getTextColor: () => string;
	getTextMutedColor: () => string;
	getBorderColor: () => string;
	getPrimaryColor: () => string;
}

export function createDashboardChartOptions(deps: DashboardChartDeps) {
	const { getOverview, getCSSVar, getTextColor, getTextMutedColor, getBorderColor, getPrimaryColor } = deps;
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
		// Prefer the full-population getOverview().by_type when available; fall back to
		// the 200-row device sample so the chart still renders if getOverview() failed.
		const ov = getOverview();
		const source = (ov?.devices.by_type && Object.keys(ov.devices.by_type).length > 0)
			? ov.devices.by_type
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
		const ov = getOverview();
		const source = (ov?.devices.by_location && Object.keys(ov.devices.by_location).length > 0)
			? ov.devices.by_location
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
		const src = getOverview()?.devices.by_lifecycle ?? {};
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
		const src = getOverview()?.devices.by_lifecycle ?? {};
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
		const src = getOverview()?.devices.by_tag ?? {};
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

	return {
		statusPieItems, buildStatusPie, buildStatusPie3d, buildHeartbeatGauge,
		typePieItems, buildTypePie, buildTypePie3d,
		locationEntries, buildLocationBar, buildLocationBar3d,
		lifecycleStateLabel, lifecycleColorMap, buildLifecycleBar, buildLifecycleBar3d,
		tagEntries, buildTagBar, buildTagBar3d
	};
}
