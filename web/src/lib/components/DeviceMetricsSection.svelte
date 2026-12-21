<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import Chart from '#lib/components/Chart.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import type { EChartsOption } from '#lib/charts/echarts.ts';
	import { LoaderCircle } from '@lucide/svelte';

	// Device identity: the id for API paths, plus the exporter endpoint / IP
	// used to decide the no-exporter empty state client-side (the backend
	// double-checks per request anyway).
	let {
		deviceId,
		exporterUrl = '',
		ip = ''
	}: { deviceId: number; exporterUrl?: string; ip?: string } = $props();

	interface MetricsSeries {
		name: string;
		points: [number, number][];
	}
	interface DeviceMetricsResult {
		panel: string;
		unit: string;
		range: string;
		step_seconds: number;
		status: string; // ok | source_disabled | no_exporter
		series: MetricsSeries[];
	}

	const PANELS = ['cpu', 'memory', 'disk', 'network'] as const;
	const RANGES = ['1h', '6h', '24h', '7d'] as const;

	let range = $state<(typeof RANGES)[number]>('1h');
	let results = $state<Record<string, DeviceMetricsResult>>({});
	let loading = $state(true);
	let error = $state('');
	let sourceEnabled = $state<boolean | null>(null); // null = unknown (settings fetch failed)

	let effectiveNoExporter = $derived(!exporterUrl && !ip);

	const panelLabel = (p: string) =>
		p === 'cpu'
			? m['deviceMetrics.PanelCPU']()
			: p === 'memory'
				? m['deviceMetrics.PanelMemory']()
				: p === 'disk'
					? m['deviceMetrics.PanelDisk']()
					: m['deviceMetrics.PanelNetwork']();

	const unitFmt = (unit: string, v: number) => {
		if (unit === 'percent') return `${Math.round(v * 10) / 10}%`;
		const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
		let x = v;
		let i = 0;
		while (x >= 1024 && i < units.length - 1) {
			x /= 1024;
			i++;
		}
		return `${Math.round(x * 10) / 10} ${units[i]}`;
	};

	function chartOption(res: DeviceMetricsResult | undefined): EChartsOption {
		const series = (res?.series ?? []).map((s) => ({
			name: s.name,
			type: 'line' as const,
			symbolSize: 3,
			showSymbol: false,
			connectNulls: false,
			emphasis: { focus: 'series' as const },
			data: (s.points ?? []).map((p) => [p[0] * 1000, Math.round(p[1] * 100) / 100])
		}));
		const percent = res?.unit === 'percent';
		return {
			animation: false,
			grid: { left: 52, right: 12, top: 12, bottom: 40 },
			tooltip: {
				trigger: 'axis',
				valueFormatter: (v: unknown) => unitFmt(res?.unit ?? 'bytes_per_second', Number(v))
			},
			legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 10 } },
			xAxis: { type: 'time', axisLabel: { hideOverlap: true } },
			yAxis: percent
				? { type: 'value', min: 0, max: 100, axisLabel: { formatter: '{value}%' } }
				: { type: 'value', axisLabel: { formatter: (v: number) => unitFmt('bytes_per_second', v) } },
			series
		};
	}

	async function fetchSourceState() {
		try {
			const res = await api.get<{ settings: { enabled: boolean } }>('/metrics-source');
			sourceEnabled = res.settings.enabled;
		} catch {
			sourceEnabled = null;
		}
	}

	async function fetchAll() {
		loading = true;
		error = '';
		try {
			const entries = await Promise.all(
				PANELS.map(async (p) => {
					const res = await api.get<DeviceMetricsResult>(
						`/devices/${deviceId}/metrics?panel=${p}&range=${range}`
					);
					return [p, res] as const;
				})
			);
			results = Object.fromEntries(entries);
		} catch (err) {
			error = getErrorMessage(err);
		} finally {
			loading = false;
		}
	}

	async function setRange(r: (typeof RANGES)[number]) {
		if (range === r) return;
		range = r;
		await fetchAll();
	}

	// Mount: settings state first — disabled sources skip the panel queries.
	fetchSourceState().then(() => {
		if (sourceEnabled) void fetchAll();
		else loading = false;
	});
</script>

<div class="space-y-4">
	{#if loading && sourceEnabled}
		<div class="flex items-center gap-2 text-sm text-muted">
			<LoaderCircle class="size-4 animate-spin" />
			{m['common.Loading']()}
		</div>
	{:else if sourceEnabled === false || sourceEnabled === null}
		<EmptyState title={m['deviceMetrics.SourceOffTitle']()} description={m['deviceMetrics.SourceOffDesc']()} />
	{:else if effectiveNoExporter}
		<EmptyState title={m['deviceMetrics.NoExporterTitle']()} description={m['deviceMetrics.NoExporterDesc']()} />
	{:else if error}
		<div class="text-sm text-red-500">{error}</div>
	{:else}
		<!-- Range chips -->
		<div class="flex items-center gap-2">
			{#each RANGES as r}
				<button type="button" onclick={() => setRange(r)}
					class="px-3 py-1 rounded-full text-xs border {range === r
						? 'border-primary text-primary bg-primary/10'
						: 'border-border text-muted hover:bg-bg'}">
					{r}
				</button>
			{/each}
		</div>

		<div class="grid grid-cols-1 xl:grid-cols-2 gap-4">
			{#each PANELS as p}
				<div class="rounded-lg border border-border p-3">
					<h4 class="text-sm font-medium text-text mb-2">{panelLabel(p)}</h4>
					<Chart option={chartOption(results[p])} height="200px" loading={loading} />
				</div>
			{/each}
		</div>
	{/if}
</div>
