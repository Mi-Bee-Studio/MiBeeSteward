<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api/client.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import Chart from '#lib/components/Chart.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import type { EChartsOption } from '#lib/charts/echarts.ts';
	import { LoaderCircle } from '@lucide/svelte';

	let { deviceId }: { deviceId: number } = $props();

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
	let errors = $state<Record<string, string>>({});
	let loading = $state(true);
	let error = $state('');
	let status = $state(''); // ok | source_disabled | no_exporter
	// Monotonic request id: a slow response from an older range is discarded
	// instead of overwriting the newly selected range's panels.
	let requestSeq = 0;
	let hasResults = $derived(Object.keys(results).length > 0);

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
			dataZoom: [{ type: 'inside' }, { type: 'slider', height: 14, bottom: 22 }],
			series: percent && series.length
				? [{ ...series[0], markLine: { silent: true, symbol: 'none', lineStyle: { type: 'dashed', color: 'var(--color-warning)' }, label: { formatter: '95%' }, data: [{ yAxis: 95 }] } }, ...series.slice(1)]
				: series
		};
	}

	async function fetchAll() {
		const seq = ++requestSeq;
		loading = true;
		error = '';
		try {
			const settled = await Promise.allSettled(
				PANELS.map(async (p) => {
					const res = await api.get<DeviceMetricsResult>(
						`/devices/${deviceId}/metrics?panel=${p}&range=${range}`
					);
					return [p, res] as [string, DeviceMetricsResult];
				})
			);
			if (seq !== requestSeq) return;
			const okEntries: [string, DeviceMetricsResult][] = [];
			const failedEntries: [string, string][] = [];
			settled.forEach((r, i) => {
				const p = PANELS[i];
				if (r.status === 'fulfilled') {
					okEntries.push(r.value);
				} else {
					failedEntries.push([p, getErrorMessage(r.reason)]);
				}
			});
			results = Object.fromEntries(okEntries);
			errors = Object.fromEntries(failedEntries);
			const statuses = okEntries.map(([, res]) => res.status);
			status = statuses.find((s) => s && s !== 'ok') ?? statuses[0] ?? '';
			// Only collapse the whole section when nothing succeeded; partial
			// failures render per panel alongside the successful charts.
			error = okEntries.length === 0 && failedEntries.length > 0 ? failedEntries[0][1] || 'Failed to load metrics' : '';
		} finally {
			if (seq === requestSeq) loading = false;
		}
	}

	async function setRange(r: (typeof RANGES)[number]) {
		if (range === r) return;
		range = r;
		await fetchAll();
	}

	// Query the device-metrics endpoint directly: it only needs CapDeviceRead
	// and returns the structured empty states (source_disabled / no_exporter)
	// itself — no separate CapDashboardRead settings probe required.
	onMount(() => {
		void fetchAll();
	});
</script>

<div class="space-y-4">
	{#if loading && !status && !hasResults && !error}
		<div class="flex items-center gap-2 text-sm text-muted">
			<LoaderCircle class="size-4 animate-spin" />
			{m['common.Loading']()}
		</div>
	{:else if status === 'source_disabled'}
		<EmptyState title={m['deviceMetrics.SourceOffTitle']()} description={m['deviceMetrics.SourceOffDesc']()} />
	{:else if status === 'no_exporter'}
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
					{#if errors[p]}
						<div class="flex h-[200px] items-center justify-center px-4 text-center text-sm text-red-500">{errors[p]}</div>
					{:else}
						<Chart option={chartOption(results[p])} height="200px" loading={loading} />
					{/if}
				</div>
			{/each}
		</div>
	{/if}
</div>
