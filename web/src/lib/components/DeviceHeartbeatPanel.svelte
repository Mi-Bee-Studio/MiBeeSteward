<!--
  SPDX-License-Identifier: AGPL-3.0-or-later
  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. See LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate. See
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { m } from '#lib/i18n-paraglide.ts';
	import Chart from '#lib/components/Chart.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import Skeleton from '#lib/components/Skeleton.svelte';
	import { defaultRange, presetWindowMs } from '#lib/utils/dateRange.ts';
	import { BarChart3 } from '@lucide/svelte';
	import type { EChartsOption } from '#lib/charts/echarts.ts';
	import type { Device, HeartbeatStats } from '#lib/types/index.ts';

	let {
		device,
		error, heartbeatConfigError,
		trendLoading, trendPreset = $bindable(), trendFrom = $bindable(), trendTo = $bindable(),
		trendOption, trendStats, trendError,
		heartbeatConfigs, heartbeatConfigLoading, creatingHeartbeat,
		heartbeatExportOpen = $bindable(), deletingConfigId = $bindable(), heartbeatDeleteOpen = $bindable(),
		totalChecks, successRate,
		exportHeartbeatResults, fetchHeartbeatConfigs, createDefaultHeartbeatConfig,
		openEditConfig, fetchHeartbeatTrend
	}: {
		device: Device | null;
		error: string;
		heartbeatConfigError: string;
		trendLoading: boolean;
		trendPreset: string;
		trendFrom: string;
		trendTo: string;
		trendOption: EChartsOption;
		trendStats: HeartbeatStats | null;
		trendError: string;
		heartbeatConfigs: Array<{ id: number; method: string; target: string; interval_seconds: number; timeout_seconds: number; enabled: number }>;
		heartbeatConfigLoading: boolean;
		creatingHeartbeat: boolean;
		heartbeatExportOpen: boolean;
		deletingConfigId: number | null;
		heartbeatDeleteOpen: boolean;
		totalChecks: number;
		successRate: string;
		exportHeartbeatResults: (format: 'csv' | 'json') => Promise<void> | void;
		fetchHeartbeatConfigs: () => Promise<void> | void;
		createDefaultHeartbeatConfig: () => Promise<void> | void;
		openEditConfig: (cfg: { id: number; method: string; target: string; interval_seconds: number; timeout_seconds: number; enabled: number }) => void;
		fetchHeartbeatTrend: () => Promise<void> | void;
	} = $props();
</script>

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

