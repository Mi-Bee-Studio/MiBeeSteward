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
	import { QUALITY_WINDOWS } from '#lib/utils/probeOverview.ts';
	import type { Snippet } from 'svelte';
	import { ChevronDown, Info } from '@lucide/svelte';
	import Chart from '#lib/components/Chart.svelte';
	import type { ProbeQualityTarget, ProbeQualityVantage } from '#lib/types/index.ts';
	import type { ProbeCategory } from '#lib/utils/probes.ts';
	import type { ProbeEgressVantage, ProbeMatrixReport, ProbeQualityCategory,
		ProbeQualityGroup, ProbeQualityHistoryGroup, ProbeQualityHistoryReport,
		ProbeQualityReport
	} from '#lib/types/index.ts';

	let {
		targets, error, qualityEnabling, quality, qualityLoading, qualityError,
		matrix, qualityOpen = $bindable(), qualityWindow,
		historyDays, historyLoading, historyError, trendOpen = $bindable(), egress,
		externalCat, qualityGroups, qualityEmpty, historyReport, historyEmpty,
		categoryLabel, enableQualityMatrix, fetchQuality, setQualityWindow,
		simpleCatEmpty, toggleQualityOpen, toggleTrendOpen, switchHistoryDays, trendChartOption,
		qualityMatrix, isAdmin
	}: {
		targets: unknown[];
		error: string;
		qualityEnabling: boolean;
		quality: ProbeQualityReport | null;
		qualityLoading: boolean;
		qualityError: string;
		matrix: ProbeMatrixReport | null;
		qualityOpen: boolean;
		qualityWindow: number;
		historyDays: 7 | 30;
		historyLoading: boolean;
		historyError: string;
		trendOpen: boolean;
		egress: ProbeEgressVantage[] | null;
		externalCat: ProbeQualityCategory;
		qualityGroups: ProbeQualityGroup[];
		qualityEmpty: boolean;
		historyReport: ProbeQualityHistoryReport | null;
		historyEmpty: boolean;
		categoryLabel: (key: ProbeCategory) => string;
		enableQualityMatrix: () => Promise<void> | void;
		fetchQuality: () => Promise<void> | void;
		setQualityWindow: (minutes: number) => void;
		simpleCatEmpty: (cat: ProbeQualityCategory) => boolean;
		toggleQualityOpen: () => void;
		toggleTrendOpen: () => void;
		switchHistoryDays: (days: 7 | 30) => void;
		trendChartOption: (g: ProbeQualityHistoryGroup) => import('echarts').EChartsCoreOption;
		qualityMatrix: Snippet<[ProbeQualityVantage[], ProbeQualityTarget[], number]>;
		isAdmin: boolean;
	} = $props();

	const MATRIX_MAX_TARGETS = 8;
	function trendStripCls(verdict: string): string {
		switch (verdict) {
			case 'ok': return 'bg-success';
			case 'degraded': return 'bg-warning';
			case 'egress_down':
			case 'dns_fault': return 'bg-error';
			case 'upstream_resolver': return 'bg-[#fb923c]';
			default: return 'bg-border';
		}
	}
</script>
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
