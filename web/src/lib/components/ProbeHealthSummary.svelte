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
	import type { HealthKey, HealthSeg } from '#lib/utils/probeOverview.ts';
	import { ChevronDown } from '@lucide/svelte';

	export interface EgressChip {
		vantage: string;
		networkName?: string;
		label: string;
		verdict: string;
		cls: string;
		style: string;
		text: string;
	}

	let {
		loading,
		problemFilter, onToggleProblems,
		failingCount, totalCount, pausedCount, failingByModule,
		healthStack, healthSegCls, healthSegTitle,
		qualityOpen, onToggleQuality, qualityError, qualityLoaded, worstVantages,
		certOpen, onToggleCerts, certExpiredCount, certAlert, certSoonCount, expiryWarnDays
	}: {
		loading: boolean;
		problemFilter: boolean;
		onToggleProblems: () => void;
		failingCount: number;
		totalCount: number;
		pausedCount: number;
		failingByModule: string;
		healthStack: HealthSeg[];
		healthSegCls: Record<HealthKey, string>;
		healthSegTitle: (key: HealthKey, count: number) => string;
		qualityOpen: boolean;
		onToggleQuality: () => void;
		qualityError: boolean;
		qualityLoaded: boolean;
		worstVantages: EgressChip[];
		certOpen: boolean;
		onToggleCerts: () => void;
		certExpiredCount: number;
		certAlert: boolean;
		certSoonCount: number;
		expiryWarnDays: number;
	} = $props();
</script>

{#if loading}
	<div class="mb-6 h-24 rounded-lg border border-border bg-surface animate-pulse" data-health-summary></div>
{:else}
	<div class="mb-6 grid grid-cols-1 gap-3 md:grid-cols-3" data-health-summary>
		<div class="rounded-lg border bg-surface px-4 py-3 {failingCount > 0 ? 'border-error/40' : 'border-border'}">
			<div class="flex items-center justify-between gap-2">
				<span class="text-xs font-medium text-text-muted">{m['probes.Overview Targets']()}</span>
				<button
					type="button"
					onclick={onToggleProblems}
					disabled={failingCount === 0}
					aria-pressed={problemFilter}
					aria-label={m['probes.Overview Targets Aria']()}
					class="btn btn-secondary !py-1 !px-2.5 text-xs {problemFilter ? '!text-primary !border-primary/40' : ''}"
				>{m['probes.Filter Problems']()}</button>
			</div>
			<p class="mt-1.5 text-sm font-semibold {failingCount > 0 ? 'text-error' : 'text-success'}">
				{#if failingCount > 0}
					{m['probes.Overview Failing']({ count: failingCount, total: totalCount })}
				{:else}
					{m['probes.Overview All Healthy']({ total: totalCount })}
				{/if}
			</p>
			{#if healthStack.length > 0}
				<div class="mt-2 flex h-2 w-full overflow-hidden rounded-full bg-surface-2" data-health-bar
					role="img" aria-label={failingCount > 0 ? m['probes.Overview Failing']({ count: failingCount, total: totalCount }) : m['probes.Overview All Healthy']({ total: totalCount })}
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
			{#if failingCount > 0 || pausedCount > 0}
				<p class="mt-0.5 truncate text-xs text-text-muted">
					{#if failingCount > 0}{failingByModule}{/if}
					{#if pausedCount > 0}{failingCount > 0 ? ' · ' : ''}{m['probes.Overview Paused']({ count: pausedCount })}{/if}
				</p>
			{/if}
		</div>
		<button
			type="button"
			onclick={onToggleQuality}
			aria-expanded={qualityOpen}
			aria-label={m['probes.Overview Egress Aria']()}
			class="rounded-lg border bg-surface px-4 py-3 text-left {qualityError ? 'border-warning/40' : 'border-border'}"
		>
			<span class="flex items-center justify-between gap-2">
				<span class="text-xs font-medium text-text-muted">{m['probes.Overview Egress']()}</span>
				<ChevronDown class="h-4 w-4 shrink-0 text-text-muted transition-transform {qualityOpen ? '' : '-rotate-90'}" />
			</span>
			{#if qualityError}
				<span class="mt-1.5 block text-sm font-semibold text-error">{m['probes.Overview Egress Error']()}</span>
			{:else if !qualityLoaded}
				<span class="mt-1.5 block text-sm font-semibold text-text-muted">…</span>
			{:else if worstVantages.length === 0}
				<span class="mt-1.5 block text-sm font-semibold text-text-muted">{m['probes.Quality Empty']()}</span>
			{:else}
				<span class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1" data-egress-chips>
					{#each worstVantages as v (v.vantage)}
						<span class="inline-flex items-center gap-1">
							<span class="text-xs text-text-muted" title="{v.networkName ? v.vantage : ''}">{v.label}</span>
							<span class="badge {v.cls}" style={v.style}>{v.text}</span>
						</span>
					{/each}
				</span>
			{/if}
		</button>
		<button
			type="button"
			onclick={onToggleCerts}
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
					{m['probes.Overview Certs Expiring']({ count: certSoonCount, days: expiryWarnDays })}
					{#if certExpiredCount > 0} · {m['probes.Overview Certs Expired']({ count: certExpiredCount })}{/if}
				{:else}
					{m['probes.Overview Certs Ok']()}
				{/if}
			</span>
		</button>
	</div>
{/if}