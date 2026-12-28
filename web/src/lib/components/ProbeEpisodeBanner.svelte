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
	import { formatClockTime, formatShortDate } from '#lib/utils/index.ts';
	import type { EpisodeAxisTick, EpisodeBar } from '#lib/utils/probeOverview.ts';

	let {
		activeCount, totalCount, notifiedActive,
		episodeStrip, episodeAxis, barTitle, onOpen
	}: {
		activeCount: number;
		totalCount: number;
		notifiedActive: boolean;
		episodeStrip: EpisodeBar[];
		episodeAxis: EpisodeAxisTick[];
		barTitle: (bar: EpisodeBar) => string;
		onOpen: () => void;
	} = $props();
</script>

<button
	type="button"
	onclick={onOpen}
	data-quality-banner
	class="flex w-full flex-col gap-1.5 rounded-lg border px-4 py-2.5 text-left {notifiedActive ? 'border-error/40 bg-error/5' : 'border-warning/40 bg-warning/5'}"
>
	<span class="flex w-full items-center gap-2">
		<span class="text-sm font-semibold {notifiedActive ? 'text-error' : 'text-warning'}">
			{activeCount > 0
				? m['probes.Episode Banner Active']({ count: activeCount })
				: m['probes.Episode Banner Recent']({ count: totalCount })}
		</span>
		<span class="text-xs text-text-muted">{m['probes.Episode Banner Hint']()}</span>
		<span class="ml-auto text-xs text-text-muted">{m['probes.Episode Banner View']()} →</span>
	</span>
	{#if episodeStrip.length > 0}
		<span class="relative block h-3.5 w-full overflow-hidden rounded bg-surface-2" data-episode-strip
			role="img"
			aria-label={m['probes.Episode Strip Aria']({ count: episodeStrip.length })}
		>
			{#each episodeStrip as b (b.episode.id)}
				<span
					class="absolute top-0 h-full {b.cls === 'bar-error' ? 'bg-error' : 'bg-warning'}"
					style="left: {b.leftPct}%; width: {b.widthPct}%"
					title={barTitle(b)}
				></span>
			{/each}
		</span>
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