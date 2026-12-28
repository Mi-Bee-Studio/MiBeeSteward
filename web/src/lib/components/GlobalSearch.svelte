<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. See LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate. See
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { goto } from '$app/navigation';
	import { Search, X, Server, Network, Activity, CornerDownLeft } from '@lucide/svelte';

	interface SearchResult {
		kind: 'device' | 'network' | 'probe';
		id: number;
		title: string;
		subtitle: string;
		href: string;
	}

	let {
		open = $bindable(false)
	}: {
		open?: boolean;
	} = $props();

	let query = $state('');
	let results = $state<SearchResult[]>([]);
	let loading = $state(false);
	let active = $state(0);
	let inputEl = $state<HTMLInputElement | undefined>(undefined);
	let debounceTimer: ReturnType<typeof setTimeout> | null = null;
	let seq = 0;

	const kindIcon = { device: Server, network: Network, probe: Activity };

	$effect(() => {
		if (open) {
			queueMicrotask(() => inputEl?.focus());
		} else {
			query = '';
			results = [];
			active = 0;
		}
	});

	function onInput() {
		active = 0;
		if (debounceTimer) clearTimeout(debounceTimer);
		const q = query.trim();
		if (q.length < 2) {
			results = [];
			loading = false;
			return;
		}
		loading = true;
		const mine = ++seq;
		debounceTimer = setTimeout(async () => {
			try {
				const data = await api.get<{ results: SearchResult[] }>(`/search?q=${encodeURIComponent(q)}&limit=20`);
				if (mine === seq) results = data.results ?? [];
			} catch {
				if (mine === seq) results = [];
			} finally {
				if (mine === seq) loading = false;
			}
		}, 160);
	}

	function onKeydown(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			e.preventDefault();
			open = false;
		} else if (e.key === 'ArrowDown') {
			e.preventDefault();
			active = results.length ? (active + 1) % results.length : 0;
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			active = results.length ? (active - 1 + results.length) % results.length : 0;
		} else if (e.key === 'Enter' && results[active]) {
			e.preventDefault();
			select(results[active]);
		}
	}

	function select(item: SearchResult) {
		open = false;
		void goto(item.href);
	}
</script>

{#if open}
	<!-- svelte-ignore a11y_no_static_element_interactions -->
	<div
		class="fixed inset-0 z-[90] flex items-start justify-center pt-[10vh] px-4"
		style="background: var(--overlay-scrim); backdrop-filter: blur(2px);"
		onclick={(e) => { if (e.target === e.currentTarget) open = false; }}
		onkeydown={onKeydown}
	>
		<div
			role="dialog"
			aria-modal="true"
			aria-label={m['navigation.Global Search']()}
			class="w-full max-w-xl rounded-xl border border-border bg-surface shadow-2xl overflow-hidden"
		>
			<div class="flex items-center gap-3 px-4 py-3 border-b border-border">
				<Search class="w-4 h-4 text-muted shrink-0" />
				<input
					bind:this={inputEl}
					bind:value={query}
					oninput={onInput}
					type="search"
					class="flex-1 bg-transparent text-sm text-text outline-none placeholder:text-muted"
					placeholder={m['navigation.Global Search Placeholder']()}
					aria-label={m['navigation.Global Search']()}
				/>
				<button type="button" onclick={() => (open = false)} class="text-muted hover:text-text" aria-label={m['common.Close']()}>
					<X class="w-4 h-4" />
				</button>
			</div>
			<div class="max-h-[55vh] overflow-y-auto" aria-live="polite">
				{#if query.trim().length < 2}
					<p class="px-4 py-8 text-center text-xs text-muted">{m['navigation.Global Search Hint']()}</p>
				{:else if loading}
					<p class="px-4 py-8 text-center text-xs text-muted">{m['common.Loading']()}…</p>
				{:else if results.length === 0}
					<p class="px-4 py-8 text-center text-xs text-muted">{m['navigation.Global Search Empty']()}</p>
				{:else}
					{#each results as item, i (item.kind + '-' + item.id)}
						{const Icon = $derived(kindIcon[item.kind])}
						<button
							type="button"
							onclick={() => select(item)}
							onmouseenter={() => (active = i)}
							class="w-full flex items-center gap-3 px-4 py-2.5 text-left border-b border-border last:border-b-0 transition-colors {active === i ? 'bg-primary/10' : 'hover:bg-surface-2'}"
						>
							<Icon class="w-4 h-4 text-muted shrink-0" />
							<span class="flex-1 min-w-0">
								<span class="block text-sm font-medium text-text truncate">{item.title}</span>
								{#if item.subtitle}
									<span class="block text-xs text-muted truncate">{item.subtitle}</span>
								{/if}
							</span>
							<span class="text-[10px] uppercase tracking-wide px-1.5 py-0.5 rounded bg-border text-muted">{item.kind}</span>
							{#if active === i}
								<CornerDownLeft class="w-3.5 h-3.5 text-muted" />
							{/if}
						</button>
					{/each}
				{/if}
			</div>
		</div>
	</div>
{/if}
