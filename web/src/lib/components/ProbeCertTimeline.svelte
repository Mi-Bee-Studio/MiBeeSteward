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
	import { ChevronDown } from '@lucide/svelte';
	import type { ProbeTarget } from '#lib/types/index.ts';

	export interface TimelineEntry {
		t: ProbeTarget;
		days: number;
		notAfter: string;
	}

	let {
		error, expiryWarnDays = $bindable(), certOpen = $bindable(),
		certTimeline, certExpiringIds, certExpiredCount, certAlert,
		setExpiryWarn, toggleCertOpen, openCerts
	}: {
		error: string;
		expiryWarnDays: number;
		certOpen: boolean;
		certTimeline: TimelineEntry[];
		certExpiringIds: Set<number>;
		certExpiredCount: number;
		certAlert: boolean;
		setExpiryWarn: (days: number) => void;
		toggleCertOpen: () => void;
		openCerts: (t: ProbeTarget) => Promise<void> | void;
	} = $props();
</script>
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
								{const pct = $derived(Math.max(2, Math.min(100, (e.days / 90) * 100)))}
								{const cls = $derived(e.days < 0 ? 'bg-error' : e.days < expiryWarnDays ? 'bg-warning' : 'bg-success')}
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