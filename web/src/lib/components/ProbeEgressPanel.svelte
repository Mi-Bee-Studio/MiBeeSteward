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
	import { formatDateTime as formatTime } from '#lib/utils/index.ts';
	import type { PathGroupRow } from '#lib/utils/probeOverview.ts';
	import type { ProbeEgressVantage, ProbePathSample } from '#lib/types/index.ts';

	let {
		error, egressOpen = $bindable(), egress, egressError, pathsError,
		egressSourcesOpen = $bindable(), centerEgress, hasAgentTargets,
		paths, pathGroups, traceBusyId, vantageLabel, vantageShortLabel, toggleEgressOpen,
		traceNow, pathStatusBadge, openPathModal
	}: {
		error: string;
		egressOpen: boolean;
		egress: ProbeEgressVantage[] | null;
		egressError: string;
		pathsError: string;
		egressSourcesOpen: boolean;
		centerEgress: ProbeEgressVantage | null | undefined;
		hasAgentTargets: boolean;
		paths: ProbePathSample[] | null;
		pathGroups: PathGroupRow[];
		traceBusyId: number | null;
		vantageLabel: (v: { vantage: string; network_name?: string }) => string;
		vantageShortLabel: (sample: ProbePathSample) => string;
		toggleEgressOpen: () => void;
		traceNow: (targetId: number) => Promise<void> | void;
		pathStatusBadge: (sample: ProbePathSample) => { cls: string; label: string };
		openPathModal: (sample: ProbePathSample) => void;
	} = $props();
</script>
			<!-- Egress & paths (#716/#718/#719): the current egress identity
			     (latest public-IP echo round + ASN + local gateway) and the
			     latest traced path per external target. Recording only —
			     changes never notify. The summary in the collapsed header keeps
			     the current public IP visible without expanding. -->
			<div class="bg-surface border border-border rounded-lg p-4 mb-6" data-egress-panel>
				<button
					type="button"
					onclick={toggleEgressOpen}
					aria-expanded={egressOpen}
					aria-label={m['probes.Egress Panel Aria']()}
					class="flex w-full items-start justify-between gap-4 text-left"
				>
					<span class="flex min-w-0 flex-1 flex-col gap-0.5">
						<span class="flex items-center gap-2 text-sm font-semibold">
							<ChevronDown class="h-4 w-4 transition-transform {egressOpen ? '' : '-rotate-90'}" />
							{m['probes.Egress Panel Title']()}
						</span>
						<span class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-text-muted" data-egress-summary>
							{#if egressError}
								<span class="font-semibold text-error">{m['probes.Egress Fetch Failed']()}</span>
							{:else if egress === null}
								<span>…</span>
							{:else if !centerEgress}
								<span>{m['probes.Egress No Data']()}</span>
							{:else}
								<span class="font-mono" data-egress-first-ip>{centerEgress.ips[0]?.ip ?? m['probes.Egress No Ip']()}</span>
								{#if centerEgress.ips.length > 1}
									<span>{m['probes.Egress Ip Count']({ count: centerEgress.ips.length })}</span>
									<span class="hidden md:inline" title={m['probes.Egress Pool Note']()}>{m['probes.Egress Pool Badge']()}</span>
								{/if}
								{#if centerEgress.ips[0]?.asn}
									<span>AS{centerEgress.ips[0].asn}</span>
								{/if}
								{#if paths !== null && paths.length > 0}
									<span>{m['probes.Paths Count']({ count: paths.length })}</span>
								{/if}
							{/if}
						</span>
					</span>
				</button>
				{#if egressOpen}
					<div class="mt-4 space-y-4">
						{#if egressError}
							<p class="text-sm text-error">{egressError}</p>
						{:else if egress === null}
							<p class="text-sm text-text-muted">…</p>
						{:else}
							<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
								{#each egress as v (v.vantage)}
									<div class="rounded-lg border border-border p-3" data-egress-card>
										<div class="mb-2 flex items-center justify-between gap-2">
											<span class="text-sm font-semibold">{vantageLabel(v)}</span>
											<span class="text-xs text-text-muted">{v.round_at ? formatTime(v.round_at) : ''}</span>
										</div>
										{#if v.ips.length === 0}
											<p class="text-xs text-text-muted">{m['probes.Egress No Ip']()}</p>
										{:else}
											<ul class="space-y-1.5">
												{#each v.ips as ip (ip.ip)}
													<li class="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm">
														<span class="font-mono">{ip.ip}</span>
														{#if ip.asn}
															<span class="badge badge-info !text-[0.625rem]" title={ip.as_name}>AS{ip.asn}</span>
														{/if}
														<span class="text-xs text-text-muted">{ip.sources?.join(' · ')}</span>
													</li>
												{/each}
											</ul>
											{#if v.ips.length > 1}
												<p class="mt-1.5 text-xs text-text-muted" title={m['probes.Egress Pool Note']()}>{m['probes.Egress Pool Badge']()}</p>
											{/if}
										{/if}
										{#if v.local_gateway}
											<p class="mt-2 text-xs text-text-muted">
												{m['probes.Egress Local']()}:
												<span class="font-mono">{v.local_iface} → {v.local_gateway}</span>
											</p>
										{/if}
										{#if v.sources.length > 0}
											<button
												type="button"
												class="mt-2 text-xs text-text-muted hover:text-text"
												onclick={() => (egressSourcesOpen = !egressSourcesOpen)}
												aria-expanded={egressSourcesOpen}
											>
												{m['probes.Egress Sources Ok']({ ok: v.sources.filter((s) => s.ok).length, total: v.sources.length })}
												<ChevronDown class="inline h-3 w-3 transition-transform {egressSourcesOpen ? '' : '-rotate-90'}" />
											</button>
											{#if egressSourcesOpen}
												<table class="mt-1.5 w-full text-xs" data-egress-sources><tbody>
													{#each v.sources as s (s.source)}
														<tr class="{s.ok ? '' : 'opacity-60'}">
															<td class="py-0.5 pr-2">{s.source}</td>
															<td class="py-0.5 pr-2 font-mono">{s.ok ? s.ip : ''}</td>
															<td class="py-0.5 pr-2 text-text-muted">{s.ok ? Math.round(s.ms) + 'ms' : (s.err || '').slice(0, 40)}</td>
														</tr>
													{/each}
												</tbody></table>
											{/if}
										{/if}
									</div>
								{/each}
							</div>
							{#if hasAgentTargets && !egress.some((v) => v.vantage !== 'center')}
								<p class="text-xs text-text-muted">{m['probes.Egress Agent Pending']()}</p>
							{/if}
						{/if}

						<div>
							<h4 class="mb-2 text-sm font-semibold">{m['probes.Paths Title']()}</h4>
							{#if pathsError}
								<p class="text-sm text-error">{pathsError}</p>
							{:else if paths === null}
								<p class="text-sm text-text-muted">…</p>
							{:else if paths.length === 0}
								<p class="text-sm text-text-muted">{m['probes.Paths None Yet']()}</p>
							{:else}
								<!-- One row per target (#UI-declutter): the per-vantage
									     table (rows = target × vantage, 13 targets × 3 vantages
									     = 39 mostly-green rows) collapsed into a state matrix —
									     one chip per vantage colored by path state, problem rows
									     float to the top. Click a chip for the hop-by-hop modal;
									     full detail lives one click away, healthy rows read at a
									     glance as a green strip. -->
								<div class="space-y-1.5" data-paths-matrix>
									<div class="flex items-center gap-2 text-xs text-text-muted">
										<span>{m['probes.Paths Matrix Hint']()}</span>
									</div>
									{#each pathGroups as g (g.targetId)}
										<div
											class="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md border bg-surface px-2.5 py-1.5 {g.worst === 'error' ? 'border-error/40' : g.worst === 'max_ttl' ? 'border-warning/40' : 'border-border/60'}"
											data-path-row
										>
											<span class="w-44 shrink-0 truncate text-sm font-medium {g.worst === 'error' ? 'text-error' : ''}" title={g.targetName}>{g.targetName}</span>
											{#each g.cells as c (c.sample.vantage)}
												<button
													type="button"
													class="inline-flex max-w-[13rem] items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-xs transition-colors {c.state === 'reached'
														? 'border-success/30 bg-success/5 text-success hover:bg-success/10'
														: c.state === 'error'
															? 'border-error/40 bg-error/10 text-error hover:bg-error/15'
															: 'border-warning/40 bg-warning/10 text-warning hover:bg-warning/15'}"
													title="{vantageLabel(c.sample)}: {pathStatusBadge(c.sample).label} · {m['probes.Paths Reached']()} {c.sample.reached_ttl || '—'} / {m['probes.Paths Reply Ttl']()} {c.sample.reply_ttl || '—'} · {m['probes.Paths Visible']()} {c.sample.visible_hops}\n{c.sample.resolved_ip} · {formatTime(c.sample.traced_at)}"
													onclick={() => openPathModal(c.sample)}
												>
													<span class="truncate">{vantageShortLabel(c.sample)}</span>
													{#if c.state === 'reached'}
														<span>{c.sample.reached_ttl || '—'}→{c.sample.reply_ttl || '—'}</span>
													{:else}
														<span>{c.state === 'error' ? '✕' : 'TTL'}</span>
													{/if}
												</button>
											{/each}
											<span class="ml-auto shrink-0 text-xs text-text-muted">{formatTime(g.tracedAt)}</span>
											<button
												type="button"
												class="btn btn-ghost btn-xs shrink-0"
												disabled={traceBusyId === g.targetId}
												onclick={() => traceNow(g.targetId)}
											>
												{traceBusyId === g.targetId ? m['probes.Paths Tracing']() : m['probes.Paths Trace Now']()}
											</button>
										</div>
									{/each}
								</div>
								<p class="mt-1.5 text-xs text-text-muted">{m['probes.Paths Silent Note']()}</p>
							{/if}
						</div>
					</div>
				{/if}
			</div>

