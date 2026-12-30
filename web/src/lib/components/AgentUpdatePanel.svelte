<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. See LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate. See
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api/client.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { RefreshCw, ArrowUpCircle } from '@lucide/svelte';

	interface Policy {
		desired_version: string;
		min_agent_version: string;
		batch_size: number;
		auto_converge: boolean;
	}
	interface ManifestState {
		available: boolean;
		version?: string;
		source?: string;
		error?: string;
		notes?: string;
		released_at?: string;
		platforms?: string[];
	}
	interface Reconciler {
		last_run_at?: string;
		last_queued?: number;
		last_error?: string;
		in_flight?: number;
	}
	interface Overview {
		policy: Policy;
		manifest: ManifestState;
		remote_ops_enabled: boolean;
		offline_threshold_minutes: number;
		reconciler: Reconciler;
	}

	let { onchanged }: { onchanged?: () => void } = $props();
	const instanceId = $props.id();

	let overview = $state<Overview | null>(null);
	let failed = $state(false);
	let loading = $state(false);
	let saving = $state(false);

	let desiredVersion = $state('');
	let minAgentVersion = $state('');
	let batchSize = $state(1);
	let autoConverge = $state(false);

	function fieldId(name: string): string {
		return `agent-update-${instanceId}-${name}`;
	}

	function sourceLabel(source?: string): string {
		switch (source) {
			case 'embedded': return m['agents.Update Source embedded']();
			case 'cache': return m['agents.Update Source cache']();
			case 'upstream': return m['agents.Update Source upstream']();
			default: return source || '-';
		}
	}

	function syncForm(policy: Policy) {
		desiredVersion = policy.desired_version || '';
		minAgentVersion = policy.min_agent_version || '';
		batchSize = policy.batch_size || 1;
		autoConverge = !!policy.auto_converge;
	}

	async function load(applyForm = true) {
		loading = true;
		try {
			overview = await api.get<Overview>('/agents/update/policy');
			failed = false;
			if (applyForm) syncForm(overview.policy);
		} catch {
			failed = true;
		} finally {
			loading = false;
		}
	}

	async function save() {
		saving = true;
		try {
			overview = await api.put<Overview>('/agents/update/policy', {
				desired_version: desiredVersion.trim(),
				min_agent_version: minAgentVersion.trim(),
				batch_size: Number(batchSize),
				auto_converge: autoConverge
			});
			syncForm(overview.policy);
			failed = false;
			addToast('success', m['agents.Update Saved']());
			onchanged?.();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			saving = false;
		}
	}

	onMount(() => void load());
</script>

{#if overview || failed}
	<div class="mb-5 rounded-lg border border-border bg-surface p-4" aria-live="polite">
		<div class="flex items-start justify-between gap-3 flex-wrap">
			<div>
				<h2 class="text-sm font-semibold text-text flex items-center gap-2">
					<ArrowUpCircle class="w-4 h-4 text-primary" />
					{m['agents.Update Title']()}
				</h2>
				<p class="text-xs text-muted mt-0.5">{m['agents.Update Desc']()}</p>
			</div>
			<button
				type="button"
				onclick={() => void load(false)}
				disabled={loading}
				class="btn btn-secondary text-xs"
				aria-label={m['common.Refresh']() ?? 'Refresh'}
			>
				<RefreshCw class="w-3.5 h-3.5 {loading ? 'animate-spin' : ''}" />
			</button>
		</div>

		{#if failed}
			<p class="text-xs text-error mt-2">{m['common.Error']()}</p>
		{:else if overview}
			<div class="mt-2 space-y-1 text-xs">
				{#if overview.manifest.available}
					<p class="text-text font-mono">
						{m['agents.Update Manifest Available']({
							version: overview.manifest.version || '-',
							source: sourceLabel(overview.manifest.source)
						})}
					</p>
				{:else}
					<p class="text-warning font-mono">
						{m['agents.Update Manifest Unavailable']()}
						{#if overview.manifest.error}<span class="text-text-muted"> — {overview.manifest.error}</span>{/if}
					</p>
				{/if}
				{#if overview.manifest.platforms && overview.manifest.platforms.length > 0}
					<p class="text-text-muted font-mono">
						{m['agents.Update Platforms']({ platforms: overview.manifest.platforms.join(', ') })}
					</p>
				{/if}
				{#if overview.manifest.notes}
					<p class="text-text-muted">{overview.manifest.notes}</p>
				{/if}
				{#if !overview.remote_ops_enabled}
					<p class="text-warning">{m['agents.Update Remote Ops Off']()}</p>
				{/if}
			</div>

			<form
				onsubmit={(e) => { e.preventDefault(); void save(); }}
				class="mt-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 items-end"
			>
				<div>
					<label class="block text-xs text-text-muted mb-1" for={fieldId('desired')}>{m['agents.Update Desired']()}</label>
					<input
						id={fieldId('desired')}
						bind:value={desiredVersion}
						placeholder={overview.manifest.version || 'v0.0.0'}
						class="input font-mono text-xs"
					/>
				</div>
				<div>
					<label class="block text-xs text-text-muted mb-1" for={fieldId('min')}>{m['agents.Update Min']()}</label>
					<input
						id={fieldId('min')}
						bind:value={minAgentVersion}
						placeholder="v0.0.0"
						class="input font-mono text-xs"
					/>
				</div>
				<div>
					<label class="block text-xs text-text-muted mb-1" for={fieldId('batch')}>{m['agents.Update Batch Size']()}</label>
					<input
						id={fieldId('batch')}
						type="number"
						min="1"
						max="100"
						bind:value={batchSize}
						class="input font-mono text-xs"
						title={m['agents.Update Batch Size Hint']()}
					/>
				</div>
				<div class="flex items-center justify-between gap-2">
					<label class="inline-flex items-center gap-2 text-xs text-text cursor-pointer">
						<input type="checkbox" bind:checked={autoConverge} class="checkbox" />
						{m['agents.Update Auto Converge']()}
					</label>
					<button type="submit" disabled={saving} class="btn btn-primary text-xs whitespace-nowrap">
						{saving ? m['agents.Update Saving']() : m['agents.Update Save']()}
					</button>
				</div>
			</form>

			<p class="text-xs text-text-muted mt-2 font-mono">
				{m['agents.Update Reconciler']({
					inFlight: overview.reconciler.in_flight ?? 0,
					queued: overview.reconciler.last_queued ?? 0
				})}
				· {m['agents.Update Offline']({ minutes: overview.offline_threshold_minutes })}
				{#if overview.reconciler.last_run_at}
					· {overview.reconciler.last_run_at}
				{/if}
			</p>
			{#if overview.reconciler.last_error}
				<p class="text-xs text-warning mt-1 font-mono">{overview.reconciler.last_error}</p>
			{/if}
		{/if}
	</div>
{/if}
