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
	import { CheckCircle2, AlertTriangle, RefreshCw } from '@lucide/svelte';

	interface AgentCompat {
		agent_id: string;
		version: string;
		version_normalized?: string;
		go_version?: string;
		fingerprint_rev: string;
		last_report_at: string;
		stale_seconds: number;
		sntp_offset_ms: number;
		status: string;
		reasons: string[];
		os?: string;
		arch?: string;
		install_mode?: string;
		update_capable?: boolean;
		update_reason?: string;
		min_version_ok?: boolean;
	}
	interface Report {
		center: { version: string; go_version: string; schema_version: number; fingerprint_rev: string };
		min_agent_version?: string;
		desired_agent_version?: string;
		agents: AgentCompat[];
		summary: { total: number; healthy: number; warnings: number };
	}

	let report = $state<Report | null>(null);
	let failed = $state(false);
	let loading = $state(false);

	function reasonLabel(reason: string): string {
		const key = `agents.Reason ${reason}` as keyof typeof m;
		return typeof m[key] === 'function' ? (m[key] as () => string)() : reason;
	}

	async function load() {
		loading = true;
		try {
			report = await api.get<Report>('/fleet/compatibility');
			failed = false;
		} catch {
			failed = true;
		} finally {
			loading = false;
		}
	}

	onMount(() => void load());
</script>

{#if report || failed}
	<div class="mb-5 rounded-lg border border-border bg-surface p-4" aria-live="polite">
		<div class="flex items-center justify-between gap-3 flex-wrap">
			<div>
				<h2 class="text-sm font-semibold text-text flex items-center gap-2">
					{#if report && report.summary.warnings === 0}
						<CheckCircle2 class="w-4 h-4 text-success" />
					{:else}
						<AlertTriangle class="w-4 h-4 text-warning" />
					{/if}
					{m['agents.Compatibility Title']()}
				</h2>
				<p class="text-xs text-muted mt-0.5">{m['agents.Compatibility Desc']()}</p>
			</div>
			<button type="button" onclick={() => void load()} disabled={loading} class="btn btn-secondary text-xs" aria-label={m['common.Refresh']() ?? 'Refresh'}>
				<RefreshCw class="w-3.5 h-3.5 {loading ? 'animate-spin' : ''}" />
			</button>
		</div>

		{#if failed}
			<p class="text-xs text-error mt-2">{m['common.Error']()}</p>
		{:else if report}
			<p class="text-xs text-muted mt-2 font-mono">
				{m['agents.Compatibility Center']({ version: report.center.version, schema: report.center.schema_version, corpus: report.center.fingerprint_rev || '-' })}
			</p>
			{#if report.min_agent_version || report.desired_agent_version}
				<p class="text-xs text-muted mt-1 font-mono">
					{m['agents.Compatibility Versions']({ min: report.min_agent_version || '-', desired: report.desired_agent_version || '-' })}
				</p>
			{/if}
			{#if report.summary.total > 0}
				<p class="text-xs mt-2 {report.summary.warnings ? 'text-warning' : 'text-success'}">
					{report.summary.warnings
						? m['agents.Compatibility Warnings']({ count: report.summary.warnings })
						: m['agents.Compatibility Healthy']()}
				</p>
				{#if report.summary.warnings > 0}
					<ul class="mt-2 space-y-1">
						{#each report.agents.filter((a) => a.reasons.length > 0) as a (a.agent_id)}
							<li class="text-xs text-text flex items-center gap-2 flex-wrap">
								<span class="font-mono font-medium">{a.agent_id}</span>
								<span class="font-mono text-text-muted">{a.version_normalized || a.version}</span>
								{#each a.reasons as reason}
									<span class="badge badge-warning" title={reason}>{reasonLabel(reason)}</span>
								{/each}
								{#if a.update_reason}
									<span class="text-text-muted" title={a.update_reason}>{a.update_reason}</span>
								{/if}
							</li>
						{/each}
					</ul>
				{/if}
			{/if}
		{/if}
	</div>
{/if}