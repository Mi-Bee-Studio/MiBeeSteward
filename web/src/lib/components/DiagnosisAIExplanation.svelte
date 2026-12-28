<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see the main repository's LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { auth } from '#lib/stores/auth.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { formatDateTime } from '#lib/utils/index.ts';
	import { getLocale, m } from '#lib/i18n-paraglide.ts';
	import { Sparkles } from '@lucide/svelte';
	import LoadingButton from '#lib/components/LoadingButton.svelte';
	import type {
		CopilotExplanation,
		CopilotStatus,
		CopilotTokenUsage
	} from '#lib/types/index.ts';

	interface Props {
		deviceId: number;
		/** The already-loaded deterministic diagnosis, used only for references. */
		diagnosis: {
			findings: Array<{
				code: string;
				evidence: Array<{ kind: string; detail: string }>;
			}>;
		};
	}

	let { deviceId, diagnosis }: Props = $props();

	let canUseCopilot = $derived(
		$auth.user?.role === 'admin' || $auth.user?.role === 'operator'
	);
	let status = $state<CopilotStatus | null>(null);
	let statusLoading = $state(true);
	let statusError = $state(false);
	let explanation = $state<CopilotExplanation | null>(null);
	let explanationLoading = $state(false);
	let explanationError = $state('');
	let statusRequest = 0;
	let explanationRequest = 0;

	let canExplain = $derived(
		canUseCopilot &&
		!statusLoading &&
		!statusError &&
		status?.enabled === true &&
		status.configured
	);

	let disabledReason = $derived.by(() => {
		if (statusLoading) return m['copilot.diagnosis.checking']();
		if (statusError) return m['copilot.diagnosis.status_error']();
		if (status && !status.enabled) return m['copilot.diagnosis.disabled']();
		if (status && !status.configured) return m['copilot.diagnosis.unconfigured']();
		return '';
	});

	async function loadStatus(id: number) {
		const request = ++statusRequest;
		statusLoading = true;
		statusError = false;
		status = null;
		if (!canUseCopilot) {
			statusLoading = false;
			return;
		}
		try {
			const next = await api.get<CopilotStatus>('/copilot/status');
			if (request !== statusRequest || id !== deviceId) return;
			status = next;
		} catch {
			// Availability enrichment is best-effort: never block or hide the
			// deterministic diagnosis, and never turn this into an AI request.
			if (request !== statusRequest || id !== deviceId) return;
			statusError = true;
		} finally {
			if (request === statusRequest && id === deviceId) statusLoading = false;
		}
	}

	// Reset ephemeral model text when the route/device changes. This effect only
	// performs the safe status GET; explanation POSTs live exclusively in the
	// click handler below.
	$effect(() => {
		const id = deviceId;
		explanationRequest += 1;
		explanation = null;
		explanationError = '';
		explanationLoading = false;
		void loadStatus(id);
	});

	async function requestExplanation() {
		if (!canExplain || explanationLoading) return;
		const id = deviceId;
		const request = ++explanationRequest;
		const locale = getLocale() === 'zh' ? 'zh' : 'en';
		explanationLoading = true;
		explanationError = '';
		explanation = null;
		try {
			const next = await api.post<CopilotExplanation>(
				`/devices/${id}/diagnosis/explanations`,
				{ locale },
				// The server timeout includes queue wait plus the provider call.
				// Give its error response time to arrive instead of aborting at
				// the frontend's shorter default request deadline.
				{ timeoutMs: Math.max(30_000, (status?.timeout_seconds ?? 30) * 1000 + 5_000) }
			);
			if (request !== explanationRequest || id !== deviceId) return;
			explanation = next;
		} catch (err: unknown) {
			if (request !== explanationRequest || id !== deviceId) return;
			explanationError = getErrorMessage(err);
		} finally {
			if (request === explanationRequest && id === deviceId) explanationLoading = false;
		}
	}

	function tokenCount(usage: CopilotTokenUsage, key: keyof CopilotTokenUsage): number {
		return usage[key];
	}
</script>

{#if canUseCopilot}
	<section
		class="mt-4 pt-4 border-t border-border"
		data-copilot-explanation
		aria-labelledby="copilot-explanation-title"
	>
		<h4 id="copilot-explanation-title" class="text-sm font-semibold text-text flex items-center gap-2">
			<Sparkles class="w-4 h-4 text-primary shrink-0" aria-hidden="true" />
			{m['copilot.diagnosis.title']()}
		</h4>
		<p class="text-xs text-muted mt-1">{m['copilot.diagnosis.description']()}</p>
		<p class="text-xs text-muted mt-2">{m['copilot.diagnosis.request_privacy']()}</p>

		<div class="mt-3 flex flex-wrap items-center gap-3">
			<LoadingButton
				onclick={requestExplanation}
				loading={explanationLoading}
				disabled={!canExplain}
				variant="secondary"
				size="sm"
				label={explanationLoading
					? m['copilot.diagnosis.loading']()
					: explanation
						? m['copilot.diagnosis.regenerate']()
						: m['copilot.diagnosis.explain']()}
			/>
			{#if !canExplain}
				<span class="text-xs {statusError ? 'text-warning' : 'text-muted'}" role="status">
					{disabledReason}
				</span>
			{/if}
			{#if statusError}
				<button type="button" onclick={() => loadStatus(deviceId)} class="text-xs text-primary hover:underline">
					{m['copilot.diagnosis.retry_status']()}
				</button>
			{/if}
		</div>

		{#if explanationError}
			<div class="mt-3 bg-error/10 border border-error/20 text-error rounded-lg p-3 text-sm" role="alert">
				<p>{m['copilot.diagnosis.error']()}</p>
				<p class="mt-1 break-words">{explanationError}</p>
				<button type="button" onclick={requestExplanation} disabled={!canExplain} class="btn btn-secondary text-xs mt-2">
					{m['copilot.diagnosis.retry']()}
				</button>
			</div>
		{/if}

		{#if explanation}
			<article class="mt-4 bg-bg border border-border rounded-lg p-4" data-ai-generated="true" aria-live="polite">
				<p class="text-xs font-medium text-warning mb-3">{m['copilot.diagnosis.disclaimer']()}</p>
				<dl class="flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted mb-4">
					<div class="flex gap-1.5">
						<dt>{m['copilot.diagnosis.provider']()}:</dt>
						<dd class="text-text break-all">{explanation.provider}</dd>
					</div>
					<div class="flex gap-1.5">
						<dt>{m['copilot.diagnosis.model']()}:</dt>
						<dd class="text-text break-all">{explanation.model}</dd>
					</div>
					<div class="flex gap-1.5">
						<dt>{m['copilot.diagnosis.generated_at']()}:</dt>
						<dd class="text-text">{formatDateTime(explanation.generated_at)}</dd>
					</div>
				</dl>

				<h5 class="text-xs font-semibold text-text mb-1">{m['copilot.diagnosis.summary']()}</h5>
				<p class="text-sm whitespace-pre-wrap break-words">{explanation.summary}</p>

				{#if explanation.findings.length > 0}
					<h5 class="text-xs font-semibold text-text mt-4 mb-2">{m['copilot.diagnosis.findings']()}</h5>
					<div class="space-y-3">
						{#each explanation.findings as finding, findingPosition (findingPosition)}
							{const sourceFinding = $derived(diagnosis.findings[finding.finding_index])}
							<div class="border-l-2 border-primary/40 pl-3">
								<div class="text-xs font-medium text-text">
									{m['copilot.diagnosis.finding_reference']({ index: finding.finding_index + 1 })}
									{#if sourceFinding}
										— <span class="font-mono">{sourceFinding.code}</span>
									{:else}
										— {m['copilot.diagnosis.reference_unavailable']()}
									{/if}
								</div>
								<!-- Provider/model text is intentionally rendered as plain
								     Svelte text, never through an HTML-rendering helper. -->
								<p class="text-sm mt-1 whitespace-pre-wrap break-words">{finding.explanation}</p>
								{#if finding.evidence_indices.length > 0}
									<ul class="mt-2 space-y-1">
										{#each finding.evidence_indices as evidenceIndex, evidencePosition (evidencePosition)}
											{const sourceEvidence = $derived(sourceFinding?.evidence[evidenceIndex])}
											<li class="text-xs text-muted break-words">
												<span class="font-medium">{m['copilot.diagnosis.evidence_reference']({ index: evidenceIndex + 1 })}:</span>
												{#if sourceEvidence}
													<span class="font-mono">{sourceEvidence.kind}</span>
													— {sourceEvidence.detail}
												{:else}
													{m['copilot.diagnosis.reference_unavailable']()}
												{/if}
											</li>
										{/each}
									</ul>
								{/if}
							</div>
						{/each}
					</div>
				{/if}

				{#if explanation.caveats.length > 0}
					<h5 class="text-xs font-semibold text-text mt-4 mb-1">{m['copilot.diagnosis.caveats']()}</h5>
					<ul class="list-disc pl-5 space-y-1 text-xs text-muted">
						{#each explanation.caveats as caveat, index (index)}
							<li class="whitespace-pre-wrap break-words">{caveat}</li>
						{/each}
					</ul>
				{/if}

				{#if explanation.truncated}
					<p class="mt-3 text-xs text-warning" role="alert">{m['copilot.diagnosis.truncated']()}</p>
				{/if}

				<div class="mt-4 pt-3 border-t border-border text-xs text-muted" aria-label={m['copilot.diagnosis.usage']()}>
					<span class="font-medium text-text">{m['copilot.diagnosis.usage']()}:</span>
					{m['copilot.diagnosis.prompt_tokens']({ count: tokenCount(explanation.usage, 'prompt_tokens') })}
					· {m['copilot.diagnosis.completion_tokens']({ count: tokenCount(explanation.usage, 'completion_tokens') })}
					· {m['copilot.diagnosis.total_tokens']({ count: tokenCount(explanation.usage, 'total_tokens') })}
				</div>
			</article>
		{/if}
	</section>
{/if}
