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
	import { m } from '#lib/i18n-paraglide.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { onMount } from 'svelte';
	import { KeyRound, ShieldCheck, Sparkles } from '@lucide/svelte';
	import LoadingButton from '#lib/components/LoadingButton.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import type { CopilotSettings } from '#lib/types/index.ts';

	// The overlay is deliberately secret-free. Keep the editable shape separate
	// so response-only fields can never accidentally be included in a PUT.
	type CopilotSettingsForm = Omit<
		CopilotSettings,
		'api_key_configured' | 'source' | 'privacy_schema_version'
	>;

	const DEFAULT_FORM: CopilotSettingsForm = {
		enabled: false,
		provider_type: 'openai_compatible',
		provider_base_url: 'http://127.0.0.1:11434/v1',
		provider_model: '',
		timeout_seconds: 30,
		max_concurrency: 2,
		max_input_tokens: 4000,
		max_input_bytes: 24576,
		max_output_tokens: 800,
		max_requests_per_day: 50,
		max_tokens_per_day: 50000
	};

	let form = $state<CopilotSettingsForm>({ ...DEFAULT_FORM });
	let source = $state<CopilotSettings['source']>('config');
	let apiKeyConfigured = $state(false);
	let privacySchemaVersion = $state(1);
	let loading = $state(true);
	let loadError = $state('');
	let saving = $state(false);
	let saveError = $state('');
	let isAdmin = $derived($auth.user?.role === 'admin');

	function applySettings(settings: CopilotSettings) {
		// Assign every editable field explicitly. Spreading the API response here
		// would retain source/status fields and could leak future response-only
		// values into the next secret-free PUT.
		form = {
			enabled: settings.enabled,
			provider_type: settings.provider_type,
			provider_base_url: settings.provider_base_url,
			provider_model: settings.provider_model,
			timeout_seconds: settings.timeout_seconds,
			max_concurrency: settings.max_concurrency,
			max_input_tokens: settings.max_input_tokens,
			max_input_bytes: settings.max_input_bytes,
			max_output_tokens: settings.max_output_tokens,
			max_requests_per_day: settings.max_requests_per_day,
			max_tokens_per_day: settings.max_tokens_per_day
		};
		source = settings.source;
		apiKeyConfigured = settings.api_key_configured;
		privacySchemaVersion = settings.privacy_schema_version;
	}

	async function loadSettings() {
		loading = true;
		loadError = '';
		try {
			applySettings(await api.get<CopilotSettings>('/settings/copilot'));
		} catch (err: unknown) {
			loadError = getErrorMessage(err);
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		if (isAdmin) void loadSettings();
		else loading = false;
	});

	async function handleSave(event: Event) {
		event.preventDefault();
		if (saving) return;
		saving = true;
		saveError = '';

		// Full replacement payload, with no api_key, source, status, privacy
		// version, blank optional objects, or unknown response fields.
		const payload: CopilotSettingsForm = {
			enabled: form.enabled,
			provider_type: form.provider_type,
			provider_base_url: form.provider_base_url.trim(),
			provider_model: form.provider_model.trim(),
			timeout_seconds: Number(form.timeout_seconds),
			max_concurrency: Number(form.max_concurrency),
			max_input_tokens: Number(form.max_input_tokens),
			max_input_bytes: Number(form.max_input_bytes),
			max_output_tokens: Number(form.max_output_tokens),
			max_requests_per_day: Number(form.max_requests_per_day),
			max_tokens_per_day: Number(form.max_tokens_per_day)
		};

		try {
			applySettings(await api.put<CopilotSettings>('/settings/copilot', payload));
			addToast('success', m['copilot.settings.saved']());
		} catch (err: unknown) {
			const message = getErrorMessage(err);
			saveError = message;
			addToast('error', message);
		} finally {
			saving = false;
		}
	}
</script>

<div>
	{#if loading}
		<PageSkeleton type="form" />
	{:else if loadError}
		<div class="bg-error/10 border border-error/20 text-error rounded-xl p-4 text-sm" role="alert">
			<p>{loadError}</p>
			<button type="button" onclick={loadSettings} class="btn btn-secondary text-sm mt-3">
				{m['copilot.settings.retry']()}
			</button>
		</div>
	{:else if !isAdmin}
		<div class="bg-surface border border-border rounded-xl p-8 text-center text-muted">
			{m['errors.Forbidden']()}
		</div>
	{:else}
		<!-- Privacy notice comes before the form: enabling AI is a deliberate
		     administrator decision, not a harmless-looking default toggle. -->
		<section class="bg-primary/5 border border-primary/25 rounded-xl p-5 mb-6" aria-labelledby="copilot-privacy-title">
			<h3 id="copilot-privacy-title" class="text-base font-semibold text-text flex items-center gap-2 mb-3">
				<ShieldCheck class="w-5 h-5 text-primary shrink-0" />
				{m['copilot.settings.privacy.title']()}
			</h3>
			<ul class="list-disc pl-5 space-y-2 text-sm text-text">
				<li>{m['copilot.settings.privacy.explicit']()}</li>
				<li>{m['copilot.settings.privacy.allowlisted']()}</li>
				<li>{m['copilot.settings.privacy.excluded']()}</li>
				<li>{m['copilot.settings.privacy.retention']()}</li>
				<li>{m['copilot.settings.privacy.not_stored']()}</li>
			</ul>
			<p class="mt-3 text-xs text-muted flex items-start gap-1.5">
				<KeyRound class="w-3.5 h-3.5 mt-0.5 shrink-0" />
				{m['copilot.settings.privacy.api_key']()}
			</p>
		</section>

		<form onsubmit={handleSave} class="bg-surface border border-border rounded-xl p-6">
			<div class="flex items-start justify-between gap-4 mb-2">
				<h3 class="text-lg font-semibold text-text flex items-center gap-2">
					<Sparkles class="w-5 h-5 text-muted" />
					{m['copilot.settings.title']()}
				</h3>
				<span class="text-xs px-2 py-1 rounded-full shrink-0 {source === 'overlay' ? 'bg-primary/10 text-primary' : 'bg-bg text-muted'}">
					{source === 'overlay'
						? m['copilot.settings.source_overlay']()
						: m['copilot.settings.source_config']()}
				</span>
			</div>
			<p class="text-sm text-muted mb-5">{m['copilot.settings.description']()}</p>

			<fieldset disabled={saving} class="space-y-5">
				<div class="flex items-center justify-between gap-4 border-b border-border pb-5">
					<div>
						<div class="text-sm font-medium text-text">{m['copilot.settings.enable_label']()}</div>
						<p class="text-xs text-muted mt-1 max-w-2xl">{m['copilot.settings.default_off']()}</p>
					</div>
					<button
						type="button"
						role="switch"
						aria-label={m['copilot.settings.enable_label']()}
						aria-checked={form.enabled}
						onclick={() => (form.enabled = !form.enabled)}
						class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors {form.enabled ? 'bg-success' : 'bg-border'}"
					>
						<span class="inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform {form.enabled ? 'translate-x-6' : 'translate-x-1'}"></span>
					</button>
				</div>

				<div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
					<label class="block" for="copilot-provider-type">
						<span class="text-sm text-muted">{m['copilot.settings.provider_type']()}</span>
						<select id="copilot-provider-type" bind:value={form.provider_type} class="input mt-1">
							<option value="openai">{m['copilot.settings.provider_openai']()}</option>
							<option value="openai_compatible">{m['copilot.settings.provider_openai_compatible']()}</option>
						</select>
					</label>
					<label class="block" for="copilot-provider-model">
						<span class="text-sm text-muted">{m['copilot.settings.provider_model']()}</span>
						<input
							id="copilot-provider-model"
							type="text"
							bind:value={form.provider_model}
							required={form.enabled}
							autocomplete="off"
							spellcheck="false"
							class="input mt-1"
						/>
					</label>
					<label class="block sm:col-span-2" for="copilot-provider-base-url">
						<span class="text-sm text-muted">{m['copilot.settings.provider_base_url']()}</span>
						<input
							id="copilot-provider-base-url"
							type="url"
							bind:value={form.provider_base_url}
							required={form.enabled}
							autocomplete="off"
							spellcheck="false"
							class="input mt-1"
						/>
					</label>
				</div>

				<div>
					<h4 class="text-sm font-medium text-text mb-3">{m['copilot.settings.limits']()}</h4>
					<div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
						<label class="block" for="copilot-timeout-seconds">
							<span class="text-xs text-muted">{m['copilot.settings.timeout_seconds']()}</span>
							<input id="copilot-timeout-seconds" type="number" min="1" max="120" step="1" required bind:value={form.timeout_seconds} class="input mt-1" />
						</label>
						<label class="block" for="copilot-max-concurrency">
							<span class="text-xs text-muted">{m['copilot.settings.max_concurrency']()}</span>
							<input id="copilot-max-concurrency" type="number" min="1" max="8" step="1" required bind:value={form.max_concurrency} class="input mt-1" />
						</label>
						<label class="block" for="copilot-max-input-tokens">
							<span class="text-xs text-muted">{m['copilot.settings.max_input_tokens']()}</span>
							<input id="copilot-max-input-tokens" type="number" min="100" max="32000" step="1" required bind:value={form.max_input_tokens} class="input mt-1" />
						</label>
						<label class="block" for="copilot-max-input-bytes">
							<span class="text-xs text-muted">{m['copilot.settings.max_input_bytes']()}</span>
							<input id="copilot-max-input-bytes" type="number" min="1024" max="262144" step="1" required bind:value={form.max_input_bytes} class="input mt-1" />
						</label>
						<label class="block" for="copilot-max-output-tokens">
							<span class="text-xs text-muted">{m['copilot.settings.max_output_tokens']()}</span>
							<input id="copilot-max-output-tokens" type="number" min="1" max="8192" step="1" required bind:value={form.max_output_tokens} class="input mt-1" />
						</label>
						<label class="block" for="copilot-max-requests-per-day">
							<span class="text-xs text-muted">{m['copilot.settings.max_requests_per_day']()}</span>
							<input id="copilot-max-requests-per-day" type="number" min="1" max="10000" step="1" required bind:value={form.max_requests_per_day} class="input mt-1" />
						</label>
						<label class="block" for="copilot-max-tokens-per-day">
							<span class="text-xs text-muted">{m['copilot.settings.max_tokens_per_day']()}</span>
							<input id="copilot-max-tokens-per-day" type="number" min="100" max="2000000" step="1" required bind:value={form.max_tokens_per_day} class="input mt-1" />
						</label>
					</div>
				</div>

				<div class="bg-bg border border-border rounded-lg p-4 text-sm">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="text-muted">{m['copilot.settings.source']()}</span>
						<span>{source === 'overlay'
							? m['copilot.settings.source_overlay']()
							: m['copilot.settings.source_config']()}</span>
					</div>
					<div class="flex flex-wrap items-center justify-between gap-2 mt-2">
						<span class="text-muted">{m['copilot.settings.api_key']()}</span>
						<span class={apiKeyConfigured ? 'text-success' : 'text-warning'} role="status">
							{apiKeyConfigured
								? m['copilot.settings.api_key_configured']()
								: m['copilot.settings.api_key_missing']()}
						</span>
					</div>
					<p class="text-xs text-muted mt-3">{m['copilot.settings.api_key_note']()}</p>
					<p class="text-xs text-muted mt-1">{m['copilot.settings.privacy_schema']({ version: privacySchemaVersion })}</p>
					{#if form.enabled && form.provider_type === 'openai' && !apiKeyConfigured}
						<p class="text-xs text-warning mt-2" role="alert">{m['copilot.settings.openai_key_warning']()}</p>
					{/if}
				</div>
			</fieldset>

			{#if saveError}
				<p class="bg-error/10 border border-error/20 text-error rounded-lg p-3 text-sm mt-5" role="alert">{saveError}</p>
			{/if}

			<div class="flex justify-end mt-5">
				<LoadingButton type="submit" loading={saving} variant="primary" label={m['copilot.settings.save']()} />
			</div>
		</form>
	{/if}
</div>
