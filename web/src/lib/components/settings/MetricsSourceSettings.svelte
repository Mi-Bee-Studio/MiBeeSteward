<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api/client.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { auth } from '#lib/stores/auth.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { LoaderCircle, PlugZap, Save } from '@lucide/svelte';

	// The masked GET/PUT projection: the secret never round-trips, only
	// has_secret does. PUT sends secret only when the user typed a new one.
	interface MetricsSourceSettings {
		enabled: boolean;
		kind: string;
		url: string;
		auth_type: string;
		username: string;
		has_secret: boolean;
		managed_by: string;
	}
	interface TestStatus {
		ok: boolean;
		at: string;
		latency_ms: number;
		version: string;
		message: string;
	}
	interface MetricsSourceResponse {
		settings: MetricsSourceSettings;
		test: TestStatus;
	}

	let loading = $state(true);
	let loadError = $state('');
	let saving = $state(false);
	let testing = $state(false);
	let enabled = $state(false);
	let kind = $state('prometheus');
	let url = $state('');
	let authType = $state('none');
	let username = $state('');
	let secret = $state('');
	let hasSecret = $state(false);
	let managedBy = $state('');
	let test = $state<TestStatus | null>(null);

	let canManage = $derived(($auth.user?.capabilities ?? []).includes('dashboard:manage'));

	async function load() {
		loading = true;
		loadError = '';
		try {
			const res = await api.get<MetricsSourceResponse>('/metrics-source');
			enabled = res.settings.enabled;
			kind = res.settings.kind || 'prometheus';
			url = res.settings.url;
			authType = res.settings.auth_type || 'none';
			username = res.settings.username;
			hasSecret = res.settings.has_secret;
			managedBy = res.settings.managed_by;
			test = res.test;
		} catch (err) {
			loadError = getErrorMessage(err);
		} finally {
			loading = false;
		}
	}

	async function save() {
		saving = true;
		try {
			const body: Record<string, unknown> = {
				enabled,
				kind,
				url: url.trim(),
				auth_type: authType,
				username: authType === 'basic' ? username.trim() : ''
			};
			// Send the secret only when the user typed a new one; empty keeps
			// the stored value (the server-side contract).
			if (authType !== 'none' && secret.trim() !== '') body.secret = secret.trim();
			const res = await api.put<MetricsSourceResponse>('/metrics-source', body);
			test = res.test;
			hasSecret = res.settings.has_secret;
			managedBy = res.settings.managed_by;
			secret = '';
			addToast('success', m['metricsSource.Saved']());
		} catch (err) {
			addToast('error', getErrorMessage(err));
		} finally {
			saving = false;
		}
	}

	async function runTest() {
		testing = true;
		try {
			const res = await api.post<{ test: TestStatus }>('/metrics-source/test', {});
			test = res.test;
			if (test?.ok) {
				addToast('success', m['metricsSource.TestOk']({ version: test.version || '?' }));
			} else {
				addToast('error', test?.message || m['metricsSource.TestFail']());
			}
		} catch (err) {
			addToast('error', getErrorMessage(err));
		} finally {
			testing = false;
		}
	}

	// Human-facing last-test line: never tested yet → hint; else ok/message.
	const testLine = $derived(
		test === null || !test.at
			? m['metricsSource.NeverTested']()
			: test.ok
				? m['metricsSource.LastOk']({ version: test.version || '?', latency: String(test.latency_ms) })
				: m['metricsSource.LastFail']({ message: test.message })
	);

	const managedLine = $derived(
		managedBy === 'overlay'
			? m['metricsSource.ManagedByOverlay']()
			: managedBy === 'yaml'
				? m['metricsSource.ManagedByYaml']()
				: m['metricsSource.ManagedByNone']()
	);

	onMount(() => {
		void load();
	});
</script>

<div class="space-y-4">
	<p class="text-sm text-muted">{m['metricsSource.Description']()}</p>

	{#if loading}
		<div class="flex items-center gap-2 text-sm text-muted">
			<LoaderCircle class="size-4 animate-spin" />
			{m['common.Loading']()}
		</div>
	{:else if loadError}
		<div class="text-sm text-red-500">{loadError}</div>
	{:else}
		<div class="space-y-4">
			<!-- Enabled toggle -->
			<label class="flex items-center gap-3 cursor-pointer select-none">
				<input type="checkbox" bind:checked={enabled} disabled={!canManage} class="size-4 accent-[var(--color-primary)]" />
				<span class="text-sm text-text">{m['metricsSource.Enabled']()}</span>
			</label>
			<p class="text-xs text-muted">{managedLine}</p>

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<!-- Kind -->
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ms-kind">{m['metricsSource.Kind']()}</label>
					<select id="ms-kind" bind:value={kind} disabled={!canManage || !enabled}
						class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none disabled:opacity-50">
						<option value="prometheus">Prometheus</option>
						<option value="victoriametrics">VictoriaMetrics</option>
					</select>
				</div>
				<!-- URL -->
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ms-url">{m['metricsSource.URL']()}</label>
					<input id="ms-url" type="text" bind:value={url} disabled={!canManage || !enabled}
						placeholder="http://192.168.60.1:8428"
						class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none disabled:opacity-50" />
				</div>
				<!-- Auth type -->
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ms-auth">{m['metricsSource.AuthType']()}</label>
					<select id="ms-auth" bind:value={authType} disabled={!canManage || !enabled}
						class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none disabled:opacity-50">
						<option value="none">{m['metricsSource.AuthNone']()}</option>
						<option value="basic">{m['metricsSource.AuthBasic']()}</option>
						<option value="bearer">{m['metricsSource.AuthBearer']()}</option>
					</select>
				</div>
				<!-- Username (basic only) -->
				{#if authType === 'basic'}
					<div>
						<label class="block text-xs font-medium text-muted mb-1" for="ms-user">{m['metricsSource.Username']()}</label>
						<input id="ms-user" type="text" bind:value={username} disabled={!canManage || !enabled}
							class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none disabled:opacity-50" />
					</div>
				{/if}
			</div>

			<!-- Secret (basic/bearer only) -->
			{#if authType !== 'none'}
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ms-secret">{m['metricsSource.Secret']()}</label>
					<input id="ms-secret" type="password" bind:value={secret} disabled={!canManage || !enabled}
						placeholder={hasSecret ? m['metricsSource.SecretKeepHint']() : ''}
						class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none disabled:opacity-50" />
					{#if hasSecret}
						<p class="text-xs text-muted mt-1">{m['metricsSource.SecretStored']()}</p>
					{/if}
				</div>
			{/if}

			<!-- Last test outcome -->
			<p class="text-xs text-muted">{testLine}</p>

			<!-- Actions -->
			{#if canManage}
				<div class="flex items-center gap-3">
					<button type="button" onclick={save} disabled={saving || !enabled}
						class="inline-flex items-center gap-2 px-4 py-2 bg-primary text-white rounded-lg text-sm hover:opacity-90 disabled:opacity-50">
						{#if saving}<LoaderCircle class="size-4 animate-spin" />{:else}<Save class="size-4" />{/if}
						{m['metricsSource.Save']()}
					</button>
					<button type="button" onclick={runTest} disabled={testing || !enabled}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
						{#if testing}<LoaderCircle class="size-4 animate-spin" />{:else}<PlugZap class="size-4" />{/if}
						{m['metricsSource.Test']()}
					</button>
				</div>
			{/if}
		</div>
	{/if}
</div>
