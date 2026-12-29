<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see the main repository's LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { onMount } from 'svelte';
	import { api } from '#lib/api/client.ts';
	import { auth } from '#lib/stores/auth.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import {
		LoaderCircle,
		RefreshCw,
		Copy,
		Check,
		Download,
		PlugZap,
		FileJson
	} from '@lucide/svelte';

	// ---- types ----
	interface NetworkInfo {
		id: number;
		name: string;
		cidr?: string;
		site?: string;
		device_count: number;
	}
	interface Overview {
		sd: { endpoint: string; confirmed_exporters: number; detected_candidates: number };
		devices: { total: number; online: number };
		networks: NetworkInfo[];
	}
	interface Candidate {
		ip: string;
		url: string;
		detected_at: string;
		device_id?: number;
		device_name?: string;
		network_name?: string;
		confirmed: boolean;
	}
	interface SDTarget {
		targets: string[];
		labels: Record<string, string>;
	}

	// ---- overview ----
	let loading = $state(true);
	let loadError = $state('');
	let overview = $state<Overview | null>(null);
	let candidates = $state<Candidate[]>([]);
	let confirmingIp = $state('');

	let canManage = $derived(($auth.user?.capabilities ?? []).includes('dashboard:manage'));

	async function loadOverview() {
		loading = true;
		loadError = '';
		try {
			overview = await api.get<Overview>('/exports/overview');
			const res = await api.get<{ candidates: Candidate[] }>('/exports/candidates');
			candidates = res.candidates;
		} catch (err) {
			loadError = getErrorMessage(err);
		} finally {
			loading = false;
		}
	}

	async function confirmExporter(c: Candidate) {
		if (!c.device_id) return;
		confirmingIp = c.ip;
		try {
			await api.post('/exports/exporters/confirm', { ip: c.ip });
			addToast('success', m['exportCenter.Confirmed']({ ip: c.ip }));
			await loadOverview();
			await loadSdPreview();
		} catch (err) {
			addToast('error', getErrorMessage(err));
		} finally {
			confirmingIp = '';
		}
	}

	// ---- Prometheus SD (可看 / 可配置 / 可管理) ----
	let sdKind = $state<'all' | 'node_exporter'>('node_exporter');
	let sdStatus = $state<'' | 'online'>('');
	let sdTargets = $state<SDTarget[] | null>(null);
	let sdLoading = $state(false);
	let sdError = $state('');

	const sdQuery = $derived.by(() => {
		const q = new URLSearchParams();
		if (sdKind === 'node_exporter') q.set('kind', 'node_exporter');
		if (sdStatus) q.set('status', sdStatus);
		return q.toString();
	});
	const sdUrl = $derived(`/sd${sdQuery ? '?' + sdQuery : ''}`);

	async function loadSdPreview() {
		sdLoading = true;
		sdError = '';
		try {
			// /sd is the public root-level discovery endpoint (not under /api/v1);
			// fetch it directly so VITE_API_BASE deployments still hit the center.
			const res = await fetch(sdUrl, { signal: AbortSignal.timeout(15000) });
			if (!res.ok) throw new Error(m['api.HTTP Error']({ status: String(res.status) }));
			sdTargets = (await res.json()) as SDTarget[];
		} catch (err) {
			sdError = getErrorMessage(err);
			sdTargets = null;
		} finally {
			sdLoading = false;
		}
	}

	function sdLabelsSummary(labels: Record<string, string>): string {
		return Object.entries(labels)
			.filter(([k]) => !k.startsWith('__'))
			.map(([k, v]) => `${k}=${v}`)
			.join(', ');
	}

	// ---- copy helper ----
	let copiedKey = $state('');
	async function copyText(text: string, key: string) {
		try {
			await navigator.clipboard.writeText(text);
			copiedKey = key;
			setTimeout(() => (copiedKey = ''), 1500);
		} catch {
			addToast('error', m['exportCenter.CopyFailed']());
		}
	}

	// ---- file save helper ----
	async function downloadExport(path: string, filename: string) {
		try {
			const blob = await api.download(path);
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = filename;
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			URL.revokeObjectURL(url);
		} catch (err) {
			addToast('error', getErrorMessage(err));
		}
	}

	// ---- shared filter state for the three config exports ----
	type ExportTarget = 'ssh' | 'zabbix' | 'netbox';
	let exportStatus = $state<'' | 'online'>('');
	let exportNetwork = $state<number>(0);
	let sshOnly = $state(false);
	let sshUser = $state('');
	let zbMonitored = $state(false);
	let nbFormat = $state<'csv' | 'json'>('csv');

	function exportQuery(extra: Record<string, string> = {}): string {
		const q = new URLSearchParams();
		if (exportStatus) q.set('status', exportStatus);
		if (exportNetwork) q.set('network_id', String(exportNetwork));
		for (const [k, v] of Object.entries(extra)) if (v) q.set(k, v);
		return q.toString();
	}

	let previews = $state<Partial<Record<ExportTarget, string>>>({});
	let previewLoading = $state<Partial<Record<ExportTarget, boolean>>>({});

	const PREVIEW_CAP = 8000;

	async function loadPreview(target: ExportTarget) {
		const path =
			target === 'ssh'
				? `/exports/ssh-config?${exportQuery({
						...(sshOnly ? { ssh_only: '1' } : {}),
						...(sshUser.trim() ? { user: sshUser.trim() } : {})
					})}`
				: target === 'zabbix'
					? `/exports/zabbix?${exportQuery(zbMonitored ? { monitored: '1' } : {})}`
					: `/exports/netbox?${exportQuery({ format: nbFormat })}`;
		previewLoading[target] = true;
		try {
			const blob = await api.download(path);
			const text = await blob.text();
			previews[target] =
				text.length > PREVIEW_CAP
					? text.slice(0, PREVIEW_CAP) + `\n… (${m['exportCenter.Truncated']()})`
					: text;
		} catch (err) {
			addToast('error', getErrorMessage(err));
		} finally {
			previewLoading[target] = false;
		}
	}

	function downloadTarget(target: ExportTarget) {
		const q = new URLSearchParams();
		if (exportStatus) q.set('status', exportStatus);
		if (exportNetwork) q.set('network_id', String(exportNetwork));
		if (target === 'ssh') {
			if (sshOnly) q.set('ssh_only', '1');
			if (sshUser.trim()) q.set('user', sshUser.trim());
			void downloadExport(`/exports/ssh-config?${q}`, 'ssh_config');
		} else if (target === 'zabbix') {
			if (zbMonitored) q.set('monitored', '1');
			void downloadExport(`/exports/zabbix?${q}`, 'zabbix-hosts.json');
		} else {
			q.set('format', nbFormat);
			void downloadExport(
				`/exports/netbox?${q}`,
				nbFormat === 'csv' ? 'netbox-ip-addresses.csv' : 'netbox-ip-addresses.json'
			);
		}
	}

	const promSnippet = $derived(
		`scrape_configs:\n  - job_name: steward\n    http_sd_configs:\n      - url: http://<center>:8080${sdUrl}\n        refresh_interval: 60s`
	);

	onMount(() => {
		void loadOverview();
		void loadSdPreview();
	});
</script>

<div class="space-y-4">
	<p class="text-sm text-muted">{m['exportCenter.Description']()}</p>

	{#if loading}
		<div class="flex items-center gap-2 text-sm text-muted">
			<LoaderCircle class="size-4 animate-spin" />
			{m['common.Loading']()}
		</div>
	{:else if loadError}
		<div class="text-sm text-red-500">{loadError}</div>
	{:else if overview}
		<!-- inventory summary -->
		<div class="flex flex-wrap gap-4 text-sm text-muted">
			<span>{m['exportCenter.TotalDevices']()}: <b class="text-text">{overview.devices.total}</b></span>
			<span>{m['exportCenter.OnlineDevices']()}: <b class="text-text">{overview.devices.online}</b></span>
			<span>{m['exportCenter.ConfirmedCount']()}: <b class="text-text">{overview.sd.confirmed_exporters}</b></span>
			<span>{m['exportCenter.DetectedCount']()}: <b class="text-text">{overview.sd.detected_candidates}</b></span>
		</div>

		<!-- ============ Prometheus SD ============ -->
		<section class="border border-border rounded-xl p-4 space-y-3">
			<h4 class="font-semibold text-text flex items-center gap-2">
				<PlugZap class="size-4 text-primary" />
				{m['exportCenter.SdTitle']()}
			</h4>
			<p class="text-xs text-muted">{m['exportCenter.SdDescription']()}</p>

			<!-- 可配置: filters -->
			<div class="flex flex-wrap items-end gap-3">
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-sd-kind">{m['exportCenter.Kind']()}</label>
					<select id="ec-sd-kind" bind:value={sdKind}
						class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
						<option value="node_exporter">{m['exportCenter.KindNodeExporter']()}</option>
						<option value="all">{m['exportCenter.KindAll']()}</option>
					</select>
				</div>
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-sd-status">{m['exportCenter.Status']()}</label>
					<select id="ec-sd-status" bind:value={sdStatus}
						class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
						<option value="">{m['exportCenter.StatusAll']()}</option>
						<option value="online">{m['exportCenter.StatusOnline']()}</option>
					</select>
				</div>
				<button type="button" onclick={loadSdPreview} disabled={sdLoading}
					class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
					{#if sdLoading}<LoaderCircle class="size-4 animate-spin" />{:else}<RefreshCw class="size-4" />{/if}
					{m['exportCenter.Preview']()}
				</button>
				<button type="button" onclick={() => copyText(location.origin + sdUrl, 'sd-url')}
					class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
					{#if copiedKey === 'sd-url'}<Check class="size-4" />{:else}<Copy class="size-4" />{/if}
					{m['exportCenter.CopyUrl']()}
				</button>
				<button type="button" onclick={() => downloadExport(sdUrl, 'sd-targets.json')}
					class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
					<Download class="size-4" />
					{m['exportCenter.DownloadJson']()}
				</button>
			</div>

			<!-- 可看: target preview -->
			<div class="text-xs text-muted font-mono">{sdUrl}</div>
			{#if sdError}
				<div class="text-sm text-red-500">{sdError}</div>
			{:else if sdTargets !== null}
				<div class="border border-border rounded-lg overflow-hidden">
					<table class="w-full text-sm">
						<tbody>
							{#each sdTargets.slice(0, 50) as t}
								<tr class="border-b border-border last:border-b-0">
									<td class="px-3 py-2 font-mono text-xs text-text whitespace-nowrap">{t.targets[0]}</td>
									<td class="px-3 py-2 text-xs text-muted truncate max-w-0" title={sdLabelsSummary(t.labels)}>{sdLabelsSummary(t.labels)}</td>
								</tr>
							{/each}
							{#if sdTargets.length === 0}
								<tr><td class="px-3 py-3 text-xs text-muted">{m['exportCenter.PreviewEmpty']()}</td></tr>
							{/if}
						</tbody>
					</table>
				</div>
				{#if sdTargets.length > 50}
					<p class="text-xs text-muted">{m['exportCenter.MoreTargets']({ count: String(sdTargets.length - 50) })}</p>
				{/if}
			{/if}

			<!-- prometheus.yml snippet -->
			<div>
				<div class="flex items-center justify-between mb-1">
					<span class="text-xs font-medium text-muted">{m['exportCenter.PromConfig']()}</span>
					<button type="button" onclick={() => copyText(promSnippet, 'prom-snippet')}
						class="inline-flex items-center gap-1 text-xs text-muted hover:text-text">
						{#if copiedKey === 'prom-snippet'}<Check class="size-3" />{:else}<Copy class="size-3" />{/if}
						{m['common.Copy']()}
					</button>
				</div>
				<pre class="bg-bg border border-border rounded-lg p-3 text-xs text-text overflow-x-auto">{promSnippet}</pre>
			</div>

			<!-- 可管理: detected candidates -->
			{#if canManage}
				<div class="pt-2 border-t border-border">
					<h5 class="text-sm font-semibold text-text mb-1">{m['exportCenter.CandidatesTitle']()}</h5>
					<p class="text-xs text-muted mb-2">{m['exportCenter.CandidatesDescription']()}</p>
					{#if candidates.length === 0}
						<p class="text-xs text-muted">{m['exportCenter.NoCandidates']()}</p>
					{:else}
						<div class="space-y-2">
							{#each candidates.slice(0, 20) as c}
								<div class="flex items-center justify-between gap-3 text-sm border border-border rounded-lg px-3 py-2">
									<div class="min-w-0">
										<span class="font-mono text-xs text-text">{c.ip}</span>
										<span class="text-xs text-muted ml-2">
											{c.device_name || m['exportCenter.Unregistered']()}
											{#if c.network_name}· {c.network_name}{/if}
										</span>
									</div>
									{#if c.device_id && !c.confirmed}
										<button type="button" onclick={() => confirmExporter(c)} disabled={confirmingIp === c.ip}
											class="inline-flex items-center gap-1 px-3 py-1.5 bg-primary text-white rounded-lg text-xs hover:opacity-90 disabled:opacity-50 shrink-0">
											{#if confirmingIp === c.ip}<LoaderCircle class="size-3 animate-spin" />{/if}
											{m['exportCenter.Confirm']()}
										</button>
									{/if}
								</div>
							{/each}
						</div>
						{#if candidates.length > 20}
							<p class="text-xs text-muted mt-1">{m['exportCenter.MoreTargets']({ count: String(candidates.length - 20) })}</p>
						{/if}
					{/if}
				</div>
			{/if}
		</section>

		<!-- ============ config exports (SSH / Zabbix / NetBox) ============ -->
		<section class="border border-border rounded-xl p-4 space-y-3">
			<h4 class="font-semibold text-text flex items-center gap-2">
				<FileJson class="size-4 text-primary" />
				{m['exportCenter.ConfigExportsTitle']()}
			</h4>
			<p class="text-xs text-muted">{m['exportCenter.ConfigExportsDescription']()}</p>

			<!-- shared filters -->
			<div class="flex flex-wrap items-end gap-3">
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-ex-status">{m['exportCenter.Status']()}</label>
					<select id="ec-ex-status" bind:value={exportStatus}
						class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
						<option value="">{m['exportCenter.StatusAll']()}</option>
						<option value="online">{m['exportCenter.StatusOnline']()}</option>
					</select>
				</div>
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-ex-net">{m['exportCenter.Network']()}</label>
					<select id="ec-ex-net" bind:value={exportNetwork}
						class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
						<option value={0}>{m['exportCenter.NetworkAll']()}</option>
						{#each overview.networks as n}
							<option value={n.id}>{n.name}{n.device_count ? ` (${n.device_count})` : ''}</option>
						{/each}
					</select>
				</div>
			</div>

			<!-- SSH -->
			<div class="pt-2 border-t border-border space-y-2">
				<h5 class="text-sm font-semibold text-text">{m['exportCenter.SshTitle']()}</h5>
				<p class="text-xs text-muted">{m['exportCenter.SshDescription']()}</p>
				<div class="flex flex-wrap items-end gap-3">
					<label class="flex items-center gap-2 text-sm text-text cursor-pointer select-none">
						<input type="checkbox" bind:checked={sshOnly} class="size-4 accent-[var(--color-primary)]" />
						{m['exportCenter.SshOnly']()}
					</label>
					<div>
						<label class="block text-xs font-medium text-muted mb-1" for="ec-ssh-user">{m['exportCenter.DefaultUser']()}</label>
						<input id="ec-ssh-user" type="text" bind:value={sshUser} placeholder="root / mickey / …"
							class="w-36 px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none" />
					</div>
					<button type="button" onclick={() => loadPreview('ssh')} disabled={previewLoading.ssh}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
						{#if previewLoading.ssh}<LoaderCircle class="size-4 animate-spin" />{:else}<RefreshCw class="size-4" />{/if}
						{m['exportCenter.Preview']()}
					</button>
					{#if previews.ssh}
						<button type="button" onclick={() => copyText(previews.ssh ?? '', 'ssh')}
							class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
							{#if copiedKey === 'ssh'}<Check class="size-4" />{:else}<Copy class="size-4" />{/if}
							{m['common.Copy']()}
						</button>
					{/if}
					<button type="button" onclick={() => downloadTarget('ssh')}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
						<Download class="size-4" />
						{m['exportCenter.Download']()}
					</button>
				</div>
				{#if previews.ssh}
					<pre class="bg-bg border border-border rounded-lg p-3 text-xs text-text overflow-auto max-h-64">{previews.ssh}</pre>
				{/if}
			</div>

			<!-- Zabbix -->
			<div class="pt-2 border-t border-border space-y-2">
				<h5 class="text-sm font-semibold text-text">{m['exportCenter.ZabbixTitle']()}</h5>
				<p class="text-xs text-muted">{m['exportCenter.ZabbixDescription']()}</p>
				<div class="flex flex-wrap items-end gap-3">
					<label class="flex items-center gap-2 text-sm text-text cursor-pointer select-none">
						<input type="checkbox" bind:checked={zbMonitored} class="size-4 accent-[var(--color-primary)]" />
						{m['exportCenter.Monitored']()}
					</label>
					<button type="button" onclick={() => loadPreview('zabbix')} disabled={previewLoading.zabbix}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
						{#if previewLoading.zabbix}<LoaderCircle class="size-4 animate-spin" />{:else}<RefreshCw class="size-4" />{/if}
						{m['exportCenter.Preview']()}
					</button>
					{#if previews.zabbix}
						<button type="button" onclick={() => copyText(previews.zabbix ?? '', 'zabbix')}
							class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
							{#if copiedKey === 'zabbix'}<Check class="size-4" />{:else}<Copy class="size-4" />{/if}
							{m['common.Copy']()}
						</button>
					{/if}
					<button type="button" onclick={() => downloadTarget('zabbix')}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
						<Download class="size-4" />
						{m['exportCenter.Download']()}
					</button>
				</div>
				<p class="text-xs text-muted">{m['exportCenter.ZabbixImportHint']()}</p>
				{#if previews.zabbix}
					<pre class="bg-bg border border-border rounded-lg p-3 text-xs text-text overflow-auto max-h-64">{previews.zabbix}</pre>
				{/if}
			</div>

			<!-- NetBox -->
			<div class="pt-2 border-t border-border space-y-2">
				<h5 class="text-sm font-semibold text-text">{m['exportCenter.NetboxTitle']()}</h5>
				<p class="text-xs text-muted">{m['exportCenter.NetboxDescription']()}</p>
				<div class="flex flex-wrap items-end gap-3">
					<div>
						<label class="block text-xs font-medium text-muted mb-1" for="ec-nb-format">{m['exportCenter.Format']()}</label>
						<select id="ec-nb-format" bind:value={nbFormat}
							class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
							<option value="csv">{m['exportCenter.FormatCsv']()}</option>
							<option value="json">{m['exportCenter.FormatJson']()}</option>
						</select>
					</div>
					<button type="button" onclick={() => loadPreview('netbox')} disabled={previewLoading.netbox}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
						{#if previewLoading.netbox}<LoaderCircle class="size-4 animate-spin" />{:else}<RefreshCw class="size-4" />{/if}
						{m['exportCenter.Preview']()}
					</button>
					{#if previews.netbox}
						<button type="button" onclick={() => copyText(previews.netbox ?? '', 'netbox')}
							class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
							{#if copiedKey === 'netbox'}<Check class="size-4" />{:else}<Copy class="size-4" />{/if}
							{m['common.Copy']()}
						</button>
					{/if}
					<button type="button" onclick={() => downloadTarget('netbox')}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
						<Download class="size-4" />
						{m['exportCenter.Download']()}
					</button>
				</div>
				<p class="text-xs text-muted">{m['exportCenter.NetboxImportHint']()}</p>
				{#if previews.netbox}
					<pre class="bg-bg border border-border rounded-lg p-3 text-xs text-text overflow-auto max-h-64">{previews.netbox}</pre>
				{/if}
			</div>
		</section>
	{/if}
</div>
