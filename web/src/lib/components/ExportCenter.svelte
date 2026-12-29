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
		FileJson,
		Lock,
		Search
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
		task_id?: number;
		device_id?: number;
		device_name?: string;
		network_name?: string;
	}
	interface SDTarget {
		targets: string[];
		labels: Record<string, string>;
	}
	interface ArtifactFormat {
		id: string;
		name: string;
	}
	interface ArtifactInfo {
		id: string;
		name: string;
		category: string;
		description: string;
		formats: ArtifactFormat[];
	}

	let canManage = $derived(($auth.user?.capabilities ?? []).includes('dashboard:manage'));

	// ---- overview ----
	let loading = $state(true);
	let loadError = $state('');
	let overview = $state<Overview | null>(null);

	async function loadOverview() {
		loading = true;
		loadError = '';
		try {
			overview = await api.get<Overview>('/exports/overview');
		} catch (err) {
			loadError = getErrorMessage(err);
		} finally {
			loading = false;
		}
	}

	// ---- shared inventory filter: drives every export in all three sections ----
	let filterStatus = $state<'' | 'online' | 'offline'>('');
	let filterNetwork = $state<number>(0);
	let filterSearch = $state('');

	function filterQuery(): URLSearchParams {
		const q = new URLSearchParams();
		if (filterStatus) q.set('status', filterStatus);
		if (filterNetwork) q.set('network_id', String(filterNetwork));
		if (filterSearch.trim()) q.set('search', filterSearch.trim());
		return q;
	}

	// ---- artifact catalog (文件导出) ----
	let catalog = $state<ArtifactInfo[]>([]);
	let catalogError = $state('');
	const categoryOrder = ['ci', 'monitoring', 'ipam', 'itam', 'config-backup', 'topology', 'automation'] as const;
	let selectedFormat = $state<Record<string, string>>({});
	let zbVersion = $state<'6.0' | '7.0'>('6.0');
	let zbMonitored = $state(false);
	let sshOnly = $state(false);
	let sshUser = $state('');

	const groupedCatalog = $derived.by(() => {
		const groups: { category: string; artifacts: ArtifactInfo[] }[] = [];
		for (const cat of categoryOrder) {
			const arts = catalog.filter((a) => a.category === cat);
			if (arts.length > 0) groups.push({ category: cat, artifacts: arts });
		}
		// Any unknown category still renders (forward compatibility).
		const known = new Set<string>(categoryOrder);
		const rest = catalog.filter((a) => !known.has(a.category));
		if (rest.length > 0) groups.push({ category: 'other', artifacts: rest });
		return groups;
	});

	async function loadCatalog() {
		catalogError = '';
		try {
			const res = await api.get<{ artifacts: ArtifactInfo[] }>('/exports/formats');
			catalog = res.artifacts ?? [];
			const fmts: Record<string, string> = {};
			for (const a of catalog) fmts[a.id] = a.formats[0]?.id ?? '';
			selectedFormat = fmts;
		} catch (err) {
			catalogError = getErrorMessage(err);
		}
	}

	// Per-artifact previews. The FULL text is kept for copy/download parity —
	// only the <pre> display is capped, so what you copy is always the whole
	// file (the old PREVIEW_CAP truncated the clipboard too).
	let previews = $state<Record<string, string>>({});
	let previewLoading = $state<Record<string, boolean>>({});
	const PREVIEW_DISPLAY_CAP = 12000;

	// Any shared-filter change invalidates the rendered previews (stale data is
	// worse than no data — the copy button would emit the wrong filter's file).
	$effect(() => {
		void filterStatus;
		void filterNetwork;
		void filterSearch;
		void zbVersion;
		void zbMonitored;
		void sshOnly;
		void sshUser;
		previews = {};
	});

	function artifactQuery(art: ArtifactInfo): string {
		const q = filterQuery();
		const f = selectedFormat[art.id];
		if (f) q.set('format', f);
		if (art.id === 'zabbix') {
			q.set('version', zbVersion);
			if (zbMonitored) q.set('monitored', '1');
		}
		if (art.id === 'ssh-config') {
			if (sshOnly) q.set('ssh_only', '1');
			if (sshUser.trim()) q.set('user', sshUser.trim());
		}
		const s = q.toString();
		return s ? `?${s}` : '';
	}

	const formatExt: Record<string, string> = {
		csv: 'csv',
		json: 'json',
		yaml: 'yaml',
		ndjson: 'ndjson',
		txt: 'txt',
		ini: 'ini',
		conf: 'conf',
		routerdb: 'db',
		mmd: 'mmd',
		xml: 'drawio'
	};

	function artifactFilename(art: ArtifactInfo): string {
		const ext = formatExt[selectedFormat[art.id]] ?? selectedFormat[art.id] ?? 'txt';
		return `${art.id}.${ext}`;
	}

	async function loadPreview(art: ArtifactInfo) {
		if (!canManage) return;
		previewLoading[art.id] = true;
		try {
			const blob = await api.download(`/exports/artifacts/${art.id}${artifactQuery(art)}`);
			previews[art.id] = await blob.text();
		} catch (err) {
			addToast('error', getErrorMessage(err));
		} finally {
			previewLoading[art.id] = false;
		}
	}

	async function downloadArtifact(art: ArtifactInfo) {
		if (!canManage) return;
		try {
			const blob = await api.download(`/exports/artifacts/${art.id}${artifactQuery(art)}`);
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = artifactFilename(art);
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			URL.revokeObjectURL(url);
		} catch (err) {
			addToast('error', getErrorMessage(err));
		}
	}

	// ---- Prometheus SD (持续集成源) ----
	let sdKind = $state<'all' | 'node_exporter'>('node_exporter');
	let sdStatus = $state<'' | 'online'>('');
	let sdTargets = $state<SDTarget[] | null>(null);
	let sdLoading = $state(false);
	let sdError = $state('');
	// The SD URL lives at the ROOT (not /api/v1) and is consumed by external
	// scrapers: make the base configurable so snippets/copy match real
	// deployments (reverse proxies, LAN hostnames) instead of hardcoding :8080.
	let sdBase = $state('');

	const sdQuery = $derived.by(() => {
		const q = new URLSearchParams();
		if (sdKind === 'node_exporter') q.set('kind', 'node_exporter');
		if (sdStatus) q.set('status', sdStatus);
		return q.toString();
	});
	const sdUrl = $derived(`/sd${sdQuery ? '?' + sdQuery : ''}`);
	const sdFullUrl = $derived((sdBase || (typeof location !== 'undefined' ? location.origin : '')) + sdUrl);

	async function loadSdPreview() {
		sdLoading = true;
		sdError = '';
		try {
			// /sd is PUBLIC (Prometheus scrapes it unauthenticated); a direct
			// fetch against the configured base is the correct client here —
			// every scoped/config endpoint in this component goes through the
			// authenticated api client instead.
			const res = await fetch(`${sdBase}${sdUrl}`, { signal: AbortSignal.timeout(15000) });
			if (!res.ok) throw new Error(m['api.HTTP Error']({ status: String(res.status) }));
			sdTargets = (await res.json()) as SDTarget[];
		} catch (err) {
			sdError = getErrorMessage(err);
			sdTargets = null;
		} finally {
			sdLoading = false;
		}
	}

	// /sd is the public, root-level discovery endpoint — downloading its JSON
	// goes to the configured base directly (api.download would prefix /api/v1).
	async function downloadSdJson() {
		try {
			const res = await fetch(`${sdBase}${sdUrl}`, { signal: AbortSignal.timeout(15000) });
			if (!res.ok) throw new Error(m['api.HTTP Error']({ status: String(res.status) }));
			const blob = await res.blob();
			const url = URL.createObjectURL(blob);
			const a = document.createElement('a');
			a.href = url;
			a.download = 'sd-targets.json';
			document.body.appendChild(a);
			a.click();
			document.body.removeChild(a);
			URL.revokeObjectURL(url);
		} catch (err) {
			addToast('error', getErrorMessage(err));
		}
	}

	function sdLabelsSummary(labels: Record<string, string>): string {
		return Object.entries(labels)
			.filter(([k]) => !k.startsWith('__'))
			.map(([k, v]) => `${k}=${v}`)
			.join(', ');
	}

	const promSnippet = $derived(
		`scrape_configs:\n  - job_name: steward\n    http_sd_configs:\n      - url: ${sdFullUrl}\n        refresh_interval: 60s`
	);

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

	// ---- exporter candidates (Exporter 确认) ----
	let candidates = $state<Candidate[]>([]);
	let candidateTotal = $state(0);
	let candidateSearchInput = $state('');
	let candidateSearch = $state('');
	let candidateOffset = $state(0);
	const candidateLimit = 20;
	let candidatesLoading = $state(false);
	let confirmingIp = $state('');

	let searchDebounce: ReturnType<typeof setTimeout> | null = null;
	function onCandidateSearch(value: string) {
		candidateSearchInput = value;
		if (searchDebounce) clearTimeout(searchDebounce);
		searchDebounce = setTimeout(() => {
			candidateSearch = value;
			candidateOffset = 0;
			void loadCandidates();
		}, 350);
	}

	async function loadCandidates() {
		candidatesLoading = true;
		try {
			const q = new URLSearchParams();
			if (candidateSearch.trim()) q.set('search', candidateSearch.trim());
			q.set('limit', String(candidateLimit));
			q.set('offset', String(candidateOffset));
			const res = await api.get<{ candidates: Candidate[]; total: number }>(
				`/exports/candidates?${q}`
			);
			candidates = res.candidates ?? [];
			candidateTotal = res.total ?? 0;
		} catch (err) {
			addToast('error', getErrorMessage(err));
		} finally {
			candidatesLoading = false;
		}
	}

	async function confirmExporter(c: Candidate) {
		if (!c.device_id) return;
		confirmingIp = c.ip;
		try {
			// Send the DETECTED url so the backend persists it normalized; a
			// bare {ip} would fall back to the default port even when the
			// scanner saw a custom endpoint.
			await api.post('/exports/exporters/confirm', { ip: c.ip, url: c.url });
			addToast('success', m['exportCenter.Confirmed']({ ip: c.ip }));
			await Promise.all([loadOverview(), loadCandidates(), loadSdPreview()]);
		} catch (err) {
			addToast('error', getErrorMessage(err));
		} finally {
			confirmingIp = '';
		}
	}

	function candidatePage(delta: number) {
		candidateOffset = Math.max(0, candidateOffset + delta * candidateLimit);
		void loadCandidates();
	}

	onMount(() => {
		sdBase = location.origin;
		void loadOverview();
		void loadSdPreview();
		void loadCatalog();
		void loadCandidates();
	});

	const categoryLabel: Record<string, () => string> = {
		ci: () => m['exportCenter.CategoryCi'](),
		monitoring: () => m['exportCenter.CategoryMonitoring'](),
		ipam: () => m['exportCenter.CategoryIpam'](),
		itam: () => m['exportCenter.CategoryItam'](),
		'config-backup': () => m['exportCenter.CategoryConfigBackup'](),
		topology: () => m['exportCenter.CategoryTopology'](),
		automation: () => m['exportCenter.CategoryAutomation'](),
		other: () => m['exportCenter.CategoryOther']()
	};

	function displayPreview(art: ArtifactInfo): string {
		const text = previews[art.id] ?? '';
		if (text.length > PREVIEW_DISPLAY_CAP) {
			return (
				text.slice(0, PREVIEW_DISPLAY_CAP) +
				`\n… (${m['exportCenter.PreviewTruncatedNote']()})`
			);
		}
		return text;
	}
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

		<!-- ============ 1. 持续集成源 (Prometheus SD + CI artifacts) ============ -->
		<section class="border border-border rounded-xl p-4 space-y-3">
			<h4 class="font-semibold text-text flex items-center gap-2">
				<PlugZap class="size-4 text-primary" />
				{m['exportCenter.SdTitle']()}
			</h4>
			<p class="text-xs text-muted">{m['exportCenter.SdDescription']()}</p>

			<!-- filters -->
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
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-sd-base">{m['exportCenter.SdBaseUrl']()}</label>
					<input id="ec-sd-base" type="text" bind:value={sdBase} placeholder="http://steward.lan:8080"
						class="w-72 px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none" />
				</div>
				<button type="button" onclick={loadSdPreview} disabled={sdLoading}
					class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
					{#if sdLoading}<LoaderCircle class="size-4 animate-spin" />{:else}<RefreshCw class="size-4" />{/if}
					{m['exportCenter.Preview']()}
				</button>
				<button type="button" onclick={() => copyText(sdFullUrl, 'sd-url')}
					class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
					{#if copiedKey === 'sd-url'}<Check class="size-4" />{:else}<Copy class="size-4" />{/if}
					{m['exportCenter.CopyUrl']()}
				</button>
				<button type="button" onclick={() => void downloadSdJson()}
					class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
					<Download class="size-4" />
					{m['exportCenter.DownloadJson']()}
				</button>
			</div>

			<!-- target preview -->
			<div class="text-xs text-muted font-mono break-all">{sdUrl}</div>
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
		</section>

		<!-- ============ 2. 文件导出 (artifact catalog) ============ -->
		<section class="border border-border rounded-xl p-4 space-y-3">
			<h4 class="font-semibold text-text flex items-center gap-2">
				<FileJson class="size-4 text-primary" />
				{m['exportCenter.FileExportsTitle']()}
			</h4>
			<p class="text-xs text-muted">{m['exportCenter.FileExportsDescription']()}</p>

			<!-- shared filters -->
			<div class="flex flex-wrap items-end gap-3">
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-ex-status">{m['exportCenter.Status']()}</label>
					<select id="ec-ex-status" bind:value={filterStatus}
						class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
						<option value="">{m['exportCenter.StatusAll']()}</option>
						<option value="online">{m['exportCenter.StatusOnline']()}</option>
						<option value="offline">{m['exportCenter.StatusOffline']()}</option>
					</select>
				</div>
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-ex-net">{m['exportCenter.Network']()}</label>
					<select id="ec-ex-net" bind:value={filterNetwork}
						class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
						<option value={0}>{m['exportCenter.NetworkAll']()}</option>
						{#each overview.networks as n}
							<option value={n.id}>{n.name}{n.device_count ? ` (${n.device_count})` : ''}</option>
						{/each}
					</select>
				</div>
				<div>
					<label class="block text-xs font-medium text-muted mb-1" for="ec-ex-search">{m['exportCenter.SearchDevices']()}</label>
					<input id="ec-ex-search" type="text" bind:value={filterSearch} placeholder="NAS / 10.0.0.…"
						class="w-48 px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none" />
				</div>
				{#if !canManage}
					<span class="inline-flex items-center gap-1 text-xs text-muted">
						<Lock class="size-3" />
						{m['exportCenter.ManageRequired']()}
					</span>
				{/if}
			</div>

			{#if catalogError}
				<div class="text-sm text-red-500">{catalogError}</div>
			{:else if catalog.length === 0}
				<p class="text-xs text-muted">{m['common.Loading']()}</p>
			{:else}
				{#each groupedCatalog as group}
					<div class="pt-2 border-t border-border space-y-2">
						<h5 class="text-sm font-semibold text-text">{categoryLabel[group.category]?.() ?? group.category}</h5>
						<div class="grid gap-3 md:grid-cols-2">
							{#each group.artifacts as art (art.id)}
								<div class="border border-border rounded-lg p-3 space-y-2">
									<div class="flex items-start justify-between gap-2">
										<div class="min-w-0">
											<div class="text-sm font-medium text-text">{art.name}</div>
											<p class="text-xs text-muted mt-0.5">{art.description}</p>
										</div>
									</div>
									{#if art.id === 'zabbix'}
										<div class="flex flex-wrap items-end gap-3">
											<div>
												<label class="block text-xs font-medium text-muted mb-1" for="ec-zb-version">{m['exportCenter.ZabbixVersion']()}</label>
												<select id="ec-zb-version" bind:value={zbVersion}
													class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
													<option value="6.0">6.x</option>
													<option value="7.0">7.0</option>
												</select>
											</div>
											<label class="flex items-center gap-2 text-sm text-text cursor-pointer select-none">
												<input type="checkbox" bind:checked={zbMonitored} class="size-4 accent-[var(--color-primary)]" />
												{m['exportCenter.Monitored']()}
											</label>
										</div>
									{/if}
									{#if art.id === 'ssh-config'}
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
										</div>
									{/if}
									<div class="flex flex-wrap items-end gap-2">
										{#if art.formats.length > 1}
											<div>
												<label class="block text-xs font-medium text-muted mb-1" for="ec-fmt-{art.id}">{m['exportCenter.Format']()}</label>
												<select id="ec-fmt-{art.id}" bind:value={selectedFormat[art.id]}
													class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none">
													{#each art.formats as f (f.id)}
														<option value={f.id}>{f.name}</option>
													{/each}
												</select>
											</div>
										{/if}
										{#if canManage}
											<button type="button" onclick={() => void loadPreview(art)} disabled={previewLoading[art.id]}
												class="inline-flex items-center gap-2 px-3 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
												{#if previewLoading[art.id]}<LoaderCircle class="size-4 animate-spin" />{:else}<RefreshCw class="size-4" />{/if}
												{m['exportCenter.Preview']()}
											</button>
											{#if previews[art.id]}
												<button type="button" onclick={() => copyText(previews[art.id] ?? '', art.id)}
													class="inline-flex items-center gap-2 px-3 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
													{#if copiedKey === art.id}<Check class="size-4" />{:else}<Copy class="size-4" />{/if}
													{m['exportCenter.CopyFull']()}
												</button>
											{/if}
											<button type="button" onclick={() => void downloadArtifact(art)}
												class="inline-flex items-center gap-2 px-3 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg">
												<Download class="size-4" />
												{m['exportCenter.Download']()}
											</button>
										{/if}
									</div>
									{#if previews[art.id]}
										<pre class="bg-bg border border-border rounded-lg p-3 text-xs text-text overflow-auto max-h-64 whitespace-pre-wrap">{displayPreview(art)}</pre>
									{/if}
								</div>
							{/each}
						</div>
					</div>
				{/each}
			{/if}
		</section>

		<!-- ============ 3. Exporter 确认 (manage-only) ============ -->
		<section class="border border-border rounded-xl p-4 space-y-3">
			<h4 class="font-semibold text-text flex items-center gap-2">
				<Search class="size-4 text-primary" />
				{m['exportCenter.CandidatesTitle']()}
			</h4>
			<p class="text-xs text-muted">{m['exportCenter.CandidatesDescription']()}</p>

			{#if !canManage}
				<p class="inline-flex items-center gap-1 text-xs text-muted">
					<Lock class="size-3" />
					{m['exportCenter.ManageRequired']()}
				</p>
			{:else}
				<div class="flex flex-wrap items-end gap-3">
					<div>
						<label class="block text-xs font-medium text-muted mb-1" for="ec-cand-search">{m['exportCenter.CandidateSearch']()}</label>
						<input id="ec-cand-search" type="text" value={candidateSearchInput}
							oninput={(e) => onCandidateSearch(e.currentTarget.value)} placeholder="10.0.0. / NAS"
							class="w-56 px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none" />
					</div>
					<button type="button" onclick={() => void loadCandidates()} disabled={candidatesLoading}
						class="inline-flex items-center gap-2 px-4 py-2 border border-border rounded-lg text-sm text-text hover:bg-bg disabled:opacity-50">
						{#if candidatesLoading}<LoaderCircle class="size-4 animate-spin" />{:else}<RefreshCw class="size-4" />{/if}
						{m['exportCenter.Preview']()}
					</button>
				</div>

				{#if candidates.length === 0}
					<p class="text-xs text-muted">{m['exportCenter.NoCandidates']()}</p>
				{:else}
					<div class="space-y-2">
						{#each candidates as c (c.ip + ':' + c.task_id)}
							<div class="flex items-center justify-between gap-3 text-sm border border-border rounded-lg px-3 py-2">
								<div class="min-w-0">
									<span class="font-mono text-xs text-text">{c.ip}</span>
									<span class="text-xs text-muted ml-2">
										{c.device_name || m['exportCenter.Unregistered']()}
										{#if c.network_name}· {c.network_name}{/if}
									</span>
									{#if c.url}
										<div class="text-xs text-muted font-mono truncate">{c.url}</div>
									{/if}
								</div>
								{#if c.device_id}
									<button type="button" onclick={() => void confirmExporter(c)} disabled={confirmingIp === c.ip}
										class="inline-flex items-center gap-1 px-3 py-1.5 bg-primary text-white rounded-lg text-xs hover:opacity-90 disabled:opacity-50 shrink-0">
										{#if confirmingIp === c.ip}<LoaderCircle class="size-3 animate-spin" />{/if}
										{m['exportCenter.Confirm']()}
									</button>
								{/if}
							</div>
						{/each}
					</div>
					{#if candidateTotal > candidateLimit}
						<div class="flex items-center gap-3 text-xs text-muted">
							<button type="button" onclick={() => candidatePage(-1)} disabled={candidateOffset === 0}
								class="px-3 py-1.5 border border-border rounded-lg hover:bg-bg disabled:opacity-50">
								{m['exportCenter.PrevPage']()}
							</button>
							<span>{candidateOffset + 1}–{Math.min(candidateOffset + candidateLimit, candidateTotal)} / {candidateTotal}</span>
							<button type="button" onclick={() => candidatePage(1)} disabled={candidateOffset + candidateLimit >= candidateTotal}
								class="px-3 py-1.5 border border-border rounded-lg hover:bg-bg disabled:opacity-50">
								{m['exportCenter.NextPage']()}
							</button>
						</div>
					{/if}
				{/if}
			{/if}
		</section>
	{/if}
</div>
