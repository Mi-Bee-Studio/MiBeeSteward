<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { auth } from '#lib/stores/auth.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { formatDateTime } from '#lib/utils/index.ts';
	import { onMount } from 'svelte';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { html } from '#lib/utils/index.ts';
	import { networkSchema, validateField, validateForm } from '#lib/utils/validation.ts';
	import { addToast } from '#lib/stores/toast.ts';

	import Modal from '#lib/components/Modal.svelte';
	import LoadingButton from '#lib/components/LoadingButton.svelte';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import DataTable from '#lib/components/DataTable.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import { Network as NetworkIcon, Route as RouteIcon } from '@lucide/svelte';
	import type { Network, Subnet } from '#lib/types/index.ts';

	let networks = $state<Network[]>([]);
	let subnets = $state<Subnet[]>([]);
	let loading = $state(true);
	let error = $state('');

	// Auth is consumed directly via the $auth store (auto-subscribed in .svelte).
	let isAdmin = $derived($auth.user?.role === 'admin');

	// --- Create/Edit modal ---
	let formOpen = $state(false);
	let editingId = $state<number | null>(null);
	let formName = $state('');
	let formCidr = $state('');
	let formSite = $state('');
	let formError = $state('');
	let formLoading = $state(false);
	let fieldErrors = $state<Record<string, string>>({});

	// --- Delete confirm ---
	let deleteOpen = $state(false);
	let deleteTarget = $state<Network | null>(null);
	let deleteLoading = $state(false);

	onMount(() => {
		fetchNetworks();
	});

	async function fetchNetworks() {
		loading = true;
		error = '';
		try {
			const res = await api.get<{ networks: Network[]; total: number }>('/networks');
			networks = res.networks || [];
			// Subnets are written by every scan finalize (#503); failures here
			// stay silent — the networks list is the primary content.
			try {
				const sub = await api.get<{ subnets: Subnet[]; total: number }>('/subnets');
				subnets = sub.subnets || [];
			} catch {
				subnets = [];
			}
		} catch (err: unknown) {
			// Inline banner only on initial load (parallel toast was noisy).
			error = getErrorMessage(err);
		} finally {
			loading = false;
		}
	}

	// Snapshot of form state captured on open; formDirty ($derived) detects
	// unsaved edits so the Modal warns before discarding (Esc / backdrop / X). #151
	let formSnapshot = $state('');
	function snapshotForm(): string {
		return JSON.stringify([formName, formCidr, formSite]);
	}
	const formDirty = $derived(formOpen && snapshotForm() !== formSnapshot);

	function resetForm() {
		formName = '';
		formCidr = '';
		formSite = '';
		formError = '';
		editingId = null;
	}

	function openCreate() {
		resetForm();
		formSnapshot = snapshotForm();
		formOpen = true;
	}

	function openEdit(net: Network) {
		editingId = net.id;
		formName = net.name;
		formCidr = net.cidr ?? '';
		formSite = net.site ?? '';
		formError = '';
		formSnapshot = snapshotForm();
		formOpen = true;
	}

	async function handleSubmit(e: Event) {
		e.preventDefault();
		formError = '';
		const body = {
			name: formName.trim(),
			cidr: formCidr.trim() || '',
			site: formSite.trim() || undefined
		};
		// Validate name (required) + cidr (format, when supplied) via networkSchema.
		// cidr is advisory so empty is allowed; a malformed value now flags inline.
		const validation = validateForm(networkSchema, body);
		if (!validation.valid) {
			fieldErrors = validation.errors;
			return;
		}
		fieldErrors = {};
		formLoading = true;
		const payload = {
			name: body.name,
			cidr: body.cidr || undefined,
			site: body.site
		};
		try {
			if (editingId !== null) {
				await api.put(`/networks/${editingId}`, payload);
				addToast('success', m['networks.Updated']());
			} else {
				await api.post('/networks', payload);
				addToast('success', m['networks.Created']());
			}
			formOpen = false;
			resetForm();
			fetchNetworks();
		} catch (err: unknown) {
			formError = getErrorMessage(err);
		} finally {
			formLoading = false;
		}
	}

	async function confirmDelete() {
		if (!deleteTarget) return;
		deleteLoading = true;
		try {
			await api.delete(`/networks/${deleteTarget.id}`);
			addToast('success', m['networks.Deleted']());
			deleteTarget = null;
			fetchNetworks();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			deleteLoading = false;
		}
	}

	// --- Subnet table columns (observed CIDR/gateway/VLAN per network, #503) ---
	const subnetColumns = $derived([
		{
			key: 'cidr',
			label: m['networks.CIDR'](),
			sortable: true,
			render: (row: Record<string, unknown>) =>
				html`<span class="font-mono text-xs text-text">${row.cidr}</span>`
		},
		{
			key: 'network',
			label: m['networks.Network'](),
			render: (row: Record<string, unknown>) => {
				const net = networks.find((n) => n.id === row.network_id);
				return net ? html`<span class="text-text-muted">${net.name}</span>` : '<span class="text-text-muted">-</span>';
			}
		},
		{
			key: 'gateway',
			label: m['networks.Gateway'](),
			render: (row: Record<string, unknown>) => {
				const v = row.gateway as string | null | undefined;
				return v ? html`<span class="font-mono text-xs text-text-muted">${v}</span>` : '<span class="text-text-muted">-</span>';
			}
		},
		{
			key: 'vlan_id',
			label: m['networks.VLAN'](),
			render: (row: Record<string, unknown>) => {
				const v = row.vlan_id as number | null | undefined;
				return v != null ? html`<span class="text-xs px-2 py-0.5 rounded-full bg-accent/10 text-accent font-mono">${v}</span>` : '<span class="text-text-muted">-</span>';
			}
		},
		{
			key: 'last_seen',
			label: m['networks.Last Seen'](),
			sortable: true,
			render: (row: Record<string, unknown>) => {
				const v = row.last_seen as string | null | undefined;
				// Localize: the API writes RFC3339Nano — a raw nanosecond stamp is
				// unreadable (first visible once agent-fed networks populated
				// this section, #737 sweep).
				if (!v) return '<span class="text-text-muted">-</span>';
				const d = new Date(v);
				return Number.isNaN(d.getTime())
					? html`<span class="text-xs text-text-muted">${v}</span>`
					: html`<span class="text-xs text-text-muted">${d.toLocaleString()}</span>`;
			}
		}
	]);

	// --- DataTable columns ---
	const columns = $derived([
		{
			key: 'name',
			label: m['networks.Name'](),
			sortable: true,
			render: (row: Record<string, unknown>) =>
				html`<span class="font-medium text-text">${row.name}</span>`
		},
		{
			key: 'cidr',
			label: m['networks.CIDR'](),
			render: (row: Record<string, unknown>) => {
				const v = row.cidr as string | null | undefined;
				return v ? html`<span class="font-mono text-xs text-text-muted">${v}</span>` : '<span class="text-text-muted">-</span>';
			}
		},
		{
			key: 'site',
			label: m['networks.Site'](),
			render: (row: Record<string, unknown>) => {
				const v = row.site as string | null | undefined;
				return v ? html`<span class="text-text-muted">${v}</span>` : '<span class="text-text-muted">-</span>';
			}
		},
		{
			key: 'agent_id',
			label: m['networks.Agent'](),
			render: (row: Record<string, unknown>) => {
				const v = row.agent_id as string | null | undefined;
				if (!v) return '<span class="text-text-muted text-xs">-</span>';
				// Mirror freshness (#557): the segment is only as fresh as the
				// owning agent's last report — stale turns amber with the time.
				const lastUsed = row.agent_last_used_at as string | null | undefined;
				const stale = row.agent_stale === true;
				const when = lastUsed ? formatDateTime(lastUsed) : '';
				// Built with html`` so the title attribute (and the timestamp)
				// get escaped — a raw template here would let a quote in the
				// translation close the attribute early.
				const state = stale
					? html`<span class="ml-2 text-xs text-warning" title="${m['networks.Agent Stale Desc']()}">● ${m['networks.Agent Stale']()} · ${when}</span>`
					: (when ? html`<span class="ml-2 text-xs text-text-muted">${when}</span>` : '');
				// html`` output is an ordinary string: concatenating it with `+`
				// does not re-escape, so the badge + state compose as-is.
				return html`<span class="text-xs px-2 py-0.5 rounded-full bg-accent/10 text-accent font-mono">${v}</span>` + state;
			}
		},
		{
			key: 'actions',
			label: m['common.Actions'](),
			interactive: true
		}
	]);
</script>

{#if !$auth.token}
	<div class="p-6 text-center text-text-muted">
		<p>{m['errors.Unauthorized Desc']()}</p>
		<a href="/login" class="text-primary hover:underline text-sm mt-2 inline-block">{m['navigation.Login']()}</a>
	</div>
{:else if !isAdmin}
	<div class="p-6 text-center text-text-muted">
		<p>{m['errors.Forbidden Desc']()}</p>
	</div>
{:else}
<div class="p-6">
	<!-- Tab says "Segments"; only the create action stays. -->
	<div class="flex items-center justify-end mb-5">
		<button onclick={openCreate} class="btn btn-primary">
			+ {m['networks.Create']()}
		</button>
	</div>

	<!-- Info banner: what networks are for -->
	<div class="mb-4 px-4 py-3 bg-primary/5 border border-primary/20 rounded-lg text-sm text-text-muted">
		{m['networks.Help']()}
	</div>

	<!-- Error -->
	{#if error}
		<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error">
			{error}
		</div>
	{/if}

	<!-- Content -->
	{#if loading}
		<PageSkeleton type="table" />
	{:else if networks.length === 0}
		<EmptyState
			icon={NetworkIcon}
			title={m['networks.Empty']()}
			description={m['networks.Empty Desc']()}
			actionLabel={m['networks.Create']()}
			onAction={openCreate}
		/>
	{:else}
		<div class="bg-surface border border-border rounded-lg p-4">
				<DataTable
					{columns}
					rows={networks as unknown as Record<string, unknown>[]}
					searchableKeys={['name', 'site']}
					emptyTitle={m['networks.Empty']()}
				>
					{#snippet cell(row, col)}
						{#if col.key === 'actions'}
							{const net = $derived(networks.find((n) => n.id === row.id))}
							{#if net}
								{const agentManaged = $derived(!!net.agent_id)}
								<div class="flex gap-2">
									<button
										onclick={() => openEdit(net)}
										class="text-xs px-2 py-1 rounded text-accent hover:bg-accent/10"
									>{m['common.Edit']()}</button>
									<button
										onclick={() => { if (!agentManaged) { deleteTarget = net; deleteOpen = true; } }}
										disabled={agentManaged}
										title={agentManaged ? m['networks.Agent Managed Hint']() : undefined}
										class="text-xs px-2 py-1 rounded text-error {agentManaged ? 'opacity-40 cursor-not-allowed' : 'hover:bg-error/10'}"
									>{m['common.Delete']()}</button>
								</div>
							{/if}
						{/if}
					{/snippet}
				</DataTable>
			</div>
	{/if}

	<!-- Observed subnets (#503): CIDR + gateway + VLAN linkage per network,
	     written by every scan finalize. Read-only. -->
	{#if !loading}
		<div class="mt-6">
			<h3 class="text-lg font-semibold text-text mb-3 flex items-center gap-2">
				<RouteIcon class="w-4 h-4 text-accent" />
				{m['networks.Subnets']()}
			</h3>
			{#if subnets.length === 0}
				<div class="bg-surface border border-border rounded-lg p-6 text-center text-sm text-text-muted">
					{m['networks.Subnets Empty']()}
				</div>
			{:else}
				<div class="bg-surface border border-border rounded-lg p-4">
					<DataTable
						columns={subnetColumns}
						rows={subnets as unknown as Record<string, unknown>[]}
						searchableKeys={['cidr']}
						emptyTitle={m['networks.Subnets Empty']()}
					/>
				</div>
			{/if}
		</div>
	{/if}
</div>
{/if}

<!-- Create/Edit Modal -->
<Modal bind:open={formOpen} title={editingId !== null ? (m['networks.Edit']()) : (m['networks.Create']())} maxWidth="36rem" onClose={resetForm} confirmDiscard={() => formDirty}>
	{#if formError}
		<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error">
			{formError}
		</div>
	{/if}

	<form onsubmit={handleSubmit} class="space-y-4">
		<!-- Name -->
		<div>
			<label class="block text-xs text-text-muted mb-1" for="fld-c-routes--network--networks--page-svelte-1">{m['networks.Name']()} *</label>
			<input id="fld-c-routes--network--networks--page-svelte-1" bind:value={formName} required placeholder={m['networks.Name Placeholder']()}
				onblur={() => {
					const r = validateField(networkSchema, 'name', formName.trim());
					fieldErrors = r.valid
						? (() => { const { name: _, ...rest } = fieldErrors; return rest; })()
						: { ...fieldErrors, name: r.error ?? '' };
				}}
				class="input {fieldErrors.name ? '!border-error' : ''}" />
			<p class="text-xs text-text-muted mt-1">{m['networks.Name Help']()}</p>
			{#if fieldErrors.name}
				<p class="text-xs text-error mt-1">{fieldErrors.name}</p>
			{/if}
		</div>

		<!-- CIDR -->
		<div>
			<label class="block text-xs text-text-muted mb-1" for="fld-c-routes--network--networks--page-svelte-2">CIDR</label>
			<input id="fld-c-routes--network--networks--page-svelte-2" bind:value={formCidr} placeholder={m['networks.Cidr Placeholder']()}
				onblur={() => {
					const r = validateField(networkSchema, 'cidr', formCidr.trim());
					fieldErrors = r.valid
						? (() => { const { cidr: _, ...rest } = fieldErrors; return rest; })()
						: { ...fieldErrors, cidr: r.error ?? '' };
				}}
				class="input font-mono {fieldErrors.cidr ? '!border-error' : ''}" />
			<p class="text-xs text-text-muted mt-1">{m['networks.Cidr Help']()}</p>
			{#if fieldErrors.cidr}
				<p class="text-xs text-error mt-1">{fieldErrors.cidr}</p>
			{/if}
		</div>

		<!-- Site -->
		<div>
			<label class="block text-xs text-text-muted mb-1" for="fld-c-routes--network--networks--page-svelte-3">{m['networks.Site']()}</label>
			<input id="fld-c-routes--network--networks--page-svelte-3" bind:value={formSite} placeholder={m['networks.Site Placeholder']()} class="input" />
		</div>

		<!-- Actions -->
		<div class="flex gap-3 pt-2">
			<LoadingButton type="submit" loading={formLoading} variant="primary" label={m['common.Save']()} />
			<button type="button" onclick={() => { formOpen = false; resetForm(); }} class="btn btn-secondary">
				{m['common.Cancel']()}
			</button>
		</div>
	</form>
</Modal>

<!-- Delete confirmation -->
<ConfirmDialog
	bind:open={deleteOpen}
	title={m['networks.Delete']()}
	message={deleteTarget ? `${m['networks.Delete Confirm']()} "${deleteTarget.name}"? ${m['networks.Delete Warning']()}` : ''}
	confirmLabel={m['common.Delete']()}
	confirmVariant="danger"
	onConfirm={confirmDelete}
	onCancel={() => { deleteTarget = null; }}
/>
