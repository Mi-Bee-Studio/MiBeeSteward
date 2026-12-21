<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. See LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate; see
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { formatDateTime } from '#lib/utils/index.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { auth } from '#lib/stores/auth.ts';
	import EmptyState from './EmptyState.svelte';
	import Modal from './Modal.svelte';
	import PageSkeleton from './PageSkeleton.svelte';
	import Pagination from './Pagination.svelte';
	import {
		ArrowRight,
		Ban,
		Clock3,
		GitMerge,
		Info,
		ListTree,
		Network,
		RefreshCw,
		ShieldCheck,
		Undo2
	} from '@lucide/svelte';
	import type {
		IdentityAlias,
		IdentityAliasList,
		IdentityMerge,
		IdentityMergeList,
		IdentityTimeline,
		IdentityTimelineEvent
	} from '#lib/types/index.ts';

	type MergeStatusFilter = 'active' | 'undone' | 'all';
	type AliasStatusFilter = 'approved' | 'revoked' | 'all';
	type GovernanceStatus = IdentityMerge['status'] | IdentityAlias['status'];
	type ReasonAction = { kind: 'undo' | 'revoke'; id: number; subject: string };

	const PAGE_LIMIT = 50;
	const TIMELINE_LIMIT = 100;

	let { deviceId = null, showRegistry = true, onchanged }: { deviceId?: number | null; showRegistry?: boolean; onchanged?: () => void } = $props();
	const instanceId = $props.id();

	let canMutate = $derived($auth.user?.role === 'admin' || $auth.user?.role === 'operator');
	let hasDevice = $derived(deviceId != null);

	let merges = $state<IdentityMerge[]>([]);
	let aliases = $state<IdentityAlias[]>([]);
	let timeline = $state<IdentityTimeline | null>(null);
	let mergesTotal = $state(0);
	let aliasesTotal = $state(0);
	let mergesLoading = $state(true);
	let aliasesLoading = $state(true);
	let timelineLoading = $state(false);
	let mergesError = $state('');
	let aliasesError = $state('');
	let timelineError = $state('');

	let mergeStatus = $state<MergeStatusFilter>('all');
	let aliasStatus = $state<AliasStatusFilter>('all');
	let mergeOffset = $state(0);
	let aliasOffset = $state(0);
	let mergeReloadToken = $state(0);
	let aliasReloadToken = $state(0);
	let timelineReloadToken = $state(0);

	let mergeSourceId = $state<number | undefined>();
	let mergeTargetId = $state<number | undefined>();
	let mergeReason = $state('');
	let mergeFormError = $state('');
	let mergeSubmitting = $state(false);

	let aliasMacAddress = $state('');
	let aliasDeviceId = $state<number | undefined>();
	let aliasNote = $state('');
	let aliasFormError = $state('');
	let aliasSubmitting = $state(false);

	let reasonModalOpen = $state(false);
	let reasonAction = $state<ReasonAction | null>(null);
	let reasonText = $state('');
	let reasonError = $state('');
	let reasonSubmitting = $state(false);
	let notice = $state('');

	const reasonTitle = $derived(
		reasonAction?.kind === 'undo'
			? m['identity.gov.Undo Merge']()
			: reasonAction?.kind === 'revoke'
				? m['identity.gov.Revoke Alias']()
				: ''
	);
	const reasonDescription = $derived(
		reasonAction?.kind === 'undo'
			? m['identity.gov.Undo Merge Detail']()
			: reasonAction?.kind === 'revoke'
				? m['identity.gov.Revoke Alias Detail']()
				: ''
	);

	function fieldId(name: string): string {
		return `identity-gov-${instanceId}-${name}`;
	}

	function sectionId(name: string): string {
		return `identity-gov-${instanceId}-${name}`;
	}

	function parseDeviceId(value: number | undefined): number | null {
		return value != null && Number.isSafeInteger(value) && value > 0 ? value : null;
	}

	function displayDeviceName(name: string, id: number): string {
		return name || `#${id}`;
	}

	function statusLabel(status: GovernanceStatus): string {
		switch (status) {
			case 'active': return m['identity.gov.Status Active']();
			case 'undone': return m['identity.gov.Status Undone']();
			case 'approved': return m['identity.gov.Status Approved']();
			case 'revoked': return m['identity.gov.Status Revoked']();
		}
	}

	function statusClass(status: GovernanceStatus): string {
		switch (status) {
			case 'active':
			case 'approved':
				return 'border-success/20 bg-success/10 text-success';
			case 'undone':
			case 'revoked':
				return 'border-border bg-surface-2 text-text-muted';
		}
	}

	function timelineKindLabel(kind: IdentityTimelineEvent['kind']): string {
		switch (kind) {
			case 'arp_cache': return m['identity.gov.Event ARP Cache']();
			case 'dhcp_lease': return m['identity.gov.Event DHCP Lease']();
			case 'merge': return m['identity.gov.Event Merge']();
			case 'merge_undo': return m['identity.gov.Event Merge Undo']();
			case 'alias_approved': return m['identity.gov.Event Alias Approved']();
			case 'alias_revoked': return m['identity.gov.Event Alias Revoked']();
		}
	}

	// Keep the per-device alias form pointed at the newly selected device when
	// the same component instance is reused for another device.
	$effect(() => {
		const id = deviceId ?? null;
		aliasDeviceId = id ?? undefined;
	});

	$effect(() => {
		showRegistry;
		if (!showRegistry) {
			merges = [];
			mergesTotal = 0;
			mergesLoading = false;
			mergesError = '';
			return;
		}
		const status = mergeStatus;
		const offset = mergeOffset;
		mergeReloadToken;
		let active = true;
		mergesLoading = true;
		mergesError = '';

		api.get<IdentityMergeList>(`/identity/merges?status=${status}&limit=${PAGE_LIMIT}&offset=${offset}`)
			.then((result) => {
				if (!active) return;
				merges = result.merges ?? [];
				mergesTotal = result.total ?? 0;
				mergesLoading = false;
			})
			.catch((err: unknown) => {
				if (!active) return;
				mergesError = getErrorMessage(err);
				mergesLoading = false;
			});

		return () => {
			active = false;
		};
	});

	$effect(() => {
		showRegistry;
		if (!showRegistry) {
			aliases = [];
			aliasesTotal = 0;
			aliasesLoading = false;
			aliasesError = '';
			return;
		}
		const status = aliasStatus;
		const offset = aliasOffset;
		aliasReloadToken;
		let active = true;
		aliasesLoading = true;
		aliasesError = '';

		api.get<IdentityAliasList>(`/identity/aliases?status=${status}&limit=${PAGE_LIMIT}&offset=${offset}`)
			.then((result) => {
				if (!active) return;
				aliases = result.aliases ?? [];
				aliasesTotal = result.total ?? 0;
				aliasesLoading = false;
			})
			.catch((err: unknown) => {
				if (!active) return;
				aliasesError = getErrorMessage(err);
				aliasesLoading = false;
			});

		return () => {
			active = false;
		};
	});

	$effect(() => {
		const id = deviceId ?? null;
		timelineReloadToken;
		if (id == null) {
			timeline = null;
			timelineLoading = false;
			timelineError = '';
			return;
		}

		let active = true;
		timeline = null;
		timelineLoading = true;
		timelineError = '';
		api.get<IdentityTimeline>(`/devices/${id}/identity/timeline?limit=${TIMELINE_LIMIT}`)
			.then((result) => {
				if (!active) return;
				timeline = result;
				timelineLoading = false;
			})
			.catch((err: unknown) => {
				if (!active) return;
				timelineError = getErrorMessage(err);
				timelineLoading = false;
			});

		return () => {
			active = false;
		};
	});

	function refreshAll() {
		mergeReloadToken += 1;
		aliasReloadToken += 1;
		timelineReloadToken += 1;
	}

	function refreshAfterWrite() {
		mergeOffset = 0;
		aliasOffset = 0;
		refreshAll();
		onchanged?.();
	}

	function handleMergeStatusChange(event: Event) {
		mergeStatus = (event.currentTarget as HTMLSelectElement).value as MergeStatusFilter;
		mergeOffset = 0;
	}

	function handleAliasStatusChange(event: Event) {
		aliasStatus = (event.currentTarget as HTMLSelectElement).value as AliasStatusFilter;
		aliasOffset = 0;
	}

	async function createMerge() {
		if (!canMutate || mergeSubmitting) return;
		mergeFormError = '';
		const sourceDeviceId = parseDeviceId(mergeSourceId);
		const targetDeviceId = parseDeviceId(mergeTargetId);
		const reason = mergeReason.trim();

		if (sourceDeviceId == null || targetDeviceId == null) {
			mergeFormError = m['identity.gov.Device ID Required']();
			return;
		}
		if (sourceDeviceId === targetDeviceId) {
			mergeFormError = m['identity.gov.Source Target Same']();
			return;
		}
		if (!reason) {
			mergeFormError = m['identity.gov.Reason Required']();
			return;
		}

		mergeSubmitting = true;
		notice = '';
		try {
			await api.post<IdentityMerge>('/identity/merges', {
				source_device_id: sourceDeviceId,
				target_device_id: targetDeviceId,
				reason
			});
			mergeSourceId = undefined;
			mergeTargetId = undefined;
			mergeReason = '';
			notice = m['identity.gov.Merge Created']();
			refreshAfterWrite();
		} catch (err: unknown) {
			mergeFormError = getErrorMessage(err);
		} finally {
			mergeSubmitting = false;
		}
	}

	async function createAlias() {
		if (!canMutate || aliasSubmitting) return;
		aliasFormError = '';
		const macAddress = aliasMacAddress.trim();
		const targetDeviceId = parseDeviceId(aliasDeviceId);
		const note = aliasNote.trim();

		if (!macAddress) {
			aliasFormError = m['identity.gov.MAC Required']();
			return;
		}
		if (targetDeviceId == null) {
			aliasFormError = m['identity.gov.Device ID Required']();
			return;
		}
		if (!note) {
			aliasFormError = m['identity.gov.Alias Note Required']();
			return;
		}

		aliasSubmitting = true;
		notice = '';
		try {
			await api.post<IdentityAlias>('/identity/aliases', {
				mac_address: macAddress,
				device_id: targetDeviceId,
				note
			});
			aliasMacAddress = '';
			aliasNote = '';
			notice = m['identity.gov.Alias Created']();
			refreshAfterWrite();
		} catch (err: unknown) {
			aliasFormError = getErrorMessage(err);
		} finally {
			aliasSubmitting = false;
		}
	}

	function requestUndo(merge: IdentityMerge) {
		if (!canMutate || merge.status !== 'active') return;
		reasonAction = {
			kind: 'undo',
			id: merge.id,
			subject: `${displayDeviceName(merge.source_name, merge.source_device_id)} → ${displayDeviceName(merge.target_name, merge.target_device_id)}`
		};
		reasonText = '';
		reasonError = '';
		reasonModalOpen = true;
	}

	function requestRevoke(alias: IdentityAlias) {
		if (!canMutate || alias.status !== 'approved') return;
		reasonAction = {
			kind: 'revoke',
			id: alias.id,
			subject: `${alias.mac_address} → ${displayDeviceName(alias.device_name, alias.device_id)}`
		};
		reasonText = '';
		reasonError = '';
		reasonModalOpen = true;
	}

	function resetReasonModal() {
		reasonModalOpen = false;
		reasonAction = null;
		reasonText = '';
		reasonError = '';
	}

	function closeReasonModal() {
		if (!reasonSubmitting) resetReasonModal();
	}

	async function submitReason() {
		const action = reasonAction;
		if (!canMutate || !action || reasonSubmitting) return;
		const reason = reasonText.trim();
		if (!reason) {
			reasonError = m['identity.gov.Reason Required']();
			return;
		}

		reasonSubmitting = true;
		reasonError = '';
		notice = '';
		try {
			if (action.kind === 'undo') {
				await api.post<IdentityMerge>(`/identity/merges/${action.id}/undo`, { reason });
				notice = m['identity.gov.Merge Undone']();
			} else {
				await api.post<IdentityAlias>(`/identity/aliases/${action.id}/revoke`, { reason });
				notice = m['identity.gov.Alias Revoked']();
			}
			resetReasonModal();
			refreshAfterWrite();
		} catch (err: unknown) {
			reasonError = getErrorMessage(err);
		} finally {
			reasonSubmitting = false;
		}
	}
</script>

{#snippet statusBadge(status: GovernanceStatus)}
	<span class="rounded-full border px-2.5 py-1 text-xs font-medium {statusClass(status)}" data-status={status}>
		{statusLabel(status)}
	</span>
{/snippet}

{#snippet mergeEndpoint(label: string, name: string, id: number, ipAddress: string, macAddress: string)}
	<div class="min-w-0 rounded-lg border border-border bg-bg p-3" data-device-id={id}>
		<p class="text-xs text-text-muted">{label}</p>
		<p class="mt-1 break-words text-sm font-medium text-text">
			{displayDeviceName(name, id)} <span class="font-mono text-xs text-text-muted">#{id}</span>
		</p>
		<dl class="mt-2 space-y-1 text-xs text-text-muted">
			<div class="flex flex-wrap gap-x-1.5">
				<dt>{m['identity.gov.IP Address']()}:</dt>
				<dd class="break-all font-mono">{ipAddress || m['identity.gov.Not Available']()}</dd>
			</div>
			<div class="flex flex-wrap gap-x-1.5">
				<dt>{m['identity.gov.MAC Address']()}:</dt>
				<dd class="break-all font-mono">{macAddress || m['identity.gov.Not Available']()}</dd>
			</div>
		</dl>
	</div>
{/snippet}

<div
	class="space-y-5"
	data-testid="identity-governance-panel"
	data-device-id={deviceId ?? undefined}
	aria-busy={mergesLoading || aliasesLoading || timelineLoading}
>
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div class="min-w-0">
			<h2 class="text-lg font-semibold text-text">{m['identity.gov.Title']()}</h2>
			<p class="mt-1 max-w-3xl text-sm text-text-muted">{m['identity.gov.Description']()}</p>
		</div>
		<button
			type="button"
			onclick={refreshAll}
			disabled={mergesLoading || aliasesLoading || timelineLoading}
			data-testid="governance-refresh"
			class="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-sm
				text-text transition-colors hover:border-primary hover:text-primary disabled:cursor-not-allowed disabled:opacity-50"
		>
			<RefreshCw class="h-4 w-4 {mergesLoading || aliasesLoading || timelineLoading ? 'animate-spin' : ''}" />
			{m['identity.gov.Refresh']()}
		</button>
	</div>

	<div class="flex items-start gap-2 rounded-lg border border-primary/20 bg-primary/5 p-3 text-sm">
		<Info class="mt-0.5 h-4 w-4 shrink-0 text-primary" />
		<div>
			<p class="font-medium text-text">{m['identity.gov.Explicit Writes']()}</p>
			<p class="mt-0.5 text-text-muted">{m['identity.gov.Explicit Writes Detail']()}</p>
		</div>
	</div>

	{#if !canMutate}
		<div class="flex items-start gap-2 rounded-lg border border-border bg-surface p-3 text-sm text-text-muted" data-testid="governance-read-only">
			<ShieldCheck class="mt-0.5 h-4 w-4 shrink-0" />
			<p>{m['identity.gov.Read Only']()}</p>
		</div>
	{/if}

	{#if notice}
		<p class="rounded-lg border border-success/20 bg-success/10 p-3 text-sm text-success" role="status" data-testid="governance-notice">
			{notice}
		</p>
	{/if}

	{#if canMutate && showRegistry}
		<div class="grid gap-4 xl:grid-cols-2">
			<form
				onsubmit={(event) => { event.preventDefault(); void createMerge(); }}
				novalidate
				data-testid="manual-merge-form"
				class="rounded-xl border border-border bg-surface p-4"
			>
				<h3 class="text-sm font-semibold text-text">{m['identity.gov.Manual Merge']()}</h3>
				<p class="mt-1 text-xs text-text-muted">{m['identity.gov.Manual Merge Detail']()}</p>
				<div class="mt-4 grid gap-3 sm:grid-cols-2">
					<div>
						<label for={fieldId('merge-source')} class="mb-1 block text-xs text-text-muted">
							{m['identity.gov.Source Device ID']()}
						</label>
						<input
							id={fieldId('merge-source')}
							type="number"
							min="1"
							step="1"
							required
							bind:value={mergeSourceId}
							data-testid="merge-source-id"
							class="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-text focus:border-primary focus:outline-none"
						/>
					</div>
					<div>
						<label for={fieldId('merge-target')} class="mb-1 block text-xs text-text-muted">
							{m['identity.gov.Target Device ID']()}
						</label>
						<input
							id={fieldId('merge-target')}
							type="number"
							min="1"
							step="1"
							required
							bind:value={mergeTargetId}
							data-testid="merge-target-id"
							class="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-text focus:border-primary focus:outline-none"
						/>
					</div>
				</div>
				<div class="mt-3">
					<label for={fieldId('merge-reason')} class="mb-1 block text-xs text-text-muted">
						{m['identity.gov.Merge Reason']()}
					</label>
					<textarea
						id={fieldId('merge-reason')}
						required
						rows="3"
						bind:value={mergeReason}
						aria-describedby={fieldId('merge-reason-help')}
						data-testid="merge-reason"
						class="w-full resize-y rounded-lg border border-border bg-bg px-3 py-2 text-sm text-text focus:border-primary focus:outline-none"
					></textarea>
					<p id={fieldId('merge-reason-help')} class="mt-1 text-xs text-text-muted">
						{m['identity.gov.Reason Help']()}
					</p>
				</div>
				{#if mergeFormError}
					<p class="mt-3 break-words text-sm text-error" role="alert" data-testid="merge-form-error">{mergeFormError}</p>
				{/if}
				<div class="mt-4 flex justify-end">
					<button type="submit" disabled={mergeSubmitting} data-testid="create-merge" class="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50">
						{mergeSubmitting ? m['identity.gov.Creating Merge']() : m['identity.gov.Create Merge']()}
					</button>
				</div>
			</form>

			<form
				onsubmit={(event) => { event.preventDefault(); void createAlias(); }}
				novalidate
				data-testid="manual-alias-form"
				class="rounded-xl border border-border bg-surface p-4"
			>
				<h3 class="text-sm font-semibold text-text">{m['identity.gov.Manual Alias']()}</h3>
				<p class="mt-1 text-xs text-text-muted">{m['identity.gov.Manual Alias Detail']()}</p>
				<div class="mt-4 grid gap-3 sm:grid-cols-2">
					<div>
						<label for={fieldId('alias-mac')} class="mb-1 block text-xs text-text-muted">
							{m['identity.gov.MAC Address']()}
						</label>
						<input
							id={fieldId('alias-mac')}
							type="text"
							required
							autocomplete="off"
							spellcheck="false"
							bind:value={aliasMacAddress}
							data-testid="alias-mac"
							class="w-full rounded-lg border border-border bg-bg px-3 py-2 font-mono text-sm text-text focus:border-primary focus:outline-none"
						/>
					</div>
					<div>
						<label for={fieldId('alias-device')} class="mb-1 block text-xs text-text-muted">
							{m['identity.gov.Alias Device ID']()}
						</label>
						<input
							id={fieldId('alias-device')}
							type="number"
							min="1"
							step="1"
							required
							bind:value={aliasDeviceId}
							data-testid="alias-device-id"
							class="w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-text focus:border-primary focus:outline-none"
						/>
					</div>
				</div>
				<div class="mt-3">
					<label for={fieldId('alias-note')} class="mb-1 block text-xs text-text-muted">
						{m['identity.gov.Alias Note']()}
					</label>
					<textarea
						id={fieldId('alias-note')}
						required
						rows="3"
						bind:value={aliasNote}
						data-testid="alias-note"
						class="w-full resize-y rounded-lg border border-border bg-bg px-3 py-2 text-sm text-text focus:border-primary focus:outline-none"
					></textarea>
				</div>
				{#if aliasFormError}
					<p class="mt-3 break-words text-sm text-error" role="alert" data-testid="alias-form-error">{aliasFormError}</p>
				{/if}
				<div class="mt-4 flex justify-end">
					<button type="submit" disabled={aliasSubmitting} data-testid="create-alias" class="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50">
						{aliasSubmitting ? m['identity.gov.Creating Alias']() : m['identity.gov.Create Alias']()}
					</button>
				</div>
			</form>
		</div>
	{/if}

	{#if showRegistry}
	<section data-testid="merge-history" aria-labelledby={sectionId('merges')} class="overflow-hidden rounded-xl border border-border bg-surface">
		<div class="flex flex-wrap items-start justify-between gap-3 border-b border-border p-4">
			<div>
				<h3 id={sectionId('merges')} class="text-sm font-semibold text-text">{m['identity.gov.Merge History']()}</h3>
				<p class="mt-1 text-xs text-text-muted">{m['identity.gov.Merge History Detail']()}</p>
			</div>
			<div>
				<label for={fieldId('merge-status')} class="mb-1 block text-xs text-text-muted">
					{m['identity.gov.Merge Status Filter']()}
				</label>
				<select
					id={fieldId('merge-status')}
					bind:value={mergeStatus}
					onchange={handleMergeStatusChange}
					data-testid="merge-status-filter"
					class="rounded-lg border border-border bg-bg px-3 py-1.5 text-sm text-text focus:border-primary focus:outline-none"
				>
					<option value="all">{m['identity.gov.All Merges']()}</option>
					<option value="active">{m['identity.gov.Active Merges']()}</option>
					<option value="undone">{m['identity.gov.Undone Merges']()}</option>
				</select>
			</div>
		</div>

		<div aria-busy={mergesLoading}>
			{#if mergesLoading}
				<div class="p-4"><PageSkeleton type="table" /></div>
			{:else if mergesError}
				<div class="m-4 rounded-lg border border-error/30 bg-error/5 p-4" role="alert" data-testid="merge-history-error">
					<p class="font-medium text-error">{m['identity.gov.Load Merges Failed']()}</p>
					<p class="mt-1 break-words text-sm text-text-muted">{mergesError}</p>
					<button
						type="button"
						onclick={() => { mergeReloadToken += 1; }}
						data-testid="retry-merges"
						class="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-sm text-text hover:border-primary hover:text-primary"
					>
						<RefreshCw class="h-4 w-4" />{m['identity.gov.Retry Merges']()}
					</button>
				</div>
			{:else if merges.length === 0}
				<EmptyState
					icon={GitMerge}
					title={m['identity.gov.No Merges']()}
					description={m['identity.gov.No Merges Desc']()}
				/>
			{:else}
				<ul class="space-y-3 p-4">
					{#each merges as merge (merge.id)}
						<li>
							<article class="rounded-xl border border-border bg-bg p-4" data-testid="merge-row" data-merge-id={merge.id}>
								<div class="flex flex-wrap items-start justify-between gap-3">
									<div>
										<p class="text-xs text-text-muted">{m['identity.gov.Merge Number']({ id: String(merge.id) })}</p>
										<div class="mt-2 flex flex-wrap items-center gap-2">
											{@render statusBadge(merge.status)}
										</div>
									</div>
									{#if canMutate && merge.status === 'active'}
										<button
											type="button"
											onclick={() => requestUndo(merge)}
											aria-label={m['identity.gov.Undo Merge Named']({ id: String(merge.id) })}
											data-testid="undo-merge"
											class="inline-flex items-center gap-1.5 rounded-lg border border-error/30 px-3 py-1.5 text-sm text-error hover:bg-error/10"
										>
											<Undo2 class="h-4 w-4" />{m['identity.gov.Undo']()}
										</button>
									{/if}
								</div>

								<div class="mt-4 grid gap-3 lg:grid-cols-[1fr_auto_1fr] lg:items-center">
									{@render mergeEndpoint(
										m['identity.gov.Source Device'](),
										merge.source_name,
										merge.source_device_id,
										merge.source_ip_address,
										merge.source_mac_address
									)}
									<ArrowRight class="mx-auto hidden h-4 w-4 text-text-muted lg:block" />
									{@render mergeEndpoint(
										m['identity.gov.Target Device'](),
										merge.target_name,
										merge.target_device_id,
										merge.target_ip_address,
										merge.target_mac_address
									)}
								</div>

								<dl class="mt-4 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
									<div>
										<dt class="text-text-muted">{m['identity.gov.Created At']()}</dt>
										<dd class="mt-1 text-text">{formatDateTime(merge.created_at)}</dd>
									</div>
									<div>
										<dt class="text-text-muted">{m['identity.gov.Created By']()}</dt>
										<dd class="mt-1 font-mono text-text">#{merge.created_by}</dd>
									</div>
									<div class="sm:col-span-2">
										<dt class="text-text-muted">{m['identity.gov.Reason']()}</dt>
										<dd class="mt-1 whitespace-pre-wrap break-words text-text">{merge.reason || m['identity.gov.Not Available']()}</dd>
									</div>
									{#if merge.status === 'undone'}
										<div>
											<dt class="text-text-muted">{m['identity.gov.Undone At']()}</dt>
											<dd class="mt-1 text-text">{formatDateTime(merge.undone_at)}</dd>
										</div>
										<div>
											<dt class="text-text-muted">{m['identity.gov.Undone By']()}</dt>
											<dd class="mt-1 font-mono text-text">{merge.undone_by == null ? m['identity.gov.Not Available']() : `#${merge.undone_by}`}</dd>
										</div>
										<div class="sm:col-span-2">
											<dt class="text-text-muted">{m['identity.gov.Undo Reason']()}</dt>
											<dd class="mt-1 whitespace-pre-wrap break-words text-text">{merge.undo_reason || m['identity.gov.Not Available']()}</dd>
										</div>
									{/if}
								</dl>
							</article>
						</li>
					{/each}
				</ul>
				<div class="px-4 pb-3">
					<p class="text-xs text-text-muted" data-testid="merge-total">
						{m['identity.gov.Total Entries']({ count: String(mergesTotal) })}
					</p>
					<Pagination
						total={mergesTotal}
						limit={PAGE_LIMIT}
						offset={mergeOffset}
						onPageChange={(offset) => { mergeOffset = offset; }}
					/>
				</div>
			{/if}
		</div>
	</section>

	<section data-testid="alias-registry" aria-labelledby={sectionId('aliases')} class="overflow-hidden rounded-xl border border-border bg-surface">
		<div class="flex flex-wrap items-start justify-between gap-3 border-b border-border p-4">
			<div>
				<h3 id={sectionId('aliases')} class="text-sm font-semibold text-text">{m['identity.gov.Alias Registry']()}</h3>
				<p class="mt-1 text-xs text-text-muted">{m['identity.gov.Alias Registry Detail']()}</p>
			</div>
			<div>
				<label for={fieldId('alias-status')} class="mb-1 block text-xs text-text-muted">
					{m['identity.gov.Alias Status Filter']()}
				</label>
				<select
					id={fieldId('alias-status')}
					bind:value={aliasStatus}
					onchange={handleAliasStatusChange}
					data-testid="alias-status-filter"
					class="rounded-lg border border-border bg-bg px-3 py-1.5 text-sm text-text focus:border-primary focus:outline-none"
				>
					<option value="all">{m['identity.gov.All Aliases']()}</option>
					<option value="approved">{m['identity.gov.Approved Aliases']()}</option>
					<option value="revoked">{m['identity.gov.Revoked Aliases']()}</option>
				</select>
			</div>
		</div>

		<div aria-busy={aliasesLoading}>
			{#if aliasesLoading}
				<div class="p-4"><PageSkeleton type="table" /></div>
			{:else if aliasesError}
				<div class="m-4 rounded-lg border border-error/30 bg-error/5 p-4" role="alert" data-testid="alias-registry-error">
					<p class="font-medium text-error">{m['identity.gov.Load Aliases Failed']()}</p>
					<p class="mt-1 break-words text-sm text-text-muted">{aliasesError}</p>
					<button
						type="button"
						onclick={() => { aliasReloadToken += 1; }}
						data-testid="retry-aliases"
						class="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-sm text-text hover:border-primary hover:text-primary"
					>
						<RefreshCw class="h-4 w-4" />{m['identity.gov.Retry Aliases']()}
					</button>
				</div>
			{:else if aliases.length === 0}
				<EmptyState
					icon={Network}
					title={m['identity.gov.No Aliases']()}
					description={m['identity.gov.No Aliases Desc']()}
				/>
			{:else}
				<ul class="space-y-3 p-4">
					{#each aliases as alias (alias.id)}
						<li>
							<article class="rounded-xl border border-border bg-bg p-4" data-testid="alias-row" data-alias-id={alias.id}>
								<div class="flex flex-wrap items-start justify-between gap-3">
									<div class="min-w-0">
										<div class="flex flex-wrap items-center gap-2">
											<h4 class="break-all font-mono text-sm font-medium text-text">{alias.mac_address}</h4>
											{@render statusBadge(alias.status)}
										</div>
										<p class="mt-1 break-words text-sm text-text">
											{m['identity.gov.Device']()}: {displayDeviceName(alias.device_name, alias.device_id)}
											<span class="font-mono text-xs text-text-muted">#{alias.device_id}</span>
										</p>
									</div>
									{#if canMutate && alias.status === 'approved'}
										<button
											type="button"
											onclick={() => requestRevoke(alias)}
											aria-label={m['identity.gov.Revoke Alias Named']({ id: String(alias.id) })}
											data-testid="revoke-alias"
											class="inline-flex items-center gap-1.5 rounded-lg border border-error/30 px-3 py-1.5 text-sm text-error hover:bg-error/10"
										>
											<Ban class="h-4 w-4" />{m['identity.gov.Revoke']()}
										</button>
									{/if}
								</div>

								<dl class="mt-4 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-4">
									<div>
										<dt class="text-text-muted">{m['identity.gov.Created At']()}</dt>
										<dd class="mt-1 text-text">{formatDateTime(alias.created_at)}</dd>
									</div>
									<div>
										<dt class="text-text-muted">{m['identity.gov.Created By']()}</dt>
										<dd class="mt-1 font-mono text-text">#{alias.created_by}</dd>
									</div>
									<div class="sm:col-span-2">
										<dt class="text-text-muted">{m['identity.gov.Note']()}</dt>
										<dd class="mt-1 whitespace-pre-wrap break-words text-text">{alias.note || m['identity.gov.Not Available']()}</dd>
									</div>
									{#if alias.merge_id != null}
										<div>
											<dt class="text-text-muted">{m['identity.gov.Linked Merge']()}</dt>
											<dd class="mt-1 font-mono text-text">#{alias.merge_id}</dd>
										</div>
									{/if}
									{#if alias.status === 'revoked'}
										<div>
											<dt class="text-text-muted">{m['identity.gov.Revoked At']()}</dt>
											<dd class="mt-1 text-text">{formatDateTime(alias.revoked_at)}</dd>
										</div>
										<div>
											<dt class="text-text-muted">{m['identity.gov.Revoked By']()}</dt>
											<dd class="mt-1 font-mono text-text">{alias.revoked_by == null ? m['identity.gov.Not Available']() : `#${alias.revoked_by}`}</dd>
										</div>
										<div class="sm:col-span-2">
											<dt class="text-text-muted">{m['identity.gov.Revocation Reason']()}</dt>
											<dd class="mt-1 whitespace-pre-wrap break-words text-text">{alias.revocation_reason || m['identity.gov.Not Available']()}</dd>
										</div>
									{/if}
								</dl>
							</article>
						</li>
					{/each}
				</ul>
				<div class="px-4 pb-3">
					<p class="text-xs text-text-muted" data-testid="alias-total">
						{m['identity.gov.Total Entries']({ count: String(aliasesTotal) })}
					</p>
					<Pagination
						total={aliasesTotal}
						limit={PAGE_LIMIT}
						offset={aliasOffset}
						onPageChange={(offset) => { aliasOffset = offset; }}
					/>
				</div>
			{/if}
		</div>
	</section>
	{/if}

	{#if hasDevice}
		<section data-testid="identity-timeline" aria-labelledby={sectionId('timeline')} class="overflow-hidden rounded-xl border border-border bg-surface">
			<div class="border-b border-border p-4">
				<h3 id={sectionId('timeline')} class="text-sm font-semibold text-text">{m['identity.gov.Timeline']()}</h3>
				<p class="mt-1 text-xs text-text-muted">{m['identity.gov.Timeline Detail']()}</p>
				<div class="mt-3 space-y-2">
					<p class="flex items-start gap-2 rounded-lg border border-primary/20 bg-primary/5 p-3 text-xs text-text">
						<Clock3 class="mt-0.5 h-4 w-4 shrink-0 text-primary" />
						<span>{m['identity.gov.Center Local Only']()}</span>
					</p>
					<p class="flex items-start gap-2 rounded-lg border border-warning/20 bg-warning/5 p-3 text-xs text-text-muted">
						<Info class="mt-0.5 h-4 w-4 shrink-0 text-warning" />
						<span>{m['identity.gov.ARP Cache Caveat']()}</span>
					</p>
				</div>
			</div>

			<div aria-busy={timelineLoading}>
				{#if timelineLoading}
					<div class="p-4"><PageSkeleton type="detail" /></div>
				{:else if timelineError}
					<div class="m-4 rounded-lg border border-error/30 bg-error/5 p-4" role="alert" data-testid="timeline-error">
						<p class="font-medium text-error">{m['identity.gov.Load Timeline Failed']()}</p>
						<p class="mt-1 break-words text-sm text-text-muted">{timelineError}</p>
						<button
							type="button"
							onclick={() => { timelineReloadToken += 1; }}
							data-testid="retry-timeline"
							class="mt-3 inline-flex items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-sm text-text hover:border-primary hover:text-primary"
						>
							<RefreshCw class="h-4 w-4" />{m['identity.gov.Retry Timeline']()}
						</button>
					</div>
				{:else if !timeline || timeline.events.length === 0}
					<EmptyState
						icon={ListTree}
						title={m['identity.gov.No Timeline Events']()}
						description={m['identity.gov.No Timeline Events Desc']()}
					/>
				{:else}
					<ol class="space-y-3 p-4">
						{#each timeline.events as event (event.id)}
							<li>
								<article
									class="rounded-xl border border-border bg-bg p-4"
									data-testid="timeline-event"
									data-timeline-event-id={event.id}
									data-event-kind={event.kind}
								>
									<div class="flex flex-wrap items-start justify-between gap-3">
										<div class="min-w-0">
											<span class="rounded-full border border-primary/20 bg-primary/10 px-2.5 py-1 text-xs font-medium text-primary">
												{timelineKindLabel(event.kind)}
											</span>
											<p class="mt-2 whitespace-pre-wrap break-words text-sm text-text">{event.summary}</p>
										</div>
										<time datetime={event.occurred_at} class="text-xs text-text-muted">
											{formatDateTime(event.occurred_at)}
										</time>
									</div>

									<dl class="mt-4 grid gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
										<div>
											<dt class="text-text-muted">{m['identity.gov.Occurred At']()}</dt>
											<dd class="mt-1 text-text">{formatDateTime(event.occurred_at)}</dd>
										</div>
										<div>
											<dt class="text-text-muted">{m['identity.gov.Recorded At']()}</dt>
											<dd class="mt-1 text-text">{formatDateTime(event.recorded_at)}</dd>
										</div>
										<div>
											<dt class="text-text-muted">{m['identity.gov.Actor']()}</dt>
											<dd class="mt-1 font-mono text-text">{event.actor_user_id == null ? m['identity.gov.Not Available']() : `#${event.actor_user_id}`}</dd>
										</div>
										{#if event.device_id != null}
											<div>
												<dt class="text-text-muted">{m['identity.gov.Device ID']()}</dt>
												<dd class="mt-1 font-mono text-text">#{event.device_id}</dd>
											</div>
										{/if}
										{#if event.source_device_id != null}
											<div>
												<dt class="text-text-muted">{m['identity.gov.Source Device ID']()}</dt>
												<dd class="mt-1 font-mono text-text">#{event.source_device_id}</dd>
											</div>
										{/if}
										<div>
											<dt class="text-text-muted">{m['identity.gov.Source']()}</dt>
											<dd class="mt-1 break-words font-mono text-text">{event.source || m['identity.gov.Not Available']()}</dd>
										</div>
										<div>
											<dt class="text-text-muted">{m['identity.gov.MAC Address']()}</dt>
											<dd class="mt-1 break-all font-mono text-text">{event.mac_address || m['identity.gov.Not Available']()}</dd>
										</div>
										<div>
											<dt class="text-text-muted">{m['identity.gov.IP Address']()}</dt>
											<dd class="mt-1 break-all font-mono text-text">{event.ip_address || m['identity.gov.Not Available']()}</dd>
										</div>
										<div class="sm:col-span-2 lg:col-span-3">
											<dt class="text-text-muted">{m['identity.gov.Correlation Key']()}</dt>
											<dd class="mt-1 break-all font-mono text-text">{event.correlation_key || m['identity.gov.Not Available']()}</dd>
										</div>
									</dl>

									{#if Object.keys(event.details ?? {}).length > 0}
										<dl class="mt-4 grid gap-2 rounded-lg border border-border bg-surface p-3 text-xs sm:grid-cols-2">
											{#each Object.entries(event.details ?? {}) as [key, value] (key)}
												<div>
													<dt class="break-all font-mono text-text-muted">{key}</dt>
													<dd class="mt-1 whitespace-pre-wrap break-words text-text">{value}</dd>
												</div>
											{/each}
										</dl>
									{/if}
								</article>
							</li>
						{/each}
					</ol>
				{/if}
			</div>
		</section>
	{/if}
</div>

<Modal
	bind:open={reasonModalOpen}
	title={reasonTitle}
	maxWidth="32rem"
	onClose={closeReasonModal}
	closable={!reasonSubmitting}
>
	<form onsubmit={(event) => { event.preventDefault(); void submitReason(); }} novalidate data-testid="governance-reason-form">
		<p class="text-sm text-text-muted">{reasonDescription}</p>
		{#if reasonAction}
			<p class="mt-3 break-words rounded-lg border border-border bg-bg p-3 font-mono text-xs text-text">{reasonAction.subject}</p>
		{/if}
		<div class="mt-4">
			<label for={fieldId('action-reason')} class="mb-1 block text-xs text-text-muted">
				{m['identity.gov.Reason']()}
			</label>
			<textarea
				id={fieldId('action-reason')}
				required
				rows="4"
				bind:value={reasonText}
				aria-describedby={fieldId('action-reason-help')}
				data-testid="action-reason"
				disabled={reasonSubmitting}
				class="w-full resize-y rounded-lg border border-border bg-bg px-3 py-2 text-sm text-text focus:border-primary focus:outline-none disabled:opacity-60"
			></textarea>
			<p id={fieldId('action-reason-help')} class="mt-1 text-xs text-text-muted">{m['identity.gov.Reason Help']()}</p>
		</div>
		{#if reasonError}
			<p class="mt-3 break-words text-sm text-error" role="alert" data-testid="action-reason-error">{reasonError}</p>
		{/if}
		<div class="mt-5 flex justify-end gap-2">
			<button
				type="button"
				onclick={closeReasonModal}
				disabled={reasonSubmitting}
				data-testid="cancel-reason"
				class="rounded-lg border border-border px-3 py-2 text-sm text-text hover:border-primary disabled:cursor-not-allowed disabled:opacity-50"
			>
				{m['identity.gov.Cancel']()}
			</button>
			<button
				type="submit"
				disabled={reasonSubmitting}
				data-testid="confirm-reason"
				class="btn btn-primary disabled:cursor-not-allowed disabled:opacity-50"
			>
				{#if reasonSubmitting}
					<RefreshCw class="h-4 w-4 animate-spin" />
				{/if}
				{reasonAction?.kind === 'undo' ? m['identity.gov.Confirm Undo']() : m['identity.gov.Confirm Revoke']()}
			</button>
		</div>
	</form>
</Modal>
