<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later; see LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate; see
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import { api } from '#lib/api/client.ts';
	import { createPolling } from '#lib/utils/polling.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { formatDateTime } from '#lib/utils/index.ts';
	import type { WakeSchedule, WakeScheduleListResponse, Device } from '#lib/types/index.ts';
	import Modal from '#lib/components/Modal.svelte';
	import LoadingButton from '#lib/components/LoadingButton.svelte';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import { Clock, Power, Plus, Pencil, Trash2 } from '@lucide/svelte';

	let schedules = $state<WakeSchedule[]>([]);
	let devices = $state<Device[]>([]);
	let loading = $state(true);
	let error = $state('');

	let modalOpen = $state(false);
	let editing = $state<WakeSchedule | null>(null);
	let formDeviceId = $state(0);
	let formName = $state('');
	let formCron = $state('0 8 * * *');
	let formTimezone = $state('Asia/Shanghai');
	let formEnabled = $state(true);
	let saving = $state(false);

	let deleteOpen = $state(false);
	let deleteTarget = $state<WakeSchedule | null>(null);
	let deleting = $state(false);

	const poll = createPolling(() => fetchSchedules(false), { intervalMs: 30_000 });

	onMount(async () => {
		await Promise.all([fetchSchedules(), fetchDevices()]);
		poll.start();
	});

	onDestroy(() => {
		poll.stop();
	});

	async function fetchSchedules(showLoading = true) {
		if (showLoading) loading = true;
		try {
			const res = await api.get<WakeScheduleListResponse>('/wake-schedules');
			schedules = res.schedules ?? [];
			error = '';
		} catch (err: unknown) {
			// Background refresh failures keep the last good list; the initial
			// load surfaces the error instead of a misleading empty state.
			if (showLoading) error = getErrorMessage(err);
		} finally {
			if (showLoading) loading = false;
		}
	}

	async function fetchDevices() {
		try {
			const res = await api.get<{ devices: Device[]; total: number }>('/devices?limit=500');
			devices = res.devices ?? [];
		} catch {
			devices = [];
		}
	}

	function openCreate() {
		editing = null;
		formDeviceId = devices[0]?.id ?? 0;
		formName = '';
		formCron = '0 8 * * *';
		formTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai';
		formEnabled = true;
		modalOpen = true;
	}

	function openEdit(s: WakeSchedule) {
		editing = s;
		formDeviceId = s.device_id;
		formName = s.name;
		formCron = s.cron_expr;
		formTimezone = s.timezone || '';
		formEnabled = s.enabled;
		modalOpen = true;
	}

	async function save() {
		if (!formDeviceId) {
			addToast('error', m['wake.Device']());
			return;
		}
		saving = true;
		try {
			const body = {
				device_id: formDeviceId,
				name: formName.trim(),
				cron_expr: formCron.trim(),
				timezone: formTimezone.trim(),
				enabled: formEnabled
			};
			if (editing) {
				await api.put(`/wake-schedules/${editing.id}`, body);
				addToast('success', m['wake.Schedule Updated']());
			} else {
				await api.post('/wake-schedules', body);
				addToast('success', m['wake.Schedule Created']());
			}
			modalOpen = false;
			await fetchSchedules();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			saving = false;
		}
	}

	async function trigger(s: WakeSchedule) {
		try {
			await api.post(`/wake-schedules/${s.id}/trigger`, {});
			addToast('success', m['wake.Triggered']());
			await fetchSchedules();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	function askDelete(s: WakeSchedule) {
		deleteTarget = s;
		deleteOpen = true;
	}

	async function remove() {
		if (!deleteTarget) return;
		deleting = true;
		try {
			await api.delete(`/wake-schedules/${deleteTarget.id}`);
			addToast('success', m['wake.Schedule Deleted']());
			deleteOpen = false;
			await fetchSchedules();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			deleting = false;
		}
	}

	function statusLabel(status: string): string {
		if (!status) return '—';
		if (status.startsWith('failed:')) return status;
		if (status.startsWith('invalid_cron:')) return status;
		return status;
	}

	function statusClass(status: string): string {
		if (status === 'sent' || status === 'queued' || status === 'running') return 'badge-warning';
		if (status === 'online') return 'badge-success';
		if (status.startsWith('failed') || status.startsWith('invalid_cron')) return 'badge-error';
		return 'badge';
	}
</script>

<div class="p-6 space-y-4">
	<div class="flex items-start justify-between gap-3 flex-wrap">
		<div>
			<h2 class="text-2xl font-bold text-primary inline-flex items-center gap-2">
				<Clock class="w-5 h-5" aria-hidden="true" />
				{m['wake.Schedule Title']()}
			</h2>
			<p class="text-sm text-muted mt-1">{m['wake.Cron Hint']()}</p>
		</div>
		<button class="btn btn-primary text-sm inline-flex items-center gap-1.5" onclick={openCreate}>
			<Plus class="w-4 h-4" aria-hidden="true" />
			{m['wake.New Schedule']()}
		</button>
	</div>

	{#if loading}
		<PageSkeleton type="table" />
	{:else if error}
		<EmptyState icon="⚠" title={m['wake.Schedule Title']()} description={error} actionLabel={m['common.Retry']()} onAction={fetchSchedules} />
	{:else if schedules.length === 0}
		<EmptyState
			icon="⏰"
			title={m['wake.Schedule Empty']()}
			description={m['wake.Cron Hint']()}
			actionLabel={m['wake.New Schedule']()}
			onAction={openCreate}
		/>
	{:else}
		<div class="bg-surface border border-border rounded-xl overflow-x-auto">
			<table class="w-full text-sm">
				<thead>
					<tr class="text-left text-muted">
						<th class="px-4 py-3">{m['wake.Name']()}</th>
						<th class="px-4 py-3">{m['wake.Device']()}</th>
						<th class="px-4 py-3">{m['wake.Cron']()}</th>
						<th class="px-4 py-3">{m['wake.Timezone']()}</th>
						<th class="px-4 py-3">{m['wake.Next Run']()}</th>
						<th class="px-4 py-3">{m['wake.Last Run']()}</th>
						<th class="px-4 py-3">{m['wake.Last Status']()}</th>
						<th class="px-4 py-3 text-right">{m['common.Actions']()}</th>
					</tr>
				</thead>
				<tbody>
					{#each schedules as s (s.id)}
						<tr class="border-t border-border align-top">
							<td class="px-4 py-3 font-medium">
								{s.name || '—'}
								{#if !s.enabled}
									<span class="badge ml-2">{m['common.Disabled']()}</span>
								{/if}
							</td>
							<td class="px-4 py-3">
								<a href={`/devices/detail/${s.device_id}`} class="text-primary hover:underline">{s.device_name}</a>
								<div class="text-xs text-muted font-mono">{s.device_ip || '—'}</div>
							</td>
							<td class="px-4 py-3 font-mono text-xs">{s.cron_expr}</td>
							<td class="px-4 py-3 text-xs">{s.timezone || '—'}</td>
							<td class="px-4 py-3 text-xs whitespace-nowrap">{s.next_run_at ? formatDateTime(s.next_run_at) : '—'}</td>
							<td class="px-4 py-3 text-xs whitespace-nowrap">{s.last_run_at ? formatDateTime(s.last_run_at) : '—'}</td>
							<td class="px-4 py-3">
								<span class="badge {statusClass(s.last_status)}">{statusLabel(s.last_status)}</span>
							</td>
							<td class="px-4 py-3">
								<div class="flex items-center justify-end gap-1">
									<button class="btn btn-secondary text-xs inline-flex items-center gap-1" onclick={() => trigger(s)} title={m['wake.Trigger Now']()}>
										<Power class="w-3.5 h-3.5" aria-hidden="true" />
										{m['wake.Trigger Now']()}
									</button>
									<button class="btn btn-ghost text-xs" onclick={() => openEdit(s)} title={m['common.Edit']()}>
										<Pencil class="w-3.5 h-3.5" aria-hidden="true" />
									</button>
									<button class="btn btn-ghost text-xs text-error" onclick={() => askDelete(s)} title={m['wake.Delete']()}>
										<Trash2 class="w-3.5 h-3.5" aria-hidden="true" />
									</button>
								</div>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</div>

<Modal bind:open={modalOpen} title={editing ? `${m['common.Edit']()} · ${m['wake.Schedule Tab']()}` : m['wake.New Schedule']()} maxWidth="34rem">
	<div class="space-y-4">
		<div>
			<label class="block text-sm font-medium mb-1" for="wake-device">{m['wake.Device']()}</label>
			<select id="wake-device" class="input w-full" bind:value={formDeviceId} disabled={!!editing}>
				<option value={0}>—</option>
				{#each devices as d (d.id)}
					<option value={d.id}>{d.name} ({d.ip_address || '—'})</option>
				{/each}
			</select>
		</div>
		<div>
			<label class="block text-sm font-medium mb-1" for="wake-name">{m['wake.Name']()}</label>
			<input id="wake-name" class="input w-full" bind:value={formName} placeholder={m['wake.Schedule Title']()} />
		</div>
		<div>
			<label class="block text-sm font-medium mb-1" for="wake-cron">{m['wake.Cron']()}</label>
			<input id="wake-cron" class="input w-full font-mono" bind:value={formCron} placeholder="0 8 * * *" />
			<p class="text-xs text-muted mt-1">{m['wake.Cron Hint']()}</p>
		</div>
		<div>
			<label class="block text-sm font-medium mb-1" for="wake-tz">{m['wake.Timezone']()}</label>
			<input id="wake-tz" class="input w-full" bind:value={formTimezone} placeholder="Asia/Shanghai" />
			<p class="text-xs text-muted mt-1">{m['wake.Timezone Hint']()}</p>
		</div>
		<label class="flex items-center gap-2 text-sm">
			<input type="checkbox" bind:checked={formEnabled} />
			<span>{m['wake.Schedule Enabled']()}</span>
		</label>
		<div class="flex justify-end gap-2 pt-2">
			<button class="btn btn-secondary text-sm" onclick={() => (modalOpen = false)}>{m['common.Cancel']()}</button>
			<LoadingButton loading={saving} label={m['wake.Save']()} onclick={save} />
		</div>
	</div>
</Modal>

<ConfirmDialog
	bind:open={deleteOpen}
	title={m['wake.Delete']()}
	message={m['wake.Delete Confirm']()}
	confirmLabel={m['wake.Delete']()}
	loading={deleting}
	onConfirm={remove}
	onCancel={() => (deleteOpen = false)}
/>
