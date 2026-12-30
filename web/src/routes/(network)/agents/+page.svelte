<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { createPolling } from '#lib/utils/polling.ts';
	import { auth } from '#lib/stores/auth.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import { onMount, onDestroy } from 'svelte';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { html, escapeAttr, formatDateTime as formatTime } from '#lib/utils/index.ts';
	import { agentTokenSchema, validateField, validateForm, validateScanTarget } from '#lib/utils/validation.ts';
	import { addToast } from '#lib/stores/toast.ts';

	import Modal from '#lib/components/Modal.svelte';
	import LoadingButton from '#lib/components/LoadingButton.svelte';
	import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
	import DataTable from '#lib/components/DataTable.svelte';
	import FleetCompatibilityPanel from '#lib/components/FleetCompatibilityPanel.svelte';
	import AgentUpdatePanel from '#lib/components/AgentUpdatePanel.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import Pagination from '#lib/components/Pagination.svelte';
	import { Bot as BotIcon } from '@lucide/svelte';

	import type { AgentToken, AgentTokenCreated, AgentCommand, Network } from '#lib/types/index.ts';

	// --- State ---
	let tokens = $state<AgentToken[]>([]);
	let networks = $state<Network[]>([]);
	let loading = $state(true);
	let error = $state('');

	// --- Fleet status (#278): version / uptime / clock offset / last report ---
	interface FleetStatus {
		agent_id: string;
		version: string;
		version_normalized?: string;
		version_state?: string;
		min_version_ok?: boolean;
		go_version: string;
		hostname: string;
		uptime_seconds: number;
		clock_offset_seconds: number;
		sntp_offset_ms?: number;
		scans_total: number;
		last_report_at: string;
		os?: string;
		arch?: string;
		install_mode?: string;
		update_capable?: boolean;
		update_reason?: string;
		update_in_flight?: boolean;
		supported_commands?: string;
		supported_modules?: string;
		fingerprint_rev?: string;
		last_source_ip?: string;
	}
	let fleetStatus = $state<Record<string, FleetStatus>>({});
	const fleetPoll = createPolling(fetchFleetStatus, { intervalMs: 30_000 });

	// --- Command history ---
	let commands = $state<AgentCommand[]>([]);
	let commandsTotal = $state(0);
	let commandsLoading = $state(false);
	let commandsExpandedId = $state<number | null>(null);
	const commandPoll = createPolling(fetchCommands, { intervalMs: 10_000 });
	// Server-side pagination for the command history (backend supports
	// limit+offset on /agents/commands/all, returns {commands, total}). Without
	// this, only the first 30 commands were ever reachable (#72).
	let commandsLimit = $state(10);
	let commandsOffset = $state(0);

	// Auth is consumed directly via the $auth store (auto-subscribed in .svelte).
	let isAdmin = $derived($auth.user?.role === 'admin');

	// Network name lookup map
	let networkNames = $derived.by(() => {
		const map: Record<number, string> = {};
		for (const n of networks) map[n.id] = n.name;
		return map;
	});

	// --- Create Token Modal ---
	let createModalOpen = $state(false);
	let formAgentId = $state('');
	let formNetworkId = $state('');
	let formExtraNetworkIds = $state<string[]>([]);
	let formName = $state('');
	let formLoading = $state(false);
	let fieldErrors = $state<Record<string, string>>({});
	// After creation, show the one-time plaintext token
	let createdToken = $state<string | null>(null);

	// --- Revoke ConfirmDialog ---
	let revokeDialogOpen = $state(false);
	let revokeTarget = $state<AgentToken | null>(null);

	// --- Scan Trigger Modal ---
	let scanModalOpen = $state(false);
	let scanAgentId = $state('');
	let scanTargets = $state('');
	let scanTargetsError = $state('');
	let scanTimeout = $state(120);
	let scanLoading = $state(false);

	// --- Agent update / rollback confirm ---
	let updateConfirmOpen = $state(false);
	let updateConfirmKind = $state<'update' | 'rollback'>('update');
	let updateConfirmAgent = $state('');
	let updateConfirmVersion = $state('');
	const updateConfirmMessage = $derived(
		updateConfirmKind === 'rollback'
			? m['agents.Update Confirm Rollback']({ agentId: updateConfirmAgent })
			: m['agents.Update Confirm Upgrade']({ agentId: updateConfirmAgent, version: updateConfirmVersion || '-' })
	);

	onMount(() => {
		fetchTokens();
		fetchNetworks();
		fetchCommands();
		fetchFleetStatus();
		// Poll the command queue so the admin sees status transitions
		// (pending → acknowledged → done/failed) without a manual refresh.
		commandPoll.start();
		// Fleet status rides on the agent report cadence (~30s).
		fleetPoll.start();
	});

	onDestroy(() => {
		commandPoll.stop();
		fleetPoll.stop();
	});

	async function fetchFleetStatus() {
		try {
			const res = await api.get<{ agents: FleetStatus[]; total: number }>('/agents/status');
			const map: Record<string, FleetStatus> = {};
			for (const a of res.agents || []) map[a.agent_id] = a;
			fleetStatus = map;
		} catch {
			// Non-critical: the columns just show '-'.
		}
	}

	async function fetchCommands() {
		commandsLoading = true;
		try {
			const res = await api.get<{ commands: AgentCommand[]; total: number }>(
				`/agents/commands/all?limit=${commandsLimit}&offset=${commandsOffset}`
			);
			commands = res.commands || [];
			commandsTotal = res.total || 0;
		} catch {
			// Non-critical: the command panel just stays empty.
		} finally {
			commandsLoading = false;
		}
	}

	function handleCommandsPage(page: number) {
		commandsOffset = (page - 1) * commandsLimit;
		commandsExpandedId = null;
		fetchCommands();
	}

	async function fetchTokens() {
		loading = true;
		error = '';
		try {
			// #274 envelope: {tokens, total}.
			const res = await api.get<{ tokens: AgentToken[]; total: number }>('/agents/tokens/');
			tokens = res.tokens || [];
		} catch (err: unknown) {
			error = getErrorMessage(err);
			addToast('error', error);
		} finally {
			loading = false;
		}
	}

	async function fetchNetworks() {
		try {
			// #274 envelope: {networks, total}.
			const res = await api.get<{ networks: Network[]; total: number }>('/networks');
			networks = res.networks || [];
		} catch {
			// Non-critical: the network dropdown just stays empty.
		}
	}

	// --- Create Token ---
	function resetForm() {
		formAgentId = '';
		formNetworkId = '';
		formExtraNetworkIds = [];
		formName = '';
		createdToken = null;
	}

	// The one-time token (createdToken) is unrecoverable: once the modal
	// closes it's gone forever. confirmDiscard gates the close on the
	// existing "unsaved changes" overlay so Esc / backdrop / X all warn first
	// instead of silently discarding the token. Returning true when a token
	// is showing pops the discard confirmation; the user must click Discard
	// to actually close.
	function confirmTokenDiscard(): boolean {
		return createdToken !== null;
	}

	function openCreate() {
		resetForm();
		createModalOpen = true;
	}

	async function handleSubmit(e: Event) {
		e.preventDefault();
		// Validate agent_id (required) + network_id (required, positive int).
		// The <select> value is a string; coerce to Number for the schema.
		const validation = validateForm(agentTokenSchema, {
			agent_id: formAgentId,
			network_id: Number(formNetworkId),
			name: formName
		});
		if (!validation.valid) {
			fieldErrors = validation.errors;
			return;
		}
		fieldErrors = {};
		formLoading = true;
		try {
			const res = await api.post<AgentTokenCreated>('/agents/tokens/', {
				agent_id: formAgentId,
				network_id: Number(formNetworkId),
				name: formName || undefined
			});
			// Multi-network grants (E3): declare the additional networks for this
			// token right after minting; single-network tokens skip the call.
			const extra = formExtraNetworkIds.map(Number).filter((n) => n > 0 && n !== Number(formNetworkId));
			if (res.id && extra.length > 0) {
				await api.put(`/agents/tokens/${res.id}/networks`, {
					network_ids: [Number(formNetworkId), ...extra]
				});
			}
			// Show the one-time token instead of closing the modal.
			createdToken = res.token;
			addToast('success', m['agents.Token Created']());
			fetchTokens();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			formLoading = false;
		}
	}

	// --- Revoke ---
	function openRevoke(token: AgentToken) {
		revokeTarget = token;
		revokeDialogOpen = true;
	}

	async function confirmRevoke() {
		if (!revokeTarget) return;
		try {
			await api.post(`/agents/tokens/${revokeTarget.id}/revoke`, {});
			revokeTarget = null;
			addToast('success', m['agents.Token Revoked']());
			fetchTokens();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	// --- Trigger Scan ---
	function openScan(agentId: string) {
		scanAgentId = agentId;
		scanTargets = '';
		scanTargetsError = '';
		scanTimeout = 120;
		scanModalOpen = true;
	}

	// Validate scan targets on blur (same validator the scanner page uses);
	// previously this modal only empty-checked at submit, so a user could enter
	// an over-broad range like 192.168.0.0/16 (65k IPs) with no warning
	// (#154 part 2).
	function validateScanTargets() {
		scanTargetsError = validateScanTarget(scanTargets) ?? '';
	}

	async function handleScanSubmit(e: Event) {
		e.preventDefault();
		const targetsErr = validateScanTarget(scanTargets);
		scanTargetsError = targetsErr ?? '';
		if (targetsErr) return;
		scanLoading = true;
		try {
			await api.post(`/agents/${scanAgentId}/commands/`, {
					command: 'scan',
					payload: { targets: scanTargets, timeout: scanTimeout }
				});
				scanModalOpen = false;
				addToast('success', m['agents.Scan Triggered']({ agentId: scanAgentId }));
				fetchCommands();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		} finally {
			scanLoading = false;
		}
	}

	// --- Remote ops (#278) ---
	// Double-gated: the CENTER switch (agent_fleet.remote_ops_enabled, 403 from
	// the API when off) AND the agent's own opt-in. The commands table below
	// shows execution outcomes (incl. the agent's refusal reason).
	let opsConfirmOpen = $state(false);
	let opsConfirmCommand = $state('');
	let opsConfirmAgent = $state('');

	function sendOpsCommand(agentId: string, command: string) {
		if (command === 'logs-tail') {
			// Read-only: no confirmation needed.
			enqueueOps(agentId, command);
			return;
		}
		opsConfirmAgent = agentId;
		opsConfirmCommand = command;
		opsConfirmOpen = true;
	}

	async function enqueueOps(agentId: string, command: string) {
		try {
			await api.post(`/agents/${agentId}/commands/`, { command, payload: {} });
			addToast('success', m['agents.Command Enqueued']({ command }));
			fetchCommands();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	// --- Agent update / rollback ---
	function askAgentUpdate(agentId: string, kind: 'update' | 'rollback', version: string) {
		updateConfirmAgent = agentId;
		updateConfirmKind = kind;
		updateConfirmVersion = version;
		updateConfirmOpen = true;
	}

	async function confirmAgentUpdate() {
		const agentId = updateConfirmAgent;
		const kind = updateConfirmKind;
		try {
			await api.post(`/agents/${encodeURIComponent(agentId)}/${kind === 'rollback' ? 'rollback' : 'update'}`, {});
			addToast('success', m['agents.Update Enqueued']({
				action: kind === 'rollback' ? m['agents.Rollback']() : m['agents.Upgrade'](),
				agentId
			}));
			fetchCommands();
			fetchFleetStatus();
		} catch (err: unknown) {
			addToast('error', getErrorMessage(err));
		}
	}

	function hasCommand(st: FleetStatus | undefined, command: string): boolean {
		if (!st?.supported_commands) return false;
		return st.supported_commands.split(',').map((s) => s.trim()).includes(command);
	}

	function versionStateLabel(state?: string): string {
		switch (state) {
			case 'current': return m['agents.Version State current']();
			case 'outdated': return m['agents.Version State outdated']();
			case 'ahead': return m['agents.Version State ahead']();
			default: return m['agents.Version State unknown']();
		}
	}

	function versionStateClass(state?: string): string {
		switch (state) {
			case 'current': return 'bg-success/10 text-success';
			case 'outdated': return 'bg-warning/10 text-warning';
			case 'ahead': return 'bg-accent/10 text-accent';
			default: return 'bg-surface text-text-muted border border-border';
		}
	}

	// --- Helpers ---
	function timeAgo(iso?: string | null): string {
		if (!iso) return '-';
		try {
			const diff = Date.now() - new Date(iso).getTime();
			const mins = Math.floor(diff / 60000);
			if (mins < 1) return '<1m';
			if (mins < 60) return `${mins}m`;
			const hrs = Math.floor(mins / 60);
			if (hrs < 24) return `${hrs}h`;
			return `${Math.floor(hrs / 24)}d`;
		} catch { return iso; }
	}

	function tokenStatus(t: AgentToken): { label: string; cls: string } {
		if (t.revoked_at) return { label: m['agents.Revoked'](), cls: 'bg-error/10 text-error' };
		if (t.last_used_at) {
			const age = Date.now() - new Date(t.last_used_at).getTime();
			if (age < 5 * 60 * 1000) return { label: m['agents.Active'](), cls: 'bg-success/10 text-success' };
		}
		return { label: m['agents.Idle'](), cls: 'bg-surface text-text-muted border border-border' };
	}

	async function copyToken() {
		if (!createdToken) return;
		try {
			await navigator.clipboard.writeText(createdToken);
			addToast('success', m['agents.Copied']());
		} catch {
			addToast('error', m['agents.Failed to Copy']());
		}
	}

	// --- DataTable columns ---
	const columns = $derived([
		{
			key: 'agent_id',
			label: m['agents.Agent ID'](),
			sortable: true,
			render: (row: Record<string, unknown>) =>
				html`<span class="font-medium text-text font-mono text-sm">${row.agent_id}</span>`
		},
		{
			key: 'name',
			label: m['agents.Name'](),
			render: (row: Record<string, unknown>) =>
				html`<span class="text-text-muted">${row.name ? row.name : '-'}</span>`
		},
		{
			key: 'network',
			label: m['agents.Network'](),
			render: (row: Record<string, unknown>) => {
				const nid = row.network_id as number | undefined;
				const extras = ((row.network_ids as number[] | undefined) ?? []).filter((id) => id !== nid);
				const name = nid ? (networkNames[nid] ?? `#${nid}`) : '-';
				const extraNames = extras.map((id) => networkNames[id] ?? `#${id}`);
				return html`<span class="text-text-muted" title="${escapeAttr(extraNames.join(', '))}">${name}${extras.length ? ` +${extras.length}` : ''}</span>`;
			}
		},
		{
			key: 'status',
			label: m['agents.Status'](),
			sortable: true,
			render: (row: Record<string, unknown>) => {
				const t = row as unknown as AgentToken;
				const s = tokenStatus(t);
				return html`<span class="text-xs px-2 py-0.5 rounded-full font-mono ${s.cls}">${s.label}</span>`;
			}
		},
		{
			key: 'last_used_at',
			label: m['agents.Last Used'](),
			sortable: true,
			render: (row: Record<string, unknown>) => {
				const v = row.last_used_at as string | null | undefined;
				if (!v) return html`<span class="text-text-muted">-</span>`;
				return html`<span class="text-text-muted text-xs">${timeAgo(v)}</span>`;
			}
		},
		{
			key: 'fleet_version',
			label: m['agents.Fleet Version'](),
			render: (row: Record<string, unknown>) => {
				const st = fleetStatus[row.agent_id as string];
				if (!st || (!st.version_normalized && !st.version)) {
					return html`<span class="text-text-muted">-</span>`;
				}
				const version = st.version_normalized || st.version;
				const belowMin = st.min_version_ok === false;
				const tip = escapeAttr(st.update_reason || '');
				return html`<span class="inline-flex items-center gap-1.5 flex-wrap">
					<span class="text-xs font-mono text-text" title="${tip}">${version}</span>
					<span class="text-[10px] px-1.5 py-0.5 rounded-full ${versionStateClass(st.version_state)}">${versionStateLabel(st.version_state)}</span>
					<span class="text-[10px] px-1.5 py-0.5 rounded-full ${belowMin ? 'bg-error/10 text-error' : 'hidden'}">${m['agents.Update Below Min']()}</span>
					<span class="text-[10px] px-1.5 py-0.5 rounded-full ${st.update_in_flight ? 'bg-accent/10 text-accent' : 'hidden'}">${m['agents.Update In Progress']()}</span>
				</span>`;
			}
		},
			{
				key: 'fleet_offset',
				label: m['agents.Fleet Offset'](),
				render: (row: Record<string, unknown>) => {
					const st = fleetStatus[row.agent_id as string];
					if (!st) return html`<span class="text-text-muted">-</span>`;
					const off = st.clock_offset_seconds;
					// >60s behind or ahead of the center clock → warn color.
					const cls = Math.abs(off) > 60 ? 'text-warning' : 'text-text-muted';
					const sign = off >= 0 ? '+' : '';
					// Calibrated SNTP offset (#749) refines the heuristic when the
					// agent's pool query landed (nonzero).
					const sntp = (st as { sntp_offset_ms?: number }).sntp_offset_ms ?? 0;
					const sntpLabel = `${sntp >= 0 ? '+' : ''}${(Math.round(sntp * 10) / 10).toFixed(1)}ms`;
					// The two spans live in ONE template with the conditionality
					// driven by plain interpolation. Building the SNTP fragment with a
					// second html`` call and interpolating that would escape its tags
					// a second time (html() escapes every interpolation; its output is
					// an ordinary string) and the cell would show the literal
					// `<span class="text-text-muted">` — the reported bug.
					return html`<span class="text-xs font-mono ${cls}">${sign}${off.toFixed(0)}s</span><span
						class="text-text-muted">${sntp !== 0 ? ` · SNTP ${sntpLabel}` : ''}</span>`;
				}
			},
		{
			key: 'fleet_uptime',
			label: m['agents.Fleet Uptime'](),
			render: (row: Record<string, unknown>) => {
				const st = fleetStatus[row.agent_id as string];
				return html`<span class="text-xs font-mono ${st ? 'text-text-muted' : 'text-text-muted'}">${st ? timeAgo(st.last_report_at) : '-'}</span>`;
			}
		},
		{
			key: 'created_at',
			label: m['agents.Created At'](),
			sortable: true,
			render: (row: Record<string, unknown>) =>
				html`<span class="text-text-muted text-xs">${formatTime(row.created_at as string)}</span>`
		},
		{
			key: 'actions',
			label: m['common.Actions'](),
			interactive: true
		}
	]);

	// --- Command status helper ---
	function commandStatusBadge(status: string): { label: string; cls: string } {
		switch (status) {
			case 'pending': return { label: m['agents.Pending'](), cls: 'bg-warning/10 text-warning' };
			case 'acknowledged': return { label: m['agents.Acknowledged'](), cls: 'bg-accent/10 text-accent' };
			case 'done': return { label: m['agents.Done'](), cls: 'bg-success/10 text-success' };
			case 'failed': return { label: m['agents.Failed'](), cls: 'bg-error/10 text-error' };
			default: return { label: status, cls: 'bg-surface text-text-muted border border-border' };
		}
	}

	function prettyJson(raw: string | null | undefined): string {
		if (!raw) return '';
		try {
			return JSON.stringify(JSON.parse(raw), null, 2);
		} catch {
			return raw;
		}
	}

	// --- Command history columns ---
	const commandColumns = $derived([
		{
			key: '_expand',
			label: '',
			sortable: false,
			interactive: true
		},
		{
			key: 'agent_id',
			label: m['agents.Agent ID'](),
			sortable: true,
			render: (row: Record<string, unknown>) =>
				html`<span class="font-mono text-xs text-text">${row.agent_id}</span>`
		},
		{
			key: 'command',
			label: m['agents.Command'](),
			render: (row: Record<string, unknown>) =>
				html`<span class="font-mono text-xs text-text">${row.command}</span>`
		},
		{
			key: 'status',
			label: m['agents.Status'](),
			sortable: true,
			render: (row: Record<string, unknown>) => {
				const s = commandStatusBadge(String(row.status));
				return html`<span class="text-xs px-2 py-0.5 rounded-full font-mono ${s.cls}">${s.label}</span>`;
			}
		},
		{
			key: 'created_at',
			label: m['agents.Created'](),
			sortable: true,
			render: (row: Record<string, unknown>) =>
				html`<span class="text-text-muted text-xs">${formatTime(row.created_at as string)}</span>`
		},
		{
			key: 'acknowledged_at',
			label: m['agents.Acknowledged'](),
			render: (row: Record<string, unknown>) => {
				const v = row.acknowledged_at as string | null | undefined;
				return html`<span class="text-text-muted text-xs">${v ? formatTime(v) : '-'}</span>`;
			}
		}
	]);
</script>

{#if !$auth.token}
	<div class="p-6 text-center text-text-muted">
		<p>{m["errors.Unauthorized Desc"]()}</p>
		<a href="/login" class="text-primary hover:underline text-sm mt-2 inline-block">{m["navigation.Login"]()}</a>
	</div>
{:else if !isAdmin}
	<div class="p-6 text-center text-text-muted">
		<p>{m["errors.Forbidden Desc"]()}</p>
	</div>
{:else}
<div class="p-6">
	<!-- Tab says "Collectors"; only the create action stays. -->
	<div class="flex items-center justify-end mb-5">
		<button onclick={openCreate} class="btn btn-primary">
			+ {m['agents.Create Token']()}
		</button>
	</div>

	<FleetCompatibilityPanel />
	<AgentUpdatePanel onchanged={fetchFleetStatus} />

	<!-- Error -->
	{#if error}
		<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error">
			{error}
		</div>
	{/if}

	<!-- Content -->
	{#if loading}
		<PageSkeleton type="table" />
	{:else if tokens.length === 0}
		<EmptyState
			icon={BotIcon}
			title={m['agents.No Tokens']()}
			description={m['agents.No Tokens Desc']()}
			actionLabel={m['agents.Create Token']()}
			onAction={openCreate}
		/>
	{:else}
		<div class="bg-surface border border-border rounded-lg p-4">
				<DataTable
					{columns}
					rows={tokens as unknown as Record<string, unknown>[]}
					searchPlaceholder={(m['common.Search']()) + '...'}
					searchableKeys={['agent_id', 'name']}
					emptyTitle={m['agents.No Tokens']()}
				>
					{#snippet cell(row, col)}
						{#if col.key === 'actions'}
							{const token = $derived(tokens.find((t) => t.id === row.id))}
							{#if token}
								{const isRevoked = $derived(!!token.revoked_at)}
								{const st = $derived(fleetStatus[String(token.agent_id)])}
								{#if !isRevoked}
									<div class="flex items-center gap-1.5 flex-wrap">
										<button
											onclick={() => openScan(String(token.agent_id))}
											class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors"
										>{m['agents.Trigger Scan']()}</button>
										{#if isAdmin}
											<button
												onclick={() => sendOpsCommand(String(token.agent_id), 'logs-tail')}
												class="text-xs px-2 py-1 rounded text-accent hover:bg-accent/10 transition-colors"
												title={m['agents.Logs Tail Hint']()}
											>{m['agents.Logs Tail']()}</button>
											<button
												onclick={() => sendOpsCommand(String(token.agent_id), 'config-reload')}
												class="text-xs px-2 py-1 rounded text-accent hover:bg-accent/10 transition-colors"
											>{m['agents.Config Reload']()}</button>
											<button
												onclick={() => sendOpsCommand(String(token.agent_id), 'restart')}
												class="text-xs px-2 py-1 rounded text-warning hover:bg-warning/10 transition-colors"
											>{m['agents.Restart']()}</button>
											{#if st?.update_capable && hasCommand(st, 'agent-update')}
												<button
													onclick={() => askAgentUpdate(String(token.agent_id), 'update', st?.version_normalized || st?.version || '')}
													disabled={st?.update_in_flight}
													class="text-xs px-2 py-1 rounded text-primary hover:bg-primary/10 transition-colors disabled:opacity-40"
													title={st?.update_reason || ''}
												>{m['agents.Upgrade']()}</button>
											{/if}
											{#if st?.update_capable && hasCommand(st, 'agent-rollback')}
												<button
													onclick={() => askAgentUpdate(String(token.agent_id), 'rollback', '')}
													disabled={st?.update_in_flight}
													class="text-xs px-2 py-1 rounded text-text-muted hover:bg-surface-2 transition-colors disabled:opacity-40"
												>{m['agents.Rollback']()}</button>
											{/if}
										{/if}
										<button
											onclick={() => openRevoke(token)}
											class="text-xs px-2 py-1 rounded text-error hover:bg-error/10 transition-colors"
										>{m['agents.Revoke']()}</button>
									</div>
								{/if}
							{/if}
						{/if}
					{/snippet}
				</DataTable>
			</div>
		{/if}

		<!-- Command History (center → agent command queue) -->
		<div class="mt-8">
			<div class="flex items-center justify-between mb-4">
				<h3 class="text-lg font-semibold text-text">
					{m['agents.Command History']()}
					<span class="text-text-muted font-normal text-sm">({commandsTotal})</span>
				</h3>
				<button
					onclick={fetchCommands}
					class="px-3 py-1.5 border border-border text-text-muted rounded-lg
						hover:border-primary hover:text-primary transition-colors text-xs"
				>
					{m["dashboard.Refresh"]()}
				</button>
			</div>

			{#if commands.length === 0 && !commandsLoading}
				<div class="bg-surface border border-border rounded-lg p-4 text-center">
					<p class="text-sm text-text-muted">{m['agents.No Commands']()}</p>
				</div>
			{:else}
				<div class="bg-surface border border-border rounded-lg p-4">
						<DataTable
							columns={commandColumns}
							rows={commands as unknown as Record<string, unknown>[]}
							searchableKeys={['agent_id', 'command', 'status']}
							emptyTitle={m['agents.No Commands']()}
							expandedRowId={commandsExpandedId ?? undefined}
						>
							{#snippet cell(row, col)}
								{#if col.key === '_expand'}
									{const id = $derived(row.id as number)}
									{const isOpen = $derived(commandsExpandedId === id)}
									<button
										onclick={() => { commandsExpandedId = commandsExpandedId === id ? null : id; }}
										class="p-1 rounded hover:bg-primary/10 transition-colors text-text-muted"
										aria-label={isOpen ? m['common.Collapse']() : m['common.Expand']()}
										aria-expanded={isOpen}
									>
										<svg class="w-3.5 h-3.5 transition-transform duration-200 {isOpen ? 'rotate-90' : ''}" fill="none" stroke="currentColor" viewBox="0 0 24 24">
											<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7" />
										</svg>
									</button>
								{/if}
							{/snippet}
							{#snippet expandedContent(row)}
								{const cmd = $derived(commands.find((c) => c.id === row.id))}
								<div class="border-t border-border bg-bg/40 px-6 py-4 space-y-3">
									{#if cmd?.payload}
										<div>
											<span class="text-[10px] text-text-muted uppercase tracking-wide">{m['agents.Payload']()}</span>
											<pre class="text-xs text-text bg-bg/50 border border-border rounded p-2 mt-1 overflow-x-auto whitespace-pre-wrap break-all max-h-40">{prettyJson(cmd.payload)}</pre>
										</div>
									{/if}
									{#if cmd?.result}
										<div>
											<span class="text-[10px] text-text-muted uppercase tracking-wide">{m['agents.Result']()}</span>
											<pre class="text-xs text-text bg-bg/50 border border-border rounded p-2 mt-1 overflow-x-auto whitespace-pre-wrap break-all max-h-40">{prettyJson(cmd.result)}</pre>
										</div>
									{/if}
								</div>
							{/snippet}
								</DataTable>
								{#if commandsTotal > commandsLimit}
									<div class="mt-4">
										<Pagination
											total={commandsTotal}
											limit={commandsLimit}
											offset={commandsOffset}
											onPageChange={handleCommandsPage}
										/>
									</div>
								{/if}
						</div>
					{/if}
			</div>
	</div>
{/if}

<!-- Create Token Modal -->
<Modal
	bind:open={createModalOpen}
	title={m['agents.Create Token']()}
	onClose={resetForm}
	confirmDiscard={confirmTokenDiscard}
	discardTitle={m['agents.Token Discard Title']()}
	discardMessage={m['agents.Token Discard Message']()}
>
	{#if createdToken}
		<!-- One-time token display view (after successful creation) -->
		<div class="space-y-4">
			<div class="px-4 py-3 bg-warning/10 border border-warning/30 rounded-lg text-sm text-warning">
				⚠️ {m['agents.Token Warning']()}
			</div>
			<div>
				<label for="fld-created-token" class="block text-xs text-text-muted mb-1">Token</label>
				<div class="flex gap-2">
					<input id="fld-created-token" readonly value={createdToken} class="input font-mono text-xs" />
					<button onclick={copyToken} class="btn btn-secondary whitespace-nowrap">
						{m['agents.Copy Token']()}
					</button>
				</div>
			</div>
			<div class="flex gap-3 pt-2">
				<button
					type="button"
					onclick={() => { createModalOpen = false; resetForm(); }}
					class="btn btn-primary"
				>
					{m['common.Close']()}
				</button>
			</div>
		</div>
	{:else}
		<!-- Create form view -->
		<form onsubmit={handleSubmit} class="space-y-4">
			<!-- Agent ID -->
			<div>
				<label class="block text-xs text-text-muted mb-1" for="fld-src-routes--network--agents--page-svelte-1">{m['agents.Agent ID']()} *</label>
				<input id="fld-src-routes--network--agents--page-svelte-1" bind:value={formAgentId} required placeholder={m['agents.Agent ID Placeholder']()}
					onblur={() => {
						const r = validateField(agentTokenSchema, 'agent_id', formAgentId);
						fieldErrors = r.valid
							? (() => { const { agent_id: _, ...rest } = fieldErrors; return rest; })()
							: { ...fieldErrors, agent_id: r.error ?? '' };
					}}
					class="input {fieldErrors.agent_id ? '!border-error' : ''}" />
				{#if fieldErrors.agent_id}
					<p class="mt-1 text-xs text-error">{fieldErrors.agent_id}</p>
				{/if}
			</div>

			<!-- Network -->
			<div>
				<label class="block text-xs text-text-muted mb-1" for="fld-src-routes--network--agents--page-svelte-2">{m['agents.Network']()} *</label>
				<select id="fld-src-routes--network--agents--page-svelte-2" bind:value={formNetworkId} required
					onblur={() => {
						const r = validateField(agentTokenSchema, 'network_id', Number(formNetworkId));
						fieldErrors = r.valid
							? (() => { const { network_id: _, ...rest } = fieldErrors; return rest; })()
							: { ...fieldErrors, network_id: r.error ?? '' };
					}}
					class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text focus:border-primary focus:outline-none {fieldErrors.network_id ? '!border-error' : ''}">
					<option value="">{m['devices.All Networks']()}</option>
					{#each networks as net}
						<option value={String(net.id)}>{net.name}{net.cidr ? ` (${net.cidr})` : ''}</option>
					{/each}
				</select>
				{#if fieldErrors.network_id}
					<p class="mt-1 text-xs text-error">{fieldErrors.network_id}</p>
				{/if}
				{#if networks.length > 1}
					<p class="mt-3 text-xs text-text-muted">{m['agents.Extra Networks']()}</p>
					<p class="text-[11px] text-text-muted opacity-80">{m['agents.Extra Networks Desc']()}</p>
					<div class="mt-2 flex flex-wrap gap-2">
						{#each networks as net}
							{#if String(net.id) !== formNetworkId}
								<label class="inline-flex items-center gap-1.5 text-xs text-text cursor-pointer">
									<input type="checkbox" checked={formExtraNetworkIds.includes(String(net.id))}
										onchange={() => {
											formExtraNetworkIds = formExtraNetworkIds.includes(String(net.id))
												? formExtraNetworkIds.filter((v) => v !== String(net.id))
												: [...formExtraNetworkIds, String(net.id)];
										}}
										class="checkbox" />
									{net.name}
								</label>
							{/if}
						{/each}
					</div>
				{/if}
			</div>

			<!-- Name (optional) -->
			<div>
				<label class="block text-xs text-text-muted mb-1" for="fld-src-routes--network--agents--page-svelte-3">{m['agents.Name']()}</label>
				<input id="fld-src-routes--network--agents--page-svelte-3" bind:value={formName} placeholder={m['agents.Agent Name Placeholder']()} class="input" />
			</div>

			<!-- Actions -->
			<div class="flex gap-3 pt-2">
				<LoadingButton type="submit" loading={formLoading} variant="primary" label={m['common.Save']()} />
				<button type="button" onclick={() => { createModalOpen = false; resetForm(); }} class="btn btn-secondary">
					{m['common.Cancel']()}
				</button>
			</div>
		</form>
	{/if}
</Modal>

<!-- Revoke ConfirmDialog -->
<ConfirmDialog
	bind:open={revokeDialogOpen}
	title={m['agents.Revoke']()}
	message={revokeTarget ? (m['agents.Revoke Confirm']()) : ''}
	confirmLabel={m['agents.Revoke']()}
	confirmVariant="danger"
	onConfirm={confirmRevoke}
	onCancel={() => { revokeTarget = null; }}
/>

<!-- Remote-ops confirm (restart / config-reload) -->
<ConfirmDialog
	bind:open={opsConfirmOpen}
	title={m['agents.Ops Confirm Title']()}
	message={m['agents.Ops Confirm Message']({ command: opsConfirmCommand, agentId: opsConfirmAgent })}
	confirmLabel={m['common.Confirm']()}
	confirmVariant="danger"
	onConfirm={() => { enqueueOps(opsConfirmAgent, opsConfirmCommand); }}
	onCancel={() => { opsConfirmAgent = ''; opsConfirmCommand = ''; }}
/>

<!-- Agent update / rollback confirm -->
<ConfirmDialog
	bind:open={updateConfirmOpen}
	title={m['agents.Update Confirm Title']()}
	message={updateConfirmMessage}
	confirmLabel={m['common.Confirm']()}
	confirmVariant="danger"
	onConfirm={confirmAgentUpdate}
	onCancel={() => { updateConfirmAgent = ''; }}
/>

<!-- Trigger Scan Modal -->
<Modal bind:open={scanModalOpen} title={`${m['agents.Trigger Scan']()}: ${scanAgentId}`}>
	<form onsubmit={handleScanSubmit} class="space-y-4">
		<!-- Targets -->
		<div>
			<label class="block text-xs text-text-muted mb-1" for="fld-src-routes--network--agents--page-svelte-4">{m['agents.Scan Targets']()} *</label>
			<input id="fld-src-routes--network--agents--page-svelte-4"
				bind:value={scanTargets}
				required
				placeholder={m['agents.Scan Targets Placeholder']()}
				onblur={validateScanTargets}
				class="input {scanTargetsError ? '!border-error' : ''}"
			/>
			{#if scanTargetsError}
				<p class="text-error text-xs mt-1">{scanTargetsError}</p>
			{/if}
		</div>

		<!-- Timeout -->
		<div>
			<label class="block text-xs text-text-muted mb-1" for="fld-src-routes--network--agents--page-svelte-5">{m['agents.Timeout']()}</label>
			<input id="fld-src-routes--network--agents--page-svelte-5" type="number" bind:value={scanTimeout} min="10" max="600" class="input" />
		</div>

		<!-- Actions -->
		<div class="flex gap-3 pt-2">
			<LoadingButton type="submit" loading={scanLoading} variant="primary" label={m['agents.Trigger Scan']()} />
			<button type="button" onclick={() => { scanModalOpen = false; }} class="btn btn-secondary">
				{m['common.Cancel']()}
			</button>
		</div>
	</form>
</Modal>
