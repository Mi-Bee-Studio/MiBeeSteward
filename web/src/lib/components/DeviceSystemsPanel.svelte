<!--
  SPDX-License-Identifier: AGPL-3.0-or-later
  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. See LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate. See
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { m } from '#lib/i18n-paraglide.ts';
	import { Monitor } from '@lucide/svelte';
	import EmptyState from '#lib/components/EmptyState.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import Pagination from '#lib/components/Pagination.svelte';
	import SystemCard from '#lib/components/SystemCard.svelte';
	import type { System } from '#lib/types/index.ts';

	let {
		categoryFilter = $bindable(''),
		total, limit, offset, error, loading, systems,
		onFilterChange, onCreate, onEdit, onDelete, onPageChange
	}: {
		categoryFilter?: string;
		total: number;
		limit: number;
		offset: number;
		error: string;
		loading: boolean;
		systems: System[];
		onFilterChange: () => void;
		onCreate: () => void;
		onEdit: (system: System) => void;
		onDelete: (system: System) => void;
		onPageChange: (offset: number) => void;
	} = $props();
</script>

<div class="flex items-center justify-between mb-4 mt-8">
	<h3 class="text-lg font-semibold text-text">
		{m['systems.Systems']()} <span class="text-muted font-normal text-sm">({total})</span>
	</h3>
	<div class="flex gap-3">
		<select bind:value={categoryFilter} onchange={onFilterChange} class="input">
			<option value="">{m['systems.All Categories']()}</option>
			<option value="web_app">{m['systems.Web Application']()}</option>
			<option value="database">{m['systems.Database']()}</option>
			<option value="middleware">{m['systems.Middleware']()}</option>
			<option value="custom">{m['systems.Custom']()}</option>
		</select>
		<button onclick={onCreate} class="btn btn-primary">+ {m['systems.Create System']()}</button>
	</div>
</div>

{#if error}
	<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error" aria-live="polite">
		{error}
	</div>
{/if}

{#if loading}
	<PageSkeleton type="table" />
{:else if systems.length === 0}
	<EmptyState icon={Monitor} title={m['systems.No Systems']()} description={m['systems.No Systems Desc']()} />
{:else}
	<div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
		{#each systems as system (system.id)}
			<SystemCard {system} onEdit={() => onEdit(system)} onDelete={() => onDelete(system)} />
		{/each}
	</div>
	<Pagination {total} {limit} {offset} {onPageChange} />
{/if}