<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import '../lib/styles/themes.css';
	import { auth } from '#lib/stores/auth.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { probeDemoMode } from '#lib/stores/demo.ts';
	import { ensurePasswordPolicyLoaded } from '#lib/stores/passwordPolicy.ts';
	import { serverVersion, loadServerVersion } from '#lib/stores/serverVersion.ts';
	import { m } from '#lib/i18n-paraglide.ts';
	import ThemeToggle from '#lib/components/ThemeToggle.svelte';
	import LanguageSwitcher from '#lib/components/LanguageSwitcher.svelte';
	import NotificationBell from '#lib/components/NotificationBell.svelte';
	import logo from '#lib/assets/logo.svg';
	import Toast from '#lib/components/Toast.svelte';
	import GlobalSearch from '#lib/components/GlobalSearch.svelte';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import {
		LayoutDashboard,
		Server,
		Users,
		Settings,
		LogOut,
		Menu,
		X,
		Network,
		Activity,
		Search
	} from '@lucide/svelte';
	import type { Component, Snippet } from 'svelte';

	let { children }: { children: Snippet } = $props();

	let sidebarOpen = $state(false);
	let searchOpen = $state(false);

	// /login renders standalone: no sidebar, no hamburger. An authenticated
	// user landing there is bounced to /dashboard by the page's onMount (#430);
	// gating the sidebar here removes the mixed login-form + sidebar layout in
	// the meantime.
	let isLoginPage = $derived(page.url.pathname === '/login');

	// Reactive auth gate: redirect to /login whenever the token disappears.
	// Unlike a one-shot onMount check, this catches in-tab logout (the user
	// clicks Logout here, or a 401 from any API call fires auth.logout()) the
	// instant the store updates: no need to wait for the next navigation to
	// hit a 401.
	$effect(() => {
		if (!$auth.token) {
			const path = window.location.pathname;
			if (path !== '/login') goto('/login');
		}
	});

	// Cross-tab sync: a `storage` event fires in OTHER tabs when this tab (or
	// another) writes/removes the `auth` localStorage key. Mirror the change
	// into this tab's auth store so the reactive gate above fires here too.
	// Demo-mode banner (#285): one public probe per page load.
	let isDemo = $state(false);
	let demoWiping = $state(false);
	onMount(() => {
		probeDemoMode().then((on) => (isDemo = on));
		// Effective password policy (#332): client-side password validation and
		// hint text must follow auth.password_policy, not hardcoded defaults.
		ensurePasswordPolicyLoaded();
		// Running build version for the sidebar footer (public /health; once
		// per session — the login page shares the same store).
		loadServerVersion();
	});

	async function wipeDemoData() {
		demoWiping = true;
		try {
			const csrf = (document.cookie.match(/(?:^|;\s*)csrf_token=([^;]*)/) || [])[1] || '';
			const res = await fetch('/api/v1/demo/wipe', {
				method: 'POST',
				credentials: 'include',
				headers: { 'X-CSRF-Token': csrf }
			});
			if (res.ok) {
				addToast('success', m['demo.Wiped']());
				setTimeout(() => location.reload(), 800);
			} else {
				addToast('error', m['demo.Wipe Failed']());
			}
		} catch {
			addToast('error', m['demo.Wipe Failed']());
		} finally {
			demoWiping = false;
		}
	}

	// (storage events do NOT fire in the tab that made the change: that path
	// is already covered by the in-tab store update + $effect above.)
	onMount(() => {
		const onStorage = (e: StorageEvent) => {
			if (e.key !== 'auth') return;
			try {
				const parsed = e.newValue ? JSON.parse(e.newValue) : null;
				if (parsed?.token && parsed.user) {
					auth.login(parsed.user, parsed.token);
				} else {
					auth.logout();
				}
			} catch {
				// Malformed payload: ignore; the reactive gate handles a missing token.
			}
		};
		window.addEventListener('storage', onStorage);
		return () => window.removeEventListener('storage', onStorage);
	});


	function handleLogout() {
		auth.logout();
		goto('/login');
	}

	// Sidebar = PLACES, not features (2026-11 IA rework, prototype-approved).
	//
	// The old nav was three groups of capability names — 13 entries, and every
	// new capability added a 14th. That is why it read as bloated: it was
	// organized by what the software can do, not by where a person goes to do
	// their job. The five entries below are places; capabilities live inside
	// each place as tabs (see the (assets)/(network)/(admin) layouts). A new
	// feature now becomes a tab and the sidebar stays five rows.
	//
	// /topology and /discovery remain redirect stubs (topology is a view
	// toggle in /devices; discovery is a scan-center tab).
	interface NavItem { path: string; label: string; icon: Component; also?: string[] }
	interface NavGroup { labelKey: string; items: NavItem[] }

	const navGroups: NavGroup[] = [
		{
			labelKey: 'navigation.Group Main',
			items: [
				{ path: '/dashboard', label: m['navigation.Place Overview'](), icon: LayoutDashboard },
				// One entry covers devices + changes + archive + fingerprints +
				// documents + the scan center, which were six sidebar rows.
				{
					path: '/devices',
					label: m['navigation.Place Assets'](),
					icon: Server,
					also: ['/changes', '/archive', '/fingerprints', '/documents', '/exports']
				},
				// One entry covers network-center + networks + agents.
				{
					path: '/network-center',
					label: m['navigation.Place Networks'](),
					icon: Network,
					also: ['/networks', '/agents']
				},
				{ path: '/probes', label: m['navigation.Place Observation'](), icon: Activity }
			]
		},
		{
			labelKey: 'navigation.Group Admin',
			items: [
				// One entry covers users + audit + the whole settings centre.
				{
					path: '/users',
					label: m['navigation.Place Admin'](),
					icon: Settings,
					also: ['/audit', '/settings']
				}
			]
		}
	];

	// Non-admins don't see the Administration place at all: users and audit are
	// admin surfaces, and the self-service settings page stays reachable from
	// the footer link below (it is profile/security, not admin infra).
	const visibleGroups = $derived(
		navGroups
			.map((g) =>
				g.labelKey === 'navigation.Group Admin'
					? { ...g, items: g.items.filter(() => $auth.user?.role === 'admin') }
					: g
			)
			.filter((g) => g.items.length > 0)
	);

	/**
	 * A place stays highlighted for every route it owns, not just its landing
	 * page: /settings is inside 系统管理, /archive inside 资产, and so on. Without
	 * this, opening any sub-page would blank the sidebar's active marker and
	 * the user loses their location.
	 */
	function isNavActive(item: NavItem): boolean {
		const pathname = page.url.pathname;
		const owns = (p: string) => pathname === p || pathname.startsWith(p + '/');
		if (owns(item.path)) return true;
		return (item.also ?? []).some(owns);
	}

	// Global keyboard shortcuts
	$effect(() => {
		function handleKeydown(e: KeyboardEvent) {
			const target = e.target as HTMLElement;
			// Don't intercept when typing in inputs
			if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement || target instanceof HTMLSelectElement) return;

			// Escape is owned by the open Modal itself (#582): it registers a
			// document-capture listener while open, covering every focus and
			// dispatch shape. The old branch here (querySelector a backdrop and
			// click its X) only patched the focus-outside case and could never
			// see non-bubbling synthetic keydowns — both halves now live in the
			// component with the closable/confirmDiscard guards intact.

			if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
				e.preventDefault();
				searchOpen = !searchOpen;
				return;
			}

			if (e.key === '/') {
				e.preventDefault();
				// Focus the search input on table pages. Use an explicit
				// data-search-shortcut attribute rather than a placeholder
				// substring match, which broke the moment a new search box was
				// added without "earch"/"搜索" in its placeholder.
				const searchInput = document.querySelector<HTMLInputElement>('[data-search-shortcut]');
				searchInput?.focus();
			}
		}

		window.addEventListener('keydown', handleKeydown);
		return () => window.removeEventListener('keydown', handleKeydown);
	});
</script>

<!-- Skip to content: accessibility -->
<a
	href="#main-content"
	class="sr-only focus:not-sr-only focus:fixed focus:top-4 focus:left-1/2 focus:-translate-x-1/2 focus:z-[100]
		focus:px-4 focus:py-2 focus:bg-primary focus:text-text-inverse focus:rounded-lg
		focus:shadow-lg focus:outline-none focus:ring-2 focus:ring-primary"
>
	{m['navigation.Skip to Content']()}
</a>

<div class="flex h-screen overflow-hidden relative">
{#if $auth.token && !isLoginPage}
	<!-- Mobile hamburger button -->
	<button
		onclick={() => sidebarOpen = !sidebarOpen}
		class="btn-icon fixed top-4 left-4 z-50 md:hidden bg-surface border border-border"
		aria-label={m['navigation.Toggle Sidebar']()}
	>
		{#if sidebarOpen}
			<X class="w-5 h-5" />
		{:else}
			<Menu class="w-5 h-5" />
		{/if}
	</button>

	<!-- Mobile backdrop -->
	{#if sidebarOpen}
		<div
			class="fixed inset-0 z-30 md:hidden"
			style="background: var(--overlay-scrim); backdrop-filter: blur(2px);"
			onclick={() => sidebarOpen = false}
			role="presentation"
		></div>
	{/if}

	<!-- Sidebar -->
	<aside
		class="w-64 bg-surface border-r border-border flex flex-col shrink-0
			fixed inset-y-0 left-0 z-40
			md:static md:z-auto
			transition-transform duration-200 ease-in-out
			{sidebarOpen ? 'translate-x-0' : '-translate-x-full'}
			md:translate-x-0"
	>
		<div class="p-4 border-b border-border">
			<div class="flex items-center gap-3">
				<img src={logo} alt={m['navigation.Brand Logo Alt']()} class="w-9 h-9 shrink-0" />
				<div>
					<h1 class="text-xl font-bold text-primary tracking-tight leading-tight">MiBee Steward</h1>
					<p class="text-xs text-muted">{m['navigation.Brand Subtitle']()}</p>
				</div>
			</div>
		</div>
		<nav class="flex-1 p-2 overflow-y-auto">
			{#each visibleGroups as group, gi (group.labelKey)}
				{#if gi > 0}
					<div class="my-2 mx-3 border-t border-border"></div>
				{/if}
				<p class="nav-group-label">{(m[group.labelKey as keyof typeof m] as () => string)()}</p>
				{#each group.items as item (item.path)}
					{const active = $derived(isNavActive(item))}
					<a
						href={item.path}
						class="flex items-center gap-3 px-3 py-2.5 rounded-md mb-0.5 text-sm transition-colors
							{active
								? 'bg-primary/10 text-primary font-medium border-l-2 border-primary'
								: 'text-muted hover:bg-surface-2 hover:text-text border-l-2 border-transparent'}"
						aria-current={active ? 'page' : undefined}
					>
						<item.icon class="w-[18px] h-[18px] shrink-0" />
						<span>{item.label}</span>
					</a>
				{/each}
			{/each}
		</nav>
		<div class="p-3 border-t border-border space-y-2">
			{#if $auth.token}
				<button
					type="button"
					onclick={() => (searchOpen = true)}
					class="w-full flex items-center gap-2 px-2.5 py-2 rounded-md border border-border text-xs text-muted hover:text-text hover:bg-surface-2 transition-colors"
					aria-label={m['navigation.Global Search']()}
				>
					<Search class="w-3.5 h-3.5 shrink-0" />
					<span class="flex-1 text-left truncate">{m['navigation.Global Search']()}</span>
					<kbd class="text-[10px] px-1 rounded bg-border/60 font-mono">Ctrl K</kbd>
				</button>
			{/if}
			<div class="flex items-center justify-between gap-1">
				<div class="flex items-center gap-1">
					<LanguageSwitcher />
					<ThemeToggle />
				</div>
				<NotificationBell />
			</div>
			{#if $auth.token}
				<!-- Settings lives as a tab inside the 系统管理 place, which is
				     admin-only. Non-admins never see that place, so for them this
				     footer link is the only route to profile/password/2FA/theme —
				     rendering it for admins too would duplicate a visible entry. -->
				{#if $auth.user?.role !== 'admin'}
					<a
						href="/settings"
						class="flex items-center gap-1.5 px-1 pt-2 pb-1 text-xs transition-colors
							{page.url.pathname.startsWith('/settings')
							? 'text-primary font-medium'
							: 'text-muted hover:text-text'}"
					>
						<Settings class="w-3.5 h-3.5" />
						{m['navigation.Settings']()}
					</a>
				{/if}
				<div class="flex items-center justify-between pt-1">
					<span class="text-xs text-muted truncate flex items-center gap-1.5">
						<Users class="w-3.5 h-3.5" />
						{$auth.user?.username || '...'}
					</span>
					<button
						onclick={handleLogout}
						class="flex items-center gap-1 text-xs text-muted hover:text-error transition-colors"
					>
						<LogOut class="w-3.5 h-3.5" />
						{m['navigation.Logout']()}
					</button>
				</div>
			{:else}
				<a href="/login" class="flex items-center gap-2 text-sm text-muted hover:text-primary transition-colors">
					<Users class="w-4 h-4" />
					<span>{m['navigation.Login']()}</span>
				</a>
			{/if}
			{#if $serverVersion}
				<!-- Running build, from the public /health endpoint: the deployed
				     version must be identifiable from the UI alone (not only via
				     CLI or the LuCI entry on router installs). -->
				<div class="pt-1 text-center text-[10px] text-muted/70 truncate">
					MiBee Steward {$serverVersion}
				</div>
			{/if}
		</div>
	</aside>
{/if}

	<!-- Demo-mode banner (#285): fictional data on RFC 5737 documentation
	     ranges; wipe to start inventorying a real network. Fixed to the
	     bottom edge and pointer-transparent except the button (#566): as a
	     flex child of the shell it stretched into a full-height column that
	     crushed the dashboard at 1280 and left a dead strip intercepting
	     pointer events at every width. -->
	{#if isDemo}
		<div
			class="fixed bottom-0 inset-x-0 z-40 flex items-center justify-center gap-3 px-4 py-1.5
				bg-warning/15 border-t border-warning/40 text-xs text-warning pointer-events-none"
			>
			<span>{m['demo.Banner']()}</span>
			<button
				type="button"
				onclick={wipeDemoData}
				disabled={demoWiping}
				class="px-2 py-0.5 rounded font-medium bg-warning/20 hover:bg-warning/30 transition-colors disabled:opacity-50 pointer-events-auto"
			>{demoWiping ? '…' : m['demo.Wipe']()}</button>
		</div>
	{/if}

	<!-- Main content: reserve the fixed banner strip at the bottom in demo
	     mode so scrolled content can rest behind it instead of under it. -->
	<main
		id="main-content"
		class="flex-1 overflow-auto {$auth.token ? 'pt-14 md:pt-0' : ''} {isDemo ? 'pb-9' : ''}"
	>
		{@render children()}
	</main>
</div>

<Toast />
<GlobalSearch bind:open={searchOpen} />

<style>
	/* Section label for grouped nav (Core / Library / Administration).
	 * Visually subdued so the items remain the focus, but present so the
	 * grouping is legible: especially the admin/normal split. */
	.nav-group-label {
		padding: 0.625rem 0.75rem 0.25rem;
		font-size: 0.6875rem;
		font-weight: 600;
		text-transform: uppercase;
		letter-spacing: 0.05em;
		color: var(--color-text-muted);
		opacity: 0.7;
	}
	/* First group has no top label padding (the header above already has padding). */
	.nav-group-label:first-child {
		padding-top: 0.25rem;
	}
</style>
