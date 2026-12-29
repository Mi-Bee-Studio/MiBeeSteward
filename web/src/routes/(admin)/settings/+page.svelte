<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. A commercial license is available for use cases
  the AGPL does not accommodate; see the main repository's LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { api } from '#lib/api/client.ts';
	import { auth, type AuthUser } from '#lib/stores/auth.ts';
	import { addToast } from '#lib/stores/toast.ts';
	import { getErrorMessage } from '#lib/utils/error.ts';
	import { settingsSchema, profileSchema, validateField, validateForm } from '#lib/utils/validation.ts';
	import { m, getLocale, setLocale } from '#lib/i18n-paraglide.ts';
	import { onMount, onDestroy, tick } from 'svelte';
	import { Sun, Moon, Copy, Check } from '@lucide/svelte';
	import QRCode from 'qrcode';
	import Modal from '#lib/components/Modal.svelte';
	import LoadingButton from '#lib/components/LoadingButton.svelte';
	import PageSkeleton from '#lib/components/PageSkeleton.svelte';
	import AccordionSection from '#lib/components/settings/AccordionSection.svelte';
	import NotificationSettings from '#lib/components/settings/NotificationSettings.svelte';
	import SnmpCredentialsSettings from '#lib/components/settings/SnmpCredentialsSettings.svelte';
	import FingerprintSettings from '#lib/components/settings/FingerprintSettings.svelte';
	import SecuritySettings from '#lib/components/settings/SecuritySettings.svelte';
	import AIPrivacySettings from '#lib/components/settings/AIPrivacySettings.svelte';
	import ProbeSettings from '#lib/components/settings/ProbeSettings.svelte';
	import MetricsSourceSettings from '#lib/components/settings/MetricsSourceSettings.svelte';
	import ExportCenterSettings from '#lib/components/settings/ExportCenterSettings.svelte';

	// Accordion: one section open at a time — opening a section collapses the
	// others; content renders in place (no navigation to sub-pages). Section
	// ids double as URL-hash deep-link targets (/settings#fingerprints), which
	// the former sub-routes redirect to.
	type SectionId =
		| 'profile'
		| 'password'
		| 'appearance'
		| '2fa'
		| 'notifications'
		| 'snmp'
		| 'tags'
		| 'fingerprints'
		| 'security'
		| 'ai-privacy'
		| 'probes'
		| 'metrics-source'
		| 'exports'
		| 'language';
	const SECTION_IDS: SectionId[] = [
		'profile',
		'password',
		'appearance',
		'2fa',
		'notifications',
		'snmp',
		'tags',
		'fingerprints',
		'security',
		'ai-privacy',
		'probes',
		'metrics-source',
		'exports',
		'language'
	];
	let openSection = $state<SectionId | null>('profile');

	function toggleSection(id: SectionId) {
		openSection = openSection === id ? null : id;
		if (openSection === id) scrollToSection(id);
	}

	async function scrollToSection(id: SectionId) {
		await tick();
		// Optional call: scrollIntoView is missing in jsdom (tests) and in a
		// few embedded webviews; scrolling is a nicety, never a requirement.
		document.getElementById(`settings-${id}`)?.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
	}

	interface Profile {
		id: number;
		username: string;
		email: string;
		role: string;
	}

	let profile = $state<Profile | null>(null);
	let loading = $state(true);
	let error = $state('');

	// Profile form
	let email = $state('');
	let profileLoading = $state(false);
	let profileFieldErrors = $state<Record<string, string>>({});

	// Password form
	let currentPassword = $state('');
	let newPassword = $state('');
	let confirmPassword = $state('');
	let passwordLoading = $state(false);

	// Inline validation errors (blur-triggered)
	let fieldErrors = $state<Record<string, string>>({});
	// Track which fields have been blurred
	let touched = $state<Record<string, boolean>>({});

	// Language
	let lang = $state(getLocale());

	// Theme
	let theme = $state<'dark' | 'light'>('dark');

	// Auth is consumed directly via the $auth store (auto-subscribed in .svelte).

	// 2FA state
	let twoFAEnabled = $state(false);
	let twoFALoading = $state(false);
	let twoFASetupData = $state<{ secret: string; qr_url: string; backup_codes: string[] } | null>(null);
	let twoFAQRDataUrl = $state('');
	let twoFAVerifyCode = $state('');
	let twoFAVerifyLoading = $state(false);
	let twoFADisablePassword = $state('');
	let twoFADisableLoading = $state(false);
	let show2FADisableModal = $state(false);
	function detectTheme(): 'dark' | 'light' {
		const stored = localStorage.getItem('theme');
		if (stored === 'light' || stored === 'dark') return stored;
		return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
	}

	function applyTheme(t: 'dark' | 'light') {
		document.documentElement.setAttribute('data-theme', t);
		localStorage.setItem('theme', t);
		theme = t;
	}

onMount(() => {
    theme = detectTheme();
    applyTheme(theme);

    // Hash deep-link (/settings#fingerprints etc.) opens that section.
    const hashed = window.location.hash.slice(1) as SectionId;
    if (SECTION_IDS.includes(hashed)) {
        openSection = hashed;
        scrollToSection(hashed);
    }

    api.get<Profile>('/auth/profile')
        .then((res) => {
            profile = res;
            email = res.email || '';
            auth.setUser(res as AuthUser);
        })
        .catch((err: unknown) => {
            error = getErrorMessage(err);
        })
        .finally(() => {
            loading = false;
        });

    api.get<{ enabled: boolean }>('/auth/2fa/status')
        .then((res) => { twoFAEnabled = res.enabled; })
        .catch(() => {});
});

// Clear 2FA setup material (secret + QR + backup codes + verify input) when the
// page unmounts, so sensitive credentials don't linger in the JS heap after
// the user navigates away. Mirrors handleCancel2FASetup's clear logic (#72).
onDestroy(() => {
    twoFASetupData = null;
    twoFAQRDataUrl = '';
    twoFAVerifyCode = '';
});

	function handleFieldBlur(field: 'currentPassword' | 'newPassword' | 'confirmPassword') {
		touched[field] = true;
		let value: string;
		if (field === 'currentPassword') value = currentPassword;
		else if (field === 'newPassword') value = newPassword;
		else value = confirmPassword;

		// For confirmPassword, also check match against newPassword
		if (field === 'confirmPassword' && newPassword !== confirmPassword) {
			fieldErrors[field] = m['validation.Passwords Do Not Match']();
			return;
		}

		const result = validateField(settingsSchema, field, value);
		if (result.valid) {
			delete fieldErrors[field];
		} else {
			fieldErrors[field] = result.error ?? '';
		}
	}

	function validatePasswordForm(): boolean {
		const result = validateForm(settingsSchema, {
			currentPassword,
			newPassword,
			confirmPassword
		});
		if (result.valid) {
			fieldErrors = {};
			return true;
		}
		fieldErrors = result.errors;
		// Mark all touched
		touched = { currentPassword: true, newPassword: true, confirmPassword: true };
		return false;
	}

	async function handleProfileSubmit(e: Event) {
		e.preventDefault();
		profileLoading = true;
		error = '';

		// Validate email before hitting the API (#66). Only `email` is editable
		// (username/role are read-only), so profileSchema is a single field.
		const validation = validateForm(profileSchema, { email });
		if (!validation.valid) {
			profileFieldErrors = validation.errors;
			profileLoading = false;
			return;
		}
		profileFieldErrors = {};

		try {
			const res = await api.put<Profile>('/auth/profile', { email });
			profile = res;
			auth.setUser(res as AuthUser);
			addToast('success', m["common.Success"]());
		} catch (err: unknown) {
			const msg = getErrorMessage(err);
			error = msg;
			addToast('error', msg);
		} finally {
			profileLoading = false;
		}
	}

	async function handlePasswordSubmit(e: Event) {
		e.preventDefault();
		if (!validatePasswordForm()) return;

		passwordLoading = true;
		try {
			await api.put('/auth/password', {
				old_password: currentPassword,
				new_password: newPassword
			});
			currentPassword = '';
			newPassword = '';
			confirmPassword = '';
			fieldErrors = {};
			touched = {};
			addToast('success', m["auth.Change Password"]() + ' ' + m["common.Success"]());
		} catch (err: unknown) {
			const msg = getErrorMessage(err);
			addToast('error', msg);
		} finally {
			passwordLoading = false;
		}
	}

	function handleLangChange() {
		setLocale(lang);
	}

	function handleThemeToggle() {
		const next = theme === 'dark' ? 'light' : 'dark';
		applyTheme(next);
	}

async function handle2FASetup() {
    // Clear any code left from a previous verify attempt, so re-entering
    // setup after cancel→reopen doesn't show a stale value in the input.
    twoFAVerifyCode = '';
    twoFALoading = true;
    try {
        const res = await api.post<{ secret: string; qr_url: string; backup_codes: string[] }>('/auth/2fa/setup', {});
        twoFASetupData = res;
        twoFAQRDataUrl = await QRCode.toDataURL(res.qr_url, { width: 256, margin: 2, color: { dark: '#000000', light: '#ffffff' } });
    } catch (err: unknown) { addToast('error', getErrorMessage(err)); }
    finally { twoFALoading = false; }
}

async function handle2FAEnable(e: Event) {
    e.preventDefault();
    if (!twoFAVerifyCode || twoFAVerifyCode.length !== 6) { addToast('error', m["auth.2fa_invalid_code"]()); return; }
    twoFAVerifyLoading = true;
    try {
        await api.post('/auth/2fa/enable', { code: twoFAVerifyCode });
        twoFAEnabled = true; twoFASetupData = null; twoFAVerifyCode = '';
        addToast('success', m["auth.2fa_enabled_success"]());
    } catch (err: unknown) { addToast('error', getErrorMessage(err)); }
    finally { twoFAVerifyLoading = false; }
}

async function handle2FADisable(e: Event) {
    e.preventDefault();
    if (!twoFADisablePassword) return;
    twoFADisableLoading = true;
    try {
        await api.post('/auth/2fa/disable', { password: twoFADisablePassword });
        twoFAEnabled = false; show2FADisableModal = false;
        addToast('success', m["auth.2fa_disabled_success"]());
    } catch (err: unknown) { addToast('error', getErrorMessage(err)); }
    finally { twoFADisableLoading = false; }
}

function handleCopyToClipboard(text: string) {
    navigator.clipboard.writeText(text);
    addToast('success', m["auth.2fa_copied"]());
}

function handleCancel2FASetup() {
    twoFASetupData = null; twoFAQRDataUrl = ''; twoFAVerifyCode = '';
}
</script>

<div class="p-6 max-w-5xl">
	<h2 class="text-2xl font-bold text-primary mb-2">{m["navigation.Settings"]()}</h2>
	<p class="text-xs text-muted mb-5 rounded-lg border border-border bg-surface px-3 py-2">{m["settings.Effective Source Hint"]()}</p>

	{#if loading}
		<PageSkeleton type="form" />
	{:else if error && !profile}
		<div class="px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error">
			{error}
		</div>
	{:else}
		{#if error}
			<div class="mb-4 px-4 py-3 bg-error/10 border border-error/30 rounded-lg text-sm text-error">
				{error}
			</div>
		{/if}

		<!-- Profile section -->
		<AccordionSection id="profile" title={m["navigation.Profile"]()}
			open={openSection === 'profile'} onToggle={() => toggleSection('profile')}>
			<form onsubmit={handleProfileSubmit} class="space-y-4">
				<div>
				<label class="block text-xs text-muted mb-1" for="fld-src-routes--admin--settings--page-svelte-1">{m["auth.Username"]()}</label>
					<input id="fld-src-routes--admin--settings--page-svelte-1" value={profile?.username || ''} disabled
						class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-muted
							cursor-not-allowed opacity-60" />
				</div>
				<div>
				<label class="block text-xs text-muted mb-1" for="fld-src-routes--admin--settings--page-svelte-2">{m["auth.Email"]()}</label>
					<input id="fld-src-routes--admin--settings--page-svelte-2" bind:value={email} type="email"
						onblur={() => {
							const r = validateField(profileSchema, 'email', email);
							profileFieldErrors = r.valid
								? (() => { const { email: _, ...rest } = profileFieldErrors; return rest; })()
								: { ...profileFieldErrors, email: r.error ?? '' };
						}}
						class="input {profileFieldErrors.email ? '!border-error' : ''}" />
					{#if profileFieldErrors.email}
						<p class="text-xs text-error mt-1">{profileFieldErrors.email}</p>
					{/if}
				</div>
				<div>
				<label class="block text-xs text-muted mb-1" for="fld-src-routes--admin--settings--page-svelte-3">{m["users.Role"]()}</label>
					<input id="fld-src-routes--admin--settings--page-svelte-3" value={profile?.role || ''} disabled
						class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-muted
							cursor-not-allowed opacity-60" />
				</div>
				<LoadingButton type="submit" loading={profileLoading} variant="primary" label={m["common.Save"]()} />
			</form>
		</AccordionSection>

		<!-- Password section -->
		<AccordionSection id="password" title={m["auth.Change Password"]()}
			open={openSection === 'password'} onToggle={() => toggleSection('password')}>
			<form onsubmit={handlePasswordSubmit} class="space-y-4">
				<div>
				<label class="block text-xs text-muted mb-1" for="fld-src-routes--admin--settings--page-svelte-4">{m["auth.Old Password"]()}</label>
					<input id="fld-src-routes--admin--settings--page-svelte-4" bind:value={currentPassword} type="password" required autocomplete="current-password"
						onblur={() => handleFieldBlur('currentPassword')}
						class="input" />
					{#if touched.currentPassword && fieldErrors.currentPassword}
						<p class="mt-1 text-xs text-error">{fieldErrors.currentPassword}</p>
					{/if}
				</div>
				<div>
				<label class="block text-xs text-muted mb-1" for="fld-src-routes--admin--settings--page-svelte-5">{m["auth.New Password"]()}</label>
					<input id="fld-src-routes--admin--settings--page-svelte-5" bind:value={newPassword} type="password" required autocomplete="new-password"
						onblur={() => handleFieldBlur('newPassword')}
						class="input" />
					{#if touched.newPassword && fieldErrors.newPassword}
						<p class="mt-1 text-xs text-error">{fieldErrors.newPassword}</p>
					{/if}
				</div>
				<div>
				<label class="block text-xs text-muted mb-1" for="fld-src-routes--admin--settings--page-svelte-6">{m["auth.Confirm Password"]()}</label>
					<input id="fld-src-routes--admin--settings--page-svelte-6" bind:value={confirmPassword} type="password" required autocomplete="new-password"
						onblur={() => handleFieldBlur('confirmPassword')}
						class="input" />
					{#if touched.confirmPassword && fieldErrors.confirmPassword}
						<p class="mt-1 text-xs text-error">{fieldErrors.confirmPassword}</p>
					{/if}
				</div>
				<LoadingButton type="submit" loading={passwordLoading} variant="primary" label={m["auth.Change Password"]()} />
			</form>
		</AccordionSection>

		<!-- Theme section -->
		<AccordionSection id="appearance" title={m["settings.Appearance"]()}
			open={openSection === 'appearance'} onToggle={() => toggleSection('appearance')}>
			<div class="flex items-center gap-4">
				<button onclick={handleThemeToggle} class="btn btn-secondary">
					{#if theme === 'dark'}
						<Moon class="w-4 h-4" />
						{m["settings.Dark Mode"]()}
					{:else}
						<Sun class="w-4 h-4" />
						{m["settings.Light Mode"]()}
					{/if}
				</button>
				<span class="text-sm text-muted">
					{#if theme === 'dark'}
						{m["settings.Dark Mode"]()}
					{:else}
						{m["settings.Light Mode"]()}
					{/if}
				</span>
			</div>
		</AccordionSection>

        <!-- 2FA section -->
		<AccordionSection id="2fa" title={m["auth.2fa_title"]()}
			open={openSection === '2fa'} onToggle={() => toggleSection('2fa')}>
            {#if twoFASetupData}
                <!-- Setup flow -->
                <div class="space-y-5">
                    <p class="text-sm text-muted">{m["auth.2fa_scan_qr"]()}</p>
                    <div class="flex justify-center">
                        {#if twoFAQRDataUrl}
                            <img src={twoFAQRDataUrl} alt="TOTP QR Code" class="w-64 h-64 rounded-lg border border-border" />
                        {/if}
                    </div>
                    <div>
                        <span class="block text-xs text-muted mb-1">{m["auth.2fa_secret"]()}</span>
                        <div class="flex items-center gap-2">
                            <code class="flex-1 px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text font-mono break-all select-all">{twoFASetupData.secret}</code>
                            <button type="button" onclick={() => handleCopyToClipboard(twoFASetupData!.secret)}
                                class="btn btn-secondary text-xs py-2 shrink-0">
                                <Copy class="w-3.5 h-3.5" />
                                {m["auth.2fa_copy_secret"]()}
                            </button>
                        </div>
                    </div>
                    <div>
                        <span class="block text-xs text-muted mb-1">{m["auth.2fa_backup_codes"]()}</span>
                        <div class="p-3 bg-bg border border-border rounded-lg mb-2">
                            <div class="grid grid-cols-2 gap-1">
                                {#each twoFASetupData.backup_codes as code}
                                    <code class="text-sm text-text font-mono px-2 py-1 bg-surface rounded">{code}</code>
                                {/each}
                            </div>
                        </div>
                        <p class="text-xs text-warning mb-2">⚠ {m["auth.2fa_backup_codes_warning"]()}</p>
                        <button type="button" onclick={() => handleCopyToClipboard(twoFASetupData!.backup_codes.join('\n'))}
                            class="px-3 py-1.5 bg-bg border border-border rounded-lg text-xs text-muted hover:border-primary hover:text-text transition-colors">
                            {m["auth.2fa_copy_codes"]()}
                        </button>
                    </div>
                    <form onsubmit={handle2FAEnable} class="flex items-end gap-3">
                        <div class="flex-1">
                            <label class="block text-xs text-muted mb-1" for="fld-src-routes--admin--settings--page-svelte-7">{m["auth.2fa_verify_code"]()}</label>
                            <input id="fld-src-routes--admin--settings--page-svelte-7" type="text" maxlength="6" bind:value={twoFAVerifyCode} placeholder="000000"
                                class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text font-mono tracking-widest focus:border-primary focus:outline-none" />
                        </div>
                        <button type="button" onclick={handleCancel2FASetup}
                            class="btn btn-secondary">
                            {m["common.Cancel"]()}
                        </button>
                        <LoadingButton type="submit" loading={twoFAVerifyLoading} variant="primary" label={m["auth.2fa_confirm_enable"]()} />
                    </form>
                </div>
            {:else if twoFAEnabled}
                <!-- Enabled state -->
                <div class="flex items-center justify-between">
                    <span class="inline-flex items-center gap-2 px-3 py-1.5 bg-success/15 text-success rounded-lg text-sm font-medium">
                        ✓ {m["auth.2fa_enabled"]()}
                    </span>
                    <button onclick={() => { twoFADisablePassword = ''; show2FADisableModal = true; }}
                        class="px-4 py-2 bg-error/10 text-error border border-error/20 rounded-lg text-sm font-medium hover:bg-error/20 transition-colors">
                        {m["auth.2fa_disable"]()}
                    </button>
                </div>
            {:else}
                <!-- Disabled state -->
                <div class="flex items-center justify-between">
                    <p class="text-sm text-muted">{m["auth.2fa_disabled"]()}</p>
                    <LoadingButton onclick={handle2FASetup} loading={twoFALoading} variant="primary" label={m["auth.2fa_enable"]()} />
                </div>
            {/if}
		</AccordionSection>

		<!-- Notification settings section -->
		<AccordionSection id="notifications" title={m["notifications.Notification Settings"]()}
			open={openSection === 'notifications'} onToggle={() => toggleSection('notifications')}>
			<NotificationSettings />
		</AccordionSection>

		<!-- SNMP credentials section (issue #135: SNMPv3) -->
		<AccordionSection id="snmp" title={m["snmpCredentials.Title"]()}
			open={openSection === 'snmp'} onToggle={() => toggleSection('snmp')}>
			<SnmpCredentialsSettings />
		</AccordionSection>

		<!-- Tag dictionary management (#665): link card into the full page. -->
		<AccordionSection id="tags" title={m['tags.Title']()}
			open={openSection === 'tags'} onToggle={() => toggleSection('tags')}>
			<p class="text-sm text-muted mb-3">{m['tags.Subtitle']()}</p>
			<a href="/settings/tags" class="btn btn-primary text-sm">{m['tags.Manage']()}</a>
		</AccordionSection>

		<!-- Fingerprint corpus management (upload / online update / fleet adoption) -->
		<AccordionSection id="fingerprints" title={m["fingerprintAdmin.title"]()}
			open={openSection === 'fingerprints'} onToggle={() => toggleSection('fingerprints')}>
			<FingerprintSettings visible={openSection === 'fingerprints'} />
		</AccordionSection>

		<!-- Security settings section (admin): password policy + lockout +
		     system info: the settings-center overlay (system_settings). -->
		<AccordionSection id="security" title={m["security.title"]()}
			open={openSection === 'security'} onToggle={() => toggleSection('security')}>
			<SecuritySettings />
		</AccordionSection>

		<!-- AI Copilot privacy + secret-free provider policy (admin). -->
		<AccordionSection id="ai-privacy" title={m["settings.AI Privacy"]()}
			open={openSection === 'ai-privacy'} onToggle={() => toggleSection('ai-privacy')}>
			<AIPrivacySettings />
		</AccordionSection>

		<!-- Probe policy section (admin): egress-quality matrix + autogen
		     switches, the settings-center overlay (设置 → 拨测). -->
		<AccordionSection id="probes" title={m["probeSettings.title"]()}
			open={openSection === 'probes'} onToggle={() => toggleSection('probes')}>
			<ProbeSettings />
		</AccordionSection>

		<!-- Remote TSDB metrics source: Web-managed Prometheus/VictoriaMetrics -->
		<AccordionSection id="metrics-source" title={m["metricsSource.Title"]()}
			open={openSection === 'metrics-source'} onToggle={() => toggleSection('metrics-source')}>
			<MetricsSourceSettings />
		</AccordionSection>

		<!-- Export & integration center: Prometheus SD management + SSH/Zabbix/NetBox config exports -->
		<AccordionSection id="exports" title={m["exportCenter.Title"]()}
			open={openSection === 'exports'} onToggle={() => toggleSection('exports')}>
			<ExportCenterSettings />
		</AccordionSection>
		<!-- Language section -->
		<AccordionSection id="language" title={m["settings.Language"]()}
			open={openSection === 'language'} onToggle={() => toggleSection('language')}>
			<div class="flex items-center gap-4">
				<select bind:value={lang} onchange={handleLangChange}
					class="px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text
						focus:border-primary focus:outline-none">
					<option value="zh">中文</option>
					<option value="en">English</option>
				</select>
				<span class="text-sm text-muted">{m["settings.Current Language"]({ lang: lang === 'zh' ? '中文' : 'English' })}</span>
			</div>
		</AccordionSection>

        <!-- 2FA disable modal -->
        <Modal bind:open={show2FADisableModal} title={m["auth.2fa_disable"]()} maxWidth="24rem" onClose={() => { twoFADisablePassword = ''; }}>
            <p class="text-sm text-muted mb-4">{m["auth.2fa_disable_confirm"]()}</p>
            <form onsubmit={handle2FADisable}>
                <input type="password" bind:value={twoFADisablePassword} placeholder={m["auth.Old Password"]()}
                    class="w-full px-3 py-2 bg-bg border border-border rounded-lg text-sm text-text mb-3 focus:border-primary focus:outline-none" required />
                <div class="flex gap-2 justify-end">
                    <button type="button" onclick={() => show2FADisableModal = false}
                        class="px-3 py-1.5 border border-border text-muted rounded-lg text-sm">{m["common.Cancel"]()}</button>
                    <LoadingButton type="submit" loading={twoFADisableLoading} variant="danger"
                        class="px-3 py-1.5 rounded-lg text-sm">{m["common.Delete"]()}</LoadingButton>
                </div>
            </form>
        </Modal>
	{/if}
</div>
