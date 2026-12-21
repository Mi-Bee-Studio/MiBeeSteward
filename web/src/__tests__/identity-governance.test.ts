/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi Bee Studio. All rights reserved.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import type {
	IdentityAlias,
	IdentityAliasList,
	IdentityMerge,
	IdentityMergeList,
	IdentityTimeline
} from '#lib/types/index.ts';

const mocks = vi.hoisted(() => ({
	authState: {
		user: null as null | { id: number; username: string; email: string; role: string },
		token: 'test-token'
	},
	get: vi.fn(),
	post: vi.fn()
}));

vi.mock('#lib/stores/auth.ts', () => ({
	auth: {
		subscribe: (callback: (value: typeof mocks.authState) => void) => {
			callback(mocks.authState);
			return () => {};
		}
	}
}));

vi.mock('#lib/api/client.ts', () => ({
	api: { get: mocks.get, post: mocks.post },
	ApiError: class ApiError extends Error {},
	SessionExpiredError: class SessionExpiredError extends Error {}
}));

// Read the source catalog directly so this focused test does not need to
// regenerate src/paraglide (which is outside the component change set).
vi.mock('#lib/i18n-paraglide.ts', async () => {
	const { default: messages } = await import('../../messages/en.json');
	function lookup(key: string): unknown {
		let current: unknown = messages;
		for (const segment of key.split('.')) {
			if (typeof current !== 'object' || current === null || !(segment in current)) return undefined;
			current = (current as Record<string, unknown>)[segment];
		}
		return current;
	}
	return {
		getLocale: () => 'en',
		m: new Proxy({}, {
			get: (_target, key) => (inputs: Record<string, string> = {}) => {
				const message = lookup(String(key));
				if (typeof message !== 'string') return String(key);
				return message.replace(/\{(\w+)\}/g, (_match, name: string) => inputs[name] ?? `{${name}}`);
			}
		})
	};
});

import IdentityGovernancePanel from '#lib/components/IdentityGovernancePanel.svelte';

function merge(overrides: Partial<IdentityMerge> = {}): IdentityMerge {
	return {
		id: 4,
		source_device_id: 12,
		target_device_id: 18,
		source_name: 'edge-source',
		target_name: 'edge-target',
		source_ip_address: '192.0.2.12',
		target_ip_address: '192.0.2.18',
		source_mac_address: '00:11:22:33:44:12',
		target_mac_address: '00:11:22:33:44:18',
		status: 'active',
		reason: 'Same chassis confirmed by serial number',
		created_by: 2,
		created_at: '2026-11-29T09:00:00Z',
		undone_by: null,
		undone_at: null,
		undo_reason: '',
		source_archive_pin: '',
		...overrides
	};
}

function alias(overrides: Partial<IdentityAlias> = {}): IdentityAlias {
	return {
		id: 3,
		mac_address: '00:11:22:33:44:99',
		device_id: 18,
		device_name: 'edge-target',
		status: 'approved',
		note: 'Second interface on the same chassis',
		created_by: 2,
		created_at: '2026-11-29T09:05:00Z',
		revoked_by: null,
		revoked_at: null,
		revocation_reason: '',
		merge_id: 4,
		...overrides
	};
}

function mockLists(options: {
	merges?: IdentityMerge[];
	aliases?: IdentityAlias[];
	timeline?: IdentityTimeline | null;
} = {}) {
	const merges = options.merges ?? [];
	const aliases = options.aliases ?? [];
	mocks.get.mockImplementation((url: string) => {
		if (url.startsWith('/identity/merges?')) {
			const result: IdentityMergeList = { merges, total: merges.length, limit: 50, offset: 0 };
			return Promise.resolve(result);
		}
		if (url.startsWith('/identity/aliases?')) {
			const result: IdentityAliasList = { aliases, total: aliases.length, limit: 50, offset: 0 };
			return Promise.resolve(result);
		}
		if (url === '/devices/7/identity/timeline?limit=100') {
			return Promise.resolve(options.timeline);
		}
		return Promise.reject(new Error(`Unexpected GET ${url}`));
	});
}

function setRole(role: 'admin' | 'operator' | 'viewer') {
	mocks.authState.user = { id: 1, username: role, email: `${role}@example.com`, role };
}

describe('IdentityGovernancePanel', () => {
	beforeEach(() => {
		mocks.get.mockReset();
		mocks.post.mockReset();
		mocks.authState.user = null;
		localStorage.setItem('lang', 'en');
	});

	it('renders global governance history read-only for a viewer', async () => {
		setRole('viewer');
		mockLists({ merges: [merge()], aliases: [alias()] });
		render(IdentityGovernancePanel);

		expect(await screen.findByTestId('merge-row')).toHaveAttribute('data-merge-id', '4');
		expect(screen.getByTestId('alias-row')).toHaveAttribute('data-alias-id', '3');
		expect(screen.getByText('Explicit writes only — no automatic merges')).toBeInTheDocument();
		expect(screen.getByTestId('governance-read-only')).toHaveTextContent('viewer accounts');
		expect(screen.getByText('edge-source')).toBeInTheDocument();
		expect(screen.getByText('edge-target')).toBeInTheDocument();
		expect(screen.getByText('192.0.2.12')).toBeInTheDocument();
		expect(screen.getByText('00:11:22:33:44:99')).toBeInTheDocument();
		expect(screen.getAllByText('Active').length).toBeGreaterThan(0);
		expect(screen.getByText('Approved')).toBeInTheDocument();
		expect(mocks.get).toHaveBeenCalledWith('/identity/merges?status=all&limit=50&offset=0');
		expect(mocks.get).toHaveBeenCalledWith('/identity/aliases?status=all&limit=50&offset=0');
		expect(mocks.get.mock.calls.some(([url]) => String(url).includes('/identity/timeline'))).toBe(false);
		expect(screen.queryByTestId('manual-merge-form')).not.toBeInTheDocument();
		expect(screen.queryByTestId('manual-alias-form')).not.toBeInTheDocument();
		expect(screen.queryByTestId('undo-merge')).not.toBeInTheDocument();
		expect(screen.queryByTestId('revoke-alias')).not.toBeInTheDocument();
	});

	it('creates an explicit merge as an operator and refreshes after success', async () => {
		setRole('operator');
		mockLists();
		mocks.post.mockResolvedValue(merge({ id: 31 }));
		const onchanged = vi.fn();
		render(IdentityGovernancePanel, { onchanged });

		await screen.findByTestId('manual-merge-form');
		await fireEvent.input(screen.getByTestId('merge-source-id'), { target: { value: '12' } });
		await fireEvent.input(screen.getByTestId('merge-target-id'), { target: { value: '18' } });
		await fireEvent.input(screen.getByTestId('merge-reason'), { target: { value: '  Same chassis confirmed  ' } });
		await fireEvent.click(screen.getByTestId('create-merge'));

		await waitFor(() => {
			expect(mocks.post).toHaveBeenCalledWith('/identity/merges', {
				source_device_id: 12,
				target_device_id: 18,
				reason: 'Same chassis confirmed'
			});
		});
		expect(onchanged).toHaveBeenCalledTimes(1);
		expect(await screen.findByTestId('governance-notice')).toHaveTextContent('Merge created.');
		await waitFor(() => {
			expect(mocks.get.mock.calls.filter(([url]) => String(url).startsWith('/identity/merges?')).length).toBeGreaterThanOrEqual(2);
		});
	});

	it('requires a non-empty undo reason before posting', async () => {
		setRole('admin');
		mockLists({ merges: [merge()] });
		mocks.post.mockResolvedValue(merge({ status: 'undone', undone_by: 1, undone_at: '2026-11-29T10:00:00Z', undo_reason: 'Verified duplicate' }));
		const onchanged = vi.fn();
		render(IdentityGovernancePanel, { onchanged });

		await fireEvent.click(await screen.findByTestId('undo-merge'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.click(within(dialog).getByTestId('confirm-reason'));
		expect(await within(dialog).findByTestId('action-reason-error')).toHaveTextContent('cannot be empty or only whitespace');
		expect(mocks.post).not.toHaveBeenCalled();

		await fireEvent.input(within(dialog).getByTestId('action-reason'), { target: { value: '  Verified duplicate  ' } });
		await fireEvent.click(within(dialog).getByTestId('confirm-reason'));
		await waitFor(() => {
			expect(mocks.post).toHaveBeenCalledWith('/identity/merges/4/undo', { reason: 'Verified duplicate' });
		});
		expect(onchanged).toHaveBeenCalledTimes(1);
		await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
	});

	it('revokes an approved alias with a reason and refreshes', async () => {
		setRole('admin');
		mockLists({ aliases: [alias()] });
		mocks.post.mockResolvedValue(alias({
			status: 'revoked',
			revoked_by: 1,
			revoked_at: '2026-11-29T10:00:00Z',
			revocation_reason: 'Alias entered in error'
		}));
		const onchanged = vi.fn();
		render(IdentityGovernancePanel, { onchanged });

		await fireEvent.click(await screen.findByTestId('revoke-alias'));
		const dialog = await screen.findByRole('dialog');
		await fireEvent.input(within(dialog).getByTestId('action-reason'), { target: { value: 'Alias entered in error' } });
		await fireEvent.click(within(dialog).getByTestId('confirm-reason'));

		await waitFor(() => {
			expect(mocks.post).toHaveBeenCalledWith('/identity/aliases/3/revoke', { reason: 'Alias entered in error' });
		});
		expect(onchanged).toHaveBeenCalledTimes(1);
		expect(await screen.findByTestId('governance-notice')).toHaveTextContent('Alias revoked.');
		await waitFor(() => {
			expect(mocks.get.mock.calls.filter(([url]) => String(url).startsWith('/identity/aliases?')).length).toBeGreaterThanOrEqual(2);
		});
	});

	it('renders the center-local timeline with causal details and the ARP caveat', async () => {
		setRole('admin');
		mockLists({
			timeline: {
				device_id: 7,
				center_local_only: true,
				limit: 100,
				events: [
					{
						id: 'event-arp-1',
						kind: 'arp_cache',
						occurred_at: '2026-11-29T08:00:00Z',
						recorded_at: '2026-11-29T08:01:00Z',
						device_id: 7,
						source_device_id: null,
						mac_address: '00:11:22:33:44:07',
						ip_address: '192.0.2.7',
						source: 'arp_cache',
						correlation_key: '00:11:22:33:44:07|192.0.2.7',
						summary: 'Cached address observed',
						details: { interface: 'br0', state: 'reachable' },
						actor_user_id: null
					},
					{
						id: 'event-merge-1',
						kind: 'merge',
						occurred_at: '2026-11-29T09:00:00Z',
						recorded_at: '2026-11-29T09:00:01Z',
						device_id: 18,
						source_device_id: 12,
						mac_address: '00:11:22:33:44:18',
						ip_address: '192.0.2.18',
						source: 'manual',
						correlation_key: 'merge:4',
						summary: 'edge-source merged into edge-target',
						details: { merge_id: '4' },
						actor_user_id: 2
					}
				]
			}
		});
		const { container } = render(IdentityGovernancePanel, { deviceId: 7 });

		const section = await screen.findByTestId('identity-timeline');
		expect(mocks.get).toHaveBeenCalledWith('/devices/7/identity/timeline?limit=100');
		expect(within(section).getByText(/Center-local only:/)).toBeInTheDocument();
		expect(within(section).getByText('An ARP cache entry is not proof of an ARP reply; it only records cached address information.')).toBeInTheDocument();
		expect(within(section).getByText('Cached address observed')).toBeInTheDocument();
		expect(within(section).getByText('edge-source merged into edge-target')).toBeInTheDocument();
		expect(within(section).getByText('ARP cache')).toBeInTheDocument();
		expect(within(section).getByText('br0')).toBeInTheDocument();
		expect(within(section).getByText('reachable')).toBeInTheDocument();
		expect(within(section).getByText('#2')).toBeInTheDocument();
		expect(container.querySelector('[data-timeline-event-id="event-arp-1"] time')).toHaveAttribute('datetime', '2026-11-29T08:00:00Z');
		expect(screen.getByTestId('alias-device-id')).toHaveValue(7);
	});
});
