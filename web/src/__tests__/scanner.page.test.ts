/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi Bee Studio. All rights reserved.
 */

import { describe, it, expect, vi } from 'vitest';
import { render } from '@testing-library/svelte';

// render-only: mock external-behavior modules so the page loads under jsdom.
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
vi.mock('#lib/api/client.ts', () => ({
	api: {
		// onMount fetches the SNMP credential list for the dropdown.
		get: vi.fn((url: string) => {
			if (url.startsWith('/snmp-credentials')) return Promise.resolve([]);
			return Promise.resolve([]);
		}),
		post: vi.fn(() => Promise.resolve({ hosts: [] })),
		put: vi.fn(() => Promise.resolve({})),
		del: vi.fn(() => Promise.resolve({}))
	},
	ApiError: class ApiError extends Error {},
	SessionExpiredError: class SessionExpiredError extends Error {}
}));

import Scanner from '../routes/(assets)/devices/(scan)/scanner/+page.svelte';

describe('Scanner page', () => {
	it('mounts and renders the scan form (target inputs + scan button)', () => {
		const { container } = render(Scanner);

		// The page-level heading was removed in the IA rework: the "Quick Scan"
		// sub-tab names the page. The form itself is the mount signal.
		expect(container.querySelectorAll('input').length).toBeGreaterThanOrEqual(1);
		expect(container.querySelector('button')).toBeTruthy();
	});
});
