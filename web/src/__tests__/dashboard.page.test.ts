/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi Bee Studio. All rights reserved.
 */

import { describe, it, expect, vi } from 'vitest';
import { render, waitFor, fireEvent } from '@testing-library/svelte';

// Every echarts instance Chart.svelte creates lands here so tests can assert
// on dispose/setOption behavior (the 2D/3D toggle rebuilds keyed instances).
const { chartInstances } = vi.hoisted(() => ({
	chartInstances: [] as Array<{
		setOption: ReturnType<typeof vi.fn>;
		dispose: ReturnType<typeof vi.fn>;
		resize: ReturnType<typeof vi.fn>;
	}>
}));

// Mock external-behavior modules so the page loads under jsdom. Chart.svelte
// guards echarts.init in try/catch, so the default cards render fine without
// a canvas.
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));
// echarts cannot paint under jsdom (canvas getContext returns null → zrender
// crashes in $effect after the test finishes). The default cards mount Chart
// unconditionally, so stub the echarts barrel the Chart wrapper imports.
vi.mock('#lib/charts/echarts.ts', () => ({
	echarts: {
		init: vi.fn(() => {
			const inst = {
				setOption: vi.fn(),
				dispose: vi.fn(),
				resize: vi.fn()
			};
			chartInstances.push(inst);
			return inst;
		})
	}
}));
vi.mock('#lib/api/client.ts', () => ({
	api: {
		// The dashboard fires, on mount: configs, overview, stats, devices;
		// plus one fetch per builtin widget (here: /changes for the
		// recent-changes preset). Route each to a shaped Promise.
		get: vi.fn((url: string) => {
			if (url.startsWith('/dashboard/configs')) {
				return Promise.resolve({
					configs: [
						{
							id: '7',
							name: 'Recent Changes',
							type: 'list',
							data_source: 'builtin',
							query: 'builtin:recent_changes',
							refresh_interval: 30,
							position: 1,
							created_at: '2026-09-14T00:00:00Z',
							updated_at: '2026-09-14T00:00:00Z'
						}
					],
					total: 1
				});
			}
			if (url.startsWith('/dashboard/overview')) {
				return Promise.resolve({
					devices: {
						total: 2, online: 1, offline: 1, unknown: 0, online_rate: 0.5,
						by_type: { pc: 2 },
						by_location: {}
					},
					scanning: {
						tasks_total: 0, runs_total: 0, recent_runs: [], runs_by_status: {},
						last_discovery: undefined
					},
					abnormal: [
						{ id: 34, name: 'nanopineo', ip_address: '192.168.2.169', type: 'embedded', status: 'offline' },
						{ id: 35, name: 'parked-dev', ip_address: '#park:6', type: 'other', status: 'offline' }
					],
					generated: '2026-09-14T00:00:00Z'
				});
			}
			if (url.startsWith('/devices/stats')) {
				return Promise.resolve({ by_status: { online: 1, offline: 1, unknown: 0 } });
			}
			if (url.startsWith('/devices')) {
				return Promise.resolve({ devices: [], total: 0 });
			}
			if (url.startsWith('/changes')) {
				return Promise.resolve({
					changes: [
						{
							id: 1, change_type: 'device_added', entity_type: 'device',
							after_data: '{"name":"newcam","ip_address":"192.168.2.212"}',
							detected_at: '2026-09-13T18:00:01Z'
						},
						{
							id: 2, change_type: 'device_lost', entity_type: 'device',
							before_data: '{"name":"nanopineo","ip_address":"192.168.2.169"}',
							detected_at: '2026-09-13T17:00:01Z'
						}
					],
					total: 2
				});
			}
			if (url.startsWith('/probe-targets')) {
				return Promise.resolve({ targets: [], total: 0 });
			}
			return Promise.resolve({});
		}),
		post: vi.fn(() => Promise.resolve({})),
		put: vi.fn(() => Promise.resolve({})),
		delete: vi.fn(() => Promise.resolve({})),
		del: vi.fn(() => Promise.resolve({}))
	},
	ApiError: class ApiError extends Error {},
	SessionExpiredError: class SessionExpiredError extends Error {}
}));

import Dashboard from '../routes/dashboard/+page.svelte';
import { api } from '#lib/api/client.ts';

describe('Dashboard page', () => {
	it('mounts and renders the header with the help button', () => {
		const { container } = render(Dashboard);

		const h2 = container.querySelector('h2');
		expect(h2).toBeTruthy();
		expect((h2?.textContent ?? '').trim().length).toBeGreaterThan(0);

		// The "?" guide button is available to every user (not admin-gated).
		const help = container.querySelector('button[aria-label]');
		expect(help).toBeTruthy();
	});

	it('renders builtin list widgets BELOW the default cards (append mode)', async () => {
		const { container } = render(Dashboard);

		// The custom widget (recent-changes preset) settles after its /changes
		// fetch resolves: its card must appear…
		await waitFor(() => {
			expect(container.querySelector('.widget-card')).toBeTruthy();
		});

		// …and each change row renders with its status chip + device link.
		const rows = container.querySelectorAll('.widget-list-row');
		expect(rows.length).toBe(2);
		const addedLink = container.querySelector('a.row-link[href="/devices?search=192.168.2.212"]');
		expect(addedLink).toBeTruthy();
		expect(container.querySelector('.row-status.status-added')).toBeTruthy();
		expect(container.querySelector('.row-status.status-lost')).toBeTruthy();

		// …but the DEFAULT grid must still render above it: adding a widget
		// no longer hides the overview cards (the old replace-mode trap).
		expect(container.querySelector('.custom-widgets-section')).toBeTruthy();
		// The page-level skeleton (whose placeholder grid shares the default
		// grid's classes) must be gone before we can assert on the real grid.
		await waitFor(() => {
			expect(container.querySelector('.skeleton-rect')).toBeNull();
		});
		const defaultGrid = container.querySelector('.grid.grid-cols-1');
		expect(defaultGrid).toBeTruthy();
		// Every default card carries a plain-language subtitle now.
		expect(
			defaultGrid?.querySelectorAll(':scope > div p.text-xs.text-muted').length ?? 0
		).toBeGreaterThanOrEqual(6);
	});

	it('renders the default grid when overview carries JSON null slices (abnormal/recent_runs)', async () => {
		// Go marshals nil slices as JSON null: a healthy network (0 offline
		// devices → abnormal:null) and a fresh install (0 runs →
		// recent_runs:null) produce exactly this shape. The template used to
		// read overview?.abnormal.length: the ?. covered overview but NOT
		// abnormal: so null.length threw inside the render effect and froze
		// the whole dashboard on the loading skeleton (seen live 2026-09-17:
		// banner + skeleton + custom widgets on screen simultaneously).
		const origGet = api.get;
		api.get = vi.fn((url: string): Promise<unknown> => {
			if (url.startsWith('/dashboard/overview')) {
				return Promise.resolve({
					devices: {
						total: 2, online: 2, offline: 0, unknown: 0, online_rate: 1,
						by_type: { pc: 2 },
						by_location: {}
					},
					scanning: {
						tasks_total: 0, runs_total: 0, recent_runs: null, runs_by_status: {},
						last_discovery: undefined
					},
					abnormal: null,
					generated: '2026-09-17T00:00:00Z'
				});
			}
			return origGet(url);
		}) as unknown as typeof api.get;

		try {
			const { container } = render(Dashboard);
			await waitFor(() => {
				expect(container.querySelector('.skeleton-rect')).toBeNull();
			});
			const defaultGrid = container.querySelector('.grid.grid-cols-1');
			expect(defaultGrid).toBeTruthy();
		} finally {
			api.get = origGet;
		}
	});

	it('offline list suppresses the parked sentinel as subtitle and search term', async () => {
		const { container } = render(Dashboard);
		await waitFor(() => {
			expect(container.querySelector('.skeleton-rect')).toBeNull();
		});

		// The default-layout offline card mirrors the #740 widget fix: a parked
		// row (#park:<id> address claimed by another device) must not leak the
		// sentinel as a subtitle or a search term.
		const parkedLink = Array.from(container.querySelectorAll('a')).find((a) =>
			(a.textContent ?? '').includes('parked-dev')
		);
		expect(parkedLink).toBeTruthy();
		// '#park' URL-encodes to '%23park' — either form must be absent (the
		// device's own name 'parked-dev' legitimately contains 'park').
		const href = (parkedLink as HTMLAnchorElement).href;
		expect(href).not.toContain('%23park');
		expect(href).not.toContain('#park');
		expect((parkedLink as HTMLAnchorElement).href).toContain(
			`search=${encodeURIComponent('parked-dev')}`
		);
		expect(parkedLink!.textContent).not.toContain('#park:');
	});

	it('chart dimension pill starts on 2D and flips to 3D on click', async () => {
		const { container } = render(Dashboard);
		await waitFor(() => {
			expect(container.querySelector('.skeleton-rect')).toBeNull();
		});

		// The pill group carries the i18n'd aria-label; its two buttons are
		// the bare "2D"/"3D" literals (same convention as the topology pill).
		const pill = container.querySelector('[role="group"][aria-label]');
		expect(pill).toBeTruthy();
		const btn2d = Array.from(pill!.querySelectorAll('button')).find((b) => b.textContent?.trim() === '2D');
		const btn3d = Array.from(pill!.querySelectorAll('button')).find((b) => b.textContent?.trim() === '3D');
		expect(btn2d).toBeTruthy();
		expect(btn3d).toBeTruthy();
		expect(btn2d!.getAttribute('aria-pressed')).toBe('true');
		expect(btn3d!.getAttribute('aria-pressed')).toBe('false');

		await fireEvent.click(btn3d!);
		expect(btn3d!.getAttribute('aria-pressed')).toBe('true');
		expect(btn2d!.getAttribute('aria-pressed')).toBe('false');

		await fireEvent.click(btn2d!);
		expect(btn2d!.getAttribute('aria-pressed')).toBe('true');
	});

	it('toggling 3D rebuilds the keyed chart instances and applies custom-series options', async () => {
		chartInstances.length = 0;
		const { container } = render(Dashboard);
		await waitFor(() => {
			expect(container.querySelector('.skeleton-rect')).toBeNull();
		});
		// Cards with data mount Chart (status pie, type pie, gauge — the
		// location/lifecycle/tag cards sit in EmptyState under this fixture).
		await waitFor(() => {
			expect(chartInstances.length).toBeGreaterThanOrEqual(3);
		});
		const findInstance = (seriesType: string) =>
			chartInstances.find((i) =>
				i.setOption.mock.calls.some(
					// eslint-disable-next-line @typescript-eslint/no-explicit-any
					(c: any[]) => (c[0]?.series?.[0]?.type as string) === seriesType
				)
			);

		// 2D baseline: pie options applied (the bar cards sit in EmptyState
		// under this data-less fixture, so only the two pies + gauge mount).
		expect(findInstance('pie')).toBeTruthy();

		const pill = container.querySelector('[role="group"][aria-label]');
		const btn3d = Array.from(pill!.querySelectorAll('button')).find(
			(b) => b.textContent?.trim() === '3D'
		);
		await fireEvent.click(btn3d!);

		// The keyed cards WITH data (status pie, type pie) dispose + re-init and
		// receive custom-series options. (The location/lifecycle/tag cards have
		// no data in this fixture — they sit in the EmptyState branch and mount
		// no Chart at all, in both dimensions.) The gauge — no 3D analog, no
		// reinitKey — keeps its instance.
		await waitFor(() => {
			const disposed = chartInstances.filter((i) => i.dispose.mock.calls.length > 0);
			expect(disposed.length).toBe(2);
		});
		await waitFor(() => {
			const customInstances = chartInstances.filter((i) =>
				i.setOption.mock.calls.some(
					// eslint-disable-next-line @typescript-eslint/no-explicit-any
					(c: any[]) => (c[0]?.series as any)?.[0]?.type === 'custom'
				)
			);
			expect(customInstances.length).toBe(2);
		});
		expect(findInstance('gauge')?.dispose.mock.calls.length ?? 0).toBe(0);
	});
});
