/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi Bee Studio. All rights reserved.
 *
 * This file is part of Mi Bee Steward, distributed under the GNU Affero General
 * Public License v3.0 or later; see LICENSE for the full text. A commercial
 * license is available for use cases the AGPL does not accommodate; see
 * LICENSE-COMMERCIAL.md.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, waitFor, fireEvent } from '@testing-library/svelte';

// render-only + list-render + interaction: mock the API surface the probes
// page touches: target list, per-target certificate summaries (badge),
// per-target results history, networks (vantage selector's agent options),
// the per-category quality report (#608/#613), and the auth store.
// Assertions are data-driven (names / vantage tokens), never localized
// strings (except where an interaction must FIND a button or assert a
// localized label; the suite runs under the en locale).
vi.mock('$app/navigation', () => ({ goto: vi.fn() }));

// Mutable target seed: individual tests swap the array (empty a category,
// search scenarios) and restore it in finally. vi.hoisted so the api mock
// factory below can close over it — factories run while the module graph
// loads, before any test-body statement executes.
const mockState = vi.hoisted(() => {
	const rows: Record<string, unknown>[] = [
		{
			id: 1,
			name: 'github-tls',
			module: 'tls',
			target: 'github.com:443',
			interval_seconds: 60,
			timeout_seconds: 10,
			enabled: true,
			notes: '',
			last_run_at: '2026-08-19T00:00:00Z',
			last_status: 'success',
			last_latency_ms: 42.5,
			vantage: 'all',
			vantage_latest: [
				{ vantage: 'center', status: 'success', latency_ms: 42.5, checked_at: '2026-09-17T00:00:02Z' },
				{
					vantage: 'agent:edge-1',
					status: 'fail',
					latency_ms: 0,
					error_message: 'connection refused',
					checked_at: '2026-09-17T00:00:01Z'
				}
			],
			created_at: '2026-08-19T00:00:00Z',
			updated_at: '2026-08-19T00:00:00Z'
		},
		{
			id: 2,
			name: 'intranet-gw',
			module: 'http',
			target: 'http://10.0.0.1/healthz',
			interval_seconds: 120,
			timeout_seconds: 10,
			enabled: true,
			notes: '',
			vantage: 'agent:edge-1',
			// Agent-only plan: last_* stays empty, the agent track is
			// the only signal (the case vantage_latest exists for).
			vantage_latest: [
				{ vantage: 'agent:edge-1', status: 'success', latency_ms: 88, checked_at: '2026-09-17T00:00:00Z' }
			],
			created_at: '2026-08-19T00:00:00Z',
			updated_at: '2026-08-19T00:00:00Z'
		},
		{
			id: 3,
			name: 'sys-egress-http',
			module: 'http',
			target: 'http://203.0.113.9/',
			interval_seconds: 60,
			timeout_seconds: 10,
			enabled: true,
			notes: '',
			vantage: 'all',
			source: 'system',
			last_status: 'success',
			last_latency_ms: 30.4,
			vantage_latest: [
				{ vantage: 'center', status: 'success', latency_ms: 30.4, checked_at: '2026-09-17T00:00:03Z' },
				{ vantage: 'agent:edge-1', status: 'success', latency_ms: 45, checked_at: '2026-09-17T00:00:03Z' }
			],
			created_at: '2026-08-19T00:00:00Z',
			updated_at: '2026-08-19T00:00:00Z'
		},
		{
			// Disabled row (#UI-declutter): hidden by default, the
			// data-filter-disabled pill brings it back. tcp module so the
			// certificate-summary sweep (http/tls only) stays at 3 calls.
			id: 6,
			name: 'retired-endpoint',
			module: 'tcp',
			target: '203.0.113.99:8080',
			interval_seconds: 300,
			timeout_seconds: 10,
			enabled: false,
			notes: '',
			vantage: 'center',
			created_at: '2026-08-19T00:00:00Z',
			updated_at: '2026-08-19T00:00:00Z'
		},
		{
			id: 4,
			name: 'auto-nas-web',
			module: 'tcp',
			target: '192.168.2.168:5000',
			interval_seconds: 120,
			timeout_seconds: 10,
			enabled: true,
			notes: '',
			vantage: 'center',
			source: 'auto',
			device_id: 11,
			last_status: 'success',
			last_latency_ms: 3.2,
			vantage_latest: [
				{ vantage: 'center', status: 'success', latency_ms: 3.2, checked_at: '2026-09-17T00:00:04Z' }
			],
			created_at: '2026-08-19T00:00:00Z',
			updated_at: '2026-08-19T00:00:00Z'
		},
		// Manual target bound to a device (#613): covers the device_id>0
		// branch of the lan category (auto source is the other branch).
		{
			id: 5,
			name: 'nas-ssh',
			module: 'tcp',
			target: '192.0.2.168:22',
			interval_seconds: 120,
			timeout_seconds: 10,
			enabled: true,
			notes: '',
			vantage: 'center',
			device_id: 12,
			last_status: 'success',
			last_latency_ms: 1.8,
			vantage_latest: [
				{ vantage: 'center', status: 'success', latency_ms: 1.8, checked_at: '2026-09-17T00:00:05Z' }
			],
			created_at: '2026-08-19T00:00:00Z',
			updated_at: '2026-08-19T00:00:00Z'
		}
	];
	// The default quality report: #613 per-category shape — lan/external as
	// compact window-health matrices, the quality category nesting the #608
	// config groups (primary with three vantage verdicts + one reference
	// group) verbatim. The dns_fault / upstream_resolver verdicts make the
	// seeded page state "egress alert" (quality panel open by default).
	const seededQuality = {
		window_minutes: 15,
		categories: [
			{
				category: 'lan',
				vantages: [
					{ vantage: 'agent:edge-1', network_name: 'LAN A', verdict: 'ok', score: 97, reasons: [] }
				],
				targets: [
					{
						name: 'nas-web',
						module: 'http',
						target: 'http://192.0.2.168:5000/',
						cross_vantage: 'ok',
						per_vantage: {
							'agent:edge-1': { ok_rate: 1, p50_ms: 3.2, samples: 10, last_status: 'success' }
						}
					}
				]
			},
			{
				category: 'external',
				vantages: [
					{ vantage: 'center', network_name: 'Main LAN', verdict: 'degraded', score: 70, reasons: ['ok_rate_low'] }
				],
				targets: [
					{
						name: 'ext-http',
						module: 'http',
						target: 'http://203.0.113.99/',
						cross_vantage: 'ok',
						per_vantage: {
							center: { ok_rate: 0.8, p50_ms: 120.4, samples: 10, last_status: 'success' }
						}
					}
				]
			},
			{
				category: 'quality',
				vantages: [],
				targets: [],
				groups: [
					{
						name: 'egress',
						role: 'primary',
						vantages: [
							{ vantage: 'center', network_name: 'Main LAN', verdict: 'ok', score: 98, reasons: [] },
							{ vantage: 'agent:edge-1', verdict: 'dns_fault', score: 41, reasons: ['dns_fault.direct_ok_name_resolution_dead', 'ok_rate_low'] },
							{ vantage: 'agent:edge-2', verdict: 'upstream_resolver', score: 55, reasons: ['upstream_resolver.failing:pub-dns'] }
						],
						targets: [
							{
								name: 'pub-http',
								module: 'http',
								target: 'http://203.0.113.9/',
								cross_vantage: 'ok',
								per_vantage: {
									center: { ok_rate: 1, p50_ms: 30.4, samples: 12, last_status: 'success' },
									'agent:edge-1': { ok_rate: 0.25, p50_ms: 88.2, samples: 8, last_status: 'fail' }
								}
							},
							{
								name: 'pub-dns',
								module: 'dns',
								target: 'www.example.com',
								cross_vantage: 'mixed',
								per_vantage: {
									center: { ok_rate: 1, p50_ms: 12, samples: 10, last_status: 'success' }
								}
							}
						]
					},
					{
						name: 'reference-alt',
						role: 'reference',
						vantages: [{ vantage: 'center', verdict: 'insufficient', score: 0, reasons: ['insufficient_data'] }],
						targets: []
					}
				]
			}
		]
	};
	const allOkQuality = {
		window_minutes: 15,
		categories: [
			{
				category: 'quality',
				groups: [
					{
						name: 'egress',
						role: 'primary',
						vantages: [
							{ vantage: 'center', network_name: 'Main LAN', verdict: 'ok', score: 98, reasons: [] },
							{ vantage: 'agent:edge-1', verdict: 'ok', score: 95, reasons: [] }
						],
						targets: []
					}
				]
			}
		]
	};
	const seededHistory = {
		days: 7,
		bucket: 'hour',
		groups: [
			{
				name: 'egress',
				role: 'primary',
				series: [
					{
						vantage: 'center',
						network_name: 'Main LAN',
						points: [
							{ t: '2026-09-16T00:00:00Z', ok_rate: 1, avg_ms: 40, samples: 12, score: 100, verdict: 'ok' },
							{ t: '2026-09-17T00:00:00Z', ok_rate: 0.25, avg_ms: 80, samples: 8, score: 25, verdict: 'dns_fault' }
						]
					},
					{
						vantage: 'agent:edge-1',
						points: [
							{ t: '2026-09-16T00:00:00Z', ok_rate: 0.9, avg_ms: 55, samples: 10, score: 90, verdict: 'ok' }
						]
					}
				]
			}
		]
	};
	// Individual tests swap `targets` (empty a category, make a row fail,
	// search scenarios) and override `quality` / `history` / `certs` (the
	// health bar's collapse defaults follow the data), restoring in finally.
	return {
		targets: rows,
		quality: seededQuality,
		allOkQuality,
		history: seededHistory,
		certs: {} as Record<number, string>,
		episodes: [] as Array<Record<string, unknown>>,
		// #748 site-to-site matrix: default is the "not fetched yet" state so
		// mount stays light; tests that open the grid set this explicitly.
		matrix: null as null | Record<string, unknown>
	};
});

// echarts cannot paint under jsdom (canvas getContext returns null → zrender
// crashes in $effect); the history modal mounts Chart on its default tab.
vi.mock('#lib/charts/echarts.ts', () => ({
	echarts: {
		init: vi.fn(() => ({ setOption: vi.fn(), dispose: vi.fn(), resize: vi.fn() }))
	}
}));
vi.mock('#lib/stores/auth.ts', () => ({
	auth: {
		subscribe: (fn: (v: unknown) => void) => {
			fn({ token: 't', user: { username: 'admin', role: 'admin' } });
			return () => {};
		}
	}
}));
vi.mock('#lib/api/client.ts', () => ({
	api: {
		get: vi.fn((url: string) => {
			if (url.startsWith('/networks')) {
				// #274 envelope: {networks, total} (was a bare array).
				return Promise.resolve({
					networks: [{ id: 1, name: 'lan-62', cidr: '192.168.2.0/24', agent_id: 'edge-1' }],
					total: 1
				});
			}
			if (url.startsWith('/probe-egress')) {
				// #716/#718: the center card the collapsed summary renders.
				return Promise.resolve({
					vantages: [
						{
							vantage: 'center',
							round_at: '2026-11-07T12:00:00Z',
							ips: [
								{ ip: '198.51.100.7', asn: '64496', as_name: 'Example One', sources: ['http-a', 'stun-b'], samples: 24 },
								{ ip: '198.51.100.8', asn: '64496', as_name: 'Example One', sources: ['http-c'], samples: 6 }
							],
							sources: [
								{ source: 'http-a', kind: 'http', ok: true, ip: '198.51.100.7', ms: 90 },
								{ source: 'http-c', kind: 'http', ok: true, ip: '198.51.100.8', ms: 120 },
								{ source: 'http-dead', kind: 'http', ok: false, ms: 8000, err: 'i/o timeout' }
							],
							local_gateway: '192.0.2.1',
							local_iface: 'eth0'
						}
					]
				});
			}
			if (url.startsWith('/probe-paths')) {
				// #719: one reached path + one silent-middle max_ttl path.
				return Promise.resolve({
					paths: [
						{
							id: 31, target_id: 11, target_name: 'site-a', vantage: 'center',
							resolved_ip: '203.0.113.10', method: 'tcp', end_state: 'reached',
							reached_ttl: 12, reply_ttl: 0, visible_hops: 2,
							hops: [{ ttl: 1, ip: '192.0.2.1', ms: 0.5 }, { ttl: 2 }, { ttl: 12, ip: '203.0.113.10', ms: 12 }],
							trigger: 'baseline', traced_at: '2026-11-07T12:00:00Z'
						},
						{
							id: 32, target_id: 12, target_name: 'site-b', vantage: 'center',
							resolved_ip: '203.0.113.11', method: 'icmp', end_state: 'max_ttl',
							reached_ttl: 0, reply_ttl: 0, visible_hops: 1,
							hops: [{ ttl: 1, ip: '192.0.2.1', ms: 0.4 }],
							trigger: 'baseline', traced_at: '2026-11-07T12:00:00Z'
						}
					]
				});
			}
			if (url.startsWith('/probe-matrix')) {
				return Promise.resolve(mockState.matrix);
			}
			if (url.startsWith('/probe-quality/history')) {
				return Promise.resolve(mockState.history);
			}
			if (url.startsWith('/probe-quality/episodes')) {
				return Promise.resolve({ episodes: mockState.episodes });
			}
			if (url.startsWith('/probe-quality')) {
				// #613 per-category quality report; overridable per test via
				// mockState.quality (the default carries the dns_fault /
				// upstream_resolver verdicts the alert-path tests rely on).
				return Promise.resolve(mockState.quality);
			}
			if (url === '/probe-targets/certificates/summary') {
				// Batched leaf expiry summary (one read for the whole page).
				return Promise.resolve({ expiries: mockState.certs, total: Object.keys(mockState.certs).length });
			}
			if (url.startsWith('/probe-targets') && url.includes('/certificates')) {
				// Per-target full chain (certificate modal only), overridable via mockState.certs
				// (id → not_after ISO string); absent ids report no certs.
				const id = Number(url.split('/')[2]);
				const notAfter = mockState.certs[id];
				if (notAfter) {
					return Promise.resolve({ certificates: [{ leaf: { not_after: notAfter } }], total: 1 });
				}
				return Promise.resolve({ certificates: [], total: 0 });
			}
			if (url.startsWith('/probe-targets') && url.includes('/results')) {
				// Newest-first, two vantage tracks that DISAGREE (center succeeds,
				// agent fails): the case the multi-vantage summary exists for.
				return Promise.resolve({
					results: [
						resultRow(11, 'center', 'success', 42),
						resultRow(12, 'agent:edge-1', 'fail', 0),
						resultRow(13, 'center', 'success', 45),
						resultRow(14, 'agent:edge-1', 'fail', 0)
					],
					total: 4
				});
			}
			// The list endpoint: honor limit/offset like the real API so tests
			// can exercise the page's fetch-all-pages loop (the page asks for
			// pages of 100 until the reported total is covered).
			{
				const u = new URL(url, 'http://test.local');
				const limit = Number(u.searchParams.get('limit')) || 100;
				const offset = Number(u.searchParams.get('offset')) || 0;
				return Promise.resolve({
					targets: mockState.targets.slice(offset, offset + limit),
					total: mockState.targets.length
				});
			}
		}),
		post: vi.fn(() => Promise.resolve({})),
		put: vi.fn(() => Promise.resolve({})),
		delete: vi.fn(() => Promise.resolve({}))
	},
	ApiError: class ApiError extends Error {},
	SessionExpiredError: class SessionExpiredError extends Error {}
}));

function resultRow(id: number, vantage: string, status: string, latencyMs: number) {
	return {
		id,
		target_id: 1,
		status,
		latency_ms: latencyMs,
		status_code: status === 'success' ? 200 : 0,
		error_message: status === 'success' ? '' : 'connection refused',
		tls_version: '',
		cert_not_after: '',
		cert_trusted: null,
		checked_at: '2026-09-17T00:00:00Z',
		vantage
	};
}

import Probes from '../routes/probes/+page.svelte';
import { api } from '#lib/api/client.ts';
import { probeCategory } from '#lib/utils/probes.ts';

describe('probeCategory helper (#613)', () => {
	it('derives the category from source and device binding', () => {
		expect(probeCategory({ source: 'system' })).toBe('quality');
		expect(probeCategory({ source: 'auto' })).toBe('lan');
		expect(probeCategory({ source: 'manual', device_id: 11 })).toBe('lan');
		expect(probeCategory({ source: 'manual' })).toBe('external');
		expect(probeCategory({})).toBe('external');
		// device_id 0/absent is not a binding (mirrors the backend's
		// DeviceID != nil check for real IDs).
		expect(probeCategory({ device_id: 0 })).toBe('external');
	});
});

describe('Probes page', () => {
	// Layout iteration 2: sections and panels render COLLAPSED by default.
	// Most assertions read ROW content, so every test starts from a stored
	// all-open preference (a user who expanded everything) — equivalent to
	// the old default. Tests that pin the new collapsed defaults remove the
	// keys themselves.
	beforeEach(() => {
		localStorage.setItem('mibee.probes.sections', JSON.stringify({ lan: true, external: true, quality: true }));
		localStorage.setItem('mibee.probes.qualityOpen', 'true');
		localStorage.setItem('mibee.probes.certOpen', 'true');
	});

	it('mounts and renders the target table with the seeded row', async () => {
		const { container } = render(Probes);

		// Header + add button always render.
		const h2 = container.querySelector('h2');
		expect(h2).toBeTruthy();
		expect((h2?.textContent ?? '').trim().length).toBeGreaterThan(0);

		// The seeded target row appears once the list resolves.
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
			expect(container.textContent).toContain('github.com:443');
		});
	});

	it('fetches every page: targets beyond the first 100 render, not silently truncated', async () => {
		// 250 targets: the page must keep fetching pages of 100 until the
		// reported total is covered. Regression: a single limit=100 fetch hid
		// every later-created target (they kept probing, just invisibly) once
		// auto-generation pushed a busy LAN past one page.
		const seeded = mockState.targets;
		const many = Array.from({ length: 250 }, (_, i) => ({
			id: 1000 + i,
			name: `bulk-target-${i}`,
			module: 'icmp',
			target: `192.0.2.${(i % 250) + 1}`,
			interval_seconds: 300,
			timeout_seconds: 10,
			enabled: true,
			notes: '',
			vantage: 'center',
			last_status: 'success',
			created_at: '2026-09-17T00:00:00Z',
			updated_at: '2026-09-17T00:00:00Z'
		}));
		mockState.targets = many;
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				// Row 249 lives on the THIRD page — invisible to a one-page fetch.
				expect(container.textContent).toContain('bulk-target-249');
			});
			// The loop stopped at the total: 250 rows in the external section's
			// table (all bulk rows are manual/unbound), not 300 (no over-fetch).
			const rows = container
				.querySelector('section[data-category="external"] tbody')
				?.querySelectorAll('tr');
			expect(rows?.length).toBe(250);
		} finally {
			mockState.targets = seeded;
		}
	}, 30_000); // 250 rendered rows run ~5s alone; v8 coverage instrumentation pushes it past 15s
	// default under full-suite load on slower runners (seen twice on rig41);
	// the page fetches 3 pages sequentially, so the margin is legitimate.

	it('renders the module badge and per-vantage status lines (agent track visible)', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const badges = container.querySelectorAll('.badge');
		const texts = Array.from(badges).map((b) => b.textContent ?? '');
		expect(texts.some((t) => t.includes('tls'))).toBe(true);

		// Multi-vantage row: one line per track, status as a colored dot plus
		// the vantage label and latency. The failing agent track is right
		// there next to the succeeding center track (disagreement wrap).
		const dots = container.querySelectorAll('[class*="rounded-full"][class*="bg-"]');
		expect(dots.length).toBeGreaterThanOrEqual(3);
		expect(container.querySelector('[class*="bg-warning/5"]')).toBeTruthy();
		expect(container.textContent).toContain('agent:edge-1');
		expect(container.textContent).toContain('43ms');

		// Agent-only row with an agent track: its latency shows even though
		// last_* is empty (previously rendered as "Not probed yet").
		expect(container.textContent).toContain('88ms');
		expect(container.textContent).not.toContain('Not probed yet');
	});

	it('renders vantage badges: "all" as a badge, agent plans verbatim, center quiet', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('intranet-gw');
		});

		const badges = Array.from(container.querySelectorAll('.badge')).map((b) => b.textContent ?? '');
		expect(badges.some((t) => t.trim() === 'all')).toBe(true);
		expect(badges.some((t) => t.trim() === 'agent:edge-1')).toBe(true);
		// The default (center) renders as plain muted text, not a badge.
		expect(badges.some((t) => t.trim() === 'center')).toBe(false);
	});

	it('history modal shows the per-vantage summary with disagreement highlighted', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		// Open the first row's History modal (en-locale button text).
		const historyBtn = Array.from(container.querySelectorAll('button')).find((b) =>
			(b.textContent ?? '').trim() === 'History'
		) as HTMLElement;
		expect(historyBtn).toBeTruthy();
		await fireEvent.click(historyBtn);

		// The summary panel: heading + both vantage chips + sample counts.
		await waitFor(() => {
			expect(container.textContent).toContain('Latest per vantage');
		});
		expect(container.textContent).toContain('agent:edge-1');
		expect(container.textContent).toContain('2 samples');
		// Tracks disagree (center success / agent fail) → the diff badge shows.
		expect(container.textContent).toContain('results disagree');
	});

	it('history modal defaults to the chart view and toggles to the detail table', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const historyBtn = Array.from(container.querySelectorAll('button')).find((b) =>
			(b.textContent ?? '').trim() === 'History'
		) as HTMLElement;
		expect(historyBtn).toBeTruthy();
		await fireEvent.click(historyBtn);
		await waitFor(() => {
			expect(container.textContent).toContain('Latest per vantage');
		});

		// Chart tab is the default: latency chart + per-vantage status timeline
		// (one strip of colored cells per track, with a success percentage).
		// Scoped OUTSIDE [data-quality-trend]: the trend's verdict strips use
		// the same role="img" grammar on the page behind the modal.
		expect(container.textContent).toContain('Latency by vantage');
		expect(container.textContent).toContain('Status timeline');
		const strips = Array.from(container.querySelectorAll('[role="img"]')).filter(
			(el) => !el.closest('[data-quality-trend]') && !el.closest('[data-health-bar]')
		);
		expect(strips.length).toBe(2);
		// center 2/2 success, agent 0/2: the percentages render per strip.
		expect(container.textContent).toContain('100%');
		expect(container.textContent).toContain('0%');

		// The raw table is one tab away; switching shows the vantage column.
		const detailBtn = Array.from(container.querySelectorAll('button')).find((b) =>
			(b.textContent ?? '').trim() === 'Detail'
		) as HTMLElement;
		expect(detailBtn).toBeTruthy();
		await fireEvent.click(detailBtn);
		await waitFor(() => {
			expect(container.querySelector('table')).toBeTruthy();
		});
		expect(container.textContent).not.toContain('Status timeline');
	});

	it('create form offers the vantage selector with registered agents', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const addBtn = Array.from(container.querySelectorAll('button')).find((b) =>
			(b.textContent ?? '').includes('Add Target')
		) as HTMLElement;
		expect(addBtn).toBeTruthy();
		await fireEvent.click(addBtn);

		const select = container.querySelector('#probe-vantage') as HTMLSelectElement;
		expect(select).toBeTruthy();
		const values = Array.from(select.querySelectorAll('option')).map((o) => o.getAttribute('value'));
		expect(values).toContain('center');
		expect(values).toContain('all');
		expect(values).toContain('agent:edge-1');
	});

	// --- #605/#608 additions -------------------------------------------------

	it('module select offers dns and the per-module option fields follow the module', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const addBtn = Array.from(container.querySelectorAll('button')).find((b) =>
			(b.textContent ?? '').includes('Add Target')
		) as HTMLElement;
		expect(addBtn).toBeTruthy();
		await fireEvent.click(addBtn);

		const moduleSelect = container.querySelector('#probe-module') as HTMLSelectElement;
		expect(moduleSelect).toBeTruthy();
		const values = Array.from(moduleSelect.querySelectorAll('option')).map((o) => o.getAttribute('value'));
		expect(values).toEqual(['http', 'tls', 'tcp', 'icmp', 'dns']);

		// http (default): method/expected-status/keyword fields visible.
		expect(container.querySelector('#probe-opt-method')).toBeTruthy();
		expect(container.querySelector('#probe-opt-status')).toBeTruthy();
		expect(container.querySelector('#probe-opt-keyword')).toBeTruthy();
		expect(container.querySelector('#probe-opt-record')).toBeNull();

		// dns: record/resolver/expected-ips replace the http fields.
		await fireEvent.change(moduleSelect, { target: { value: 'dns' } });
		expect(container.querySelector('#probe-opt-record')).toBeTruthy();
		expect(container.querySelector('#probe-opt-resolver')).toBeTruthy();
		expect(container.querySelector('#probe-opt-ips')).toBeTruthy();
		expect(container.querySelector('#probe-opt-method')).toBeNull();

		// tcp: send/expect/expect-mode.
		await fireEvent.change(moduleSelect, { target: { value: 'tcp' } });
		expect(container.querySelector('#probe-opt-send')).toBeTruthy();
		expect(container.querySelector('#probe-opt-expect')).toBeTruthy();
		expect(container.querySelector('#probe-opt-expect-mode')).toBeTruthy();
		expect(container.querySelector('#probe-opt-record')).toBeNull();

		// tls / icmp take no options at all.
		await fireEvent.change(moduleSelect, { target: { value: 'tls' } });
		expect(container.querySelector('#probe-opt-method')).toBeNull();
		expect(container.querySelector('#probe-opt-send')).toBeNull();
		await fireEvent.change(moduleSelect, { target: { value: 'icmp' } });
		expect(container.querySelector('#probe-opt-send')).toBeNull();
	});

	it('submit payload carries the module options (empty values omitted)', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const addBtn = Array.from(container.querySelectorAll('button')).find((b) =>
			(b.textContent ?? '').includes('Add Target')
		) as HTMLElement;
		expect(addBtn).toBeTruthy();
		await fireEvent.click(addBtn);

		await fireEvent.input(container.querySelector('#probe-name')!, { target: { value: 'site-http' } });
		await fireEvent.input(container.querySelector('#probe-target')!, {
			target: { value: 'https://example.com/healthz' }
		});
		// http options: expected status list, keyword, ignore TLS. Defaults
		// (method GET, keyword_mode contains) must be omitted from the payload.
		await fireEvent.input(container.querySelector('#probe-opt-status')!, { target: { value: '200,204' } });
		await fireEvent.input(container.querySelector('#probe-opt-keyword')!, { target: { value: 'ok' } });
		// The options block's only checkbox is "ignore TLS errors".
		const optBlock = container.querySelector('#probe-opt-keyword')?.closest('.border');
		const checkbox = optBlock?.querySelector('input[type="checkbox"]') as HTMLInputElement;
		expect(checkbox).toBeTruthy();
		await fireEvent.click(checkbox);

		const form = container.querySelector('#probe-name')?.closest('form') as HTMLFormElement;
		await fireEvent.submit(form);

		await waitFor(() => {
			expect(vi.mocked(api.post)).toHaveBeenCalled();
		});
		const [url, body] = vi.mocked(api.post).mock.calls.at(-1)!;
		expect(url).toBe('/probe-targets/');
		expect(body).toMatchObject({
			module: 'http',
			target: 'https://example.com/healthz',
			options: {
				expected_status: [200, 204],
				keyword: 'ok',
				ignore_tls_errors: true
			}
		});
		// Defaults are omitted: no method / keyword_mode keys.
		const options = (body as Record<string, Record<string, unknown>>).options ?? {};
		expect('method' in options).toBe(false);
		expect('keyword_mode' in options).toBe(false);
	});

	it('prefills the create form from the ?create=1 deep link (device detail page)', async () => {
		window.history.replaceState(null, '', '/probes?create=1&module=tcp&target=192.0.2.10%3A8080&device_id=7');
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.querySelector('#probe-module')).toBeTruthy();
			});
			expect((container.querySelector('#probe-module') as HTMLSelectElement).value).toBe('tcp');
			expect((container.querySelector('#probe-target') as HTMLInputElement).value).toBe('192.0.2.10:8080');
			// tcp options render, http's don't.
			expect(container.querySelector('#probe-opt-send')).toBeTruthy();
			expect(container.querySelector('#probe-opt-method')).toBeNull();

			await fireEvent.input(container.querySelector('#probe-name')!, { target: { value: 'svc-tcp' } });
			const form = container.querySelector('#probe-name')?.closest('form') as HTMLFormElement;
			await fireEvent.submit(form);

			await waitFor(() => {
				expect(vi.mocked(api.post)).toHaveBeenCalled();
			});
			const [, body] = vi.mocked(api.post).mock.calls.at(-1)!;
			expect(body).toMatchObject({
				module: 'tcp',
				target: '192.0.2.10:8080',
				device_id: 7
			});
			// No options set → the create payload omits the key entirely.
			expect('options' in (body as Record<string, unknown>)).toBe(false);
		} finally {
			window.history.replaceState(null, '', '/probes');
		}
	});

	it('renders source badges for system and auto targets (manual gets none)', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('sys-egress-http');
			expect(container.textContent).toContain('auto-nas-web');
		});

		const systemIcon = container.querySelector('[title^="Built-in target"]');
		expect(systemIcon).toBeTruthy();
		expect(systemIcon?.querySelector('svg')).toBeTruthy();

		const autoIcon = container.querySelector('[title^="Auto-generated"]');
		expect(autoIcon).toBeTruthy();
		expect(autoIcon?.querySelector('svg')).toBeTruthy();

		// The manual rows (github-tls) carry no source icon.
		const manualRow = Array.from(container.querySelectorAll('tr')).find((r) =>
			r.textContent?.includes('github-tls')
		);
		expect(manualRow?.querySelector('[title^="Built-in target"]')).toBeNull();
		expect(manualRow?.querySelector('[title^="Auto-generated"]')).toBeNull();
	});

	it('egress-quality section renders vantage rows, verdict badges and reason chips', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('Main LAN');
		});

		// Vantage labels: network_name when present, raw vantage otherwise.
		expect(container.textContent).toContain('agent:edge-1');
		// Target columns render with ok-rate % and p50 latency.
		expect(container.textContent).toContain('pub-http');
		expect(container.textContent).toContain('100% · 30ms');
		expect(container.textContent).toContain('25% · 88ms');
		// A (vantage, target) cell with no data renders the muted dash.
		expect(container.textContent).toContain('—');

		// Verdict badges (en labels).
		expect(container.textContent).toContain('ok · 98');
		expect(container.textContent).toContain('DNS fault · 41');
		expect(container.textContent).toContain('upstream resolver · 55');
		expect(container.textContent).toContain('insufficient data · 0');

		// Reason chips for the non-ok vantage (localized, incl. the
		// upstream_resolver.failing:<name> suffix stripped to the name).
		expect(container.textContent).toContain('direct paths OK, name resolution dead');
		expect(container.textContent).toContain('success rate low');
		expect(container.textContent).toContain('resolver pub-dns failing');

		// Reference group renders with its secondary marker.
		expect(container.textContent).toContain('reference-alt');
		const refBadge = Array.from(container.querySelectorAll('.badge')).find((b) =>
			(b.textContent ?? '').trim() === 'reference'
		);
		expect(refBadge).toBeTruthy();
	});

	// --- #613 additions: per-category quality panel + list sections ---------

	it('quality panel renders quality groups then external, without the lan category (#615)', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('Main LAN');
		});

		const panel = container.querySelector('[data-quality-panel]') as HTMLElement;
		expect(panel).toBeTruthy();

		// Category headings in order quality → external → trend; lan no longer has a
		// block in the panel (its health is the strip in the lan section).
		const headings = Array.from(panel.querySelectorAll('h4')).map((h) => (h.textContent ?? '').trim());
		expect(headings).toEqual(['Egress quality probes', 'External business probes', 'Trend']);

		// The lan category's matrix is gone from the panel: its vantage label,
		// target column and verdict badge appear nowhere in the panel section.
		expect(panel.textContent).not.toContain('LAN A');
		expect(panel.textContent).not.toContain('nas-web');
		expect(panel.textContent).not.toContain('ok · 97');
		expect(panel.textContent).not.toContain('100% · 3ms');

		// quality groups render as before, leading the panel now.
		expect(panel.textContent).toContain('pub-http');
		expect(panel.textContent).toContain('100% · 30ms');
		expect(panel.textContent).toContain('ok · 98');

		// external keeps its compact matrix: target cell + verdict badge +
		// reason chip.
		expect(panel.textContent).toContain('ext-http');
		expect(panel.textContent).toContain('80% · 120ms');
		expect(panel.textContent).toContain('degraded · 70');
		expect(panel.textContent).toContain('success rate low');
	});

	it('the lan section shows the per-vantage health strip when expanded (#615)', async () => {
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('auto-nas-web');
			});

			// Expanded by default: one quiet badge row inside the lan section.
			const strip = container.querySelector(
				'section[data-category="lan"] [data-lan-health]'
			) as HTMLElement;
			expect(strip).toBeTruthy();
			// Vantage label = network name; verdict badge with score, same
			// badge styling the panel uses (ok → badge-success).
			expect(strip.textContent).toContain('LAN A');
			expect(strip.textContent).toContain('ok · 97');
			expect(strip.querySelector('.badge')?.className).toContain('badge-success');
			// Quiet: no matrix, no lan target cells in the strip.
			expect(strip.querySelector('table')).toBeNull();
			expect(strip.textContent).not.toContain('nas-web');

			// The strip sits above the section's sub-table.
			const table = container.querySelector('section[data-category="lan"] table') as HTMLElement;
			expect(table).toBeTruthy();
			expect(strip.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

			// Collapsing the lan section hides the strip with it.
			const toggle = container.querySelector(
				'button[aria-controls="probes-section-lan"]'
			) as HTMLElement;
			await fireEvent.click(toggle);
			expect(container.querySelector('[data-lan-health]')).toBeNull();
		} finally {
			localStorage.removeItem('mibee.probes.sections');
		}
	});

	it('groups the target list into three category sections in order', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const sectionOf = (name: string) =>
			Array.from(container.querySelectorAll('section[data-category]')).find((s) =>
				s.textContent?.includes(name)
			);

		// lan = auto source or device-bound; external = manual unbound;
		// quality = source system.
		expect(sectionOf('auto-nas-web')?.getAttribute('data-category')).toBe('lan');
		expect(sectionOf('nas-ssh')?.getAttribute('data-category')).toBe('lan');
		expect(sectionOf('github-tls')?.getAttribute('data-category')).toBe('external');
		expect(sectionOf('intranet-gw')?.getAttribute('data-category')).toBe('external');
		expect(sectionOf('sys-egress-http')?.getAttribute('data-category')).toBe('quality');

		const order = Array.from(container.querySelectorAll('section[data-category]')).map((s) =>
			s.getAttribute('data-category')
		);
		expect(order).toEqual(['lan', 'external', 'quality']);
	});

	it('section headers show the count and the enabled/ok/failing summary', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('nas-ssh');
		});

		// lan: 2 targets (auto-nas-web + nas-ssh), both enabled and succeeding.
		const lan = container.querySelector('section[data-category="lan"]');
		expect(lan?.textContent).toContain('LAN probes');
		expect(lan?.textContent).toContain('2 enabled · 2 ok · 0 failing');

		// external: github-tls (newest center track succeeds) + intranet-gw.
		const external = container.querySelector('section[data-category="external"]');
		expect(external?.textContent).toContain('2 enabled · 2 ok · 0 failing');

		// quality: the single system target row.
		const quality = container.querySelector('section[data-category="quality"]');
		expect(quality?.textContent).toContain('1 enabled · 1 ok · 0 failing');
	});

	it('collapsing a section hides its table and persists to localStorage', async () => {
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('github-tls');
			});

			// All sections expanded by default with their sub-tables rendered.
			expect(container.querySelector('#probes-section-quality table')).toBeTruthy();

			const toggle = container.querySelector(
				'button[aria-controls="probes-section-quality"]'
			) as HTMLElement;
			expect(toggle).toBeTruthy();
			expect(toggle.getAttribute('aria-expanded')).toBe('true');

			await fireEvent.click(toggle);
			// Collapsed: the section keeps its header, the content div is gone
			// (its only row disappears with it).
			expect(container.querySelector('#probes-section-quality')).toBeNull();
			const header = container.querySelector('section[data-category="quality"]');
			expect(header?.textContent).toContain('Egress quality probes');
			expect(header?.textContent).not.toContain('sys-egress-http');
			expect(toggle.getAttribute('aria-expanded')).toBe('false');

			// Persistence: expanded-state map stored under the stable key.
			expect(JSON.parse(localStorage.getItem('mibee.probes.sections') ?? '{}')).toEqual({
				lan: true,
				external: true,
				quality: false
			});
		} finally {
			localStorage.removeItem('mibee.probes.sections');
		}
	});

	it('an empty category keeps its header and renders the one-line hint', async () => {
		const seeded = mockState.targets;
		mockState.targets = seeded.filter((t) => probeCategory(t as Partial<Pick<import('#lib/types/index.ts').ProbeTarget, 'source' | 'device_id'>>) !== 'lan');
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('github-tls');
			});

			const lan = container.querySelector('section[data-category="lan"]');
			expect(lan).toBeTruthy();
			expect(lan?.textContent).toContain('No LAN probes yet');
			// Hint only: no sub-table for the empty section.
			expect(lan?.querySelector('table')).toBeNull();
			// Sibling sections still render their tables.
			expect(container.querySelector('section[data-category="external"] table')).toBeTruthy();
		} finally {
			mockState.targets = seeded;
		}
	});

	it('the page-level search filters within sections and hides matchless ones', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const search = container.querySelector('input[aria-label="Search"]') as HTMLInputElement;
		expect(search).toBeTruthy();

		// "github" only matches an external-section row: lan/quality hide.
		await fireEvent.input(search, { target: { value: 'github' } });
		await waitFor(() => {
			expect(container.querySelectorAll('section[data-category]').length).toBe(1);
		});
		const visible = container.querySelector('section[data-category]');
		expect(visible?.getAttribute('data-category')).toBe('external');
		expect(visible?.textContent).toContain('github-tls');

		// No match anywhere: all sections hide, one no-match note shows.
		await fireEvent.input(search, { target: { value: 'zzz-no-such-target' } });
		await waitFor(() => {
			expect(container.querySelector('section[data-category]')).toBeNull();
		});
		expect(container.textContent).toContain('No match');
	});

	it('the section select-all checkbox selects that section\'s rows only', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});

		const external = container.querySelector('section[data-category="external"]');
		const selectAll = external?.querySelector(
			'input[aria-label^="Select all in"]'
		) as HTMLInputElement;
		expect(selectAll).toBeTruthy();
		await fireEvent.click(selectAll);

		// Batch toolbar appears with exactly the section's two rows.
		await waitFor(() => {
			expect(container.textContent).toContain('2 selected');
		});
		// Row-level checkboxes inside the OTHER sections stay unchecked.
		const qualityRow = container.querySelector(
			'section[data-category="quality"] tbody input[type="checkbox"]'
		) as HTMLInputElement;
		expect(qualityRow?.checked).toBe(false);
	});

	it('the quality panel help button carries the formula explanation tooltip', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('Main LAN');
		});

		// The round help button is wired to the tooltip via aria-describedby.
		const btn = container.querySelector('button[aria-describedby="probes-quality-help"]') as HTMLElement;
		expect(btn).toBeTruthy();
		expect(btn.getAttribute('aria-label')).toContain('verdicts');

		// The tooltip content lives in the DOM (CSS-revealed on hover/focus,
		// visible to screen readers and jsdom regardless): window, cell math,
		// the simple-category rule (external matrix + LAN health strip, #615),
		// the verdict chain, config thresholds.
		const tip = container.querySelector('[data-quality-help]');
		expect(tip).toBeTruthy();
		expect(tip?.getAttribute('role')).toBe('tooltip');
		const text = tip?.textContent ?? '';
		expect(text).toContain('last 15 minutes');
		expect(text).toContain('successes ÷ total probes');
		expect(text).toContain('default 90%');
		expect(text).toContain('health strip');
		expect(text).toContain('egress down');
		expect(text).toContain('probe.quality config');
	});

	// --- Health-first redesign: overview bar, problems-first, drill-downs ---

	it('health bar answers "any problems?" and carries the worst egress verdict per vantage', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('github-tls');
			});

			const bar = container.querySelector('[data-health-summary]') as HTMLElement;
			expect(bar).toBeTruthy();
			// Seeded list: every latest outcome succeeds → all-healthy copy
			// (6 targets incl. the hidden disabled row).
			expect(bar.textContent).toContain('All 6 targets healthy');

			// Egress block: one chip per vantage, worst verdict wins (center is
			// degraded via the external category, edge-1 dns_fault, edge-2
			// upstream resolver).
			const chips = bar.querySelector('[data-egress-chips]');
			expect(chips).toBeTruthy();
			expect(chips?.textContent).toContain('Main LAN');
			expect(chips?.textContent).toContain('DNS fault');
			expect(chips?.textContent).toContain('upstream resolver');

			// No certificates seeded → the quiet all-clear state.
			expect(bar.textContent).toContain('none nearing expiry');
		} finally {
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('a failing target sorts first, is tinted, and shows its error inline', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		const seeded = mockState.targets;
		// github-tls: the agent track becomes the NEWEST overall outcome and
		// it fails → latestOverall flips to fail (same definition the
		// section summary uses).
		mockState.targets = seeded.map((t) =>
			t.id === 1
				? {
						...t,
						vantage_latest: [
							{ vantage: 'center', status: 'success', latency_ms: 42.5, checked_at: '2026-09-17T00:00:01Z' },
							{ vantage: 'agent:edge-1', status: 'fail', latency_ms: 0, error_message: 'connection refused', checked_at: '2026-09-17T00:00:02Z' }
						]
					}
				: t
		);
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('1 of 6 failing');
			});

			// The failing-by-module breakdown rides the count.
			const bar = container.querySelector('[data-health-summary]');
			expect(bar?.textContent).toContain('tls 1');

			// Section summary flips; the header now carries the failing badge
			// (the scannable signal on a collapsed section); the failing row
			// sorts before the ok row and carries the error tint.
			const external = container.querySelector('section[data-category="external"]');
			expect(external?.textContent).toContain('2 enabled · 1 ok · 1 failing');
			const headerBadge = external?.querySelector('button[aria-controls] .badge-error');
			expect(headerBadge?.textContent?.trim()).toBe('1');
			const rowOf = (name: string) =>
				Array.from(external?.querySelectorAll('tr') ?? []).find((r) => r.textContent?.includes(name));
			const failing = rowOf('github-tls');
			const okRow = rowOf('intranet-gw');
			expect(failing?.className).toContain('bg-error/5');
			expect(
				(failing!.compareDocumentPosition(okRow!) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0
			).toBe(true);

			// "Why is it red" is readable right in the status cell.
			expect(failing?.textContent).toContain('connection refused');
		} finally {
			mockState.targets = seeded;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('renders the vantage status cell as markup, not escaped text', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		const seeded = mockState.targets;
		mockState.targets = seeded.map((t) =>
			t.id === 1
				? {
						...t,
						vantage_latest: [
							{ vantage: 'center', status: 'success', latency_ms: 42.5, checked_at: '2026-09-17T00:00:01Z' },
							{ vantage: 'agent:edge-1', status: 'fail', latency_ms: 0, error_message: 'connection refused', checked_at: '2026-09-17T00:00:02Z' }
						]
					}
				: t
		);
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('1 of 6 failing');
			});
			const external = container.querySelector('section[data-category="external"]');
			const row = Array.from(external?.querySelectorAll('tr') ?? []).find((r) =>
				r.textContent?.includes('github-tls')
			);
			const html = row?.innerHTML ?? '';
			// Regression: html`` results were fed back through html``, escaping
			// the cell's markup twice — the browser then painted the literal
			// `<div class="space-y-0.5">…` tags as visible text in this cell.
			const escapedDiv = '&' + 'lt;div'; // the double-escaped form
			expect(html).not.toContain(escapedDiv);
			// The multi-track wrapper is emitted as real markup (this row
			// disagrees across tracks, so it carries the warning wrapper).
			expect(html).toContain('<div class="space-y-0.5 rounded-md border border-warning/40');
			// The per-track error line is real markup with an intact title attr.
			expect(html).toContain('title="agent:edge-1: connection refused"');
		} finally {
			mockState.targets = seeded;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('the problems-only filter reduces the page to the failing rows', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		const seeded = mockState.targets;
		mockState.targets = seeded.map((t) =>
			t.id === 1
				? {
						...t,
						last_status: 'fail',
						last_error: 'dial tcp: connection refused',
						vantage_latest: [
							{ vantage: 'center', status: 'fail', latency_ms: 0, error_message: 'dial tcp: connection refused', checked_at: '2026-09-17T00:00:02Z' }
						]
					}
				: t
		);
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('1 of 6 failing');
			});

			// The pill next to the search box (same state as the bar button).
			const pill = Array.from(container.querySelectorAll('button[aria-pressed]')).find((b) =>
				(b.textContent ?? '').includes('Problems only')
			) as HTMLElement;
			expect(pill).toBeTruthy();
			await fireEvent.click(pill);

			// Only the external section keeps a row (the failing one).
			await waitFor(() => {
				expect(container.querySelectorAll('section[data-category]').length).toBe(1);
			});
			const visible = container.querySelector('section[data-category]');
			expect(visible?.getAttribute('data-category')).toBe('external');
			expect(visible?.textContent).toContain('github-tls');
			expect(visible?.textContent).not.toContain('intranet-gw');
		} finally {
			mockState.targets = seeded;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('problems-only with nothing failing shows the all-clear line', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('github-tls');
			});

			const pill = Array.from(container.querySelectorAll('button[aria-pressed]')).find((b) =>
				(b.textContent ?? '').includes('Problems only')
			) as HTMLElement;
			await fireEvent.click(pill);

			await waitFor(() => {
				expect(container.querySelector('section[data-category]')).toBeNull();
			});
			expect(container.textContent).toContain('Nothing failing — all clear');
		} finally {
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('clicking a target name opens the expandable troubleshoot row', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('github-tls');
			});

			const nameBtn = Array.from(container.querySelectorAll('button')).find(
				(b) => (b.textContent ?? '').trim() === 'github-tls'
			) as HTMLElement;
			expect(nameBtn).toBeTruthy();
			expect(nameBtn.getAttribute('aria-expanded')).toBe('false');

			await fireEvent.click(nameBtn);
			const expanded = container.querySelector('[data-expanded-row]') as HTMLElement;
			expect(expanded).toBeTruthy();
			// Per-vantage latest cards, including the FULL error text.
			expect(expanded.textContent).toContain('center');
			expect(expanded.textContent).toContain('agent:edge-1');
			expect(expanded.textContent).toContain('connection refused');
			// Quick actions inside the row (tls row → Certificate included).
			const actions = Array.from(expanded.querySelectorAll('button')).map((b) =>
				(b.textContent ?? '').trim()
			);
			expect(actions).toContain('Probe Now');
			expect(actions).toContain('History');
			expect(actions).toContain('Certificate');
			expect(actions).toContain('Edit');

			// Click again to collapse.
			await fireEvent.click(nameBtn);
			expect(container.querySelector('[data-expanded-row]')).toBeNull();
		} finally {
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('panels and sections default collapsed on a fresh visit (layout iteration 2)', async () => {
		[
			'mibee.probes.sections',
			'mibee.probes.qualityOpen',
			'mibee.probes.certOpen'
		].forEach((k) => localStorage.removeItem(k));
		try {
			// One expiring cert so the cert panel exists too.
			mockState.certs = { 1: new Date(Date.now() + 10 * 86400 * 1000).toISOString() };
			const { container } = render(Probes);
			await waitFor(() => {
				// The cert count in the health bar proves the certificate
				// summaries resolved (the panel renders off the same data).
				expect(container.querySelector('[data-health-summary]')?.textContent).toContain('1 expiring <30d');
			});

			// Sections: headers render with counts, no tables behind them.
			const headers = [...container.querySelectorAll('section[data-category]')];
			expect(headers.length).toBe(3);
			for (const sec of headers) {
				expect(sec.querySelector('table')).toBeNull();
			}
			const lan = container.querySelector('section[data-category="lan"]');
			expect(lan?.querySelector('button[aria-controls="probes-section-lan"]')?.getAttribute('aria-expanded')).toBe('false');

			// Quality panel: header + help present, matrices hidden — even
			// though the seeded report carries alerts (the old alert-follow
			// default is gone; the health bar chips carry the alert).
			const qtoggle = container.querySelector(
				'button[aria-label="Toggle the egress quality panel"]'
			) as HTMLElement;
			expect(qtoggle.getAttribute('aria-expanded')).toBe('false');
			const panel = container.querySelector('[data-quality-panel]') as HTMLElement;
			expect(panel.querySelector('h4')).toBeNull();
			expect(panel.querySelector('[data-quality-help]')).toBeTruthy();

			// Cert panel exists with its alert badge, rows hidden.
			const cert = container.querySelector('[data-cert-panel]') as HTMLElement;
			expect(cert).toBeTruthy();
			expect(cert.querySelector('button[aria-label="Toggle the certificate timeline"]')?.getAttribute('aria-expanded')).toBe('false');
			expect(cert.textContent).not.toContain('github-tls');

			// Manual open still works and persists.
			await fireEvent.click(qtoggle);
			await waitFor(() => {
				expect(panel.querySelector('h4')).toBeTruthy();
			});
			expect(localStorage.getItem('mibee.probes.qualityOpen')).toBe('true');
		} finally {
			mockState.certs = {};
			[
				'mibee.probes.sections',
				'mibee.probes.qualityOpen',
				'mibee.probes.certOpen'
			].forEach((k) => localStorage.removeItem(k));
		}
	});

	it('an expiring certificate lights the cert block and opens the timeline', async () => {
		localStorage.removeItem('probes.expiryWarnDays');
		try {
			mockState.certs = { 1: new Date(Date.now() + 10 * 86400 * 1000).toISOString() };
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.querySelector('[data-health-summary]')?.textContent).toContain('1 expiring <30d');
			});

			// Timeline panel follows the alert: open, with the expiring row.
			const panel = container.querySelector('[data-cert-panel]') as HTMLElement;
			expect(panel).toBeTruthy();
			expect(panel.textContent).toContain('github-tls');

			// The list's cert column is now a clickable days-left badge.
			const certBtn = Array.from(container.querySelectorAll('button')).find((b) =>
				/^\d+ d$/.test((b.textContent ?? '').trim())
			);
			expect(certBtn).toBeTruthy();
		} finally {
			mockState.certs = {};
			localStorage.removeItem('probes.expiryWarnDays');
		}
	});

	// --- window chips + trend (#608 follow-up) ------------------------------

	it('window chips refetch the matrices with the chosen lookback', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('Main LAN');
			});

			const group = container.querySelector('[data-quality-window]') as HTMLElement;
			expect(group).toBeTruthy();
			const chip = Array.from(group.querySelectorAll('button')).find(
				(b) => (b.textContent ?? '').trim() === '1h'
			) as HTMLElement;
			expect(chip.getAttribute('aria-pressed')).toBe('false');

			await fireEvent.click(chip);
			await waitFor(() => {
				expect(vi.mocked(api.get)).toHaveBeenCalledWith('/probe-quality?window=60');
			});
			expect(chip.getAttribute('aria-pressed')).toBe('true');
		} finally {
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('the site matrix opens lazily, renders the N×N heat cells and drills into a leg', async () => {
		// #748: the grid is a drill-down, so nothing is fetched until the
		// operator opens it. The payload below is the shape BuildMatrix emits:
		// center + one agent on both axes, one measured leg and one that has
		// not reported in the window.
		mockState.matrix = {
			window_minutes: 15,
			generated_at: '2026-11-19T00:00:00Z',
			sources: [
				{ id: 'center', label: 'center' },
				{ id: 'agent:edge-1', label: 'edge-1', network_name: 'Branch' }
			],
			destinations: [
				{ id: 'center', label: 'center' },
				{ id: 'agent:edge-1', label: 'edge-1', network_name: 'Branch' }
			],
			cells: [
				{
					source: 'center', destination: 'agent:edge-1', target_id: 5,
					target: '192.0.2.20', enabled: true, samples: 6, ok_rate: 1,
					p50_ms: 18, loss_pct: 0, jitter_ms: 2, last_status: 'success'
				},
				{
					source: 'agent:edge-1', destination: 'center', target_id: 13,
					target: '198.51.100.5', enabled: true, samples: 0, ok_rate: 0,
					p50_ms: 0, loss_pct: 0, jitter_ms: 0
				}
			]
		};
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('Main LAN');
			});

			// Collapsed: the panel exists but the endpoint was never called.
			expect(container.querySelector('[data-matrix-panel]')).toBeTruthy();
			expect(container.querySelector('[data-matrix-grid]')).toBeNull();
			expect(vi.mocked(api.get)).not.toHaveBeenCalledWith(expect.stringContaining('/probe-matrix'));

			// Open it: the fetch fires and the grid paints both axes.
			const toggle = container.querySelector('[data-matrix-panel] button[aria-expanded]') as HTMLElement;
			expect(toggle.getAttribute('aria-expanded')).toBe('false');
			await fireEvent.click(toggle);
			await waitFor(() => {
				expect(vi.mocked(api.get)).toHaveBeenCalledWith('/probe-matrix?window=15');
				expect(container.querySelector('[data-matrix-grid]')).toBeTruthy();
			});

			const grid = container.querySelector('[data-matrix-grid]') as HTMLElement;
			// Headers: the helper column + two destination nodes.
			expect(grid.querySelectorAll('thead th').length).toBe(3);
			expect(grid.textContent).toContain('edge-1');
			// The measured leg shows p50; the silent leg shows the pending
			// marker, never a 0 ms reading.
			expect(grid.textContent).toContain('18ms');
			expect(grid.textContent).toContain('…');

			// Drill-down: clicking the measured cell opens the history modal for
			// that target (the row comes from the target list, not the cell).
			const cells = Array.from(grid.querySelectorAll('tbody button')) as HTMLElement[];
			const measured = cells.find((b) => (b.textContent ?? '').includes('18ms')) as HTMLElement;
			expect(measured).toBeTruthy();
			await fireEvent.click(measured);
			await waitFor(() => {
				expect(vi.mocked(api.get)).toHaveBeenCalledWith(expect.stringContaining('/probe-targets/5/results'));
			});
		} finally {
			mockState.matrix = null;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('the trend renders the group series with a verdict strip and switches ranges', async () => {
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.querySelector('[data-quality-trend]')).toBeTruthy();
			});

			// The trend is a sub-drill-down: collapsed until asked, fetched
			// only on first open.
			const trendToggle = container.querySelector(
				'button[aria-label="Toggle the quality trend"]'
			) as HTMLElement;
			expect(trendToggle.getAttribute('aria-expanded')).toBe('false');
			expect(vi.mocked(api.get)).not.toHaveBeenCalledWith('/probe-quality/history?days=7');
			await fireEvent.click(trendToggle);
			await waitFor(() => {
				expect(vi.mocked(api.get)).toHaveBeenCalledWith('/probe-quality/history?days=7');
			});

			const trend = container.querySelector('[data-quality-trend]') as HTMLElement;
			// The primary group's name + one chart mount.
			expect(trend.querySelector('[data-trend-group="egress"]')).toBeTruthy();
			expect(trend.querySelector('[data-trend-group="egress"] .text-muted-italic')).toBeNull();
			// Verdict strip: 2 cells for center + 1 for the agent vantage,
			// colored by the replayed verdict (dns_fault → error class).
			const cells = trend.querySelectorAll('[role="img"] > span[class*="rounded-sm"]');
			expect(cells.length).toBe(3);
			expect(
				Array.from(cells).some((c) => c.className.includes('bg-error') && (c.getAttribute('title') ?? '').includes('dns_fault'))
			).toBe(true);

			// Range chips: 30d refetches the history endpoint.
			const range = container.querySelector('[data-trend-range]') as HTMLElement;
			const chip30 = Array.from(range.querySelectorAll('button')).find(
				(b) => (b.textContent ?? '').trim() === '30d'
			) as HTMLElement;
			await fireEvent.click(chip30);
			await waitFor(() => {
				expect(vi.mocked(api.get)).toHaveBeenCalledWith('/probe-quality/history?days=30');
			});
		} finally {
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('an empty trend range shows the retention hint', async () => {
		const seeded = mockState.history;
		mockState.history = { days: 7, bucket: 'hour', groups: [] };
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.querySelector('[data-quality-trend]')).toBeTruthy();
			});
			await fireEvent.click(
				container.querySelector('button[aria-label="Toggle the quality trend"]') as HTMLElement
			);
			await waitFor(() => {
				expect(container.textContent).toContain('No history in this range');
			});
		} finally {
			mockState.history = seeded;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('certificate summaries fetch once per probe run, not once per poll (429 fix)', async () => {
		const certCalls = () =>
			vi.mocked(api.get).mock.calls.filter(([u]) => String(u).includes('/certificates')).length;
		const baseline = certCalls();

		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});
		// Seed: one batched summary read replaces the old three-per-run
		// (or ~100 in production) per-target certificate requests.
		await waitFor(() => {
			expect(certCalls() - baseline).toBe(1);
		});

		// A list refresh with UNCHANGED last_run_at must not refetch certs:
		// flip an enabled switch (its handler refetches the target list).
		const sw = container.querySelector(
			'section[data-category="external"] button[role="switch"]'
		) as HTMLElement;
		await fireEvent.click(sw);
		await waitFor(() => {
			expect(vi.mocked(api.put)).toHaveBeenCalled();
		});
		await new Promise((r) => setTimeout(r, 80));
		expect(certCalls() - baseline).toBe(1);
	});

	// --- #UI-declutter: charts where charts read faster -------------------

	it('hides disabled targets by default; the pill and a search bring them back', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});
		// Hidden by default even with sections open.
		expect(container.textContent).not.toContain('retired-endpoint');
		// The pill carries the count; clicking reveals the row.
		const pill = container.querySelector('[data-filter-disabled]') as HTMLElement;
		expect(pill.textContent).toContain('1');
		await fireEvent.click(pill);
		await waitFor(() => {
			expect(container.textContent).toContain('retired-endpoint');
		});
	});

	it('a deliberate search overrides the disabled hide (pill still off)', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.textContent).toContain('github-tls');
		});
		const input = container.querySelector('input[aria-label="Search"]') as HTMLInputElement;
		await fireEvent.input(input, { target: { value: 'retired' } });
		await waitFor(() => {
			expect(container.textContent).toContain('retired-endpoint');
		});
	});

	it('renders the health stacked bar with count tooltips', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.querySelector('[data-health-bar]')).toBeTruthy();
		});
		const bar = container.querySelector('[data-health-bar]') as HTMLElement;
		// Seeded board: 5 enabled (all healthy) + 1 paused → segments exist,
		// incl. the paused one.
		const segs = bar.querySelectorAll('span');
		expect(segs.length).toBeGreaterThanOrEqual(2);
		const titles = Array.from(segs).map((s) => s.getAttribute('title') || '');
		expect(titles.some((t) => t.includes('1 paused'))).toBe(true);
	});

	it('renders the episode 24h strip when episodes exist', async () => {
		// Times relative to the test clock: the strip drops episodes that
		// ended before [now-24h, now], so absolute fixture dates time-bomb
		// the test once real time walks past them (it did on 2026-11-11).
		const hoursAgo = (h: number) => new Date(Date.now() - h * 3600 * 1000).toISOString();
		mockState.episodes = [
			{
				id: 7,
				kind: 'network',
				vantage_group: 'center',
				target_group: '',
				started_at: hoursAgo(24.5),
				last_seen_at: hoursAgo(23),
				windows: 2,
				metric_degraded: [],
				attribution: [{ kind: 'egress_change', detail: 'x', at: hoursAgo(24.4) }],
				notified: true,
				resolved_at: hoursAgo(23),
				recover_notified: true
			}
		];
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.querySelector('[data-episode-strip]')).toBeTruthy();
			});
			const strip = container.querySelector('[data-episode-strip]') as HTMLElement;
			const bars = strip.querySelectorAll('span');
			expect(bars.length).toBe(1);
			// resolved episodes render warn, not error.
			expect((bars[0] as HTMLElement).className).toContain('bg-warning');
			// Banner text keeps the count.
			expect(container.querySelector('[data-quality-banner]')?.textContent).toContain('1');
			// Clock-aligned axis under the strip: 6h-boundary ticks in a 24h
			// window (4, or 5 when `now` sits exactly on a boundary), minutes
			// always :00, midnight ticks prefixed with the date. Label values
			// depend on the host clock/TZ, so assert shape, not exact times.
			const axis = container.querySelector('[data-episode-axis]') as HTMLElement;
			expect(axis).toBeTruthy();
			expect(axis.getAttribute('aria-hidden')).toBe('true');
			const ticks = Array.from(axis.querySelectorAll(':scope > span > span:last-child'));
			expect(ticks.length).toBeGreaterThanOrEqual(4);
			expect(ticks.length).toBeLessThanOrEqual(5);
			for (const tick of ticks) {
				const label = (tick as HTMLElement).textContent?.trim() ?? '';
				// "HH:mm" or "M/D HH:mm" — either way the minutes are :00.
				const match = /^(?:(\d{1,2})\/(\d{1,2}) )?(\d{1,2}):(\d{2})$/.exec(label);
				expect(match).toBeTruthy();
				expect(match![4]).toBe('00');
			}
		} finally {
			mockState.episodes = [];
		}
	});

	// --- Egress & paths panel (#716/#718/#719) ---
	it('shows the current public IP in the collapsed egress summary', async () => {
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.querySelector('[data-egress-first-ip]')?.textContent).toBe('198.51.100.7');
		});
		// Pool note: more than one IP renders the count.
		expect(container.querySelector('[data-egress-summary]')?.textContent).toContain('2');
		// Collapsed by default: no cards, no path matrix.
		expect(container.querySelector('[data-egress-card]')).toBeNull();
		expect(container.querySelector('[data-paths-matrix]')).toBeNull();
	});

	it('renders egress cards and the grouped path matrix when expanded', async () => {
		localStorage.setItem('mibee.probes.egressOpen', 'true');
		const { container } = render(Probes);
		await waitFor(() => {
			expect(container.querySelector('[data-egress-card]')).toBeTruthy();
		});
		const card = container.querySelector('[data-egress-card]') as HTMLElement;
		expect(card.textContent).toContain('198.51.100.7');
		expect(card.textContent).toContain('AS64496');
		expect(card.textContent).toContain('192.0.2.1'); // local gateway
		// One row per target (problem-first: site-b max_ttl above site-a).
		const rows = container.querySelectorAll('[data-path-row]');
		expect(rows.length).toBe(2);
		expect(rows[0].textContent).toContain('site-b');
		expect(rows[0].textContent).toContain('TTL');
		expect(rows[1].textContent).toContain('site-a');
		// reached chip: reached TTL → reply TTL
		expect(rows[1].textContent).toContain('12→—');
		// A chip opens the hop-by-hop modal (site-a carries 3 hops).
		const chip = (rows[1] as HTMLElement).querySelector('button') as HTMLElement;
		await fireEvent.click(chip);
		await waitFor(() => {
			const hops = container.querySelector('[data-path-hops]');
			expect(hops).toBeTruthy();
			expect(hops?.querySelectorAll('tbody tr').length).toBe(3);
		});
	});

	it('a parked target with a stale failure does not count as failing (#UI-probe-summary)', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		const seeded = mockState.targets;
		// retired-endpoint (parked) carries a STALE fail: the old counting
		// turned it into a headline problem the visible board never showed.
		mockState.targets = seeded.map((t) =>
			t.id === 6
				? {
						...t,
						last_status: 'fail',
						last_error: 'dial tcp: connection refused',
						vantage_latest: [
							{ vantage: 'center', status: 'fail', latency_ms: 0, error_message: 'dial tcp: connection refused', checked_at: '2026-09-17T00:00:02Z' }
						]
					}
				: t
		);
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('nas-ssh');
			});
			// Headline: no live problems — the parked row rides the paused
			// segment instead of inflating "failing".
			expect(container.textContent).toContain('All 6 targets healthy');
			// The section summary reports the parked row separately.
			const external = container.querySelector('section[data-category="external"]');
			expect(external?.textContent).toContain('2 enabled · 2 ok · 0 failing · 1 paused');
		} finally {
			mockState.targets = seeded;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('an empty LAN section offers the one-click autogen sweep', async () => {
		localStorage.removeItem('mibee.probes.qualityOpen');
		localStorage.removeItem('mibee.probes.certOpen');
		const seeded = mockState.targets;
		// Leave only manual-unbound + system rows: no lan-category targets.
		mockState.targets = seeded.filter((t) => t.id === 1 || t.id === 3);
		vi.mocked(api.post).mockClear();
		try {
			const { container } = render(Probes);
			const sweep = await waitFor(() => {
				const btn = container.querySelector('[data-lan-empty-sweep]') as HTMLButtonElement | null;
				expect(btn).toBeTruthy();
				return btn!;
			});
			await fireEvent.click(sweep);
			await waitFor(() => {
				expect(vi.mocked(api.post)).toHaveBeenCalledWith('/probe-targets/autogen-sweep', {});
			});
		} finally {
			mockState.targets = seeded;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('an empty quality board offers the one-click matrix enable (admin)', async () => {
		localStorage.removeItem('mibee.probes.certOpen');
		localStorage.setItem('mibee.probes.qualityOpen', 'true');
		const seeded = mockState.targets;
		const seededQuality = mockState.quality;
		// No system rows + an empty quality report: the dead-end hint becomes
		// an actionable enable button.
		mockState.targets = seeded.filter((t) => t.id !== 3);
		mockState.quality = {
			window_minutes: 15,
			categories: [
				{ category: 'lan', vantages: [], targets: [] },
				{ category: 'external', vantages: [], targets: [] },
				{ category: 'quality', vantages: [], targets: [], groups: [] }
			]
		};
		vi.mocked(api.put).mockClear();
		try {
			const { container } = render(Probes);
			const enable = await waitFor(() => {
				const btn = container.querySelector('[data-quality-empty-enable]') as HTMLButtonElement | null;
				expect(btn).toBeTruthy();
				return btn!;
			});
			await fireEvent.click(enable);
			await waitFor(() => {
				expect(vi.mocked(api.put)).toHaveBeenCalledWith('/settings/probes', { quality: { enabled: true } });
			});
		} finally {
			mockState.targets = seeded;
			mockState.quality = seededQuality;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});

	it('all-target-down reference rows read as unreachable, not insufficient', async () => {
		localStorage.removeItem('mibee.probes.certOpen');
		localStorage.setItem('mibee.probes.qualityOpen', 'true');
		const seededQuality = mockState.quality;
		// A reference group whose every leg fails from EVERY vantage (the
		// region-blocked international case): the verdict must not read as
		// "insufficient data · 0" (which looked like a broken init).
		mockState.quality = {
			window_minutes: 15,
			categories: [
				...seededQuality.categories.filter((c) => c.category !== 'quality'),
				{
					category: 'quality',
					vantages: [],
					targets: [],
					groups: [
						{
							name: 'blocked-region',
							role: 'reference',
							vantages: [
								{ vantage: 'center', verdict: 'insufficient', score: 0, reasons: ['insufficient_data'] }
							],
							targets: [
								{
									name: 'ref-http-blocked',
									module: 'http',
									target: 'http://198.51.100.7/',
									cross_vantage: 'target_down',
									per_vantage: { center: { ok_rate: 0, p50_ms: 0, samples: 7, last_status: 'fail' } }
								},
								{
									name: 'ref-dns-blocked',
									module: 'dns',
									target: 'www.example.net',
									cross_vantage: 'target_down',
									per_vantage: { center: { ok_rate: 0, p50_ms: 0, samples: 7, last_status: 'fail' } }
								}
							]
						}
					]
				}
			]
		};
		try {
			const { container } = render(Probes);
			await waitFor(() => {
				expect(container.textContent).toContain('ref-http-blocked');
			});
			const heading = Array.from(container.querySelectorAll('h5')).find((h) => h.textContent === 'blocked-region');
			expect(heading).toBeTruthy();
			const groupDiv = heading!.parentElement!.parentElement!;
			expect(groupDiv.textContent).toContain('reference targets unreachable');
			expect(groupDiv.textContent).toContain('unreachable');
			expect(groupDiv.textContent).not.toContain('insufficient data · 0');
			expect(groupDiv.textContent).not.toContain('0% · 0ms');
		} finally {
			mockState.quality = seededQuality;
			localStorage.removeItem('mibee.probes.qualityOpen');
			localStorage.removeItem('mibee.probes.certOpen');
		}
	});
});
