/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi Bee Studio. All rights reserved.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render } from '@testing-library/svelte';

// Mock the chart layer: jsdom has no real canvas, and Chart.svelte's
// dispose-on-unmount crashes against half-initialized instances. A stub
// keeps the tests on the section's data flow, not on echarts internals.
vi.mock('#lib/charts/echarts.ts', () => ({
	echarts: {
		init: () => ({ setOption: vi.fn(), resize: vi.fn(), dispose: vi.fn() })
	}
}));

// The section's data flow: GET /metrics-source (enabled?) then four
// /devices/{id}/metrics panel GETs. Route each per test case below.
const mockGet = vi.fn();
vi.mock('#lib/api/client.ts', () => ({
	api: {
		get: (...args: unknown[]) => mockGet(...args),
		post: vi.fn(() => Promise.resolve({})),
		put: vi.fn(() => Promise.resolve({}))
	},
	ApiError: class ApiError extends Error {},
	SessionExpiredError: class SessionExpiredError extends Error {}
}));

import DeviceMetricsSection from '../lib/components/DeviceMetricsSection.svelte';

const okPanel = (panel: string) => ({
	panel,
	unit: 'percent',
	range: '1h',
	step_seconds: 60,
	status: 'ok',
	series: [{ name: 'node_load1', points: [[1794400000, 1.2]] }]
});

function panelResponder() {
	return (url: string) => {
		if (url === '/metrics-source') {
			return Promise.resolve({ settings: { enabled: true, managed_by: 'overlay' } });
		}
		const m = /panel=([a-z]+)/.exec(url);
		return Promise.resolve(okPanel(m?.[1] ?? 'cpu'));
	};
}

beforeEach(() => {
	mockGet.mockReset();
});

describe('DeviceMetricsSection', () => {
	it('renders the source-off empty state when the metrics source is disabled', async () => {
		mockGet.mockImplementation((url: string) => {
			if (url === '/metrics-source') {
				return Promise.resolve({ settings: { enabled: false, managed_by: 'overlay' } });
			}
			return Promise.resolve(okPanel('cpu'));
		});
		const { getByText } = render(DeviceMetricsSection, {
			deviceId: 1,
			exporterUrl: 'http://10.0.0.5:9100/metrics',
			ip: '10.0.0.5'
		});
		await vi.waitFor(() => expect(mockGet).toHaveBeenCalledWith('/metrics-source'));
		// Disabled → panel queries are skipped entirely.
		expect(mockGet).toHaveBeenCalledTimes(1);
		await vi.waitFor(() => expect(getByText(/Metrics source not enabled/i)).toBeTruthy());
	});

	it('renders the no-exporter empty state for devices without an exporter', async () => {
		mockGet.mockImplementation(panelResponder());
		const { getByText } = render(DeviceMetricsSection, { deviceId: 2, exporterUrl: '', ip: '' });
		await vi.waitFor(() => expect(getByText(/No exporter detected/i)).toBeTruthy());
	});

	it('fetches all four panels and renders range chips when enabled', async () => {
		mockGet.mockImplementation(panelResponder());
		const { container } = render(DeviceMetricsSection, {
			deviceId: 3,
			exporterUrl: 'http://10.0.0.5:9100/metrics',
			ip: '10.0.0.5'
		});
		await vi.waitFor(() => {
			for (const p of ['cpu', 'memory', 'disk', 'network']) {
				expect(mockGet).toHaveBeenCalledWith(expect.stringContaining(`panel=${p}&range=1h`));
			}
		});
		// One chart container per panel (stubbed echarts still drives the
		// Chart component through its mount path).
		await vi.waitFor(() => {
			expect(container.textContent).toContain('CPU');
			expect(container.textContent).toContain('Memory');
			expect(container.textContent).toContain('Disk I/O');
			expect(container.textContent).toContain('Network I/O');
		});
		// Range chips render.
		for (const r of ['1h', '6h', '24h', '7d']) {
			expect(container.textContent).toContain(r);
		}
	});
});
