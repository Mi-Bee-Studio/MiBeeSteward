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

// The section's data flow: four /devices/{id}/metrics panel GETs, with the
// structured status field (ok | source_disabled | no_exporter) driving the UI.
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

const panelResult = (panel: string, status = 'ok') => ({
	panel,
	unit: 'percent',
	range: '1h',
	step_seconds: 60,
	status,
	series: status === 'ok' ? [{ name: 'node_load1', points: [[1794400000, 1.2]] }] : []
});

function panelResponder(status = 'ok') {
	return (url: string) => {
		const m = /panel=([a-z]+)/.exec(url);
		return Promise.resolve(panelResult(m?.[1] ?? 'cpu', status));
	};
}

beforeEach(() => {
	mockGet.mockReset();
});

describe('DeviceMetricsSection', () => {
	it('renders the source-off empty state when the device metrics API reports source_disabled', async () => {
		mockGet.mockImplementation(panelResponder('source_disabled'));
		const { getByText } = render(DeviceMetricsSection, { deviceId: 1 });
		await vi.waitFor(() => expect(getByText(/Metrics source not enabled/i)).toBeTruthy());
		// No separate /metrics-source settings probe (charts only need device read).
		expect(mockGet).not.toHaveBeenCalledWith('/metrics-source');
		for (const p of ['cpu', 'memory', 'disk', 'network']) {
			expect(mockGet).toHaveBeenCalledWith(expect.stringContaining(`panel=${p}&range=1h`));
		}
	});

	it('renders the no-exporter empty state when the device metrics API reports no_exporter', async () => {
		mockGet.mockImplementation(panelResponder('no_exporter'));
		const { getByText } = render(DeviceMetricsSection, { deviceId: 2 });
		await vi.waitFor(() => expect(getByText(/No exporter detected/i)).toBeTruthy());
	});

	it('fetches all four panels and renders range chips when ok', async () => {
		mockGet.mockImplementation(panelResponder('ok'));
		const { container } = render(DeviceMetricsSection, { deviceId: 3 });
		await vi.waitFor(() => {
			for (const p of ['cpu', 'memory', 'disk', 'network']) {
				expect(mockGet).toHaveBeenCalledWith(expect.stringContaining(`panel=${p}&range=1h`));
			}
		});
		await vi.waitFor(() => {
			expect(container.textContent).toContain('CPU');
			expect(container.textContent).toContain('Memory');
			expect(container.textContent).toContain('Disk I/O');
			expect(container.textContent).toContain('Network I/O');
		});
		for (const r of ['1h', '6h', '24h', '7d']) {
			expect(container.textContent).toContain(r);
		}
	});

	it('keeps the successful panels when one panel request fails', async () => {
		mockGet.mockImplementation((url: string) => {
			if (url.includes('panel=disk')) return Promise.reject(new Error('upstream timeout'));
			const m = /panel=([a-z]+)/.exec(url);
			return Promise.resolve(panelResult(m?.[1] ?? 'cpu', 'ok'));
		});
		const { container } = render(DeviceMetricsSection, { deviceId: 4 });
		await vi.waitFor(() => expect(container.textContent).toContain('CPU'));
		expect(container.textContent).toContain('Memory');
		expect(container.textContent).toContain('Network I/O');
		await vi.waitFor(() => expect(container.textContent).toContain('upstream timeout'));
	});
});
