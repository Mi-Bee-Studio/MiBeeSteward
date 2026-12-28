import { describe, expect, it } from 'vitest';

import { createDashboardChartOptions, type DashboardOverview } from '#lib/charts/dashboardOptions.ts';

const overview: DashboardOverview = {
	devices: {
		total: 4, online: 2, offline: 1, unknown: 1, online_rate: 50,
		by_type: { pc: 2, camera: 1, nas: 1 },
		by_location: { 'rack-a': 3, 'rack-b': 1 },
		by_lifecycle: { in_use: 3, spare: 1 },
		by_tag: { internal: 2, external: 2 }
	}
};

function deps(ov: DashboardOverview | null = overview) {
	return {
		getOverview: () => ov,
		getCSSVar: (_name: string, fallback: string) => fallback,
		getTextColor: () => '#fff',
		getTextMutedColor: () => '#999',
		getBorderColor: () => '#333',
		getPrimaryColor: () => '#6366f1'
	};
}

describe('createDashboardChartOptions', () => {
	const b = createDashboardChartOptions(deps());

	it('builds 2D and 3D status/heartbeat options from the same slice payload', () => {
		const items = b.statusPieItems({ by_status: { online: 2, offline: 1, unknown: 1 } });
		expect(items.map((i) => i.value)).toEqual([2, 1, 1]);
		expect(b.buildStatusPie({ by_status: { online: 2, offline: 1, unknown: 1 } }).series).toHaveLength(1);
		expect(b.buildStatusPie3d({ by_status: { online: 2, offline: 1, unknown: 1 } }).series).toHaveLength(1);
		const gauge = b.buildHeartbeatGauge({ by_status: { online: 2, offline: 1, unknown: 1 } });
		expect(JSON.stringify(gauge)).toContain('50');
	});

	it('prefers full-population overview over the 200-row sample', () => {
		expect(b.typePieItems({ pc: 99 }).map((i) => i.value)).toEqual([2, 1, 1]);
		expect(b.locationEntries([{ id: '1', name: 'x', type: 'pc', location: 'elsewhere', status: 'online' }]))
			.toEqual([['rack-a', 3], ['rack-b', 1]]);
	});

	it('builds lifecycle and tag bars (2D + 3D) and degrades to empty overview', () => {
		expect(b.buildLifecycleBar().series).toHaveLength(1);
		expect(b.buildLifecycleBar3d().series).toHaveLength(1);
		expect(b.buildTagBar().series).toHaveLength(1);
		expect(b.buildTagBar3d().series).toHaveLength(1);
		const empty = createDashboardChartOptions(deps(null));
		expect(empty.typePieItems({ pc: 1 }).map((i) => i.value)).toEqual([1]);
		expect(empty.tagEntries()).toEqual([]);
	});
});