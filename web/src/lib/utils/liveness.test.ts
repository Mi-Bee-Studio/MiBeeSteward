/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 *
 * This file is part of MiBee Steward, distributed under the GNU Affero
 * General Public License v3.0 or later; see the LICENSE for the full text. A
 * commercial license is available for use cases the AGPL does not
 * accommodate; see LICENSE-COMMERCIAL.md.
 */
import { describe, expect, it } from 'vitest';

import { formatLivenessAge, livenessDotClass, readLiveness } from '#lib/utils/liveness.ts';

describe('readLiveness', () => {
	it('returns null for rows without a usable basis (pre-contract rows)', () => {
		expect(readLiveness(undefined)).toBeNull();
		expect(readLiveness({})).toBeNull();
		expect(readLiveness({ liveness_basis: 'magic' })).toBeNull();
	});

	it('reads the strongest basis, every basis and the passive flag', () => {
		const lv = readLiveness({
			liveness_basis: 'icmp',
			liveness_bases: ['icmp', 'passive'],
			liveness_at: '2027-01-02T00:00:00Z',
			liveness_passive: false
		});
		expect(lv).toEqual({ basis: 'icmp', bases: ['icmp', 'passive'], at: '2027-01-02T00:00:00Z', passive: false });
	});

	it('treats the passive basis as passive even when the flag is missing', () => {
		expect(readLiveness({ liveness_basis: 'passive' })?.passive).toBe(true);
	});

	it('drops unknown basis values and still explains the row from the known ones', () => {
		const lv = readLiveness({ liveness_basis: 'tcp', liveness_bases: ['tcp', 'quantum'] });
		expect(lv?.bases).toEqual(['tcp']);
	});

	it('falls back to the first known base when liveness_basis itself is unknown', () => {
		const lv = readLiveness({ liveness_basis: 'nope', liveness_bases: ['arp', 'passive'] });
		expect(lv?.basis).toBe('arp');
	});
});

describe('formatLivenessAge', () => {
	const now = Date.parse('2027-01-02T12:00:00Z');
	it('is empty for a missing, invalid or future timestamp', () => {
		expect(formatLivenessAge(null, now)).toBe('');
		expect(formatLivenessAge('not-a-date', now)).toBe('');
		expect(formatLivenessAge('2027-01-02T13:00:00Z', now)).toBe('');
	});
	it('renders minutes, hours and days compactly', () => {
		expect(formatLivenessAge('2027-01-02T11:57:00Z', now)).toBe('3m');
		expect(formatLivenessAge('2027-01-02T09:55:00Z', now)).toBe('2h 5m');
		expect(formatLivenessAge('2026-12-30T08:00:00Z', now)).toBe('3d 4h');
	});
});

describe('livenessDotClass', () => {
	it('keeps the solid pulsing dot for probe-proven online rows', () => {
		expect(livenessDotClass('online', { liveness_basis: 'icmp' })).toContain('bg-success');
	});
	it('draws a hollow ring for passive-only online rows', () => {
		const cls = livenessDotClass('online', { liveness_basis: 'passive' });
		expect(cls).toContain('border-success');
		expect(cls).not.toContain('animate-pulse');
	});
	it('leaves offline and unknown untouched', () => {
		expect(livenessDotClass('offline', { liveness_basis: 'icmp' })).toContain('bg-error');
		expect(livenessDotClass('unknown', undefined)).toContain('bg-muted');
	});
});
