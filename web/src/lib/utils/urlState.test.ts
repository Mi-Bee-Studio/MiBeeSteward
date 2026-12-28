import { beforeEach, describe, expect, it, vi } from 'vitest';
import { readUrlState, syncUrlState } from '#lib/utils/urlState.ts';

describe('urlState convention', () => {
	beforeEach(() => {
		window.history.replaceState(null, '', '/devices');
	});

	it('reads only allowlisted keys', () => {
		window.history.replaceState(null, '', '/devices?status=online&limit=20&secret=abc');
		expect(readUrlState(['status', 'limit', 'offset'])).toEqual({ status: 'online', limit: '20' });
	});

	it('merges updates and drops empty values via replaceState', () => {
		const spy = vi.spyOn(window.history, 'replaceState');
		window.history.replaceState(null, '', '/devices?status=online&limit=20');
		syncUrlState({ status: null, offset: 40 });
		expect(new URLSearchParams(window.location.search).get('status')).toBeNull();
		expect(new URLSearchParams(window.location.search).get('limit')).toBe('20');
		expect(new URLSearchParams(window.location.search).get('offset')).toBe('40');
		expect(spy).toHaveBeenCalled();
	});
});