import { describe, expect, it } from 'vitest';
import { virtualWindow } from '#lib/utils/virtualWindow.ts';

describe('virtualWindow', () => {
	it('bounds DOM rows to viewport plus overscan', () => {
		const w = virtualWindow(100_000, 0, 600, 40, 5);
		expect(w.start).toBe(0);
		expect(w.end - w.start).toBeLessThanOrEqual(25);
		expect(w.padBottom).toBe((100_000 - w.end) * 40);
	});

	it('advances the window and pads both sides on scroll', () => {
		const w = virtualWindow(1000, 10_000, 600, 40, 5);
		expect(w.start).toBe(245);
		expect(w.padTop).toBe(245 * 40);
		expect(w.padBottom).toBeGreaterThan(0);
	});

	it('clamps near the end and handles empty input', () => {
		const w = virtualWindow(100, 99_999, 600, 40, 5);
		expect(w.end).toBe(100);
		expect(w.padBottom).toBe(0);
		expect(virtualWindow(0, 0, 600, 40)).toEqual({ start: 0, end: 0, padTop: 0, padBottom: 0 });
	});
});