import { afterEach, describe, expect, it, vi } from 'vitest';

import { createPolling } from '#lib/utils/polling.ts';

describe('createPolling', () => {
	afterEach(() => {
		vi.useRealTimers();
	});

	it('runs once on immediate start and respects the interval after completion', async () => {
		vi.useFakeTimers();
		let calls = 0;
		const poll = createPolling(async () => {
			calls += 1;
			await Promise.resolve();
		}, { intervalMs: 1000, immediate: true, pauseWhenHidden: false });
		poll.start();
		await vi.advanceTimersByTimeAsync(0);
		expect(calls).toBe(1);
		await vi.advanceTimersByTimeAsync(1000);
		expect(calls).toBe(2);
		poll.stop();
		await vi.advanceTimersByTimeAsync(5000);
		expect(calls).toBe(2);
	});

	it('never overlaps an in-flight run (single-flight)', async () => {
		vi.useFakeTimers();
		let calls = 0;
		let resolve!: () => void;
		const poll = createPolling(() => {
			calls += 1;
			return new Promise<void>((r) => { resolve = r; });
		}, { intervalMs: 100, immediate: true, pauseWhenHidden: false });
		poll.start();
		await vi.advanceTimersByTimeAsync(0);
		expect(calls).toBe(1);
		await vi.advanceTimersByTimeAsync(1000);
		expect(calls).toBe(1);
		resolve();
		await vi.advanceTimersByTimeAsync(100);
		expect(calls).toBe(2);
		poll.stop();
	});

	it('kick() triggers an immediate run without creating a second loop', async () => {
		vi.useFakeTimers();
		let calls = 0;
		const poll = createPolling(() => { calls += 1; }, { intervalMs: 1000, pauseWhenHidden: false });
		poll.start();
		poll.kick();
		await vi.advanceTimersByTimeAsync(0);
		expect(calls).toBe(1);
		await vi.advanceTimersByTimeAsync(1000);
		expect(calls).toBe(2);
		poll.stop();
	});
});
