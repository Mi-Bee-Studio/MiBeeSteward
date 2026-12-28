/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 *
 * This file is part of MiBee Steward, distributed under the GNU Affero General
 * Public License v3.0 or later. See LICENSE for the full text. A commercial
 * license is available for use cases the AGPL does not accommodate. See
 * LICENSE-COMMERCIAL.md.
 */

export interface PollingOptions {
	/** Delay between the END of one run and the START of the next. */
	intervalMs: number;
	/** Run once on start() (default false). */
	immediate?: boolean;
	/** Pause while document.hidden; resume on visibilitychange (default true). */
	pauseWhenHidden?: boolean;
}

/**
 * Single-flight, visibility-aware polling loop. Replaces the many ad-hoc
 * setInterval calls that could overlap slow requests, keep firing in
 * background tabs, and leave stale timers behind on unmount.
 *
 * Returns { start, stop, kick } — kick() schedules the next run immediately
 * (e.g. after a user-triggered mutation) without creating a second loop.
 */
export function createPolling(task: () => void | Promise<void>, options: PollingOptions) {
	const { intervalMs, immediate = false, pauseWhenHidden = true } = options;
	let timer: ReturnType<typeof setTimeout> | null = null;
	let running = false;
	let active = false;
	let stopped = true;

	function hidden() {
		return pauseWhenHidden && typeof document !== 'undefined' && document.hidden;
	}

	function schedule(delay = intervalMs) {
		clearTimer();
		if (!active || hidden()) return;
		timer = setTimeout(() => void tick(), delay);
	}

	function clearTimer() {
		if (timer != null) {
			clearTimeout(timer);
			timer = null;
		}
	}

	async function tick() {
		clearTimer();
		if (!active || running || hidden()) return;
		running = true;
		try {
			await task();
		} catch {
			// Polling tasks own their error presentation (toast / inline state);
			// a failed poll must never stop the loop.
		} finally {
			running = false;
			schedule();
		}
	}

	function onVisibility() {
		if (document.hidden) {
			clearTimer();
		} else if (active) {
			schedule(0);
		}
	}

	function start() {
		if (active) return;
		active = true;
		stopped = false;
		if (pauseWhenHidden && typeof document !== 'undefined') {
			document.addEventListener('visibilitychange', onVisibility);
		}
		if (immediate) {
			void tick();
		} else {
			schedule();
		}
	}

	function stop() {
		active = false;
		stopped = true;
		clearTimer();
		if (pauseWhenHidden && typeof document !== 'undefined') {
			document.removeEventListener('visibilitychange', onVisibility);
		}
	}

	/** Trigger a run right away (single-flight: ignored while one is in flight). */
	function kick() {
		if (stopped || hidden()) return;
		void tick();
	}

	return { start, stop, kick };
}
