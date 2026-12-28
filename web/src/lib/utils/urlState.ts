/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 * This file is part of MiBee Steward, distributed under the GNU Affero General
 * Public License v3.0 or later. See LICENSE for the full text. A commercial
 * license is available for use cases the AGPL does not accommodate. See
 * LICENSE-COMMERCIAL.md.
 *
 * URL state convention (C5): shareable state (filters, search, sort, page,
 * view) lives in the query string; device-local view preferences (theme,
 * language, column selection, collapsed panels, chart dimension) live in
 * localStorage. Never put tokens, passwords or secrets in the URL.
 */
export function readUrlState(allowed: readonly string[]): Record<string, string> {
	const sp = new URLSearchParams(window.location.search);
	const out: Record<string, string> = {};
	for (const key of allowed) {
		const v = sp.get(key);
		if (v != null && v !== '') out[key] = v;
	}
	return out;
}

/** Merge updates into the current query string using replaceState (no history spam). */
export function syncUrlState(updates: Record<string, string | number | null | undefined>): void {
	const sp = new URLSearchParams(window.location.search);
	for (const [key, value] of Object.entries(updates)) {
		const s = value == null ? '' : String(value);
		if (s === '') sp.delete(key);
		else sp.set(key, s);
	}
	const qs = sp.toString();
	const next = window.location.pathname + (qs ? `?${qs}` : '') + window.location.hash;
	if (next !== window.location.pathname + window.location.search + window.location.hash) {
		window.history.replaceState(window.history.state, '', next);
	}
}