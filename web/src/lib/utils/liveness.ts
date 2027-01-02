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

/**
 * Liveness explainability — the UI side of the liveness contract
 * (internal/service/scannerv2/liveness). A device's `status: 'online'` is only
 * as trustworthy as the proof behind it: `scan_attributes.liveness_basis`
 * names WHAT proved the device was on the wire at its last observation, so the
 * interface can always answer "how do we know it is online?" instead of
 * showing a bare green dot.
 */
export const LIVENESS_BASES = ['icmp', 'tcp', 'snmp', 'app', 'udp', 'arp', 'passive'] as const;

export type LivenessBasis = (typeof LIVENESS_BASES)[number];

export interface LivenessInfo {
	/** Strongest proof; the empty string when the row predates the contract. */
	basis: LivenessBasis | '';
	/** Every proof that fired at the last observation, strongest first. */
	bases: LivenessBasis[];
	/** RFC3339 observation time of `basis`; null when unknown. */
	at: string | null;
	/** Presence rests solely on a passive observation (no probe answered). */
	passive: boolean;
}

function isBasis(v: unknown): v is LivenessBasis {
	return typeof v === 'string' && (LIVENESS_BASES as readonly string[]).includes(v);
}

/**
 * Reads the liveness fields off a device's scan_attributes. Unknown basis
 * values are ignored (a row can never claim a proof the UI cannot explain);
 * returns null when nothing usable is recorded.
 */
export function readLiveness(sa: unknown): LivenessInfo | null {
	if (!sa || typeof sa !== 'object') return null;
	const r = sa as Record<string, unknown>;
	const bases = Array.isArray(r.liveness_bases) ? r.liveness_bases.filter(isBasis) : [];
	const basis = isBasis(r.liveness_basis) ? r.liveness_basis : (bases[0] ?? '');
	if (!basis) return null;
	if (!bases.includes(basis)) bases.unshift(basis);
	return {
		basis,
		bases,
		at: typeof r.liveness_at === 'string' && r.liveness_at ? r.liveness_at : null,
		passive: basis === 'passive' || r.liveness_passive === true
	};
}

/**
 * Compact age for an observation timestamp: '' when unknown or in the future
 * (clock skew must not read as "0m"), otherwise "5m" / "2h 5m" / "3d 4h".
 */
export function formatLivenessAge(iso: string | null | undefined, now: number = Date.now()): string {
	if (!iso) return '';
	const then = Date.parse(iso);
	if (Number.isNaN(then)) return '';
	const ms = now - then;
	if (ms < 0) return '';
	const min = Math.floor(ms / 60000);
	const days = Math.floor(min / 1440);
	const hours = Math.floor((min % 1440) / 60);
	const mins = min % 60;
	if (days > 0) return `${days}d ${hours}h`;
	if (hours > 0) return `${hours}h ${mins}m`;
	return `${mins}m`;
}

/**
 * Status-dot classes. A passive-only online device (on the wire, but no probe
 * answered) is drawn as a hollow ring instead of the solid pulsing dot, so
 * "probe-proven online" and "overheard online" are distinguishable at a glance
 * without reading a tooltip.
 */
export function livenessDotClass(status: string, sa: unknown): string {
	if (status === 'offline') return 'bg-error animate-pulse-red';
	if (status === 'online') {
		return readLiveness(sa)?.passive ? 'bg-transparent border-2 border-success' : 'bg-success animate-pulse-green';
	}
	return 'bg-muted';
}
