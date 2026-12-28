/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 * This file is part of MiBee Steward, distributed under the GNU Affero General
 * Public License v3.0 or later. See LICENSE for the full text. A commercial
 * license is available for use cases the AGPL does not accommodate. See
 * LICENSE-COMMERCIAL.md.
 */

export interface VirtualWindow {
	start: number;
	end: number;
	padTop: number;
	padBottom: number;
}

/**
 * Deterministic window calculation for fixed-height table virtualization.
 * Keeps DOM size bounded to the visible viewport plus overscan regardless of
 * dataset size; spacer heights preserve scroll position and total height.
 */
export function virtualWindow(
	total: number,
	scrollTop: number,
	viewportHeight: number,
	rowHeight: number,
	overscan = 8
): VirtualWindow {
	if (total <= 0 || rowHeight <= 0) return { start: 0, end: 0, padTop: 0, padBottom: 0 };
	const visible = Math.max(1, Math.ceil(viewportHeight / rowHeight));
	const first = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan);
	const start = Math.min(first, Math.max(0, total - 1));
	const end = Math.min(total, start + visible + 2 * overscan);
	return {
		start,
		end,
		padTop: start * rowHeight,
		padBottom: Math.max(0, total - end) * rowHeight
	};
}