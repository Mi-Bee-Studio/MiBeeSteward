// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
// Checks en/zh message parity and placeholder consistency so a new UI label
// can never ship translated in one locale and missing in the other.

import { readFileSync } from 'node:fs';

function flatten(obj, prefix = '') {
	const out = new Map();
	for (const [key, value] of Object.entries(obj)) {
		const full = prefix ? `${prefix}.${key}` : key;
		if (value && typeof value === 'object' && !Array.isArray(value)) {
			for (const [k, v] of flatten(value, full)) out.set(k, v);
		} else {
			out.set(full, value);
		}
	}
	return out;
}

function placeholders(s) {
	return [...new Set([...String(s).matchAll(/\{([a-zA-Z0-9_]+)\}/g)].map((m) => m[1]))].sort().join(',');
}

const en = flatten(JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8')));
const zh = flatten(JSON.parse(readFileSync(new URL('../messages/zh.json', import.meta.url), 'utf8')));

const errors = [];
for (const key of en.keys()) {
	if (!zh.has(key)) errors.push(`missing in zh: ${key}`);
	else if (placeholders(en.get(key)) !== placeholders(zh.get(key))) {
		errors.push(`placeholder mismatch: ${key} (en=${placeholders(en.get(key))} zh=${placeholders(zh.get(key))})`);
	}
}
for (const key of zh.keys()) {
	if (!en.has(key)) errors.push(`missing in en: ${key}`);
}

if (errors.length) {
	console.error(`i18n parity failed (${errors.length} issue(s)):\n` + errors.join('\n'));
	process.exit(1);
}
console.log(`i18n parity ok: ${en.size} keys in en/zh`);