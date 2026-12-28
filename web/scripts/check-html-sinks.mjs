// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
// Guards the {@html} / innerHTML migration: CI fails if a new HTML string
// sink appears outside the small reviewed allowlist (DataTable render fallback,
// sanitized document markdown preview, topology canvas tooltip).

import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../src/', import.meta.url));
const allow = new Set([
	'src/lib/components/DataTable.svelte',
	'src/routes/(assets)/documents/+page.svelte',
	'src/lib/components/TopologyCanvas3D.svelte'
]);

function walk(dir, acc = []) {
	for (const entry of readdirSync(dir, { withFileTypes: true })) {
		const p = join(dir, entry.name);
		if (entry.isDirectory()) walk(p, acc);
		else if (entry.name.endsWith('.svelte') || entry.name.endsWith('.ts')) acc.push(p);
	}
	return acc;
}

const violations = [];
const sink = /\{@html\}|\.innerHTML\s*=/;
for (const file of walk(root)) {
	const rel = 'src/' + file.slice(root.length).split('\\').join('/');
	if (allow.has(rel)) continue;
	const text = readFileSync(file, 'utf8')
		.replace(/<!--[\s\S]*?-->/g, '')
		.replace(/^\s*\/\/.*$/gm, '');
	text.split('\n').forEach((line, i) => {
		const t = line.trim();
		if (sink.test(line) && !t.startsWith('//') && !t.startsWith('*') && !t.startsWith('<!--')) {
			violations.push(`${rel}:${i + 1}: ${t}`);
		}
	});
}

if (violations.length) {
	console.error('HTML sink guard failed (use typed Svelte snippets instead):\n' + violations.join('\n'));
	process.exit(1);
}
console.log('HTML sink guard ok');