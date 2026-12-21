/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 *
 * This file is part of MiBee Steward, distributed under the GNU Affero General
 * Public License v3.0 or later. You may use, modify, and redistribute it under
 * those terms; see LICENSE for the full text. A commercial license is available
 * for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.
 */

import { sveltekit } from '@sveltejs/kit/vite';
import { paraglideVitePlugin } from '@inlang/paraglide-js';
import adapter from '@sveltejs/adapter-static';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

export default defineConfig({
	server: {
		proxy: {
			'/api': { target: 'http://127.0.0.1:18080', changeOrigin: false }
		}
	},
	plugins: [
		tailwindcss(),
		paraglideVitePlugin({
			project: './project.inlang',
			outdir: './src/paraglide/'
		}),
		sveltekit({
			preprocess: vitePreprocess(),
			adapter: adapter({
				pages: 'dist',
				assets: 'dist',
				fallback: 'index.html',
				precompress: false,
				strict: true
			})
		})
	],
	build: {
		target: 'es2020',
		cssCodeSplit: true,
		rollupOptions: {
			output: {
			manualChunks(id) {
				if (id.includes('node_modules/echarts') || id.includes('node_modules/zrender')) {
					return 'echarts';
				}
				// The 3D topology renderer (#635) loads three.js + d3-force-3d
				// only on the first 2D→3D toggle (dynamic import) — keep them
				// out of the eager vendor bundle.
				if (id.includes('node_modules/three') || id.includes('node_modules/d3-force-3d')) {
					return 'three';
				}
				if (id.includes('node_modules')) {
					return 'vendor';
				}
			}
			}
		}
	}
});
