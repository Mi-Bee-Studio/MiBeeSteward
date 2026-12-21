/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 *
 * This file is part of MiBee Steward, distributed under the GNU Affero General
 * Public License v3.0 or later. See LICENSE-COMMERCIAL.md.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import type { CopilotSettings } from '#lib/types/index.ts';

const mocks = vi.hoisted(() => ({
	authState: {
		user: { id: 1, username: 'admin', email: 'admin@example.com', role: 'admin' },
		token: 'test-token'
	},
	get: vi.fn(),
	put: vi.fn(),
	addToast: vi.fn()
}));

vi.mock('#lib/stores/auth.ts', () => ({
	auth: {
		subscribe: (fn: (value: typeof mocks.authState) => void) => {
			fn(mocks.authState);
			return () => {};
		}
	}
}));
vi.mock('#lib/stores/toast.ts', () => ({ addToast: mocks.addToast }));
vi.mock('#lib/api/client.ts', () => ({
	api: { get: mocks.get, put: mocks.put },
	ApiError: class ApiError extends Error {},
	SessionExpiredError: class SessionExpiredError extends Error {}
}));

import AIPrivacySettings from '#lib/components/settings/AIPrivacySettings.svelte';

function settings(overrides: Partial<CopilotSettings> = {}): CopilotSettings {
	return {
		enabled: false,
		provider_type: 'openai_compatible',
		provider_base_url: 'http://127.0.0.1:11434/v1',
		provider_model: 'qwen3',
		api_key_configured: true,
		timeout_seconds: 30,
		max_concurrency: 2,
		max_input_tokens: 4000,
		max_input_bytes: 24576,
		max_output_tokens: 800,
		max_requests_per_day: 50,
		max_tokens_per_day: 50000,
		source: 'config',
		privacy_schema_version: 1,
		...overrides
	};
}

describe('AIPrivacySettings', () => {
	beforeEach(() => {
		localStorage.setItem('lang', 'en');
		mocks.authState.user.role = 'admin';
		mocks.get.mockReset().mockResolvedValue(settings());
		mocks.put.mockReset().mockResolvedValue(settings({ enabled: true, source: 'overlay' }));
		mocks.addToast.mockReset();
	});

	it('loads default-off settings, explains privacy, and never renders a secret input', async () => {
		const { container } = render(AIPrivacySettings);

		const toggle = await screen.findByRole('switch', { name: 'Enable AI Copilot' });
		expect(toggle).toHaveAttribute('aria-checked', 'false');
		expect(mocks.get).toHaveBeenCalledWith('/settings/copilot');
		expect(screen.getByText('API key configured')).toBeInTheDocument();
		expect(screen.getByText(/No request is sent until a user explicitly selects Explain/)).toBeInTheDocument();
		expect(screen.getByText(/Only typed, allowlisted, pseudonymized diagnosis facts/)).toBeInTheDocument();
		expect(screen.getByText(/Credentials, attachments, raw packets, and full device JSON/)).toBeInTheDocument();
		expect(screen.getByText(/Provider retention is outside Steward/)).toBeInTheDocument();
		expect(screen.getByText(/Steward does not persist prompts, provider responses, or AI explanations/)).toBeInTheDocument();
		expect(screen.getAllByText(/MIBEE_COPILOT_PROVIDER_API_KEY only/).length).toBeGreaterThan(0);
		expect(container.querySelector('input[type="password"]')).toBeNull();
		expect(container.querySelector('input[name="api_key"]')).toBeNull();
	});

	it('saves the complete secret-free form and updates source/key status', async () => {
		render(AIPrivacySettings);
		const toggle = await screen.findByRole('switch', { name: 'Enable AI Copilot' });
		await fireEvent.click(toggle);
		await fireEvent.change(screen.getByLabelText('Provider type'), { target: { value: 'openai' } });
		await fireEvent.input(screen.getByLabelText('Base URL'), { target: { value: 'https://llm.example/v1' } });
		await fireEvent.input(screen.getByLabelText('Model'), { target: { value: 'gpt-example' } });
		await fireEvent.input(screen.getByLabelText('Maximum requests per day'), { target: { value: '75' } });

		await fireEvent.click(screen.getByRole('button', { name: 'Save AI settings' }));

		await waitFor(() => expect(mocks.put).toHaveBeenCalledTimes(1));
		const [path, body] = mocks.put.mock.calls[0] as [string, Record<string, unknown>];
		expect(path).toBe('/settings/copilot');
		expect(body).toEqual({
			enabled: true,
			provider_type: 'openai',
			provider_base_url: 'https://llm.example/v1',
			provider_model: 'gpt-example',
			timeout_seconds: 30,
			max_concurrency: 2,
			max_input_tokens: 4000,
			max_input_bytes: 24576,
			max_output_tokens: 800,
			max_requests_per_day: 75,
			max_tokens_per_day: 50000
		});
		expect(body).not.toHaveProperty('api_key');
		expect(body).not.toHaveProperty('api_key_configured');
		expect(body).not.toHaveProperty('source');
		expect(body).not.toHaveProperty('privacy_schema_version');
		await waitFor(() => expect(screen.getAllByText('edited in web UI').length).toBeGreaterThan(0));
		expect(mocks.addToast).toHaveBeenCalledWith('success', 'AI Copilot settings saved');
	});

	it('shows save progress and a retryable inline error', async () => {
		let rejectSave!: (reason: unknown) => void;
		mocks.put.mockReturnValue(new Promise((_resolve, reject) => { rejectSave = reject; }));
		render(AIPrivacySettings);
		await screen.findByRole('switch', { name: 'Enable AI Copilot' });

		const save = screen.getByRole('button', { name: 'Save AI settings' });
		await fireEvent.click(save);
		expect(save).toBeDisabled();
		expect(save).toHaveAttribute('aria-busy', 'true');
		rejectSave(new Error('settings overlay unavailable'));

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('settings overlay unavailable');
		await waitFor(() => expect(save).not.toBeDisabled());
		expect(mocks.addToast).toHaveBeenCalledWith('error', 'settings overlay unavailable');
	});

	it('keeps load failures retryable without inventing settings', async () => {
		mocks.get.mockRejectedValueOnce(new Error('copilot settings unavailable'));
		render(AIPrivacySettings);

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('copilot settings unavailable');
		expect(screen.queryByRole('switch')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry loading settings' }));

		expect(await screen.findByRole('switch', { name: 'Enable AI Copilot' })).toHaveAttribute('aria-checked', 'false');
		expect(mocks.get).toHaveBeenCalledTimes(2);
	});
});
