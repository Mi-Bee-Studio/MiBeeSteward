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
import type { CopilotExplanation, CopilotStatus } from '#lib/types/index.ts';

const mocks = vi.hoisted(() => ({
	authState: {
		user: { id: 1, username: 'operator', email: 'operator@example.com', role: 'operator' },
		token: 'test-token'
	},
	get: vi.fn(),
	post: vi.fn()
}));

vi.mock('#lib/stores/auth.ts', () => ({
	auth: {
		subscribe: (fn: (value: typeof mocks.authState) => void) => {
			fn(mocks.authState);
			return () => {};
		}
	}
}));
vi.mock('#lib/api/client.ts', () => ({
	api: { get: mocks.get, post: mocks.post },
	ApiError: class ApiError extends Error {},
	SessionExpiredError: class SessionExpiredError extends Error {}
}));

import DiagnosisAIExplanation from '#lib/components/DiagnosisAIExplanation.svelte';

const diagnosis = {
	findings: [
		{
			code: 'stale_arp_scan_artifact',
			evidence: [
				{ kind: 'sighting', detail: 'single MAC observed at 4 distinct addresses' },
				{ kind: 'snapshot', detail: '192.168.2.42 has no live scan response' }
			]
		}
	]
};

function status(overrides: Partial<CopilotStatus> = {}): CopilotStatus {
	return {
		enabled: true,
		configured: true,
		provider_model: 'qwen3',
		timeout_seconds: 30,
		...overrides
	};
}

function explanation(overrides: Partial<CopilotExplanation> = {}): CopilotExplanation {
	return {
		ai_generated: true,
		provider: 'openai_compatible',
		model: 'qwen3',
		generated_at: '2026-11-29T10:00:00Z',
		summary: 'The address history is consistent with a stale ARP-cache artifact.',
		findings: [
			{
				finding_index: 0,
				explanation: 'Repeated observations without a live response support the stale-address interpretation.',
				evidence_indices: [1, 0]
			}
		],
		caveats: ['Confirm with a fresh active scan before changing network policy.'],
		truncated: false,
		usage: { prompt_tokens: 420, completion_tokens: 95, total_tokens: 515 },
		...overrides
	};
}

function renderPanel() {
	return render(DiagnosisAIExplanation, { deviceId: 7, diagnosis });
}

async function readyExplain(): Promise<HTMLElement> {
	const button = await screen.findByRole('button', { name: /Explain diagnosis|解释诊断/ });
	await waitFor(() => expect(button).toBeEnabled());
	return button;
}

describe('DiagnosisAIExplanation', () => {
	beforeEach(() => {
		localStorage.setItem('lang', 'en');
		mocks.authState.user.role = 'operator';
		mocks.get.mockReset().mockResolvedValue(status());
		mocks.post.mockReset().mockResolvedValue(explanation());
	});

	it('does not show the action or check status for a viewer', () => {
		mocks.authState.user.role = 'viewer';
		const { container } = renderPanel();

		expect(container.querySelector('[data-copilot-explanation]')).toBeNull();
		expect(screen.queryByRole('button', { name: /Explain/ })).toBeNull();
		expect(mocks.get).not.toHaveBeenCalled();
		expect(mocks.post).not.toHaveBeenCalled();
	});

	it.each(['admin', 'operator'])('requests an explanation only after an explicit %s click', async (role) => {
		mocks.authState.user.role = role;
		renderPanel();

		const explain = await readyExplain();
		expect(mocks.get).toHaveBeenCalledWith('/copilot/status');
		expect(mocks.post).not.toHaveBeenCalled();

		await fireEvent.click(explain);

		await waitFor(() => expect(mocks.post).toHaveBeenCalledTimes(1));
		expect(mocks.post).toHaveBeenCalledWith(
			'/devices/7/diagnosis/explanations',
			{ locale: 'en' },
			expect.any(Object)
		);
		expect(await screen.findByText('The address history is consistent with a stale ARP-cache artifact.')).toBeInTheDocument();
		expect(screen.getByText(/AI-generated content may be incorrect/)).toBeInTheDocument();
		expect(screen.getByText('openai_compatible')).toBeInTheDocument();
		expect(screen.getByText('qwen3')).toBeInTheDocument();
		const usage = screen.getByLabelText('Token usage');
		expect(usage).toHaveTextContent('Prompt: 420');
		expect(usage).toHaveTextContent('Completion: 95');
		expect(usage).toHaveTextContent('Total: 515');
	});

	it('sends the current locale with the explicit request', async () => {
		localStorage.setItem('lang', 'zh');
		renderPanel();
		await fireEvent.click(await readyExplain());

		await waitFor(() => expect(mocks.post).toHaveBeenCalledTimes(1));
		expect(mocks.post.mock.calls[0][1]).toEqual({ locale: 'zh' });
	});

	it.each<[CopilotStatus, string]>([
		[status({ enabled: false }), 'AI explanations are disabled by the administrator.'],
		[status({ configured: false }), 'AI explanations are enabled, but no provider is configured. An administrator must finish the AI settings first.']
	])('disables Explain and explains unavailable status', async (copilotStatus, reason) => {
		mocks.get.mockResolvedValue(copilotStatus);
		renderPanel();

		expect(await screen.findByText(reason)).toBeInTheDocument();
		const explain = screen.getByRole('button', { name: 'Explain diagnosis' });
		expect(explain).toBeDisabled();
		await fireEvent.click(explain);
		expect(mocks.post).not.toHaveBeenCalled();
	});

	it('treats a status failure as best-effort and offers only a status retry', async () => {
		mocks.get.mockRejectedValueOnce(new Error('status offline'));
		renderPanel();

		expect(await screen.findByText('AI availability could not be checked. No explanation was requested.')).toBeInTheDocument();
		const explain = screen.getByRole('button', { name: 'Explain diagnosis' });
		expect(explain).toBeDisabled();
		expect(mocks.post).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Retry availability check' }));
		await waitFor(() => expect(explain).toBeEnabled());
		expect(mocks.get).toHaveBeenCalledTimes(2);
		expect(mocks.post).not.toHaveBeenCalled();
	});

	it('shows an in-flight state without issuing a duplicate request', async () => {
		let resolvePost!: (value: CopilotExplanation) => void;
		mocks.post.mockReturnValue(new Promise((resolve) => { resolvePost = resolve; }));
		renderPanel();
		const explain = await readyExplain();
		await fireEvent.click(explain);

		const loading = screen.getByRole('button', { name: 'Generating explanation…' });
		expect(loading).toBeDisabled();
		expect(loading).toHaveAttribute('aria-busy', 'true');
		await fireEvent.click(loading);
		expect(mocks.post).toHaveBeenCalledTimes(1);

		resolvePost(explanation());
		expect(await screen.findByText('AI summary')).toBeInTheDocument();
	});

	it('renders hostile provider text as text and maps finding/evidence references', async () => {
		const xssSummary = '<img src=x onerror="window.__copilotXss = true">';
		const xssFinding = '<script>window.__copilotXss = true</script>';
		const xssCaveat = '<svg onload="window.__copilotXss = true"></svg>';
		mocks.post.mockResolvedValue(explanation({
			summary: xssSummary,
			findings: [
				{ finding_index: 0, explanation: xssFinding, evidence_indices: [1, 0, 42] },
				{ finding_index: 9, explanation: 'Unknown finding reference.', evidence_indices: [] }
			],
			caveats: [xssCaveat],
			truncated: true
		}));
		const { container } = renderPanel();
		await fireEvent.click(await readyExplain());

		expect(await screen.findByText(xssSummary)).toBeInTheDocument();
		expect(screen.getByText(xssFinding)).toBeInTheDocument();
		expect(screen.getByText(xssCaveat)).toBeInTheDocument();
		expect(screen.getByText('stale_arp_scan_artifact')).toBeInTheDocument();
		expect(screen.getByText(/192\.168\.2\.42 has no live scan response/)).toBeInTheDocument();
		expect(screen.getByText(/single MAC observed at 4 distinct addresses/)).toBeInTheDocument();
		expect(screen.getAllByText(/Reference unavailable in the current diagnosis\./)).toHaveLength(2);
		expect(screen.getByText(/diagnosis facts sent to the provider were truncated/)).toBeInTheDocument();

		const panel = container.querySelector('[data-copilot-explanation]') as HTMLElement;
		expect(panel.querySelector('img, script, [onerror], [onload]')).toBeNull();
		expect((window as Window & { __copilotXss?: boolean }).__copilotXss).toBeUndefined();
	});

	it('shows a request error and retries only when clicked', async () => {
		mocks.post.mockRejectedValueOnce(new Error('provider unavailable'));
		renderPanel();
		await fireEvent.click(await readyExplain());

		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent('The AI explanation could not be generated.');
		expect(alert).toHaveTextContent('provider unavailable');
		expect(mocks.post).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByRole('button', { name: 'Retry explanation' }));
		expect(await screen.findByText('AI summary')).toBeInTheDocument();
		expect(mocks.post).toHaveBeenCalledTimes(2);
	});
});
