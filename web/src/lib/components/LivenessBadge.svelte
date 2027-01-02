<!--
  SPDX-License-Identifier: AGPL-3.0-or-later

  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

  This file is part of MiBee Steward, distributed under the GNU Affero
  General Public License v3.0 or later; see the LICENSE for the full text. A
  commercial license is available for use cases the AGPL does not
  accommodate; see LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { m } from '#lib/i18n-paraglide.ts';
	import { formatLivenessAge, type LivenessBasis, type LivenessInfo } from '#lib/utils/liveness.ts';

	// The basis badge shown wherever a device's liveness is displayed (list
	// rows, the expanded row, the detail page). Message keys are static
	// literals: the i18n coverage guard forbids dynamic keys.
	let { info }: { info: LivenessInfo } = $props();

	const basisLabel = $derived(((): string => {
		switch (info.basis as LivenessBasis) {
			case 'icmp': return m['devices.Liveness icmp']();
			case 'tcp': return m['devices.Liveness tcp']();
			case 'snmp': return m['devices.Liveness snmp']();
			case 'app': return m['devices.Liveness app']();
			case 'udp': return m['devices.Liveness udp']();
			case 'arp': return m['devices.Liveness arp']();
			case 'passive': return m['devices.Liveness passive']();
			default: return '';
		}
	})());

	const age = $derived(formatLivenessAge(info.at));
	const ageLabel = $derived(age === '' ? '' : age === '0m' ? m['devices.Liveness Just Now']() : m['devices.Liveness Age']({ age }));
</script>

<span class="inline-flex items-center gap-1.5 flex-wrap" data-liveness-basis={info.basis}>
	<span class="badge {info.passive ? 'badge-warning' : 'badge-success'}" title={info.bases.length > 1 ? info.bases.join(' · ') : m['devices.Liveness Basis Hint']()}>
		{basisLabel}
	</span>
	{#if info.passive && info.basis !== 'passive'}
		<span class="badge badge-warning" title={m['devices.Liveness Passive Hint']()}>{m['devices.Liveness Passive']()}</span>
	{/if}
	{#if info.at}
		<span class="text-xs text-muted" title={info.at}>{ageLabel}</span>
	{/if}
</span>
