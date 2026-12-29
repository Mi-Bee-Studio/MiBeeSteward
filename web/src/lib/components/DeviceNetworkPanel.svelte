<!--
  SPDX-License-Identifier: AGPL-3.0-or-later
  Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
  This file is part of MiBee Steward, distributed under the GNU Affero General
  Public License v3.0 or later. See LICENSE for the full text. A commercial
  license is available for use cases the AGPL does not accommodate. See
  LICENSE-COMMERCIAL.md.
-->

<script lang="ts">
	import { m } from '#lib/i18n-paraglide.ts';
	import { formatDateTime as formatTimestamp } from '#lib/utils/index.ts';
	import { certStatus, certDayDelta } from '#lib/utils/certs.ts';
	import type { Device, DeviceNeighbor, DeviceSpeaks, DeviceSighting, DeviceInterfaceRow, TLSPortCerts } from '#lib/types/index.ts';
	import type { DeviceDiagnosis } from '#lib/types/diagnosis.ts';
	import DiagnosisAIExplanation from '#lib/components/DiagnosisAIExplanation.svelte';

	let {
		device,
		deviceId,
		neighbors, neighborsError,
		speaks, sightings, interfaces,
		networkVlans,
		diagnosis,
		tlsCerts, tlsCertsError, error,
		diagnosisSummaryLabel, diagnosisKindLabel, diagnosisCodeLabel,
		fetchNeighbors, fetchTLSCerts, openCertModal, fmtBytes, certDayShort
	}: {
		device: Device | null;
		deviceId: number;
		neighbors: DeviceNeighbor[];
		neighborsError: string;
		speaks: DeviceSpeaks[];
		sightings: DeviceSighting[];
		interfaces: DeviceInterfaceRow[];
		networkVlans: Array<{ id: number; vlan_tag: number; name: string | null; description: string | null }> | null;
		diagnosis: DeviceDiagnosis | null;
		tlsCerts: TLSPortCerts[];
		tlsCertsError: string;
		error: string;
		diagnosisSummaryLabel: (code: string) => string;
		diagnosisKindLabel: (kind: string) => string;
		diagnosisCodeLabel: (code: string) => string;
		fetchNeighbors: () => Promise<void> | void;
		fetchTLSCerts: () => Promise<void> | void;
		openCertModal: (port: TLSPortCerts) => void;
		fmtBytes: (n: number) => string;
		certDayShort: (port: TLSPortCerts) => string;
	} = $props();
</script>

	<!-- VLANs observed on this device's network (Q-BRIDGE-MIB, #273) -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/></svg>
				{m['devicedetail.Network Vlans']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['devicedetail.Network Vlans Desc']()}</p>
			{#if networkVlans === null}
				<p class="text-xs text-muted py-2">…</p>
			{:else if networkVlans.length === 0}
				<p class="text-xs text-muted py-2">{m['devicedetail.Network Vlans Empty']()}</p>
			{:else}
				<div class="flex flex-wrap gap-2">
					{#each networkVlans as v (v.id)}
						<span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-primary/10 text-primary text-xs">
							<span class="font-mono font-semibold">VLAN {v.vlan_tag}</span>
							{#if v.name}<span class="text-primary/80">{v.name}</span>{/if}
						</span>
					{/each}
				</div>
			{/if}
		</div>
	{/if}

	<!-- Traffic Profile (speaks-with, #500): passive flow aggregates per
	     peer — heaviest first. Empty until the eBPF observer runs on a
	     vantage that sees this device's traffic. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>
				{m['topology.Speaks']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Speaks Desc']()}</p>
			{#if speaks.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Speaks Peer']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Speaks Out']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Speaks In']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each speaks as sp}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 text-sm">
										{#if sp.peer_device_id}
											<a href={`/devices/detail/${sp.peer_device_id}`} class="text-primary hover:underline font-medium">
												{sp.peer_name ?? sp.peer_ip}
											</a>
											{#if sp.peer_ip && sp.peer_name}
												<span class="block text-xs text-text-muted font-mono">{sp.peer_ip}</span>
											{/if}
										{:else}
											<span class="font-mono text-xs">{sp.peer_ip}</span>
											<span class="ml-2 text-xs px-1.5 py-0.5 rounded bg-bg-hover text-text-muted">{m['topology.Speaks External']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 font-mono text-xs">{fmtBytes(sp.bytes_out)}</td>
									<td class="px-3 py-2 font-mono text-xs">{fmtBytes(sp.bytes_in)}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{sp.last_seen}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-xs text-text-muted italic">{m['topology.Speaks Empty']()}</p>
			{/if}
		</div>
	{/if}

	<!-- Interface Census (#529): IF-MIB ports with per-port addresses. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6 12h.01M10 12h.01M14 12h.01M18 12h.01"/></svg>
				{m['topology.Interfaces']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Interfaces Desc']()}</p>
			{#if interfaces.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces IfIndex']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces Port']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces MAC']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces IP']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Interfaces Speed']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each interfaces as ifc}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{ifc.if_index}</td>
									<td class="px-3 py-2 text-sm">{ifc.if_name}</td>
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{ifc.mac_address || '—'}</td>
									<td class="px-3 py-2 font-mono text-xs">{ifc.ip_address || '—'}</td>
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{ifc.speed ? `${ifc.speed} Mbps` : '—'}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-xs text-text-muted italic">{m['topology.Interfaces Empty']()}</p>
			{/if}
		</div>
	{/if}

	<!-- Network-anomaly diagnosis (#761): classified verdict + evidence chain,
	     computed on demand over the sightings/snapshot/change facts. -->
	{#if device && diagnosis}
		<div class="scan-info-panel mt-4" data-diagnosis-panel>
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg>
				{m['topology.Diagnosis']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Diagnosis Desc']()}</p>

			<!-- Verdict row -->
			<div class="flex flex-wrap items-center gap-2 mb-2">
				{#if diagnosis?.status === 'anomaly'}
					<span class="px-2 py-0.5 rounded text-xs font-medium bg-red-500/10 text-red-500">{m['topology.Diagnosis Verdict Anomaly']()}</span>
				{:else if diagnosis?.status === 'watch'}
					<span class="px-2 py-0.5 rounded text-xs font-medium bg-amber-500/10 text-amber-600">{m['topology.Diagnosis Verdict Watch']()}</span>
				{:else}
					<span class="px-2 py-0.5 rounded text-xs font-medium bg-green-500/10 text-green-600">{m['topology.Diagnosis Verdict Healthy']()}</span>
				{/if}
				{#if diagnosis?.classification}
					<span class="px-1.5 py-0.5 rounded bg-bg-hover text-text-muted font-mono text-xs">{diagnosis?.classification ? diagnosisCodeLabel(diagnosis.classification) : ''}</span>
				{/if}
				{#if diagnosis?.confidence}
					<span class="px-1.5 py-0.5 rounded bg-primary/10 text-primary text-xs">{diagnosis?.confidence === 'high' ? m['topology.Diagnosis Confidence High']() : m['topology.Diagnosis Confidence Medium']()}</span>
				{/if}
			</div>
			<p class="text-sm mb-3">{diagnosisSummaryLabel(diagnosis?.status === 'healthy' ? '' : diagnosis?.classification ?? '')}</p>

			<!-- Findings + evidence chain -->
			{#if diagnosis?.findings?.length > 0}
				<div class="space-y-2 mb-3">
					{#each diagnosis?.findings ?? [] as f}
						<div class="border border-border/60 rounded-lg p-2">
							<div class="flex items-center gap-2">
								<span class="w-1.5 h-1.5 rounded-full {f.severity === 'critical' ? 'bg-red-500' : f.severity === 'warning' ? 'bg-amber-500' : 'bg-blue-400'}"></span>
								<span class="text-xs font-medium">{diagnosisCodeLabel(f.code)}</span>
							</div>
							<p class="text-xs text-text-muted mt-1">{diagnosisSummaryLabel(f.code)}</p>
							{#if f.evidence.length > 0}
								<details class="mt-1">
									<summary class="text-xs text-primary cursor-pointer">{m['topology.Diagnosis Evidence']()} ({f.evidence.length})</summary>
									<ul class="mt-1 space-y-0.5">
										{#each f.evidence as e}
											<li class="text-xs text-text-muted break-all">
												<span class="px-1 py-0.5 rounded bg-bg-hover text-text-muted mr-1">{diagnosisKindLabel(e.kind)}</span>
												<span class="font-mono">{e.detail}</span>
											</li>
										{/each}
									</ul>
								</details>
							{/if}
						</div>
					{/each}
				</div>
			{/if}

			<!-- Address timeline with liveness facts -->
			{#if diagnosis?.addresses?.length > 0}
				<div class="overflow-x-auto mb-2">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col IP']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col State']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col Flaps']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Diagnosis Col Seen']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each diagnosis?.addresses ?? [] as a}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 font-mono text-xs">
										{a.ip_address}
										{#if a.current}<span class="ml-1 px-1 py-0.5 rounded bg-primary/10 text-primary text-[10px]">{m['topology.Diagnosis Current']()}</span>{/if}
									</td>
									<td class="px-3 py-2 text-xs">
										{#if a.alive}
											<span class="text-green-600">{m['topology.Diagnosis Alive']()}</span>
										{:else if a.missing_scans < 0}
											<span class="text-text-muted italic">{m['topology.Diagnosis Never Alive']()}</span>
										{:else}
											<span class="text-red-500">{m['topology.Diagnosis Dead']()} ({a.missing_scans})</span>
										{/if}
									</td>
									<td class="px-3 py-2 font-mono text-xs">{a.flap_count < 0 ? '-' : a.flap_count}</td>
									<td class="px-3 py-2 font-mono text-xs">{a.see_count}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{a.last_seen}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}

			<!-- Sibling identity rows -->
			{#if diagnosis.siblings.length > 0}
				<p class="text-xs text-text-muted">
					<span class="font-medium">{m['topology.Diagnosis Siblings']()}:</span>
					{#each diagnosis.siblings as sib, i}
						<span class="font-mono">#{sib.id} {sib.ip_address}{sib.mac_address ? ` (${sib.mac_address})` : ''}</span>{i < diagnosis.siblings.length - 1 ? ', ' : ''}
					{/each}
				</p>
			{/if}

			<!-- Explicit-only AI interpretation. The component performs a safe
			     status GET, but never requests an explanation until clicked. -->
			<DiagnosisAIExplanation {deviceId} {diagnosis} />
		</div>
	{/if}

	<!-- Sighting History (#527): address observations with vantage
	     provenance - the roaming/move archaeology feed. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>
				{m['topology.Sightings']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Sightings Desc']()}</p>
			{#if sightings.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings IP']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings Vantage']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings Source']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings Count']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Sightings First Seen']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each sightings as sg}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 font-mono text-xs">{sg.ip_address}</td>
									<td class="px-3 py-2 text-xs">
										{#if sg.vantage}
											<span class="px-1.5 py-0.5 rounded bg-bg-hover text-text-muted font-mono">{sg.vantage}</span>
										{:else}
											<span class="px-1.5 py-0.5 rounded bg-primary/10 text-primary">{m['topology.Sightings Local']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 text-xs text-text-muted font-mono">{sg.source}</td>
									<td class="px-3 py-2 font-mono text-xs">{sg.see_count}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{sg.first_seen}</td>
									<td class="px-3 py-2 text-xs text-text-muted">{sg.last_seen}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-xs text-text-muted italic">{m['topology.Sightings Empty']()}</p>
			{/if}
		</div>
	{/if}

	<!-- L2 Neighbors (Bridge-MIB / LLDP adjacency): always shown so users know
	     this section exists; empty state explains how to populate it. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M9 6h6"/><path d="M6 9v6"/><path d="M18 9v6"/></svg>
				{m['topology.Neighbors']()}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['topology.Neighbors Desc']()}</p>
			{#if neighborsError}
				<div class="mb-3 px-4 py-2 bg-error/10 border border-error/30 rounded-lg text-sm text-error flex items-center justify-between gap-2">
					<span>{neighborsError}</span>
					<button class="btn btn-sm btn-ghost" onclick={fetchNeighbors}>{m['common.Retry']()}</button>
				</div>
			{:else if neighbors.length > 0}
				<div class="overflow-x-auto">
					<table class="w-full text-left border border-border rounded-lg overflow-hidden">
						<thead class="bg-bg/50 border-b border-border">
							<tr>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Neighbor Device']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col MAC']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Protocol']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Local Port']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Remote Port']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['topology.Neighbors Vantage']()}</th>
								<th class="px-3 py-2 text-xs font-medium text-text-muted uppercase tracking-wide">{m['devicedetail.Col Last Seen']()}</th>
							</tr>
						</thead>
						<tbody>
							{#each neighbors as nb}
								<tr class="border-b border-border/50 last:border-b-0">
									<td class="px-3 py-2 text-sm">
										{#if nb.neighbor_device_id}
											<a href={`/devices/detail/${nb.neighbor_device_id}`} class="text-primary hover:underline font-medium">
												{nb.neighbor_name ?? nb.neighbor_ip ?? nb.neighbor_mac}
											</a>
											{#if nb.neighbor_ip && nb.neighbor_name}
												<span class="block text-xs text-text-muted font-mono">{nb.neighbor_ip}</span>
											{/if}
											{#if nb.neighbor_type}
												<span class="ml-2 text-xs px-1.5 py-0.5 rounded bg-primary/10 text-primary">{nb.neighbor_type}</span>
											{/if}
										{:else}
											<span class="text-text-muted italic text-xs">{m['topology.Unidentified Neighbor']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 font-mono text-xs text-text-muted">{nb.neighbor_mac}</td>
									<td class="px-3 py-2">
										<span class="text-xs px-2 py-0.5 rounded-full font-mono {nb.protocol === 'LLDP' ? 'bg-blue-500/10 text-blue-400' : 'bg-emerald-500/10 text-emerald-400'}">{nb.protocol}</span>
									</td>
									<td class="px-3 py-2 font-mono text-xs text-text">{nb.local_port ?? '-'}</td>
									<td class="px-3 py-2 font-mono text-xs text-text">{nb.remote_port ?? '-'}</td>
									<td class="px-3 py-2 text-xs">
										{#if nb.agent_id}
											<span class="px-1.5 py-0.5 rounded bg-bg-hover text-text-muted font-mono" title={m['topology.Neighbors Vantage']()}>{nb.agent_id}</span>
										{:else}
											<span class="px-1.5 py-0.5 rounded bg-primary/10 text-primary">{m['topology.Sightings Local']()}</span>
										{/if}
									</td>
									<td class="px-3 py-2 text-xs text-text-muted">{formatTimestamp(nb.last_seen)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<!-- Empty state: explain how to populate, so the panel isn't a mystery. -->
				<div class="border border-dashed border-border rounded-lg p-4 text-center">
					<p class="text-sm text-text-muted">{m['topology.No Neighbors Yet']()}</p>
					<p class="text-xs text-text-muted mt-1">{m['topology.No Neighbors Hint']()}</p>
				</div>
			{/if}
		</div>
	{/if}

	<!-- TLS Certificates (host_tls_certs): per-port rows; click a row to open
	     the certificate Modal with the full chain + PEM. Always shown so users
	     know the section exists; empty state explains how to populate it. -->
	{#if device}
		<div class="scan-info-panel mt-4">
			<h3 class="scan-info-title">
				<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-primary" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>
				{m['certificates.Title']()}
				{#if tlsCerts.length > 0}
					<span class="text-xs text-text-muted font-normal ml-1">({tlsCerts.length})</span>
				{/if}
			</h3>
			<p class="text-xs text-text-muted mb-3">{m['certificates.NoCertificatesHint']()}</p>
			{#if tlsCertsError}
				<div class="mb-3 px-4 py-2 bg-error/10 border border-error/30 rounded-lg text-sm text-error flex items-center justify-between gap-2">
					<span>{tlsCertsError}</span>
					<button class="btn btn-sm btn-ghost" onclick={fetchTLSCerts}>{m['common.Retry']()}</button>
				</div>
			{:else if tlsCerts.length > 0}
				<div class="tls-cert-list">
					{#each tlsCerts as portCerts (portCerts.port)}
						<button
							type="button"
							class="tls-cert-row"
							data-status={certStatus(portCerts)}
							onclick={() => openCertModal(portCerts)}
							aria-label={m['certificates.ViewDetails']()}
						>
							<div class="tls-cert-port">
								<span class="tls-cert-port-num">:{portCerts.port}</span>
								{#if portCerts.tls_version}
									<span class="tls-cert-tls">{portCerts.tls_version}</span>
								{/if}
							</div>
							<div class="tls-cert-identity">
								{#if portCerts.error}
									<span class="tls-cert-cn text-text-muted italic">{m['certificates.CollectionError']()}</span>
								{:else if portCerts.leaf}
									<span class="tls-cert-cn">{portCerts.leaf.subject_cn || portCerts.leaf.subject}</span>
									<span class="tls-cert-issuer">{m['certificates.Issuer']()}: {portCerts.leaf.issuer_cn || portCerts.leaf.issuer_org}</span>
								{/if}
							</div>
							<div class="tls-cert-meta">
								{#if !portCerts.error && portCerts.leaf}
									<span class="tls-cert-day" data-status={certStatus(portCerts)}>
										{certDayShort(portCerts)}
									</span>
								{/if}
								{#if portCerts.leaf?.self_signed}
									<span class="tls-tag tls-tag-self">{m['certificates.SelfSigned']()}</span>
								{/if}
								{#if portCerts.trusted}
									<span class="tls-tag tls-tag-trusted">{m['certificates.Trusted']()}</span>
								{/if}
								<svg xmlns="http://www.w3.org/2000/svg" class="w-4 h-4 text-text-muted" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 18 6-6-6-6"/></svg>
							</div>
						</button>
					{/each}
				</div>
			{:else}
				<div class="border border-dashed border-border rounded-lg p-4 text-center">
					<p class="text-sm text-text-muted">{m['certificates.NoCertificates']()}</p>
				</div>
			{/if}
		</div>
	{/if}


<style>
	.tls-cert-row {
		display: flex;
		align-items: center;
		gap: 0.875rem;
		width: 100%;
		padding: 0.625rem 0.75rem;
		border: 1px solid var(--color-border);
		border-left-width: 3px;
		border-radius: var(--radius-sm);
		cursor: pointer;
		transition: background 0.15s ease, border-color 0.15s ease;
		background: var(--color-surface);
		/* <button> reset so it renders like the old <div> (full width, left-aligned,
		   inherits text color/font: button defaults to centered/its own font). */
		text-align: left;
		font: inherit;
		color: inherit;
	}
	.tls-cert-row:hover {
		background: var(--color-surface-2);
		border-color: var(--color-primary);
	}
	.tls-cert-row:focus-visible {
		outline: 2px solid var(--color-primary);
		outline-offset: 1px;
	}
	/* Left-border color signals the cert status at a glance. */
	.tls-cert-row[data-status='valid'] { border-left-color: var(--color-success); }
	.tls-cert-row[data-status='expiring'] { border-left-color: var(--color-warning); }
	.tls-cert-row[data-status='expired'],
	.tls-cert-row[data-status='error'] { border-left-color: var(--color-error); }

	.tls-cert-port {
		display: flex;
		flex-direction: column;
		align-items: flex-start;
		gap: 0.125rem;
		min-width: 3.5rem;
		flex-shrink: 0;
	}
	.tls-cert-port-num {
		font-family: var(--font-mono, monospace);
		font-size: 0.875rem;
		font-weight: 600;
		color: var(--color-text);
	}
	.tls-cert-tls {
		font-size: 0.625rem;
		font-family: var(--font-mono, monospace);
		color: var(--color-text-muted);
	}

	.tls-cert-identity {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		gap: 0.125rem;
	}
	.tls-cert-cn {
		font-size: 0.8125rem;
		font-weight: 500;
		color: var(--color-text);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.tls-cert-issuer {
		font-size: 0.6875rem;
		color: var(--color-text-muted);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}

	.tls-cert-meta {
		display: flex;
		align-items: center;
		gap: 0.375rem;
		flex-shrink: 0;
	}
	.tls-cert-day {
		font-size: 0.6875rem;
		font-weight: 600;
		font-family: var(--font-mono, monospace);
		padding: 0.125rem 0.4375rem;
		border-radius: var(--radius-sm);
	}
	.tls-cert-day[data-status='valid'] {
		background: color-mix(in srgb, var(--color-success) 14%, transparent);
		color: var(--color-success);
	}
	.tls-cert-day[data-status='expiring'] {
		background: color-mix(in srgb, var(--color-warning) 14%, transparent);
		color: var(--color-warning);
	}
	.tls-cert-day[data-status='expired'],
	.tls-cert-day[data-status='error'] {
		background: color-mix(in srgb, var(--color-error) 14%, transparent);
		color: var(--color-error);
	}
	.tls-tag {
		font-size: 0.625rem;
		font-weight: 600;
		text-transform: uppercase;
		letter-spacing: 0.02em;
		padding: 0.125rem 0.4375rem;
		border-radius: 9999px;
	}
	.tls-tag-self {
		background: color-mix(in srgb, var(--color-warning) 16%, transparent);
		color: var(--color-warning);
	}
	.tls-tag-trusted {
		background: color-mix(in srgb, var(--color-success) 16%, transparent);
		color: var(--color-success);
	}
</style>
