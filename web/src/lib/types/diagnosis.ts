/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
 * Mirror of the /api/v1/devices/{id}/diagnosis response contract (#761).
 */

export interface DiagnosisEvidence {
	kind: string;
	detail: string;
	at?: string;
}
export interface DiagnosisFinding {
	code: string;
	severity: 'info' | 'warning' | 'critical';
	summary: string;
	evidence: DiagnosisEvidence[];
}
export interface DiagnosisAddress {
	ip_address: string;
	macs: string[];
	alive: boolean;
	missing_scans: number;
	flap_count: number;
	see_count: number;
	first_seen: string;
	last_seen: string;
	sources: string[];
	vantages: string[];
	current: boolean;
}
export interface DiagnosisSibling {
	id: number;
	name: string;
	status: string;
	ip_address: string;
	mac_address?: string;
	hostname?: string;
	network_id: number;
	last_seen?: string;
}
export interface DeviceDiagnosis {
	device_id: number;
	device_name: string;
	device_mac?: string;
	device_ip?: string;
	device_status: string;
	status: 'anomaly' | 'watch' | 'healthy';
	classification: string;
	confidence?: string;
	summary: string;
	findings: DiagnosisFinding[];
	addresses: DiagnosisAddress[];
	siblings: DiagnosisSibling[];
	generated_at: string;
}