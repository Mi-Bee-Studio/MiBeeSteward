// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package domain

import "time"

// Wake capability is EVIDENCE, not configuration. "unknown" means no wake has
// been attempted (or the result was inconclusive); "verified" is stamped only
// after a sent magic packet is followed by an observed offline->online
// transition; "failed" means the last attempt was sent but no online
// transition was observed within the verification window. A failed attempt is
// NOT proof that the device lacks WoL support (BIOS/NIC settings, VLANs, WiFi,
// Fast Startup and simple timing all produce the same observation).
const (
	WakeCapabilityUnknown  = "unknown"
	WakeCapabilityVerified = "verified"
	WakeCapabilityFailed   = "failed"
)

// Wake attempt status state machine:
//
//	queued -> sent -> online
//	queued -> expired          (agent never polled before the command TTL)
//	queued/sent -> failed      (sender rejected/errored)
//	sent -> timeout            (no observed online transition in time)
const (
	WakeAttemptQueued  = "queued"
	WakeAttemptSent    = "sent"
	WakeAttemptOnline  = "online"
	WakeAttemptTimeout = "timeout"
	WakeAttemptFailed  = "failed"
	WakeAttemptExpired = "expired"
)

// Wake sender kinds. "remote" is RESERVED for the future paid P2P/mobile-app
// relay; this release rejects it (403 when wake.remote.enabled is false, 501
// when enabled but not implemented). LAN deployments use center or agent.
const (
	WakeSenderCenter = "center"
	WakeSenderAgent  = "agent"
	WakeSenderRemote = "remote"
)

// Wake source distinguishes a user click from a cron schedule.
const (
	WakeSourceManual   = "manual"
	WakeSourceSchedule = "schedule"
)

// WakeConfig is the per-device wake projection returned by the API. The
// capability fields are evidence written by the verifier; the override fields
// are configuration.
type WakeConfig struct {
	DeviceID          int64      `json:"device_id"`
	Enabled           bool       `json:"enabled"`
	MACOverride       string     `json:"mac_override"`
	BroadcastOverride string     `json:"broadcast_override"`
	Port              int        `json:"port"`
	Capability        string     `json:"capability"`
	VerifiedAt        *time.Time `json:"verified_at,omitempty"`
	LastWakeResult    string     `json:"last_wake_result"`
	LastWakeAt        *time.Time `json:"last_wake_at,omitempty"`
}

// WakeAttempt is one wake request. DeviceName is populated on list/detail
// projections for the UI; it is empty on bare DB-shaped responses.
type WakeAttempt struct {
	ID             int64      `json:"id"`
	DeviceID       int64      `json:"device_id"`
	DeviceName     string     `json:"device_name,omitempty"`
	RequestedBy    *int64     `json:"requested_by,omitempty"`
	Source         string     `json:"source"`
	ScheduleID     *int64     `json:"schedule_id,omitempty"`
	SenderKind     string     `json:"sender_kind"`
	SenderID       string     `json:"sender_id"`
	MAC            string     `json:"mac"`
	IP             string     `json:"ip"`
	Broadcast      string     `json:"broadcast"`
	Port           int        `json:"port"`
	Status         string     `json:"status"`
	Error          string     `json:"error"`
	AgentCommandID *int64     `json:"agent_command_id,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	SentAt         *time.Time `json:"sent_at,omitempty"`
	OnlineAt       *time.Time `json:"online_at,omitempty"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
}

// WakeStatus is the read projection behind the device-detail wake card:
// effective config, latest attempt, and whether a sender is currently
// available (and why not).
type WakeStatus struct {
	Enabled       bool         `json:"enabled"`
	Config        WakeConfig   `json:"config"`
	LatestAttempt *WakeAttempt `json:"latest_attempt,omitempty"`
	SenderKind    string       `json:"sender_kind"`
	SenderID      string       `json:"sender_id"`
	Available     bool         `json:"available"`
	Reason        string       `json:"reason"`
	RemoteEnabled bool         `json:"remote_enabled"`
}

// WakeSchedule is a cron-driven wake rule. DeviceName/DeviceIP/NetworkID are
// joined projections for the UI.
type WakeSchedule struct {
	ID            int64      `json:"id"`
	DeviceID      int64      `json:"device_id"`
	DeviceName    string     `json:"device_name"`
	DeviceIP      string     `json:"device_ip"`
	NetworkID     *int64     `json:"network_id,omitempty"`
	DeviceStatus  string     `json:"device_status"`
	Name          string     `json:"name"`
	CronExpr      string     `json:"cron_expr"`
	Timezone      string     `json:"timezone"`
	Enabled       bool       `json:"enabled"`
	NextRunAt     *time.Time `json:"next_run_at,omitempty"`
	LastRunAt     *time.Time `json:"last_run_at,omitempty"`
	LastAttemptID *int64     `json:"last_attempt_id,omitempty"`
	LastStatus    string     `json:"last_status"`
	CreatedBy     *int64     `json:"created_by,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

// WakeRequest is the service-level action input. Actor fields are only used
// for audit logging; the HTTP layer fills them from the request context.
type WakeRequest struct {
	Force      bool
	Sender     string // "" / auto, center, agent, remote
	Source     string // manual | schedule
	ScheduleID *int64
	UserID     *int64
	IPAddress  string
	UserAgent  string
}

// WakeConfigInput is the per-device override write body.
type WakeConfigInput struct {
	Enabled           *bool   `json:"enabled,omitempty"`
	MACOverride       *string `json:"mac_override,omitempty"`
	BroadcastOverride *string `json:"broadcast_override,omitempty"`
	Port              *int    `json:"port,omitempty"`
}

// WakeScheduleInput is the schedule create/update body.
type WakeScheduleInput struct {
	DeviceID int64  `json:"device_id"`
	Name     string `json:"name"`
	CronExpr string `json:"cron_expr"`
	Timezone string `json:"timezone"`
	Enabled  *bool  `json:"enabled,omitempty"`
}
