// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"mibee-steward/internal/cidrutil"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/version"
	"mibee-steward/internal/wake"
)

// AgentCommandService is the write half of the center→agent command channel
// (issue #240: the agent_command handler was grandfathered charter debt). The
// agent-side reads (Poll) and the admin list view stay as handler
// passthroughs.
type AgentCommandService struct {
	queries          *db.Queries
	remoteOpsEnabled bool
	// allowReservedTargets mirrors scanner.allow_reserved_targets (#317 escape
	// hatch); softens only the reserved-range scan-target rejection.
	allowReservedTargets bool
	// minVersion resolves the runtime minimum agent version (nil = no gate).
	// Reads the settings overlay via the update service so policy PUTs apply
	// immediately without a restart.
	minVersion func() string
}

// SetMinVersionSource wires the runtime minimum-agent-version source used by
// the Enqueue gate. Nil-safe; an empty/dev minimum disables enforcement.
func (s *AgentCommandService) SetMinVersionSource(fn func() string) *AgentCommandService {
	s.minVersion = fn
	return s
}

// NewAgentCommandService constructs an AgentCommandService. remoteOpsEnabled
// is the center-side ops gate (#278): when false, enqueueing restart /
// config-reload / logs-tail fails with ErrRemoteOpsDisabled (403).
// allowReservedTargets mirrors scanner.allow_reserved_targets.
func NewAgentCommandService(queries *db.Queries, remoteOpsEnabled, allowReservedTargets bool) *AgentCommandService {
	return &AgentCommandService{queries: queries, remoteOpsEnabled: remoteOpsEnabled, allowReservedTargets: allowReservedTargets}
}

var (
	// ErrAgentIDRequired maps to 400.
	ErrAgentIDRequired = errors.New("agent_id is required")
	// ErrRemoteOpsDisabled maps to 403: ops commands are double-gated (#278);
	// center switch (agent_fleet.remote_ops_enabled) AND agent opt-in
	// (center.remote_ops_enabled on the agent). This error is the center gate.
	ErrRemoteOpsDisabled = errors.New("remote ops commands are disabled on the center (agent_fleet.remote_ops_enabled)")
	// ErrUnknownCommand maps to 400: the command isn't in the whitelist.
	ErrUnknownCommand = errors.New("unknown command")
	// ErrAgentVersionBelowMinimum maps to 403: the agent reported a version
	// older than agent_fleet.min_agent_version (or a dev/unknown version), so
	// work commands are refused until it upgrades. Update/rollback commands
	// remain allowed so the agent can converge.
	ErrAgentVersionBelowMinimum = errors.New("agent version is below the configured minimum")
)

// OpsCommands are the remote-operations command family (#278): they act on
// the agent PROCESS (restart / reload / read logs / self-update / rollback),
// not on the network. They need both the center switch and the agent opt-in;
// scan remains always-on.
var OpsCommands = map[string]bool{
	"restart":        true,
	"config-reload":  true,
	"logs-tail":      true,
	"agent-update":   true,
	"agent-rollback": true,
}

// IsAgentUpdateCommand reports whether command is one of the self-update
// control commands (enqueued by AgentUpdateService, not the generic endpoint).
func IsAgentUpdateCommand(command string) bool {
	return command == "agent-update" || command == "agent-rollback"
}

// ValidCommands is the full enqueue whitelist (scan + probe plans + the
// egress echo plan lane #718 + the gateway-profile probe #753 + gated ops +
// signed self-update/rollback).
func ValidCommands() map[string]bool {
	return map[string]bool{
		"scan":           true,
		"probe":          true,
		"egress":         true,
		"gateway_probe":  true,
		"wake":           true,
		"restart":        true,
		"config-reload":  true,
		"logs-tail":      true,
		"agent-update":   true,
		"agent-rollback": true,
	}
}

// IsOpsCommand reports whether a command belongs to the gated ops family.
func IsOpsCommand(command string) bool { return OpsCommands[command] }

// BoundaryError is a scan-target network-boundary rejection (issue #19,
// Layer 1). It carries the human-readable reason verbatim, the offending
// IPs, so the handler can return it as the 400 body unchanged.
type BoundaryError struct{ Reason string }

func (e *BoundaryError) Error() string { return e.Reason }

// Enqueue stores a command (currently "scan") for an agent to pick up on its
// next poll. For "scan" commands the requested targets must fall inside the
// agent's bound network CIDR, the earliest, cheapest defense against
// cross-subnet mis-dispatch (issue #19, Layer 1: exactly what let an agent
// scan the wrong subnet and strand 30 devices). A network with no CIDR
// configured degrades open with a warning (historical networks must not be
// locked out); out-of-network targets are a hard error.
func (s *AgentCommandService) Enqueue(ctx context.Context, agentID, command string, payload map[string]interface{}) (db.AgentCommand, error) {
	if agentID == "" {
		return db.AgentCommand{}, ErrAgentIDRequired
	}
	if command == "" {
		command = "scan"
	}
	if !ValidCommands()[command] {
		return db.AgentCommand{}, fmt.Errorf("%w: %s", ErrUnknownCommand, command)
	}
	if IsOpsCommand(command) && !s.remoteOpsEnabled {
		return db.AgentCommand{}, ErrRemoteOpsDisabled
	}
	// Minimum-version gate: agents below the fleet minimum (including dev /
	// unknown versions) cannot receive work commands, but retain report and
	// update/rollback lanes so they can upgrade out of the gate.
	if !IsAgentUpdateCommand(command) {
		if minVer := s.minimumVersion(); minVer != "" && !version.IsDev(minVer) {
			status, err := s.queries.GetAgentStatus(ctx, agentID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return db.AgentCommand{}, fmt.Errorf("%w: agent has not reported a version (minimum %s)", ErrAgentVersionBelowMinimum, minVer)
				}
				return db.AgentCommand{}, fmt.Errorf("load agent status: %w", err)
			}
			if !version.AtLeast(status.Version, minVer) {
				return db.AgentCommand{}, fmt.Errorf("%w: agent reports %s, minimum is %s", ErrAgentVersionBelowMinimum, version.Normalize(status.Version), minVer)
			}
		}
	}
	// Boundary check only for scan commands, other command types (none
	// today, but the channel is extensible) carry no targets field.
	if command == "scan" {
		if reason := s.validateScanTargets(ctx, agentID, payload); reason != "" {
			return db.AgentCommand{}, &BoundaryError{Reason: reason}
		}
	}
	// Wake commands carry only a MAC + on-link IP + port (+ optional broadcast
	// override). Reject anything else here so an agent can never be turned into
	// a generic UDP sender, and a malformed payload fails at the API boundary
	// instead of on the agent.
	if command == "wake" {
		if err := wake.ValidateCommandPayload(payload); err != nil {
			return db.AgentCommand{}, &BoundaryError{Reason: err.Error()}
		}
	}

	payloadBytes, _ := json.Marshal(payload)

	// Coalescing guard: the pull model has no backpressure, so while an
	// agent is offline the scheduler keeps enqueueing every tick and the
	// agent's serial poller then grinds through the whole backlog on
	// reconnect (observed 650+ pending rows after a day-long center outage:
	// fresh probe plans starved behind hours of stale rescans). Three rules
	// bound the queue without losing work:
	//   probe  - the plan is a full snapshot, so a newer plan supersedes any
	//            still-pending one (delete-then-insert);
	//   egress - same snapshot semantics as probe plans (#718 plan lane);
	//   scan   - an identical pending scan (same payload bytes; json.Marshal
	//            sorts map keys, so the bytes are deterministic) is returned
	//            as-is; the next tick re-dispatches anyway.
	switch command {
	case "probe", "egress":
		if _, err := s.queries.DeletePendingAgentCommandsByCommand(ctx, db.DeletePendingAgentCommandsByCommandParams{
			AgentID: agentID,
			Command: command,
		}); err != nil {
			// Not fatal: a leftover duplicate plan is harmless (the agent
			// applies the newest payload it sees). Fall through to insert.
			slog.Warn("agent command coalesce: pending plan sweep failed", "agent_id", agentID, "command", command, "error", err)
		}
	case "scan":
		if existing, err := s.queries.GetPendingAgentCommandByPayload(ctx, db.GetPendingAgentCommandByPayloadParams{
			AgentID: agentID,
			Command: command,
			Payload: string(payloadBytes),
		}); err == nil {
			slog.Info("agent command coalesce: identical scan already pending", "agent_id", agentID, "command_id", existing.ID)
			return existing, nil
		}
	}

	return s.queries.CreateAgentCommand(ctx, db.CreateAgentCommandParams{
		AgentID: agentID,
		Command: command,
		Payload: string(payloadBytes),
	})
}

func (s *AgentCommandService) minimumVersion() string {
	if s.minVersion == nil {
		return ""
	}
	return version.Normalize(s.minVersion())
}

// Ack transitions pending→acknowledged so the command isn't re-polled.
func (s *AgentCommandService) Ack(ctx context.Context, id int64) error {
	return s.queries.AckAgentCommand(ctx, id)
}

// Complete records a finished command's outcome ("done" | "failed"; anything
// else normalizes to "done" to match the historical handler semantics).
func (s *AgentCommandService) Complete(ctx context.Context, id int64, status, result string) error {
	if status != "done" && status != "failed" {
		status = "done"
	}
	return s.queries.CompleteAgentCommand(ctx, db.CompleteAgentCommandParams{
		Status: status,
		Result: &result,
		ID:     id,
	})
}

// validateScanTargets checks that a scan command's targets fall inside the
// agent's bound network. Returns "" when acceptable, or a human-readable
// reason (used verbatim as the 400 body) when it must be rejected. Missing /
// unresolvable / cidr-less networks degrade open with a warning.
func (s *AgentCommandService) validateScanTargets(ctx context.Context, agentID string, payload map[string]interface{}) string {
	rawTargets, _ := payload["targets"].(string)
	targets := strings.TrimSpace(rawTargets)
	if targets == "" {
		// Missing targets is the agent-command layer's own concern (the
		// poller rejects it as "missing targets"); not a CIDR issue.
		return ""
	}
	// Reserved address space never yields a real LAN device. Check this
	// BEFORE the network-boundary lookup so even a cidr-less network (where
	// the boundary check degrades open) can't be told to scan loopback (#317).
	if rerr := cidrutil.ValidateTargetsFor(targets, s.allowReservedTargets); rerr != nil {
		return "invalid scan targets: " + rerr.Error()
	}
	net, err := s.queries.GetNetworkByAgentID(ctx, &agentID)
	if err != nil {
		// No network bound to this agent_id, we can't validate, so allow +
		// warn; the agent itself rejects unreachable targets. Failures are logged.
		slog.Warn("agent command: cannot resolve agent network for boundary check; allowing",
			"agent_id", agentID, "error", err)
		return ""
	}
	cidr := ""
	if net.Cidr != nil {
		cidr = *net.Cidr
	}
	ipNet, perr := cidrutil.ParseNetwork(cidr)
	if errors.Is(perr, cidrutil.ErrEmptyCIDR) {
		// Network exists but has no cidr configured, degrade-open + warn.
		// This is the gap the cidr-enforcement prerequisite (issue #19) closes.
		slog.Warn("agent command: agent network has no cidr; boundary check skipped",
			"agent_id", agentID, "network_id", net.ID, "network_name", net.Name)
		return ""
	}
	if perr != nil {
		// A configured-but-unparseable cidr is a data error worth reporting.
		return "agent network has invalid cidr: " + cidr
	}
	in, out, perr := cidrutil.PartitionTargets(targets, ipNet)
	if perr != nil {
		return "invalid scan targets: " + perr.Error()
	}
	if len(out) > 0 {
		// Hard reject. Return a sample of the offending IPs (capped to keep
		// the error body readable); the admin sees exactly what was rejected.
		sample := out
		const maxSample = 8
		if len(sample) > maxSample {
			sample = append(append([]string{}, out[:maxSample]...), "...")
		}
		return "scan targets are outside agent network " + net.Name + " (" + cidr + "): " +
			strings.Join(sample, ", ") + " (" + strconv.Itoa(len(out)) + " of " + strconv.Itoa(len(in)+len(out)) + " IPs out of network)"
	}
	return ""
}

// --- Fleet status (#278) ---

// UpsertAgentStatus refreshes the fleet snapshot from one report. clockOffset
// is precomputed by the caller (receive_time - scanned_at); meta may be nil
// for agents on older builds (keep zero values). sourceIP is the report's
// remote address (#747, the mesh matrix's peer address); empty keeps the
// previous value (a proxy chain may hide it, don't clobber).
func (s *AgentCommandService) UpsertAgentStatus(ctx context.Context, agentID string, meta *domain.AgentMeta, clockOffset float64, sourceIP string) error {
	var ver, goVersion, hostname, fpRev, modules, commands string
	var uptime, scans int64
	var sntpOffset float64
	var osName, arch, installMode, updateReason string
	var updateCapable int64
	if meta != nil {
		ver, goVersion, hostname, fpRev = version.Normalize(meta.Version), meta.GoVersion, meta.Hostname, meta.FingerprintRev
		uptime, scans = meta.UptimeSec, meta.ScansTotal
		modules = strings.Join(meta.SupportedModules, ",")
		commands = strings.Join(meta.SupportedCommands, ",")
		sntpOffset = meta.ClockOffsetMs
		osName = strings.ToLower(strings.TrimSpace(meta.OS))
		arch = strings.ToLower(strings.TrimSpace(meta.Arch))
		installMode = strings.ToLower(strings.TrimSpace(meta.InstallMode))
		updateReason = strings.TrimSpace(meta.UpdateReason)
		if meta.UpdateCapable {
			updateCapable = 1
		}
	}
	return s.queries.UpsertAgentStatus(ctx, db.UpsertAgentStatusParams{
		AgentID:            agentID,
		Version:            ver,
		GoVersion:          goVersion,
		Hostname:           hostname,
		UptimeSeconds:      uptime,
		ClockOffsetSeconds: clockOffset,
		ScansTotal:         scans,
		FingerprintRev:     fpRev,
		SupportedModules:   modules,
		SupportedCommands:  commands,
		LastSourceIp:       sourceIP,
		SntpOffsetMs:       sntpOffset,
		Os:                 osName,
		Arch:               arch,
		InstallMode:        installMode,
		UpdateCapable:      updateCapable,
		UpdateReason:       updateReason,
		LastReportAt:       time.Now().UTC(),
	})
}

// ListAgentStatus returns all fleet snapshots, stalest first.
func (s *AgentCommandService) ListAgentStatus(ctx context.Context) ([]db.AgentStatus, error) {
	return s.queries.ListAgentStatus(ctx)
}
