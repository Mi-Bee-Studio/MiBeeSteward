// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package handler

import (
	"database/sql"
	"log/slog"
	"math"
	"net/http"
	"runtime"
	"time"

	"mibee-steward/internal/version"
)

// Fleet compatibility is a read-only consistency check (not an alerting
// engine): it answers "are my center and collectors on the same page?" from
// facts the agents already report plus the center's own build/schema/corpus.
const (
	agentStaleThreshold = 120 * time.Second
	agentClockSkewMS    = 5000.0
)

type FleetCenterInfo struct {
	Version        string `json:"version"`
	GoVersion      string `json:"go_version"`
	SchemaVersion  int    `json:"schema_version"`
	FingerprintRev string `json:"fingerprint_rev"`
}

type AgentCompatibility struct {
	AgentID           string   `json:"agent_id"`
	Version           string   `json:"version"`
	VersionNormalized string   `json:"version_normalized,omitempty"`
	GoVersion         string   `json:"go_version"`
	FingerprintRev    string   `json:"fingerprint_rev"`
	LastReportAt      string   `json:"last_report_at"`
	StaleSeconds      int64    `json:"stale_seconds"`
	SntpOffsetMs      float64  `json:"sntp_offset_ms"`
	Status            string   `json:"status"`
	Reasons           []string `json:"reasons"`
	OS                string   `json:"os,omitempty"`
	Arch              string   `json:"arch,omitempty"`
	InstallMode       string   `json:"install_mode,omitempty"`
	UpdateCapable     bool     `json:"update_capable"`
	UpdateReason      string   `json:"update_reason,omitempty"`
	MinVersionOK      bool     `json:"min_version_ok"`
}

type FleetCompatibilityResponse struct {
	Center              FleetCenterInfo      `json:"center"`
	Agents              []AgentCompatibility `json:"agents"`
	MinAgentVersion     string               `json:"min_agent_version,omitempty"`
	DesiredAgentVersion string               `json:"desired_agent_version,omitempty"`
	Summary             struct {
		Total    int `json:"total"`
		Healthy  int `json:"healthy"`
		Warnings int `json:"warnings"`
	} `json:"summary"`
}

// CompatibilityHandler serves GET /api/v1/fleet/compatibility.
type CompatibilityHandler struct {
	db          *sql.DB
	fpRev       func() string
	now         func() time.Time
	staleAfter  time.Duration
	clockSkewMS float64
	policy      func() (minVersion, desiredVersion string)
}

// SetPolicyProvider wires the effective agent version policy (min + desired)
// so compatibility flags below-minimum and outdated agents.
func (h *CompatibilityHandler) SetPolicyProvider(fn func() (minVersion, desiredVersion string)) {
	h.policy = fn
}

func NewCompatibilityHandler(db *sql.DB, fpRev func() string) *CompatibilityHandler {
	return &CompatibilityHandler{
		db:          db,
		fpRev:       fpRev,
		now:         time.Now,
		staleAfter:  agentStaleThreshold,
		clockSkewMS: agentClockSkewMS,
	}
}

func (h *CompatibilityHandler) Compatibility(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp := FleetCompatibilityResponse{
		Center: FleetCenterInfo{Version: version.Version, GoVersion: runtime.Version()},
		Agents: []AgentCompatibility{},
	}
	if err := h.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&resp.Center.SchemaVersion); err != nil {
		slog.Warn("compatibility: cannot read schema version", "error", err)
	}
	if h.fpRev != nil {
		resp.Center.FingerprintRev = h.fpRev()
	}
	minVersion, desiredVersion := "", ""
	if h.policy != nil {
		minVersion, desiredVersion = h.policy()
		minVersion = version.Normalize(minVersion)
		desiredVersion = version.Normalize(desiredVersion)
	}
	resp.MinAgentVersion = minVersion
	resp.DesiredAgentVersion = desiredVersion

	rows, err := h.db.QueryContext(ctx,
		`SELECT agent_id, version, go_version, fingerprint_rev, last_report_at, sntp_offset_ms,
		        os, arch, install_mode, update_capable, update_reason
		 FROM agent_status ORDER BY agent_id`)
	if err != nil {
		slog.Error("compatibility: agent_status query failed", "error", err)
		Error(w, http.StatusInternalServerError, "failed to load fleet compatibility")
		return
	}
	defer rows.Close()

	now := h.now()
	for rows.Next() {
		var a AgentCompatibility
		var lastReport time.Time
		var updateCapable int64
		if err := rows.Scan(&a.AgentID, &a.Version, &a.GoVersion, &a.FingerprintRev, &lastReport, &a.SntpOffsetMs,
			&a.OS, &a.Arch, &a.InstallMode, &updateCapable, &a.UpdateReason); err != nil {
			slog.Error("compatibility: agent_status scan failed", "error", err)
			Error(w, http.StatusInternalServerError, "failed to load fleet compatibility")
			return
		}
		a.UpdateCapable = updateCapable == 1
		a.VersionNormalized = version.Normalize(a.Version)
		a.LastReportAt = lastReport.UTC().Format(time.RFC3339)
		age := now.Sub(lastReport)
		a.StaleSeconds = int64(age.Seconds())
		a.Reasons = []string{}
		a.MinVersionOK = true
		if minVersion == "" || version.AtLeast(a.Version, minVersion) {
			// ok
		} else {
			a.MinVersionOK = false
			a.Reasons = append(a.Reasons, "below_min_version")
		}
		if desiredVersion != "" && version.Compare(a.Version, desiredVersion) < 0 {
			a.Reasons = append(a.Reasons, "version_outdated")
		}
		if age > h.staleAfter {
			a.Reasons = append(a.Reasons, "stale_report")
		}
		if math.Abs(a.SntpOffsetMs) > h.clockSkewMS {
			a.Reasons = append(a.Reasons, "clock_skew")
		}
		if resp.Center.FingerprintRev != "" && a.FingerprintRev != "" && a.FingerprintRev != resp.Center.FingerprintRev {
			a.Reasons = append(a.Reasons, "fingerprint_drift")
		}
		if len(a.Reasons) == 0 {
			a.Status = "healthy"
			resp.Summary.Healthy++
		} else {
			a.Status = a.Reasons[0]
			resp.Summary.Warnings++
		}
		resp.Agents = append(resp.Agents, a)
	}
	if err := rows.Err(); err != nil {
		Error(w, http.StatusInternalServerError, "failed to load fleet compatibility")
		return
	}
	resp.Summary.Total = len(resp.Agents)
	JSON(w, http.StatusOK, resp)
}
