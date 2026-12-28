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
	AgentID        string   `json:"agent_id"`
	Version        string   `json:"version"`
	GoVersion      string   `json:"go_version"`
	FingerprintRev string   `json:"fingerprint_rev"`
	LastReportAt   string   `json:"last_report_at"`
	StaleSeconds   int64    `json:"stale_seconds"`
	SntpOffsetMs   float64  `json:"sntp_offset_ms"`
	Status         string   `json:"status"`
	Reasons        []string `json:"reasons"`
}

type FleetCompatibilityResponse struct {
	Center  FleetCenterInfo      `json:"center"`
	Agents  []AgentCompatibility `json:"agents"`
	Summary struct {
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

	rows, err := h.db.QueryContext(ctx,
		`SELECT agent_id, version, go_version, fingerprint_rev, last_report_at, sntp_offset_ms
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
		if err := rows.Scan(&a.AgentID, &a.Version, &a.GoVersion, &a.FingerprintRev, &lastReport, &a.SntpOffsetMs); err != nil {
			slog.Error("compatibility: agent_status scan failed", "error", err)
			Error(w, http.StatusInternalServerError, "failed to load fleet compatibility")
			return
		}
		a.LastReportAt = lastReport.UTC().Format(time.RFC3339)
		age := now.Sub(lastReport)
		a.StaleSeconds = int64(age.Seconds())
		a.Reasons = []string{}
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
