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
	"net/http"
	"strconv"
)

// CertExpirySummaryHandler serves GET /api/v1/probe-targets/certificates/summary.
// The probes page needs only the leaf certificate's not_after for every target
// to render its expiry badges. Fetching /probe-targets/{id}/certificates once
// per target (~100 parallel requests) tripped the 600/min/IP rate limiter on
// real installs; one grouped read replaces all of them.
type CertExpirySummaryHandler struct {
	db *sql.DB
}

func NewCertExpirySummaryHandler(db *sql.DB) *CertExpirySummaryHandler {
	return &CertExpirySummaryHandler{db: db}
}

func (h *CertExpirySummaryHandler) Summary(w http.ResponseWriter, r *http.Request) {
	rows, err := h.db.QueryContext(r.Context(),
		`SELECT target_id, not_after FROM probe_tls_certs WHERE cert_index = 0 ORDER BY updated_at DESC`)
	if err != nil {
		slog.Error("certificate expiry summary query failed", "error", err)
		Error(w, http.StatusInternalServerError, "failed to load certificate expiries")
		return
	}
	defer rows.Close()
	expiries := map[int64]string{}
	for rows.Next() {
		var targetID int64
		var notAfter string
		if err := rows.Scan(&targetID, &notAfter); err != nil {
			Error(w, http.StatusInternalServerError, "failed to load certificate expiries")
			return
		}
		if _, seen := expiries[targetID]; !seen && notAfter != "" {
			expiries[targetID] = notAfter
		}
	}
	if err := rows.Err(); err != nil {
		Error(w, http.StatusInternalServerError, "failed to load certificate expiries")
		return
	}
	// JSON object keys must be strings.
	out := make(map[string]string, len(expiries))
	for id, notAfter := range expiries {
		out[strconv.FormatInt(id, 10)] = notAfter
	}
	Success(w, map[string]any{"expiries": out, "total": len(out)})
}
