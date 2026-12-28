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
	"net/url"
	"strconv"
	"strings"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/authz/scopeql"
	"mibee-steward/internal/domain"
)

// SearchResult is one cross-entity navigation hit for the global command
// palette (Ctrl+K). Href is always an in-app route; the caller never injects
// raw HTML from this payload.
type SearchResult struct {
	Kind     string `json:"kind"`
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
	Href     string `json:"href"`
}

type SearchResponse struct {
	Query   string         `json:"query"`
	Results []SearchResult `json:"results"`
	Total   int            `json:"total"`
}

// SearchHandler powers GET /api/v1/search?q=... — a scope-safe cross-entity
// lookup (devices, networks, probe targets) for the global command palette.
// It never widens visibility beyond the caller's capabilities and resolved
// object-level network scope.
type SearchHandler struct {
	db *sql.DB
}

func NewSearchHandler(db *sql.DB) *SearchHandler {
	return &SearchHandler{db: db}
}

// escapeLike neutralizes LIKE wildcards so a literal "%" in a device name or
// IP fragment cannot turn a search into an unbounded match.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`)
	return r.Replace(s)
}

func (h *SearchHandler) Search(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit, ok := ParseLimit(w, r, 20, 50)
	if !ok {
		return
	}
	if len([]rune(q)) < 2 {
		JSON(w, http.StatusOK, SearchResponse{Query: q, Results: []SearchResult{}})
		return
	}
	ctx := r.Context()
	like := "%" + escapeLike(q) + "%"
	scope := domain.ScopeFromContext(ctx)
	pred, predArgs := scopeql.NetworkPredicate(scope, "")
	out := make([]SearchResult, 0, limit)

	// Active inventory devices only (archived rows live in /archive).
	devArgs := append([]any{like, like, like, like, like, like}, predArgs...)
	devRows, err := h.db.QueryContext(ctx,
		`SELECT id, name, ip_address, mac_address, type, status FROM devices
		 WHERE archived_at IS NULL AND (
			name LIKE ? ESCAPE '\' OR ip_address LIKE ? ESCAPE '\' OR mac_address LIKE ? ESCAPE '\'
			OR scan_hostname LIKE ? ESCAPE '\' OR brand LIKE ? ESCAPE '\' OR serial_number LIKE ? ESCAPE '\')
		 AND (`+pred+`) ORDER BY (name = ?) DESC, id LIMIT ?`,
		append(devArgs, q, limit+1)...)
	if err != nil {
		slog.Error("global search: devices query failed", "error", err)
		Error(w, http.StatusInternalServerError, "search failed")
		return
	}
	for devRows.Next() {
		var id int64
		var name, ip, mac, typ, status string
		if err := devRows.Scan(&id, &name, &ip, &mac, &typ, &status); err != nil {
			_ = devRows.Close()
			slog.Error("global search: device scan failed", "error", err)
			Error(w, http.StatusInternalServerError, "search failed")
			return
		}
		subtitle := strings.TrimSpace(strings.Join([]string{ip, mac, typ, status}, " · "))
		out = append(out, SearchResult{Kind: "device", ID: id, Title: name, Subtitle: subtitle, Href: "/devices/detail/" + strconv.FormatInt(id, 10)})
	}
	rowErr := devRows.Err()
	_ = devRows.Close()
	if rowErr != nil {
		Error(w, http.StatusInternalServerError, "search failed")
		return
	}

	// Networks (same device:read capability + object-level scope). Scope
	// membership on networks is by `id`, not `network_id`.
	if len(out) < int(limit) {
		netPred := strings.Replace(pred, "network_id", "id", 1)
		netArgs := append([]any{like, like, like}, predArgs...)
		netRows, err := h.db.QueryContext(ctx,
			`SELECT id, name, coalesce(cidr, ''), coalesce(site, '') FROM networks
			 WHERE (name LIKE ? ESCAPE '\' OR cidr LIKE ? ESCAPE '\' OR site LIKE ? ESCAPE '\')
			 AND (`+netPred+`) ORDER BY id LIMIT ?`,
			append(netArgs, int(limit)+1-len(out))...)
		if err != nil {
			slog.Error("global search: networks query failed", "error", err)
			Error(w, http.StatusInternalServerError, "search failed")
			return
		}
		for netRows.Next() {
			var id int64
			var name, cidr, site string
			if err := netRows.Scan(&id, &name, &cidr, &site); err != nil {
				_ = netRows.Close()
				Error(w, http.StatusInternalServerError, "search failed")
				return
			}
			subtitle := strings.TrimSpace(strings.Join([]string{cidr, site}, " · "))
			out = append(out, SearchResult{Kind: "network", ID: id, Title: name, Subtitle: subtitle, Href: "/network-center?network=" + strconv.FormatInt(id, 10)})
		}
		rowErr = netRows.Err()
		_ = netRows.Close()
		if rowErr != nil {
			Error(w, http.StatusInternalServerError, "search failed")
			return
		}
	}

	// Probe targets are global (network-independent) and gated on probe:read.
	if len(out) < int(limit) {
		_, role, ok := middleware.GetUserFromContext(r)
		if ok && domain.RoleHas(domain.UserRole(role), domain.CapProbeRead) {
			probeRows, err := h.db.QueryContext(ctx,
				`SELECT id, name, target, module FROM probe_targets
				 WHERE (name LIKE ? ESCAPE '\' OR target LIKE ? ESCAPE '\') ORDER BY id LIMIT ?`,
				like, like, int(limit)+1-len(out))
			if err != nil {
				slog.Error("global search: probe targets query failed", "error", err)
				Error(w, http.StatusInternalServerError, "search failed")
				return
			}
			for probeRows.Next() {
				var id int64
				var name, target, module string
				if err := probeRows.Scan(&id, &name, &target, &module); err != nil {
					_ = probeRows.Close()
					Error(w, http.StatusInternalServerError, "search failed")
					return
				}
				out = append(out, SearchResult{Kind: "probe", ID: id, Title: name, Subtitle: module + " · " + target, Href: "/probes?search=" + url.QueryEscape(name)})
			}
			rowErr = probeRows.Err()
			_ = probeRows.Close()
			if rowErr != nil {
				Error(w, http.StatusInternalServerError, "search failed")
				return
			}
		}
	}

	if len(out) > int(limit) {
		out = out[:limit]
	}
	JSON(w, http.StatusOK, SearchResponse{Query: q, Results: out, Total: len(out)})
}
