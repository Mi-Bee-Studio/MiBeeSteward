// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"net/url"
	"strings"
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

// Read-side heartbeat history, statistics and result listing. Kept in a
// separate file from the check runner (heartbeat.go) so the ~38KB service
// stays reviewable by concern.
func (s *HeartbeatService) GetHistory(ctx context.Context, deviceID int64, from, to time.Time, limit, offset int32) (*domain.HeartbeatHistoryListResponse, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	// Read history from the dedicated heartbeat store (separate DB).
	hq := s.store.Queries()
	results, err := hq.ListHeartbeatResultsByTimeRange(ctx, db.ListHeartbeatResultsByTimeRangeParams{
		DeviceID:    deviceID,
		CheckedAt:   from,
		CheckedAt_2: to,
		Limit:       int64(limit),
		Offset:      int64(offset),
	})
	if err != nil {
		return nil, err
	}

	total, err := hq.CountHeartbeatResultsByTimeRange(ctx, db.CountHeartbeatResultsByTimeRangeParams{
		DeviceID:    deviceID,
		CheckedAt:   from,
		CheckedAt_2: to,
	})
	if err != nil {
		return nil, err
	}

	responses := make([]domain.HeartbeatResultResponse, len(results))
	for i, r := range results {
		responses[i] = toHeartbeatResultResponse(r)
	}

	return &domain.HeartbeatHistoryListResponse{
		Results: responses,
		Total:   int(total),
	}, nil
}

// GetStats returns aggregated heartbeat statistics for a device within a time range.
func (s *HeartbeatService) GetStats(ctx context.Context, deviceID int64, from, to time.Time) (*domain.HeartbeatStatsResponse, error) {
	// Read stats from the dedicated heartbeat store (separate DB).
	stats, err := s.store.Queries().GetHeartbeatStats(ctx, db.GetHeartbeatStatsParams{
		DeviceID:    deviceID,
		CheckedAt:   from,
		CheckedAt_2: to,
	})
	if err != nil {
		return nil, err
	}

	return &domain.HeartbeatStatsResponse{
		AvgLatencyMs: stats.AvgLatencyMs,
		SuccessCount: stats.SuccessCount,
		FailCount:    stats.FailCount,
		TimeoutCount: stats.TimeoutCount,
	}, nil
}

// ListResults returns the most recent heartbeat results for a device, optionally
// filtered by a [from, to] time range, paginated. It reads from the dedicated
// heartbeat store (separate DB), NOT the main DB, the main DB's
// heartbeat_results table is a stale leftover from before the store migration
// and is no longer written to, so reading it would show frozen/old timestamps.
func (s *HeartbeatService) ListResults(ctx context.Context, deviceID int64, from, to time.Time, limit, offset int32) ([]db.HeartbeatResult, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}

	// When no time filter is supplied (zero values), we want "latest N results
	// regardless of time". ListHeartbeatResultsByTimeRange uses checked_at >= ?
	// AND checked_at <= ?, which a zero time would wrongly restrict to epoch.
	// Open the range to ±68 years so an unset filter matches everything.
	if from.IsZero() {
		from = time.Unix(0, 0)
	}
	if to.IsZero() {
		to = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	}

	results, err := s.store.Queries().ListHeartbeatResultsByTimeRange(ctx, db.ListHeartbeatResultsByTimeRangeParams{
		DeviceID:    deviceID,
		CheckedAt:   from,
		CheckedAt_2: to,
		Limit:       int64(limit),
		Offset:      int64(offset),
	})
	if err != nil {
		return nil, err
	}
	if results == nil {
		results = []db.HeartbeatResult{}
	}
	return results, nil
}

// toHeartbeatResultResponse converts a db.HeartbeatResult to a domain.HeartbeatResultResponse.
func toHeartbeatResultResponse(r db.HeartbeatResult) domain.HeartbeatResultResponse {
	return domain.HeartbeatResultResponse{
		ID:           r.ID,
		DeviceID:     r.DeviceID,
		ConfigID:     r.ConfigID,
		Status:       r.Status,
		LatencyMs:    r.LatencyMs,
		ErrorMessage: r.ErrorMessage,
		CheckedAt:    r.CheckedAt,
	}
}

// resolveLiveTarget substitutes the device's CURRENT ip_address into a frozen
// heartbeat target string. The target was captured at config-creation time and
// embeds the device's then-current IP; when the device DHCP-roams, the frozen IP
// goes dead and the heartbeat would forever probe the wrong address. This makes
// every tick use the device's live IP instead, with no config rewrite needed.
//
// Recognized target shapes (all produced by the scanner's heartbeat handlers):
//   - bare host      : "192.168.1.10"              (icmp, snmp)
//   - host:port      : "192.168.1.10:80"           (tcp)
//   - scheme://h:p/..: "http://192.168.1.10:80/"   (http, onvif, cascade)
//
// When deviceIP is empty (the device somehow lost its IP, shouldn't happen for
// an online device), the original frozen target is returned unchanged so the
// probe at least attempts the old address rather than an empty string.
//
// The substitution preserves everything except the host: the port, scheme, path,
// and query stay intact. For bare-host targets the whole string is replaced.
func resolveLiveTarget(frozenTarget, deviceIP string) string {
	if deviceIP == "" || frozenTarget == "" {
		return frozenTarget
	}
	// scheme://host[:port]/...  → parse, swap Host, re-render.
	if strings.Contains(frozenTarget, "://") {
		u, err := url.Parse(frozenTarget)
		if err != nil || u.Host == "" {
			return frozenTarget
		}
		// Preserve the port if the original host had one.
		port := u.Port()
		if port == "" {
			u.Host = deviceIP
		} else {
			u.Host = deviceIP + ":" + port
		}
		return u.String()
	}
	// host:port (tcp targets). Split on the LAST colon so IPv6 bare hosts (rare
	// on a LAN tool) aren't mis-split; if neither side parses as host/port the
	// original is returned.
	if strings.Count(frozenTarget, ":") == 1 {
		idx := strings.IndexByte(frozenTarget, ':')
		port := frozenTarget[idx+1:]
		if port != "" {
			return deviceIP + ":" + port
		}
	}
	// Bare host (icmp/snmp): replace wholesale.
	return deviceIP
}
