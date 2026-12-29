// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package service

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"mibee-steward/internal/authz/scopeql"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

const exportChunkSize = 1000

// ExportService handles data export for devices, heartbeat results, and audit logs.
type ExportService struct {
	db     *db.Queries // main DB (devices, audit logs)
	hb     *db.Queries // dedicated heartbeat store (heartbeat_results): nil falls back to db
	dbConn *sql.DB     // raw connection for the scope-restricted device export (closed mode)
}

// NewExportService creates a new ExportService bound to the main DB.
// Heartbeat results are read from hb when set (the dedicated heartbeat store);
// if hb is nil, heartbeat export falls back to the main DB (legacy behavior).
// dbConn powers the object-scope device export path; it may be nil when scope is
// never enforced.
func NewExportService(db *db.Queries, hb *db.Queries, dbConn *sql.DB) *ExportService {
	return &ExportService{db: db, hb: hb, dbConn: dbConn}
}

// exportDevice is the flat row the device export emits (the subset of columns in
// the export header), shared by the JSON and CSV streaming paths so the global
// (sqlc) and scope-restricted (raw SQL) fetches map into one shape.
type exportDevice struct {
	ID          int64
	Name        string
	Type        string
	Status      string
	IPAddress   string
	MACAddress  string
	Brand       string
	Model       string
	Location    string
	Purpose     string
	Description string
	Tags        string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// fetchDevices returns one export batch (ordered by the filter's sort, paged
// by offset). The device page's filtered-list query powers the whole path so
// exports honor every list filter (status/type/search/lifecycle/network/tag/
// created-range) AND the caller's object-level network scope (#138 Phase 2b).
// When no raw connection is wired (legacy embedding), the global sqlc list /
// scopeql raw SQL fallback keeps the historical behavior.
func (s *ExportService) fetchDevices(ctx context.Context, offset int64, filter domain.DeviceFilter) ([]exportDevice, error) {
	if s.dbConn == nil {
		return s.fetchDevicesLegacy(ctx, offset, filter)
	}
	f := filter
	if f.Limit <= 0 {
		f.Limit = exportChunkSize
	}
	if f.Archived == "" {
		f.Archived = "all" // the export covers the whole inventory unless narrowed
	}
	if f.SortBy == "" {
		f.SortBy = "id" // stable paging order
	}
	f.Offset = offset
	rows, err := NewDeviceRepository(s.dbConn).ListFiltered(ctx, f)
	if err != nil {
		return nil, err
	}
	out := make([]exportDevice, 0, len(rows))
	for _, r := range rows {
		d := r.Device
		out = append(out, exportDevice{
			ID: d.ID, Name: d.Name, Type: d.Type, Status: d.Status,
			IPAddress: d.IpAddress, MACAddress: d.MacAddress, Brand: d.Brand,
			Model: d.Model, Location: d.Location, Purpose: d.Purpose,
			Description: d.Description, Tags: d.Tags,
			CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
		})
	}
	return out, nil
}

// fetchDevicesLegacy is the pre-filter path kept for embedders without a raw
// *sql.DB: a global scope reads the sqlc list, a restricted scope the
// scopeql raw SQL (both unordered → paged by id for a stable stream).
func (s *ExportService) fetchDevicesLegacy(ctx context.Context, offset int64, filter domain.DeviceFilter) ([]exportDevice, error) {
	if !filter.ScopeRestricted {
		rows, err := s.db.ListDevices(ctx, db.ListDevicesParams{
			Column1: filter.Status,
			Status:  filter.Status,
			Column3: filter.Type,
			Type:    filter.Type,
			Limit:   exportChunkSize,
			Offset:  offset,
		})
		if err != nil {
			return nil, err
		}
		out := make([]exportDevice, len(rows))
		for i, d := range rows {
			out[i] = exportDevice{
				ID: d.ID, Name: d.Name, Type: d.Type, Status: d.Status,
				IPAddress: d.IpAddress, MACAddress: d.MacAddress, Brand: d.Brand,
				Model: d.Model, Location: d.Location, Purpose: d.Purpose,
				Description: d.Description, Tags: d.Tags,
				CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt,
			}
		}
		return out, nil
	}

	pred, args := scopeql.NetworkPredicate(domain.Scope{NetworkIDs: filter.ScopeNetworkIDs}, "")
	args = append(args, exportChunkSize, offset)
	rows, err := s.dbConn.QueryContext(ctx,
		`SELECT id, name, type, status, ip_address, mac_address, brand, model, location, purpose, description, tags, created_at, updated_at `+
			`FROM devices WHERE `+pred+` AND identity_merged_into IS NULL ORDER BY id LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]exportDevice, 0, exportChunkSize)
	for rows.Next() {
		var d exportDevice
		if err := rows.Scan(&d.ID, &d.Name, &d.Type, &d.Status, &d.IPAddress, &d.MACAddress,
			&d.Brand, &d.Model, &d.Location, &d.Purpose, &d.Description, &d.Tags,
			&d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Devices streams all device data matching the filter in the specified format
// (csv or json). The filter carries the caller's scope (#138 Phase 2b), so a
// closed-mode caller exports only their granted networks.
func (s *ExportService) Devices(ctx context.Context, format string, w io.Writer, filter domain.DeviceFilter) error {
	headers := []string{"id", "name", "type", "status", "ip_address", "mac_address", "brand", "model", "location", "purpose", "description", "tags", "created_at", "updated_at"}

	if format == "json" {
		return s.streamJSON(ctx, w, func(offset int64) ([]map[string]interface{}, error) {
			rows, err := s.fetchDevices(ctx, offset, filter)
			if err != nil {
				return nil, err
			}
			result := make([]map[string]interface{}, len(rows))
			for i, d := range rows {
				result[i] = map[string]interface{}{
					"id":          d.ID,
					"name":        d.Name,
					"type":        d.Type,
					"status":      d.Status,
					"ip_address":  d.IPAddress,
					"mac_address": d.MACAddress,
					"brand":       d.Brand,
					"model":       d.Model,
					"location":    d.Location,
					"purpose":     d.Purpose,
					"description": d.Description,
					"tags":        d.Tags,
					"created_at":  d.CreatedAt.Format(time.RFC3339),
					"updated_at":  d.UpdatedAt.Format(time.RFC3339),
				}
			}
			return result, nil
		})
	}

	// Default: CSV
	return s.streamCSV(ctx, w, headers, func(offset int64) ([][]string, error) {
		rows, err := s.fetchDevices(ctx, offset, filter)
		if err != nil {
			return nil, err
		}
		result := make([][]string, len(rows))
		for i, d := range rows {
			result[i] = []string{
				strconv.FormatInt(d.ID, 10),
				d.Name,
				d.Type,
				d.Status,
				d.IPAddress,
				d.MACAddress,
				d.Brand,
				d.Model,
				d.Location,
				d.Purpose,
				d.Description,
				d.Tags,
				d.CreatedAt.Format(time.RFC3339),
				d.UpdatedAt.Format(time.RFC3339),
			}
		}
		return result, nil
	})
}

// HeartbeatResults streams heartbeat results for a device in the specified format.
func (s *ExportService) HeartbeatResults(ctx context.Context, deviceID int64, format string, w io.Writer) error {
	headers := []string{"id", "device_id", "config_id", "status", "latency_ms", "error_message", "checked_at"}

	// Read from the dedicated heartbeat store when wired; fall back to the main
	// DB for older deployments where the store isn't injected. The main DB's
	// heartbeat_results is a stale leftover (no longer written to after the
	// store migration), so without the store the export would dump frozen data.
	hq := s.hb
	if hq == nil {
		hq = s.db
	}
	// ListHeartbeatResultsByDevice's time filters use checked_at >= ? AND <= ?;
	// a zero time would wrongly bound the range, so open it wide.
	from := time.Unix(0, 0)
	to := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)

	if format == "json" {
		return s.streamJSON(ctx, w, func(offset int64) ([]map[string]interface{}, error) {
			rows, err := hq.ListHeartbeatResultsByTimeRange(ctx, db.ListHeartbeatResultsByTimeRangeParams{
				DeviceID:    deviceID,
				CheckedAt:   from,
				CheckedAt_2: to,
				Limit:       exportChunkSize,
				Offset:      offset,
			})
			if err != nil {
				return nil, err
			}
			result := make([]map[string]interface{}, len(rows))
			for i, r := range rows {
				result[i] = map[string]interface{}{
					"id":            r.ID,
					"device_id":     r.DeviceID,
					"config_id":     r.ConfigID,
					"status":        r.Status,
					"latency_ms":    r.LatencyMs,
					"error_message": r.ErrorMessage,
					"checked_at":    r.CheckedAt.Format(time.RFC3339),
				}
			}
			return result, nil
		})
	}

	return s.streamCSV(ctx, w, headers, func(offset int64) ([][]string, error) {
		rows, err := hq.ListHeartbeatResultsByTimeRange(ctx, db.ListHeartbeatResultsByTimeRangeParams{
			DeviceID:    deviceID,
			CheckedAt:   from,
			CheckedAt_2: to,
			Limit:       exportChunkSize,
			Offset:      offset,
		})
		if err != nil {
			return nil, err
		}
		result := make([][]string, len(rows))
		for i, r := range rows {
			result[i] = []string{
				strconv.FormatInt(r.ID, 10),
				strconv.FormatInt(r.DeviceID, 10),
				strconv.FormatInt(r.ConfigID, 10),
				r.Status,
				strconv.FormatFloat(r.LatencyMs, 'f', -1, 64),
				r.ErrorMessage,
				r.CheckedAt.Format(time.RFC3339),
			}
		}
		return result, nil
	})
}

// AuditLogs streams audit logs matching the filter in the specified format
// (the filter mirrors the audit list endpoint: user_id/action/resource_type/
// date range/search).
func (s *ExportService) AuditLogs(ctx context.Context, format string, w io.Writer, filter domain.AuditLogFilter) error {
	fetch := func(offset int64) ([]db.ListAuditLogsRow, error) {
		return s.db.ListAuditLogs(ctx, auditQueryParams(filter, exportChunkSize, offset))
	}

	if format == "json" {
		return s.streamJSON(ctx, w, func(offset int64) ([]map[string]interface{}, error) {
			rows, err := fetch(offset)
			if err != nil {
				return nil, err
			}
			result := make([]map[string]interface{}, len(rows))
			for i, a := range rows {
				result[i] = map[string]interface{}{
					"id":            a.ID,
					"user_id":       nilIfNil(a.UserID),
					"username":      nilIfNil(a.Username),
					"action":        a.Action,
					"resource_type": a.ResourceType,
					"resource_id":   nilIfNil(a.ResourceID),
					"ip_address":    nilIfNil(a.IpAddress),
					"user_agent":    nilIfNil(a.UserAgent),
					"details":       nilIfNil(a.Details),
					"created_at":    nilIfTimeNil(a.CreatedAt),
				}
			}
			return result, nil
		})
	}

	headers := []string{"id", "user_id", "username", "action", "resource_type", "resource_id", "ip_address", "user_agent", "details", "created_at"}
	return s.streamCSV(ctx, w, headers, func(offset int64) ([][]string, error) {
		rows, err := fetch(offset)
		if err != nil {
			return nil, err
		}
		result := make([][]string, len(rows))
		for i, a := range rows {
			result[i] = []string{
				strconv.FormatInt(a.ID, 10),
				nilStr(a.UserID),
				nilStr(a.Username),
				a.Action,
				a.ResourceType,
				nilStr(a.ResourceID),
				nilStr(a.IpAddress),
				nilStr(a.UserAgent),
				nilStr(a.Details),
				nilTimeStr(a.CreatedAt),
			}
		}
		return result, nil
	})
}

// streamCSV writes data in CSV format with UTF-8 BOM, streaming chunks.
func (s *ExportService) streamCSV(ctx context.Context, w io.Writer, headers []string, fetch func(offset int64) ([][]string, error)) error {
	// Write UTF-8 BOM
	if _, err := w.Write([]byte{0xEF, 0xBB, 0xBF}); err != nil {
		return fmt.Errorf("failed to write BOM: %w", err)
	}

	csvWriter := csv.NewWriter(w)
	defer csvWriter.Flush()

	// Write header
	if err := csvWriter.Write(headers); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}
	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		return err
	}

	var offset int64
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		records, err := fetch(offset)
		if err != nil {
			return fmt.Errorf("failed to fetch records at offset %d: %w", offset, err)
		}

		for _, record := range records {
			if err := csvWriter.Write(record); err != nil {
				return fmt.Errorf("failed to write CSV record: %w", err)
			}
		}
		csvWriter.Flush()
		if err := csvWriter.Error(); err != nil {
			return err
		}

		if len(records) < exportChunkSize {
			break
		}
		offset += int64(len(records))
	}

	return nil
}

// streamJSON writes data as a streaming JSON array.
func (s *ExportService) streamJSON(ctx context.Context, w io.Writer, fetch func(offset int64) ([]map[string]interface{}, error)) error {
	encoder := json.NewEncoder(w)

	if _, err := w.Write([]byte("[")); err != nil {
		return fmt.Errorf("failed to write JSON opening bracket: %w", err)
	}

	var offset int64
	first := true
	for {
		select {
		case <-ctx.Done():
			// Close the array before returning
			_, _ = w.Write([]byte("]"))
			return ctx.Err()
		default:
		}

		records, err := fetch(offset)
		if err != nil {
			return fmt.Errorf("failed to fetch records at offset %d: %w", offset, err)
		}

		for _, record := range records {
			if !first {
				if _, err := w.Write([]byte(",")); err != nil {
					return fmt.Errorf("failed to write JSON comma: %w", err)
				}
			}
			if err := encoder.Encode(record); err != nil {
				return fmt.Errorf("failed to encode JSON record: %w", err)
			}
			first = false
		}

		if len(records) < exportChunkSize {
			break
		}
		offset += int64(len(records))
	}

	if _, err := w.Write([]byte("]")); err != nil {
		return fmt.Errorf("failed to write JSON closing bracket: %w", err)
	}

	return nil
}

// Helper functions for nullable fields.

func nilIfNil[T any](v *T) interface{} {
	if v == nil {
		return nil
	}
	return *v
}

func nilIfTimeNil(v *time.Time) interface{} {
	if v == nil {
		return nil
	}
	return v.Format(time.RFC3339)
}

func nilStr(v interface{}) string {
	if v == nil {
		return ""
	}
	switch val := v.(type) {
	case *string:
		if val == nil {
			return ""
		}
		return *val
	case *int64:
		if val == nil {
			return ""
		}
		return strconv.FormatInt(*val, 10)
	case string:
		return val
	default:
		return fmt.Sprintf("%v", val)
	}
}

func nilTimeStr(v *time.Time) string {
	if v == nil {
		return ""
	}
	return v.Format(time.RFC3339)
}
