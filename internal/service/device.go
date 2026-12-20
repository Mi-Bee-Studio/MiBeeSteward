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
	"errors"
	"fmt"
	"log/slog"
	"net"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

var (
	ErrDeviceNotFound     = errors.New("device not found")
	ErrInvalidIP          = errors.New("invalid IP address")
	// ErrDeviceNetworkConflict: target network already has a live row at this IP.
	ErrDeviceNetworkConflict = errors.New("target network already has a live device at this IP; archive the duplicate first")
	ErrDeviceNameRequired = errors.New("device name is required")
	// ErrInvalidLifecycleState: the asset-ledger lifecycle must be one of
	// in_use/spare/repair/lent/retired (#669).
	ErrInvalidLifecycleState = errors.New("invalid lifecycle_state")
	// ErrDeviceIdentityMerged: merged source rows are retained history and may
	// only be changed through the Identity v1 undo operation.
	ErrDeviceIdentityMerged = errors.New("device is an identity tombstone; undo the merge before editing")
)

// DeviceService handles device management business logic.
type DeviceService struct {
	repo         *DeviceRepository
	heartbeatSvc *HeartbeatService
}

// NewDeviceService creates a new DeviceService.
func NewDeviceService(repo *DeviceRepository, heartbeatSvc *HeartbeatService) *DeviceService {
	return &DeviceService{repo: repo, heartbeatSvc: heartbeatSvc}
}

// Create validates and creates a new device.
func (s *DeviceService) Create(ctx context.Context, req domain.CreateDeviceRequest) (*domain.DeviceResponse, error) {
	if req.Name == "" {
		return nil, ErrDeviceNameRequired
	}

	if req.IPAddress != "" {
		if net.ParseIP(req.IPAddress) == nil {
			return nil, ErrInvalidIP
		}
	}

	// Asset-ledger fields (#669): lifecycle defaults to in_use (the schema
	// default); an explicit value must be one of the five states. A manual
	// asset with neither IP nor MAC is fine — network_id stays NULL and
	// SQLite's unique index treats NULLs as distinct, so IP-less assets
	// coexist; asset_no is their human-facing identity.
	if req.LifecycleState == "" {
		req.LifecycleState = domain.LifecycleInUse
	} else if !domain.ValidLifecycleState(req.LifecycleState) {
		return nil, ErrInvalidLifecycleState
	}

	device, err := s.repo.Create(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to create device: %w", err)
	}

	// Auto-create default heartbeat config if device has an IP
	if req.IPAddress != "" && s.heartbeatSvc != nil {
		if hbErr := s.heartbeatSvc.CreateDefaultConfig(ctx, device.ID, device.IpAddress); hbErr != nil {
			slog.Warn("failed to auto-create heartbeat config", "device_id", device.ID, "error", hbErr)
		}
	}

	resp := toDeviceResponse(device)
	return &resp, nil
}

// Get retrieves a device by ID.
func (s *DeviceService) Get(ctx context.Context, id int64) (*domain.DeviceResponse, error) {
	device, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrDeviceNotFound
		}
		return nil, fmt.Errorf("failed to get device: %w", err)
	}

	resp := toDeviceResponse(device)
	// Enrich with the authoritative "last confirmed alive" timestamp from the
	// device_liveness series (cross-DB, heartbeat.db). Only the detail path pays
	// this cost (one indexed query); the list path does not. A
	// missing/empty store or query error leaves LastOnlineAt nil (the field is
	// omitempty), never fails the whole request.
	if s.heartbeatSvc != nil {
		if lastOnline, err := s.heartbeatSvc.LastOnlineAt(ctx, id); err == nil {
			resp.LastOnlineAt = lastOnline
		} else {
			slog.Warn("device detail: last_online_at lookup failed", "device_id", id, "error", err)
		}
	}
	return &resp, nil
}

// List returns devices matching the filter with pagination.
func (s *DeviceService) List(ctx context.Context, filter domain.DeviceFilter) (*domain.DeviceListResponse, error) {
	if filter.Limit <= 0 {
		filter.Limit = 20
	}
	if filter.Limit > 100 {
		filter.Limit = 100
	}
	if filter.Offset < 0 {
		filter.Offset = 0
	}

	// Fetch the page and its total in ONE read transaction so they share a
	// snapshot. Two separate queries (list, then count) could observe different
	// snapshots because devices is written every ~30-60s (heartbeat status
	// sync) and in bursts during scans, a write landing between the queries
	// made the list and its total disagree, which flaps the page count.
	devices, total, err := s.repo.ListFilteredWithCount(ctx, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to list devices: %w", err)
	}

	resp := make([]domain.DeviceResponse, 0, len(devices))
	for _, d := range devices {
		resp = append(resp, toDeviceResponseWithNetwork(d))
	}

	return &domain.DeviceListResponse{
		Devices: resp,
		Total:   int(total),
	}, nil
}

// Update modifies an existing device by merging provided fields.
func (s *DeviceService) Update(ctx context.Context, id int64, req domain.UpdateDeviceRequest) (*domain.DeviceResponse, error) {
	existing, err := s.repo.GetByID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrDeviceNotFound
		}
		return nil, fmt.Errorf("failed to get device: %w", err)
	}
	if existing.IdentityMergedInto != nil {
		return nil, ErrDeviceIdentityMerged
	}

	params := db.UpdateDeviceParams{
		ID:             existing.ID,
		Name:           existing.Name,
		Type:           existing.Type,
		Brand:          existing.Brand,
		Model:          existing.Model,
		Location:       existing.Location,
		Purpose:        existing.Purpose,
		Description:    existing.Description,
		Status:         existing.Status,
		IpAddress:      existing.IpAddress,
		MacAddress:     existing.MacAddress,
		SerialNumber:   existing.SerialNumber,
		PurchaseDate:   existing.PurchaseDate,
		WarrantyExpiry: existing.WarrantyExpiry,
		Tags:           existing.Tags,
		NetworkID:      existing.NetworkID,
		// The ledger fields are NOT NULL with defaults; seed from the existing
		// row so a partial update keeps them (schema CHECK backs the enum).
		LifecycleState: existing.LifecycleState,
		Owner:          existing.Owner,
		AssetNo:        existing.AssetNo,
	}

	if req.Name != nil {
		params.Name = *req.Name
	}
	if req.Type != nil {
		params.Type = *req.Type
	}
	if req.Brand != nil {
		params.Brand = *req.Brand
	}
	if req.Model != nil {
		params.Model = *req.Model
	}
	if req.Location != nil {
		params.Location = *req.Location
	}
	if req.Purpose != nil {
		params.Purpose = *req.Purpose
	}
	if req.Description != nil {
		params.Description = *req.Description
	}
	if req.IPAddress != nil {
		if *req.IPAddress != "" && net.ParseIP(*req.IPAddress) == nil {
			return nil, ErrInvalidIP
		}
		params.IpAddress = *req.IPAddress
	}
	if req.MACAddress != nil {
		params.MacAddress = *req.MACAddress
	}
	if req.SerialNumber != nil {
		params.SerialNumber = *req.SerialNumber
	}
	if req.PurchaseDate != nil {
		params.PurchaseDate = *req.PurchaseDate
	}
	if req.WarrantyExpiry != nil {
		params.WarrantyExpiry = *req.WarrantyExpiry
	}
	if req.Tags != nil {
		params.Tags = *req.Tags
	}
	// Network reassignment (#network-ownership): 0 clears the assignment,
	// a positive id must exist so devices never point at a dangling network.
	if req.NetworkID != nil {
		if *req.NetworkID < 0 {
			return nil, ErrNetworkNotFound
		}
		if *req.NetworkID == 0 {
			params.NetworkID = nil
		} else {
			// Existence-only check avoids DATETIME scan differences across
			// SQLite builds (networks.created_at is DATETIME).
			var exists int
			if err := s.repo.dbConn.QueryRowContext(ctx, `SELECT 1 FROM networks WHERE id = ?`, *req.NetworkID).Scan(&exists); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return nil, ErrNetworkNotFound
				}
				return nil, fmt.Errorf("failed to resolve network: %w", err)
			}
			var conflict int
			err := s.repo.dbConn.QueryRowContext(ctx,
				`SELECT 1 FROM devices WHERE ip_address = ? AND network_id = ? AND archived_at IS NULL AND id != ? LIMIT 1`,
				existing.IpAddress, *req.NetworkID, id).Scan(&conflict)
			if err == nil {
				return nil, ErrDeviceNetworkConflict
			}
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, fmt.Errorf("failed to check network conflict: %w", err)
			}
			params.NetworkID = req.NetworkID
		}
	}
	// Asset-ledger fields (#669): lifecycle is enum-checked (the schema CHECK
	// would reject bad values, but a typed error beats a raw SQLite message);
	// owner/asset_no are free text.
	if req.LifecycleState != nil {
		if !domain.ValidLifecycleState(*req.LifecycleState) {
			return nil, ErrInvalidLifecycleState
		}
		params.LifecycleState = *req.LifecycleState
	}
	if req.Owner != nil {
		params.Owner = *req.Owner
	}
	if req.AssetNo != nil {
		params.AssetNo = *req.AssetNo
	}

	device, err := s.repo.Update(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("failed to update device: %w", err)
	}

	// Apply user_attributes patch (merged with existing; empty values delete).
	// scan_attributes is engine-owned and never touched here. We re-read the
	// freshly updated row so the merge base reflects concurrent engine writes.
	if len(req.UserAttributesPatch) > 0 {
		base, err := domain.UnmarshalUserAttributes(device.UserAttributes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse existing user_attributes: %w", err)
		}
		merged := domain.MergeUserAttributes(base, req.UserAttributesPatch)
		if err := s.repo.UpdateUserAttributes(ctx, id, merged); err != nil {
			return nil, fmt.Errorf("failed to update user_attributes: %w", err)
		}
		// Re-fetch so the response reflects the merged map.
		device, err = s.repo.GetByID(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("failed to re-read device after user_attributes update: %w", err)
		}
	}

	resp := toDeviceResponse(device)
	return &resp, nil
}

// Delete removes a device by ID.
func (s *DeviceService) Delete(ctx context.Context, id int64) error {
	err := s.repo.Delete(ctx, id)
	if err != nil {
		if err.Error() == "device not found" {
			return ErrDeviceNotFound
		}
		return fmt.Errorf("failed to delete device: %w", err)
	}
	// heartbeat_results lives in a separate DB (no cross-DB foreign key), so
	// cascade-delete its rows explicitly; a dangling history row
	// for a deleted device is harmless (retention sweep cleans it up).
	if s.heartbeatSvc != nil && s.heartbeatSvc.Store() != nil {
		if hbErr := s.heartbeatSvc.Store().DeleteByDevice(ctx, id); hbErr != nil {
			slog.Warn("delete heartbeat results for device failed", "device_id", id, "error", hbErr)
		}
	}
	return nil
}

// GetStats returns device statistics grouped by status and type. When networkID
// is non-nil the counts are scoped to that network (multi-LAN dashboards); nil
// spans all networks. scope (#138 Phase 2b) is the authoritative object-level
// boundary: a restricted scope filters to its granted networks (intersected with
// networkID when both apply, a networkID outside the scope yields empty stats,
// not a leak). A global scope leaves the networkID semantics unchanged.
func (s *DeviceService) GetStats(ctx context.Context, networkID *int64, scope domain.Scope) (*domain.DeviceStatsResponse, error) {
	var (
		statusRows []db.CountByStatusRow
		typeRows   []db.CountDevicesByTypeRow
		err        error
	)

	switch {
	case !scope.IsGlobal() && networkID != nil && !scope.AllowsNetwork(*networkID):
		// Requested a network outside the caller's scope → empty (zero counts,
		// not a leak of existence).
	case !scope.IsGlobal() && networkID != nil:
		// One in-scope network: reuse the single-network repo path.
		sRows, sErr := s.repo.CountByStatusForNetwork(ctx, networkID)
		if sErr != nil {
			return nil, fmt.Errorf("failed to get device stats: %w", sErr)
		}
		tRows, tErr := s.repo.CountByTypeForNetwork(ctx, networkID)
		if tErr != nil {
			return nil, fmt.Errorf("failed to get device stats by type: %w", tErr)
		}
		for _, r := range sRows {
			statusRows = append(statusRows, db.CountByStatusRow(r))
		}
		for _, r := range tRows {
			typeRows = append(typeRows, db.CountDevicesByTypeRow(r))
		}
	case !scope.IsGlobal():
		// Restricted scope, no network picked → all granted networks.
		statusRows, err = s.repo.CountByStatusScoped(ctx, scope)
		if err != nil {
			return nil, fmt.Errorf("failed to get device stats: %w", err)
		}
		typeRows, err = s.repo.CountByTypeScoped(ctx, scope)
		if err != nil {
			return nil, fmt.Errorf("failed to get device stats by type: %w", err)
		}
	case networkID != nil:
		sRows, sErr := s.repo.CountByStatusForNetwork(ctx, networkID)
		if sErr != nil {
			return nil, fmt.Errorf("failed to get device stats: %w", sErr)
		}
		tRows, tErr := s.repo.CountByTypeForNetwork(ctx, networkID)
		if tErr != nil {
			return nil, fmt.Errorf("failed to get device stats by type: %w", tErr)
		}
		for _, r := range sRows {
			statusRows = append(statusRows, db.CountByStatusRow(r))
		}
		for _, r := range tRows {
			typeRows = append(typeRows, db.CountDevicesByTypeRow(r))
		}
	default:
		statusRows, err = s.repo.CountByStatus(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to get device stats: %w", err)
		}
		typeRows, err = s.repo.CountByType(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to get device stats by type: %w", err)
		}
	}

	byStatus := make(map[string]int64)
	for _, row := range statusRows {
		byStatus[row.Status] = row.Count
	}

	byType := make(map[string]int64)
	for _, row := range typeRows {
		byType[row.Type] = row.Count
	}

	return &domain.DeviceStatsResponse{
		ByStatus: byStatus,
		ByType:   byType,
	}, nil
}

// toDeviceResponse converts a db.Device to domain.DeviceResponse.
func toDeviceResponse(d db.Device) domain.DeviceResponse {
	scanAttrs, err := domain.UnmarshalScanAttributes(d.ScanAttributes)
	if err != nil {
		slog.Warn("invalid scan_attributes JSON on device; defaulting to empty",
			"device_id", d.ID, "ip", d.IpAddress, "error", err)
	}
	userAttrs, err := domain.UnmarshalUserAttributes(d.UserAttributes)
	if err != nil {
		slog.Warn("invalid user_attributes JSON on device; defaulting to empty",
			"device_id", d.ID, "ip", d.IpAddress, "error", err)
	}
	return domain.DeviceResponse{
		ID:               d.ID,
		Name:             d.Name,
		Type:             d.Type,
		Brand:            d.Brand,
		Model:            d.Model,
		Location:         d.Location,
		Purpose:          d.Purpose,
		Description:      d.Description,
		Status:           d.Status,
		IPAddress:        d.IpAddress,
		MACAddress:       d.MacAddress,
		SerialNumber:     d.SerialNumber,
		PurchaseDate:     d.PurchaseDate,
		WarrantyExpiry:   d.WarrantyExpiry,
		Tags:             d.Tags,
		CreatedAt:        d.CreatedAt,
		ScanSource:       d.ScanSource,
		NetworkID:        d.NetworkID,
		PrometheusLabels: d.PrometheusLabels,
		LastScannedAt:    d.LastScannedAt,
		LastScanTaskID:   d.LastScanTaskID,
		LastSeen:         d.LastSeen,
		OfflineSince:     d.OfflineSince,
		OpenPorts:        d.OpenPorts,
		DetectedServices: d.DetectedServices,
		PrometheusURL:    d.PrometheusUrl,
		NodeExporterURL:  d.NodeExporterUrl,
		LastScanRttMs:    d.LastScanRttMs,
		ScanAttributes:   scanAttrs,
		UserAttributes:   userAttrs,
		// Asset-archive lifecycle (#663).
		ArchivedAt:                 d.ArchivedAt,
		ArchivePin:                 d.ArchivePin,
		ArchiveOfflineDaysOverride: d.ArchiveOfflineDaysOverride,
		OnlineSince:                d.OnlineSince,
		Periodic:                   d.Periodic == 1,
		PeriodicCycleDays:          d.PeriodicCycleDays,
		// Asset-ledger fields (#669).
		LifecycleState: d.LifecycleState,
		Owner:          d.Owner,
		AssetNo:        d.AssetNo,
	}
}

// DeviceTagFiller batch-fills dictionary tags onto device responses (#665).
// Implemented by the tags service; nil disables the enrichment (tests).
type DeviceTagFiller interface {
	FillForDevices(ctx context.Context, deviceIDs []int64) (map[int64][]domain.TagBrief, error)
	ListForDevice(ctx context.Context, deviceID int64) ([]db.ListDeviceTagsRow, error)
}

// AttachDeviceTagBriefs fills DictionaryTags on a page of responses.
func AttachDeviceTagBriefs(ctx context.Context, filler DeviceTagFiller, devs []domain.DeviceResponse) {
	if filler == nil || len(devs) == 0 {
		return
	}
	ids := make([]int64, 0, len(devs))
	for _, d := range devs {
		ids = append(ids, d.ID)
	}
	briefs, err := filler.FillForDevices(ctx, ids)
	if err != nil {
		slog.Warn("device tag fill failed", "error", err)
		return
	}
	for i := range devs {
		if b, ok := briefs[devs[i].ID]; ok {
			devs[i].DictionaryTags = b
		}
	}
}

// toDeviceResponseWithNetwork extends toDeviceResponse with the joined network
// name (available on the list path via LEFT JOIN networks). NetworkID is set
// from the device row regardless; NetworkName only when the join resolved one.
func toDeviceResponseWithNetwork(dw DeviceWithNetwork) domain.DeviceResponse {
	resp := toDeviceResponse(dw.Device)
	resp.NetworkName = dw.NetworkName
	return resp
}
