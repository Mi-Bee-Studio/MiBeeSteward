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
	"time"

	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

// AuditService handles audit log query operations.
type AuditService struct {
	queries *db.Queries
}

// NewAuditService creates a new AuditService.
func NewAuditService(dbConn db.DBTX) *AuditService {
	return &AuditService{
		queries: db.New(dbConn),
	}
}

// List returns paginated audit logs matching the given filter.
func (s *AuditService) List(ctx context.Context, filter domain.AuditLogFilter) (*domain.AuditLogListResponse, error) {
	limit := filter.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	params := auditQueryParams(filter, int64(limit), int64(offset))

	logs, err := s.queries.ListAuditLogs(ctx, params)
	if err != nil {
		return nil, err
	}

	total, err := s.queries.CountAuditLogs(ctx, db.CountAuditLogsParams{
		Column1:      params.Column1,
		UserID:       params.UserID,
		Column3:      params.Column3,
		Action:       params.Action,
		Column5:      params.Column5,
		ResourceType: params.ResourceType,
		Column7:      params.Column7,
		CreatedAt:    params.CreatedAt,
		Column9:      params.Column9,
		CreatedAt_2:  params.CreatedAt_2,
		Column11:     params.Column11,
		LOWER:        params.LOWER,
		LOWER_2:      params.LOWER_2,
		LOWER_3:      params.LOWER_3,
	})
	if err != nil {
		return nil, err
	}

	responses := make([]domain.AuditLogResponse, len(logs))
	for i, log := range logs {
		responses[i] = toAuditLogResponse(log)
	}

	return &domain.AuditLogListResponse{
		AuditLogs: responses,
		Total:     int(total),
	}, nil
}

// Facets returns the distinct action and resource_type values currently
// present in audit_logs, for populating the audit page filter dropdowns.
// Both lists come back empty (not an error) when the table has no rows.
func (s *AuditService) Facets(ctx context.Context) (*domain.AuditFacetsResponse, error) {
	actions, err := s.queries.DistinctAuditActions(ctx)
	if err != nil {
		return nil, err
	}
	resourceTypes, err := s.queries.DistinctAuditResourceTypes(ctx)
	if err != nil {
		return nil, err
	}
	// sqlc returns a non-nil empty slice for `:many` with no rows, but be
	// defensive so the JSON encodes as [] not null.
	if actions == nil {
		actions = []string{}
	}
	if resourceTypes == nil {
		resourceTypes = []string{}
	}
	return &domain.AuditFacetsResponse{
		Actions:       actions,
		ResourceTypes: resourceTypes,
	}, nil
}

// auditQueryParams maps an AuditLogFilter onto the sqlc sentinel params shared
// by the list/count queries AND the streaming export. For each filter we pass
// a sentinel + value pair: sentinel = 0 for user_id, "" for strings/empty
// time, means "no filter". The search term is bound once per searched column
// (action/resource_type/ip_address), see ListAuditLogs SQL.
func auditQueryParams(filter domain.AuditLogFilter, limit, offset int64) db.ListAuditLogsParams {
	var userIDSentinel int64
	var userIDVal *int64
	if filter.UserID != nil {
		userIDSentinel = *filter.UserID
		userIDVal = filter.UserID
	}

	actionSentinel := ""
	actionVal := ""
	if filter.Action != nil {
		actionSentinel = *filter.Action
		actionVal = *filter.Action
	}

	resourceTypeSentinel := ""
	resourceTypeVal := ""
	if filter.ResourceType != nil {
		resourceTypeSentinel = *filter.ResourceType
		resourceTypeVal = *filter.ResourceType
	}

	var dateFromSentinel interface{} = ""
	var dateFromVal *time.Time
	if filter.DateFrom != nil {
		dateFromSentinel = *filter.DateFrom
		dateFromVal = filter.DateFrom
	}

	var dateToSentinel interface{} = ""
	var dateToVal *time.Time
	if filter.DateTo != nil {
		dateToSentinel = *filter.DateTo
		dateToVal = filter.DateTo
	}

	searchVal := filter.Search

	return db.ListAuditLogsParams{
		Column1:      userIDSentinel,
		UserID:       userIDVal,
		Column3:      actionSentinel,
		Action:       actionVal,
		Column5:      resourceTypeSentinel,
		ResourceType: resourceTypeVal,
		Column7:      dateFromSentinel,
		CreatedAt:    dateFromVal,
		Column9:      dateToSentinel,
		CreatedAt_2:  dateToVal,
		Column11:     searchVal,
		LOWER:        searchVal,
		LOWER_2:      searchVal,
		LOWER_3:      searchVal,
		Limit:        limit,
		Offset:       offset,
	}
}

// toAuditLogResponse converts a ListAuditLogsRow to a domain.AuditLogResponse.
func toAuditLogResponse(log db.ListAuditLogsRow) domain.AuditLogResponse {
	createdAt := time.Time{}
	if log.CreatedAt != nil {
		createdAt = *log.CreatedAt
	}
	username := ""
	if log.Username != nil {
		username = *log.Username
	}
	return domain.AuditLogResponse{
		ID:           log.ID,
		UserID:       log.UserID,
		Username:     username,
		Action:       log.Action,
		ResourceType: log.ResourceType,
		ResourceID:   log.ResourceID,
		IPAddress:    log.IpAddress,
		UserAgent:    log.UserAgent,
		Details:      log.Details,
		CreatedAt:    createdAt,
	}
}
