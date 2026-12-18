// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/config"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/copilot"
	"mibee-steward/internal/service/diagnostics"
)

type CopilotHandler struct {
	svc       *copilot.Service
	settings  *service.SettingsService
	auditRepo *service.AuditRepository
}

func NewCopilotHandler(svc *copilot.Service, settings *service.SettingsService, auditRepo *service.AuditRepository) *CopilotHandler {
	return &CopilotHandler{svc: svc, settings: settings, auditRepo: auditRepo}
}

func (h *CopilotHandler) GetSettings(w http.ResponseWriter, _ *http.Request) {
	cfg, _, source := h.svc.Effective()
	Success(w, domain.CopilotSettings{
		Enabled:              cfg.Enabled,
		ProviderType:         cfg.Provider.Type,
		ProviderBaseURL:      cfg.Provider.BaseURL,
		ProviderModel:        cfg.Provider.Model,
		APIKeyConfigured:     cfg.Provider.APIKey != "",
		TimeoutSeconds:       cfg.TimeoutSeconds,
		MaxConcurrency:       cfg.MaxConcurrency,
		MaxInputTokens:       cfg.MaxInputTokens,
		MaxInputBytes:        cfg.MaxInputBytes,
		MaxOutputTokens:      cfg.MaxOutputTokens,
		MaxRequestsPerDay:    cfg.MaxRequestsPerDay,
		MaxTokensPerDay:      cfg.MaxTokensPerDay,
		Source:               source,
		PrivacySchemaVersion: 1,
	})
}

func (h *CopilotHandler) UpdateSettings(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		Error(w, http.StatusServiceUnavailable, "settings overlay unavailable")
		return
	}
	var policy config.CopilotPolicy
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		Error(w, http.StatusBadRequest, "invalid copilot settings")
		return
	}
	if err := h.svc.ValidatePolicy(policy); err != nil {
		Error(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := h.settings.Set(r.Context(), service.SettingCopilot, policy); err != nil {
		Error(w, http.StatusInternalServerError, "failed to save copilot settings")
		return
	}
	h.auditSettings(r)
	h.GetSettings(w, r)
}

func (h *CopilotHandler) Status(w http.ResponseWriter, _ *http.Request) {
	Success(w, h.svc.Status())
}

func (h *CopilotHandler) ExplainDiagnosis(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		Error(w, http.StatusBadRequest, "invalid device id")
		return
	}
	var req domain.ExplainDiagnosisRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid explanation request")
		return
	}
	if req.Locale == "" {
		req.Locale = "en"
	}
	if req.Locale != "en" && req.Locale != "zh" {
		Error(w, http.StatusBadRequest, "locale must be en or zh")
		return
	}
	started := time.Now()
	result, err := h.svc.ExplainDiagnosis(r.Context(), id, req.Locale)
	if result.Duration == 0 {
		result.Duration = time.Since(started)
	}
	if err != nil {
		h.auditExplanation(r, id, result, err)
		writeCopilotError(w, err)
		return
	}
	h.auditExplanation(r, id, result, nil)
	Success(w, result.Explanation)
}

func writeCopilotError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, copilot.ErrDisabled):
		Error(w, http.StatusForbidden, "copilot is disabled")
	case errors.Is(err, copilot.ErrNotConfigured):
		Error(w, http.StatusServiceUnavailable, "copilot provider is not configured")
	case errors.Is(err, copilot.ErrQuota):
		Error(w, http.StatusTooManyRequests, "copilot daily budget exhausted")
	case errors.Is(err, copilot.ErrBusy):
		Error(w, http.StatusConflict, "an explanation is already in progress for this device")
	case errors.Is(err, copilot.ErrInputTooLarge):
		Error(w, http.StatusRequestEntityTooLarge, "diagnosis evidence exceeds the configured privacy limit")
	case errors.Is(err, copilot.ErrNoEvidence):
		Error(w, http.StatusConflict, "this device has no fingerprint evidence to draft from")
	case errors.Is(err, copilot.ErrDraftRejected):
		Error(w, http.StatusUnprocessableEntity, "the AI draft failed deterministic validation and is not offered")
	case errors.Is(err, copilot.ErrDeviceNotFound):
		Error(w, http.StatusNotFound, "device not found")
	case errors.Is(err, context.DeadlineExceeded):
		Error(w, http.StatusGatewayTimeout, "copilot provider timed out")
	default:
		var providerErr *copilot.ProviderError
		if errors.As(err, &providerErr) {
			switch providerErr.Status {
			case http.StatusTooManyRequests:
				Error(w, http.StatusTooManyRequests, "copilot provider quota exhausted")
			case http.StatusRequestTimeout:
				Error(w, http.StatusGatewayTimeout, "copilot provider timed out")
			default:
				Error(w, http.StatusBadGateway, "copilot provider failed")
			}
			return
		}
		Error(w, http.StatusInternalServerError, "failed to explain diagnosis")
	}
}

func (h *CopilotHandler) auditSettings(r *http.Request) {
	userID, _, ok := middleware.GetUserFromContext(r)
	if !ok || h.auditRepo == nil {
		return
	}
	h.auditRepo.Log(r.Context(), service.AuditLog{
		UserID: &userID, Action: "admin.settings.copilot", ResourceType: "settings",
		IPAddress: r.RemoteAddr, UserAgent: r.UserAgent(),
		Details: `{"privacy_schema_version":1}`,
	})
}

func (h *CopilotHandler) auditExplanation(r *http.Request, deviceID int64, result copilot.ExplainResult, err error) {
	if h.auditRepo == nil {
		return
	}
	userID, _, ok := middleware.GetUserFromContext(r)
	status := "success"
	errorClass := ""
	model, provider := result.Explanation.Model, result.Explanation.Provider
	if model == "" {
		if cfg, _, _ := h.svc.Effective(); cfg.Provider.Model != "" {
			model, provider = cfg.Provider.Model, cfg.Provider.Type
		}
	}
	if err != nil {
		status = "rejected"
		errorClass = copilotErrorClass(err)
	}
	details := map[string]any{
		"request_id":        chimw.GetReqID(r.Context()),
		"status":            status,
		"error_class":       errorClass,
		"duration_ms":       result.Duration.Milliseconds(),
		"model":             model,
		"provider":          provider,
		"input_tokens":      result.InputTokens,
		"prompt_tokens":     result.Explanation.Usage.PromptTokens,
		"completion_tokens": result.Explanation.Usage.CompletionTokens,
		"total_tokens":      result.Explanation.Usage.TotalTokens,
		"truncated":         result.Explanation.Truncated,
		"evidence_sha256":   result.EvidenceHash,
	}
	raw, _ := json.Marshal(details)
	entry := service.AuditLog{
		Action: "copilot.diagnosis_explain", ResourceType: "device",
		ResourceID: strconv.FormatInt(deviceID, 10), IPAddress: r.RemoteAddr,
		UserAgent: r.UserAgent(), Details: string(raw),
	}
	if ok {
		entry.UserID = &userID
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	defer cancel()
	h.auditRepo.Log(ctx, entry)
}

func copilotErrorClass(err error) string {
	switch {
	case errors.Is(err, copilot.ErrDisabled):
		return "disabled"
	case errors.Is(err, copilot.ErrNotConfigured):
		return "not_configured"
	case errors.Is(err, copilot.ErrQuota):
		return "quota"
	case errors.Is(err, copilot.ErrBusy):
		return "busy"
	case errors.Is(err, copilot.ErrInputTooLarge):
		return "input_too_large"
	case errors.Is(err, copilot.ErrNoEvidence):
		return "no_evidence"
	case errors.Is(err, copilot.ErrDraftRejected):
		return "draft_rejected"
	case errors.Is(err, copilot.ErrDeviceNotFound):
		return "not_found"
	case errors.Is(err, diagnostics.ErrDeviceNotFound):
		return "not_found"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var providerErr *copilot.ProviderError
	if errors.As(err, &providerErr) {
		return providerErr.Class
	}
	return "internal"
}

// DraftFingerprint handles POST /api/v1/devices/{uuid}/fingerprint-drafts/ai:
// the second copilot capability (#788). The deterministic identification
// stays authoritative; the draft is advisory, never auto-applied, and is
// rejected outright unless it passes the real loader + match gates.
func (h *CopilotHandler) DraftFingerprint(w http.ResponseWriter, r *http.Request) {
	uuid := chi.URLParam(r, "uuid")
	if uuid == "" {
		Error(w, http.StatusBadRequest, "invalid device uuid")
		return
	}
	// No request body: the device's collected evidence is the only input.
	started := time.Now()
	result, err := h.svc.DraftFingerprintRule(r.Context(), uuid)
	if result.Duration == 0 {
		result.Duration = time.Since(started)
	}
	if err != nil {
		h.auditFingerprintDraft(r, uuid, result, err)
		writeCopilotError(w, err)
		return
	}
	h.auditFingerprintDraft(r, uuid, result, nil)
	Success(w, result.Draft)
}

func (h *CopilotHandler) auditFingerprintDraft(r *http.Request, deviceUUID string, result copilot.DraftFingerprintResult, err error) {
	if h.auditRepo == nil {
		return
	}
	userID, _, ok := middleware.GetUserFromContext(r)
	status := "success"
	errorClass := ""
	model, provider := result.Draft.Model, result.Draft.Provider
	if model == "" {
		if cfg, _, _ := h.svc.Effective(); cfg.Provider.Model != "" {
			model, provider = cfg.Provider.Model, cfg.Provider.Type
		}
	}
	if err != nil {
		status = "rejected"
		errorClass = copilotErrorClass(err)
	}
	details := map[string]any{
		"request_id":      chimw.GetReqID(r.Context()),
		"status":          status,
		"error_class":     errorClass,
		"duration_ms":     result.Duration.Milliseconds(),
		"model":           model,
		"provider":        provider,
		"input_tokens":    result.InputTokens,
		"total_tokens":    result.Draft.Usage.TotalTokens,
		"evidence_sha256": result.EvidenceHash,
		"rules":           result.Draft.Validation.Rules,
		"compiled":        result.Draft.Validation.Compiled,
		"matched":         result.Draft.Validation.Matched,
	}
	raw, _ := json.Marshal(details)
	entry := service.AuditLog{
		Action: "copilot.fingerprint_draft", ResourceType: "device",
		ResourceID: deviceUUID, IPAddress: r.RemoteAddr,
		UserAgent: r.UserAgent(), Details: string(raw),
	}
	if ok {
		entry.UserID = &userID
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	defer cancel()
	h.auditRepo.Log(ctx, entry)
}
