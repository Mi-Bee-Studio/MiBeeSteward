// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 MiBee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package handler

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/config"
	"mibee-steward/internal/service"
	"mibee-steward/internal/service/probe"
	"mibee-steward/internal/version"
)

// SettingsHandler serves the settings center: runtime-editable configuration
// that overrides the YAML file (system_settings overlay, resolved overlay >
// YAML > defaults by the services that consume it). Today it covers the auth
// password policy and login lockout; /system exposes read-only instance info
// (version, network identity, vault status) so the common "what am I running
// and what did I forget to configure" check needs no SSH.
type SettingsHandler struct {
	settings  *service.SettingsService // nil-able: overlay load failure degrades writes, /system still works
	userSvc   *service.UserService
	cfg       *config.Config
	auditRepo *service.AuditRepository
}

func NewSettingsHandler(settings *service.SettingsService, userSvc *service.UserService, cfg *config.Config, auditRepo *service.AuditRepository) *SettingsHandler {
	return &SettingsHandler{settings: settings, userSvc: userSvc, cfg: cfg, auditRepo: auditRepo}
}

// authSettingsResponse is GET /api/v1/settings/auth, effective values plus
// where each came from, so the UI can show "edited in web UI" vs "from the
// config file".
type authSettingsResponse struct {
	PasswordPolicy       config.PasswordPolicyConfig `json:"password_policy"`
	PasswordPolicySource string                      `json:"password_policy_source"`
	Lockout              config.LockoutConfig        `json:"lockout"`
	LockoutSource        string                      `json:"lockout_source"`
}

// GetAuth handles GET /api/v1/settings/auth.
func (h *SettingsHandler) GetAuth(w http.ResponseWriter, _ *http.Request) {
	resp := authSettingsResponse{
		PasswordPolicy:       h.userSvc.EffectivePasswordPolicy(),
		PasswordPolicySource: "config",
		Lockout:              h.cfg.Auth.Lockout,
		LockoutSource:        "config",
	}
	if l := h.effectiveLockout(); l.MaxFailedAttempts > 0 {
		resp.Lockout = l
	}
	if h.settings != nil {
		if h.settings.Has(service.SettingAuthPasswordPolicy) {
			resp.PasswordPolicySource = "overlay"
		}
		if h.settings.Has(service.SettingAuthLockout) {
			resp.LockoutSource = "overlay"
		}
	}
	Success(w, resp)
}

func (h *SettingsHandler) effectiveLockout() config.LockoutConfig {
	// Resolve through the same precedence the login path uses. LockoutParams
	// applies the per-field fallbacks; mirror it for display.
	maxAttempts, lockMinutes := h.userSvc.LockoutParams()
	return config.LockoutConfig{MaxFailedAttempts: maxAttempts, LockMinutes: lockMinutes}
}

// updateAuthRequest is PUT /api/v1/settings/auth. Pointer fields make each
// section independently optional; a present section REPLACES the whole
// overlay value (no per-key merge, the UI always submits the full form).
type updateAuthRequest struct {
	PasswordPolicy *config.PasswordPolicyConfig `json:"password_policy,omitempty"`
	Lockout        *config.LockoutConfig        `json:"lockout,omitempty"`
}

// UpdateAuth handles PUT /api/v1/settings/auth (admin). Writes land in the
// system_settings overlay and take effect on the next password
// validation/login, no restart.
func (h *SettingsHandler) UpdateAuth(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		Error(w, http.StatusServiceUnavailable, "settings overlay unavailable (database load failed at startup)")
		return
	}

	var req updateAuthRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.PasswordPolicy == nil && req.Lockout == nil {
		Error(w, http.StatusBadRequest, "nothing to update: password_policy or lockout is required")
		return
	}

	if req.PasswordPolicy != nil {
		p := *req.PasswordPolicy
		if p.MinLength < 1 || p.MinLength > 1024 {
			Error(w, http.StatusBadRequest, "password_policy.min_length must be between 1 and 1024")
			return
		}
		if err := h.settings.Set(r.Context(), service.SettingAuthPasswordPolicy, p); err != nil {
			slog.Error("settings: failed to persist password policy", "error", err)
			Error(w, http.StatusInternalServerError, "failed to save password policy")
			return
		}
	}
	if req.Lockout != nil {
		l := *req.Lockout
		if l.MaxFailedAttempts < 1 || l.MaxFailedAttempts > 1000 {
			Error(w, http.StatusBadRequest, "lockout.max_failed_attempts must be between 1 and 1000")
			return
		}
		if l.LockMinutes < 1 || l.LockMinutes > 10080 {
			Error(w, http.StatusBadRequest, "lockout.lock_minutes must be between 1 and 10080")
			return
		}
		if err := h.settings.Set(r.Context(), service.SettingAuthLockout, l); err != nil {
			slog.Error("settings: failed to persist lockout policy", "error", err)
			Error(w, http.StatusInternalServerError, "failed to save lockout policy")
			return
		}
	}

	userID, _, ok := middleware.GetUserFromContext(r)
	if ok {
		h.auditRepo.Log(r.Context(), service.AuditLog{
			UserID:       &userID,
			Action:       "admin.settings.auth",
			ResourceType: "settings",
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
		})
	}

	// Return the effective post-update view so the UI doesn't need a refetch.
	h.GetAuth(w, r)
}

// probeSettingsResponse is GET /api/v1/settings/probes: the effective probe
// policy switches plus where each came from ("overlay" = edited in web UI,
// "config" = the YAML file), so the UI can badge them like the auth section.
type probeSettingsResponse struct {
	Quality    probeQualitySettings `json:"quality"`
	QualitySrc string               `json:"quality_source"`
	Autogen    probeAutogenSettings `json:"autogen"`
	AutogenSrc string               `json:"autogen_source"`
	Egress     probeEgressSettings  `json:"egress"`
	EgressSrc  string               `json:"egress_source"`
}

type probeEgressSettings struct {
	Enabled bool `json:"enabled"`
}

type probeQualitySettings struct {
	Enabled bool `json:"enabled"`
}

type probeAutogenSettings struct {
	Enabled         bool `json:"enabled"`
	MaxTargets      int  `json:"max_targets"`
	IntervalSeconds int  `json:"interval_seconds"`
}

// GetProbes handles GET /api/v1/settings/probes.
func (h *SettingsHandler) GetProbes(w http.ResponseWriter, _ *http.Request) {
	resp := probeSettingsResponse{
		Quality: probeQualitySettings{
			Enabled: h.cfg.Probe.Quality.EffectiveEnabled(),
		},
		QualitySrc: "config",
		Autogen: probeAutogenSettings{
			Enabled:         h.cfg.Probe.Autogen.Enabled,
			MaxTargets:      h.cfg.Probe.Autogen.MaxTargets,
			IntervalSeconds: h.cfg.Probe.Autogen.IntervalSeconds,
		},
		AutogenSrc: "config",
		Egress: probeEgressSettings{
			Enabled: h.cfg.Probe.Egress.Enabled,
		},
		EgressSrc: "config",
	}
	if h.settings != nil {
		if h.settings.Has(service.SettingProbeQuality) {
			var p config.ProbeQualityPolicy
			if h.settings.Get(service.SettingProbeQuality, &p) && p.Enabled != nil {
				resp.Quality.Enabled = *p.Enabled
				resp.QualitySrc = "overlay"
			}
		}
		if h.settings.Has(service.SettingProbeAutogen) {
			var p config.ProbeAutogenPolicy
			if h.settings.Get(service.SettingProbeAutogen, &p) && p.Enabled != nil {
				resp.Autogen.Enabled = *p.Enabled
			}
			if p.MaxTargets != nil && *p.MaxTargets > 0 {
				resp.Autogen.MaxTargets = *p.MaxTargets
			}
			if p.IntervalSeconds != nil && *p.IntervalSeconds > 0 {
				resp.Autogen.IntervalSeconds = *p.IntervalSeconds
			}
			if p.Enabled != nil {
				resp.AutogenSrc = "overlay"
			}
		}
		if h.settings.Has(service.SettingProbeEgress) {
			var p config.ProbeEgressPolicy
			if h.settings.Get(service.SettingProbeEgress, &p) && p.Enabled != nil {
				resp.Egress.Enabled = *p.Enabled
				resp.EgressSrc = "overlay"
			}
		}
	}
	Success(w, resp)
}

// updateProbesRequest is PUT /api/v1/settings/probes. A present section
// REPLACES its overlay policy (no merge with a previous overlay row; the UI
// always submits the full switch set it shows).
type updateProbesRequest struct {
	Quality *config.ProbeQualityPolicy `json:"quality,omitempty"`
	Autogen *config.ProbeAutogenPolicy `json:"autogen,omitempty"`
	Egress  *config.ProbeEgressPolicy  `json:"egress,omitempty"`
}

// UpdateProbes handles PUT /api/v1/settings/probes (admin). Writes land in
// the system_settings overlay; the probe services merge the switches at
// their point of use (quality reseeds, autogen sweeps) so a flip needs no
// restart.
func (h *SettingsHandler) UpdateProbes(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		Error(w, http.StatusServiceUnavailable, "settings overlay unavailable (database load failed at startup)")
		return
	}
	var req updateProbesRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Quality == nil && req.Autogen == nil && req.Egress == nil {
		Error(w, http.StatusBadRequest, "nothing to update: quality, autogen or egress is required")
		return
	}
	if req.Egress != nil && req.Egress.Enabled == nil {
		Error(w, http.StatusBadRequest, "egress.enabled is required")
		return
	}
	if req.Quality != nil && req.Quality.Enabled == nil {
		Error(w, http.StatusBadRequest, "quality.enabled is required")
		return
	}
	if req.Autogen != nil {
		if req.Autogen.Enabled == nil {
			Error(w, http.StatusBadRequest, "autogen.enabled is required")
			return
		}
		if req.Autogen.MaxTargets != nil && (*req.Autogen.MaxTargets < 1 || *req.Autogen.MaxTargets > 1000) {
			Error(w, http.StatusBadRequest, "autogen.max_targets must be between 1 and 1000")
			return
		}
		if req.Autogen.IntervalSeconds != nil && *req.Autogen.IntervalSeconds < 10 {
			Error(w, http.StatusBadRequest, "autogen.interval_seconds must be at least 10")
			return
		}
	}
	if req.Quality != nil {
		if err := h.settings.Set(r.Context(), service.SettingProbeQuality, *req.Quality); err != nil {
			slog.Error("settings: failed to persist probe quality policy", "error", err)
			Error(w, http.StatusInternalServerError, "failed to save probe quality policy")
			return
		}
	}
	if req.Autogen != nil {
		if err := h.settings.Set(r.Context(), service.SettingProbeAutogen, *req.Autogen); err != nil {
			slog.Error("settings: failed to persist probe autogen policy", "error", err)
			Error(w, http.StatusInternalServerError, "failed to save probe autogen policy")
			return
		}
	}
	if req.Egress != nil {
		if err := h.settings.Set(r.Context(), service.SettingProbeEgress, *req.Egress); err != nil {
			slog.Error("settings: failed to persist probe egress policy", "error", err)
			Error(w, http.StatusInternalServerError, "failed to save probe egress policy")
			return
		}
	}

	if userID, _, ok := middleware.GetUserFromContext(r); ok {
		h.auditRepo.Log(r.Context(), service.AuditLog{
			UserID:       &userID,
			Action:       "admin.settings.probes",
			ResourceType: "settings",
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
		})
	}
	h.GetProbes(w, r)
}

// --- STUN server list (#750) ---

// stunServerDTO is one list row on the wire (config.ProbeSTUNServer shape).
type stunServerDTO struct {
	Endpoint string `json:"endpoint"`
	Label    string `json:"label"`
	Builtin  bool   `json:"builtin"`
	Enabled  bool   `json:"enabled"`
}

// stunServersResponse is GET /settings/probes/stun-servers.
type stunServersResponse struct {
	Enabled        bool            `json:"enabled"`
	Source         string          `json:"source"` // overlay | default
	BurstTimeoutMS int             `json:"burst_timeout_ms"`
	Servers        []stunServerDTO `json:"servers"`
}

// updateSTUNServersRequest is PUT /settings/probes/stun-servers: the whole
// list is replaced (PUT semantics; the UI edits the list it fetched). Builtin
// rows MUST be present (they may be disabled, never dropped) - their builtin
// flag is forced server-side.
type updateSTUNServersRequest struct {
	Enabled        *bool           `json:"enabled"`
	BurstTimeoutMS *int            `json:"burst_timeout_ms"`
	Servers        []stunServerDTO `json:"servers"`
}

// GetSTUNServers handles GET /api/v1/settings/probes/stun-servers. The
// overlay row is the source of truth once written; with no overlay the
// shipped public defaults are returned. ?defaults=1 bypasses the overlay
// (the restore-defaults button fetches the pristine list).
func (h *SettingsHandler) GetSTUNServers(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("defaults") == "1" {
		cfg := config.ProbeNATConfig{}
		config.NormalizeProbeNAT(&cfg)
		Success(w, toSTUNResponse(false, cfg))
		return
	}
	if h.settings != nil {
		var stored config.ProbeNATConfig
		if h.settings.Get(service.SettingProbeNat, &stored) {
			config.NormalizeProbeNAT(&stored)
			Success(w, toSTUNResponse(true, stored))
			return
		}
	}
	def := config.ProbeNATConfig{}
	config.NormalizeProbeNAT(&def)
	Success(w, toSTUNResponse(false, def))
}

func toSTUNResponse(overlay bool, cfg config.ProbeNATConfig) stunServersResponse {
	src := "default"
	if overlay {
		src = "overlay"
	}
	rows := make([]stunServerDTO, 0, len(cfg.Servers))
	for _, s := range cfg.Servers {
		rows = append(rows, stunServerDTO{Endpoint: s.Endpoint, Label: s.Label, Builtin: s.Builtin, Enabled: s.Enabled})
	}
	return stunServersResponse{Enabled: cfg.EffectiveEnabled(), Source: src, BurstTimeoutMS: cfg.BurstTimeoutMS, Servers: rows}
}

// UpdateSTUNServers handles PUT /api/v1/settings/probes/stun-servers (#750):
// validates format/dedupe/builtin-protection, persists the overlay, and
// triggers the NAT re-probe subscriber.
func (h *SettingsHandler) UpdateSTUNServers(w http.ResponseWriter, r *http.Request) {
	if h.settings == nil {
		Error(w, http.StatusServiceUnavailable, "settings overlay unavailable (database load failed at startup)")
		return
	}
	var req updateSTUNServersRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Servers == nil {
		Error(w, http.StatusBadRequest, "servers is required")
		return
	}
	if len(req.Servers) < 1 || len(req.Servers) > 8 {
		Error(w, http.StatusBadRequest, "servers must hold 1-8 entries")
		return
	}
	// Builtin protection: every shipped endpoint must appear; its flag and
	// label are forced server-side so a hostile payload cannot forge one.
	builtin := map[string]bool{}
	for _, s := range config.DefaultSTUNServers() {
		builtin[s.Endpoint] = true
	}
	seen := map[string]bool{}
	stored := make([]config.ProbeSTUNServer, 0, len(req.Servers))
	for _, row := range req.Servers {
		if !probe.ValidateSTUNServer(row.Endpoint) {
			Error(w, http.StatusBadRequest, "invalid server endpoint: "+row.Endpoint)
			return
		}
		if seen[row.Endpoint] {
			Error(w, http.StatusBadRequest, "duplicate server endpoint: "+row.Endpoint)
			return
		}
		seen[row.Endpoint] = true
		label := strings.TrimSpace(row.Label)
		if builtin[row.Endpoint] {
			stored = append(stored, config.ProbeSTUNServer{Endpoint: row.Endpoint, Label: builtinLabel(row.Endpoint), Builtin: true, Enabled: row.Enabled})
			continue
		}
		if label == "" {
			label = row.Endpoint
		}
		stored = append(stored, config.ProbeSTUNServer{Endpoint: row.Endpoint, Label: label, Builtin: false, Enabled: row.Enabled})
	}
	missing := []string{}
	for ep := range builtin {
		if !seen[ep] {
			missing = append(missing, ep)
		}
	}
	if len(missing) > 0 {
		Error(w, http.StatusBadRequest, "builtin server(s) cannot be removed: "+strings.Join(missing, ", "))
		return
	}

	out := config.ProbeNATConfig{Servers: stored, Enabled: req.Enabled}
	if req.BurstTimeoutMS != nil {
		out.BurstTimeoutMS = *req.BurstTimeoutMS
	}
	config.NormalizeProbeNAT(&out)
	if err := h.settings.Set(r.Context(), service.SettingProbeNat, out); err != nil {
		slog.Error("settings: failed to persist stun server list", "error", err)
		Error(w, http.StatusInternalServerError, "failed to save stun server list")
		return
	}
	if userID, _, ok := middleware.GetUserFromContext(r); ok {
		h.auditRepo.Log(r.Context(), service.AuditLog{
			UserID:       &userID,
			Action:       "admin.settings.probe_nat",
			ResourceType: "settings",
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
		})
	}
	h.GetSTUNServers(w, r)
}

// builtinLabel maps a builtin endpoint back to its shipped label (the payload
// may carry a mangled one; the list stays presentable).
func builtinLabel(endpoint string) string {
	for _, s := range config.DefaultSTUNServers() {
		if s.Endpoint == endpoint {
			return s.Label
		}
	}
	return endpoint
}

// testSTUNRequest is POST /settings/probes/stun-servers/test.
type testSTUNRequest struct {
	Endpoint string `json:"endpoint"`
}

// TestSTUNServer handles POST /api/v1/settings/probes/stun-servers/test:
// one Binding Request from the center, the mapped address + RTT back —
// the WYSIWYG check before a user saves their own node. Never persists.
func (h *SettingsHandler) TestSTUNServer(w http.ResponseWriter, r *http.Request) {
	var req testSTUNRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Endpoint) == "" {
		Error(w, http.StatusBadRequest, "endpoint is required")
		return
	}
	if !probe.ValidateSTUNServer(req.Endpoint) {
		Error(w, http.StatusBadRequest, "invalid server endpoint: "+req.Endpoint)
		return
	}
	res, err := probe.STUNQuery(req.Endpoint, 3*time.Second)
	if err != nil {
		Success(w, map[string]any{
			"endpoint": req.Endpoint,
			"ok":       false,
			"error":    res.Err,
		})
		return
	}
	Success(w, map[string]any{
		"endpoint":    req.Endpoint,
		"ok":          true,
		"mapped_ip":   res.MappedIP,
		"mapped_port": res.MappedPort,
		"rtt_ms":      res.RTTms,
	})
}

// GetSystem handles GET /api/v1/system, read-only instance facts.
// GetLogTail handles GET /api/v1/settings/system-log?lines=200 (admin-only).
// Returns the tail of the process log file that sits next to the SQLite DB:
// the fnOS start script writes <appdata>/info.log, and the generic center
// writes to its service manager, so a missing file is a normal 404. This is
// the support path for device-bridge/scan diagnostics on environments with no
// SSH — the log carries request/scan outcome lines, never credentials.
func (h *SettingsHandler) GetLogTail(w http.ResponseWriter, r *http.Request) {
	lines := 200
	if v := r.URL.Query().Get("lines"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2000 {
			lines = n
		}
	}
	dbPath := h.cfg.Database.SQLite.Path
	if dbPath == "" {
		dbPath = "./data/mibee.db"
	}
	logPath := filepath.Join(filepath.Dir(dbPath), "info.log")
	f, err := os.Open(logPath)
	if err != nil {
		Error(w, http.StatusNotFound, "log file not found: "+logPath)
		return
	}
	defer f.Close()
	const maxBytes = 4 << 20 // last 4 MiB is plenty for a diagnostics tail
	var data []byte
	if st, serr := f.Stat(); serr == nil && st.Size() > maxBytes {
		_, _ = f.Seek(st.Size()-maxBytes, io.SeekStart)
	}
	data, err = io.ReadAll(f)
	if err != nil {
		Error(w, http.StatusInternalServerError, "read log failed: "+err.Error())
		return
	}
	all := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(all) > lines {
		all = all[len(all)-lines:]
	}
	Success(w, map[string]any{
		"path":       logPath,
		"lines":      all,
		"line_count": len(all),
	})
}

func (h *SettingsHandler) GetSystem(w http.ResponseWriter, _ *http.Request) {
	Success(w, map[string]any{
		"version": version.Version,
		"network": map[string]string{
			"name": h.cfg.Network.Name,
			"cidr": h.cfg.Network.CIDR,
			"site": h.cfg.Network.Site,
		},
		"master_key_configured": h.cfg.Security.MasterKey != "",
		"demo_mode":             h.cfg.Server.DemoMode,
	})
}
