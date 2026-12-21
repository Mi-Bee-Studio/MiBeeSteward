// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/jwtauth/v5"

	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/config"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
)

// UserHandler handles HTTP requests for user/auth endpoints.
type UserHandler struct {
	svc       *service.UserService
	cfg       *config.Config
	auditRepo *service.AuditRepository
	blacklist *service.TokenBlacklist
	// gatewayCodes mints/verifies the one-time SSO codes the fnOS desktop
	// launch path hands to the SPA (see GatewayLaunch / GatewayExchange).
	gatewayCodes *service.GatewayCodeIssuer
}

// NewUserHandler creates a new UserHandler.
func NewUserHandler(svc *service.UserService, cfg *config.Config, auditRepo *service.AuditRepository, blacklist *service.TokenBlacklist) *UserHandler {
	return &UserHandler{
		svc:          svc,
		cfg:          cfg,
		auditRepo:    auditRepo,
		blacklist:    blacklist,
		gatewayCodes: service.NewGatewayCodeIssuer(cfg.Auth.JWTSecret),
	}
}

// Routes returns a Chi router with all user/auth routes registered.
func (h *UserHandler) Routes() chi.Router {
	r := chi.NewRouter()

	// Public routes
	r.Post("/login", h.Login)
	r.Post("/logout", h.Logout)
	// fnOS desktop SSO: the gateway launch route (registered by routes.go at
	// /app/mibee-steward) redirects here with a one-time code in the URL
	// fragment; the SPA exchanges it for a normal session. Code-authenticated
	// (the code IS the credential), so it is public like /login, and it sits
	// under the same login rate limiter.
	r.Post("/gateway-exchange", h.GatewayExchange)
	// First-run setup (public): when the bootstrap admin was seeded with an
	// EMPTY password (auth.initial_admin_password unset, the installer's
	// default), the login page polls setup-status and renders the
	// create-admin-password form instead of the login form. POST /setup is
	// server-gated on an empty password_hash existing, so the window closes
	// for good once any password is set. Both sit under the stricter login
	// rate limiter (mounted by routes.go on the /auth prefix).
	r.Get("/setup-status", h.GetSetupStatus)
	r.Post("/setup", h.PostSetup)
	// Password policy (public): the SPA's client-side password validation and
	// hint text must follow the EFFECTIVE policy (auth.password_policy, #332),
	// not hardcoded defaults, otherwise an admin lowering min_length is
	// blocked by the UI before the backend ever sees the request. Contains
	// only strength knobs, no secrets, so pre-auth exposure is safe.
	r.Get("/password-policy", h.GetPasswordPolicy)
	// Account creation is admin-initiated (closed self-signup): gated by
	// CapUserManage, an admin-only capability, same semantics as the prior
	// RequireAdmin, expressed through the capability matrix.
	r.With(middleware.RequireCapability(domain.CapUserManage)).Post("/register", h.Register)

	// Protected routes (RequireAuth)
	r.Group(func(r chi.Router) {
		r.Use(middleware.RequireAuth)
		r.Get("/profile", h.GetProfile)
		r.Put("/profile", h.UpdateProfile)
		r.Put("/password", h.ChangePassword)
		r.Put("/force-password", h.ForceChangePassword)
	})

	return r
}

// Login handles POST /api/v1/auth/login
// PasswordPolicyResponse is the effective password strength policy, the
// exact knobs validatePassword enforces (internal/service/user.go).
type PasswordPolicyResponse struct {
	MinLength        int  `json:"min_length"`
	RequireUppercase bool `json:"require_uppercase"`
	RequireLowercase bool `json:"require_lowercase"`
	RequireDigit     bool `json:"require_digit"`
	RequireSpecial   bool `json:"require_special"`
}

// GetPasswordPolicy handles GET /api/v1/auth/password-policy, the effective
// strength policy for client-side validation + hint text (see Routes comment).
// Resolved through the service so the settings-center overlay is reflected.
func (h *UserHandler) GetPasswordPolicy(w http.ResponseWriter, _ *http.Request) {
	policy := h.svc.EffectivePasswordPolicy()
	Success(w, PasswordPolicyResponse{
		MinLength:        policy.MinLength,
		RequireUppercase: policy.RequireUppercase,
		RequireLowercase: policy.RequireLowercase,
		RequireDigit:     policy.RequireDigit,
		RequireSpecial:   policy.RequireSpecial,
	})
}

func (h *UserHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req domain.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Username == "" || req.Password == "" {
		Error(w, http.StatusBadRequest, "username and password are required")
		return
	}

	resp, err := h.svc.Login(r.Context(), req.Username, req.Password)
	if err != nil {
		if errors.Is(err, service.ErrSetupPending) {
			// 409 + machine-readable code: the SPA switches to the first-run
			// setup form. Distinct from 401/423/429 so the login page can tell
			// "wrong password" from "no password exists yet".
			Error(w, http.StatusConflict, "setup_required")
			return
		}
		if errors.Is(err, service.ErrInvalidCredentials) {
			slog.Warn("login failed", "username", req.Username, "ip", r.RemoteAddr, "reason", "invalid credentials")
			h.auditRepo.Log(r.Context(), service.AuditLog{
				Action:       "auth.login.failure",
				ResourceType: "user",
				IPAddress:    r.RemoteAddr,
				UserAgent:    r.UserAgent(),
				Details:      "username=" + req.Username,
			})
			Error(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		if errors.Is(err, service.ErrAccountLocked) {
			slog.Warn("login failed", "username", req.Username, "ip", r.RemoteAddr, "reason", "account locked")
			h.auditRepo.Log(r.Context(), service.AuditLog{
				Action:       "auth.login.failure",
				ResourceType: "user",
				IPAddress:    r.RemoteAddr,
				UserAgent:    r.UserAgent(),
				Details:      "username=" + req.Username + " reason=account_locked",
			})
			// 423 Locked, distinct from the 429 the IP rate limiter returns, so
			// the UI can render "account locked" instead of the generic
			// "too many attempts" (both previously showed the same message).
			Error(w, http.StatusLocked, err.Error())
			return
		}
		slog.Warn("login failed", "username", req.Username, "ip", r.RemoteAddr, "reason", err.Error())
		h.auditRepo.Log(r.Context(), service.AuditLog{
			Action:       "auth.login.failure",
			ResourceType: "user",
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
			Details:      "username=" + req.Username,
		})
		Error(w, http.StatusInternalServerError, "login failed")
		return
	}
	userID := resp.User.ID

	// If 2FA is required, return challenge without cookie/token
	if resp.TwoFactorRequired {
		Success(w, resp)
		slog.Info("login challenge: 2FA required", "username", req.Username, "ip", r.RemoteAddr)
		return
	}

	h.auditRepo.Log(r.Context(), service.AuditLog{
		UserID:       &userID,
		Action:       "auth.login.success",
		ResourceType: "user",
		ResourceID:   strconv.FormatInt(userID, 10),
		IPAddress:    r.RemoteAddr,
		UserAgent:    r.UserAgent(),
	})

	// Set HttpOnly cookie
	h.setAuthCookie(w, resp.Token)

	Success(w, resp)
	slog.Info("login success", "username", req.Username, "ip", r.RemoteAddr)
}

// GatewayLaunch is the fnOS desktop entry (registered at /app/mibee-steward):
// the NAS gateway forwards the desktop request here with a verified X-Trim-*
// identity, trusted only on the Unix-socket listener (middleware.GatewayAuth).
// For a NAS admin it mints a one-time code and redirects the desktop iframe to
// this app's own port with the code in the URL fragment; the SPA redeems it at
// /auth/gateway-exchange for a normal session. Non-admins, and direct TCP
// requests where no gateway identity exists, get the ordinary login page with
// no code.
func (h *UserHandler) GatewayLaunch(w http.ResponseWriter, r *http.Request) {
	target := h.appRootURL(r) + "login"
	id := middleware.GatewayIdentityFrom(r.Context())
	if id == nil {
		// Direct TCP access: X-Trim headers are not trusted here, so there is
		// no gateway identity to sign in with.
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	user, err := h.svc.GatewayUser(r.Context(), id.Username, id.Admin)
	if err != nil {
		slog.Warn("fnOS gateway launch: no Steward account for SSO", "fnos_user", id.Username, "admin", id.Admin, "error", err)
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	code, err := h.gatewayCodes.Mint(user.ID, user.Role)
	if err != nil {
		slog.Warn("fnOS gateway launch: mint code failed", "error", err)
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	slog.Info("fnOS gateway launch: SSO code issued", "fnos_user", id.Username, "user_id", user.ID)
	// Query parameter, not a URL fragment: the desktop iframe follows this
	// redirect across origins (fnOS gateway -> the app's own port) and the
	// fragment was dropped in that hop, so the SPA never saw the code.
	http.Redirect(w, r, target+"?sso="+url.QueryEscape(code), http.StatusSeeOther)
}

// GatewayExchange redeems the one-time code from GatewayLaunch and returns the
// same LoginResponse + cookie shape as /auth/login. Single use: the code's jti
// is blacklisted before the session is issued, so a replay (or a leaked URL
// fragment) cannot mint a second session.
func (h *UserHandler) GatewayExchange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Code == "" {
		Error(w, http.StatusBadRequest, "code is required")
		return
	}
	userID, _, jti, err := h.gatewayCodes.Verify(req.Code)
	if err != nil {
		Error(w, http.StatusUnauthorized, "invalid or expired code")
		return
	}
	if h.blacklist != nil {
		if h.blacklist.IsBlacklisted(jti) {
			Error(w, http.StatusUnauthorized, "code already used")
			return
		}
		// Consume before any further fallible step: a failure after this
		// point must not leave the code redeemable again.
		h.blacklist.Add(jti, service.GatewayCodeTTL)
	}
	user, err := h.svc.GetProfile(r.Context(), userID)
	if err != nil {
		Error(w, http.StatusUnauthorized, "unknown user")
		return
	}
	token, err := h.svc.GenerateTokenForUser(r.Context(), user.ID, user.Role, user.MustChangePassword)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	h.setAuthCookie(w, token)
	if h.auditRepo != nil {
		h.auditRepo.Log(r.Context(), service.AuditLog{
			UserID:       &user.ID,
			Action:       "auth.login.success",
			ResourceType: "user",
			ResourceID:   strconv.FormatInt(user.ID, 10),
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
			Details:      "gateway_sso",
		})
	}
	Success(w, domain.LoginResponse{Token: token, User: *user})
	slog.Info("fnOS gateway SSO login", "username", user.Username, "ip", r.RemoteAddr)
}

// appRootURL is where the app itself is reachable as a browser URL ending in
// "/": the host the request came in on (the NAS) plus this app's port, scheme
// following TLS / auth.cookie_secure. The gateway runs on a different port of
// that same host, so the desktop iframe is redirected here.
func (h *UserHandler) appRootURL(r *http.Request) string {
	// An explicit public URL wins: behind a reverse proxy / TLS terminator
	// the request's host and port describe the internal hop, not what the
	// browser can reach (and an HTTPS fnOS desktop would block a plain-HTTP
	// iframe as mixed content).
	if base := strings.TrimRight(strings.TrimSpace(h.cfg.Server.PublicURL), "/"); base != "" {
		return base + "/"
	}
	scheme := "http"
	if r.TLS != nil || h.cfg.Auth.CookieSecure {
		scheme = "https"
	}
	host := r.Host
	if hp, _, err := net.SplitHostPort(host); err == nil {
		host = hp
	}
	port := h.cfg.Server.Port
	if port == 0 {
		port = 8080
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
}

// GetSetupStatus handles GET /api/v1/auth/setup-status, reports whether the
// first-run browser setup (create the admin password) is still pending. Public
// and answerable only as a boolean; no account details leak.
func (h *UserHandler) GetSetupStatus(w http.ResponseWriter, r *http.Request) {
	Success(w, map[string]bool{"required": h.svc.SetupPending(r.Context())})
}

// PostSetup handles POST /api/v1/auth/setup, completes the first-run flow by
// setting the chosen password on the empty-hash bootstrap admin. Returns the
// same LoginResponse + cookie shape as /auth/login so the SPA can enter the
// app directly, without a second round-trip. Server-enforced single use: once
// any password exists the endpoint 409s forever.
func (h *UserHandler) PostSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.NewPassword == "" {
		Error(w, http.StatusBadRequest, "new_password is required")
		return
	}

	resp, err := h.svc.CompleteSetup(r.Context(), req.NewPassword)
	if err != nil {
		if errors.Is(err, service.ErrNoPendingSetup) {
			Error(w, http.StatusConflict, "setup already completed")
			return
		}
		if errors.Is(err, service.ErrWeakPassword) {
			Error(w, http.StatusBadRequest, err.Error())
			return
		}
		slog.Error("first-run setup failed", "error", err)
		Error(w, http.StatusInternalServerError, "setup failed")
		return
	}

	userID := resp.User.ID
	h.auditRepo.Log(r.Context(), service.AuditLog{
		UserID:       &userID,
		Action:       "auth.setup.completed",
		ResourceType: "user",
		ResourceID:   strconv.FormatInt(userID, 10),
		IPAddress:    r.RemoteAddr,
		UserAgent:    r.UserAgent(),
	})

	h.setAuthCookie(w, resp.Token)

	Success(w, resp)
	slog.Info("first-run setup completed", "username", resp.User.Username, "ip", r.RemoteAddr)
}

// Register handles POST /api/v1/auth/register (admin only)
func (h *UserHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req domain.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Username == "" || req.Email == "" || req.Password == "" {
		Error(w, http.StatusBadRequest, "username, email, and password are required")
		return
	}

	resp, err := h.svc.Register(r.Context(), req.Username, req.Email, req.Password, req.Role)
	if err != nil {
		if errors.Is(err, service.ErrUserExists) {
			Error(w, http.StatusConflict, "user already exists")
			return
		}
		if errors.Is(err, service.ErrWeakPassword) {
			Error(w, http.StatusBadRequest, err.Error())
			return
		}
		Error(w, http.StatusInternalServerError, "registration failed")
		return
	}
	userID, _, ok := middleware.GetUserFromContext(r)
	if ok {
		h.auditRepo.Log(r.Context(), service.AuditLog{
			UserID:       &userID,
			Action:       "admin.user.create",
			ResourceType: "user",
			ResourceID:   strconv.FormatInt(resp.ID, 10),
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
		})
	}

	Created(w, resp)
}

// Logout handles POST /api/v1/auth/logout
func (h *UserHandler) Logout(w http.ResponseWriter, r *http.Request) {
	// Extract and blacklist the token if present
	tokenStr := extractTokenFromRequest(r)
	if tokenStr != "" && h.blacklist != nil {
		tok, err := jwtauth.VerifyToken(middleware.GetJWTAuth(), tokenStr)
		if err == nil {
			var jti string
			if err := tok.Get("jti", &jti); err == nil && jti != "" {
				var exp float64
				if err := tok.Get("exp", &exp); err == nil {
					remaining := time.Until(time.Unix(int64(exp), 0))
					if remaining > 0 {
						h.blacklist.Add(jti, remaining)
					}
				}
			}
		}
	}

	userID, _, ok := middleware.GetUserFromContext(r)
	if ok {
		h.auditRepo.Log(r.Context(), service.AuditLog{
			UserID:       &userID,
			Action:       "auth.logout",
			ResourceType: "user",
			ResourceID:   strconv.FormatInt(userID, 10),
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
		})
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: http.SameSiteStrictMode,
	})
	Success(w, map[string]string{"message": "logged out"})
}

// GetProfile handles GET /api/v1/auth/profile
func (h *UserHandler) GetProfile(w http.ResponseWriter, r *http.Request) {
	userID, _, ok := middleware.GetUserFromContext(r)
	if !ok {
		Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	resp, err := h.svc.GetProfile(r.Context(), userID)
	if err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			Error(w, http.StatusNotFound, "user not found")
			return
		}
		Error(w, http.StatusInternalServerError, "failed to get profile")
		return
	}

	Success(w, resp)
}

// UpdateProfile handles PUT /api/v1/auth/profile
func (h *UserHandler) UpdateProfile(w http.ResponseWriter, r *http.Request) {
	userID, _, ok := middleware.GetUserFromContext(r)
	if !ok {
		Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req domain.UpdateProfileRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Email == "" {
		Error(w, http.StatusBadRequest, "email is required")
		return
	}

	resp, err := h.svc.UpdateProfile(r.Context(), userID, req.Email)
	if err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			Error(w, http.StatusNotFound, "user not found")
			return
		}
		Error(w, http.StatusInternalServerError, "failed to update profile")
		return
	}

	Success(w, resp)
}

// ChangePassword handles PUT /api/v1/auth/password
func (h *UserHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	userID, _, ok := middleware.GetUserFromContext(r)
	if !ok {
		Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req domain.ChangePasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.OldPassword == "" || req.NewPassword == "" {
		Error(w, http.StatusBadRequest, "old_password and new_password are required")
		return
	}

	err := h.svc.ChangePassword(r.Context(), userID, req.OldPassword, req.NewPassword)
	if err != nil {
		if errors.Is(err, service.ErrInvalidCredentials) {
			Error(w, http.StatusBadRequest, "incorrect current password")
			return
		}
		if errors.Is(err, service.ErrSamePassword) {
			Error(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, service.ErrWeakPassword) {
			Error(w, http.StatusBadRequest, err.Error())
			return
		}
		Error(w, http.StatusInternalServerError, "failed to change password")
		return
	}

	Success(w, map[string]string{"message": "password changed"})
}

// ForceChangePassword handles PUT /api/v1/auth/force-password, the forced
// first-login/admin-reset change. On success it mints a FRESH token without
// the mcp claim (the pre-change token is gated server-side until it expires)
// and rotates the cookie, so the client keeps its session with the gate
// lifted.
func (h *UserHandler) ForceChangePassword(w http.ResponseWriter, r *http.Request) {
	userID, role, ok := middleware.GetUserFromContext(r)
	if !ok {
		Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.NewPassword == "" {
		Error(w, http.StatusBadRequest, "new_password is required")
		return
	}

	err := h.svc.ForceChangePassword(r.Context(), userID, req.NewPassword)
	if err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			Error(w, http.StatusNotFound, "user not found")
			return
		}
		if errors.Is(err, service.ErrWeakPassword) || errors.Is(err, service.ErrSamePassword) {
			Error(w, http.StatusBadRequest, err.Error())
			return
		}
		Error(w, http.StatusInternalServerError, "failed to change password")
		return
	}

	token, err := h.svc.GenerateTokenForUser(r.Context(), userID, role, false)
	if err != nil {
		// Password DID change, the login is recoverable by re-login; don't
		// report a 500 that implies otherwise. Tell the client to re-login.
		Error(w, http.StatusUnauthorized, "password changed; please log in again")
		return
	}

	h.setAuthCookie(w, token)

	Success(w, map[string]string{
		"message": "password changed successfully",
		"token":   token,
	})
}

// ListUsers handles GET /api/v1/users (admin only)
func (h *UserHandler) ListUsers(w http.ResponseWriter, r *http.Request) {
	limit, offset, ok := ParsePagination(w, r, 20, 100)
	if !ok {
		return
	}
	search := r.URL.Query().Get("search")

	resp, err := h.svc.ListUsers(r.Context(), search, limit, offset)
	if err != nil {
		Error(w, http.StatusInternalServerError, "failed to list users")
		return
	}

	SuccessList(w, "users", resp.Users, int64(resp.Total), limit, offset)
}

// AdminResetPassword handles POST /api/v1/users/{id}/reset-password (admin only).
// An administrator resets another user's password. The target user is forced to
// change it again on next login (MustChangePassword=true), and any login
// lockout is cleared. This replaces the removed public forgot/reset-password
// flow: password recovery is an admin action, not a self-service email flow.
func (h *UserHandler) AdminResetPassword(w http.ResponseWriter, r *http.Request) {
	targetID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || targetID <= 0 {
		Error(w, http.StatusBadRequest, "invalid user ID")
		return
	}

	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		Error(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.NewPassword == "" {
		Error(w, http.StatusBadRequest, "new_password is required")
		return
	}

	if err := h.svc.AdminResetPassword(r.Context(), targetID, req.NewPassword); err != nil {
		if errors.Is(err, service.ErrUserNotFound) {
			Error(w, http.StatusNotFound, "user not found")
			return
		}
		Error(w, http.StatusBadRequest, err.Error())
		return
	}

	adminID, _, ok := middleware.GetUserFromContext(r)
	if ok {
		h.auditRepo.Log(r.Context(), service.AuditLog{
			UserID:       &adminID,
			Action:       "admin.user.reset_password",
			ResourceType: "user",
			ResourceID:   strconv.FormatInt(targetID, 10),
			IPAddress:    r.RemoteAddr,
			UserAgent:    r.UserAgent(),
		})
	}

	Success(w, map[string]string{"message": "password reset successfully"})
}

// DeleteUser handles DELETE /api/v1/users/{id} (admin only, #568).
//
// The route never existed - the SPA's row-level delete button answered chi's
// sub-router 404 while the UI kept showing the row, so user deletion was
// only possible through the batch endpoint. Mirrors the batch path's
// self-delete guard; a missing user is a real 404.
func (h *UserHandler) DeleteUser(w http.ResponseWriter, r *http.Request) {
	targetID, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || targetID <= 0 {
		Error(w, http.StatusBadRequest, "invalid user ID")
		return
	}

	currentID, _, ok := middleware.GetUserFromContext(r)
	if !ok {
		Error(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if err := h.svc.DeleteUser(r.Context(), targetID, currentID); err != nil {
		if errors.Is(err, service.ErrSelfDelete) {
			Error(w, http.StatusBadRequest, "cannot delete yourself")
			return
		}
		if errors.Is(err, service.ErrUserNotFound) {
			Error(w, http.StatusNotFound, "user not found")
			return
		}
		Error(w, http.StatusInternalServerError, "failed to delete user")
		return
	}

	h.auditRepo.Log(r.Context(), service.AuditLog{
		UserID:       &currentID,
		Action:       "admin.user.delete",
		ResourceType: "user",
		ResourceID:   strconv.FormatInt(targetID, 10),
		IPAddress:    r.RemoteAddr,
		UserAgent:    r.UserAgent(),
	})

	Success(w, map[string]string{"message": "user deleted"})
}

// cookieMaxAge returns the cookie MaxAge in seconds.
// Precedence: CookieMaxAge config → TokenExpiry config → 86400 (24h default).
func (h *UserHandler) cookieMaxAge() int {
	return authCookieMaxAge(h.cfg)
}

// setAuthCookie issues the session cookie shared by every path that logs a
// user in (password login, first-run setup, forced password change, fnOS
// gateway SSO). SameSite follows auth.cookie_same_site, Secure follows
// auth.cookie_secure (false on the plain-HTTP LAN deployments).
func (h *UserHandler) setAuthCookie(w http.ResponseWriter, token string) {
	sameSite := http.SameSiteStrictMode
	if h.cfg.Auth.CookieSameSite == "lax" {
		sameSite = http.SameSiteLaxMode
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    token,
		Path:     "/",
		MaxAge:   h.cookieMaxAge(),
		HttpOnly: true,
		Secure:   h.cfg.Auth.CookieSecure,
		SameSite: sameSite,
		Domain:   h.cfg.Auth.CookieDomain,
	})
}

// authCookieMaxAge is the config-driven auth-cookie MaxAge shared by the
// login and 2FA-verify cookie setters (the 2FA path previously hardcoded
// 24h, drifting from a configured TokenExpiry).
func authCookieMaxAge(cfg *config.Config) int {
	// Try CookieMaxAge first
	if cfg.Auth.CookieMaxAge != "" {
		if d, err := time.ParseDuration(cfg.Auth.CookieMaxAge); err == nil {
			return int(d.Seconds())
		}
	}
	// Fallback to TokenExpiry
	if cfg.Auth.TokenExpiry != "" {
		if d, err := time.ParseDuration(cfg.Auth.TokenExpiry); err == nil {
			return int(d.Seconds())
		}
	}
	// Default 24h
	return 86400
}

// extractTokenFromRequest extracts the JWT token from cookie or Authorization header.
func extractTokenFromRequest(r *http.Request) string {
	if cookie, err := r.Cookie("token"); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	parts := strings.SplitN(auth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
