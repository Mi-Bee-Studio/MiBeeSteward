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
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"time"

	"github.com/go-chi/jwtauth/v5"
	"golang.org/x/crypto/bcrypt"

	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
)

var (
	ErrUserNotFound       = errors.New("user not found")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrUserExists         = errors.New("user already exists")
	ErrSamePassword       = errors.New("new password must be different")
	ErrAccountLocked      = errors.New("account is locked due to too many failed login attempts")
	// ErrWeakPassword is the sentinel for every password-strength rule failure.
	// validatePassword wraps the specific rule as detail, so handlers map the
	// whole family to 400 via errors.Is(err, ErrWeakPassword) without checking
	// each rule individually. (#165)
	ErrWeakPassword = errors.New("password does not meet requirements")
	// ErrSetupPending: login was attempted against the bootstrap admin while
	// it still has an EMPTY password hash (first-run state), the operator
	// must complete the browser setup flow (POST /auth/setup) instead.
	ErrSetupPending = errors.New("admin password not yet set up")
	// ErrNoPendingSetup: a setup attempt arrived when no empty-hash bootstrap
	// account exists (setup already completed, or never seeded this way).
	ErrNoPendingSetup = errors.New("no pending setup")
	// ErrSelfDelete: the acting admin tried to delete their own account. The
	// user-management surface must survive its owner - the same rule the
	// batch-delete path enforces with ErrBatchSelfDelete, exposed here for
	// the single-user DELETE endpoint (#568).
	ErrSelfDelete = errors.New("cannot delete yourself")
)

var (
	hasUppercase   = regexp.MustCompile(`[A-Z]`)
	hasLowercase   = regexp.MustCompile(`[a-z]`)
	hasDigit       = regexp.MustCompile(`[0-9]`)
	hasSpecialChar = regexp.MustCompile(`[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]`)
)

// DefaultPasswordPolicy mirrors config.authDefaults (length-only, min 8).
// Callers that build a UserService without going through config.Load (unit
// tests, zero-valued configs) fall back to this. Keep the two definitions
// in sync.
func DefaultPasswordPolicy() config.PasswordPolicyConfig {
	return config.PasswordPolicyConfig{
		MinLength:        8,
		RequireUppercase: false,
		RequireLowercase: false,
		RequireDigit:     false,
		RequireSpecial:   false,
	}
}

// validatePassword checks password strength per the configured policy
// (auth.password_policy). The must-not-equal-username rule is always on, it
// is an identity guard, not a strength knob. Every failure wraps
// ErrWeakPassword so handlers map the family to 400 via errors.Is (#165).
func validatePassword(policy config.PasswordPolicyConfig, password, username string) error {
	if len(password) < policy.MinLength {
		return fmt.Errorf("%w: must be at least %d characters", ErrWeakPassword, policy.MinLength)
	}
	if password == username {
		return fmt.Errorf("%w: must not equal username", ErrWeakPassword)
	}
	if policy.RequireUppercase && !hasUppercase.MatchString(password) {
		return fmt.Errorf("%w: must contain at least one uppercase letter", ErrWeakPassword)
	}
	if policy.RequireLowercase && !hasLowercase.MatchString(password) {
		return fmt.Errorf("%w: must contain at least one lowercase letter", ErrWeakPassword)
	}
	if policy.RequireDigit && !hasDigit.MatchString(password) {
		return fmt.Errorf("%w: must contain at least one digit", ErrWeakPassword)
	}
	if policy.RequireSpecial && !hasSpecialChar.MatchString(password) {
		return fmt.Errorf("%w: must contain at least one special character", ErrWeakPassword)
	}
	return nil
}

// zeroPolicy reports whether policy is the zero value, a config that never
// went through Load's defaults seeding. Treated as "use the defaults" so
// hand-constructed configs (tests) keep the historical behavior.
func zeroPolicy(p config.PasswordPolicyConfig) bool {
	return p.MinLength == 0 && !p.RequireUppercase && !p.RequireLowercase &&
		!p.RequireDigit && !p.RequireSpecial
}

// UserService handles user authentication and management operations.
type UserService struct {
	queries *db.Queries
	auth    *jwtauth.JWTAuth
	expiry  time.Duration
	totpSvc *TOTPService
	policy  config.PasswordPolicyConfig
	lockout config.LockoutConfig
	// settings is the optional settings-center overlay. When present, the
	// policy/lockout resolve overlay-first at USE time (not construction), so
	// an admin edit in the web UI applies to the next validation/login
	// without a restart. Set once during wiring, before serving.
	settings *SettingsService
}

func NewUserService(dbConn db.DBTX, jwtSecret string, tokenExpiry time.Duration, passwordPolicy config.PasswordPolicyConfig) *UserService {
	if zeroPolicy(passwordPolicy) {
		passwordPolicy = DefaultPasswordPolicy()
	}
	return &UserService{
		queries: db.New(dbConn),
		auth:    jwtauth.New("HS256", []byte(jwtSecret), nil),
		expiry:  tokenExpiry,
		policy:  passwordPolicy,
	}
}

// SetTOTPService injects the TOTPService dependency (set after construction to avoid circular deps).
func (s *UserService) SetTOTPService(totpSvc *TOTPService) {
	s.totpSvc = totpSvc
}

// SetLockoutPolicy injects the failed-login lockout tuning (auth.lockout).
// Zero value keeps the historical defaults (5 attempts / 30 minutes), so
// constructions that never call this (unit tests) behave as before.
func (s *UserService) SetLockoutPolicy(l config.LockoutConfig) {
	s.lockout = l
}

// SetSettingsSource injects the settings-center overlay; policy/lockout then
// resolve overlay-first (system_settings > YAML config > defaults) at use
// time, making them runtime-editable from the web UI.
func (s *UserService) SetSettingsSource(ss *SettingsService) {
	s.settings = ss
}

// effectivePolicy resolves the password policy: settings overlay > startup
// config > compiled defaults. Overlay rows that decode to the zero value are
// ignored (they can't be saved through the settings API, which validates).
func (s *UserService) effectivePolicy() config.PasswordPolicyConfig {
	if s.settings != nil {
		var p config.PasswordPolicyConfig
		if s.settings.Get(SettingAuthPasswordPolicy, &p) && !zeroPolicy(p) {
			return p
		}
	}
	if zeroPolicy(s.policy) {
		return DefaultPasswordPolicy()
	}
	return s.policy
}

// EffectivePasswordPolicy exposes the resolved policy for the public
// GET /auth/password-policy handler (client-side validation + hint text).
func (s *UserService) EffectivePasswordPolicy() config.PasswordPolicyConfig {
	return s.effectivePolicy()
}

// effectiveLockout resolves the lockout tuning the same way as
// effectivePolicy; the legacy per-field fallbacks stay in lockoutParams.
func (s *UserService) effectiveLockout() config.LockoutConfig {
	if s.settings != nil {
		var l config.LockoutConfig
		if s.settings.Get(SettingAuthLockout, &l) && l.MaxFailedAttempts > 0 {
			return l
		}
	}
	return s.lockout
}

// lockoutParams resolves the effective lockout tuning, defaulting the
// historical hardcoded values when unset.
func (s *UserService) lockoutParams() (maxAttempts int, lockMinutes int) {
	l := s.effectiveLockout()
	maxAttempts = l.MaxFailedAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	lockMinutes = l.LockMinutes
	if lockMinutes <= 0 {
		lockMinutes = 30
	}
	return
}

// LockoutParams exposes the resolved lockout tuning (attempts, minutes) for
// the settings center display.
func (s *UserService) LockoutParams() (maxAttempts int, lockMinutes int) {
	return s.lockoutParams()
}

// Register creates a new user with the given credentials.
func (s *UserService) Register(ctx context.Context, username, email, password, role string) (*domain.UserResponse, error) {
	if role == "" {
		role = string(domain.RoleUser)
	}

	if err := validatePassword(s.effectivePolicy(), password, username); err != nil {
		return nil, err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	user, err := s.queries.CreateUser(ctx, db.CreateUserParams{
		Username:           username,
		Email:              email,
		PasswordHash:       string(hash),
		Role:               role,
		MustChangePassword: false,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUserExists, err)
	}

	resp := toUserResponse(user)
	return &resp, nil
}

// SeedAdmin creates the bootstrap admin (username "admin"), in a single
// CreateUser step (no separate SetMustChangePassword race). An EMPTY password
// seeds the first-run state instead: password_hash stays "" (login is
// impossible) and the SPA's setup screen (GET /auth/setup-status → POST
// /auth/setup) walks the operator through picking a password in the browser;
// no temporary credential to copy from the installer output. A non-empty
// password keeps the classic temp-credential flow: it is NOT
// policy-checked (the policy governs passwords users choose for themselves;
// applying it here is what historically left fresh installs with NO admin at
// all), and first login forces a change via the server-side mcp gate + SPA
// modal.
func (s *UserService) SeedAdmin(ctx context.Context, email, password string) (*domain.UserResponse, error) {
	hash := ""
	if password != "" {
		h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("failed to hash password: %w", err)
		}
		hash = string(h)
	}

	user, err := s.queries.CreateUser(ctx, db.CreateUserParams{
		Username:           "admin",
		Email:              email,
		PasswordHash:       hash,
		Role:               string(domain.RoleAdmin),
		MustChangePassword: true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUserExists, err)
	}

	resp := toUserResponse(user)
	return &resp, nil
}

// SetupPending reports whether a bootstrap account with an empty password hash
// exists (first-run, browser setup not yet completed). Backs the public
// GET /auth/setup-status the login page polls to decide which form to render.
func (s *UserService) SetupPending(ctx context.Context) bool {
	_, err := s.queries.GetUserPendingSetup(ctx, "")
	return err == nil
}

// CompleteSetup finishes the first-run flow: sets the chosen password on the
// empty-hash bootstrap admin, clears the must-change flag (the password IS the
// user's own choice, made against the live policy), and returns a fresh
// ungated LoginResponse so the SPA lands straight in the app. Rejected with
// ErrNoPendingSetup once any password is set, the window closes for good.
func (s *UserService) CompleteSetup(ctx context.Context, newPassword string) (*domain.LoginResponse, error) {
	user, err := s.queries.GetUserPendingSetup(ctx, "")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNoPendingSetup
		}
		return nil, fmt.Errorf("failed to get pending setup user: %w", err)
	}

	if err := validatePassword(s.effectivePolicy(), newPassword, user.Username); err != nil {
		return nil, err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("failed to hash password: %w", err)
	}

	now := time.Now()
	updated, err := s.queries.UpdateUser(ctx, db.UpdateUserParams{
		Username:            user.Username,
		Email:               user.Email,
		PasswordHash:        string(hash),
		Role:                user.Role,
		FailedLoginAttempts: 0,
		LockedUntil:         nil,
		MustChangePassword:  false,
		PasswordChangedAt:   &now,
		ID:                  user.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to update password: %w", err)
	}

	// Bump BEFORE minting so the returned session carries the new epoch.
	if err := s.bumpTokenVersion(ctx, updated.ID); err != nil {
		return nil, err
	}
	token, err := s.generateToken(ctx, updated.ID, updated.Role, false)
	if err != nil {
		return nil, fmt.Errorf("failed to generate token: %w", err)
	}

	return &domain.LoginResponse{
		Token: token,
		User:  toUserResponse(updated),
	}, nil
}

// Login authenticates a user by username (or email) and password.
// If 2FA is enabled, returns TOTPLoginChallengeResponse instead of JWT.
func (s *UserService) Login(ctx context.Context, username, password string) (*domain.LoginResponse, error) {
	user, err := s.getUserByUsernameOrEmail(ctx, username)
	if err != nil {
		return nil, ErrInvalidCredentials
	}

	// Check if account is locked. Carrying the remaining minutes in the error
	// lets the handler return 423 (distinct from the 429 rate limiter) so the
	// UI can tell "account locked" from "too many attempts from this IP".
	if user.LockedUntil != nil && time.Now().Before(*user.LockedUntil) {
		mins := int(time.Until(*user.LockedUntil).Minutes()) + 1
		return nil, fmt.Errorf("%w: retry after %d minutes", ErrAccountLocked, mins)
	}
	// A lock that has expired resets the failure counter: each lockout cycle
	// costs a fresh maxAttempts failures. Without this, a single stray retry
	// after expiry re-locked instantly, combined with a periodic automation
	// using a stale password that meant an effectively indefinite lock.
	if user.LockedUntil != nil {
		if err := s.queries.ResetLoginAttempts(ctx, user.ID); err != nil {
			slog.Warn("failed to reset expired lockout", "user_id", user.ID, "error", err)
		} else {
			user.FailedLoginAttempts = 0
			user.LockedUntil = nil
		}
	}

	// First-run state: an empty password hash means the browser setup flow
	// (POST /auth/setup) hasn't been completed yet. Login is structurally
	// impossible, return the distinct sentinel BEFORE the bcrypt compare so
	// the failure counter (and lockout) never ticks for setup-pending guesses.
	if user.PasswordHash == "" {
		return nil, ErrSetupPending
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		// Increment failed login attempts (threshold/duration configurable
		// via auth.lockout; defaults preserve the historical behavior).
		maxAttempts, lockMinutes := s.lockoutParams()
		attempts := user.FailedLoginAttempts + 1
		var lockedUntil *time.Time
		if attempts >= int64(maxAttempts) {
			lockTime := time.Now().Add(time.Duration(lockMinutes) * time.Minute)
			lockedUntil = &lockTime
		}
		if err := s.queries.UpdateLoginAttempts(ctx, db.UpdateLoginAttemptsParams{
			FailedLoginAttempts: attempts,
			LockedUntil:         lockedUntil,
			ID:                  user.ID,
		}); err != nil {
			slog.Warn("failed to update login attempts", "user_id", user.ID, "error", err)
		}
		return nil, ErrInvalidCredentials
	}

	// Reset failed login attempts on success
	if err := s.queries.ResetLoginAttempts(ctx, user.ID); err != nil {
		slog.Warn("failed to reset login attempts", "user_id", user.ID, "error", err)
	}

	// Check if 2FA is enabled
	if s.totpSvc != nil {
		enabled, err := s.totpSvc.IsEnabled(ctx, user.ID)
		if err == nil && enabled {
			// Password authentication succeeded. Issue a short-lived challenge
			// bound to this user; the public verify endpoint no longer trusts a
			// caller-supplied user_id.
			challenge, ttl, challengeErr := s.totpSvc.IssueChallenge(user.ID)
			if challengeErr != nil {
				return nil, fmt.Errorf("issue 2FA challenge: %w", challengeErr)
			}
			return &domain.LoginResponse{
				Token:              "",
				User:               toUserResponse(user),
				TwoFactorRequired:  true,
				Challenge:          challenge,
				ChallengeExpiresIn: int(ttl.Seconds()),
			}, nil
		}
	}

	token, err := s.generateToken(ctx, user.ID, user.Role, user.MustChangePassword)
	if err != nil {
		return nil, fmt.Errorf("failed to generate token: %w", err)
	}

	return &domain.LoginResponse{
		Token: token,
		User:  toUserResponse(user),
	}, nil
}

// GetProfile returns the profile of the user with the given ID.
func (s *UserService) GetProfile(ctx context.Context, userID int64) (*domain.UserResponse, error) {
	user, err := s.queries.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	resp := toUserResponse(user)
	return &resp, nil
}

// GatewayAdmin resolves the account the fnOS desktop signs in as: the
// bootstrap "admin" account. Usernames are not editable (only the email is),
// so the lookup is stable; a missing account means SSO is unavailable and the
// desktop falls back to the ordinary login page.
func (s *UserService) GatewayAdmin(ctx context.Context) (*domain.UserResponse, error) {
	user, err := s.queries.GetUserByUsername(ctx, "admin")
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to get gateway admin: %w", err)
	}
	resp := toUserResponse(user)
	return &resp, nil
}

// GatewayUser resolves the account a fnOS gateway identity signs in as. The
// NAS admin maps to the bootstrap admin account. Any other NAS user is matched
// by exact username to a NON-admin Steward account: an account whose name
// collides with a Steward admin never grants admin to a non-admin NAS user.
// ErrUserNotFound means there is no SSO mapping and the caller falls back to
// the ordinary login page.
func (s *UserService) GatewayUser(ctx context.Context, username string, nasAdmin bool) (*domain.UserResponse, error) {
	if nasAdmin {
		return s.GatewayAdmin(ctx)
	}
	if username == "" {
		return nil, ErrUserNotFound
	}
	user, err := s.queries.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to get gateway user: %w", err)
	}
	if user.Role == string(domain.RoleAdmin) {
		return nil, ErrUserNotFound
	}
	resp := toUserResponse(user)
	return &resp, nil
}

// UpdateProfile updates the email of the user with the given ID.
func (s *UserService) UpdateProfile(ctx context.Context, userID int64, email string) (*domain.UserResponse, error) {
	user, err := s.queries.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("failed to get user: %w", err)
	}

	updated, err := s.queries.UpdateUser(ctx, db.UpdateUserParams{
		Username:            user.Username,
		Email:               email,
		PasswordHash:        user.PasswordHash,
		Role:                user.Role,
		FailedLoginAttempts: user.FailedLoginAttempts,
		LockedUntil:         user.LockedUntil,
		MustChangePassword:  user.MustChangePassword,
		PasswordChangedAt:   user.PasswordChangedAt,
		ID:                  user.ID,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to update user: %w", err)
	}

	resp := toUserResponse(updated)
	return &resp, nil
}

// ChangePassword changes the password for the user with the given ID.
func (s *UserService) ChangePassword(ctx context.Context, userID int64, oldPassword, newPassword string) error {
	user, err := s.queries.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(oldPassword)); err != nil {
		return ErrInvalidCredentials
	}

	if err := s.ensureNewPassword(user, newPassword); err != nil {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	now := time.Now()
	_, err = s.queries.UpdateUser(ctx, db.UpdateUserParams{
		Username:            user.Username,
		Email:               user.Email,
		PasswordHash:        string(hash),
		Role:                user.Role,
		FailedLoginAttempts: user.FailedLoginAttempts,
		LockedUntil:         user.LockedUntil,
		MustChangePassword:  user.MustChangePassword,
		PasswordChangedAt:   &now,
		ID:                  user.ID,
	})
	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	if err := s.bumpTokenVersion(ctx, userID); err != nil {
		return err
	}
	return nil
}

// ensureNewPassword validates a user-chosen replacement password: it must pass
// the strength policy AND differ from the current one. The differ check used
// to be declared (ErrSamePassword was mapped in handlers) but never actually
// implemented, any caller could "change" to the identical password.
func (s *UserService) ensureNewPassword(user db.User, newPassword string) error {
	if bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(newPassword)) == nil {
		return ErrSamePassword
	}
	return validatePassword(s.effectivePolicy(), newPassword, user.Username)
}

// ForceChangePassword forces a password change for a user (used on first
// login and after an admin reset). On success the caller should mint a fresh
// token WITHOUT the mcp claim (the old token stays gated until it expires).
func (s *UserService) ForceChangePassword(ctx context.Context, userID int64, newPassword string) error {
	user, err := s.queries.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	if err := s.ensureNewPassword(user, newPassword); err != nil {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	now := time.Now()
	_, err = s.queries.UpdateUser(ctx, db.UpdateUserParams{
		Username:            user.Username,
		Email:               user.Email,
		PasswordHash:        string(hash),
		Role:                user.Role,
		FailedLoginAttempts: user.FailedLoginAttempts,
		LockedUntil:         user.LockedUntil,
		MustChangePassword:  false,
		PasswordChangedAt:   &now,
		ID:                  user.ID,
	})
	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	if err := s.bumpTokenVersion(ctx, userID); err != nil {
		return err
	}
	return nil
}

// AdminResetPassword resets a user's password as an administrator. Unlike
// ForceChangePassword (which clears the must-change flag for first-login flow),
// this sets MustChangePassword=true so the affected user is forced to pick
// their own password on next login. It also clears any login lockout and
// failure counter so a locked-out user can be immediately unblocked.
func (s *UserService) AdminResetPassword(ctx context.Context, userID int64, newPassword string) error {
	user, err := s.queries.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrUserNotFound
		}
		return fmt.Errorf("failed to get user: %w", err)
	}

	if err := validatePassword(s.effectivePolicy(), newPassword, user.Username); err != nil {
		return err
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}

	now := time.Now()
	_, err = s.queries.UpdateUser(ctx, db.UpdateUserParams{
		Username:            user.Username,
		Email:               user.Email,
		PasswordHash:        string(hash),
		Role:                user.Role,
		FailedLoginAttempts: 0,    // clear failure counter
		LockedUntil:         nil,  // unlock account
		MustChangePassword:  true, // force user to pick a new password next login
		PasswordChangedAt:   &now,
		ID:                  user.ID,
	})
	if err != nil {
		return fmt.Errorf("failed to update password: %w", err)
	}

	if err := s.bumpTokenVersion(ctx, userID); err != nil {
		return err
	}
	return nil
}

// DeleteUser removes one user by ID (admin action). The actor cannot delete
// themselves, and an ID that matches no row surfaces as ErrUserNotFound so
// the handler can answer 404 (the batch path instead silently skips missing
// IDs - single-delete callers expect a precise answer).
func (s *UserService) DeleteUser(ctx context.Context, id int64, currentUserID int64) error {
	if id == currentUserID {
		return ErrSelfDelete
	}
	affected, err := s.queries.DeleteUser(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}
	if affected == 0 {
		return ErrUserNotFound
	}
	return nil
}

// ListUsers returns a paginated list of users.
func (s *UserService) ListUsers(ctx context.Context, search string, limit, offset int64) (*domain.ListUsersResponse, error) {
	users, err := s.queries.ListUsers(ctx, db.ListUsersParams{
		Column1: search,
		LOWER:   search,
		LOWER_2: search,
		Limit:   limit,
		Offset:  offset,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to list users: %w", err)
	}

	resp := make([]domain.UserResponse, 0, len(users))
	for _, u := range users {
		resp = append(resp, toUserResponse(u))
	}

	// Total is the real match count (previously len(page), which capped at the
	// page size and broke pagination when more than one page matched).
	total, err := s.queries.CountUsers(ctx, db.CountUsersParams{
		Column1: search,
		LOWER:   search,
		LOWER_2: search,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to count users: %w", err)
	}

	return &domain.ListUsersResponse{
		Users: resp,
		Total: int(total),
	}, nil
}

// generateToken creates a signed JWT with user_id, role, jti and tv (token
// version) claims. When mustChangePassword is true (the flag was set at
// seed/admin-reset time) the token carries mcp=true, middleware.Authenticator
// gates every API call on that claim until the forced change completes, and
// the force-password handler mints a fresh token WITHOUT it so the gate lifts
// immediately.
func (s *UserService) generateToken(ctx context.Context, userID int64, role string, mustChangePassword bool) (string, error) {
	// Session-revocation epoch (#357): the token records the user's CURRENT
	// token_version; any password change bumps the column and stale tokens
	// are rejected by middleware (Authenticator) on the next request.
	tv, err := s.queries.GetUserTokenVersion(ctx, userID)
	if err != nil {
		return "", fmt.Errorf("failed to read token version: %w", err)
	}
	claims := map[string]interface{}{
		"user_id": userID,
		"role":    role,
		"jti":     randomHex(16),
		"tv":      tv,
	}
	if mustChangePassword {
		claims["mcp"] = true
	}
	jwtauth.SetExpiryIn(claims, s.expiry)
	_, tokenStr, err := s.auth.Encode(claims)
	if err != nil {
		return "", err
	}
	return tokenStr, nil
}

// GenerateTokenForUser creates a JWT token for a given user (public, used by
// the TOTP verify handler after a successful code, the same login semantics,
// so the must-change gate applies there too).
func (s *UserService) GenerateTokenForUser(ctx context.Context, userID int64, role string, mustChangePassword bool) (string, error) {
	return s.generateToken(ctx, userID, role, mustChangePassword)
}

// getUserByUsernameOrEmail looks up a user by username first, then by email.
func (s *UserService) getUserByUsernameOrEmail(ctx context.Context, usernameOrEmail string) (db.User, error) {
	// Try by username first
	user, err := s.queries.GetUserByUsername(ctx, usernameOrEmail)
	if err == nil {
		return user, nil
	}

	// Fallback to email lookup
	return s.queries.GetUserByEmail(ctx, usernameOrEmail)
}

// toUserResponse converts a db.User to a domain.UserResponse (omits password hash).
func toUserResponse(u db.User) domain.UserResponse {
	capsMap := domain.RoleCapabilities(domain.UserRole(u.Role))
	caps := make([]string, 0, len(capsMap))
	for c := range capsMap {
		caps = append(caps, string(c))
	}
	sort.Strings(caps)
	return domain.UserResponse{
		ID:                 u.ID,
		Username:           u.Username,
		Email:              u.Email,
		Role:               u.Role,
		Capabilities:       caps,
		MustChangePassword: u.MustChangePassword,
		CreatedAt:          u.CreatedAt,
		UpdatedAt:          u.UpdatedAt,
	}
}

// bumpTokenVersion advances the user's session-revocation epoch, instantly
// invalidating every outstanding JWT for that user (stale `tv` claim). Called
// by every password-changing path (#357).
func (s *UserService) bumpTokenVersion(ctx context.Context, userID int64) error {
	if _, err := s.queries.BumpUserTokenVersion(ctx, userID); err != nil {
		return fmt.Errorf("failed to bump token version: %w", err)
	}
	return nil
}

// TokenVersion returns the user's current session-revocation epoch. Wired into
// middleware as the Authenticator's version source; ok=false (unknown user)
// rejects the token, sessions of deleted users die with the row.
func (s *UserService) TokenVersion(ctx context.Context, userID int64) (int64, bool) {
	v, err := s.queries.GetUserTokenVersion(ctx, userID)
	if err != nil {
		return 0, false
	}
	return v, true
}

// SetMustChangePassword sets the must_change_password flag for a user.
func (s *UserService) SetMustChangePassword(ctx context.Context, userID int64, must bool) error {
	return s.queries.SetMustChangePassword(ctx, db.SetMustChangePasswordParams{
		MustChangePassword: must,
		ID:                 userID,
	})
}

// randomHex generates a random hexadecimal string of length 2*n.
func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
