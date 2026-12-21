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
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/go-chi/jwtauth/v5"
)

// GatewayCodeTTL bounds how long a desktop-launch SSO code stays redeemable.
// The code travels in a URL fragment between two pages of the same NAS, so a
// minute is generous; it is also single-use (the redeem path blacklists it).
const GatewayCodeTTL = 90 * time.Second

// gatewayCodePurpose is a claim marker so a code can never be mistaken for a
// session JWT even if the signing keys were somehow confused.
const gatewayCodePurpose = "gateway_sso"

// GatewayCodeIssuer mints and verifies the one-time codes that hand a
// fnOS-gateway-verified identity over to the app's normal login flow.
//
// The fnOS desktop opens the app through the NAS gateway (X-Trim-* identity
// headers, trusted only on the Unix-socket listener). The app then redirects
// the desktop iframe to its own port with a code in the URL fragment, which
// the SPA exchanges for a regular session token. Codes are signed with a key
// DERIVED from auth.jwt_secret (not the secret itself), so the main
// Authenticator can never accept a code as a session token.
type GatewayCodeIssuer struct {
	auth *jwtauth.JWTAuth
}

// NewGatewayCodeIssuer derives the code-signing key from the instance secret.
func NewGatewayCodeIssuer(jwtSecret string) *GatewayCodeIssuer {
	mac := hmac.New(sha256.New, []byte(jwtSecret))
	mac.Write([]byte(gatewayCodePurpose))
	return &GatewayCodeIssuer{auth: jwtauth.New("HS256", mac.Sum(nil), nil)}
}

// Mint returns a short-lived, single-use code for the given user.
func (g *GatewayCodeIssuer) Mint(userID int64, role string) (string, error) {
	claims := map[string]interface{}{
		"user_id": userID,
		"role":    role,
		"purpose": gatewayCodePurpose,
		"jti":     randomHex(16),
	}
	jwtauth.SetExpiryIn(claims, GatewayCodeTTL)
	_, token, err := g.auth.Encode(claims)
	return token, err
}

// Verify checks a code's signature, purpose and expiry and returns the
// identity it carries plus its jti (the caller blacklists it for single use).
func (g *GatewayCodeIssuer) Verify(code string) (userID int64, role, jti string, err error) {
	tok, err := jwtauth.VerifyToken(g.auth, code)
	if err != nil {
		return 0, "", "", err
	}
	var purpose string
	if err := tok.Get("purpose", &purpose); err != nil || purpose != gatewayCodePurpose {
		return 0, "", "", errors.New("not a gateway SSO code")
	}
	var uid float64
	if err := tok.Get("user_id", &uid); err != nil || uid <= 0 {
		return 0, "", "", errors.New("gateway code carries no user")
	}
	_ = tok.Get("role", &role)
	if err := tok.Get("jti", &jti); err != nil || jti == "" {
		return 0, "", "", errors.New("gateway code carries no jti")
	}
	return int64(uid), role, jti, nil
}
