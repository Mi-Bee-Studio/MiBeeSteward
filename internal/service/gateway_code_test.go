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
	"strings"
	"testing"
)

func TestGatewayCodeIssuer_RoundTrip(t *testing.T) {
	iss := NewGatewayCodeIssuer("this-is-definitely-32-chars-long!!")
	code, err := iss.Mint(42, "admin")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	uid, role, jti, err := iss.Verify(code)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if uid != 42 || role != "admin" || jti == "" {
		t.Errorf("Verify = (%d, %q, %q), want (42, admin, non-empty)", uid, role, jti)
	}
	// Two codes for the same user must differ (random jti), otherwise the
	// single-use blacklist key would collide.
	code2, _ := iss.Mint(42, "admin")
	_, _, jti2, _ := iss.Verify(code2)
	if jti2 == jti {
		t.Error("two minted codes share a jti")
	}
}

func TestGatewayCodeIssuer_RejectsForeignAndTamperedCodes(t *testing.T) {
	iss := NewGatewayCodeIssuer("this-is-definitely-32-chars-long!!")
	code, _ := iss.Mint(1, "admin")

	// A different instance secret must not verify the code.
	other := NewGatewayCodeIssuer("another-secret-which-is-also-32chars")
	if _, _, _, err := other.Verify(code); err == nil {
		t.Error("code verified under a different secret")
	}

	// Flip the first signature character (decoded bytes really change; the
	// LAST base64 character is unsafe to flip, its leftover bits are ignored
	// by the decoder and the signature can decode identically).
	parts := strings.Split(code, ".")
	if len(parts) != 3 {
		t.Fatalf("code is not a 3-segment JWT: %q", code)
	}
	sig := []byte(parts[2])
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	tampered := parts[0] + "." + parts[1] + "." + string(sig)
	if _, _, _, err := iss.Verify(tampered); err == nil {
		t.Error("tampered code verified")
	}

	if _, _, _, err := iss.Verify("not-a-jwt"); err == nil {
		t.Error("garbage verified as a code")
	}
}
