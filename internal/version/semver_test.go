// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package version

import "testing"

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"v0.11.0":                "v0.11.0",
		"0.11.0":                 "v0.11.0",
		"mibee-agent-rs/0.2.4":   "v0.2.4",
		"mibee-agent/v0.11.0":    "v0.11.0",
		"mibee-steward/v1.2.3":   "v1.2.3",
		"  mibee-agent-rs/dev  ": "dev",
		"dev":                    "dev",
		"v0.11.0-3-gabc-dirty":   "v0.11.0-3-gabc-dirty",
		"v0.11.0-rc.1+meta":      "v0.11.0-rc.1+meta",
		"":                       "",
		"not-a-version":          "not-a-version",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCompareAndAtLeast(t *testing.T) {
	if Compare("v0.10.0", "v0.11.0") >= 0 {
		t.Fatal("v0.10.0 must sort before v0.11.0")
	}
	if Compare("mibee-agent-rs/0.11.0", "v0.11.0") != 0 {
		t.Fatal("legacy prefix must compare equal")
	}
	if Compare("v0.11.0-rc.1", "v0.11.0") >= 0 {
		t.Fatal("pre-release must sort below release")
	}
	if Compare("v0.2.10", "v0.2.9") <= 0 {
		t.Fatal("numeric patch ordering")
	}
	if Compare("v1.0.0+build1", "v1.0.0+build2") != 0 {
		t.Fatal("build metadata must be ignored")
	}
	if !AtLeast("v0.11.0", "v0.10.0") {
		t.Fatal("v0.11.0 should satisfy v0.10.0")
	}
	if AtLeast("mibee-agent-rs/0.2.4", "v0.10.0") {
		t.Fatal("legacy old agent must be below min")
	}
	if AtLeast("dev", "v0.10.0") {
		t.Fatal("dev build must be below a real min")
	}
	if !AtLeast("dev", "") || !AtLeast("dev", "dev") {
		t.Fatal("empty/dev min imposes no restriction")
	}
	if !AtLeast("v0.11.0", "v0.11.0") {
		t.Fatal("equal satisfies min")
	}
}
