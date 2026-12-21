// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package engine

import "testing"

func TestParseScanTargetsExport(t *testing.T) {
	got, err := ParseScanTargets("10.0.0.5")
	if err != nil {
		t.Fatalf("ParseScanTargets: %v", err)
	}
	if len(got) != 1 || got[0] != "10.0.0.5" {
		t.Fatalf("got %v, want [10.0.0.5]", got)
	}
	if _, err := ParseScanTargets("not-a-target"); err == nil {
		t.Fatal("invalid target must fail")
	}
}
