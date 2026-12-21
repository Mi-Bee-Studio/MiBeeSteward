// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package diagnostics

import "testing"

func TestCurrentAliveLookup(t *testing.T) {
	addrs := []*addrAgg{
		{ip: "192.0.2.1", alive: true},
		{ip: "192.0.2.2", alive: false},
	}
	if !currentAlive(addrs, "192.0.2.1") {
		t.Error("192.0.2.1 should be alive")
	}
	if currentAlive(addrs, "192.0.2.2") {
		t.Error("192.0.2.2 should not be alive")
	}
	if currentAlive(addrs, "192.0.2.3") {
		t.Error("unknown address must default to not alive")
	}
}
