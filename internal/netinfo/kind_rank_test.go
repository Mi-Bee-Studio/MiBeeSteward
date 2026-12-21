// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package netinfo

import "testing"

func TestKindRankOrder(t *testing.T) {
	cases := []struct {
		kind string
		want int
	}{
		{KindLan, 0},
		{KindWireless, 1},
		{KindVPN, 2},
		{KindVirtual, 3},
		{"unknown", 3},
	}
	for _, c := range cases {
		if got := kindRank(c.kind); got != c.want {
			t.Errorf("kindRank(%q) = %d, want %d", c.kind, got, c.want)
		}
	}
}
