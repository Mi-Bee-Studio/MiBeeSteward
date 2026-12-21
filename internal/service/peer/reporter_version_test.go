// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package peer

import "testing"

func TestReporterSetVersion(t *testing.T) {
	r := &Reporter{}
	r.SetVersion("v9.9.9")
	if r.version != "v9.9.9" {
		t.Fatalf("version = %q", r.version)
	}
}
