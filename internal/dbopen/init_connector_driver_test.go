// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package dbopen

import "testing"

func TestInitConnectorDriver(t *testing.T) {
	c := &initConnector{}
	if c.Driver() != nil {
		t.Fatalf("zero connector Driver() = %v, want nil", c.Driver())
	}
}
