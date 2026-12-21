// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package config

import "testing"

func TestMapProviderRead(t *testing.T) {
	m := mapProvider{"server.port": 8080}
	if b, err := m.ReadBytes(); err == nil || b != nil {
		t.Fatalf("ReadBytes() = %v, %v; want nil, error", b, err)
	}
	got, err := m.Read()
	if err != nil {
		t.Fatalf("Read(): %v", err)
	}
	if got["server.port"] != 8080 {
		t.Fatalf("Read() = %v", got)
	}
}
