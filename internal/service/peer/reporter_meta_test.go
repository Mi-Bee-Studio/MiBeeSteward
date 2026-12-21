// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package peer

import (
	"testing"
	"time"
)

func TestReporterMeta(t *testing.T) {
	r := &Reporter{startTime: time.Now().Add(-2 * time.Second), version: "v1.2.3"}
	r.scansTotal = 3
	meta := r.Meta()
	if meta.Version != "v1.2.3" {
		t.Errorf("version = %q", meta.Version)
	}
	if meta.ScansTotal != 3 {
		t.Errorf("scans = %d", meta.ScansTotal)
	}
	if meta.Hostname == "" || meta.GoVersion == "" {
		t.Errorf("meta incomplete: %+v", meta)
	}
	if meta.UptimeSec < 1 {
		t.Errorf("uptime = %d, want >= 1", meta.UptimeSec)
	}
}
