// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package ebpf

import "testing"

func TestClampFlowMapEntries(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{0, DefaultFlowMapEntries},
		{-5, DefaultFlowMapEntries},
		{MinFlowMapEntries - 1, MinFlowMapEntries},
		{MinFlowMapEntries, MinFlowMapEntries},
		{4096, 4096},
		{MaxFlowMapEntries, MaxFlowMapEntries},
		{MaxFlowMapEntries + 1, MaxFlowMapEntries},
	}
	for _, c := range cases {
		if got := ClampFlowMapEntries(c.in); got != c.want {
			t.Errorf("ClampFlowMapEntries(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestFlowSinkBinding(t *testing.T) {
	SetFlowSink(func([]FlowSample) {})
	if currentFlowSink() == nil {
		t.Fatal("sink not bound")
	}
	SetFlowSink(nil)
	if currentFlowSink() != nil {
		t.Fatal("sink not cleared")
	}
}
