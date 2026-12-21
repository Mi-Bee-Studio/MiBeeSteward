// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package routes

import (
	"net"
	"testing"
)

func TestLocalIPInCIDR(t *testing.T) {
	if got := localIPInCIDR("not-a-cidr"); got != "" {
		t.Fatalf("invalid cidr = %q, want empty", got)
	}
	if got := localIPInCIDR("127.0.0.0/8"); got != "" {
		t.Fatalf("loopback must be skipped, got %q", got)
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skipf("interface addrs: %v", err)
	}
	local := ""
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() {
			continue
		}
		local = ipn.IP.String()
		break
	}
	if local == "" {
		t.Skip("no non-loopback IPv4 interface")
	}
	if got := localIPInCIDR(local + "/24"); got == "" {
		t.Fatalf("expected a local address inside %s/24", local)
	}
}
