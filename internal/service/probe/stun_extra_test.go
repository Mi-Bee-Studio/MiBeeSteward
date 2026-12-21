// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package probe

import (
	"net"
	"testing"
	"time"
)

func TestNormalizeSTUNServer_MoreRejects(t *testing.T) {
	for _, in := range []string{"host:abc", "a:b:c", "host	:3478", "stun://host:3478"} {
		if got, err := normalizeSTUNServer(in); err == nil {
			t.Errorf("normalizeSTUNServer(%q) = %q, want error", in, got)
		}
	}
}

func TestSTUNQueryFrom_Timeout(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer conn.Close()
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := silent.LocalAddr().String()
	_ = silent.Close()

	res, err := STUNQueryFrom(conn, addr, 60*time.Millisecond)
	if err == nil {
		t.Fatalf("silent server must time out, got %+v", res)
	}
	if res == nil || res.Err == "" {
		t.Fatalf("timeout result must carry the error text: %+v", res)
	}
}

func TestParseSTUNBindingResponse_DecodeFallbacks(t *testing.T) {
	req, _ := BuildSTUNBindingRequest()
	var txID [12]byte
	copy(txID[:], req[8:20])

	// XOR-MAPPED-ADDRESS with a non-IPv4 family is skipped, and with no other
	// address attribute the parser reports the miss.
	badXor := make([]byte, 8)
	badXor[1] = 0x02
	if _, _, err := ParseSTUNBindingResponse(buildResponse(t, txID, stunAttrXorMapped, badXor), txID); err == nil {
		t.Error("bad xor-mapped family must not parse")
	}
	// Same for the legacy MAPPED-ADDRESS decoder.
	badMapped := make([]byte, 8)
	badMapped[1] = 0x02
	if _, _, err := ParseSTUNBindingResponse(buildResponse(t, txID, stunAttrMapped, badMapped), txID); err == nil {
		t.Error("bad mapped family must not parse")
	}
}
