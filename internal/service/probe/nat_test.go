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

// fakeSTUNServer answers every Binding Request with a FIXED mapped port: that
// port is exactly the knob the EIM/EDM classifier reads, so two fakes with the
// same port model endpoint-independent mapping and two with different ports
// model endpoint-dependent mapping.
func fakeSTUNServer(t *testing.T, mappedPort int) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rerr := conn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 20 || buf[0] != 0x00 || buf[1] != 0x01 {
				continue
			}
			var txID [12]byte
			copy(txID[:], buf[8:20])
			resp := buildResponse(t, txID, stunAttrXorMapped, xorBody(t, net.IPv4(198, 51, 100, 7).To4(), mappedPort))
			_, _ = conn.WriteTo(resp, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func silentUDPAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := conn.LocalAddr().String()
	_ = conn.Close()
	return addr
}

func TestNATMapping_EIM(t *testing.T) {
	a := fakeSTUNServer(t, 40000)
	b := fakeSTUNServer(t, 40000)
	res := NATMapping("127.0.0.1", []string{a, b}, 2*time.Second)
	if res.Mapping != "eim" {
		t.Fatalf("mapping = %q, want eim (%+v)", res.Mapping, res)
	}
	if res.ServersSeen != 2 {
		t.Errorf("servers seen = %d, want 2", res.ServersSeen)
	}
	if res.PublicIP != "198.51.100.7" {
		t.Errorf("public ip = %q", res.PublicIP)
	}
}

func TestNATMapping_EDM(t *testing.T) {
	a := fakeSTUNServer(t, 40000)
	b := fakeSTUNServer(t, 40001)
	res := NATMapping("127.0.0.1", []string{a, b}, 2*time.Second)
	if res.Mapping != "edm" {
		t.Fatalf("mapping = %q, want edm (%+v)", res.Mapping, res)
	}
}

func TestNATMapping_PartialEvidence(t *testing.T) {
	a := fakeSTUNServer(t, 40000)
	silent := silentUDPAddr(t)
	res := NATMapping("127.0.0.1", []string{a, silent}, 80*time.Millisecond)
	if res.Mapping != "" {
		t.Errorf("mapping = %q, want unknown", res.Mapping)
	}
	if res.ServersSeen != 1 {
		t.Errorf("servers seen = %d, want 1", res.ServersSeen)
	}
	if res.Note != "not enough per-destination replies to classify the mapping" {
		t.Errorf("note = %q", res.Note)
	}
}

func TestNATMapping_NoEvidence(t *testing.T) {
	a := silentUDPAddr(t)
	b := silentUDPAddr(t)
	res := NATMapping("127.0.0.1", []string{a, b, a, ""}, 60*time.Millisecond)
	if res.Mapping != "" || res.ServersSeen != 0 {
		t.Errorf("expected no evidence, got %+v", res)
	}
	if res.PublicIP != "" {
		t.Errorf("public ip = %q, want empty", res.PublicIP)
	}
}

func TestNATMapping_EarlyReturns(t *testing.T) {
	res := NATMapping("", []string{"127.0.0.1:3478"}, time.Second)
	if res.Note != "no local interface in the network" {
		t.Errorf("empty source note = %q", res.Note)
	}
	res = NATMapping("127.0.0.1", []string{"127.0.0.1:3478", ""}, time.Second)
	if res.Note != "need at least two stun servers" {
		t.Errorf("single server note = %q", res.Note)
	}
}

func TestNATMapping_BindFailure(t *testing.T) {
	// 192.0.2.1 is TEST-NET-1: not an address on this host, so the bind fails
	// and the probe reports the error instead of panicking.
	res := NATMapping("192.0.2.1", []string{"127.0.0.1:3478", "127.0.0.1:3479"}, 50*time.Millisecond)
	if res.Mapping != "" || res.ServersSeen != 0 {
		t.Errorf("unexpected result %+v", res)
	}
	if len(res.Note) < 5 || res.Note[:5] != "bind " {
		t.Errorf("note = %q, want bind error", res.Note)
	}
}

func TestInferNATMapping(t *testing.T) {
	cases := []struct {
		name string
		in   [][]int
		want string
	}{
		{"empty", nil, ""},
		{"one port", [][]int{{5000}}, ""},
		{"eim", [][]int{{5000, 5000}}, "eim"},
		{"edm", [][]int{{5000, 5001}}, "edm"},
		{"edm second socket", [][]int{{1}, {7000, 7001}}, "edm"},
		{"eim after short socket", [][]int{{1}, {7000, 7000}}, "eim"},
		{"edm wins over eim", [][]int{{1, 1}, {2, 3}}, "edm"},
	}
	for _, c := range cases {
		if got := inferNATMapping(c.in); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}
