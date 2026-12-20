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
	"time"
)

// NATMappingResult is the outcome of the center-side gateway mapping test:
// the EIM/EDM verdict ("" = not enough evidence), the observed public IP and
// how many STUN servers answered.
type NATMappingResult struct {
	Mapping     string `json:"mapping"` // "eim", "edm", or ""
	PublicIP    string `json:"public_ip,omitempty"`
	ServersSeen int    `json:"servers_seen"`
	Note        string `json:"note,omitempty"`
}

// ProbeNATMapping answers the NAT mapping behavior from SOURCEIP (the center's
// own interface on the LAN) against the supplied STUN servers. It keeps TWO
// local UDP sockets open and queries every server from each: a NAT is
// endpoint-independent (EIM) when one local port maps to the SAME external port
// for every destination, and endpoint-dependent (EDM) when the external port
// varies per destination. This is the center-side twin of the Rust agent's
// gateway_probe, so a center-managed network no longer shows "未观测 NAT".
func ProbeNATMapping(sourceIP string, servers []string, timeout time.Duration) NATMappingResult {
	res := NATMappingResult{Note: "center-local STUN mapping test"}
	if sourceIP == "" {
		res.Note = "no local interface in the network"
		return res
	}
	// Dedupe and cap: a handful of servers is plenty and keeps the probe short.
	uniq := make([]string, 0, len(servers))
	seenSrv := map[string]bool{}
	for _, s := range servers {
		if s == "" || seenSrv[s] {
			continue
		}
		seenSrv[s] = true
		uniq = append(uniq, s)
		if len(uniq) >= 4 {
			break
		}
	}
	if len(uniq) < 2 {
		res.Note = "need at least two stun servers"
		return res
	}
	seen := map[string]bool{}
	perSocket := make([][]int, 0, 2)
	publicIP := ""
	for attempt := 0; attempt < 2; attempt++ {
		conn, err := net.ListenPacket("udp4", net.JoinHostPort(sourceIP, "0"))
		if err != nil {
			res.Note = "bind " + sourceIP + ": " + err.Error()
			continue
		}
		ports := make([]int, 0, len(uniq))
		for _, srv := range uniq {
			r, qerr := STUNQueryFrom(conn, srv, timeout)
			if qerr != nil || r.MappedPort == 0 {
				continue
			}
			seen[srv] = true
			ports = append(ports, r.MappedPort)
			if publicIP == "" {
				publicIP = r.MappedIP
			}
		}
		_ = conn.Close()
		if len(ports) >= 2 {
			perSocket = append(perSocket, ports)
		}
	}
	res.ServersSeen = len(seen)
	res.PublicIP = publicIP
	res.Mapping = inferNATMapping(perSocket)
	if res.Mapping == "" && res.ServersSeen > 0 {
		res.Note = "not enough per-destination replies to classify the mapping"
	}
	return res
}

// inferNATMapping is the pure EIM/EDM decision: any socket whose mapped port
// differs across destinations proves endpoint-dependent mapping; otherwise a
// socket with at least two equal mapped ports proves endpoint-independent
// mapping. No qualifying socket → "" (unknown).
func inferNATMapping(perSocket [][]int) string {
	for _, ports := range perSocket {
		if len(ports) < 2 {
			continue
		}
		first := ports[0]
		same := true
		for _, p := range ports[1:] {
			if p != first {
				same = false
				break
			}
		}
		if !same {
			return "edm"
		}
	}
	for _, ports := range perSocket {
		if len(ports) >= 2 {
			return "eim"
		}
	}
	return ""
}
