// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package wake

import (
	"context"
	"fmt"
	"net"
	"time"

	"mibee-steward/internal/netinfo"
)

// LocalTarget is the on-link interface + directed broadcast chosen for a
// target IP. SourceIP pins the UDP socket to that interface so a multi-homed
// host cannot send the packet out of the wrong NIC.
type LocalTarget struct {
	Interface string `json:"interface"`
	SourceIP  net.IP `json:"-"`
	Broadcast net.IP `json:"-"`
}

// LocalSender is the center-local sender seam. Tests inject a fake; production
// uses SystemLocalSender. Resolve is also used by the status API to answer
// "can the center send this directly?" without emitting a packet.
type LocalSender interface {
	Resolve(ip net.IP) (LocalTarget, error)
	Send(ctx context.Context, target LocalTarget, mac net.HardwareAddr, port, repeat int) error
}

// SystemLocalSender resolves on-link interfaces from the host's live network
// snapshot and sends UDP broadcasts from them.
type SystemLocalSender struct{}

// Resolve finds the most specific eligible interface containing ip. VPN and
// virtual (container/veth) interfaces are skipped: a magic packet must leave
// a real LAN NIC, and a Docker bridge would only reach the container network.
// Wireless is allowed (WoWLAN is best-effort) but ranks below wired.
func (SystemLocalSender) Resolve(ip net.IP) (LocalTarget, error) {
	return resolveOnLink(ip, netinfo.Snapshot().Interfaces)
}

// resolveOnLink is the pure core of Resolve, exposed for table-driven tests.
func resolveOnLink(ip net.IP, interfaces []netinfo.Interface) (LocalTarget, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return LocalTarget{}, ErrIPInvalid
	}
	var best *LocalTarget
	bestScore := 1 << 30
	for _, iface := range interfaces {
		if iface.Kind == netinfo.KindVPN || iface.Kind == netinfo.KindVirtual {
			continue
		}
		ifaceIP := net.ParseIP(iface.IPv4).To4()
		_, ipnet, err := net.ParseCIDR(iface.CIDR)
		if err != nil || ifaceIP == nil || ipnet == nil {
			continue
		}
		if !ipnet.Contains(ip4) {
			continue
		}
		ones, bits := ipnet.Mask.Size()
		if bits != 32 || ones >= 31 {
			continue // /31-/32 has no directed broadcast
		}
		bcast := make(net.IP, 4)
		for i := 0; i < 4; i++ {
			bcast[i] = ip4[i] | ^ipnet.Mask[i]
		}
		score := 100 - ones // prefer the most specific on-link subnet
		if !iface.Primary {
			score += 10
		}
		if iface.Kind == netinfo.KindWireless {
			score += 5
		}
		if score < bestScore {
			bestScore = score
			best = &LocalTarget{Interface: iface.Name, SourceIP: ifaceIP, Broadcast: bcast}
		}
	}
	if best == nil {
		return LocalTarget{}, fmt.Errorf("%w: %s is not on any local LAN interface", ErrNoSender, ip4)
	}
	return *best, nil
}

// Send writes repeat magic packets to the directed broadcast. A short gap
// between repeats covers NICs that occasionally drop the first frame without
// turning a wake into a broadcast storm.
func (SystemLocalSender) Send(ctx context.Context, target LocalTarget, mac net.HardwareAddr, port, repeat int) error {
	if target.Broadcast == nil || target.SourceIP == nil {
		return fmt.Errorf("%w: unresolved local target", ErrSendFailed)
	}
	pkt, err := MagicPacket(mac)
	if err != nil {
		return err
	}
	if repeat <= 0 {
		repeat = 1
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: target.SourceIP, Port: 0})
	if err != nil {
		return fmt.Errorf("%w: open udp socket: %v", ErrSendFailed, err)
	}
	defer conn.Close()
	if err := enableBroadcast(conn); err != nil {
		return fmt.Errorf("%w: enable SO_BROADCAST: %v", ErrSendFailed, err)
	}
	dst := &net.UDPAddr{IP: target.Broadcast, Port: port}
	for i := 0; i < repeat; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := conn.WriteToUDP(pkt, dst); err != nil {
			return fmt.Errorf("%w: write to %s: %v", ErrSendFailed, dst, err)
		}
		if i < repeat-1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return nil
}
