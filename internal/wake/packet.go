// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

// Package wake implements the Wake-on-LAN action: magic-packet construction,
// on-link sender resolution, attempt/capability bookkeeping, and cron wake
// schedules. It deliberately stays narrow: one standard magic packet (plus
// optional repeats), no IPMI/Redfish, no arbitrary UDP, no remote provider
// yet. The remote sender kind is reserved for the future paid P2P/mobile-app
// relay (see config.WakeConfig.Remote).
package wake

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

var (
	ErrMACRequired          = errors.New("wake: mac is required")
	ErrMACInvalid           = errors.New("wake: invalid mac")
	ErrIPRequired           = errors.New("wake: ip is required")
	ErrIPInvalid            = errors.New("wake: invalid IPv4 address")
	ErrPortInvalid          = errors.New("wake: port must be between 1 and 65535")
	ErrBroadcastInvalid     = errors.New("wake: invalid broadcast IPv4 address")
	ErrWakeDisabled         = errors.New("wake is disabled (wake.enabled)")
	ErrDeviceNotFound       = errors.New("device not found")
	ErrDeviceOnline         = errors.New("device is already online")
	ErrDeviceWakeOff        = errors.New("wake is disabled for this device")
	ErrNoMAC                = errors.New("device has no usable MAC address")
	ErrNoIP                 = errors.New("device has no IP address for on-link sender resolution")
	ErrCooldown             = errors.New("wake cooldown is still active for this device")
	ErrNoSender             = errors.New("no wake sender is available for this device's network")
	ErrAgentOffline         = errors.New("the network's agent is offline or stale")
	ErrAgentUnsupported     = errors.New("the network's agent does not support wake commands (upgrade mibee-agent)")
	ErrRemoteNotEnabled     = errors.New("remote wake is not enabled (wake.remote.enabled)")
	ErrRemoteNotImplemented = errors.New("remote wake provider is reserved but not implemented in this build")
	ErrSendFailed           = errors.New("failed to send the magic packet")
	ErrAttemptNotFound      = errors.New("wake attempt not found")
	ErrScheduleNotFound     = errors.New("wake schedule not found")
	ErrInvalidCron          = errors.New("invalid cron expression")
	ErrInvalidTimezone      = errors.New("invalid timezone")
	ErrScheduleDevice       = errors.New("wake schedule device not found")
	ErrDeviceOutOfScope     = errors.New("device is outside the caller's network scope")
)

// ParseMAC validates and normalizes a 6-byte unicast MAC address. The storage
// form is lower-case colon-separated (matching store.NormalizeMAC), so the
// same string can be compared with devices.mac_address and scan_mac.
func ParseMAC(s string) (net.HardwareAddr, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrMACRequired
	}
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("%w: %q", ErrMACInvalid, s)
	}
	if mac[0]&1 != 0 {
		return nil, fmt.Errorf("%w: multicast/broadcast MAC %s is not a wake target", ErrMACInvalid, mac)
	}
	zero, ff := true, true
	for _, b := range mac {
		if b != 0 {
			zero = false
		}
		if b != 0xff {
			ff = false
		}
	}
	if zero || ff {
		return nil, fmt.Errorf("%w: %s is not a usable unicast MAC", ErrMACInvalid, mac)
	}
	return mac, nil
}

// NormalizeMAC returns the canonical lower-case colon-separated form.
func NormalizeMAC(s string) (string, error) {
	mac, err := ParseMAC(s)
	if err != nil {
		return "", err
	}
	return strings.ToLower(mac.String()), nil
}

// MagicPacket builds the standard 102-byte payload: six 0xFF bytes followed by
// the target MAC sixteen times. SecureOn is deliberately not supported in v1
// (it is a plaintext shared secret and rarely implemented by NICs).
func MagicPacket(mac net.HardwareAddr) ([]byte, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("%w: expected a 6-byte MAC", ErrMACInvalid)
	}
	pkt := make([]byte, 6+16*6)
	for i := 0; i < 6; i++ {
		pkt[i] = 0xff
	}
	for i := 0; i < 16; i++ {
		copy(pkt[6+i*6:], mac)
	}
	return pkt, nil
}

// ValidateCommandPayload is the strict schema the center-side command service
// enforces before a wake command reaches an agent. Keeping it here (rather
// than in the agent) means a malformed/oversized payload is rejected at the
// API boundary and the agent only ever sees a MAC + on-link IP + port.
func ValidateCommandPayload(payload map[string]interface{}) error {
	mac, _ := payload["mac"].(string)
	if _, err := ParseMAC(mac); err != nil {
		return err
	}
	ipStr, _ := payload["ip"].(string)
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.To4() == nil {
		return ErrIPInvalid
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return fmt.Errorf("%w: %s", ErrIPInvalid, ip)
	}
	port, ok := payloadPort(payload["port"])
	if !ok || port < 1 || port > 65535 {
		return ErrPortInvalid
	}
	if raw, ok := payload["broadcast"].(string); ok && strings.TrimSpace(raw) != "" {
		b := net.ParseIP(strings.TrimSpace(raw))
		if b == nil || b.To4() == nil || b.IsUnspecified() || b.IsMulticast() {
			return ErrBroadcastInvalid
		}
	}
	return nil
}

func payloadPort(v interface{}) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int32:
		return int(n), true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	case string:
		var p int
		if _, err := fmt.Sscanf(n, "%d", &p); err == nil {
			return p, true
		}
	}
	return 0, false
}
