// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package runner

import (
	"context"
	"net"
	"strings"

	"mibee-steward/internal/db"

	"mibee-steward/internal/service/scannerv2"
	"mibee-steward/internal/service/scannerv2/store"
)

// stripProxyMACs removes MAC identity from hosts whose MAC appears at more
// than maxIPsPerMAC distinct addresses in one batch, returning the number of
// hosts stripped. A router's proxy ARP (or a broken ARP read) replays one MAC
// for every address; treating it as identity roams a single device row across
// the whole subnet and produces a roam-failure storm (field-found 2026-12-14
// on the dual-arm soft router). The agent report path applies the same rule in
// internal/api/handler/agent_report.go.
func stripProxyMACs(reports []scannerv2.HostReport) int {
	const maxIPsPerMAC = 4
	macIPs := make(map[string]map[string]bool, len(reports))
	for _, rep := range reports {
		if !rep.Alive {
			continue
		}
		m := store.NormalizeMAC(reportMAC(rep))
		if m == "" || rep.IP == "" {
			continue
		}
		if macIPs[m] == nil {
			macIPs[m] = map[string]bool{}
		}
		macIPs[m][rep.IP] = true
	}
	bad := make(map[string]bool)
	for m, ips := range macIPs {
		if len(ips) > maxIPsPerMAC {
			bad[m] = true
		}
	}
	if len(bad) == 0 {
		return 0
	}
	stripped := 0
	for i := range reports {
		if !reports[i].Alive {
			continue
		}
		m := store.NormalizeMAC(reportMAC(reports[i]))
		if m == "" || !bad[m] {
			continue
		}
		reports[i].Device.Fields["mac"] = ""
		for j := range reports[i].Evidence {
			if reports[i].Evidence[j].Kind == "mac" {
				delete(reports[i].Evidence[j].RawData, "mac")
			}
		}
		stripped++
	}
	return stripped
}

// reportHasService reports whether the classified service set contains kind.
func reportHasService(rep *scannerv2.HostReport, kind string) bool {
	for _, s := range rep.Services {
		if s.Service == kind {
			return true
		}
	}
	return false
}

// stripSharedMACs resolves MAC aliasing across live IPs: a host that answers
// ARP for addresses it routes to (proxy ARP from a VM host, container bridge
// or subnet router) makes ONE MAC appear at several IPs. The device row that
// owns that MAC can only sit at one of them, so attributing the MAC to every
// address roams the owner's row every scan and leaves the proxied addresses
// with no row of their own (field-found 2026-12-14 on lan-63: a notebook MAC
// answered at .41/.51 and an SBC MAC at .150/.201, so the camera and SBC rows
// kept disappearing while the owner rows ping-ponged).
//
// Rule: when a batch reports one MAC at several IPs AND an existing device row
// owns that MAC at one of those IPs, that IP keeps the identity; every other
// address loses the MAC and is identified by its own address + services.
// Without an owner row anchored in the batch nothing is stripped — a genuinely
// new multi-homed host must not be split into shadow rows.
func (rn *Runner) stripSharedMACs(ctx context.Context, reports []scannerv2.HostReport) int {
	if rn.queries == nil {
		return 0
	}
	byMAC := make(map[string][]int, len(reports))
	for i := range reports {
		if !reports[i].Alive || reports[i].IP == "" {
			continue
		}
		m := store.NormalizeMAC(reportMAC(reports[i]))
		if m == "" {
			continue
		}
		byMAC[m] = append(byMAC[m], i)
	}
	stripped := 0
	for m, idxs := range byMAC {
		// The devices column is the authoritative owner identity. Prefer it:
		// the scan's pre-strip enrich can copy the scanned MAC into another
		// row's scan_attributes.mac, which must not shadow the real owner.
		var ownerIP, ownerName, ownerHost string
		if row, err := rn.queries.GetDeviceByMACAddress(ctx, m); err == nil {
			ownerIP, ownerName, ownerHost = row.IpAddress, row.Name, row.Hostname
		} else if row, err := rn.queries.GetDeviceByMACOrAddress(ctx, db.GetDeviceByMACOrAddressParams{
			MacAddress:     m,
			ScanAttributes: m,
		}); err == nil {
			ownerIP, ownerName, ownerHost = row.IpAddress, row.Name, row.Hostname
		} else {
			continue // unknown MAC: leave the batch alone
		}
		ownerIdent := ownerIdentity(ownerName, ownerHost)
		primary := -1
		for _, i := range idxs {
			if ownerIP == reports[i].IP {
				primary = i
				break
			}
		}
		if primary < 0 && ownerIdent != "" {
			// The owner sits elsewhere in the inventory: keep the address that
			// reports the SAME device identity (a roam) and treat every other
			// address as a proxied occupant. An address already held by a
			// DIFFERENT non-empty MAC is occupied by a real device: never make
			// it the roam target, even when its rDNS happens to echo the proxy
			// host's name (field-seen .41: rDNS notebook-asus, holder MAC
			// dc:85, camera row force-retyped to server).
			for _, i := range idxs {
				if holder, herr := rn.queries.GetDeviceByIP(ctx, reports[i].IP); herr == nil {
					if hm := store.NormalizeMAC(holder.MacAddress); hm != "" && hm != m {
						continue
					}
				}
				if sameHostLabel(reportHostname(&reports[i]), ownerIdent) {
					primary = i
					break
				}
			}
			if primary < 0 {
				for _, i := range idxs {
					stripProxyReport(&reports[i], ownerName)
					stripped++
				}
				continue
			}
		}
		if primary < 0 {
			continue // owner has no host identity: allow a roam/create
		}
		// The owner's services were probed through the shared MAC: mark them as
		// proxy-observed so the host row does not silently claim the forwarded
		// device's services (e.g. the notebook at .51 serving the camera's RTSP).
		reports[primary].Device.Fields["proxy_services"] = "1"
		for _, i := range idxs {
			if i == primary {
				continue
			}
			stripProxyReport(&reports[i], ownerName)
			stripped++
		}
	}
	return stripped
}

// stripProxyReport removes the proxy MAC and every identity attribute that
// rode in with it from one report: the MAC evidence keys + OUI vendor, the
// owner's rDNS name, and the heuristic type. Protocol evidence (camera/RTSP,
// MIoT single-board description) then decides the type.
func stripProxyReport(rep *scannerv2.HostReport, ownerName string) {
	ownerName = strings.ToLower(strings.TrimSpace(ownerName))
	rep.Proxied = true
	rep.Device.Fields["mac"] = ""
	strippedOwnerHost := false
	for j := range rep.Evidence {
		e := &rep.Evidence[j]
		switch e.Kind {
		case "mac":
			for _, k := range []string{"mac", "vendor", "oui_prefix", "oui_vendor", "device"} {
				delete(e.RawData, k)
			}
		case "hostname":
			h := strings.ToLower(strings.TrimSpace(e.RawData["hostname"]))
			if ownerName != "" && (h == ownerName || strings.HasPrefix(h, ownerName+".")) {
				delete(e.RawData, "hostname")
				strippedOwnerHost = true
			}
		}
	}
	for _, k := range []string{"oui_prefix", "oui_vendor", "inferred_brand"} {
		delete(rep.Device.Fields, k)
	}
	if reportHostname(rep) == "" {
		// No host identity in this report: keep the stored name.
		rep.Device.Fields["keep_name"] = "1"
	}
	if strippedOwnerHost {
		for _, k := range []string{"node_hostname", "hostname", "sys_name"} {
			h := strings.ToLower(strings.TrimSpace(rep.Device.Fields[k]))
			if h != "" && (h == ownerName || strings.HasPrefix(h, ownerName+".")) {
				delete(rep.Device.Fields, k)
			}
		}
	}
	// A proxied address is classified from the PROXY host's probes (SSH banner →
	// "server", host rDNS → "pc"), which says nothing about the device behind
	// it. Only protocol evidence about that device may set the type; otherwise
	// the report's type is dropped so the forced UPDATE keeps the stored
	// (already-learned) type instead of reverting camera → server every scan.
	switch {
	case reportHasService(rep, "camera"), reportHasService(rep, "rtsp"):
		rep.Device.Fields["inferred_type"] = "camera"
		rep.Device.Fields["inferred_type_source"] = "protocol"
	case strings.Contains(strings.ToLower(rep.Device.Fields["inferred_description"]), "single-board"):
		rep.Device.Fields["inferred_type"] = "embedded"
		rep.Device.Fields["inferred_type_source"] = "protocol"
	default:
		delete(rep.Device.Fields, "inferred_type")
		delete(rep.Device.Fields, "inferred_type_source")
	}
}

// reportHostname returns the identity hostname the report carries (rDNS /
// TLS CN / mDNS), or "".
func reportHostname(rep *scannerv2.HostReport) string {
	if h := strings.TrimSpace(rep.Device.Fields["node_hostname"]); h != "" {
		return h
	}
	if h := strings.TrimSpace(rep.Device.Fields["hostname"]); h != "" {
		return h
	}
	for _, e := range rep.Evidence {
		if e.Kind == "hostname" {
			if h := strings.TrimSpace(e.RawData["hostname"]); h != "" {
				return h
			}
		}
	}
	return ""
}

// ownerIdentity returns the row's host identity for alias matching, or "" when
// the row only has an IP-shaped name (nothing to contradict a roam).
func ownerIdentity(name, hostname string) string {
	if h := strings.TrimSpace(hostname); h != "" && net.ParseIP(h) == nil {
		return h
	}
	if n := strings.TrimSpace(name); n != "" && net.ParseIP(n) == nil {
		return n
	}
	return ""
}

// sameHostLabel matches equal names or a short label against its FQDN.
func sameHostLabel(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".")
}
