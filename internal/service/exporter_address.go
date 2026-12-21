// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package service

import (
	"net/url"
	"strconv"
	"strings"
)

// Exporter address normalization defaults. Prometheus http_sd wants a
// host:port address; a node_exporter lives on 9100 by default (never :80),
// and TLS-terminating exporters on 443.
const (
	DefaultExporterScheme = "http"
	DefaultExporterPort   = "9100"
	DefaultExporterPath   = "/metrics"
)

// NormalizeExporterAddress turns a node_exporter endpoint (bare host:port,
// full URL like http://host:9100/metrics, or empty with a fallbackIP) into
// the triple Prometheus consumes: host:port address, scheme, metrics path.
// http without an explicit port maps to 9100 (the exporter default, NOT :80
// — a node_exporter is practically never there); https maps to 443. Returns
// empty strings for anything unusable (empty input, unparsable URL,
// non-http(s) scheme, or a port outside 1-65535). Used by the /sd?kind=node_exporter view.
func NormalizeExporterAddress(rawURL, fallbackIP string) (addr, scheme, path string) {
	candidate := strings.TrimSpace(rawURL)
	if candidate == "" {
		candidate = strings.TrimSpace(fallbackIP)
	}
	if candidate == "" {
		return "", "", ""
	}
	if !strings.Contains(candidate, "://") {
		candidate = DefaultExporterScheme + "://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Hostname() == "" {
		return "", "", ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		scheme = "http"
	case "https":
		scheme = "https"
	default:
		return "", "", ""
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = DefaultExporterPort
		}
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", "", ""
	}
	// Bracket IPv6 hosts so the host:port form stays parseable downstream.
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	addr = host + ":" + port

	path = u.Path
	if path == "" || path == "/" {
		path = DefaultExporterPath
	}
	return addr, scheme, path
}
