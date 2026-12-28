package config

import (
	"net"
	"os"
	"strings"
)

// ListenHost returns the bind host pinned by STEWARD_LISTEN_HOST. The fnOS
// package sets it to 0.0.0.0 unless the user opts into public IPv6 in the
// install wizard; empty keeps the historical all-interfaces bind on other
// deployments.
func ListenHost() string {
	return strings.TrimSpace(os.Getenv("STEWARD_LISTEN_HOST"))
}

// ApplyListenHost replaces the host part of addr with ListenHost when set.
// Used on config load so the effective host and the listener agree.
func ApplyListenHost(addr string) string {
	host := ListenHost()
	if host == "" {
		return addr
	}
	if _, port, err := net.SplitHostPort(addr); err == nil {
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(host, strings.TrimPrefix(addr, ":"))
}

// ListenNetwork returns "tcp4" when addr carries an IPv4 literal host
// (including 0.0.0.0), otherwise "tcp".
//
// Go's net.Listen("tcp", "0.0.0.0:8080") does NOT produce an IPv4-only socket
// on Linux: the wildcard becomes a dual-stack [::] listener, which is exactly
// the public-IPv6 exposure fnOS store review rejected in MiBeeNvr 0.17.
// "tcp4" keeps it AF_INET; IPv6/empty hosts stay on "tcp" so an explicit opt-in
// ([::]) remains dual-stack rather than IPv6-only.
func ListenNetwork(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "tcp"
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.To4() != nil && !strings.Contains(host, ":") {
		return "tcp4"
	}
	return "tcp"
}
