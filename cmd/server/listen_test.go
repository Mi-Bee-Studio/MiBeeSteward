package main

import (
	"net"
	"testing"

	"mibee-steward/internal/config"

	"github.com/stretchr/testify/require"
)

// The fnOS native package must stay AF_INET by default: net.Listen("tcp",
// "0.0.0.0:8080") becomes a dual-stack [::] socket on Linux, which fnOS store
// review flagged as public IPv6 exposure on MiBeeNvr 0.17.
func TestServeTCPIPv4Wildcard(t *testing.T) {
	addr := "0.0.0.0:0"
	ln, err := net.Listen(config.ListenNetwork(addr), addr)
	require.NoError(t, err)
	defer ln.Close()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)
	require.NotNil(t, tcpAddr.IP.To4(), "expected AF_INET, got %s", ln.Addr())
}
